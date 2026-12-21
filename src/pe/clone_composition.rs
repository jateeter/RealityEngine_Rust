//! Private clone composition; only authored numeric rules are executable.
use super::{SharedPe, client};
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[derive(Clone)]
pub(crate) struct Allocation {
    pub id: String,
    pub envelope: String,
    pub generation: u64,
    pub block: usize,
    pub input: usize,
    pub input_len: usize,
    pub output: usize,
    pub output_len: usize,
    pub fanout: usize,
    pub fanout_len: usize,
    pub rules: Vec<Value>,
}
pub(crate) type Fault = (u16, String);
fn fault(s: u16, m: &str) -> Fault {
    (s, m.to_owned())
}
fn whole(v: &Value) -> Option<u64> {
    v.as_f64()
        .filter(|n| n.is_finite() && *n >= 0. && *n <= 9007199254740991. && n.fract() == 0.)
        .map(|n| n as u64)
}
impl Allocation {
    pub fn key(&self) -> String {
        format!("{}/{}", self.id, self.generation)
    }
}
pub(crate) fn allocations(body: &Value) -> Result<Vec<Allocation>, Fault> {
    let rows = body["clones"]
        .as_array()
        .ok_or_else(|| fault(502, "invalid clone allocation response"))?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for c in rows {
        let id = c["cloneId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| fault(502, "invalid clone allocation"))?
            .to_owned();
        let generation =
            whole(&c["generation"]).ok_or_else(|| fault(502, "invalid clone allocation"))?;
        let block =
            whole(&c["block"]["offset"]).ok_or_else(|| fault(502, "invalid clone block"))? as usize;
        if !seen.insert(id.clone())
            || !(20480..86016).contains(&block)
            || !(block - 20480).is_multiple_of(64)
            || whole(&c["block"]["length"]) != Some(64)
        {
            return Err(fault(502, "invalid clone allocation"));
        }
        let mut lens = Vec::new();
        for (i, k) in ["input", "output", "fanout"].iter().enumerate() {
            let len = whole(&c[k]["length"])
                .filter(|n| *n <= 16)
                .ok_or_else(|| fault(502, "invalid clone region"))? as usize;
            if whole(&c[k]["offset"]) != Some((block + i * 16) as u64) {
                return Err(fault(502, "invalid clone region"));
            }
            lens.push(len)
        }
        out.push(Allocation {
            id,
            envelope: c["envelopeId"].as_str().unwrap_or("").to_owned(),
            generation,
            block,
            input: block,
            input_len: lens[0],
            output: block + 16,
            output_len: lens[1],
            fanout: block + 32,
            fanout_len: lens[2],
            rules: Vec::new(),
        });
    }
    Ok(out)
}
pub(crate) fn rules(c: &mut Allocation, m: &Value) -> Result<(), Fault> {
    let mut out = Vec::new();
    for e in m["metadata"]["interconnections"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if e["type"] != "published-domain-bus-producer" {
            continue;
        }
        let targets = e["targetInputElements"]
            .as_array()
            .ok_or_else(|| fault(422, "missing or invalid fanoutNormalization"))?;
        let rs = e["fanoutNormalization"]
            .as_array()
            .filter(|rs| rs.len() == targets.len())
            .ok_or_else(|| fault(422, "missing or invalid fanoutNormalization"))?;
        for r in rs {
            let element = whole(&r["outputElement"])
                .ok_or_else(|| fault(422, "invalid fanout normalization rule"))?;
            let op = r["op"].as_str().unwrap_or("");
            if element >= c.output_len as u64
                || !["copy", "eq", "ne", "lt", "lte", "gt", "gte"].contains(&op)
                || (op != "copy" && !r["value"].as_f64().is_some_and(f64::is_finite))
            {
                return Err(fault(422, "invalid fanout normalization rule"));
            }
            out.push(r.clone());
        }
    }
    if out.len() != c.fanout_len {
        return Err(fault(422, "fanout normalization width mismatch"));
    }
    c.rules = out;
    Ok(())
}
pub(crate) fn generations(cs: &[Allocation]) -> Value {
    Value::Object(
        cs.iter()
            .map(|c| (c.id.clone(), json!(c.generation)))
            .collect(),
    )
}
pub(crate) async fn read(pe: &SharedPe, definitions: bool) -> Result<Vec<Allocation>, Fault> {
    let re = pe
        .read()
        .map_err(|_| fault(502, "PE lock unavailable"))?
        .re_url
        .clone();
    let raw = client::get(&format!("{re}/api/engine/clones"))
        .await
        .map_err(|e| fault(502, &e))?;
    let data: Value = serde_json::from_slice(&raw)
        .map_err(|_| fault(502, "invalid clone allocation response"))?;
    let mut cs = allocations(&data)?;
    if definitions {
        let live: BTreeSet<_> = cs.iter().map(Allocation::key).collect();
        pe.write()
            .map_err(|_| fault(502, "PE lock unavailable"))?
            .clone_definitions
            .retain(|k, _| live.contains(k));
        for c in &mut cs {
            let cached = pe
                .read()
                .map_err(|_| fault(502, "PE lock unavailable"))?
                .clone_definitions
                .get(&c.key())
                .cloned();
            if let Some(rules) = cached {
                c.rules = rules;
                continue;
            }
            let id = super::dispatch::path_segment(&c.id);
            let raw = client::get(&format!("{re}/api/machines/{id}/export"))
                .await
                .map_err(|e| fault(502, &e))?;
            let data: Value = serde_json::from_slice(&raw)
                .map_err(|_| fault(502, "clone definition unavailable"))?;
            rules(
                c,
                if data["machine"].is_object() {
                    &data["machine"]
                } else {
                    &data
                },
            )?;
            pe.write()
                .map_err(|_| fault(502, "PE lock unavailable"))?
                .clone_definitions
                .insert(c.key(), c.rules.clone());
        }
    }
    Ok(cs)
}
pub(crate) fn fold(mut space: Vec<f64>, cs: &[Allocation]) -> Vec<f64> {
    let original = space.clone();
    for c in cs {
        if c.fanout_len == 0 {
            continue;
        }
        space.resize(space.len().max(c.fanout + c.fanout_len), 0.);
        for (i, r) in c.rules.iter().enumerate() {
            let x = original
                .get(c.output + whole(&r["outputElement"]).unwrap_or(0) as usize)
                .copied()
                .unwrap_or(0.);
            let v = r["value"].as_f64().unwrap_or(0.);
            space[c.fanout + i] = match r["op"].as_str().unwrap_or("") {
                "copy" => x,
                "eq" => u8::from(x == v) as f64,
                "ne" => u8::from(x != v) as f64,
                "lt" => u8::from(x < v) as f64,
                "lte" => u8::from(x <= v) as f64,
                "gt" => u8::from(x > v) as f64,
                _ => u8::from(x >= v) as f64,
            };
        }
    }
    space
}
pub(crate) fn prepare(state: &mut super::PerceptionEngine, cs: &[Allocation]) {
    let live: BTreeSet<_> = cs.iter().map(Allocation::key).collect();
    let prior: BTreeSet<_> = state.clone_previous.iter().map(Allocation::key).collect();
    let stale: Vec<String> = state
        .sources
        .iter()
        .filter_map(|(id, s)| {
            if let super::sources::Detail::Sensor { sensor_id, .. } = &s.detail
                && let Some(key) = sensor_id.strip_prefix("clone-completion:")
                && !live.contains(key)
            {
                return Some(id.clone());
            }
            None
        })
        .collect();
    for id in stale {
        state.remove_source(&id);
    }
    let changed: Vec<_> = state
        .clone_previous
        .iter()
        .chain(cs)
        .filter(|c| !live.contains(&c.key()) || !prior.contains(&c.key()))
        .map(|c| c.block)
        .collect();
    for block in changed {
        for i in block..block + 64 {
            if let Some(x) = state.persistent_vector.get_mut(i) {
                *x = 0.
            }
            state.osre_fold.remove(&(i as i64));
        }
    }
}
pub(crate) async fn completion(pe: &SharedPe, b: &Value) -> Result<Value, Fault> {
    if b.get("cloneId").is_none() && b.get("generation").is_none() {
        return Ok(b.clone());
    }
    let id = b["cloneId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fault(400, "cloneId and generation are required"))?;
    let g =
        whole(&b["generation"]).ok_or_else(|| fault(400, "cloneId and generation are required"))?;
    let cs = read(pe, false).await?;
    let c = cs
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| fault(404, "no live clone"))?;
    if c.generation != g {
        return Err(fault(409, "stale clone generation"));
    }
    if b.get("envelopeId").is_some() && b["envelopeId"] != c.envelope {
        return Err(fault(409, "clone envelope mismatch"));
    }
    if b.get("region").is_some()
        && (whole(&b["region"]["offset"]) != Some(c.input as u64)
            || whole(&b["region"]["length"]) != Some(c.input_len as u64))
    {
        return Err(fault(409, "clone input region mismatch"));
    }
    let values = b["values"]
        .as_array()
        .filter(|xs| {
            xs.len() == c.input_len && xs.iter().all(|v| v.as_f64().is_some_and(f64::is_finite))
        })
        .ok_or_else(|| fault(400, "clone completion width or values invalid"))?;
    let sid = format!("clone-completion:{}", c.key());
    let mut out = b.clone();
    out["sensorId"] = json!(sid);
    out["region"] = json!({"offset":c.input,"length":c.input_len});
    out["triggerPush"] = json!(false);
    out["active"] = json!(true);
    out["values"] = json!(values);
    Ok(out)
}
