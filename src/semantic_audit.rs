//! The semantic audit trail: `re:SequenceObservation` records the RE emits as
//! machines process input, and `GET /api/audit/semantics`, which serves them
//! (RealityEngine_CI `docs/SEMANTIC_AUDIT_CONTRACT.md`, milestone M5;
//! RealityEngine_Rust#114).
//!
//! As C++ `SemanticAuditLog` does: one record per matched step of each
//! sequence, kept in a ring buffer of 1000, non-persistent. IRIs are not
//! stored: the route joins the corpus semantics manifest at read time, keyed by
//! machine name, so a record of a machine the manifest does not define (a
//! runtime-injected one) reads with null IRIs and its ids intact.

use super::*;

/// The ring buffer's bound, C++ `SemanticAuditLog::Capacity`.
const CAPACITY: usize = 1000;
/// `limit` when the caller gives none (the contract's default).
const DEFAULT_LIMIT: usize = 100;

/// One `re:SequenceObservation`, before its IRIs are attached.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Observation {
    at: u64,
    machine_id: String,
    machine_name: String,
    sequence_id: String,
    step_id: String,
    completed: bool,
    /// The first asserted output's id; `None` when the step emitted none.
    determination_id: Option<String>,
    action_code: Option<String>,
    rag_status: Option<String>,
}

#[derive(Default)]
pub(crate) struct SemanticAudit {
    records: VecDeque<Observation>,
}

impl SemanticAudit {
    /// The observations in one machine's transition result: every matched step
    /// of every sequence, `completed` when that sequence asserted an output.
    pub(crate) fn record(&mut self, machine_id: &str, machine_name: &str, transition: &Value) {
        let Some(sequences) = transition["sequenceResults"].as_object() else {
            return;
        };
        let at = now_ms() as u64;
        for (sequence_id, result) in sequences {
            let Some(matched) = result["matchedEvents"].as_array().filter(|m| !m.is_empty()) else {
                continue;
            };
            let first = result["assertedOutputs"].as_array().and_then(|o| o.first());
            let text = |value: &Value| value.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
            let determination_id = first.and_then(|o| text(&o["id"]));
            let action_code = first.and_then(|o| text(&o["metadata"]["action"]));
            let rag_status = first.and_then(|o| text(&o["metadata"]["ragStatusCode"]));
            for step in matched {
                self.records.push_back(Observation {
                    at,
                    machine_id: machine_id.to_owned(),
                    machine_name: machine_name.to_owned(),
                    sequence_id: sequence_id.clone(),
                    step_id: step.as_str().unwrap_or_default().to_owned(),
                    completed: first.is_some(),
                    determination_id: determination_id.clone(),
                    action_code: action_code.clone(),
                    rag_status: rag_status.clone(),
                });
                while self.records.len() > CAPACITY {
                    self.records.pop_front();
                }
            }
        }
    }

    /// The newest `limit`, oldest first.
    fn recent(&self, limit: usize) -> Vec<Observation> {
        let skip = self.records.len().saturating_sub(limit);
        self.records.iter().skip(skip).cloned().collect()
    }

    pub(crate) fn clear(&mut self) {
        self.records.clear();
    }
}

/// A corpus id as an IRI local name: `[^A-Za-z0-9_-]` becomes `_` (the ABox
/// generator's `sanitize()`, C++ `sanitize_local_name`).
fn sanitize_local_name(local: &str) -> String {
    let out: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "unnamed".to_owned()
    } else {
        out
    }
}

/// Machine name -> ABox base IRI: the manifest `iri` up to its `#`.
fn bases(manifest: Option<&Value>) -> HashMap<String, String> {
    manifest
        .and_then(|m| m["machines"].as_object())
        .into_iter()
        .flatten()
        .filter_map(|(_, entry)| {
            let name = entry["name"].as_str()?;
            let (base, _) = entry["iri"].as_str()?.split_once('#')?;
            Some((name.to_owned(), base.to_owned()))
        })
        .collect()
}

fn to_json(o: &Observation, bases: &HashMap<String, String>) -> Value {
    let base = bases.get(&o.machine_name);
    let iri = |prefix: &str, local: &str| -> Value {
        base.map_or(Value::Null, |b| {
            json!(format!("{b}#{prefix}-{}", sanitize_local_name(local)))
        })
    };
    json!({
        "type": "re:SequenceObservation",
        "at": o.at,
        "machineId": o.machine_id,
        "machineName": o.machine_name,
        "machineIri": base.map_or(Value::Null, |b| json!(format!("{b}#machine"))),
        "sequenceId": o.sequence_id,
        "sequenceIri": iri("seq", &o.sequence_id),
        "stepId": o.step_id,
        "stepIri": iri("step", &o.step_id),
        "completed": o.completed,
        "determinationIri": o.determination_id.as_deref().map_or(Value::Null, |d| iri("out", d)),
        "actionCode": o.action_code,
        "ragStatus": o.rag_status,
    })
}

/// `GET /api/audit/semantics?limit=N` -> `{ "records": [...], "count": n }`,
/// oldest to newest. An empty buffer is 200 with no records, never 404.
pub(crate) async fn audit_semantics(
    State(engine): State<SharedEngine>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // As C++ reads it: a number, negative is 0, anything else the default.
    let limit = query
        .get("limit")
        .and_then(|l| l.trim().parse::<i64>().ok())
        .map_or(DEFAULT_LIMIT, |l| usize::try_from(l.max(0)).unwrap_or(0))
        .min(CAPACITY);
    let (observations, machines_dir) = {
        let state = engine.read().map_err(|_| error_response(lock_error()))?;
        (
            state.semantic_audit.recent(limit),
            state.machines_dir.clone(),
        )
    };
    let manifest = machines_dir.as_deref().and_then(semantics_manifest);
    let bases = bases(manifest.as_ref());
    let records: Vec<Value> = observations.iter().map(|o| to_json(o, &bases)).collect();
    Ok(Json(json!({ "count": records.len(), "records": records })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transition() -> Value {
        json!({ "sequenceResults": {
            "fall-confirmed": {
                "matchedEvents": ["fall-conf-v6"],
                "assertedOutputs": [{ "id": "fall-conf-out",
                    "metadata": { "action": "emergency-dispatch", "ragStatusCode": "RED" } }],
            },
            "idle": { "matchedEvents": [], "assertedOutputs": [] },
            "watch": { "matchedEvents": ["w1", "w 2"], "assertedOutputs": [] },
        }})
    }

    #[test]
    fn one_record_per_matched_step_and_only_completed_ones_carry_a_determination() {
        let mut audit = SemanticAudit::default();
        audit.record("machine-1", "Fall Detection", &transition());
        let records = audit.recent(DEFAULT_LIMIT);
        assert_eq!(records.len(), 3, "idle matched nothing and records nothing");
        let done = &records[0];
        assert_eq!(
            (done.sequence_id.as_str(), done.step_id.as_str()),
            ("fall-confirmed", "fall-conf-v6")
        );
        assert!(done.completed);
        assert_eq!(done.determination_id.as_deref(), Some("fall-conf-out"));
        assert_eq!(done.action_code.as_deref(), Some("emergency-dispatch"));
        assert_eq!(done.rag_status.as_deref(), Some("RED"));
        assert!(
            records[1..]
                .iter()
                .all(|r| !r.completed && r.determination_id.is_none())
        );
    }

    #[test]
    fn iris_join_the_manifest_by_machine_name_and_are_null_without_it() {
        let mut audit = SemanticAudit::default();
        audit.record("machine-1", "Fall Detection", &transition());
        audit.record("machine-2", "localai/injected", &transition());
        let manifest = json!({ "machines": { "health-personal/FallDetection": {
            "name": "Fall Detection",
            "iri": "https://realityengine.example.org/machines/health-personal/FallDetection#machine",
        }}});
        let bases = bases(Some(&manifest));
        let records: Vec<Value> = audit
            .recent(10)
            .iter()
            .map(|o| to_json(o, &bases))
            .collect();
        let base = "https://realityengine.example.org/machines/health-personal/FallDetection";
        assert_eq!(records[0]["machineIri"], format!("{base}#machine"));
        assert_eq!(records[0]["stepIri"], format!("{base}#step-fall-conf-v6"));
        assert_eq!(
            records[0]["determinationIri"],
            format!("{base}#out-fall-conf-out")
        );
        assert_eq!(
            records[2]["stepIri"],
            format!("{base}#step-w_2"),
            "sanitized"
        );
        assert_eq!(records[2]["determinationIri"], Value::Null);
        assert_eq!(records[3]["machineIri"], Value::Null, "not in the manifest");
        assert_eq!(
            records[3]["machineId"], "machine-2",
            "ids are always present"
        );
    }

    #[test]
    fn the_buffer_keeps_the_newest_thousand_and_serves_the_newest_limit() {
        let mut audit = SemanticAudit::default();
        for _ in 0..400 {
            audit.record("m", "M", &transition()); // 3 records each
        }
        assert_eq!(audit.records.len(), CAPACITY);
        let newest = audit.recent(2);
        assert_eq!(newest.len(), 2);
        assert_eq!(
            newest[1].step_id, "w 2",
            "oldest first, ending at the newest"
        );
        audit.clear();
        assert!(audit.recent(DEFAULT_LIMIT).is_empty());
    }
}
