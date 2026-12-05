//! The frame starter (RealityEngine_CI SURFACE_SPEC "Frame starter";
//! CONTINUATIONS_APPROVAL_CHAIN "Frames started by a Perception Engine";
//! #972, C2/C4).
//!
//! The PE instigates and the lifecycle governs. After each push, off the push
//! path and in step order, the starter opens a frame per opened K-line
//! (`POST {lifecycle}/klines/frames`, keyed by `re-frame-key/1`), records a
//! governed firing (resuming k0 at the frame's first), and closes the frame at
//! the K-line's close. `self` holds its instance's sole-use key, `oracle` the
//! shared key; a `delegate` holds none and sends the same facts to its
//! oracle's PE, which records a concurrence or a divergence. A sandbox replica
//! (`PE_SANDBOX=1`) accepts only `off`. As the voters.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use super::dispatch::path_segment;
use super::*;

const COUNTS: [&str; 7] = [
    "started",
    "resumed",
    "closed",
    "concurrences",
    "divergences",
    "undelivered",
    "errors",
];

#[derive(Default)]
struct State {
    role: String,
    oracle: String,
    re_url: String,
    re_instance: String,
    sender: Option<tokio::sync::mpsc::UnboundedSender<Value>>,
    /// kline id -> frame id (this PE's)
    kline_frames: BTreeMap<String, String>,
    /// shared key -> frame id (an oracle's)
    key_frames: BTreeMap<String, String>,
    /// machine name -> id, from the RE
    machine_ids: BTreeMap<String, String>,
    /// delegate requests for keys not opened yet
    pending: Vec<Value>,
    last: VecDeque<Value>,
    counts: BTreeMap<&'static str, u64>,
    /// Which K-lines are framed (owner, 2026-12-04): none by default. A K-line
    /// is framed when, at its open, its machine (and sequence, when named) is
    /// selected; it keeps its frame to its close.
    selection: Vec<(String, Option<String>)>,
    /// a delegate's selected K-lines, open
    delegated: std::collections::BTreeSet<String>,
    /// frame id -> the key that opened it: a frame is followed to its close
    /// with it, whatever the role or the selection does after (owner, 2026-12-04).
    frame_keys: BTreeMap<String, String>,
    /// steps queued or in progress
    queued: usize,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(State {
            role: "off".to_owned(),
            ..State::default()
        })
    })
}

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut guard = state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f(&mut guard)
}

fn count(name: &'static str) {
    with(|s| *s.counts.entry(name).or_default() += 1);
}

fn secrets_dir() -> std::path::PathBuf {
    match std::env::var("RE_SECRETS_DIR") {
        Ok(d) if !d.is_empty() => std::path::PathBuf::from(d).join("RealityEngine_CI"),
        _ => std::path::PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_owned()))
            .join(".reality-engine/secrets/RealityEngine_CI"),
    }
}

fn read_key(name: &str) -> String {
    std::fs::read_to_string(secrets_dir().join(name))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
        .unwrap_or_default()
}

/// `LIFECYCLE_URL`, else the address `startUniverse.sh --assets` writes beside
/// the keys (`lifecycle-starter.url`), read at use: the stack starts after the PEs.
fn lifecycle_url() -> String {
    let url = match std::env::var("LIFECYCLE_URL") {
        Ok(v) if !v.is_empty() => v,
        _ => read_key("lifecycle-starter.url"),
    };
    url.trim_end_matches('/').to_owned()
}

fn frame_key(fingerprint: &str, machine: &str, sequence: &str, step: i64, reason: &str) -> String {
    crate::kline::sha256_hex(
        format!("re-frame-key/1\n{fingerprint}\n{machine}\n{sequence}\n{step}\n{reason}\n")
            .as_bytes(),
    )
}

async fn send(method: axum::http::Method, url: &str, body: Option<&Value>, key: &str) -> Value {
    let headers: Vec<(&str, String)> = if key.is_empty() {
        vec![]
    } else {
        vec![("Authorization", format!("Bearer {key}"))]
    };
    match client::request(method, url, &headers, body.map(Value::to_string)).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

async fn lifecycle(path: &str, body: Value, key: &str) -> Value {
    send(
        axum::http::Method::POST,
        &format!("{}{path}", lifecycle_url()),
        Some(&body),
        key,
    )
    .await
}

/// The RE's instance UUID: the K-lines' instance, which a sole-use key is bound to.
async fn re_instance() -> String {
    let (known, re_url) = with(|s| (s.re_instance.clone(), s.re_url.clone()));
    if !known.is_empty() {
        return known;
    }
    let clock = send(
        axum::http::Method::GET,
        &format!("{re_url}/api/engine/clock"),
        None,
        "",
    )
    .await;
    let id = clock["instance"].as_str().unwrap_or_default().to_owned();
    with(|s| s.re_instance = id.clone());
    id
}

/// The RE the starter asks for its instance and its machines' ids.
pub(crate) fn set_re_url(re_url: &str) {
    with(|s| s.re_url = re_url.trim_end_matches('/').to_owned());
}

/// Validates and applies a `frameStarter` / `frameOracle` change (PATCH
/// /api/config and `PE_FRAME_STARTER`); a refusal changes nothing.
pub(crate) async fn set(starter: &Value, oracle: &Value) -> Result<(), EngineError> {
    let (current_role, current_oracle) = with(|s| (s.role.clone(), s.oracle.clone()));
    let role = match starter {
        Value::Null => current_role,
        Value::String(r) => r.clone(),
        _ => return Err(EngineError::bad_request("frameStarter requires a string")),
    };
    let oracle_id = match oracle.as_str() {
        Some(o) => o.to_owned(),
        None if role == "delegate" => current_oracle,
        None => String::new(),
    };
    let conflict = |message: &str| EngineError {
        status: StatusCode::CONFLICT,
        message: message.to_owned(),
    };
    if !["off", "self", "oracle", "delegate"].contains(&role.as_str()) {
        return Err(EngineError::bad_request(
            "frameStarter must be off, self, oracle or delegate",
        ));
    }
    if matches!(std::env::var("PE_SANDBOX").as_deref(), Ok("1") | Ok("true")) && role != "off" {
        return Err(conflict("a sandbox replica starts no frames"));
    }
    if role == "delegate" && oracle_id.is_empty() {
        return Err(conflict("a delegate needs frameOracle"));
    }
    if role == "oracle" && read_key("lifecycle-starter-shared.token").is_empty() {
        return Err(conflict("frameStarter oracle requires its key"));
    }
    if role == "self" {
        let id = re_instance().await;
        if id.is_empty() || read_key(&format!("lifecycle-starter-{id}.token")).is_empty() {
            return Err(conflict("frameStarter self requires its key"));
        }
    }
    with(|s| {
        s.oracle = if role == "delegate" {
            oracle_id
        } else {
            String::new()
        };
        if role != "off" && s.sender.is_none() {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
            s.sender = Some(tx);
            tokio::spawn(async move {
                while let Some(step) = rx.recv().await {
                    run_step(step).await;
                    with(|s| s.queued = s.queued.saturating_sub(1));
                }
            });
        }
        s.role = role;
    });
    Ok(())
}

/// A `frameSelect` value, an array of `{machine, sequence?}`; `None` when malformed.
fn parse_select(v: &Value) -> Option<Vec<(String, Option<String>)>> {
    v.as_array()?
        .iter()
        .map(|e| {
            let machine = e
                .get("machine")?
                .as_str()
                .filter(|m| !m.is_empty())?
                .to_owned();
            let sequence = match e.get("sequence") {
                None | Some(Value::Null) => None,
                Some(Value::String(q)) => Some(q.clone()),
                Some(_) => return None,
            };
            Some((machine, sequence))
        })
        .collect()
}

/// Applies a `frameSelect` value (PATCH /api/config, `PE_FRAME_SELECT`).
pub(crate) fn set_select(v: &Value) -> Result<(), EngineError> {
    let parsed = parse_select(v).ok_or_else(|| {
        EngineError::bad_request("frameSelect requires an array of {machine, sequence?}")
    })?;
    with(|s| s.selection = parsed);
    Ok(())
}

fn select_json(s: &State) -> Value {
    Value::Array(
        s.selection
            .iter()
            .map(|(m, q)| match q {
                Some(q) => json!({ "machine": m, "sequence": q }),
                None => json!({ "machine": m }),
            })
            .collect(),
    )
}

/// `frameSelect`, the selection in force.
pub(crate) fn selection() -> Value {
    with(|s| select_json(s))
}

fn selected(machine: &str, sequence: &str) -> bool {
    with(|s| {
        s.selection
            .iter()
            .any(|(m, q)| m == machine && q.as_deref().is_none_or(|q| q == sequence))
    })
}

/// `frameStarter` and `frameOracle`, the values in force.
pub(crate) fn config() -> (String, Value) {
    with(|s| {
        let oracle = if s.oracle.is_empty() {
            Value::Null
        } else {
            json!(s.oracle)
        };
        (s.role.clone(), oracle)
    })
}

/// The step's K-line facts, queued for the starter (#972), with the role, the
/// oracle and which opened K-lines are selected taken now: a K-line's frame is
/// decided at its open, however late the queue reaches it. Off with nothing
/// open, nothing is queued; open frames are followed to their close after a
/// switch-off.
pub(crate) fn enqueue(step: &Value) {
    with(|s| {
        // Queued steps may still open frames, so a step is skipped only when
        // nothing is open and nothing is queued.
        if s.role == "off" && s.kline_frames.is_empty() && s.delegated.is_empty() && s.queued == 0 {
            return;
        }
        let chosen: Vec<Value> = if s.role == "off" {
            vec![]
        } else {
            step["klines"]["opened"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|o| {
                    let m = o["focal"]["machine"].as_str().unwrap_or_default();
                    let q = o["focal"]["sequence"].as_str().unwrap_or_default();
                    s.selection
                        .iter()
                        .any(|(sm, sq)| sm == m && sq.as_deref().is_none_or(|sq| sq == q))
                })
                .map(|o| o["id"].clone())
                .collect()
        };
        if let Some(tx) = &s.sender
            && tx
                .send(json!({
                    "stepNumber": step["stepNumber"], "corpus": step["corpus"],
                    "klines": step["klines"], "mergeBatch": step["mergeBatch"],
                    "role": s.role, "oracle": s.oracle, "selected": chosen,
                }))
                .is_ok()
        {
            s.queued += 1;
        }
    });
}

/// A lifecycle refusal of a firing, resume or close: counted and logged.
fn refused(what: &str, fid: &str, answer: &Value) {
    let text = answer.to_string();
    eprintln!(
        "frame starter: {what} {fid} refused: {}",
        &text[..text.len().min(300)]
    );
    count("errors");
}

async fn machine_id(name: &str) -> String {
    let (known, re_url) = with(|s| (s.machine_ids.get(name).cloned(), s.re_url.clone()));
    if let Some(id) = known {
        return id;
    }
    let prepared = send(
        axum::http::Method::GET,
        &format!("{re_url}/api/machines/{}/prepared", path_segment(name)),
        None,
        "",
    )
    .await;
    let id = prepared["id"].as_str().unwrap_or_default().to_owned();
    if !id.is_empty() {
        with(|s| s.machine_ids.insert(name.to_owned(), id.clone()));
    }
    id
}

async fn run_step(step: Value) {
    let role = step["role"].as_str().unwrap_or("off").to_owned();
    let oracle_id = step["oracle"].as_str().unwrap_or_default().to_owned();
    let chosen: std::collections::BTreeSet<&str> = step["selected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let klines = &step["klines"];
    if !klines.is_object() {
        return;
    }
    let instance = re_instance().await;
    let fingerprint = step["corpus"]["fingerprint"].as_str().unwrap_or_default();
    let key = match role.as_str() {
        "oracle" => read_key("lifecycle-starter-shared.token"),
        "self" => read_key(&format!("lifecycle-starter-{instance}.token")),
        _ => String::new(),
    };
    let n = step["stepNumber"].as_i64().unwrap_or(0);
    // New frames: only K-lines selected at their open, and only while on.
    for o in klines["opened"].as_array().into_iter().flatten() {
        let id = o["id"].as_str().unwrap_or_default().to_owned();
        if role == "off" || !chosen.contains(id.as_str()) {
            continue;
        }
        let machine = o["focal"]["machine"].as_str().unwrap_or_default();
        let sequence = o["focal"]["sequence"].as_str().unwrap_or_default();
        let reason = o["open"]["reason"].as_str().unwrap_or("departure");
        let fk = frame_key(
            fingerprint,
            machine,
            sequence,
            o["open"]["step"].as_i64().unwrap_or(0),
            reason,
        );
        if role == "delegate" {
            with(|s| s.delegated.insert(id.clone()));
            delegate("opened", &fk, &id, n, &oracle_id, Some((machine, sequence))).await;
            continue;
        }
        let kline = json!({
            "id": id, "instance": instance,
            "focal": { "machine": machine, "machineId": machine_id(machine).await, "sequence": sequence },
            "open": o["open"], "chain": o["chain"], "continues": o["continues"], "fedBy": o["fedBy"],
        });
        let f = lifecycle(
            "/klines/frames",
            json!({ "key": fk, "kline": kline, "corpus": step["corpus"] }),
            &key,
        )
        .await;
        with(|s| match f["frameId"].as_str() {
            Some(fid) => {
                s.kline_frames.insert(id.clone(), fid.to_owned());
                s.frame_keys.insert(fid.to_owned(), key.clone());
                if role == "oracle" {
                    s.key_frames.insert(fk.clone(), fid.to_owned());
                }
                *s.counts.entry("started").or_default() += 1;
                s.last
                    .push_back(json!({ "kline": id, "key": fk, "frameId": fid, "step": n }));
                while s.last.len() > 64 {
                    s.last.pop_front();
                }
            }
            None => *s.counts.entry("errors").or_default() += 1,
        });
    }
    if role == "oracle" {
        settle_pending().await;
    }
    // A governed firing of a K-line this PE follows: recorded, and k0 resumed
    // at the frame's first, with the key that opened it.
    for op in step["mergeBatch"].as_array().into_iter().flatten() {
        if !op["governance"].is_object() {
            continue;
        }
        for kid in op["klines"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let (delegated, framed) = with(|s| {
                let framed = s.kline_frames.get(kid).map(|fid| {
                    let fkey = s.frame_keys.get(fid).cloned().unwrap_or_default();
                    (fid.clone(), fkey)
                });
                (s.delegated.contains(kid), framed)
            });
            if delegated {
                if role == "delegate" {
                    delegate("firing", "", kid, n, &oracle_id, None).await;
                }
                continue;
            }
            let Some((fid, fkey)) = framed else {
                continue;
            };
            let fired = lifecycle(
                &format!("/klines/frames/{fid}/firings"),
                json!({ "step": n, "op": op }),
                &fkey,
            )
            .await;
            if !fired["revision"].is_string() {
                refused("firing", &fid, &fired);
                continue;
            }
            // k0 is resumed once, at the frame's first firing; later firings are recorded only.
            if fired["frame"]["firings"].as_i64() != Some(1) {
                continue;
            }
            let resumed = lifecycle(
                &format!("/frames/{fid}/continuations/k0/resume"),
                json!({ "generation": 1 }),
                &fkey,
            )
            .await;
            if resumed["outcome"].is_string() {
                count("resumed");
            } else {
                refused("resume", &fid, &resumed);
            }
        }
    }
    // A close of a K-line this PE follows, whatever the role is now.
    for c in klines["closed"].as_array().into_iter().flatten() {
        let id = c["id"].as_str().unwrap_or_default();
        let followed = with(|s| {
            if s.delegated.remove(id) {
                return None;
            }
            let fid = s.kline_frames.remove(id)?;
            let fkey = s.frame_keys.remove(&fid).unwrap_or_default();
            Some((fid, fkey))
        });
        let Some((fid, fkey)) = followed else {
            continue;
        };
        let body = json!({
            "outcome": c["outcome"], "reason": c["reason"], "step": c["close"]["step"],
            "difference": c["difference"], "subsumedBy": c["subsumedBy"],
        });
        let answer = lifecycle(&format!("/klines/frames/{fid}/close"), body, &fkey).await;
        if answer["outcome"].is_string() {
            count("closed");
        } else {
            refused("close", &fid, &answer);
        }
    }
}

/// A delegate's request to its oracle's PE, resolved through the instance
/// registry. Undeliverable: counted, and nothing is started.
async fn delegate(
    event: &str,
    fk: &str,
    kline: &str,
    step: i64,
    oracle_id: &str,
    focal: Option<(&str, &str)>,
) {
    let registry = match std::env::var("RE_REGISTRY_URL") {
        Ok(url) if !url.is_empty() => send(axum::http::Method::GET, &url, None, "").await,
        _ => Value::Null,
    };
    let pe_url = registry["instances"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["id"].as_str() == Some(oracle_id))
        .and_then(|i| i["pe_url"].as_str())
        .map(|u| u.trim_end_matches('/').to_owned());
    if let Some(url) = pe_url {
        let (machine, sequence) =
            focal.map_or((Value::Null, Value::Null), |(m, q)| (json!(m), json!(q)));
        let body = json!({ "key": fk, "kline": kline, "instance": re_instance().await, "step": step, "event": event,
                           "machine": machine, "sequence": sequence });
        let answer = send(
            axum::http::Method::POST,
            &format!("{url}/api/frames/requests"),
            Some(&body),
            "",
        )
        .await;
        if answer["success"] == json!(true) {
            return;
        }
    }
    count("undelivered");
}

async fn record_concurrence(fid: &str, request: &Value) -> Value {
    let r = lifecycle(
        &format!("/frames/{fid}/concurrences"),
        json!({ "instance": request["instance"], "kline": request["kline"], "key": request["key"] }),
        &read_key("lifecycle-starter-shared.token"),
    )
    .await;
    let verdict = r["verdict"].as_str().unwrap_or("pending").to_owned();
    match verdict.as_str() {
        "concurrence" => count("concurrences"),
        "divergence" => count("divergences"),
        _ => {}
    }
    json!({ "success": true, "frame": fid, "verdict": verdict })
}

/// Pending delegate requests whose key the oracle has now opened.
async fn settle_pending() {
    let ready: Vec<(String, Value)> = with(|s| {
        let (now, keep): (Vec<Value>, Vec<Value>) =
            std::mem::take(&mut s.pending).into_iter().partition(|p| {
                s.key_frames
                    .contains_key(p["key"].as_str().unwrap_or_default())
            });
        s.pending = keep;
        now.into_iter()
            .map(|p| {
                (
                    s.key_frames[p["key"].as_str().unwrap_or_default()].clone(),
                    p,
                )
            })
            .collect()
    });
    for (fid, p) in ready {
        record_concurrence(&fid, &p).await;
    }
}

/// `POST /api/frames/requests`, served by an oracle.
pub(crate) async fn requests(body: Bytes) -> (StatusCode, Json<Value>) {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let pending = json!({ "success": true, "frame": null, "verdict": "pending" });
    // A K-line outside this oracle's own selection is untracked here, answered
    // at once and never held as pending.
    if let Some(machine) = body["machine"].as_str()
        && body["event"].as_str() == Some("opened")
        && with(|s| s.role == "oracle")
        && !selected(machine, body["sequence"].as_str().unwrap_or_default())
    {
        return (
            StatusCode::OK,
            Json(json!({ "success": true, "frame": null, "verdict": "untracked" })),
        );
    }
    let found = with(|s| {
        if s.role != "oracle" {
            return Err((
                StatusCode::CONFLICT,
                json!({ "error": "this PE is not an oracle" }),
            ));
        }
        if body["event"].as_str() != Some("opened") {
            return Err((StatusCode::OK, pending.clone()));
        }
        match s.key_frames.get(body["key"].as_str().unwrap_or_default()) {
            Some(fid) => Ok(fid.clone()),
            None => {
                s.pending.push(body.clone());
                Err((StatusCode::OK, pending.clone()))
            }
        }
    });
    match found {
        Ok(fid) => (StatusCode::OK, Json(record_concurrence(&fid, &body).await)),
        Err((status, answer)) => (status, Json(answer)),
    }
}

/// `GET /api/frames/started`.
pub(crate) async fn started() -> Json<Value> {
    Json(with(|s| {
        let mut out = json!({
            "role": s.role,
            "oracle": if s.oracle.is_empty() { Value::Null } else { json!(s.oracle) },
            "pending": s.pending.len(),
            "select": select_json(s),
            "queued": s.queued,
            "open": s.kline_frames.len(),
            "last": s.last.iter().cloned().collect::<Vec<_>>(),
        });
        for name in COUNTS {
            out[name] = json!(s.counts.get(name).copied().unwrap_or(0));
        }
        out
    }))
}
