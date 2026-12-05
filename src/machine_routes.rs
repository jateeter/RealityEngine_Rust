//! The machine family (#13, slice 2): `PUT` / `PATCH /api/machines/:id`, the
//! universal-space and what-if drives, `json/import`, and checkpoints.
//!
//! C++'s routes in `reality_engine_server.cpp` are the concrete form this
//! follows.
//!
//! - `PUT` replaces the machine at `:id` with the body, keeping the id; `PATCH`
//!   merges `name`, `description` and `metadata` into the declaration and
//!   reloads it. Both answer `{success, machine}` in full form, and both reload
//!   the machine from its declaration, so its Reality Events start over.
//! - `process-universal` slices a universal input space at the machine's input
//!   region and drives the machine, as `/process` does; `process-universal/all`
//!   drives every mapped machine. The what-if routes drive an uninhibited copy
//!   and persist nothing.
//! - `json/import` ingests a definition under a minted id.
//! - A checkpoint is a copy of the machine as it is running; restoring it
//!   replaces the resident machine with that copy.

use super::*;
use std::collections::BTreeSet;

/// A machine as it was running when the checkpoint was taken.
#[derive(Clone)]
pub(crate) struct Checkpoint {
    label: String,
    timestamp: u128,
    machine: Machine,
}

fn not_found() -> EngineError {
    EngineError::not_found("Machine not found")
}

fn body_of(bytes: &Bytes) -> Result<Value, EngineError> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes)
        .map_err(|error| EngineError::bad_request(format!("invalid JSON body: {error}")))
}

/// The numbers of `value`, a non-number read as 0 (C++ `json::to_numbers`).
pub(crate) fn numbers(value: &Value) -> Vec<f64> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_f64().unwrap_or(0.0))
        .collect()
}

impl Machine {
    /// The machine's input region, `None` without a perceptual mapping.
    pub(crate) fn input_region(&self) -> Option<(usize, usize)> {
        let input = self
            .raw
            .get("perceptualMapping")
            .filter(|m| m.is_object())?
            .get("input");
        Some((
            integer(input.and_then(|r| r.get("offset")), 0),
            integer(input.and_then(|r| r.get("length")), 0),
        ))
    }

    /// Its slice of a universal input space; cells past the space read 0.
    fn resolve(&self, universal: &[f64]) -> Result<Vec<f64>, EngineError> {
        let (offset, length) = self
            .input_region()
            .ok_or_else(|| EngineError::bad_request("Machine has no perceptual mapping"))?;
        Ok((offset..offset + length)
            .map(|i| universal.get(i).copied().unwrap_or(0.0))
            .collect())
    }

    /// What `input` would do, asked of an uninhibited copy: nothing persists.
    fn whatif(&self, input: &[f64]) -> Value {
        let mut copy = self.clone();
        copy.transitions_inhibited = false;
        let mut result = copy.respond(input, None);
        if let Some(object) = result.as_object_mut() {
            object.remove("machineId");
        }
        result
    }
}

impl Engine {
    fn resident(&self, id: &str) -> Result<&Machine, EngineError> {
        self.machines.get(id).ok_or_else(not_found)
    }

    /// Replaces the machine at `id` with `machine`, keeping its control state.
    fn readmit(&mut self, id: &str, mut machine: Machine) -> Value {
        machine.id = id.to_owned();
        if let Some(previous) = self.machines.remove(id) {
            machine.transitions_inhibited = previous.transitions_inhibited;
            // A replaced corpus machine keeps its file: the id names the same
            // machine (SURFACE_SPEC.md, "Cloneable machines").
            machine.source_file = previous.source_file;
        }
        self.admit(machine);
        self.machines[id].to_json(true)
    }

    /// A clone changes only through recycle (SURFACE_SPEC.md, "POST
    /// /api/engine/clone/machine/:machineId").
    fn refuse_clone(&self, id: &str) -> Result<(), EngineError> {
        if self.clone_space.is_clone(id) {
            return Err(EngineError {
                status: StatusCode::CONFLICT,
                message: "a clone changes only through POST /api/engine/recycle/machine/:cloneId"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn replace_machine(&mut self, id: &str, body: Value) -> Result<Value, EngineError> {
        self.refuse_clone(id)?;
        let machine = Machine::from_json(body)?;
        Ok(json!({ "success": true, "machine": self.readmit(id, machine) }))
    }

    fn patch_machine(&mut self, id: &str, body: &Value) -> Result<Value, EngineError> {
        self.resident(id)?;
        self.refuse_clone(id)?;
        let mut declaration = self.resident(id)?.raw.clone();
        for key in ["name", "description"] {
            if let Some(text) = body[key].as_str() {
                declaration[key] = json!(text);
            }
        }
        if let Some(changes) = body["metadata"].as_object() {
            if !declaration["metadata"].is_object() {
                declaration["metadata"] = json!({});
            }
            for (key, value) in changes {
                declaration["metadata"][key] = value.clone();
            }
        }
        let machine = Machine::from_json(declaration)?;
        Ok(json!({ "success": true, "machine": self.readmit(id, machine) }))
    }

    fn import_machine(&mut self, body: Value) -> Result<Value, EngineError> {
        let mut machine = Machine::from_json(body)?;
        machine.id = new_machine_id();
        let id = machine.id.clone();
        self.admit(machine);
        Ok(json!({ "success": true, "machine": self.machines[&id].to_json(true) }))
    }

    fn process_universal_all(&mut self, universal: &[f64]) -> Result<Value, EngineError> {
        let mut results = serde_json::Map::new();
        let mapped: Vec<String> = self
            .machines
            .values()
            .filter(|m| m.input_region().is_some())
            .map(|m| m.id.clone())
            .collect();
        for id in mapped {
            let input = self.machines[&id].resolve(universal)?;
            results.insert(id.clone(), self.process_machine(&id, &input)?);
        }
        Ok(json!({ "results": results }))
    }

    fn checkpoint(&mut self, id: &str, label: &str) -> Result<Value, EngineError> {
        let machine = self.resident(id)?.clone();
        let checkpoint_id = format!(
            "checkpoint-{}",
            new_machine_id().trim_start_matches("machine-")
        );
        self.checkpoints.entry(id.to_owned()).or_default().insert(
            checkpoint_id.clone(),
            Checkpoint {
                label: label.to_owned(),
                timestamp: now_ms(),
                machine,
            },
        );
        Ok(json!({ "success": true, "checkpointId": checkpoint_id }))
    }

    fn restore(&mut self, id: &str, checkpoint: &str) -> Result<Value, EngineError> {
        let machine = self
            .checkpoints
            .get(id)
            .and_then(|by_id| by_id.get(checkpoint))
            .map(|cp| cp.machine.clone())
            .ok_or_else(|| EngineError::not_found("Checkpoint not found"))?;
        self.machines.remove(id);
        self.admit(machine);
        Ok(json!({ "success": true }))
    }
}

type Answer = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn write<T>(
    engine: &SharedEngine,
    f: impl FnOnce(&mut Engine) -> Result<T, EngineError>,
) -> Result<T, (StatusCode, Json<Value>)> {
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    f(&mut state).map_err(error_response)
}

// ── Re-deployment (SURFACE_SPEC "Re-deployment", RealityEngine_CI#972) ──────

fn refusal(status: StatusCode, message: impl Into<String>) -> EngineError {
    EngineError {
        status,
        message: message.into(),
    }
}

/// The machine's line hash in sha256/resident-declared-v1.
fn declared_digest(machine: &Machine) -> String {
    let declared = if machine.declared.is_object() {
        machine.declared.clone()
    } else {
        json!({ "name": machine.name })
    };
    crate::kline::sha256_hex(crate::kline::jcs(&declared).as_bytes())
}

/// The forms of a machine's sequences, by id, in JCS.
fn sequence_forms(machine: &Machine) -> BTreeMap<String, String> {
    machine.declared["sequences"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            (
                s["id"].as_str().unwrap_or_default().to_owned(),
                crate::kline::jcs(s),
            )
        })
        .collect()
}

impl Engine {
    /// A route's :id is a machine id or its corpus name.
    fn resolve_machine(&self, key: &str) -> Option<String> {
        if self.machines.contains_key(key) {
            return Some(key.to_owned());
        }
        self.machines
            .values()
            .find(|m| m.name == key)
            .map(|m| m.id.clone())
    }

    fn prepare(&mut self, key: &str, body: &Value) -> Result<Value, EngineError> {
        let id = self
            .resolve_machine(key)
            .ok_or_else(|| refusal(StatusCode::NOT_FOUND, "Machine not found"))?;
        let live = &self.machines[&id];
        if live.clone_of.is_some() {
            return Err(refusal(
                StatusCode::CONFLICT,
                "a clone changes only through POST /api/engine/recycle/machine/:cloneId",
            ));
        }
        if !body["form"].is_object() {
            return Err(EngineError::bad_request("body needs a form"));
        }
        let mut next = Machine::from_json(body["form"].clone())?;
        if next.name != live.name {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "a re-deployment keeps the machine's name",
            ));
        }
        if !next.raw["perceptualMapping"].is_object() {
            return Err(EngineError::bad_request(
                "a re-deployed machine needs a perceptualMapping",
            ));
        }
        next.id = id.clone();
        let (name, from, digest) = (
            live.name.clone(),
            declared_digest(live),
            declared_digest(&next),
        );
        // The same notification cell as the live machine: the name is unchanged.
        self.add_notification(&mut next);
        let held = self.prepared.entry(id).or_default();
        if !held.iter().any(|(d, _)| *d == digest) {
            held.push((digest.clone(), next));
        }
        Ok(json!({ "success": true, "machine": name, "from": from, "digest": digest }))
    }

    fn prepared_forms(&self, key: &str) -> Result<Value, EngineError> {
        let id = self
            .resolve_machine(key)
            .ok_or_else(|| refusal(StatusCode::NOT_FOUND, "Machine not found"))?;
        let live = &self.machines[&id];
        let cell = live
            .buses
            .get(&live.notification_bus)
            .map(|((offset, _), _)| json!(offset))
            .unwrap_or(Value::Null);
        let digests: Vec<&String> = self
            .prepared
            .get(&id)
            .into_iter()
            .flatten()
            .map(|(d, _)| d)
            .collect();
        Ok(
            json!({ "machine": live.name, "id": id, "notificationCell": cell, "live": declared_digest(live), "prepared": digests }),
        )
    }

    /// The swap, under the engine's write lock, so between two steps: each
    /// event takes its activity from the live machine by sequence and event id
    /// (new ones at rest), the changed CESs' K-lines close, and the machine is
    /// replaced in one assignment.
    fn swap(&mut self, key: &str, digest: &str) -> Result<Value, EngineError> {
        let id = self
            .resolve_machine(key)
            .ok_or_else(|| refusal(StatusCode::NOT_FOUND, "Machine not found"))?;
        if digest.is_empty() {
            return Err(EngineError::bad_request("body needs a digest"));
        }
        let held = self.prepared.entry(id.clone()).or_default();
        let Some(at) = held.iter().position(|(d, _)| d == digest) else {
            return Err(refusal(
                StatusCode::CONFLICT,
                format!("no prepared form {digest}"),
            ));
        };
        let (_, mut next) = held.remove(at);
        if held.is_empty() {
            self.prepared.remove(&id);
        }
        let live = &self.machines[&id];
        let (live_forms, next_forms) = (sequence_forms(live), sequence_forms(&next));
        let removed: BTreeSet<String> = live_forms
            .keys()
            .filter(|s| !next_forms.contains_key(*s))
            .cloned()
            .collect();
        let mut changed = removed.clone();
        for (sid, form) in &next_forms {
            if live_forms.get(sid).is_some_and(|f| f != form) {
                changed.insert(sid.clone());
            }
        }
        for (sid, sequence) in &mut next.sequences {
            let old = live.sequences.get(sid);
            for (eid, event) in &mut sequence.events {
                match old.and_then(|o| o.events.get(eid)) {
                    Some(o) => {
                        event.active = o.active;
                        event.was_just_matched = o.was_just_matched;
                        event.predecessor_chain = o.predecessor_chain.clone();
                    }
                    None => {
                        event.active = event.initial;
                        event.was_just_matched = false;
                        event.predecessor_chain.clear();
                    }
                }
            }
        }
        next.source_file = live.source_file.clone();
        next.transitions_inhibited = live.transitions_inhibited;
        let (name, from, to) = (
            live.name.clone(),
            declared_digest(live),
            declared_digest(&next),
        );
        if let Err(error) = self.klines.on_machine_redeployed(&name, &changed, &removed) {
            crate::kline_failed(&mut self.klines, &error);
        }
        self.admit(next); // the pointer swap: one insert under the write lock
        let swap = json!({ "machine": name, "from": from, "to": to });
        self.pending_redeployed.push(swap.clone());
        Ok(json!({ "success": true, "machine": name, "from": from, "to": to }))
    }
}

pub(crate) async fn prepare(
    State(engine): State<SharedEngine>,
    Path(key): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    write(&engine, |e| e.prepare(&key, &body)).map(Json)
}

pub(crate) async fn prepared(
    State(engine): State<SharedEngine>,
    Path(key): Path<String>,
) -> Answer {
    write(&engine, |e| e.prepared_forms(&key)).map(Json)
}

pub(crate) async fn swap(
    State(engine): State<SharedEngine>,
    Path(key): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let digest = body["digest"].as_str().unwrap_or_default().to_owned();
    write(&engine, |e| e.swap(&key, &digest)).map(Json)
}

pub(crate) async fn replace(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    write(&engine, |e| e.replace_machine(&id, body)).map(Json)
}

pub(crate) async fn patch(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    write(&engine, |e| e.patch_machine(&id, &body)).map(Json)
}

pub(crate) async fn process_universal(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let universal = numbers(&body["universalInputSpace"]);
    write(&engine, |e| {
        let input = e.resident(&id)?.resolve(&universal)?;
        e.process_machine(&id, &input)
    })
    .map(Json)
}

pub(crate) async fn process_universal_all(
    State(engine): State<SharedEngine>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let universal = numbers(&body["universalInputSpace"]);
    write(&engine, |e| e.process_universal_all(&universal)).map(Json)
}

pub(crate) async fn whatif(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let input = numbers(&body["inputEvent"]);
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    let machine = state.resident(&id).map_err(error_response)?;
    Ok(Json(machine.whatif(&input)))
}

pub(crate) async fn whatif_universal(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let universal = numbers(&body["universalInputSpace"]);
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    let machine = state.resident(&id).map_err(error_response)?;
    let input = machine.resolve(&universal).map_err(error_response)?;
    Ok(Json(machine.whatif(&input)))
}

pub(crate) async fn import(State(engine): State<SharedEngine>, body: Bytes) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    write(&engine, |e| e.import_machine(body)).map(Json)
}

/// A bare array, as C++ answers: `{id, label, timestamp}` in id order.
pub(crate) async fn checkpoints(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
) -> Answer {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    let list: Vec<Value> = state
        .checkpoints
        .get(&id)
        .into_iter()
        .flatten()
        .map(|(cp_id, cp)| json!({ "id": cp_id, "label": cp.label, "timestamp": cp.timestamp }))
        .collect();
    Ok(Json(json!(list)))
}

pub(crate) async fn checkpoint(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Bytes,
) -> Answer {
    let body = body_of(&body).map_err(error_response)?;
    let label = body["label"].as_str().unwrap_or("").to_owned();
    write(&engine, |e| e.checkpoint(&id, &label)).map(Json)
}

pub(crate) async fn restore(
    State(engine): State<SharedEngine>,
    Path((id, checkpoint)): Path<(String, String)>,
) -> Answer {
    write(&engine, |e| e.restore(&id, &checkpoint)).map(Json)
}

pub(crate) async fn delete_checkpoint(
    State(engine): State<SharedEngine>,
    Path((id, checkpoint)): Path<(String, String)>,
) -> Answer {
    write(&engine, |e| {
        let removed = e
            .checkpoints
            .get_mut(&id)
            .is_some_and(|by_id| by_id.remove(&checkpoint).is_some());
        Ok(json!({ "success": removed }))
    })
    .map(Json)
}
