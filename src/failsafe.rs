//! Domain fail-safe vector (`s_safe`, GOV-R25; SURFACE_SPEC.md
//! `GET|PUT /api/engine/failsafe`, `POST /api/engine/failsafe/activate|release`).
//!
//! When active, configured `failSafeVector` cells override normal machine
//! outputs into both the live space and `OSRE(n)` after L2 arbitration.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub(crate) struct FailSafeState {
    pub(crate) vector: BTreeMap<usize, f64>,
    pub(crate) trigger_cells: Vec<usize>,
    pub(crate) active: bool,
    pub(crate) reason: Option<String>,
    pub(crate) activated_at_step: Option<u64>,
}

impl FailSafeState {
    pub(crate) fn configured(&self) -> bool {
        !self.vector.is_empty()
    }

    pub(crate) fn max_cell(&self) -> usize {
        self.vector.keys().next_back().map_or(0, |k| *k + 1)
    }

    pub(crate) fn reset_active(&mut self) {
        self.active = false;
        self.reason = None;
        self.activated_at_step = None;
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut vec_obj = serde_json::Map::new();
        for (cell, val) in &self.vector {
            vec_obj.insert(cell.to_string(), json!(*val));
        }
        let configured = self.configured();
        json!({
            "configured": configured,
            "active": self.active,
            "reason": if self.active { self.reason.as_ref().map(|s| json!(s)).unwrap_or(Value::Null) } else { Value::Null },
            "triggerCells": self.trigger_cells,
            "failSafeVector": Value::Object(vec_obj),
            "activatedAtStep": if self.active { self.activated_at_step.map(|s| json!(s)).unwrap_or(Value::Null) } else { Value::Null },
            "engineFailSafeVectorAsserted": self.active && configured,
        })
    }

    /// Post-L2 arbitration, pre-OSRE capture hook (step phase 4).
    pub(crate) fn apply_on_commit(
        &mut self,
        step_number: u64,
        space: &mut Vec<f64>,
        osre_cells: Vec<(usize, f64)>,
    ) -> Vec<(usize, f64)> {
        if !self.configured() {
            return osre_cells;
        }
        let mut osre_map: BTreeMap<usize, f64> = osre_cells.into_iter().collect();
        if !self.active && !self.trigger_cells.is_empty() {
            for &tc in &self.trigger_cells {
                if osre_map.get(&tc).copied().unwrap_or(0.0) > 0.0 {
                    self.active = true;
                    self.reason = Some(format!("trigger-cell:{tc}"));
                    self.activated_at_step = Some(step_number);
                    break;
                }
            }
        }
        if !self.active {
            return osre_map.into_iter().filter(|(_, v)| *v != 0.0).collect();
        }
        let need = self.max_cell();
        if need > space.len() {
            space.resize(need, 0.0);
        }
        for (&cell, &val) in &self.vector {
            space[cell] = val;
            if val != 0.0 {
                osre_map.insert(cell, val);
            } else {
                osre_map.remove(&cell);
            }
        }
        osre_map.into_iter().filter(|(_, v)| *v != 0.0).collect()
    }
}

fn parse_non_neg_cell_key(key: &str) -> Result<usize, EngineError> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EngineError::bad_request(format!(
            "invalid cell index {key:?}"
        )));
    }
    key.parse::<usize>()
        .map_err(|_| EngineError::bad_request(format!("invalid cell index {key:?}")))
}

pub(crate) async fn get_failsafe(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.steps.failsafe.to_json()))
}

pub(crate) async fn put_failsafe(
    State(engine): State<SharedEngine>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(body) = body.map_err(json_rejection)?;
    let obj = body
        .as_object()
        .ok_or_else(|| error_response(EngineError::bad_request("JSON object required")))?;
    let raw_vec = obj
        .get("failSafeVector")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            error_response(EngineError::bad_request(
                "failSafeVector object is required",
            ))
        })?;
    let mut parsed_vec = BTreeMap::new();
    for (k, v) in raw_vec {
        let cell = parse_non_neg_cell_key(k).map_err(error_response)?;
        let num = v.as_f64().filter(|n| n.is_finite()).ok_or_else(|| {
            error_response(EngineError::bad_request(format!(
                "failSafeVector[{k:?}] must be a finite number"
            )))
        })?;
        parsed_vec.insert(cell, num);
    }
    let mut trigger_set = BTreeSet::new();
    if let Some(raw_triggers) = obj.get("triggerCells")
        && !raw_triggers.is_null()
    {
        let arr = raw_triggers.as_array().ok_or_else(|| {
            error_response(EngineError::bad_request(
                "triggerCells must be an array of non-negative integers",
            ))
        })?;
        for item in arr {
            let n = item.as_u64().ok_or_else(|| {
                error_response(EngineError::bad_request(
                    "triggerCells entries must be non-negative integers",
                ))
            })?;
            trigger_set.insert(n as usize);
        }
    }
    let triggers: Vec<usize> = trigger_set.into_iter().collect();

    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state.steps.failsafe.vector = parsed_vec;
    state.steps.failsafe.trigger_cells = triggers;
    if !state.steps.failsafe.configured() {
        state.steps.failsafe.reset_active();
    } else {
        let need = state.steps.failsafe.max_cell();
        if need > state.steps.space.len() {
            state.steps.space.resize(need, 0.0);
        }
    }
    Ok(Json(state.steps.failsafe.to_json()))
}

pub(crate) async fn activate_failsafe(
    State(engine): State<SharedEngine>,
    body: Bytes,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let reason = if body.is_empty() {
        "manual".to_owned()
    } else {
        let parsed: Value = serde_json::from_slice(&body).map_err(|e| {
            error_response(EngineError::bad_request(format!("invalid JSON body: {e}")))
        })?;
        parsed
            .get("reason")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual")
            .to_owned()
    };
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    if !state.steps.failsafe.configured() {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "failSafeVector is not configured" })),
        ));
    }
    let step_num = state.steps.next_step_number();
    state.steps.failsafe.active = true;
    state.steps.failsafe.reason = Some(reason);
    state.steps.failsafe.activated_at_step = Some(step_num);
    let need = state.steps.failsafe.max_cell();
    if need > state.steps.space.len() {
        state.steps.space.resize(need, 0.0);
    }
    let entries: Vec<(usize, f64)> = state
        .steps
        .failsafe
        .vector
        .iter()
        .map(|(&c, &v)| (c, v))
        .collect();
    for (c, v) in entries {
        state.steps.space[c] = v;
    }
    Ok(Json(state.steps.failsafe.to_json()))
}

pub(crate) async fn release_failsafe(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state.steps.failsafe.reset_active();
    Ok(Json(state.steps.failsafe.to_json()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn json_reply(
        app: &axum::Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        let req_body = if let Some(b) = body {
            builder = builder.header("content-type", "application/json");
            Body::from(b.to_string())
        } else {
            Body::empty()
        };
        let resp = app
            .clone()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn failsafe_vector_gov_r25_lifecycle() {
        let engine = Engine::new(32);
        let app = app(engine);

        // 1. Default state: unconfigured, inactive.
        let (st, got) = json_reply(&app, "GET", "/api/engine/failsafe", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got["configured"], json!(false));
        assert_eq!(got["active"], json!(false));
        assert_eq!(got["engineFailSafeVectorAsserted"], json!(false));
        assert!(got["reason"].is_null());
        assert!(got["activatedAtStep"].is_null());

        // 2. Activating unconfigured returns 409.
        let (st, _) = json_reply(&app, "POST", "/api/engine/failsafe/activate", None).await;
        assert_eq!(st, StatusCode::CONFLICT);

        // 3. Invalid PUT returns 400.
        let (st, _) = json_reply(
            &app,
            "PUT",
            "/api/engine/failsafe",
            Some(json!({"failSafeVector": {"bad": 1.0}})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 4. Load a machine that outputs [1.0, 1.0] at cells 10..12 when input [1.0] matches at cell 0.
        let machine = json!({
            "version": "1.0.0",
            "machine": {
                "id": "fs-test-machine",
                "name": "FailSafeTestMachine",
                "arbiterRule": "PASSTHROUGH",
                "matchAlgorithm": "equals",
                "outputMergeTransformation": "or",
                "perceptualMapping": {
                    "input": { "offset": 0, "length": 1 },
                    "output": { "offset": 10, "length": 2 }
                },
                "sequences": [{
                    "id": "seq-1",
                    "name": "Trigger",
                    "schemaVersion": "1.0",
                    "events": [{
                        "id": "ev-1",
                        "isInitial": true,
                        "elements": [{ "value": 1.0, "comparatorType": "equals" }],
                        "nextEventIds": [],
                        "outputEvents": [{
                            "id": "out-1",
                            "vector": [1.0, 1.0]
                        }]
                    }]
                }]
            }
        });
        let (st, _) = json_reply(&app, "POST", "/api/machines", Some(machine)).await;
        assert!(st == StatusCode::OK || st == StatusCode::CREATED);

        // 5. Configure s_safe triggered by cell 10: sets cell 11 = 0.0 (override) and cell 20 = 1.0 (safe hold).
        let (st, cfg) = json_reply(
            &app,
            "PUT",
            "/api/engine/failsafe",
            Some(json!({
                "triggerCells": [10, 10],
                "failSafeVector": { "11": 0.0, "20": 1.0 }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cfg["configured"], json!(true));
        assert_eq!(cfg["active"], json!(false));
        assert_eq!(cfg["triggerCells"], json!([10]));

        // 6. Step triggers cell 10 -> auto-activates s_safe -> OSRE has cell 10=1, cell 20=1, NOT cell 11!
        let mut inp = vec![0.0; 32];
        inp[0] = 1.0;
        let (st, _) = json_reply(&app, "POST", "/api/perceive", Some(json!({"vector": inp}))).await;
        assert_eq!(st, StatusCode::OK);

        let (st, got) = json_reply(&app, "GET", "/api/engine/failsafe", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got["active"], json!(true));
        assert_eq!(got["reason"], json!("trigger-cell:10"));
        assert_eq!(got["activatedAtStep"], json!(0));
        assert_eq!(got["engineFailSafeVectorAsserted"], json!(true));

        let (st, pair) = json_reply(&app, "GET", "/api/engine/steps/0/pair", None).await;
        assert_eq!(st, StatusCode::OK);
        let non_zero = pair["osre"]["nonZero"].as_array().unwrap();
        let mut map = BTreeMap::new();
        for item in non_zero {
            map.insert(
                item["index"].as_u64().unwrap(),
                item["value"].as_f64().unwrap(),
            );
        }
        assert_eq!(map.get(&10), Some(&1.0));
        assert_eq!(map.get(&11), None);
        assert_eq!(map.get(&20), Some(&1.0));

        // 7. Release deactivates while preserving configuration.
        let (st, rel) = json_reply(&app, "POST", "/api/engine/failsafe/release", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rel["configured"], json!(true));
        assert_eq!(rel["active"], json!(false));
        assert!(rel["reason"].is_null());

        // 8. Manual activation with custom reason, then engine reset deactivates while preserving config.
        let (st, act) = json_reply(
            &app,
            "POST",
            "/api/engine/failsafe/activate",
            Some(json!({"reason": "operator-emergency-stop"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(act["active"], json!(true));
        assert_eq!(act["reason"], json!("operator-emergency-stop"));

        let (st, _) = json_reply(&app, "POST", "/api/engine/reset", None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, after_reset) = json_reply(&app, "GET", "/api/engine/failsafe", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(after_reset["configured"], json!(true));
        assert_eq!(after_reset["active"], json!(false));
    }
}
