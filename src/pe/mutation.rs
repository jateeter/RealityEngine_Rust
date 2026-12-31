//! The machines' `mutation` Sources (RealityEngine_CI SURFACE_SPEC
//! "Re-deployment", #972): `POST /api/machines/:id/mutation` hands the body to
//! the RE to prepare, unread, and the machine's Source announces it at the next
//! step: after the RE answers step k it asks for the swaps, drops the
//! machine's binding cache entry, and presents 1.0 once on the machine's
//! notification cell in ISRE(k+1). It never writes 0.0: the machine's clearer
//! ends the notice. As C++ `inject_mutations`.

use super::dispatch::path_segment;
use super::*;

#[derive(Clone, Default)]
pub(crate) struct MutationSource {
    id: String,
    machine_id: String,
    cell: i64,
    queue: Vec<String>,
    presenting: bool,
    swaps_refused: u64,
}

/// The status a refusal the RE answered names (the client reads bodies).
fn refusal_status(answer: &Value) -> StatusCode {
    let e = answer["error"].as_str().unwrap_or_default();
    if e == "Machine not found" {
        StatusCode::NOT_FOUND
    } else if e.starts_with("a clone") || e.starts_with("no prepared form") {
        StatusCode::CONFLICT
    } else if e.contains("not disjoint") || e.contains("keeps the machine's name") {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn source_id(name: &str) -> String {
    let hex = crate::kline::sha256_hex(name.as_bytes());
    format!("mutation-{}", &hex[..16])
}

pub(crate) async fn accept(
    State(pe): State<SharedPe>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let Ok(re_url) = pe.read().map(|s| s.re_url.clone()) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "lock" })),
        );
    };
    let seg = path_segment(&key);
    let named = match client::request(
        axum::http::Method::GET,
        &format!("{re_url}/api/machines/{seg}/prepared"),
        &[],
        None,
    )
    .await
    {
        Ok(b) => serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))),
    };
    let Some(name) = named["machine"].as_str().map(str::to_owned) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Machine not found" })),
        );
    };
    let Some(cell) = named["notificationCell"].as_i64() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "machine declares no notification cell" })),
        );
    };
    let form: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let answer = match client::request(
        axum::http::Method::POST,
        &format!("{re_url}/api/machines/{seg}/prepare"),
        &[],
        Some(form.to_string()),
    )
    .await
    {
        Ok(b) => serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))),
    };
    let Some(digest) = answer["digest"].as_str().map(str::to_owned) else {
        return (refusal_status(&answer), Json(answer));
    };
    let Ok(mut state) = pe.write() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "lock" })),
        );
    };
    let src = state.mutations.entry(name.clone()).or_default();
    src.id = source_id(&name);
    src.machine_id = named["id"].as_str().unwrap_or_default().to_owned();
    src.cell = cell;
    src.queue.push(digest.clone());
    let id = src.id.clone();
    (
        StatusCode::ACCEPTED,
        Json(json!({ "success": true, "machine": name, "digest": digest, "source": id })),
    )
}

/// Once per push, after the RE answered step k and before ISRE(k+1) is
/// presented.
pub(crate) async fn inject(pe: &SharedPe) {
    let (re_url, work) = {
        let Ok(mut state) = pe.write() else { return };
        let mut work = Vec::new();
        let presenting: Vec<String> = state
            .mutations
            .values()
            .filter(|m| m.presenting)
            .map(|m| m.id.clone())
            .collect();
        for id in presenting {
            state.remove_source(&id);
        }
        for (name, src) in &mut state.mutations {
            src.presenting = false;
            if !src.queue.is_empty() {
                work.push((name.clone(), std::mem::take(&mut src.queue)));
            }
        }
        (state.re_url.clone(), work)
    };
    for (name, queue) in work {
        let mut swapped = false;
        let mut refused = 0;
        for digest in queue {
            let url = format!("{re_url}/api/machines/{}/swap", path_segment(&name));
            let ok = client::request(
                axum::http::Method::POST,
                &url,
                &[],
                Some(json!({ "digest": digest }).to_string()),
            )
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|a| a["success"].as_bool() == Some(true));
            if ok {
                swapped = true;
            } else {
                refused += 1;
            }
        }
        let Ok(mut state) = pe.write() else { return };
        let Some(src) = state.mutations.get_mut(&name) else {
            continue;
        };
        src.swaps_refused += refused;
        if !swapped {
            continue;
        }
        let (id, machine_id, cell) = (src.id.clone(), src.machine_id.clone(), src.cell);
        src.presenting = true;
        state.catalog.machines.remove(&machine_id);
        state.remove_source(&id);
        state.add_source(sources::Source {
            id,
            name: format!("mutation: {name}"),
            region: sources::Region {
                offset: cell,
                length: 1,
            },
            active: true,
            activated_at: 0,
            detail: sources::Detail::Sensor {
                sensor_id: source_id(&name),
                last_value: vec![1.0],
                last_updated: Some(sources::now()),
                ttl_ms: 86_400_000,
                origin: "mutation".to_owned(),
                origin_instance: String::new(),
                foreign_origin: false,
            },
        });
    }
}
