//! RealityEngine A2A Framework v0.1 (`re-a2a-v0.1`, A2A `1.0.1`, OWASP ACS `0.1.5`).
//!
//! Aligned with the three voting PEs (`RealityEngine_CPP`, `RealityEngine_LSP`,
//! `RealityEngine_Scala`) and `RealityEngine_CI/conformance/a2a/`.

use super::*;
use crate::kline::{jcs, sha256_hex};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::http::HeaderMap;
use std::collections::{HashMap, HashSet, VecDeque};

pub const RE_A2A_VERSION: &str = "re-a2a-v0.1";
pub const A2A_VERSION: &str = "1.0.1";
pub const ACS_VERSION: &str = "0.1.5";
pub const POLICY_VERSION: &str = "re-a2a-policy-v0.1";
pub const RE_EXTENSION_URI: &str =
    "https://github.com/jateeter/RealityEngine_CI/blob/re-a2a-v0.1/docs/A2A_FRAMEWORK_SPEC.md";
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const FORBIDDEN_POLICY_FIELDS: &[&str] = &[
    "triggerConfig",
    "severity",
    "paging",
    "runbook",
    "sla",
    "slaSeconds",
];

/// A2A § 7.3's normative pre-send order (RealityEngine_CI#1229).
const EGRESS_PRE_SEND_HOOKS: &[&str] = &[
    "steps/sessionStart",
    "steps/agentTrigger",
    "steps/userMessage",
    "steps/turnStart",
    "steps/toolCallRequest",
];
const VALID_OPS: &[&str] = &["eq", "ne", "in", "notIn", "prefix", "exists", "absent"];

const IMMUTABLE_MODIFY_PREFIXES: &[&str] = &[
    "values",
    "sourceMappingId",
    "region",
    "ttl",
    "ttlMs",
    "target",
    "extension",
];

const MUTABLE_MODIFY_PREFIXES: &[&str] = &["prompt", "metadata", "toolArgs"];

fn hook_allowed_dispositions(hook: &str) -> Option<&'static [&'static str]> {
    match hook {
        "steps/sessionStart" => Some(&["allow", "deny"]),
        "steps/agentTrigger" => Some(&["allow", "deny", "ask", "defer"]),
        "steps/userMessage" => Some(&["allow", "deny", "modify", "ask"]),
        "steps/turnStart" => Some(&["allow", "deny", "ask", "defer"]),
        "steps/toolCallRequest" => Some(&["allow", "deny", "modify", "ask", "defer"]),
        "steps/toolCallResult" => Some(&["allow", "deny"]),
        "steps/agentResponse" => Some(&["allow", "deny"]),
        "steps/memoryStore" => Some(&["allow", "deny"]),
        "steps/turnEnd" | "steps/sessionEnd" => Some(&["allow"]),
        "protocols/MCP/initialize"
        | "protocols/MCP/resources/list"
        | "protocols/MCP/resources/read"
        | "protocols/MCP/prompts/list"
        | "protocols/MCP/prompts/get"
        | "protocols/MCP/notifications/resources/updated"
        | "protocols/MCP/notifications/progress" => Some(&["allow", "deny", "ask"]),
        _ => None,
    }
}

// ── K8 Crypto & Audit Chain ─────────────────────────────────────────────────

pub fn to_lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(hex: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err("Invalid hex string length".to_owned());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|_| "Invalid hex digit".to_owned())?;
        out.push(byte);
    }
    Ok(out)
}

pub fn sha256_raw(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

pub fn sha256_jcs(value: &Value) -> String {
    sha256_hex(jcs(value).as_bytes())
}

pub fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

pub fn hmac_sha256_jcs(key: &[u8], value: &Value) -> String {
    to_lower_hex(&hmac_sha256_raw(key, jcs(value).as_bytes()))
}

#[allow(dead_code)]
pub fn constant_time_hex_equal(a: &str, b: &str) -> bool {
    let al = a.to_ascii_lowercase();
    let bl = b.to_ascii_lowercase();
    if al.len() != bl.len() {
        return false;
    }
    al.bytes()
        .zip(bl.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub fn hkdf_sha256(ikm: &[u8], info: &[u8], length: usize, salt: &[u8]) -> Vec<u8> {
    let zeros = [0u8; 32];
    let actual_salt = if salt.is_empty() { &zeros[..] } else { salt };
    let prk = hmac_sha256_raw(actual_salt, ikm);
    let mut okm = Vec::with_capacity(length + 32);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < length {
        let mut input = Vec::with_capacity(prev.len() + info.len() + 1);
        input.extend_from_slice(&prev);
        input.extend_from_slice(info);
        input.push(counter);
        prev = hmac_sha256_raw(&prk, &input);
        okm.extend_from_slice(&prev);
        counter = counter.saturating_add(1);
    }
    okm.truncate(length);
    okm
}

pub fn derive_session_key(master_key: &[u8], session_id: &str) -> Vec<u8> {
    let info = format!("{RE_A2A_VERSION}:session:{session_id}");
    hkdf_sha256(master_key, info.as_bytes(), 32, &[])
}

#[allow(dead_code)]
pub fn sign_instance_verdict(instance_key: &[u8], vote_payload: &Value) -> String {
    let canonical = json!({
        "voteId": vote_payload.get("voteId").cloned().unwrap_or(Value::Null),
        "instanceUuid": vote_payload.get("instanceUuid").cloned().unwrap_or(Value::Null),
        "corpusDigest": vote_payload.get("corpusDigest").cloned().unwrap_or(Value::Null),
        "contextDigest": vote_payload.get("contextDigest").cloned().unwrap_or(Value::Null),
        "verdict": vote_payload.get("verdict").cloned().unwrap_or(Value::Null),
        "chainHash": vote_payload.get("chainHash").cloned().unwrap_or(Value::Null),
    });
    hmac_sha256_jcs(instance_key, &canonical)
}

#[allow(dead_code)]
pub fn verify_instance_verdict(instance_key: &[u8], vote_payload: &Value, sig_hex: &str) -> bool {
    let expected = sign_instance_verdict(instance_key, vote_payload);
    constant_time_hex_equal(&expected, sig_hex)
}

#[allow(dead_code)]
pub fn build_audit_chain(steps: &[Value], session_key: Option<&[u8]>) -> Vec<Value> {
    let mut prev = GENESIS_PREV_HASH.to_owned();
    let mut out = Vec::with_capacity(steps.len());
    for (seq, step) in steps.iter().enumerate() {
        let req_payload = step.get("requestPayload").cloned().unwrap_or(json!({}));
        let req_hash = sha256_jcs(&req_payload);
        let entry_val = step
            .get("entry")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let kline_ref = step.get("klineRef").cloned().unwrap_or(Value::Null);
        let reason = step
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let record = json!({
            "seq": seq,
            "prevHash": prev,
            "requestHash": req_hash,
            "hook": step.get("hook").cloned().unwrap_or(json!("")),
            "disposition": step.get("disposition").cloned().unwrap_or(json!("")),
            "reason": reason,
            "policyDigest": step.get("policyDigest").cloned().unwrap_or(json!("")),
            "klineRef": kline_ref,
            "clock": step.get("clock").cloned().unwrap_or(json!({})),
            "entry": entry_val,
        });
        let chain_hash = sha256_jcs(&record);
        let mut full = record.clone();
        if let Some(obj) = full.as_object_mut() {
            obj.insert("chainHash".to_owned(), Value::String(chain_hash.clone()));
            if let Some(sk) = session_key {
                obj.insert(
                    "signature".to_owned(),
                    Value::String(hmac_sha256_jcs(sk, &record)),
                );
            }
        }
        out.push(full);
        prev = chain_hash;
    }
    out
}

#[allow(dead_code)]
pub fn verify_audit_chain(entries: &[Value], session_key: Option<&[u8]>) -> Vec<String> {
    let mut errors = Vec::new();
    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    let core_keys = [
        "seq",
        "prevHash",
        "requestHash",
        "hook",
        "disposition",
        "reason",
        "policyDigest",
        "klineRef",
        "clock",
        "entry",
    ];
    for (idx, item) in entries.iter().enumerate() {
        if item.get("seq").and_then(Value::as_u64) != Some(idx as u64) {
            errors.push(format!("entry[{idx}]: seq mismatch"));
        }
        if item.get("prevHash").and_then(Value::as_str) != Some(expected_prev.as_str()) {
            errors.push(format!("entry[{idx}]: prevHash mismatch"));
        }
        let mut core_map = serde_json::Map::new();
        if let Some(obj) = item.as_object() {
            for k in core_keys {
                if let Some(v) = obj.get(k) {
                    core_map.insert(k.to_owned(), v.clone());
                }
            }
        }
        let core = Value::Object(core_map);
        let computed = sha256_jcs(&core);
        if item.get("chainHash").and_then(Value::as_str) != Some(computed.as_str()) {
            errors.push(format!("entry[{idx}]: chainHash mismatch"));
        }
        if let Some(sk) = session_key {
            let sig = item.get("signature").and_then(Value::as_str).unwrap_or("");
            let expected_sig = hmac_sha256_jcs(sk, &core);
            if !constant_time_hex_equal(sig, &expected_sig) {
                errors.push(format!("entry[{idx}]: invalid HMAC signature"));
            }
        }
        expected_prev = computed;
    }
    errors
}

// ── K7 Governance Policy Evaluator ──────────────────────────────────────────

fn root_segment(dotted: &str) -> &str {
    dotted.split('.').next().unwrap_or("")
}

fn validate_predicate(node: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(obj) = node.as_object().filter(|m| !m.is_empty()) else {
        errors.push(format!("{path}: predicate must be a non-empty object"));
        return;
    };
    if let Some(children) = obj.get("all") {
        match children.as_array() {
            Some(arr) => {
                for (i, ch) in arr.iter().enumerate() {
                    validate_predicate(ch, &format!("{path}.all[{i}]"), errors);
                }
            }
            None => errors.push(format!("{path}.all: must be a list")),
        }
        return;
    }
    if let Some(children) = obj.get("any") {
        match children.as_array() {
            Some(arr) => {
                for (i, ch) in arr.iter().enumerate() {
                    validate_predicate(ch, &format!("{path}.any[{i}]"), errors);
                }
            }
            None => errors.push(format!("{path}.any: must be a list")),
        }
        return;
    }
    if let Some(child) = obj.get("not") {
        validate_predicate(child, &format!("{path}.not"), errors);
        return;
    }
    let field = obj.get("field").and_then(Value::as_str).unwrap_or("");
    let op = obj.get("op").and_then(Value::as_str).unwrap_or("");
    if field.is_empty() {
        errors.push(format!("{path}.field: missing string field"));
        return;
    }
    if FORBIDDEN_POLICY_FIELDS.contains(&root_segment(field)) {
        errors.push(format!("{path}: forbidden policy field '{field}'"));
    }
    if !VALID_OPS.contains(&op) {
        errors.push(format!("{path}.op: invalid operator '{op}'"));
    }
}

pub fn validate_policy(policy: &Value, allow_runtime_modify_check: bool) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(obj) = policy.as_object() else {
        return vec!["policy document must be a JSON object".to_owned()];
    };
    if obj.get("policyVersion").and_then(Value::as_str) != Some(POLICY_VERSION) {
        errors.push(format!("policyVersion must equal '{POLICY_VERSION}'"));
    }
    match obj.get("default").and_then(Value::as_object) {
        None => errors.push("missing mandatory 'default' block".to_owned()),
        Some(def) => {
            let d = def.get("disposition").and_then(Value::as_str).unwrap_or("");
            if d != "allow" && d != "deny" {
                errors.push("default.disposition must be 'allow' or 'deny'".to_owned());
            }
        }
    }
    let Some(rules) = obj.get("rules").and_then(Value::as_array) else {
        errors.push("'rules' must be a list".to_owned());
        return errors;
    };
    for (idx, rule) in rules.iter().enumerate() {
        let prefix = format!("rules[{idx}]");
        let Some(r_obj) = rule.as_object() else {
            errors.push(format!("{prefix}: rule must be an object"));
            continue;
        };
        let hook = r_obj.get("hook").and_then(Value::as_str).unwrap_or("");
        let allowed = hook_allowed_dispositions(hook);
        if allowed.is_none() {
            errors.push(format!("{prefix}.hook: unknown hook '{hook}'"));
        }
        validate_predicate(
            r_obj.get("when").unwrap_or(&Value::Null),
            &format!("{prefix}.when"),
            &mut errors,
        );
        let Some(then_obj) = r_obj.get("then").and_then(Value::as_object) else {
            errors.push(format!("{prefix}.then: must be an object"));
            continue;
        };
        let disp = then_obj
            .get("disposition")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(allowed_set) = allowed
            && !allowed_set.contains(&disp)
            && !(allow_runtime_modify_check && disp == "modify")
        {
            errors.push(format!(
                "{prefix}.then.disposition: '{disp}' not allowed on '{hook}'"
            ));
        }
        if disp == "modify"
            && !allow_runtime_modify_check
            && let Some(redacts) = then_obj.get("redact").and_then(Value::as_array)
        {
            for rp_val in redacts {
                let rp = rp_val.as_str().unwrap_or("");
                let root = root_segment(rp);
                if IMMUTABLE_MODIFY_PREFIXES.contains(&root)
                    || !MUTABLE_MODIFY_PREFIXES.contains(&root)
                {
                    errors.push(format!(
                        "{prefix}.then.redact: path '{rp}' violates modify invariance"
                    ));
                }
            }
        }
    }
    errors
}

pub fn policy_digest(policy: &Value) -> String {
    sha256_jcs(policy)
}

fn lookup_path<'a>(payload: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = payload;
    for part in dotted.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

fn eval_predicate(pred: &Value, payload: &Value) -> Result<bool, String> {
    let obj = pred.as_object().ok_or("predicate must be object")?;
    if let Some(all_val) = obj.get("all") {
        let arr = all_val.as_array().ok_or("all must be list")?;
        for ch in arr {
            if !eval_predicate(ch, payload)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if let Some(any_val) = obj.get("any") {
        let arr = any_val.as_array().ok_or("any must be list")?;
        for ch in arr {
            if eval_predicate(ch, payload)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let Some(not_val) = obj.get("not") {
        return Ok(!eval_predicate(not_val, payload)?);
    }
    let field = obj.get("field").and_then(Value::as_str).unwrap_or("");
    if FORBIDDEN_POLICY_FIELDS.contains(&root_segment(field)) {
        return Err(format!("forbidden field '{field}'"));
    }
    let op = obj.get("op").and_then(Value::as_str).unwrap_or("");
    let found = lookup_path(payload, field);
    if op == "exists" {
        return Ok(found.is_some());
    }
    if op == "absent" {
        return Ok(found.is_none());
    }
    let Some(val) = found else {
        return Ok(false);
    };
    let target = obj.get("value").unwrap_or(&Value::Null);
    match op {
        "eq" => Ok(jcs(val) == jcs(target)),
        "ne" => Ok(jcs(val) != jcs(target)),
        "in" => Ok(target
            .as_array()
            .is_some_and(|arr| arr.iter().any(|it| jcs(it) == jcs(val)))),
        "notIn" => Ok(target
            .as_array()
            .is_some_and(|arr| arr.iter().all(|it| jcs(it) != jcs(val)))),
        "prefix" => Ok(match (val.as_str(), target.as_str()) {
            (Some(v), Some(t)) => v.starts_with(t),
            _ => false,
        }),
        _ => Err(format!("unsupported op '{op}'")),
    }
}

fn redact_path(payload: &mut Value, dotted: &str) {
    let parts: Vec<&str> = dotted.split('.').collect();
    let mut cur = payload;
    for part in &parts[..parts.len().saturating_sub(1)] {
        let Some(next) = cur.as_object_mut().and_then(|m| m.get_mut(*part)) else {
            return;
        };
        cur = next;
    }
    if let (Some(last), Some(map)) = (parts.last(), cur.as_object_mut())
        && map.contains_key(*last)
    {
        map.insert((*last).to_owned(), json!("[REDACTED]"));
    }
}

#[derive(Default)]
pub struct ReplayCache {
    pub request_ids: HashSet<String>,
    pub nonces: HashSet<String>,
}

fn make_deny_record(
    hook: &str,
    reason: &str,
    digest: &str,
    request_id: &str,
    session_id: &str,
    clock: &Value,
) -> Value {
    json!({
        "hook": hook,
        "disposition": "deny",
        "reason": reason,
        "policyDigest": digest,
        "requestId": request_id,
        "sessionId": session_id,
        "clock": clock,
    })
}

fn str_or_fallback(obj: &Value, key: &str, fallback: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy(
    policy: Option<&Value>,
    hook: &str,
    payload: &Value,
    clock: Option<&Value>,
    replay_cache: Option<&mut ReplayCache>,
    now_ms_val: Option<i64>,
    skew_ms: i64,
    defer_max_ms: i64,
    simulate_error: Option<&str>,
) -> (Value, Value) {
    let default_clock = json!({ "instance": "test-instance", "lamport": 1, "step": 0 });
    let eff_clock = clock.unwrap_or(&default_clock);
    let req_obj = payload
        .get("request")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let req_src = if req_obj.as_object().is_some_and(|m| !m.is_empty()) {
        &req_obj
    } else {
        payload
    };
    let request_id = str_or_fallback(
        req_src,
        "requestId",
        &str_or_fallback(payload, "requestId", "missing-request-id"),
    );
    let session_id = str_or_fallback(
        req_src,
        "sessionId",
        &str_or_fallback(payload, "sessionId", "missing-session-id"),
    );
    let mut eff_payload = payload.clone();

    let Some(pol) = policy else {
        return (
            make_deny_record(
                hook,
                "missing_policy_fail_closed",
                GENESIS_PREV_HASH,
                &request_id,
                &session_id,
                eff_clock,
            ),
            eff_payload,
        );
    };
    let digest = policy_digest(pol);
    if let Some(sim) = simulate_error.filter(|s| !s.is_empty()) {
        return (
            make_deny_record(hook, sim, &digest, &request_id, &session_id, eff_clock),
            eff_payload,
        );
    }
    if !validate_policy(pol, true).is_empty() {
        return (
            make_deny_record(
                hook,
                "invalid_policy_fail_closed",
                &digest,
                &request_id,
                &session_id,
                eff_clock,
            ),
            eff_payload,
        );
    }

    if let Some(rc) = replay_cache {
        let nonce = req_src.get("nonce").and_then(Value::as_str).unwrap_or("");
        if let (Some(now), Some(ts)) = (
            now_ms_val,
            req_src.get("timestampMs").and_then(Value::as_i64),
        ) && (now - ts).abs() > skew_ms
        {
            return (
                make_deny_record(
                    hook,
                    "clock_skew",
                    &digest,
                    &request_id,
                    &session_id,
                    eff_clock,
                ),
                eff_payload,
            );
        }
        let req_key = format!("{session_id}:{request_id}");
        let nonce_key = format!("{session_id}:{nonce}");
        if rc.request_ids.contains(&req_key)
            || (!nonce.is_empty() && rc.nonces.contains(&nonce_key))
        {
            return (
                make_deny_record(
                    hook,
                    "replay_detected",
                    &digest,
                    &request_id,
                    &session_id,
                    eff_clock,
                ),
                eff_payload,
            );
        }
        rc.request_ids.insert(req_key);
        if !nonce.is_empty() {
            rc.nonces.insert(nonce_key);
        }
    }

    let mut matched_then: Option<&Value> = None;
    if let Some(rules) = pol.get("rules").and_then(Value::as_array) {
        for rule in rules {
            if rule.get("hook").and_then(Value::as_str) != Some(hook) {
                continue;
            }
            match eval_predicate(rule.get("when").unwrap_or(&Value::Null), &eff_payload) {
                Ok(true) => {
                    matched_then = rule.get("then");
                    break;
                }
                Ok(false) => {}
                Err(_) => {
                    return (
                        make_deny_record(
                            hook,
                            "evaluation_error_fail_closed",
                            &digest,
                            &request_id,
                            &session_id,
                            eff_clock,
                        ),
                        eff_payload,
                    );
                }
            }
        }
    }

    let def_block = pol.get("default").cloned().unwrap_or(json!({}));
    let decision_src = matched_then.unwrap_or(&def_block);
    let disp = decision_src
        .get("disposition")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let reason = decision_src
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("");

    let modify_allowed = hook_allowed_dispositions(hook).is_some_and(|s| s.contains(&"modify"));
    if disp == "modify" {
        if !modify_allowed {
            return (
                make_deny_record(
                    hook,
                    "modify_unsupported",
                    &digest,
                    &request_id,
                    &session_id,
                    eff_clock,
                ),
                eff_payload,
            );
        }
        if let Some(redacts) = decision_src.get("redact").and_then(Value::as_array) {
            for rp_val in redacts {
                let rp = rp_val.as_str().unwrap_or("");
                let root = root_segment(rp);
                if IMMUTABLE_MODIFY_PREFIXES.contains(&root)
                    || !MUTABLE_MODIFY_PREFIXES.contains(&root)
                {
                    return (
                        make_deny_record(
                            hook,
                            "modify_immutable_field_refused",
                            &digest,
                            &request_id,
                            &session_id,
                            eff_clock,
                        ),
                        eff_payload,
                    );
                }
                redact_path(&mut eff_payload, rp);
            }
        }
    }

    let mut rec = json!({
        "hook": hook,
        "disposition": disp,
        "reason": reason,
        "policyDigest": digest,
        "requestId": request_id,
        "sessionId": session_id,
        "clock": eff_clock,
    });
    if disp == "defer" {
        let raw_defer = decision_src
            .get("deferMs")
            .and_then(Value::as_i64)
            .unwrap_or(defer_max_ms);
        rec["deferMs"] = json!(raw_defer.min(defer_max_ms));
    }
    (rec, eff_payload)
}

pub fn default_policy() -> Value {
    json!({
        "policyVersion": POLICY_VERSION,
        "default": { "disposition": "allow", "reason": "default-allow" },
        "rules": [
            {
                "id": "ask-trigger-approval",
                "hook": "steps/agentTrigger",
                "when": {
                    "field": "extension.dispatch.requiresApproval",
                    "op": "eq",
                    "value": true,
                },
                "then": {
                    "disposition": "ask",
                    "reason": "requires-distinct-approver",
                },
            },
            {
                "id": "ask-explicit-approval",
                "hook": "steps/userMessage",
                "when": {
                    "field": "extension.dispatch.requiresApproval",
                    "op": "eq",
                    "value": true,
                },
                "then": {
                    "disposition": "ask",
                    "reason": "requires-distinct-approver",
                },
            },
            {
                "id": "ask-explicit-tool-approval",
                "hook": "steps/toolCallRequest",
                "when": {
                    "field": "extension.dispatch.requiresApproval",
                    "op": "eq",
                    "value": true,
                },
                "then": {
                    "disposition": "ask",
                    "reason": "requires-distinct-approver",
                },
            }
        ],
    })
}

// ── In-Process K2 A2A Service ───────────────────────────────────────────────

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginAttribution {
    pub foreign_origin: bool,
    pub origin_instance: Option<String>,
    pub origin_uuid: Option<String>,
    pub agent_sub: Option<String>,
    pub error: Option<&'static str>,
}

pub struct A2AService {
    instance_uuid: String,
    listen_port: u16,
    enabled: bool,
    directory_path: String,
    directory_agent_count: usize,
    directory_agents: HashMap<String, Value>,
    policy: Option<Value>,
    policy_error: Option<String>,
    policy_digest: Option<String>,
    master_key: Vec<u8>,
    replay_cache: ReplayCache,
    session_chains: HashMap<String, Vec<Value>>,
    asks: HashMap<String, Value>,
    ask_order: VecDeque<String>,
    tasks: HashMap<String, Value>,
    task_order: VecDeque<String>,
    inbound_frames: HashMap<String, Value>,
    inbound_frame_order: VecDeque<String>,
    sequence_counter: u64,
    dispatches_total: u64,
    dispatches_delivered: u64,
    dispatches_parked: u64,
    dispatches_failed: u64,
    ingress_total: u64,
    ingress_committed: u64,
    commits_allowed: u64,
    commits_denied: u64,
    decisions_allow: u64,
    decisions_ask: u64,
    decisions_deny: u64,
    mcp_calls_total: u64,
}

pub type DispatchStatusCallback<'a> = &'a mut dyn FnMut(&str, &str);
pub type McpExecutor<'a> = &'a dyn Fn(&str, &Value) -> Value;
pub type CommitIngressCallback<'a> = &'a mut dyn FnMut(&Value, &Value);
pub type AttributedCommitIngressCallback<'a> =
    &'a mut dyn FnMut(&Value, &Value, &OriginAttribution);

impl A2AService {
    pub fn from_environment(instance_uuid: String, listen_port: u16) -> Self {
        let enabled = !matches!(
            std::env::var("RE_A2A_ENABLED")
                .ok()
                .map(|s| s.to_ascii_lowercase())
                .as_deref(),
            Some("false" | "0" | "off" | "no")
        );

        let mut master_key: Option<Vec<u8>> = None;
        if let Ok(key_file) = std::env::var("RE_A2A_SIGNING_KEY_FILE")
            && !key_file.is_empty()
            && let Ok(raw) = std::fs::read(&key_file)
        {
            if let Ok(text) = std::str::from_utf8(&raw) {
                let trimmed = text.trim();
                if trimmed.len() == 64
                    && trimmed.chars().all(|c| c.is_ascii_hexdigit())
                    && let Ok(bytes) = from_hex(trimmed)
                {
                    master_key = Some(bytes);
                }
            }
            if master_key.is_none() && !raw.is_empty() {
                master_key = Some(sha256_raw(&raw));
            }
        }
        let master_key = master_key.unwrap_or_else(|| {
            let mut buf = vec![0u8; 32];
            let _ = SystemRandom::new().fill(&mut buf);
            buf
        });

        let (policy, policy_error, policy_digest_val) = match std::env::var("RE_A2A_POLICY_PATH") {
            Ok(p) if !p.is_empty() => match std::fs::read_to_string(&p) {
                Err(e) => (None, Some(e.to_string()), None),
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Err(e) => (None, Some(e.to_string()), None),
                    Ok(doc) => {
                        let errs = validate_policy(&doc, false);
                        if !errs.is_empty() {
                            (None, errs.into_iter().next(), None)
                        } else {
                            let dg = policy_digest(&doc);
                            (Some(doc), None, Some(dg))
                        }
                    }
                },
            },
            _ => {
                let def = default_policy();
                let dg = policy_digest(&def);
                (Some(def), None, Some(dg))
            }
        };

        let dir_path = std::env::var("RE_A2A_DIRECTORY_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("INTEGRATIONS_CONFIG")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "config/integrations.json".to_owned());
        let mut svc = Self {
            instance_uuid,
            listen_port,
            enabled,
            directory_path: dir_path,
            directory_agent_count: 0,
            directory_agents: HashMap::new(),
            policy,
            policy_error,
            policy_digest: policy_digest_val,
            master_key,
            replay_cache: ReplayCache::default(),
            session_chains: HashMap::new(),
            asks: HashMap::new(),
            ask_order: VecDeque::new(),
            tasks: HashMap::new(),
            task_order: VecDeque::new(),
            inbound_frames: HashMap::new(),
            inbound_frame_order: VecDeque::new(),
            sequence_counter: 0,
            dispatches_total: 0,
            dispatches_delivered: 0,
            dispatches_parked: 0,
            dispatches_failed: 0,
            ingress_total: 0,
            ingress_committed: 0,
            commits_allowed: 0,
            commits_denied: 0,
            decisions_allow: 0,
            decisions_ask: 0,
            decisions_deny: 0,
            mcp_calls_total: 0,
        };
        svc.load_directory(None);
        svc
    }

    #[allow(dead_code)]
    pub fn load_directory(&mut self, override_path: Option<&str>) {
        if let Some(p) = override_path.filter(|s| !s.is_empty()) {
            self.directory_path = p.to_owned();
        }
        self.directory_agents.clear();
        self.directory_agent_count = 0;
        let Ok(raw) = std::fs::read_to_string(&self.directory_path) else {
            return;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            return;
        };
        if let Some(agents) = doc
            .get("a2a")
            .and_then(|a| a.get("agents"))
            .and_then(Value::as_object)
        {
            for (k, v) in agents {
                if !k.is_empty() && v.is_object() {
                    self.directory_agents.insert(k.clone(), v.clone());
                }
            }
        }
        if let Some(obj) = doc.get("a2aAgents").and_then(Value::as_object) {
            for (k, v) in obj {
                if !k.is_empty() && v.is_object() {
                    self.directory_agents
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
            }
        } else if let Some(arr) = doc.get("a2aAgents").and_then(Value::as_array) {
            for item in arr {
                let key = item
                    .get("agentId")
                    .or_else(|| item.get("id"))
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !key.is_empty() {
                    self.directory_agents
                        .entry(key.to_owned())
                        .or_insert_with(|| item.clone());
                }
            }
        }
        if let Some(arr) = doc.get("integrations").and_then(Value::as_array) {
            for item in arr {
                let typ = item.get("type").and_then(Value::as_str).unwrap_or("");
                let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
                let a2a_block = item.get("a2a").filter(|v| v.is_object());
                let key = item
                    .get("a2aAgentId")
                    .or_else(|| item.get("agentId"))
                    .or_else(|| item.get("id"))
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !key.is_empty() && (typ == "a2a" || proto == "a2a" || a2a_block.is_some()) {
                    self.directory_agents
                        .entry(key.to_owned())
                        .or_insert_with(|| a2a_block.unwrap_or(item).clone());
                }
            }
        }
        self.directory_agent_count = self.directory_agents.len();
    }

    #[allow(dead_code)]
    pub fn resolve_agent(&self, agent_id: &str) -> Option<&Value> {
        if agent_id.is_empty() {
            None
        } else {
            self.directory_agents.get(agent_id)
        }
    }

    pub fn agent_card(&self, base_url: Option<&str>) -> Value {
        let url = base_url
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("https://127.0.0.1:{}", self.listen_port));
        json!({
            "name": "RealityEngine Perception Engine (Rust)",
            "description": "Governed RealityEngine A2A v1.0.1 / OWASP ACS 0.1.5 perception endpoint",
            "url": url,
            "version": A2A_VERSION,
            "protocolVersion": "1.0",
            "instanceUuid": self.instance_uuid,
            "capabilities": {
                "streaming": false,
                "pushNotifications": false,
                "extensions": [
                    {
                        "uri": RE_EXTENSION_URI,
                        "description": "RealityEngine re-a2a-v0.1 frame, governance, and audit extension",
                        "required": true,
                    }
                ],
            },
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "skills": [
                {
                    "id": "perception-dispatch",
                    "name": "Perception Dispatch & Ingress",
                    "description": "Governed A2A dispatch and completion ingress",
                }
            ],
        })
    }

    /// One policy evaluation, counted by its disposition (SURFACE_SPEC "A2A
    /// Framework Surface", telemetry; RealityEngine_CI#1226). `defer` and
    /// `modify` count in none of the three.
    fn record_disposition(&mut self, decision: &Value) {
        match decision.get("disposition").and_then(Value::as_str) {
            Some("allow") => self.decisions_allow += 1,
            Some("ask") => self.decisions_ask += 1,
            Some("deny") => self.decisions_deny += 1,
            _ => {}
        }
    }

    pub fn status_json(&self) -> Value {
        let mut agents: Vec<&str> = self.directory_agents.keys().map(String::as_str).collect();
        agents.sort_unstable();
        let mut out = json!({
            "participation": if self.enabled { "active" } else { "not-active" },
            "enabled": self.enabled,
            "reA2aVersion": RE_A2A_VERSION,
            "a2aVersion": A2A_VERSION,
            "acsVersion": ACS_VERSION,
            "policyDigest": self.policy_digest,
            "directory": {
                "path": self.directory_path,
                "agentCount": self.directory_agent_count,
                "agents": agents,
            },
            "openSessions": self.session_chains.len(),
            "telemetry": {
                "dispatchesTotal": self.dispatches_total,
                "dispatchesDelivered": self.dispatches_delivered,
                "dispatchesParked": self.dispatches_parked,
                "dispatchesFailed": self.dispatches_failed,
                "ingressTotal": self.ingress_total,
                "ingressCommitted": self.ingress_committed,
                "mcpCallsTotal": self.mcp_calls_total,
                "commitsAllowed": self.commits_allowed,
                "commitsDenied": self.commits_denied,
                "decisionsAllow": self.decisions_allow,
                "decisionsAsk": self.decisions_ask,
                "decisionsDeny": self.decisions_deny,
            },
            "agbom": {
                "reA2aVersion": RE_A2A_VERSION,
                "a2aVersion": A2A_VERSION,
                "acsVersion": ACS_VERSION,
                "mcpWrapped": true,
                "tlsProfile": "TLSv1.3",
                // The transport profile id, beside the negotiated protocol.
                "boundaryTlsProfile": "re-transport-2026.11",
                "directoryAgents": agents,
                "policyDigest": self.policy_digest,
            },
            "instanceUuid": self.instance_uuid,
        });
        // Present only when a configured policy failed to load, never null
        // (RealityEngine_CI#1226).
        if let Some(err) = &self.policy_error {
            out["policyError"] = json!(err);
        }
        out
    }

    pub fn list_asks(&self, status_filter: Option<&str>) -> Value {
        let mut items = Vec::new();
        for id in &self.ask_order {
            if let Some(ask) = self.asks.get(id) {
                if let Some(sf) = status_filter.filter(|s| !s.is_empty())
                    && ask.get("status").and_then(Value::as_str) != Some(sf)
                {
                    continue;
                }
                items.push(ask.clone());
            }
        }
        json!({ "asks": items })
    }

    fn append_session_audit(
        &mut self,
        session_id: &str,
        hook: &str,
        req_payload: &Value,
        decision: &Value,
        clock: &Value,
    ) -> Value {
        let chain = self
            .session_chains
            .entry(session_id.to_owned())
            .or_default();
        let seq = chain.len();
        let prev_hash = chain
            .last()
            .and_then(|e| e.get("chainHash"))
            .and_then(Value::as_str)
            .unwrap_or(GENESIS_PREV_HASH)
            .to_owned();
        let req_hash = sha256_jcs(req_payload);
        let record = json!({
            "seq": seq,
            "prevHash": prev_hash,
            "requestHash": req_hash,
            "hook": hook,
            "disposition": decision.get("disposition").cloned().unwrap_or(json!("deny")),
            "reason": decision.get("reason").and_then(Value::as_str).unwrap_or(""),
            "policyDigest": decision.get("policyDigest").cloned().unwrap_or(json!(GENESIS_PREV_HASH)),
            "klineRef": Value::Null,
            "clock": clock,
            "entry": { "requestId": decision.get("requestId").cloned().unwrap_or(Value::Null) },
        });
        let chain_hash = sha256_jcs(&record);
        let session_key = derive_session_key(&self.master_key, session_id);
        let mut full = record.clone();
        if let Some(obj) = full.as_object_mut() {
            obj.insert("chainHash".to_owned(), json!(chain_hash));
            obj.insert(
                "signature".to_owned(),
                json!(hmac_sha256_jcs(&session_key, &record)),
            );
        }
        chain.push(full.clone());
        full
    }

    fn is_word_ascii(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn is_b64u_ascii(b: u8) -> bool {
        Self::is_word_ascii(b) || b == b'-'
    }

    fn contains_compact_jwt(s: &str) -> bool {
        let bytes = s.as_bytes();
        let n = bytes.len();
        let mut i = 0;
        while i + 7 < n {
            if bytes[i] == b'e'
                && bytes[i + 1] == b'y'
                && bytes[i + 2] == b'J'
                && (i == 0 || !Self::is_word_ascii(bytes[i - 1]))
            {
                let mut p = i + 3;
                let p1 = p;
                while p < n && Self::is_b64u_ascii(bytes[p]) {
                    p += 1;
                }
                if p > p1 && p < n && bytes[p] == b'.' {
                    p += 1;
                    let p2 = p;
                    while p < n && Self::is_b64u_ascii(bytes[p]) {
                        p += 1;
                    }
                    if p > p2 && p < n && bytes[p] == b'.' {
                        p += 1;
                        let p3 = p;
                        while p < n && Self::is_b64u_ascii(bytes[p]) {
                            p += 1;
                        }
                        if p > p3 && (p == n || !Self::is_b64u_ascii(bytes[p])) {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
        false
    }

    fn is_forbidden_extension_key(kl: &str) -> bool {
        matches!(
            kl,
            "token"
                | "bearertoken"
                | "bearer_token"
                | "bearer-token"
                | "accesstoken"
                | "access_token"
                | "access-token"
                | "authorization"
                | "aauthtoken"
                | "aauth_token"
                | "aauth-token"
                | "aauthaccess"
                | "aauth_access"
                | "aauth-access"
                | "signature-key"
                | "signaturekey"
                | "signature_key"
                | "signature-input"
                | "signatureinput"
                | "signature_input"
                | "privatekey"
                | "private_key"
        )
    }

    fn contains_forbidden_token_key(node: &Value) -> bool {
        match node {
            Value::String(s) => {
                if Self::contains_compact_jwt(s) {
                    return true;
                }
                let low = s.to_ascii_lowercase();
                low.contains("bearer ") || low.contains("sig=jwt;")
            }
            Value::Array(arr) => arr.iter().any(Self::contains_forbidden_token_key),
            Value::Object(map) => {
                if map.contains_key("kty") && map.contains_key("d") {
                    return true;
                }
                map.iter().any(|(k, v)| {
                    Self::is_forbidden_extension_key(&k.to_ascii_lowercase())
                        || Self::contains_forbidden_token_key(v)
                })
            }
            _ => false,
        }
    }

    fn jsonrpc_error(id: Value, code: i32, msg: &str, data: Option<Value>) -> Value {
        let mut err = json!({ "code": code, "message": msg });
        if let (Some(d), Some(map)) = (data, err.as_object_mut()) {
            map.insert("data".to_owned(), d);
        }
        json!({ "jsonrpc": "2.0", "id": id, "error": err })
    }

    fn jsonrpc_ok(id: Value, result: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }

    pub fn resolve_ask(
        &mut self,
        ask_id: &str,
        body: &Value,
    ) -> (StatusCode, Value, Option<(String, String)>) {
        if !body.is_object() {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "error": "ask resolution body must be a JSON object" }),
                None,
            );
        }
        let decision = body.get("decision").and_then(Value::as_str).unwrap_or("");
        let approver = body.get("approver").and_then(Value::as_str).unwrap_or("");
        let res_reason = body.get("reason").and_then(Value::as_str).unwrap_or("");
        if (decision != "approve" && decision != "deny") || approver.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "error": "decision ('approve'|'deny') and non-empty approver are required" }),
                None,
            );
        }

        let Some(existing) = self.asks.get(ask_id).cloned() else {
            return (
                StatusCode::NOT_FOUND,
                json!({ "error": "Ask not found" }),
                None,
            );
        };
        if existing.get("status").and_then(Value::as_str) != Some("pending") {
            return (
                StatusCode::CONFLICT,
                json!({ "error": "Ask already resolved" }),
                None,
            );
        }
        let preparer = existing
            .get("preparer")
            .and_then(Value::as_str)
            .unwrap_or("");
        if approver == preparer {
            return (
                StatusCode::FORBIDDEN,
                json!({ "error": "approver must differ from preparer" }),
                None,
            );
        }

        let mut updated = existing.clone();
        if let Some(obj) = updated.as_object_mut() {
            obj.insert(
                "status".to_owned(),
                json!(if decision == "approve" {
                    "approved"
                } else {
                    "denied"
                }),
            );
            obj.insert("approver".to_owned(), json!(approver));
            obj.insert("resolvedAt".to_owned(), json!(now_ms()));
            if !res_reason.is_empty() {
                obj.insert("resolutionReason".to_owned(), json!(res_reason));
            }
        }
        self.asks.insert(ask_id.to_owned(), updated.clone());

        let session_id = existing
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let dispatch_id = existing
            .get("dispatchId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        self.ingress_total += 1;
        self.sequence_counter += 1;
        let seq = self.sequence_counter;
        let clock = json!({ "instance": self.instance_uuid, "lamport": seq, "step": seq });
        let gov_rec = json!({
            "hook": "steps/askResolution",
            "disposition": if decision == "approve" { "allow" } else { "deny" },
            "reason": if res_reason.is_empty() { decision } else { res_reason },
            "policyDigest": self.policy_digest.as_deref().unwrap_or(GENESIS_PREV_HASH),
            "requestId": ask_id,
            "sessionId": session_id,
            "clock": clock,
        });
        self.append_session_audit(&session_id, "steps/askResolution", body, &gov_rec, &clock);
        let dispatch_update = if dispatch_id.is_empty() {
            None
        } else {
            Some((
                dispatch_id,
                if decision == "approve" {
                    "unparked".to_owned()
                } else {
                    "failed".to_owned()
                },
            ))
        };
        (
            StatusCode::OK,
            json!({ "success": true, "ask": updated }),
            dispatch_update,
        )
    }

    fn validate_frame_profile(ext: &Value) -> Option<&'static str> {
        let profile = ext.get("profile");
        let has_frame_profile = match profile {
            Some(Value::String(s)) => s == "frame",
            Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("frame")),
            _ => false,
        };
        if !has_frame_profile && ext.get("frame").is_none() {
            return None;
        }
        let Some(frame) = ext.get("frame").and_then(Value::as_object) else {
            return Some("frame extension profile requires extension.frame object");
        };
        let asset_id = frame.get("assetId").and_then(Value::as_str).unwrap_or("");
        let cont_id = frame
            .get("continuation")
            .and_then(|c| c.get("continuationId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if asset_id.is_empty() || cont_id.is_empty() {
            return Some(
                "frame extension profile requires frame.assetId and frame.continuation.continuationId",
            );
        }
        None
    }

    fn extract_commit_values(msg: &Value) -> Option<Value> {
        let parts = msg.get("parts")?.as_array()?;
        for p in parts {
            if let Some(vals) = p
                .get("data")
                .and_then(|d| d.get("values"))
                .filter(|v| v.is_object())
            {
                return Some(vals.clone());
            }
        }
        None
    }

    /// Counts one dispatch call in exactly one outcome, by the status it
    /// returns (#1226); `dispatches_total` is counted once in `prepare_dispatch`.
    fn count_outcome(&mut self, status: &str) {
        match status {
            "delivered" => self.dispatches_delivered += 1,
            "parked" | "pending" => self.dispatches_parked += 1,
            _ => self.dispatches_failed += 1,
        }
    }

    /// A2A § 7.4: the refusal, if any, of an outbound send under `RE_TLS`
    /// (checked before sending, never with an injected transport).
    pub fn tls_refusal(target_url: &str, re_tls_on: bool, lane_ok: bool) -> Option<&'static str> {
        if !re_tls_on {
            None
        } else if !target_url.starts_with("https://") {
            Some("tls_profile_violation: RE_TLS=on refuses plaintext target URL")
        } else if !lane_ok {
            Some("tls_profile_violation: RE_TLS=on requires RE_TLS_CA, RE_TLS_CERT, and RE_TLS_KEY")
        } else {
            None
        }
    }

    fn re_tls_on() -> bool {
        std::env::var("RE_TLS")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "on" | "true" | "1"))
            .unwrap_or(false)
    }

    /// Fails a prepared dispatch before its send (a TLS refusal), carrying the
    /// last pre-send `chainHash` (A2A § 7.4).
    pub fn fail_prepared(
        &mut self,
        prepared: &Value,
        error: &str,
    ) -> (Value, Option<(String, String)>) {
        self.count_outcome("failed");
        let dispatch_id = prepared["dispatchId"].as_str().unwrap_or("").to_owned();
        (
            json!({
                "dispatchId": dispatch_id,
                "status": "failed",
                "error": error,
                "chainHash": prepared["chainHash"],
            }),
            Some((dispatch_id, "failed".to_owned())),
        )
    }

    /// A2A § 7.3 and § 7.4 (RealityEngine_CI#1229, the C++/LSP model): the
    /// preconditions, the extension, the five pre-send hooks and the message.
    /// `Err` is the dispatch's final answer (a refusal or a stop), already
    /// counted; `Ok` is what `finish_dispatch` needs after the send.
    pub fn prepare_dispatch(&mut self, request: &Value) -> Result<Value, Value> {
        self.dispatches_total += 1;
        let early = |svc: &mut Self, out: Value| -> Result<Value, Value> {
            let st = out["status"].as_str().unwrap_or("failed").to_owned();
            svc.count_outcome(&st);
            Err(out)
        };
        if !request.is_object() {
            return early(
                self,
                json!({ "status": "failed", "error": "dispatch request must be an object" }),
            );
        }
        let text = |key: &str| {
            request
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };
        let Some(dispatch_id) = text("dispatchId") else {
            return early(
                self,
                json!({ "status": "failed", "error": "dispatchId is required" }),
            );
        };
        let attempt = request.get("attempt").and_then(Value::as_i64).unwrap_or(1);
        let agent_id = text("agentId").unwrap_or_default();
        let target_url = text("targetUrl")
            .or_else(|| {
                self.resolve_agent(&agent_id)
                    .and_then(|m| m.get("url"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_default();
        if target_url.is_empty() {
            return early(
                self,
                json!({ "dispatchId": dispatch_id, "status": "failed", "error": "agent_directory_unresolved" }),
            );
        }
        let uuid = self.instance_uuid.clone();
        let preparer = text("preparer").unwrap_or_else(|| uuid.clone());
        let skill = text("skill").unwrap_or_else(|| "respond".to_owned());
        let prompt = text("prompt").unwrap_or_else(|| "Execute RealityEngine step".to_owned());
        let context_id = text("contextId").unwrap_or_else(|| format!("re:{uuid}:{dispatch_id}"));
        let message_id = format!("re:{uuid}:{dispatch_id}:{attempt}");

        let mut extension = request
            .get("extension")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        if extension.get("profile").is_none() {
            extension["profile"] = json!(["dispatch"]);
        }
        let mut disp_obj = extension
            .get("dispatch")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        disp_obj["instanceUuid"] = json!(uuid);
        disp_obj["dispatchId"] = json!(dispatch_id);
        disp_obj["skill"] = json!(skill);
        disp_obj["preparer"] = json!(preparer);
        if let Some(ra) = request.get("requiresApproval").filter(|v| v.is_boolean()) {
            disp_obj["requiresApproval"] = ra.clone();
        }
        extension["dispatch"] = disp_obj;
        if extension.get("context").is_none() {
            extension["context"] = json!({ "scope": "dispatch", "contextId": context_id });
        }
        if Self::contains_forbidden_token_key(&extension) {
            return early(
                self,
                json!({ "dispatchId": dispatch_id, "status": "failed", "error": "token_in_extension_forbidden" }),
            );
        }

        // § 7.3: the five pre-send hooks in order, each decided against the
        // same payload with requestId <messageId>:<hook>. allow goes on, modify
        // carries its redaction forward, and deny, ask or defer stops the
        // dispatch at that hook; a hook not reached is not recorded.
        let mut payload = json!({
            "request": { "sessionId": dispatch_id, "nonce": "", "timestampMs": now_ms() as i64 },
            "caller": request.get("caller").filter(|v| v.is_object()).cloned().unwrap_or(json!({ "service": "perception-engine" })),
            "target": { "agentId": agent_id, "url": target_url },
            "prompt": { "text": prompt },
            "extension": extension,
        });
        let mut send_prompt = prompt.clone();
        let mut decision = Value::Null;
        let mut open_entry = Value::Null;
        let mut disposition = "allow".to_owned();
        let mut stop_hook = "";
        for hook in EGRESS_PRE_SEND_HOOKS {
            self.sequence_counter += 1;
            let n = self.sequence_counter;
            let clock = json!({ "instance": uuid, "lamport": n, "step": n });
            let mut eval_payload = payload.clone();
            eval_payload["request"]["requestId"] = json!(format!("{message_id}:{hook}"));
            let now = now_ms() as i64;
            let (d, effective) = evaluate_policy(
                self.policy.as_ref(),
                hook,
                &eval_payload,
                Some(&clock),
                None,
                Some(now),
                30_000,
                86_400_000,
                None,
            );
            self.record_disposition(&d);
            open_entry = self.append_session_audit(&dispatch_id, hook, &eval_payload, &d, &clock);
            disposition = d
                .get("disposition")
                .and_then(Value::as_str)
                .unwrap_or("deny")
                .to_owned();
            decision = d;
            if disposition == "modify" {
                payload = effective;
                if let Some(t) = payload["prompt"]["text"].as_str() {
                    send_prompt = t.to_owned();
                }
                continue;
            }
            if matches!(disposition.as_str(), "deny" | "ask" | "defer") {
                stop_hook = hook;
                break;
            }
        }
        let chain_hash = open_entry.get("chainHash").cloned().unwrap_or(Value::Null);
        match disposition.as_str() {
            "deny" => {
                let reason = decision.get("reason").and_then(Value::as_str).unwrap_or("");
                return early(
                    self,
                    json!({
                        "dispatchId": dispatch_id,
                        "status": "failed",
                        "error": format!("acs:deny:{stop_hook}:{reason}"),
                        "chainHash": chain_hash,
                        "decision": decision,
                    }),
                );
            }
            "ask" | "defer" => {
                let mut parked = json!({
                    "dispatchId": dispatch_id,
                    "status": "parked",
                    "chainHash": chain_hash,
                    "decision": decision,
                });
                if disposition == "ask" {
                    let ask_id = format!("ask-{}", self.sequence_counter);
                    self.asks.insert(
                        ask_id.clone(),
                        json!({
                            "askId": ask_id,
                            "dispatchId": dispatch_id,
                            "sessionId": dispatch_id,
                            "hook": stop_hook,
                            "reason": decision.get("reason").cloned().unwrap_or(json!("")),
                            "requestHash": open_entry.get("requestHash").cloned().unwrap_or(Value::Null),
                            "policyDigest": decision.get("policyDigest").cloned().unwrap_or(Value::Null),
                            "preparer": preparer,
                            "status": "pending",
                        }),
                    );
                    self.ask_order.push_back(ask_id.clone());
                    while self.ask_order.len() > 256 {
                        if let Some(old) = self.ask_order.pop_front() {
                            self.asks.remove(&old);
                        }
                    }
                    parked["askId"] = json!(ask_id);
                }
                return early(self, parked);
            }
            _ => {}
        }

        // § 7.4: the message.
        let extension = payload["extension"].clone();
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": message_id,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": message_id,
                    "role": "ROLE_USER",
                    "contextId": context_id,
                    "parts": [{ "text": send_prompt }],
                    "metadata": { RE_EXTENSION_URI: extension },
                },
                "configuration": {},
            }
        });
        let endpoint = if target_url.ends_with('/') {
            format!("{target_url}a2a")
        } else {
            format!("{target_url}/a2a")
        };
        Ok(json!({
            "dispatchId": dispatch_id,
            "messageId": message_id,
            "contextId": context_id,
            "targetUrl": target_url,
            "endpoint": endpoint,
            "rpc": rpc,
            "chainHash": chain_hash,
        }))
    }

    /// A2A § 7.4: the reply's state maps to the ledger status, then
    /// `steps/toolCallResult` is decided once and the result object returned.
    pub fn finish_dispatch(
        &mut self,
        prepared: &Value,
        resp_result: Result<Value, String>,
    ) -> (Value, Option<(String, String)>) {
        let dispatch_id = prepared["dispatchId"].as_str().unwrap_or("").to_owned();
        let message_id = prepared["messageId"].as_str().unwrap_or("").to_owned();
        let context_id = prepared["contextId"].as_str().unwrap_or("").to_owned();
        let target_url = prepared["targetUrl"].as_str().unwrap_or("").to_owned();
        let resp = match resp_result {
            Ok(v) => v,
            Err(err) => {
                self.count_outcome("failed");
                return (
                    json!({
                        "dispatchId": dispatch_id,
                        "status": "failed",
                        "error": format!("a2a:transport:{err}"),
                        "chainHash": prepared["chainHash"],
                    }),
                    Some((dispatch_id, "failed".to_owned())),
                );
            }
        };
        let mut ledger_status = "failed";
        let mut err_msg = String::new();
        let mut task_id = String::new();
        let mut out_context_id = context_id.clone();
        let task_obj = resp
            .get("result")
            .and_then(|r| r.get("task"))
            .filter(|t| t.is_object())
            .cloned();
        if let Some(task) = &task_obj {
            task_id = task["id"].as_str().unwrap_or("").to_owned();
            if let Some(c) = task["contextId"].as_str().filter(|c| !c.is_empty()) {
                out_context_id = c.to_owned();
            }
            let st = task["status"]["state"].as_str().unwrap_or("");
            match st {
                "TASK_STATE_COMPLETED" | "completed" => ledger_status = "delivered",
                "TASK_STATE_INPUT_REQUIRED" | "input-required" => ledger_status = "parked",
                "TASK_STATE_CANCELED" | "canceled" => err_msg = "a2a:canceled".to_owned(),
                "TASK_STATE_REJECTED" | "rejected" => err_msg = "a2a:rejected".to_owned(),
                other => err_msg = format!("a2a:failed:{other}"),
            }
        } else if let Some(e) = resp.get("error").filter(|e| e.is_object()) {
            err_msg = format!(
                "a2a:rpc:{}",
                e.get("message")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .unwrap_or("error")
            );
        } else {
            err_msg = "a2a:http:200".to_owned();
        }

        self.sequence_counter += 1;
        let n = self.sequence_counter;
        let r_clock = json!({ "instance": self.instance_uuid, "lamport": n, "step": n });
        let r_now = now_ms() as i64;
        let r_payload = json!({
            "request": {
                "requestId": format!("{message_id}:result"),
                "sessionId": dispatch_id,
                "nonce": "",
                "timestampMs": r_now,
            },
            "ledgerStatus": ledger_status,
        });
        let (r_decision, _) = evaluate_policy(
            self.policy.as_ref(),
            "steps/toolCallResult",
            &r_payload,
            Some(&r_clock),
            None,
            Some(r_now),
            30_000,
            86_400_000,
            None,
        );
        self.record_disposition(&r_decision);
        let seal = self.append_session_audit(
            &dispatch_id,
            "steps/toolCallResult",
            &r_payload,
            &r_decision,
            &r_clock,
        );
        if r_decision.get("disposition").and_then(Value::as_str) != Some("allow") {
            ledger_status = "failed";
            err_msg = "acs:deny:steps/toolCallResult".to_owned();
        }
        self.count_outcome(ledger_status);
        let chain_hash = seal.get("chainHash").cloned().unwrap_or(Value::Null);
        let mut out = json!({
            "dispatchId": dispatch_id,
            "status": ledger_status,
            "messageId": message_id,
            "contextId": out_context_id,
            "taskId": task_id,
            "chainHash": chain_hash,
            "providerReceipt": {
                "externalRunId": task_id,
                "contextId": out_context_id,
                "agentUrl": target_url,
                "chainHash": chain_hash,
            },
        });
        if !err_msg.is_empty() {
            out["error"] = json!(err_msg);
        }
        if let Some(task) = task_obj {
            out["task"] = task;
        }
        (out, Some((dispatch_id, ledger_status.to_owned())))
    }

    /// The dispatch with an injected transport (tests), or the TLS refusals
    /// when none is given: a live send needs the async `dispatch_a2a`.
    #[allow(dead_code)]
    pub fn dispatch_a2a_with_transport<F>(
        &mut self,
        request: &Value,
        mut on_dispatch: Option<DispatchStatusCallback<'_>>,
        transport: Option<F>,
    ) -> Value
    where
        F: FnOnce(&str, &[(&str, &str)], &Value) -> Result<Value, String>,
    {
        let prep = match self.prepare_dispatch(request) {
            Ok(p) => p,
            Err(early) => {
                if let (Some(cb), Some(d), Some(st)) = (
                    on_dispatch.as_deref_mut(),
                    early.get("dispatchId").and_then(Value::as_str),
                    early.get("status").and_then(Value::as_str),
                ) {
                    cb(d, st);
                }
                return early;
            }
        };
        let target_url = prep["targetUrl"].as_str().unwrap_or("").to_owned();
        let rpc = prep["rpc"].clone();
        let headers = [("A2A-Version", "1.0"), ("A2A-Extensions", RE_EXTENSION_URI)];
        let (out, upd) = match transport {
            Some(tx) => {
                let resp = tx(&target_url, &headers, &rpc);
                self.finish_dispatch(&prep, resp)
            }
            None => {
                let lane_ok = crate::tls::Settings::serving().is_ok_and(|s| s.is_some());
                match Self::tls_refusal(&target_url, Self::re_tls_on(), lane_ok) {
                    Some(refusal) => self.fail_prepared(&prep, refusal),
                    None => self.finish_dispatch(
                        &prep,
                        Err("live HTTP transport requires async dispatch_a2a".to_owned()),
                    ),
                }
            }
        };
        if let (Some(cb), Some((d, st))) = (on_dispatch, upd) {
            cb(&d, &st);
        }
        out
    }

    #[allow(dead_code)]
    pub fn wrap_mcp_call(
        &mut self,
        session_id: &str,
        mcp_method: &str,
        params: Option<&Value>,
        executor: Option<McpExecutor<'_>>,
    ) -> Value {
        let hook = if mcp_method.starts_with("protocols/MCP/") {
            mcp_method.to_owned()
        } else {
            format!("protocols/MCP/{mcp_method}")
        };
        let eff_session = if session_id.is_empty() {
            "default"
        } else {
            session_id
        };
        let eff_params = params.cloned().unwrap_or_else(|| json!({}));
        self.mcp_calls_total += 1;
        self.sequence_counter += 1;
        let seq = self.sequence_counter;
        let now = now_ms() as i64;
        let clock = json!({ "instance": self.instance_uuid, "lamport": seq, "step": seq });
        let eval_payload = json!({
            "request": {
                "requestId": format!("mcp-{seq}"),
                "sessionId": eff_session,
                "timestampMs": now,
            },
            "extension": { "mcp": { "method": mcp_method, "params": eff_params } },
        });
        let (decision, _) = evaluate_policy(
            self.policy.as_ref(),
            &hook,
            &eval_payload,
            Some(&clock),
            None,
            Some(now),
            30_000,
            86_400_000,
            None,
        );
        self.record_disposition(&decision);
        let audit_entry =
            self.append_session_audit(eff_session, &hook, &eval_payload, &decision, &clock);
        let allowed = decision.get("disposition").and_then(Value::as_str) == Some("allow");
        if !allowed {
            return json!({
                "allowed": false,
                "hook": hook,
                "decision": decision,
                "audit": audit_entry,
            });
        }
        let exec_res = match executor {
            Some(fn_exec) => fn_exec(mcp_method, &eff_params),
            None => json!({ "method": mcp_method, "ok": true }),
        };
        json!({
            "allowed": true,
            "hook": hook,
            "decision": decision,
            "audit": audit_entry,
            "result": exec_res,
        })
    }

    fn is_uuid_36(u: &str) -> bool {
        let bytes = u.as_bytes();
        if bytes.len() != 36 {
            return false;
        }
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return false;
                }
            } else if !b.is_ascii_hexdigit() {
                return false;
            }
        }
        true
    }

    pub fn resolve_origin_attribution(&self, headers: &HeaderMap) -> OriginAttribution {
        let verified = headers
            .get("x-aauth-verified")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        if !verified {
            return OriginAttribution::default();
        }
        let agent_sub = headers
            .get("x-aauth-agent-sub")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let raw_opt = headers
            .get("x-aauth-origin-instance")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(raw) = raw_opt else {
            return OriginAttribution {
                agent_sub,
                ..OriginAttribution::default()
            };
        };
        let low = raw.to_ascii_lowercase();
        let prefix = "urn:uuid:";
        let Some(uuid) = low.strip_prefix(prefix) else {
            return OriginAttribution {
                agent_sub,
                error: Some("invalid_origin_instance"),
                ..OriginAttribution::default()
            };
        };
        if !Self::is_uuid_36(uuid) {
            return OriginAttribution {
                agent_sub,
                error: Some("invalid_origin_instance"),
                ..OriginAttribution::default()
            };
        }
        let own_low = self.instance_uuid.trim().to_ascii_lowercase();
        let own_uuid = own_low.strip_prefix(prefix).unwrap_or(&own_low);
        if uuid == own_uuid {
            return OriginAttribution {
                agent_sub,
                ..OriginAttribution::default()
            };
        }
        OriginAttribution {
            foreign_origin: true,
            origin_instance: Some(format!("{prefix}{uuid}")),
            origin_uuid: Some(uuid.to_owned()),
            agent_sub,
            error: None,
        }
    }

    #[allow(dead_code)]
    pub fn inbound_frames_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        for (k, v) in &self.inbound_frames {
            map.insert(k.clone(), v.clone());
        }
        Value::Object(map)
    }

    #[allow(dead_code)]
    pub fn handle_rpc(
        &mut self,
        headers: &HeaderMap,
        body: &Value,
    ) -> (StatusCode, Value, Option<(String, String)>) {
        self.handle_rpc_with_attributed_commit(headers, body, None, None)
    }

    #[allow(dead_code)]
    pub fn handle_rpc_with_commit(
        &mut self,
        headers: &HeaderMap,
        body: &Value,
        on_commit_ingress: Option<CommitIngressCallback<'_>>,
    ) -> (StatusCode, Value, Option<(String, String)>) {
        self.handle_rpc_with_attributed_commit(headers, body, on_commit_ingress, None)
    }

    pub fn handle_rpc_with_attributed_commit(
        &mut self,
        headers: &HeaderMap,
        body: &Value,
        on_commit_ingress: Option<CommitIngressCallback<'_>>,
        on_attributed_commit: Option<AttributedCommitIngressCallback<'_>>,
    ) -> (StatusCode, Value, Option<(String, String)>) {
        if !body.is_object() {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(Value::Null, -32600, "Invalid JSON-RPC request object", None),
                None,
            );
        }
        let rpc_id = body.get("id").cloned().unwrap_or(Value::Null);
        let raw_method = body.get("method").and_then(Value::as_str).unwrap_or("");
        if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || raw_method.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(
                    rpc_id,
                    -32600,
                    "Invalid Request: expected jsonrpc '2.0' and method",
                    None,
                ),
                None,
            );
        }
        let method = match raw_method {
            "SendMessage" => "message/send",
            "GetTask" => "tasks/get",
            "CancelTask" => "tasks/cancel",
            other => other,
        };
        if let Some(ver) = headers.get("a2a-version").and_then(|v| v.to_str().ok())
            && ver != "1.0"
            && ver != A2A_VERSION
        {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(rpc_id, -32602, "Unsupported A2A-Version header", None),
                None,
            );
        }
        match headers.get("a2a-extensions").and_then(|v| v.to_str().ok()) {
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Self::jsonrpc_error(rpc_id, -32602, "Missing A2A-Extensions header", None),
                    None,
                );
            }
            Some(exts) if !exts.contains(RE_EXTENSION_URI) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Self::jsonrpc_error(
                        rpc_id,
                        -32602,
                        "Missing required re-a2a-v0.1 URI in A2A-Extensions",
                        None,
                    ),
                    None,
                );
            }
            _ => {}
        }

        let params = body
            .get("params")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or(json!({}));
        if method == "tasks/get" {
            let tid = params.get("id").and_then(Value::as_str).unwrap_or("");
            return match self.tasks.get(tid) {
                Some(t) => (
                    StatusCode::OK,
                    Self::jsonrpc_ok(rpc_id, json!({ "task": t })),
                    None,
                ),
                None => (
                    StatusCode::NOT_FOUND,
                    Self::jsonrpc_error(rpc_id, -32004, "Task not found", None),
                    None,
                ),
            };
        }
        if method == "tasks/cancel" {
            let tid = params.get("id").and_then(Value::as_str).unwrap_or("");
            return match self.tasks.get_mut(tid) {
                Some(t) => {
                    t["status"] = json!({ "state": "TASK_STATE_CANCELED" });
                    (
                        StatusCode::OK,
                        Self::jsonrpc_ok(rpc_id, json!({ "task": t.clone() })),
                        None,
                    )
                }
                None => (
                    StatusCode::NOT_FOUND,
                    Self::jsonrpc_error(rpc_id, -32004, "Task not found", None),
                    None,
                ),
            };
        }
        if method != "message/send" {
            return (
                StatusCode::NOT_FOUND,
                Self::jsonrpc_error(rpc_id, -32601, &format!("Method not found: {method}"), None),
                None,
            );
        }
        if !self.enabled {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Self::jsonrpc_error(rpc_id, -32002, "A2A participation is not-active", None),
                None,
            );
        }
        let Some(msg) = params.get("message").filter(|v| v.is_object()) else {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(rpc_id, -32602, "params.message object is required", None),
                None,
            );
        };
        let Some(ext) = msg
            .get("metadata")
            .and_then(|m| m.get(RE_EXTENSION_URI))
            .filter(|v| v.is_object())
        else {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(
                    rpc_id,
                    -32602,
                    "message.metadata must include re-a2a-v0.1 extension object",
                    None,
                ),
                None,
            );
        };
        if Self::contains_forbidden_token_key(ext) {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(rpc_id, -32602, "token_in_extension_forbidden", None),
                None,
            );
        }
        if let Some(frame_err) = Self::validate_frame_profile(ext) {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(rpc_id, -32602, frame_err, None),
                None,
            );
        }
        let origin_attr = self.resolve_origin_attribution(headers);
        if let Some(origin_err) = origin_attr.error {
            return (
                StatusCode::BAD_REQUEST,
                Self::jsonrpc_error(rpc_id, -32602, origin_err, None),
                None,
            );
        }

        let ext_ctx = ext.get("context").cloned().unwrap_or(json!({}));
        let ext_disp = ext.get("dispatch").cloned().unwrap_or(json!({}));
        let session_id = msg
            .get("contextId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ext_ctx
                    .get("contextId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("default")
            .to_owned();
        let audit_session_id = if let Some(ref oi) = origin_attr.origin_instance
            && origin_attr.foreign_origin
        {
            format!("foreign:{oi}:{session_id}")
        } else {
            session_id.clone()
        };
        let dispatch_id = ext_disp
            .get("dispatchId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let msg_id = msg.get("messageId").and_then(Value::as_str).unwrap_or("");
        let raw_preparer = ext_disp
            .get("preparer")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let preparer = if let Some(ref oi) = origin_attr.origin_instance
            && origin_attr.foreign_origin
        {
            raw_preparer
                .filter(|&p| p != self.instance_uuid)
                .unwrap_or(oi.as_str())
                .to_owned()
        } else {
            raw_preparer
                .or_else(|| {
                    ext_disp
                        .get("instanceUuid")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or(&self.instance_uuid)
                .to_owned()
        };
        let hook = ext
            .get("hook")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("steps/userMessage")
            .to_owned();

        self.ingress_total += 1;
        self.sequence_counter += 1;
        let seq = self.sequence_counter;
        let eff_dispatch_id = if dispatch_id.is_empty() {
            format!("dispatch-{seq}")
        } else {
            dispatch_id.clone()
        };
        let req_id = if msg_id.is_empty() {
            format!("req-{seq}")
        } else {
            msg_id.to_owned()
        };
        let now = now_ms() as i64;
        let clock = json!({ "instance": self.instance_uuid, "lamport": seq, "step": seq });
        let mut caller_obj = params
            .get("caller")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or(json!({ "service": "a2a-caller" }));
        if origin_attr.foreign_origin
            && let Some(ref oi) = origin_attr.origin_instance
            && let Some(map) = caller_obj.as_object_mut()
        {
            map.insert("originInstance".to_owned(), json!(oi));
            map.insert("foreignOrigin".to_owned(), json!(true));
            if let Some(ref sub) = origin_attr.agent_sub {
                map.insert("agentSub".to_owned(), json!(sub));
            }
        }
        let eval_payload = json!({
            "request": {
                "requestId": req_id,
                "sessionId": session_id,
                "nonce": msg.get("nonce").and_then(Value::as_str).unwrap_or(""),
                "timestampMs": msg.get("timestampMs").and_then(Value::as_i64).unwrap_or(now),
            },
            "caller": caller_obj,
            "extension": ext,
            "message": msg,
        });

        let (decision, _) = evaluate_policy(
            self.policy.as_ref(),
            &hook,
            &eval_payload,
            Some(&clock),
            Some(&mut self.replay_cache),
            Some(now),
            30_000,
            86_400_000,
            None,
        );
        self.record_disposition(&decision);
        let audit_entry =
            self.append_session_audit(&audit_session_id, &hook, &eval_payload, &decision, &clock);
        let disposition = decision
            .get("disposition")
            .and_then(Value::as_str)
            .unwrap_or("deny")
            .to_owned();

        if disposition != "deny"
            && disposition != "ask"
            && let Some(commit_vals) = Self::extract_commit_values(msg)
        {
            self.sequence_counter += 1;
            let c_seq = self.sequence_counter;
            let c_clock =
                json!({ "instance": self.instance_uuid, "lamport": c_seq, "step": c_seq });
            let c_payload = json!({
                "request": {
                    "requestId": format!("{req_id}-commit"),
                    "sessionId": session_id,
                    "timestampMs": now,
                },
                "caller": caller_obj,
                "extension": ext,
                "values": commit_vals,
            });
            let (c_dec, _) = evaluate_policy(
                self.policy.as_ref(),
                "steps/memoryStore",
                &c_payload,
                Some(&c_clock),
                None,
                Some(now),
                30_000,
                86_400_000,
                None,
            );
            self.record_disposition(&c_dec);
            let c_audit = self.append_session_audit(
                &audit_session_id,
                "steps/memoryStore",
                &c_payload,
                &c_dec,
                &c_clock,
            );
            if c_dec.get("disposition").and_then(Value::as_str) == Some("allow") {
                self.ingress_committed += 1;
                self.commits_allowed += 1;
                if let Some(cb) = on_commit_ingress {
                    cb(&commit_vals, ext);
                }
                if let Some(cb) = on_attributed_commit {
                    cb(&commit_vals, ext, &origin_attr);
                }
            } else {
                self.commits_denied += 1;
                return (
                    StatusCode::FORBIDDEN,
                    Self::jsonrpc_error(
                        rpc_id,
                        -32001,
                        "Commit denied by steps/memoryStore",
                        Some(json!({ "decision": c_dec, "audit": c_audit })),
                    ),
                    None,
                );
            }
        }

        let mut ask_id = String::new();
        if disposition == "ask" {
            ask_id = format!("ask-{seq}");
            let mut ask_val = json!({
                "askId": ask_id,
                "dispatchId": eff_dispatch_id,
                "sessionId": session_id,
                "hook": hook,
                "reason": decision.get("reason").cloned().unwrap_or(json!("")),
                "requestHash": audit_entry.get("requestHash").cloned().unwrap_or(Value::Null),
                "policyDigest": decision.get("policyDigest").cloned().unwrap_or(Value::Null),
                "preparer": preparer,
                "status": "pending",
            });
            if origin_attr.foreign_origin
                && let Some(ref oi) = origin_attr.origin_instance
                && let Some(map) = ask_val.as_object_mut()
            {
                map.insert("originInstance".to_owned(), json!(oi));
                map.insert("foreignOrigin".to_owned(), json!(true));
            }
            self.asks.insert(ask_id.clone(), ask_val);
            self.ask_order.push_back(ask_id.clone());
            while self.ask_order.len() > 256 {
                if let Some(old) = self.ask_order.pop_front() {
                    self.asks.remove(&old);
                }
            }
        }

        let task_id = format!("task-{seq}");
        let task_state = match disposition.as_str() {
            "ask" => "TASK_STATE_INPUT_REQUIRED",
            "deny" => "TASK_STATE_FAILED",
            _ => "TASK_STATE_COMPLETED",
        };
        let mut task_obj = json!({
            "id": task_id,
            "contextId": session_id,
            "status": { "state": task_state },
            "artifacts": [
                {
                    "artifactId": format!("art-{seq}"),
                    "parts": [{ "data": { "accepted": disposition == "allow", "disposition": disposition } }],
                    "metadata": { RE_EXTENSION_URI: ext },
                }
            ],
        });
        if origin_attr.foreign_origin
            && let Some(ref oi) = origin_attr.origin_instance
            && let Some(map) = task_obj.as_object_mut()
        {
            map.insert("originInstance".to_owned(), json!(oi));
            map.insert("foreignOrigin".to_owned(), json!(true));
        }
        self.tasks.insert(task_id.clone(), task_obj.clone());
        self.task_order.push_back(task_id.clone());
        while self.task_order.len() > 256 {
            if let Some(old) = self.task_order.pop_front() {
                self.tasks.remove(&old);
            }
        }

        if disposition != "deny"
            && let Some(frame_obj) = ext.get("frame").filter(|v| v.is_object())
        {
            let asset_id = frame_obj
                .get("assetId")
                .and_then(Value::as_str)
                .unwrap_or("");
            let cont_id = frame_obj
                .get("continuation")
                .and_then(|c| c.get("continuationId"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let (frame_key, owner_inst) = if let Some(ref oi) = origin_attr.origin_instance
                && origin_attr.foreign_origin
            {
                (format!("foreign:{oi}:{asset_id}:{cont_id}"), oi.clone())
            } else {
                (
                    format!("local:{asset_id}:{cont_id}"),
                    self.instance_uuid.clone(),
                )
            };
            let mut rec = json!({
                "ownerInstance": owner_inst,
                "foreignOrigin": origin_attr.foreign_origin,
                "taskId": task_id,
                "dispatchId": eff_dispatch_id,
                "sessionId": session_id,
                "frame": frame_obj.clone(),
            });
            if origin_attr.foreign_origin
                && let Some(ref oi) = origin_attr.origin_instance
                && let Some(map) = rec.as_object_mut()
            {
                map.insert("originInstance".to_owned(), json!(oi));
            }
            if !self.inbound_frames.contains_key(&frame_key) {
                self.inbound_frame_order.push_back(frame_key.clone());
            }
            self.inbound_frames.insert(frame_key, rec);
            while self.inbound_frame_order.len() > 256 {
                if let Some(old) = self.inbound_frame_order.pop_front() {
                    self.inbound_frames.remove(&old);
                }
            }
        }

        match disposition.as_str() {
            "deny" => (
                StatusCode::FORBIDDEN,
                Self::jsonrpc_error(
                    rpc_id,
                    -32001,
                    "Policy denied request",
                    Some(json!({ "decision": decision, "audit": audit_entry })),
                ),
                None,
            ),
            "ask" => {
                let d_upd = if dispatch_id.is_empty() {
                    None
                } else {
                    Some((dispatch_id, "parked".to_owned()))
                };
                let mut res = json!({
                    "task": task_obj,
                    "askId": ask_id,
                    "decision": decision,
                    "audit": audit_entry,
                });
                if origin_attr.foreign_origin
                    && let Some(ref oi) = origin_attr.origin_instance
                    && let Some(map) = res.as_object_mut()
                {
                    map.insert("originInstance".to_owned(), json!(oi));
                    map.insert("foreignOrigin".to_owned(), json!(true));
                }
                (StatusCode::OK, Self::jsonrpc_ok(rpc_id, res), d_upd)
            }
            _ => {
                let mut res = json!({
                    "task": task_obj,
                    "decision": decision,
                    "audit": audit_entry,
                });
                if origin_attr.foreign_origin
                    && let Some(ref oi) = origin_attr.origin_instance
                    && let Some(map) = res.as_object_mut()
                {
                    map.insert("originInstance".to_owned(), json!(oi));
                    map.insert("foreignOrigin".to_owned(), json!(true));
                }
                (StatusCode::OK, Self::jsonrpc_ok(rpc_id, res), None)
            }
        }
    }
}

// ── Axum Route Handlers ─────────────────────────────────────────────────────

pub(crate) async fn agent_card(State(pe): State<SharedPe>, headers: HeaderMap) -> Answer {
    let a2a = Arc::clone(&read(&pe)?.a2a);
    let base_url = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|h| format!("https://{h}"));
    let guard = a2a
        .lock()
        .map_err(|_| error_response(EngineError::internal("a2a lock poisoned")))?;
    Ok(Json(guard.agent_card(base_url.as_deref())))
}

pub(crate) async fn status(State(pe): State<SharedPe>) -> Answer {
    let a2a = Arc::clone(&read(&pe)?.a2a);
    let guard = a2a
        .lock()
        .map_err(|_| error_response(EngineError::internal("a2a lock poisoned")))?;
    Ok(Json(guard.status_json()))
}

pub(crate) async fn list_asks(
    State(pe): State<SharedPe>,
    axum::extract::Query(query): axum::extract::Query<HashMap<String, String>>,
) -> Answer {
    let a2a = Arc::clone(&read(&pe)?.a2a);
    let sf = query.get("status").map(String::as_str);
    let guard = a2a
        .lock()
        .map_err(|_| error_response(EngineError::internal("a2a lock poisoned")))?;
    Ok(Json(guard.list_asks(sf)))
}

pub(crate) async fn resolve_ask(
    State(pe): State<SharedPe>,
    Path(ask_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let body = body_of(&body)?;
    let a2a = Arc::clone(&read(&pe)?.a2a);
    let (status_code, resp_body, dispatch_update) = {
        let mut guard = a2a
            .lock()
            .map_err(|_| error_response(EngineError::internal("a2a lock poisoned")))?;
        guard.resolve_ask(&ask_id, &body)
    };
    if let Some((dispatch_id, next_st)) = dispatch_update
        && let Ok(mut engine) = write(&pe)
    {
        let _ = engine.update_dispatch_record(&dispatch_id, &json!({ "status": next_st }));
    }
    Ok((status_code, Json(resp_body)))
}

pub(crate) async fn rpc(
    State(pe): State<SharedPe>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let body = body_of(&body)?;
    let a2a = Arc::clone(&read(&pe)?.a2a);
    let mut pending_commit: Option<(Value, Value, OriginAttribution)> = None;
    let (status_code, resp_body, dispatch_update) = {
        let mut guard = a2a
            .lock()
            .map_err(|_| error_response(EngineError::internal("a2a lock poisoned")))?;
        let mut attr_cb = |vals: &Value, ext: &Value, origin: &OriginAttribution| {
            pending_commit = Some((vals.clone(), ext.clone(), origin.clone()));
        };
        guard.handle_rpc_with_attributed_commit(&headers, &body, None, Some(&mut attr_cb))
    };
    if let Some((vals, ext, origin)) = pending_commit
        && let Ok(mut engine) = write(&pe)
    {
        let _ = engine.register_a2a_ingress_source(
            &vals,
            &ext,
            origin.origin_instance.as_deref(),
            origin.foreign_origin,
        );
    }
    if let Some((dispatch_id, next_st)) = dispatch_update
        && let Ok(mut engine) = write(&pe)
    {
        let _ = engine.update_dispatch_record(&dispatch_id, &json!({ "status": next_st }));
    }
    Ok((status_code, Json(resp_body)))
}

#[allow(dead_code)]
pub(crate) async fn dispatch_a2a(pe: &SharedPe, request: &Value) -> Result<Value, String> {
    let a2a = Arc::clone(&read(pe).map_err(|e| e.1.to_string())?.a2a);
    let prep = {
        let mut guard = a2a.lock().map_err(|_| "a2a lock poisoned".to_owned())?;
        match guard.prepare_dispatch(request) {
            Ok(p) => p,
            Err(early) => {
                drop(guard);
                if let (Some(d), Some(st)) = (
                    early.get("dispatchId").and_then(Value::as_str),
                    early.get("status").and_then(Value::as_str),
                ) && let Ok(mut engine) = write(pe)
                {
                    let _ = engine.update_dispatch_record(d, &json!({ "status": st }));
                }
                return Ok(early);
            }
        }
    };
    let target_url = prep["targetUrl"].as_str().unwrap_or("").to_owned();
    let lane_ok = crate::tls::lane_on();
    let refusal = A2AService::tls_refusal(&target_url, A2AService::re_tls_on(), lane_ok);
    let (out, upd) = if let Some(refusal) = refusal {
        let mut guard = a2a.lock().map_err(|_| "a2a lock poisoned".to_owned())?;
        guard.fail_prepared(&prep, refusal)
    } else {
        // § 7.4: POST to <targetUrl>/a2a.
        let endpoint = prep["endpoint"].as_str().unwrap_or("").to_owned();
        let rpc = prep["rpc"].clone();
        let hdrs = [
            ("A2A-Version", "1.0".to_owned()),
            ("A2A-Extensions", RE_EXTENSION_URI.to_owned()),
        ];
        let resp_res = super::client::request(
            axum::http::Method::POST,
            &endpoint,
            &hdrs,
            Some(rpc.to_string()),
        )
        .await
        .and_then(|bytes| {
            serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("invalid JSON: {e}"))
        });
        let mut guard = a2a.lock().map_err(|_| "a2a lock poisoned".to_owned())?;
        guard.finish_dispatch(&prep, resp_res)
    };
    if let Some((d, st)) = upd
        && let Ok(mut engine) = write(pe)
    {
        let _ = engine.update_dispatch_record(&d, &json!({ "status": st }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn jcs_audit_chain_and_verdict_signing_match_golden_fixtures() {
        let jcs_input: Value = serde_json::from_str(
            r#"{"z":1.0,"a":"café","b":-0.0,"nested":{"k2":[true,false,null],"k1":42}}"#,
        )
        .unwrap();
        assert_eq!(
            jcs(&jcs_input),
            r#"{"a":"café","b":0,"nested":{"k1":42,"k2":[true,false,null]},"z":1}"#
        );
        assert_eq!(
            sha256_jcs(&jcs_input),
            "3e6913e93d2d99c64a89dac3380ae67e749407faeabdb3d2baedde717fc19b4c"
        );

        let master_key = sha256_raw(b"re-a2a-v0.1-fixture-master");
        let instance_key = sha256_raw(b"re-a2a-v0.1-fixture-instance");
        let session_key = derive_session_key(&master_key, "disp-42");
        let steps: Vec<Value> = serde_json::from_str(
            r#"[
                {"hook":"steps/sessionStart","disposition":"allow","reason":"session-open","policyDigest":"cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3","klineRef":"kline-ifrs-99","clock":{"instance":"inst-cpp-1-0001","lamport":100,"step":1},"requestPayload":{"sessionId":"disp-42","step":1},"entry":{"event":"sessionStart"}},
                {"hook":"steps/sessionEnd","disposition":"allow","reason":"session-seal","policyDigest":"cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3","klineRef":"kline-ifrs-99","clock":{"instance":"inst-cpp-1-0001","lamport":105,"step":2},"requestPayload":{"sessionId":"disp-42","step":2},"entry":{"event":"sessionEnd"}}
            ]"#,
        )
        .unwrap();

        let chain = build_audit_chain(&steps, Some(&session_key));
        assert_eq!(chain.len(), 2);
        assert_eq!(
            chain[0]["chainHash"],
            "a1b1d844757e959b534cb1efd97c1dd4544ad551bf91b17b31ca1608cc65513c"
        );
        assert_eq!(
            chain[0]["signature"],
            "ad12c69b15e410c3ad51921c61d91c9994fddd5c3884a68bdcc0170dddfc74b4"
        );
        assert_eq!(
            chain[1]["chainHash"],
            "b49bf9e3393a17b62849d78198f62d1aa1cb7c4e43fbdc6b7d6f48ab1a696c17"
        );
        assert_eq!(
            chain[1]["signature"],
            "ed40a9cfe63762a0181afd5e497d19cafaab542be4827383f806d7c2299247d4"
        );
        assert!(verify_audit_chain(&chain, Some(&session_key)).is_empty());

        let mut tampered = chain.clone();
        tampered[0]["signature"] = json!("f".repeat(64));
        assert!(!verify_audit_chain(&tampered, Some(&session_key)).is_empty());

        let vote = json!({
            "voteId": "vote-77",
            "instanceUuid": "inst-cpp-1-0001",
            "corpusDigest": "c".repeat(64),
            "contextDigest": "d".repeat(64),
            "verdict": "allow",
            "chainHash": chain[1]["chainHash"],
        });
        let sig = sign_instance_verdict(&instance_key, &vote);
        assert_eq!(
            sig,
            "2c6818d8dd9bb442fdcc2b9dd1a93ffece8209e4bdf8b89c6e6dd1476d531479"
        );
        assert!(verify_instance_verdict(&instance_key, &vote, &sig));
        assert!(!verify_instance_verdict(
            &instance_key,
            &vote,
            &"0".repeat(64)
        ));
    }

    #[test]
    fn policy_evaluator_matches_golden_and_negative_fixtures() {
        let clock = json!({ "instance": "inst-cpp-1-0001", "lamport": 200, "step": 3 });
        let pol: Value = serde_json::from_str(
            r#"{
                "policyVersion":"re-a2a-policy-v0.1",
                "default":{"disposition":"deny","reason":"no-rule"},
                "rules":[
                    {"id":"allow-reply-from-langstack","hook":"steps/userMessage",
                     "when":{"all":[{"field":"caller.service","op":"eq","value":"localLangChainStack"},{"field":"extension.dispatch.skill","op":"in","value":["re.reply"]}]},
                     "then":{"disposition":"allow","reason":"langstack-reply"}},
                    {"id":"ask-high-risk-trigger","hook":"steps/agentTrigger",
                     "when":{"field":"target.tier","op":"eq","value":"privileged"},
                     "then":{"disposition":"ask","reason":"requires-distinct-approver"}},
                    {"id":"allow-commit","hook":"steps/memoryStore",
                     "when":{"field":"caller.service","op":"eq","value":"localLangChainStack"},
                     "then":{"disposition":"allow","reason":"commit-ok"}}
                ]
            }"#,
        )
        .unwrap();
        assert!(validate_policy(&pol, false).is_empty());
        assert_eq!(
            policy_digest(&pol),
            "cb61a963c6ded526ee784279f6f574760425049326c8a5331d8e4cada93861f3"
        );

        let (d1, _) = evaluate_policy(
            Some(&pol),
            "steps/userMessage",
            &json!({"request":{"requestId":"req-1","sessionId":"disp-42"},"caller":{"service":"localLangChainStack"},"extension":{"dispatch":{"skill":"re.reply"}}}),
            Some(&clock),
            None,
            None,
            30_000,
            86_400_000,
            None,
        );
        assert_eq!(d1["disposition"], "allow");
        assert_eq!(d1["reason"], "langstack-reply");

        let (d2, _) = evaluate_policy(
            Some(&pol),
            "steps/agentTrigger",
            &json!({"request":{"requestId":"req-2","sessionId":"disp-42"},"target":{"tier":"privileged"}}),
            Some(&clock),
            None,
            None,
            30_000,
            86_400_000,
            None,
        );
        assert_eq!(d2["disposition"], "ask");

        let (d3, _) = evaluate_policy(
            Some(&pol),
            "steps/userMessage",
            &json!({"request":{"requestId":"req-3","sessionId":"disp-42"},"caller":{"service":"other"}}),
            Some(&clock),
            None,
            None,
            30_000,
            86_400_000,
            None,
        );
        assert_eq!(d3["disposition"], "deny");

        let (d4, eff) = evaluate_policy(
            Some(&pol),
            "steps/memoryStore",
            &json!({"request":{"requestId":"req-4","sessionId":"disp-42"},"caller":{"service":"localLangChainStack"},"values":{"risk":0.75}}),
            Some(&clock),
            None,
            None,
            30_000,
            86_400_000,
            None,
        );
        assert_eq!(d4["disposition"], "allow");
        assert_eq!(eff["values"]["risk"], 0.75);

        let (fc, _) = evaluate_policy(
            None,
            "steps/userMessage",
            &json!({}),
            None,
            None,
            None,
            30_000,
            86_400_000,
            None,
        );
        assert_eq!(fc["reason"], "missing_policy_fail_closed");

        let bad_mod = json!({
            "policyVersion": "re-a2a-policy-v0.1",
            "default": {"disposition": "deny", "reason": "no-rule"},
            "rules": [
                {"id": "b1", "hook": "steps/memoryStore", "when": {"field": "caller.service", "op": "eq", "value": "localLangChainStack"}, "then": {"disposition": "modify", "redact": ["prompt.text"]}},
                {"id": "b2", "hook": "steps/userMessage", "when": {"field": "caller.service", "op": "eq", "value": "localLangChainStack"}, "then": {"disposition": "modify", "redact": ["values.risk"]}}
            ]
        });
        assert!(!validate_policy(&bad_mod, false).is_empty());
        assert_eq!(
            evaluate_policy(Some(&bad_mod), "steps/memoryStore", &json!({"request":{"requestId":"m1","sessionId":"s2"},"caller":{"service":"localLangChainStack"}}), None, None, None, 30_000, 86_400_000, None).0["reason"],
            "modify_unsupported"
        );
        assert_eq!(
            evaluate_policy(Some(&bad_mod), "steps/userMessage", &json!({"request":{"requestId":"m2","sessionId":"s2"},"caller":{"service":"localLangChainStack"}}), None, None, None, 30_000, 86_400_000, None).0["reason"],
            "modify_immutable_field_refused"
        );

        let bad_sla = json!({
            "policyVersion": "re-a2a-policy-v0.1",
            "default": {"disposition": "deny"},
            "rules": [{"id": "bad", "hook": "steps/agentTrigger", "when": {"field": "slaSeconds", "op": "eq", "value": 60}, "then": {"disposition": "allow"}}]
        });
        assert!(!validate_policy(&bad_sla, false).is_empty());

        let mut rc = ReplayCache::default();
        let r_pol = json!({
            "policyVersion": "re-a2a-policy-v0.1",
            "default": {"disposition": "deny", "reason": "no-rule"},
            "rules": [{"id": "ok", "hook": "steps/userMessage", "when": {"field": "caller.service", "op": "eq", "value": "localLangChainStack"}, "then": {"disposition": "allow", "reason": "ok"}}]
        });
        let p1 = json!({"request":{"requestId":"r1","sessionId":"sr","nonce":"n1","timestampMs":1765056000000_i64},"caller":{"service":"localLangChainStack"}});
        let p_skew = json!({"request":{"requestId":"r2","sessionId":"sr","nonce":"n2","timestampMs":1765055000000_i64},"caller":{"service":"localLangChainStack"}});
        assert_eq!(
            evaluate_policy(
                Some(&r_pol),
                "steps/userMessage",
                &p1,
                None,
                Some(&mut rc),
                Some(1_765_056_000_000),
                30_000,
                86_400_000,
                None
            )
            .0["disposition"],
            "allow"
        );
        assert_eq!(
            evaluate_policy(
                Some(&r_pol),
                "steps/userMessage",
                &p1,
                None,
                Some(&mut rc),
                Some(1_765_056_000_000),
                30_000,
                86_400_000,
                None
            )
            .0["reason"],
            "replay_detected"
        );
        assert_eq!(
            evaluate_policy(
                Some(&r_pol),
                "steps/userMessage",
                &p_skew,
                None,
                Some(&mut rc),
                Some(1_765_056_000_000),
                30_000,
                86_400_000,
                None
            )
            .0["reason"],
            "clock_skew"
        );
    }

    #[tokio::test]
    async fn k2_routes_enforce_distinct_approver_and_asks_lifecycle() {
        let app = pe_app(PerceptionEngine::new(4));

        let card_req = Request::builder()
            .method("GET")
            .uri("/.well-known/agent-card.json")
            .body(Body::empty())
            .unwrap();
        let card_resp = app.clone().oneshot(card_req).await.unwrap();
        assert_eq!(card_resp.status(), StatusCode::OK);
        let card_json: Value =
            serde_json::from_slice(&to_bytes(card_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(card_json["version"], "1.0.1");

        let ask_req = Request::builder()
            .method("POST")
            .uri("/a2a")
            .header("content-type", "application/json")
            .header("a2a-version", "1.0")
            .header("a2a-extensions", RE_EXTENSION_URI)
            .body(Body::from(json!({
                "jsonrpc": "2.0", "id": "rpc-1", "method": "message/send",
                "params": {"message": {"messageId": "m-1", "contextId": "sess-1",
                    "metadata": {RE_EXTENSION_URI: {"dispatch": {"dispatchId": "d-1", "preparer": "prep-1", "requiresApproval": true}}}}}
            }).to_string()))
            .unwrap();
        let ask_resp = app.clone().oneshot(ask_req).await.unwrap();
        assert_eq!(ask_resp.status(), StatusCode::OK);
        let ask_json: Value =
            serde_json::from_slice(&to_bytes(ask_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let ask_id = ask_json["result"]["askId"].as_str().unwrap().to_owned();

        let self_req = Request::builder()
            .method("POST")
            .uri(format!("/api/integrations/a2a/asks/{ask_id}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"decision":"approve","approver":"prep-1"}).to_string(),
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(self_req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let ok_req = Request::builder()
            .method("POST")
            .uri(format!("/api/integrations/a2a/asks/{ask_id}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"decision":"approve","approver":"rev-2"}).to_string(),
            ))
            .unwrap();
        let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
    }

    #[test]
    fn k4_to_k11_remainder_and_telemetry() {
        let dir_path = std::env::temp_dir().join("rust_a2a_k6_dir.json");
        std::fs::write(
            &dir_path,
            r#"{"a2a":{"agents":{"localLangChainStack":{"url":"https://127.0.0.1:8090","mtls":true}}}}"#,
        )
        .unwrap();
        let mut svc = A2AService::from_environment("inst-rust-k4-0001".to_owned(), 5500);
        svc.load_directory(Some(dir_path.to_str().unwrap()));
        let _ = std::fs::remove_file(&dir_path);

        assert_eq!(
            svc.resolve_agent("localLangChainStack")
                .and_then(|v| v.get("url"))
                .and_then(Value::as_str),
            Some("https://127.0.0.1:8090")
        );
        assert!(svc.resolve_agent("missing-agent").is_none());

        let mut events: Vec<(String, String)> = Vec::new();
        let mut seen_url = String::new();
        let mut seen_msg_id = String::new();
        let mut cb = |d: &str, s: &str| events.push((d.to_owned(), s.to_owned()));
        let d_ok = svc.dispatch_a2a_with_transport(
            &json!({"dispatchId": "disp-k4-1", "agentId": "localLangChainStack", "skill": "ifrs-steward"}),
            Some(&mut cb),
            Some(|url: &str, _hdrs: &[(&str, &str)], rpc: &Value| {
                seen_url = url.to_owned();
                seen_msg_id = rpc["params"]["message"]["messageId"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned();
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": rpc["id"],
                    "result": { "task": { "id": "remote-rust-1", "status": { "state": "TASK_STATE_COMPLETED" } } }
                }))
            }),
        );
        assert_eq!(d_ok["status"], "delivered");
        assert_eq!(seen_url, "https://127.0.0.1:8090");
        assert_eq!(seen_msg_id, "re:inst-rust-k4-0001:disp-k4-1:1");
        assert_eq!(
            events.last(),
            Some(&("disp-k4-1".to_owned(), "delivered".to_owned()))
        );

        let d_ask = svc.dispatch_a2a_with_transport::<fn(&str, &[(&str, &str)], &Value) -> Result<Value, String>>(
            &json!({"dispatchId": "disp-k4-ask", "agentId": "localLangChainStack", "requiresApproval": true}),
            None,
            None,
        );
        assert_eq!(d_ask["status"], "parked");

        let mut hdrs = HeaderMap::new();
        hdrs.insert("a2a-version", "1.0".parse().unwrap());
        hdrs.insert("a2a-extensions", RE_EXTENSION_URI.parse().unwrap());
        let bad_frame = json!({
            "jsonrpc": "2.0", "id": "k5-bad", "method": "SendMessage",
            "params": {"message": {"messageId": "m-k5-bad",
                "metadata": {RE_EXTENSION_URI: {"profile": ["frame"], "frame": {"assetId": "a1"}}}}}
        });
        assert_eq!(svc.handle_rpc(&hdrs, &bad_frame).0, StatusCode::BAD_REQUEST);

        let mut commits = 0usize;
        let good_commit = json!({
            "jsonrpc": "2.0", "id": "k5-good", "method": "SendMessage",
            "params": {"message": {
                "messageId": "m-k5-good", "contextId": "sess-k5",
                "parts": [{"data": {"values": {"risk": 0.25}}}],
                "metadata": {RE_EXTENSION_URI: {
                    "profile": ["dispatch", "frame"],
                    "dispatch": {"dispatchId": "d-k5-good"},
                    "frame": {"assetId": "asset-k5", "continuation": {"continuationId": "k1", "generation": 1}}
                }}
            }}
        });
        let mut commit_cb = |_v: &Value, _ext: &Value| commits += 1;
        let good_res = svc.handle_rpc_with_commit(&hdrs, &good_commit, Some(&mut commit_cb));
        assert_eq!(good_res.0, StatusCode::OK);
        assert_eq!(commits, 1);

        let exec = |m: &str, _p: &Value| json!({ "method": m, "ok": true });
        let mcp_res = svc.wrap_mcp_call(
            "sess-mcp",
            "resources/read",
            Some(&json!({ "uri": "https://pod.test/a.ttl" })),
            Some(&exec),
        );
        assert_eq!(mcp_res["allowed"], true);
        assert_eq!(mcp_res["hook"], "protocols/MCP/resources/read");

        let st = svc.status_json();
        assert!(st["telemetry"]["dispatchesTotal"].as_u64().unwrap_or(0) >= 2);
        assert!(st["telemetry"]["mcpCallsTotal"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(st["agbom"]["mcpWrapped"], true);
    }

    /// RealityEngine_CI#1226 (owner ruling 2026-12-29): the built-in default is
    /// A2A_FRAMEWORK_SPEC § 7.2's document, pinned by golden vector V-G6.
    #[test]
    fn default_policy_is_the_spec_document() {
        assert_eq!(
            policy_digest(&default_policy()),
            "f01637e5cc69704e65bab224499794708f55abb727ef1cdb955190055963d348"
        );
        let clock = json!({"instance": "inst-cpp-1-0001", "lamport": 300, "step": 1});
        for hook in [
            "steps/agentTrigger",
            "steps/userMessage",
            "steps/toolCallRequest",
            "steps/memoryStore",
        ] {
            for req in [true, false] {
                let payload = json!({
                    "request": {"requestId": "req-default", "sessionId": "disp-default"},
                    "caller": {"service": "localLangChainStack"},
                    "extension": {"dispatch": {"dispatchId": "disp-default", "requiresApproval": req}},
                });
                let (rec, _) = evaluate_policy(
                    Some(&default_policy()),
                    hook,
                    &payload,
                    Some(&clock),
                    None,
                    None,
                    30_000,
                    86_400_000,
                    None,
                );
                let want = if req && hook != "steps/memoryStore" {
                    "ask"
                } else {
                    "allow"
                };
                assert_eq!(rec["disposition"], want, "{hook} requiresApproval={req}");
            }
        }
    }

    /// RealityEngine_CI#1226: a2a/status has exactly SURFACE_SPEC's key sets;
    /// policyError appears only when a configured policy failed to load.
    #[test]
    fn status_shape_is_the_spec_union() {
        let keys = |v: &Value| {
            v.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut svc = A2AService::from_environment("inst-rust-status-0001".to_owned(), 5500);
        svc.policy_error = None;
        let st = svc.status_json();
        assert_eq!(
            keys(&st),
            "a2aVersion,acsVersion,agbom,directory,enabled,instanceUuid,openSessions,participation,policyDigest,reA2aVersion,telemetry"
        );
        assert_eq!(
            keys(&st["agbom"]),
            "a2aVersion,acsVersion,boundaryTlsProfile,directoryAgents,mcpWrapped,policyDigest,reA2aVersion,tlsProfile"
        );
        assert_eq!(
            keys(&st["telemetry"]),
            "commitsAllowed,commitsDenied,decisionsAllow,decisionsAsk,decisionsDeny,dispatchesDelivered,dispatchesFailed,dispatchesParked,dispatchesTotal,ingressCommitted,ingressTotal,mcpCallsTotal"
        );
        svc.policy_error = Some("Cannot open RE_A2A_POLICY_PATH".to_owned());
        assert!(svc.status_json()["policyError"].is_string());
    }
    /// RealityEngine_CI#1229, A2A § 7.3 (golden vector V-G7): the five
    /// pre-send hooks are decided in order; deny/ask/defer stop the dispatch at
    /// that hook and no later hook is decided; modify carries its redaction on.
    #[test]
    fn egress_pre_send_sequence_1229() {
        let rule = |disp: &str, hook: &str, extra: Value| {
            let short = hook.trim_start_matches("steps/");
            let mut then = json!({ "disposition": disp, "reason": format!("{disp}-at-{short}") });
            if let Value::Object(m) = extra {
                for (k, v) in m {
                    then[k] = v;
                }
            }
            json!({ "id": format!("{disp}-{short}"), "hook": hook,
                "when": { "field": "extension.dispatch.skill", "op": "eq", "value": format!("{disp}@{short}") },
                "then": then })
        };
        let mut rules: Vec<Value> = EGRESS_PRE_SEND_HOOKS
            .iter()
            .map(|h| rule("deny", h, json!({})))
            .collect();
        rules.push(rule("ask", "steps/agentTrigger", json!({})));
        rules.push(rule("defer", "steps/turnStart", json!({ "deferMs": 5000 })));
        rules.push(rule(
            "modify",
            "steps/userMessage",
            json!({ "redact": ["prompt.text"] }),
        ));
        rules.push(
            json!({ "id": "deny-redacted-prompt", "hook": "steps/toolCallRequest",
            "when": { "field": "prompt.text", "op": "eq", "value": "[REDACTED]" },
            "then": { "disposition": "deny", "reason": "saw-redacted-prompt" } }),
        );
        let policy = json!({ "policyVersion": "re-a2a-policy-v0.1",
            "default": { "disposition": "allow", "reason": "default-allow" }, "rules": rules });
        assert_eq!(
            policy_digest(&policy),
            "f9e51d27c0d3859f2049a94da3c1d4bdbbb7f0ea4aee2f96ba42e00f73146bb6"
        );
        let mut svc = A2AService::from_environment("inst-rust-1229".to_owned(), 5500);
        svc.policy_digest = Some(policy_digest(&policy));
        svc.policy = Some(policy);
        let mut n = 0;
        let mut dispatch = |svc: &mut A2AService, skill: &str| {
            n += 1;
            svc.dispatch_a2a_with_transport(
                &json!({ "dispatchId": format!("disp-1229-{n}"), "targetUrl": "https://agent.localhost/a2a",
                    "agentId": "agent-1", "skill": skill }),
                None,
                Some(|_: &str, _: &[(&str, &str)], rpc: &Value| {
                    Ok(json!({ "jsonrpc": "2.0", "id": rpc["id"],
                        "result": { "task": { "id": "t", "status": { "state": "TASK_STATE_COMPLETED" } } } }))
                }),
            )
        };
        let before = svc.decisions_allow;
        assert_eq!(dispatch(&mut svc, "respond")["status"], "delivered");
        assert_eq!(
            svc.decisions_allow - before,
            6,
            "all-allow decides the five pre-send hooks and toolCallResult"
        );
        for (i, h) in EGRESS_PRE_SEND_HOOKS.iter().enumerate() {
            let short = h.trim_start_matches("steps/");
            let before = svc.decisions_allow;
            let out = dispatch(&mut svc, &format!("deny@{short}"));
            assert_eq!(out["status"], "failed", "deny at {h}");
            assert_eq!(out["error"], format!("acs:deny:{h}:deny-at-{short}"));
            assert_eq!(
                svc.decisions_allow - before,
                i as u64,
                "allows before deny at {h}"
            );
        }
        let before = svc.decisions_allow;
        let asked = dispatch(&mut svc, "ask@agentTrigger");
        assert_eq!(asked["status"], "parked");
        let ask_id = asked["askId"].as_str().unwrap().to_owned();
        assert_eq!(svc.asks[&ask_id]["hook"], "steps/agentTrigger");
        assert_eq!(svc.decisions_allow - before, 1);
        let before = svc.decisions_allow;
        let deferred = dispatch(&mut svc, "defer@turnStart");
        assert_eq!(deferred["status"], "parked");
        assert_eq!(deferred["decision"]["hook"], "steps/turnStart");
        assert_eq!(svc.decisions_allow - before, 3);
        assert_eq!(
            dispatch(&mut svc, "modify@userMessage")["error"],
            "acs:deny:steps/toolCallRequest:saw-redacted-prompt"
        );
        // § 7.4: the message, the reply mapping, toolCallResult and the result object.
        for (state, status, error) in [
            ("TASK_STATE_COMPLETED", "delivered", None),
            ("TASK_STATE_INPUT_REQUIRED", "parked", None),
            ("TASK_STATE_CANCELED", "failed", Some("a2a:canceled")),
            ("TASK_STATE_REJECTED", "failed", Some("a2a:rejected")),
            (
                "TASK_STATE_WORKING",
                "failed",
                Some("a2a:failed:TASK_STATE_WORKING"),
            ),
        ] {
            let mut sent = Value::Null;
            let out = svc.dispatch_a2a_with_transport(
                &json!({ "dispatchId": format!("disp-1229-{state}"), "targetUrl": "https://agent.localhost/a2a" }),
                None,
                Some(|_: &str, _: &[(&str, &str)], rpc: &Value| {
                    sent = rpc.clone();
                    Ok(json!({ "jsonrpc": "2.0", "id": rpc["id"],
                        "result": { "task": { "id": format!("t-{state}"), "status": { "state": state } } } }))
                }),
            );
            assert_eq!(out["status"], status, "reply {state}");
            assert_eq!(out["error"].as_str(), error, "reply {state}");
            assert_eq!(out["taskId"], format!("t-{state}"));
            assert_eq!(out["providerReceipt"]["externalRunId"], out["taskId"]);
            assert_eq!(out["providerReceipt"]["chainHash"], out["chainHash"]);
            assert_eq!(sent["method"], "SendMessage");
            assert_eq!(sent["params"]["message"]["role"], "ROLE_USER");
            assert_eq!(
                sent["params"]["message"]["parts"][0]["text"],
                "Execute RealityEngine step"
            );
        }
        assert_eq!(
            svc.dispatch_a2a_with_transport::<fn(&str, &[(&str, &str)], &Value) -> Result<Value, String>>(
                &json!({ "targetUrl": "https://agent.localhost/a2a" }), None, None)["error"],
            "dispatchId is required"
        );
        assert_eq!(
            svc.dispatch_a2a_with_transport::<fn(&str, &[(&str, &str)], &Value) -> Result<Value, String>>(
                &json!({ "dispatchId": "d-x", "agentId": "nobody" }), None, None)["error"],
            "agent_directory_unresolved"
        );
        svc.policy = Some(json!({ "policyVersion": "re-a2a-policy-v0.1",
            "default": { "disposition": "allow", "reason": "default-allow" },
            "rules": [{ "id": "deny-result", "hook": "steps/toolCallResult",
                "when": { "field": "ledgerStatus", "op": "eq", "value": "delivered" },
                "then": { "disposition": "deny", "reason": "no-results" } }] }));
        let denied = svc.dispatch_a2a_with_transport(
            &json!({ "dispatchId": "d-deny-result", "targetUrl": "https://agent.localhost/a2a" }),
            None,
            Some(|_: &str, _: &[(&str, &str)], rpc: &Value| {
                Ok(json!({ "jsonrpc": "2.0", "id": rpc["id"],
                    "result": { "task": { "id": "t", "status": { "state": "TASK_STATE_COMPLETED" } } } }))
            }),
        );
        assert_eq!(denied["status"], "failed");
        assert_eq!(denied["error"], "acs:deny:steps/toolCallResult");
    }

    #[test]
    fn vx2_extension_credential_leak_check_covers_aauth_and_jwk_d() {
        let mut svc = A2AService::from_environment("inst-rust-vx2".into(), 5800);
        let mut headers = HeaderMap::new();
        headers.insert("a2a-version", "1.0".parse().unwrap());
        headers.insert("a2a-extensions", RE_EXTENSION_URI.parse().unwrap());

        let leak_cases = [
            (
                "token key",
                json!({"frame": {"capabilityScope": {"token": "secret-bearer-leak"}}}),
            ),
            (
                "bearerToken key",
                json!({"bearerToken": "secret-bearer-leak"}),
            ),
            (
                "accessToken key",
                json!({"frame": {"accessToken": "opaque-access-leak"}}),
            ),
            (
                "signature-key",
                json!({"frame": {"signature-key": "sig=jwt; jwt=\"eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln\""}}),
            ),
            (
                "aauthAccess",
                json!({"frame": {"capabilityScope": {"aauthAccess": "eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln"}}}),
            ),
            (
                "signature-input",
                json!({"dispatch": {"signature-input": "sig=(\"@method\")"}}),
            ),
            (
                "private_key",
                json!({"dispatch": {"private_key": "raw-key"}}),
            ),
            (
                "private JWK kty+d",
                json!({"dispatch": {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": "pub", "d": "priv"}}}),
            ),
            (
                "Authorization header",
                json!({"headers": {"Authorization": "Bearer leaked-header"}}),
            ),
            (
                "compact JWT string",
                json!({"dispatch": {"note": "eyJhbGciOiJFZDI1NTE5In0.eyJzdWIiOiJhIn0.c2ln"}}),
            ),
            (
                "Bearer string",
                json!({"dispatch": {"note": "Bearer leaked-value"}}),
            ),
            (
                "sig=jwt; string",
                json!({"dispatch": {"note": "sig=jwt; jwt=\"abc\""}}),
            ),
            (
                "ASCII uppercase TOKEN",
                json!({"dispatch": {"TOKEN": "secret"}}),
            ),
            (
                "ASCII uppercase SIG=JWT;",
                json!({"dispatch": {"note": "SIG=JWT; jwt=\"abc\""}}),
            ),
        ];
        for (label, ext) in leak_cases {
            let rpc = json!({
                "jsonrpc": "2.0",
                "id": "rpc-vx2",
                "method": "message/send",
                "params": {"message": {"messageId": "m-vx2", "contextId": "s-vx2", "metadata": {RE_EXTENSION_URI: ext}}}
            });
            let (st, _, _) = svc.handle_rpc(&headers, &rpc);
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "V-X2 case '{label}' must be refused 400"
            );
        }

        // CI#1270: ASCII-only case folding — non-ASCII Kelvin sign (U+212A) and
        // Turkish dotted-I (U+0130) must NOT fold into forbidden ASCII keys/snippets.
        let allowed_non_ascii = [
            (
                "Kelvin sign toKen",
                json!({"dispatch": {"dispatchId": "d-vx2-u1", "to\u{212A}en": "not-a-credential"}}),
            ),
            (
                "Kelvin sign Kty+d",
                json!({"dispatch": {"dispatchId": "d-vx2-u2", "jwk": {"\u{212A}ty": "OKP", "d": "not-a-jwk"}}}),
            ),
            (
                "Turkish dotted-I key and string",
                json!({"dispatch": {"dispatchId": "d-vx2-u3", "author\u{0130}zation": "s\u{0130}g=jwt; note"}}),
            ),
        ];
        for (idx, (label, ext)) in allowed_non_ascii.iter().enumerate() {
            assert!(
                !A2AService::contains_forbidden_token_key(ext),
                "V-X2 ASCII-only folding must allow '{label}'"
            );
            let rpc = json!({
                "jsonrpc": "2.0",
                "id": format!("rpc-vx2-u-{idx}"),
                "method": "message/send",
                "params": {"message": {"messageId": format!("m-vx2-u-{idx}"), "contextId": format!("s-vx2-u-{idx}"), "metadata": {RE_EXTENSION_URI: ext}}}
            });
            let (st, _, _) = svc.handle_rpc(&headers, &rpc);
            assert_eq!(
                st,
                StatusCode::OK,
                "V-X2 ASCII-only folding '{label}' must pass 200"
            );
        }

        let clean_ext = json!({
            "profile": ["dispatch", "frame"],
            "dispatch": {"dispatchId": "d-clean", "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "pub"}},
            "frame": {"assetId": "asset-1", "continuation": {"continuationId": "k-1"}, "generation": 1, "echo": {"tag": "e1"}, "capabilityScope": {"frameId": "asset-1", "scopes": ["pod:read"]}}
        });
        assert!(
            !A2AService::contains_forbidden_token_key(&clean_ext),
            "Clean extension with public JWK (no d) must not be flagged"
        );
        let clean_rpc = json!({
            "jsonrpc": "2.0",
            "id": "rpc-vx2-clean",
            "method": "message/send",
            "params": {"message": {"messageId": "m-vx2-clean", "contextId": "s-vx2-clean", "metadata": {RE_EXTENSION_URI: clean_ext}}}
        });
        let (clean_st, _, _) = svc.handle_rpc(&headers, &clean_rpc);
        assert_eq!(
            clean_st,
            StatusCode::OK,
            "Clean extension with public JWK (no d) must pass"
        );
    }

    #[test]
    fn aauth_16_foreign_origin_attribution_152() {
        let own_uuid = "11111111-1111-4111-8111-111111111111";
        let foreign_uuid_a = "22222222-2222-4222-8222-222222222222";
        let foreign_urn_a = format!("urn:uuid:{foreign_uuid_a}");
        let foreign_uuid_b = "33333333-3333-4333-8333-333333333333";
        let foreign_urn_b = format!("urn:uuid:{foreign_uuid_b}");
        let preserved_inst = "44444444-4444-4444-8444-444444444444";

        let mut svc = A2AService::from_environment(own_uuid.to_owned(), 5800);
        svc.policy = Some(default_policy());
        let mut pe = PerceptionEngine::new(8);

        // Seed locally owned Source "asset-shared"
        pe.add_source(sources::Source {
            id: "asset-shared".to_owned(),
            name: "local-asset-shared".to_owned(),
            region: sources::Region {
                offset: 0,
                length: 1,
            },
            active: true,
            activated_at: 0,
            detail: sources::Detail::Sensor {
                sensor_id: "asset-shared".to_owned(),
                last_value: vec![0.9],
                last_updated: Some(sources::now()),
                ttl_ms: 30000,
                origin: "localai".to_owned(),
                origin_instance: String::new(),
                foreign_origin: false,
            },
        });

        let make_rpc = |id: &str,
                        asset_id: &str,
                        cont_id: &str,
                        generation: i64,
                        frame_inst: &str,
                        val: f64,
                        req_app: bool| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": format!("m-{id}"),
                        "contextId": "sess-shared",
                        "parts": [{ "data": { "values": { "score": val } } }],
                        "metadata": {
                            RE_EXTENSION_URI: {
                                "profile": ["dispatch", "frame"],
                                "dispatch": {
                                    "dispatchId": format!("disp-{id}"),
                                    "sensorId": asset_id,
                                    "requiresApproval": req_app,
                                },
                                "frame": {
                                    "assetId": asset_id,
                                    "instanceUuid": frame_inst,
                                    "continuation": { "continuationId": cont_id, "generation": generation },
                                },
                            }
                        }
                    }
                }
            })
        };

        let make_hdrs = |pairs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            h.insert("a2a-version", "1.0".parse().unwrap());
            h.insert("a2a-extensions", RE_EXTENSION_URI.parse().unwrap());
            for &(k, v) in pairs {
                h.insert(
                    axum::http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    v.parse().unwrap(),
                );
            }
            h
        };

        let call_rpc =
            |svc: &mut A2AService, pe: &mut PerceptionEngine, hdrs: &HeaderMap, body: &Value| {
                let mut commit_cb = |vals: &Value, ext: &Value, origin: &OriginAttribution| {
                    let _ = pe.register_a2a_ingress_source(
                        vals,
                        ext,
                        origin.origin_instance.as_deref(),
                        origin.foreign_origin,
                    );
                };
                svc.handle_rpc_with_attributed_commit(hdrs, body, None, Some(&mut commit_cb))
            };

        // 1. Own-instance ingress
        let local_hdrs = make_hdrs(&[("x-aauth-verified", "true")]);
        let (st, res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &local_hdrs,
            &make_rpc("local-1", "asset-local", "k-1", 1, own_uuid, 0.75, false),
        );
        assert_eq!(st, StatusCode::OK);
        assert!(res["result"].get("foreignOrigin").is_none());
        let local_src = pe.sources.get("asset-local").unwrap();
        assert!(!local_src.is_foreign_origin());
        assert_eq!(local_src.origin(), "a2a");

        // Record local frame for asset-shared:k-1 without touching seeded Source
        let (st_ls, _, _) = svc.handle_rpc(
            &local_hdrs,
            &make_rpc(
                "local-shared",
                "asset-shared",
                "k-1",
                1,
                own_uuid,
                0.9,
                false,
            ),
        );
        assert_eq!(st_ls, StatusCode::OK);

        // 2. Unverified X-AAuth-Origin-Instance ignored
        let unv_hdrs = make_hdrs(&[("x-aauth-origin-instance", &foreign_urn_a)]);
        let (st, res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &unv_hdrs,
            &make_rpc("unv-1", "asset-unv", "k-unv", 1, own_uuid, 0.5, false),
        );
        assert_eq!(st, StatusCode::OK);
        assert!(res["result"].get("foreignOrigin").is_none());

        // 3. Verified self-URN treated as own-instance
        let own_urn = format!("urn:uuid:{own_uuid}");
        let self_hdrs = make_hdrs(&[
            ("x-aauth-verified", "true"),
            ("x-aauth-origin-instance", &own_urn),
        ]);
        let (st, res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &self_hdrs,
            &make_rpc("self-1", "asset-self", "k-self", 1, own_uuid, 0.4, false),
        );
        assert_eq!(st, StatusCode::OK);
        assert!(res["result"].get("foreignOrigin").is_none());

        // 4. Verified malformed X-AAuth-Origin-Instance refused 400
        let bad_hdrs = make_hdrs(&[
            ("x-aauth-verified", "true"),
            ("x-aauth-origin-instance", "not-a-valid-urn"),
        ]);
        let (st, res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &bad_hdrs,
            &make_rpc("bad-1", "asset-bad", "k-bad", 1, own_uuid, 0.1, false),
        );
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(res["error"]["message"], "invalid_origin_instance");

        // 5. Verified cross-instance ingress colliding with local asset-shared & k-1
        let foreign_hdrs_a = make_hdrs(&[
            ("x-aauth-verified", "true"),
            ("x-aauth-origin-instance", &foreign_urn_a),
            ("x-aauth-agent-sub", "aauth:peer@agents.realityengine.local"),
        ]);
        let (st, res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &foreign_hdrs_a,
            &make_rpc(
                "foreign-a",
                "asset-shared",
                "k-1",
                9,
                preserved_inst,
                0.2,
                false,
            ),
        );
        assert_eq!(st, StatusCode::OK);
        assert_eq!(res["result"]["foreignOrigin"], true);
        assert_eq!(res["result"]["originInstance"], foreign_urn_a);
        assert_eq!(res["result"]["task"]["originInstance"], foreign_urn_a);
        let art_frame =
            &res["result"]["task"]["artifacts"][0]["metadata"][RE_EXTENSION_URI]["frame"];
        assert_eq!(art_frame["instanceUuid"], preserved_inst);
        assert_eq!(art_frame["continuation"]["generation"], 9);

        // Local Source untouched, foreign Source isolated and attributed
        let still_local = pe.sources.get("asset-shared").unwrap();
        assert!(!still_local.is_foreign_origin());
        assert_eq!(still_local.origin(), "localai");
        if let sources::Detail::Sensor { ref last_value, .. } = still_local.detail {
            assert_eq!(last_value, &vec![0.9]);
        }
        let foreign_src_id_a = format!("foreign:{foreign_uuid_a}:asset-shared");
        let foreign_src_a = pe.sources.get(&foreign_src_id_a).unwrap().clone();
        assert!(foreign_src_a.is_foreign_origin());
        assert_eq!(foreign_src_a.origin_instance(), foreign_urn_a);
        assert_eq!(
            foreign_src_a.origin(),
            format!("a2a.foreign.{foreign_uuid_a}")
        );
        if let sources::Detail::Sensor { ref last_value, .. } = foreign_src_a.detail {
            assert_eq!(last_value, &vec![0.2]);
        }

        // Direct ownership conflict refused
        let mut conflicting = foreign_src_a.clone();
        conflicting.id = "asset-shared".to_owned();
        assert!(pe.add_source_checked(conflicting).is_err());

        // Frame isolation
        let frames = svc.inbound_frames_json();
        assert_eq!(frames["local:asset-shared:k-1"]["ownerInstance"], own_uuid);
        assert_eq!(
            frames["local:asset-shared:k-1"]["frame"]["continuation"]["generation"],
            1
        );
        let fk = format!("foreign:{foreign_urn_a}:asset-shared:k-1");
        assert_eq!(frames[&fk]["ownerInstance"], foreign_urn_a);
        assert_eq!(frames[&fk]["originInstance"], foreign_urn_a);
        assert_eq!(frames[&fk]["frame"]["instanceUuid"], preserved_inst);

        // Foreign ask attribution: preparer is foreign URN, never own UUID
        let (ask_st, ask_res, _) = call_rpc(
            &mut svc,
            &mut pe,
            &foreign_hdrs_a,
            &make_rpc(
                "foreign-ask",
                "asset-ask",
                "k-ask",
                2,
                preserved_inst,
                0.3,
                true,
            ),
        );
        assert_eq!(ask_st, StatusCode::OK);
        let ask_id = ask_res["result"]["askId"].as_str().unwrap();
        let ask = svc.asks.get(ask_id).unwrap();
        assert_eq!(ask["preparer"], foreign_urn_a);
        assert_eq!(ask["originInstance"], foreign_urn_a);
        assert_eq!(ask["foreignOrigin"], true);

        // Second distinct foreign instance isolated
        let foreign_hdrs_b = make_hdrs(&[
            ("x-aauth-verified", "true"),
            ("x-aauth-origin-instance", &foreign_urn_b),
        ]);
        let (st_b, _, _) = call_rpc(
            &mut svc,
            &mut pe,
            &foreign_hdrs_b,
            &make_rpc(
                "foreign-b",
                "asset-shared",
                "k-1",
                12,
                foreign_uuid_b,
                0.6,
                false,
            ),
        );
        assert_eq!(st_b, StatusCode::OK);
        assert!(
            pe.sources
                .contains_key(&format!("foreign:{foreign_uuid_b}:asset-shared"))
        );
        if let sources::Detail::Sensor { ref last_value, .. } = pe.sources[&foreign_src_id_a].detail
        {
            assert_eq!(last_value, &vec![0.2]);
        }
    }
}

#[cfg(test)]
#[path = "test_a2a_transport.rs"]
mod transport_tests;
