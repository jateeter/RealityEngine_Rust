//! The ACS Guardian vote on `POST /api/engine/process` (SURFACE_SPEC 1.7.0,
//! RealityEngine_CI#1175): a body with `acsVote` is decided by the instance's
//! per-call policy (a K7 decision table, A2A_FRAMEWORK_SPEC § 7.1) and answered
//! with a CI#929 verdict signed by the instance's own key. A vote commits
//! nothing: no step, no clock tick, no history record, no machine touched.
//! RealityEngine_CI's `config/acs-vote-golden.json` holds the vectors every
//! voter is held to.

use aws_lc_rs::hmac;
use serde_json::{Map, Value, json};

use crate::kline::{jcs, sha256_hex};

const POLICY_VERSION: &str = "re-a2a-policy-v0.1";
const FORBIDDEN: [&str; 6] = [
    "triggerConfig",
    "severity",
    "paging",
    "runbook",
    "sla",
    "slaSeconds",
];
const OPS: [&str; 7] = ["eq", "ne", "in", "notIn", "prefix", "exists", "absent"];
const DISPOSITIONS: [&str; 3] = ["allow", "deny", "ask"];
/// The hooks a per-call policy may name: A2A_FRAMEWORK_SPEC § 7's table.
const HOOKS: [&str; 21] = [
    "steps/sessionStart",
    "steps/agentTrigger",
    "steps/userMessage",
    "steps/turnStart",
    "steps/toolCallRequest",
    "steps/toolCallResult",
    "steps/agentResponse",
    "steps/memoryStore",
    "steps/turnEnd",
    "steps/sessionEnd",
    "protocols/MCP/initialize",
    "protocols/MCP/notifications/initialized",
    "protocols/MCP/ping",
    "protocols/MCP/tools/list",
    "protocols/MCP/resources/list",
    "protocols/MCP/prompts/list",
    "protocols/MCP/tools/call",
    "protocols/MCP/resources/read",
    "protocols/MCP/prompts/get",
    "protocols/MCP/notifications/resources/updated",
    "protocols/MCP/notifications/progress",
];

/// A refused vote: 400 for a malformed body, 503 for an instance that cannot vote.
#[derive(Debug, PartialEq)]
pub struct VoteError {
    pub status: u16,
    pub message: String,
}

/// An instance that can vote: its policy, the policy's digest, its key and UUID.
pub struct Voter {
    policy: Value,
    digest: String,
    key: hmac::Key,
    instance_uuid: String,
}

/// The instance's voter, or why it cannot vote, from `RE_ACS_POLICY_PATH` and
/// `INSTANCE_ACS_KEY_FILE`, read once at boot.
pub fn voter_from_env(instance_uuid: &str) -> Result<Voter, String> {
    let var = |name: &str| std::env::var(name).unwrap_or_default().trim().to_string();
    let (path, key_file) = (var("RE_ACS_POLICY_PATH"), var("INSTANCE_ACS_KEY_FILE"));
    if path.is_empty() {
        return Err("RE_ACS_POLICY_PATH is not set".into());
    }
    if key_file.is_empty() {
        return Err("INSTANCE_ACS_KEY_FILE is not set".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("RE_ACS_POLICY_PATH: {e}"))?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| format!("RE_ACS_POLICY_PATH: {e}"))?;
    let key =
        std::fs::read_to_string(&key_file).map_err(|e| format!("INSTANCE_ACS_KEY_FILE: {e}"))?;
    Voter::new(doc, key.trim(), instance_uuid)
}

fn pred_errors(node: &Value, path: &str) -> Vec<String> {
    let Some(map) = node.as_object().filter(|m| !m.is_empty()) else {
        return vec![format!("{path}: predicate must be a non-empty object")];
    };
    for k in ["all", "any"] {
        if let Some(v) = map.get(k) {
            let Some(list) = v.as_array() else {
                return vec![format!("{path}.{k}: must be a list")];
            };
            return list
                .iter()
                .enumerate()
                .flat_map(|(i, ch)| pred_errors(ch, &format!("{path}.{k}[{i}]")))
                .collect();
        }
    }
    if let Some(v) = map.get("not") {
        return pred_errors(v, &format!("{path}.not"));
    }
    let mut errors = Vec::new();
    match map
        .get("field")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        None => errors.push(format!("{path}.field: missing string field")),
        Some(f) if FORBIDDEN.contains(&f.split('.').next().unwrap_or(f)) => {
            errors.push(format!("{path}: forbidden policy field '{f}'"))
        }
        _ => {}
    }
    if !map
        .get("op")
        .and_then(Value::as_str)
        .is_some_and(|op| OPS.contains(&op))
    {
        errors.push(format!("{path}.op: invalid operator"));
    }
    errors
}

/// Every reason the document is refused at boot; empty when it loads.
pub fn policy_errors(doc: &Value) -> Vec<String> {
    let Some(map) = doc.as_object() else {
        return vec!["policy document must be a JSON object".into()];
    };
    let mut errors = Vec::new();
    if map.get("policyVersion").and_then(Value::as_str) != Some(POLICY_VERSION) {
        errors.push(format!("policyVersion must equal '{POLICY_VERSION}'"));
    }
    let default_ok = map
        .get("default")
        .and_then(|d| d.get("disposition"))
        .and_then(Value::as_str)
        .is_some_and(|d| d == "allow" || d == "deny");
    if !default_ok {
        errors.push("default.disposition must be 'allow' or 'deny'".into());
    }
    let Some(rules) = map.get("rules").and_then(Value::as_array) else {
        errors.push("'rules' must be a list".into());
        return errors;
    };
    for (i, rule) in rules.iter().enumerate() {
        if !rule.is_object() {
            errors.push(format!("rules[{i}]: rule must be an object"));
            continue;
        }
        if !rule
            .get("hook")
            .and_then(Value::as_str)
            .is_some_and(|h| HOOKS.contains(&h))
        {
            errors.push(format!("rules[{i}].hook: unknown hook"));
        }
        errors.extend(pred_errors(
            rule.get("when").unwrap_or(&Value::Null),
            &format!("rules[{i}].when"),
        ));
        let disposition = rule
            .get("then")
            .and_then(|t| t.get("disposition"))
            .and_then(Value::as_str);
        if !disposition.is_some_and(|d| DISPOSITIONS.contains(&d)) {
            errors.push(format!(
                "rules[{i}].then.disposition must be one of allow, deny, ask"
            ));
        }
    }
    errors
}

fn lookup<'a>(ctx: &'a Value, dotted: &str) -> Option<&'a Value> {
    dotted
        .split('.')
        .try_fold(ctx, |cur, part| cur.as_object()?.get(part))
}

fn holds(pred: &Value, ctx: &Value) -> bool {
    if let Some(list) = pred.get("all").and_then(Value::as_array) {
        return list.iter().all(|c| holds(c, ctx));
    }
    if let Some(list) = pred.get("any").and_then(Value::as_array) {
        return list.iter().any(|c| holds(c, ctx));
    }
    if let Some(inner) = pred.get("not") {
        return !holds(inner, ctx);
    }
    let op = pred.get("op").and_then(Value::as_str).unwrap_or("");
    let found = lookup(ctx, pred.get("field").and_then(Value::as_str).unwrap_or(""));
    match (op, found) {
        ("exists", f) => f.is_some(),
        ("absent", f) => f.is_none(),
        (_, None) => false,
        (op, Some(val)) => {
            let target = pred.get("value").unwrap_or(&Value::Null);
            match op {
                "eq" => jcs(val) == jcs(target),
                "ne" => jcs(val) != jcs(target),
                "in" | "notIn" => target
                    .as_array()
                    .is_some_and(|l| l.iter().any(|t| jcs(t) == jcs(val)) == (op == "in")),
                "prefix" => {
                    matches!((val.as_str(), target.as_str()), (Some(s), Some(p)) if s.starts_with(p))
                }
                _ => false,
            }
        }
    }
}

fn text(v: Option<&Value>, fallback: &str) -> String {
    v.and_then(Value::as_str).unwrap_or(fallback).to_string()
}

impl Voter {
    pub fn new(policy: Value, key_hex: &str, instance_uuid: &str) -> Result<Voter, String> {
        let errors = policy_errors(&policy);
        if !errors.is_empty() {
            return Err(format!("the ACS policy is refused: {}", errors.join("; ")));
        }
        let key = (0..key_hex.len())
            .step_by(2)
            .map(|i| {
                key_hex
                    .get(i..i + 2)
                    .and_then(|b| u8::from_str_radix(b, 16).ok())
            })
            .collect::<Option<Vec<u8>>>()
            .filter(|k| k.len() == 32 && key_hex.len() == 64)
            .ok_or("the ACS key must be 32 bytes as 64 hex characters")?;
        if instance_uuid.trim().is_empty() {
            return Err("the instance has no UUID".into());
        }
        Ok(Voter {
            digest: sha256_hex(jcs(&policy).as_bytes()),
            policy,
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            instance_uuid: instance_uuid.to_string(),
        })
    }

    /// § 7.1: the first rule whose hook matches and whose `when` holds, else default.
    fn decide(&self, hook: &str, ctx: &Value) -> (String, String, String) {
        for rule in self.policy["rules"].as_array().into_iter().flatten() {
            if rule["hook"].as_str() == Some(hook) && holds(&rule["when"], ctx) {
                let id = text(rule.get("id"), "");
                let then = &rule["then"];
                return (
                    text(then.get("disposition"), "deny"),
                    id.clone(),
                    text(then.get("reason"), &id),
                );
            }
        }
        let d = &self.policy["default"];
        (
            text(d.get("disposition"), "deny"),
            String::new(),
            text(d.get("reason"), "default"),
        )
    }

    /// One `acsVote` body's signed `acsVerdict`.
    pub fn vote(&self, acs_vote: &Value) -> Result<Value, VoteError> {
        let bad = |m: &str| VoteError {
            status: 400,
            message: m.to_string(),
        };
        let input = acs_vote
            .as_object()
            .ok_or_else(|| bad("acsVote must be an object"))?;
        let nonempty = |k: &str| {
            input
                .get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let (Some(vote_id), Some(hook)) = (nonempty("voteId"), nonempty("hook")) else {
            return Err(bad(
                "acsVote.voteId and acsVote.hook must be non-empty strings",
            ));
        };
        let obj = |k: &str| match input.get(k) {
            Some(Value::Object(m)) => Value::Object(m.clone()),
            _ => Value::Object(Map::new()),
        };
        let ctx = json!({ "hook": hook, "request": obj("request"), "metadata": obj("metadata"), "caller": obj("caller") });
        let (disposition, rule_id, reason) = self.decide(hook, &ctx);
        let signed = json!({
            "voteId": vote_id,
            "instanceUuid": self.instance_uuid,
            "corpusDigest": self.digest,
            "contextDigest": sha256_hex(jcs(&ctx).as_bytes()),
            "verdict": if disposition == "allow" { "allow" } else { "deny" },
            "chainHash": sha256_hex(jcs(&json!({
                "voteId": vote_id, "hook": hook, "disposition": disposition, "ruleId": rule_id,
            })).as_bytes()),
        });
        let tag = hmac::sign(&self.key, jcs(&signed).as_bytes());
        let signature: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let mut out = signed.as_object().cloned().unwrap_or_default();
        out.insert("signature".into(), Value::String(signature));
        out.insert("disposition".into(), Value::String(disposition));
        out.insert("ruleId".into(), Value::String(rule_id));
        out.insert("reason".into(), Value::String(reason));
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tests/data/acs-vote-golden.json` is RealityEngine_CI's
    /// `config/acs-vote-golden.json`, copied: every voter is held to it.
    #[test]
    fn golden_votes_reproduce_byte_for_byte() {
        let golden: Value =
            serde_json::from_str(include_str!("../tests/data/acs-vote-golden.json")).unwrap();
        let voter = Voter::new(
            golden["policy"].clone(),
            golden["key"].as_str().unwrap(),
            golden["instanceUuid"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(voter.digest, golden["policyDigest"].as_str().unwrap());
        for case in golden["cases"].as_array().unwrap() {
            let got = voter.vote(&case["acsVote"]).unwrap();
            assert_eq!(got, case["acsVerdict"], "{}", case["name"]);
            assert_eq!(jcs(&got), jcs(&case["acsVerdict"]), "{}", case["name"]);
        }
    }

    #[test]
    fn refusals() {
        let good = json!({"policyVersion": POLICY_VERSION, "default": {"disposition": "deny"}, "rules": []});
        let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert!(Voter::new(good.clone(), key, "").is_err());
        assert!(Voter::new(good.clone(), "abcd", "u").is_err());
        let bad = json!({"policyVersion": POLICY_VERSION, "default": {"disposition": "deny"}, "rules": [
            {"hook": "protocols/MCP/tools/call", "when": {"field": "sla.x", "op": "exists"}, "then": {"disposition": "modify"}}]});
        assert_eq!(policy_errors(&bad).len(), 2);
        let voter = Voter::new(good, key, "u").unwrap();
        for body in [json!("x"), json!({"hook": "h"}), json!({"voteId": "v"})] {
            assert_eq!(voter.vote(&body).unwrap_err().status, 400, "{body}");
        }
    }
}
