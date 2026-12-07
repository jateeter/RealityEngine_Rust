> Authority: RealityEngine_CI `docs/A2A_FRAMEWORK_SPEC.md`, version
> `re-a2a-v0.1`. Where this document and the specification differ, the
> specification wins, and the difference is a defect here.

# RealityEngine_Rust A2A Framework Resolution

- **Pinned Versions:** `re-a2a-v0.1` | A2A `1.0.1` | OWASP ACS `0.1.5` | RFC 8785 JCS
- **Specification Tag:** [re-a2a-v0.1](https://github.com/jateeter/RealityEngine_CI/blob/re-a2a-v0.1/docs/A2A_FRAMEWORK_SPEC.md)
- **Conformance Verification:** `python3 ../RealityEngine_CI/conformance/a2a/harness/driver.py --pe-url <pe_url>`

## In-Process Interface Mapping (§ 3)
- **Agent directory (`resolve`):** `A2AService::load_directory` and `A2AService::resolve_agent` in `src/pe/a2a.rs` reading `a2a.agents`, `a2aAgents`, and `integrations[]` from `RE_A2A_DIRECTORY_PATH` (fallback `INTEGRATIONS_CONFIG` / `config/integrations.json`).
- **Outbound dispatch & boundary mTLS (`dispatch_a2a`):** `dispatch_a2a` / `A2AService::prepare_dispatch` & `finish_dispatch` evaluate `steps/agentTrigger` (parking on `ask`), send JSON-RPC `message/send` with deterministic `messageId` over TLS 1.3 mTLS (`crate::pe::client::request` + `crate::tls::internal_client_config`, failing closed with `tls_profile_violation` on plaintext HTTP when `RE_TLS=on` or `mtls=true`), map task states (`delivered`/`parked`/`failed`), and record K8 audit entries.
- **Ingress & JSON-RPC handler (`accept`):** Axum handlers `agent_card`, `rpc` (`SendMessage`/`GetTask`/`CancelTask` aliases, K3 §6.5 frame profile validation, `steps/memoryStore` commit gating), `status` (exposing `directory.agents`, `telemetry`, `agbom`), `list_asks`, and `resolve_ask` wired in `src/pe/mod.rs`.
- **Governance & MCP hooks (`decide`, `wrap_mcp_call`):** `validate_policy` / `evaluate_policy` (`re-a2a-policy-v0.1` fail-closed table evaluator, replay cache, forbidden field checks, `modify_unsupported` / `modify_immutable_field_refused`, plus `protocols/MCP/*` hooks enforced via `A2AService::wrap_mcp_call`).
- **Audit (`open`/`append`/`seal` + verdict sign):** `derive_session_key`, `build_audit_chain`, `verify_audit_chain`, and `sign_instance_verdict` / `verify_instance_verdict` reusing `crate::kline::{jcs, sha256_hex}` and `ring::{hmac, digest, rand, constant_time}`.
- **Dispatch ledger status transitions:** `update_dispatch_record` (`PATCH /api/dispatch/records/:id`) supports `parked` and `unparked` dispositions triggered by `ask` and `POST /api/integrations/a2a/asks/:id`.

## Recorded Deviations (if any)
- None.
