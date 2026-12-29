# RealityEngine_Rust Guidance

Last reviewed: 2026-11-18

See `/Users/johnt/workspace/GitHub/CLAUDE.md` for the integrated application map. Update both this file and the root map when the Rust engine's role, validation tiers, ports or parity responsibilities change.

## Role

This repo is the Rust Reality Engine. It is a **voter** since 2026-12-09 (owner, RealityEngine_CI#839; `RealityEngine_CI/docs/QUORUM_CONTRACT.md` v2.0): quorum is 5-of-5 over C++, LSP, Scala, Rust and Go, every native regression run starts `rust-1` without a role and counts it, and a release cannot be cut without it. It was a conformance follower from RealityEngine_CI#607 until then, and shipped in release-v0.0.2 as the image `re-rust` (owner, 2026-11-13; RealityEngine_CI#772) as one. Its own R0/R1 validation (`scripts/validate.sh`) stays, additional to voting (`RealityEngine_CI/docs/ENGINEERING_CONTRACT.md`). It implements the whole RE surface and the first slice of a PE (#20); where it stands is `conformance/SURFACE_STATUS.md` and `RealityEngine_CI/docs/RUST_RUNTIME_EVALUATION.md`, and the repair plan is this repo's #2. Default ports 5801 (RE, `reality-engine`) and 5800 (PE, `perception-engine`).

## Codebase Map

- `src/lib.rs`: the engine (`Engine`, machine transitions, arbitration, output merge) and the axum router (`app`).
- `src/instance_clock.rs`: the instance's Lamport clock and identity (RealityEngine_CI#296): `INSTANCE_UUID`, `<uuid>.lamport` in `INSTANCE_CLOCK_DIR`, and the `fcntl` lock on `<uuid>.lock` that refuses a second live process with the same UUID. It must stay a POSIX record lock (not `File::try_lock`, which is `flock`): `instance_uuids.py live` probes with `F_GETLK`.
- `src/step.rs`: the step path (#11): `POST /api/perceive`, the ISRE/OSRE trajectories, step completion (`/api/engine/steps/:n/pair`, a `watch` channel the waiter awaits without the engine lock), contended-cell resolution under `domains/arbitration-registry.json`, governance joined per merge operation (`metadata.triggerConfig` / `metadata.governance`), deprecation marks, the event bus (`metadata.compose`, bits latched until a reset), the step controls (`historyLimit`, the `include*` defaults, `phaseDetail` timing the five universal phases), the `only` selector (filters before serialization) and `matchAlgorithmOverride`. Follows C++ `run_phases` / `to_json(SimulationStep)`; its module doc names what later slices add.
- `src/step.rs` `apply_output_latches`: latched and single-shot outputs (SURFACE_SPEC 1.6.3, RealityEngine_CI#1028 part 2), the C++ `apply_output_latches` port. `output_latched` (`src/lib.rs`) reads `latchedOutput` from the declared machine (event, CES, machine; default single-shot). A region a machine does not present into gets a `hold` merge entry when it holds a latched cell, and its unlatched cells are committed `-1` when no entry writes them. The arbiter reads `-1` as abstaining; the RE's ISRE and the PE's `assemble_recording` read it as `0`. Reset clears the held cells; a snapshot keeps them (`heldAfter`, `Engine::held_snapshot`) and a restore re-instantiates them (`Engine::restore_held`; SURFACE_SPEC 1.6.5, RealityEngine_CI#1108). `latched_and_single_shot_outputs`.
- `src/simulation.rs`: the perceptual-simulation routes (`configure/chunk`, `configure/commit`, `start` auto-play by generation, `stop`, `step`, `reset`, `state`, `history`), `GET /api/engine/active` and the SSE step stream `GET /api/engine/stream` (#11 slice 3, RealityEngine_CI#489). A simulation step writes `sequence[currentStep]` at the region's offset over the space the last step left and runs `step.rs`'s `run_phases`; simulated and pushed steps number from their own counters, as on C++.
- `src/arbitration.rs`: `GET /api/arbitration` and arbitration retention (#12, RealityEngine_CI#296): the legacy object (latest step, resolution order) while `arbitrationRetention` is off; with it on, each step's records retained by step under the clock it committed at, before the completion is published, in the `arbitrationWindow`, canonically ordered; `?step=N` answers 200/404/410/409/400. The records come from `step.rs`'s `resolve_cell`.
- `src/kline.rs`: K-lines (RealityEngine_CI#603, this repo's #81), a port of C++ `kline.cpp`. The tracker observes each committed step at the completion point (`step.rs` calls `Engine::capture_klines` after arbitration retention, before the completion is published): the sequence results and the resident machines' active events, never re-deriving the transition rule. Closed K-lines (`re-kline/4`: `/3` plus `heldBefore`, the held output regions before the K-line opened, RealityEngine_CI#1134; SURFACE_SPEC "Windows" phase 1 and its "Readings that pin the rules", RealityEngine_CI#911, held to what the voters agree on) and `sustain-end` events are appended, as JCS lines, to `<INSTANCE_KLINE_DIR>/<uuid>/` (default the clock dir's sibling `klines/`), fsynced, with the open table checkpointed in `open.json`; a minted UUID keeps them in memory. The store is read on first use (a K-line route, the first captured step, a budget or control change), never at boot (`Store::ensure_loaded`, RealityEngine_CI#1160); the PE's ISRE store still loads at open, pending the owner's ruling there. Controls `klineCapture` (default `false`; `RE_KLINE_CAPTURE=1` at boot), `klineFeedbackHops`, `klineMaxSpan` (default 256, applied at open), the phase 2 flow-window controls `klineFlowCapture` (default `false`) and `klineQuietSteps` (default 3), `klineStoreMaxBytes`; routes `GET /api/klines` (filters `kind`, `openReason`), `/open`, `/stats`, `/:id`, `POST /api/klines/export` (a `re-kline-bundle/4`). A machine whose CESs are not disjoint is refused: skipped at boot, 422 on POST. `kline_windows_phase_one`, `kline_held_before` and `kline_flow_windows` cover the window rules, the cases of C++ `tests/kline_tests.cpp`, splices included (RealityEngine_CI#1103: a `kind: "splice"` record naming the machine change; nothing closes `fed-back`); budget warnings on `/api/health`. The PE's ISRE composition is still to come (#81).
- `src/snapshot.rs`: runtime snapshots (RealityEngine_CI#287, #81), a port of C++ `snapshot.cpp`. Retention keeps every retained step's active list, held output cells, contributions and clock (`historyLimit`), whether or not K-line capture is on. `POST /api/runtime/snapshot`, `GET /api/runtime/snapshots`, `GET`/`DELETE /api/runtime/snapshot/:id`, `POST /api/runtime/restore`: a `re-snapshot/1` body whose id is its digest's hex (JCS without the clocks' instance and lamport). Restore re-establishes the controls, the overrides, `activeAfter` and `heldAfter` (#1108); a corpus scope also replaces the trajectory history and the step count; it is a reset for K-line capture. `RE_SNAPSHOT_STORE` is `memory` (default), `file:<dir>`, `qdrant:<https url>` or `off` (503). `src/qdrant.rs` is the Qdrant client (RealityEngine_CI#900): https only (an http URL leaves the store off), blocking under the engine lock, no `RE-Clock`, the lane CA and own certificate when lane TLS is on; collection `RE_SNAPSHOT_COLLECTION` (default `re-snapshots`), point id the UUID of sha256(`<INSTANCE_UUID>:<id>`), sparse vector `isre`, every read filtered on `instance`; a store error answers 503. The corpus fingerprint hashes each machine's declared form (`Machine::declared`, without `id`).
- `src/clones.rs`: cloneable machines (#71, RealityEngine_CI SURFACE_SPEC "Cloneable machines"): the nine-rule recognition with reason codes (`GET /api/machines/cloneable`, assessed on every read against the machines registered then), the clone space (64-cell nest-layout blocks in `[20480:86015]`, lowest free first, a generation per block), `POST /api/engine/clone/machine/:machineId?asset=&envelope=` (refusals in the specified order; `INSTANCE_ID` names the instance segment), `POST /api/engine/recycle/machine/:cloneId?generation=`, `GET /api/engine/clones` and `clone.maxActive`. Machines keep their corpus file name (`source_file`) for rules 1 and 3; `PUT`/`PATCH`/`DELETE` of a clone answer 409. Follows C++ `clone_space.cpp`.
- `src/machine_view.rs`: how a machine is shown (#13): `Machine::to_json(full)` for `GET /api/machines` (list form, canonical order: `metadata.domain`, name, id) and `GET /api/machines/:id` (full, as running), the corpus document for `/api/machines/:id/export` (`arbiterRule` upper-cased, `inputSequences` back at top level), `GET /api/machine-graph`, and the semantic buses (`SEMANTIC_BUS_REGISTRY`, else `domains/semantic-bus-registry.json` up to five levels above the corpus). Follows C++ `Machine::to_json` / `corpus_document` / `machine_graph_data`.
- `src/machine_routes.rs`: the machine family (#13): `PUT` / `PATCH /api/machines/:id` (reload from the declaration, keeping the machine's control state), `process-universal` (slice at the input region, then `/process`), `process-universal/all`, `whatif` / `whatif-universal` (an uninhibited copy; nothing persists), `json/import` (minted id) and checkpoints (a copy of the machine as running). `Engine::admit` is the one way a machine becomes resident.
- `src/sequences.rs`: the engine's own sequence and vector stores (#13), `/api/sequences` and `/api/vectors`. They are engine-scoped (RealityEngine_CI#397) and separate from the resident machines. A sequence is validated before it is stored (400 with every failure, as an array), and a vector search scores by cosine in id order up to `limit`.
- `src/auxiliary.rs`: the rest of the RE surface (#13): the sampler (bookkeeping only; an engine reset keeps it), `/api/perception/observe` and `/diagnostic`, `GET /api/governance/route` (the step path's paging resolver, asked directly; values are percent-decoded, which C++ does not do) and the three demos (the resident machine of that name, or 404).
- `src/runtime.rs`: `/api/runtime/*` (#10). `metrics` is the engine stats with a `domainWorkerPool` marker (`scoped-threads`: this engine keeps no pool counters to report); `vector-space` and `storage-footprint` follow C++; `options` is the flat view of five `/api/engine/config` controls, one state behind both, and `PATCH` ignores a field of the wrong type as C++ does.
- `src/pe/`, `src/bin/perception-engine.rs`: the Perception Engine (#20), its own binary and router (`pe_app`). `mod.rs` (#46): `GET /`, health (the spec's shape), `GET /api/state` (C++ `state_json`), `PATCH /api/config` (`matchAlgorithm`, exact name or 500), a layer-local `POST /api/reset`, and the boot intern (`PE_SOURCE_BOOTSTRAP`). `sources.rs` (workstream 2): the source model (test, sensor, simulated), activity earned by a value and reported `stored AND validated`, tiered composition (seed then live; incumbent keeps the cell), machine interning (one test source per machine, skip-if-present, `PE_SOURCE_MERGE`), the source and sensor routes, `POST /api/signals` (C++ `ingest_signal`: a value for a known `sensorId`, else a sensor registered under it or under a minted id, live from that value; `triggerPush` nests a push), contention and the Source-vs-OSRE fold (declared rule for a named provider, else the writing machine's operator), and the machines proxy. `push.rs` (workstream 3): `POST /api/push` (assemble, record contention, `POST {re}/api/perceive` with every observation field, aggregate the gated machine outputs, advance; `compact`, `includeMachineResults` and `only` trim the reply only), one push in flight with 409 coalescing and one owed push, async jobs (`GET /api/push/:id`, newest 256), auto push. `streams.rs`: SSE `/api/events` and WebSocket `/ws`, the same messages on both, as C++ `hub_broadcast` sends them: `state-update` after every change to `/api/state`, `push-result` after every push that ran; `: connected`, `: keepalive` and WebSocket pings every `SSE_HEARTBEAT_MS`. `integrations.rs` (workstream 4, slice A): the integrations configuration (`INTEGRATIONS_CONFIG`, else `config/integrations.json`, then the `OLLAMA_*`/`OPENAI_*`/`ACP_*`/`HEALTHKIT_*`/`CAREKIT_*`/`LOCAL_AI_*` environment over it) and the seven status routes; Ollama, OpenAI and localAI are asked whether they answer. The OpenAI route's provider is the local LLM: by default localAIStack's Ollama at `http://localhost:11434/v1` with `nemotron-3-nano:4b-mlx`, the key sent when set and never required (owner ruling, 2026-11-01; the other engines still default to api.openai.com until their defects close). `ingest.rs` (slice B): `POST /api/integrations/completions`, `/healthkit/ingest` and `/carekit/ingest`, each a source mapping and a derived `sensorId` sent through `POST /api/signals`' own path (`sources::signal_reply`), with C++'s statuses (HealthKit 200/207/400, CareKit 200/207) and bridge tokens. `localai.rs` (slice D): the localAI invoke contract (SURFACE_SPEC, settled 3-of-3): the configured `allowedOperations` only, exact `(method, path)`, 400/403/502, every attempt in the ledger (newest 256) under a correlation id; the catalog; and bootstrap (the three bridge sensors, and localAIStack's five bridge machines loaded into this PE's RE and interned). `dispatch.rs` (workstream 5): trigger dispatch on every push while `TRIGGERS_ENABLED` (a governed merge entry of a machine bound to an agent becomes a `ces.terminal.event` envelope and a record; drops counted as no-governance, no-dispatch or catalog-cold), the machine catalog cache (the RE's machines by id, read at boot, per push, on bootstrap and through the proxy), the record's ABox `semantics`, the ledger ring, PATCH and replay, and `GET /api/triggers/status`, all in SURFACE_SPEC's settled shapes. `adapters.rs` (slice C): `POST /api/integrations/ollama/dispatch`, `/openai/dispatch` and `/acp/dispatch` deliver a dispatch record (Ollama `/api/chat`, OpenAI `/responses`, each committing the reply's values through `ingest::ingest_completion` by the mapping's `extract` and `normalize`; ACP only records a no-wait OpenClaw handoff, 202), moving it `delivering` -> `delivered` or `failed` (502); the prompt is C++'s, with the envelope serialized as C++ does, and `format` follows the model family as every PE's does. `client.rs`: HTTP/1.1 to the RE and the integrations, plain or TLS by scheme (rustls, the system's roots; `request` returns the body whatever the status, as C++ does). `metrics.rs` (the metrics workstream): `GET /api/metrics`, the Prometheus text `RealityEngine_CI` `docs/PE_METRICS_CONTRACT.md` defines, written literally as C++ writes it (three lines per metric, labels sorted by key with `runtime="rust"`, integer values, multi-series counters absent until seen): the core gauges, the semantic block (manifest machines; one perception event per active source after each push by origin, else kind; dispatch records and their ABox joins and escalations by RAG, counted in `dispatch::Dispatch::semantics`; audit records capped at 1000) and the MQTT block (`mqtt::metrics_text`). `mqtt/`: `client.rs`, an ingest-only MQTT 3.1.1 client on tokio (CONNECT, SUBSCRIBE, PUBLISH in, PINGREQ at half the keepalive, reconnect every 2 s; it answers PUBACK for QoS 1, which C++ omits); `mapping.rs`, the mapping registry (topic filters with `+`/`#` captures into `sensorIdTemplate`, `csv-float`/`json`/`raw` extract, `passthrough`/`minmax`/`linear`/`band` normalize and clamp, exact region length, overlap warnings, per-rule counters); `mod.rs`, the bridge (fan-out to every matching rule; a value lands through `update_sensor`, else a sensor `mqtt:<topic>` live from it, announced `mqtt-ingest`; `immediate` pushes once, `debounced` once after the smallest window, `manual` never) and the five routes, started at boot from `MQTT_*` (C++ `from_environment`, the same defaults and fallbacks). Every specified PE route is now served (including `re-a2a-v0.1` K2 routes in `src/pe/a2a.rs`, documented in `docs/A2A_FRAMEWORK.md`); a route this engine did not implement would answer 501 `unsupported` through the same fallback as the RE, scoped by `Layer`.
- `src/pe/isre.rs`: the PE half of K-lines (RealityEngine_CI#603, #81), a port of C++ `isre.cpp`: one `re-isre-composition/1` record per completed push (each cell's winner from `PerceptionEngine::composition()`, named under `re-source-kinds/2` read from `<MACHINES_DIR>/../schemas/source-kinds/`; the fold's `kept: osre` and unwritten OSRE cells are `feedback`), in `<INSTANCE_ISRE_DIR>/<pe uuid>/` (the K-line store's format). `isreCapture` (default `false`; `RE_ISRE_CAPTURE=1`, which refuses the boot without the taxonomy) and `isreStoreMaxBytes` on `PATCH /api/config`; routes `GET /api/isre-composition`, `/stats`, `POST /export`. `causedBy` is `null`: sources keep no write clock.
- `src/tls.rs`: lane TLS (RealityEngine_CI#668, #72, #110). With `RE_TLS_CERT` set, the RE and PE serve TLS 1.3 with mTLS on their own ports (tokio-rustls on `aws_lc_rs`, hyper http1 with upgrades), negotiating `X25519MLKEM768` with `X25519` and `secp384r1` fallbacks per `config/transport-profile.json`. The PE leaves its HealthKit device routes open and answers 403 elsewhere without a certificate, except that a source named in `HEALTHKIT_CLIENT_CERTIFICATE_REQUIRED` must present one on the device routes too (owner, 2026-11-12; the voting engines' rule, `require_client_certificate`). The PE's `https` calls to internal peers use the lane CA and the instance's certificate (`pe/client.rs`). This is the contract in `RealityEngine_CI/docs/TRANSPORT_SECURITY.md`, with the voting engines' choices.
- `src/main.rs`: entrypoint; `serve()` reads `REALITY_ENGINE_PORT`, `VECTOR_DIMENSION`, `MACHINES_DIR`, `INSTANCE_UUID`, `INSTANCE_CLOCK_DIR`.
- `tests/instance_identity.rs`: a second engine process with a held UUID refuses to boot.
- `tests/conformance.rs`: tier R1, the corpus replay.
- `tests/surface.rs`: tier R1, every SURFACE_SPEC route probed for its implementation status.
- `conformance/SURFACE_STATUS.md`: **the readable answer to "which documented APIs exist"**, generated from `conformance/surface-status.json`, which records each route's status and tracking issue.
- `conformance/surface/spec-routes.json`: the spec's route tables, vendored by `scripts/refresh-surface.sh`. Generated; never edit by hand.
- `conformance/known-failures.json`: the R1 ratchet; every entry is a failure with an issue. The regression corpus itself is never vendored (`RealityEngine_Rust#116`); `tests/conformance.rs` resolves it at run time via `RealityEngine_CI/config/STANDALONE_CORPUS_CONTRACT.md`.
- `scripts/validate.sh`: runs the tiers.

## Validation — this repo validates itself

**Owner decision, 2026-10-30.** Unlike the other engines, this repo carries its
own self-contained validation workflow, and the full RealityEngine_CI
regression suite runs on it much less often. The protocol is
`RealityEngine_CI/docs/RUST_VALIDATION_WORKFLOW.md` and the exception is
recorded in `RealityEngine_CI/docs/ENGINEERING_CONTRACT.md`; do not restate
either here.

```bash
scripts/validate.sh          # fast: R0 + R1, what every PR runs
scripts/validate.sh r0       # fmt, clippy -D warnings, unit tests, release build
scripts/validate.sh r1       # regression corpus replay (resolved by shared contract) + surface probe
RE_REFERENCE_URL=http://127.0.0.1:5301 scripts/validate.sh r2
                             # live: this build vs a running reference RE on the same corpus
                             # (RE_DIFF_CORPUS, default ../RealityEngine_Machines/machines); local only
scripts/refresh-surface.sh   # re-vendor SURFACE_SPEC.md's route tables
```

On a Mac run them with `/opt/homebrew/bin/bash`. Exit 3 means a tier was
unavailable, which is never a pass.

Rules that bite:

- **R1's oracle is the corpus, not an engine.** `expectedOutputCount` is the
  number of steps with a non-null arbitrated output; `expectedOutputVector` is
  the last output's vector. That reading is ours; no specification defines the
  keys. If R2 finds the three engines disagree with a declaration, that is a
  document-versus-engines case: **report it to the owner, who arbitrates.**
  Never resolve it by changing the oracle or the expectation.
- **The ratchet runs both ways.** A failure not in `known-failures.json` fails
  R1; so does a listed failure that now passes. After a fix, delete the entries
  it closed. `R1_RECORD_KNOWN=1 cargo test --test conformance` rewrites the file
  with `UNCLASSIFIED` issues, which fail until each names its issue.
- **Every specified route has a known status.** `tests/surface.rs` probes each
  route of `SURFACE_SPEC.md`'s RE and PE tables (and the phase-2 K-line routes)
  and classifies it `implemented`, `implemented-bad-envelope`,
  `implemented-error`, `declared-unsupported` or `missing`. When you add or
  change a route the test fails until you re-record:
  `SURFACE_RECORD=1 cargo test --test surface`, then name the issue for any new
  non-implemented entry. Re-vendor the spec with `scripts/refresh-surface.sh`
  when it changes. Status says a route exists, not that it behaves.
- **Numbers leave in ECMAScript form (#33).** A response layer re-serializes
  every JSON body so its numbers read as `JSON.stringify` writes them, as the
  three engines do: `1`, not serde_json's `1.0`. Don't format numbers by hand in
  a handler, and compare wire bytes, not parsed `Value`s, when a test is about
  encoding (`json!(1) != json!(1.0)` in serde_json).
- **An unimplemented RE route declares itself (#15).** The router's fallbacks
  answer any specified RE route it does not serve with `501` and
  `{error, participation: "unsupported", surface}` (SURFACE_SPEC.md, "An
  unimplemented route answers `unsupported`"), matched against the vendored
  `spec-routes.json`; anything else is a plain 404/405. So re-vendoring the spec
  changes what the engine declares, and implementing a route needs nothing
  removed.
- **R2 compares against a live engine, and no engine is the oracle.**
  `scripts/differential.py` resets both, drives every corpus input sequence
  through `POST /api/machines/:id/process` (`{"inputEvent": ...}`, as the
  engines take it) and compares each step's `machineOutput.vector` and
  `mergedOutput`. A difference carries both emissions. Run it against each of
  C++, LSP and Scala; agreement with all three is the claim. Check the
  reference's build provenance first
  (`RealityEngine_CI/scripts/verify-build-provenance.py --repos cpp`).
- **Read canonical keys first.** R1 reads `eventDimension`, `outputs[].vector`,
  `events`; where Rust answers otherwise it falls back so the rest still
  measures, and records the key as a failing check.
- **A green R0/R1 is not a parity claim.** It says this checkout conforms to the
  snapshot it carries. Agreement with the reference engines is R2 and R3.

## Toolchain

`rust-toolchain.toml` pins one Rust release for every lane. The hosted
workflow installs exactly that release through rustup. Homebrew's cargo ignores
the file, so `scripts/validate.sh` compares `rustc --version` with the pin: a
mismatch fails the hosted lane and warns locally. Dependabot advances the crates
and the workflow's actions (`.github/dependabot.yml`), but not this pin.

To bump it:

1. On a branch from `origin/main`, set `channel` in `rust-toolchain.toml` to the
   new stable release.
2. Move the local compiler to the same release (`brew upgrade rust`, or
   `rustup toolchain install <version>`), so the local R0 is not a warning.
3. Run `scripts/validate.sh`. A new release's clippy may add lints; fix them in
   the same PR rather than allowing them.
4. Open the PR. The hosted `validate` run is the proof that the pin installs.

## Runtime Contract

The HTTP contract is `RealityEngine_CI/SURFACE_SPEC.md`; quorum is
`RealityEngine_CI/docs/QUORUM_CONTRACT.md`; machine ingestion, step completion
(#375), arbitration retention and the instance clock (#296) are specified there
and implemented by the sibling engines as their `CLAUDE.md` files describe.
Follow those, not this file, when they differ.

## Standing rules

The standing rules are in
`../RealityEngine_CI/docs/ENGINEERING_CONTRACT.md`, which is
authoritative. They are not listed or summarised here, so this file never
falls behind the contract. Read it before changing anything here.

## V0.0.4 shared-PE Source retirement

`PATCH /api/sources/:id` accepts the guarded `reconcileExpired` snapshot extension. It retires only an expired, unchanged sensor region under the native state lock, with a late-reply cache fence. Foreign Source overlap, sensor aliases and current OSRE ownership are refused; global PE state and historical samples are retained. The integration and qualification contract belongs to RealityEngine_CI. This does not provide per-principal Source authorization or domain admission.
