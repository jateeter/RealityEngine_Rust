# Codex Guidance: RealityEngine_Rust

Read `CLAUDE.md` for the current codebase map, the validation tiers and the
parity context.

## Role

This repo contains the Rust Reality Engine and Perception Engine. Rust is a
**voter** since 2026-12-09 (owner, RealityEngine_CI#839): quorum is 5-of-5 over
C++, LSP, Scala, Rust and Go (RealityEngine_CI `docs/QUORUM_CONTRACT.md` v2.0),
and a Rust disagreement is a disagreement, not a follower verdict.

## Development Rules

- Run `scripts/validate.sh` (R0 + R1) before every PR; on a Mac use
  `/opt/homebrew/bin/bash`. Exit 3 means a tier was unavailable, never a pass.
- Treat routes, response keys, K2 A2A Framework routes (`docs/A2A_FRAMEWORK.md`), and machine loading as cross-engine contracts:
  `RealityEngine_CI/SURFACE_SPEC.md` governs, and the three engines' agreed
  behaviour is the reference.
- Read and write only canonical Reality Event keys (`events`, `outputEvents`,
  `nextEventIds`, `inputEvent`, `eventDimension`).
- Never edit `conformance/surface/spec-routes.json` by hand; re-vendor with
  `scripts/refresh-surface.sh`. The regression corpus is never vendored: R1
  resolves it at run time via `RealityEngine_CI/config/STANDALONE_CORPUS_CONTRACT.md`
  (explicit env → sibling checkouts → upstream `main`).
- When a route's status changes, re-record `conformance/surface-status.json`
  (`SURFACE_RECORD=1 cargo test --test surface`); when R1 failures close,
  delete their `known-failures.json` entries.

## Bug Triage

- Corpus behaviour: `tests/conformance.rs` (R1) against the corpus's declared
  expectations.
- Engine agreement: `RE_REFERENCE_URL=<re> scripts/validate.sh r2` runs
  `scripts/differential.py` against a live reference built from current source.
- Where a specification and the three engines disagree, report it to the owner
  rather than resolving it in code.

## Verification

```bash
scripts/validate.sh
cargo test
RE_REFERENCE_URL=http://127.0.0.1:5301 scripts/validate.sh r2
```

## Artifact Hygiene

Do not commit `target/`, conformance reports, logs or runtime state unless
explicitly requested.
