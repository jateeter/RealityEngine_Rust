//! R1: standalone conformance against the current regression corpus.
//!
//! The protocol is `RealityEngine_CI/docs/RUST_VALIDATION_WORKFLOW.md` and
//! `RealityEngine_CI/config/STANDALONE_CORPUS_CONTRACT.md`; this file implements
//! tier R1. The corpus is never vendored or chosen by count — it resolves by the
//! shared four-step contract (explicit env -> sibling checkouts with off-main
//! reporting -> runtime sparse upstream fetch -> hard fail), and every request
//! goes through the HTTP router in process, so the surface under test is the one
//! a client sees.
//!
//! The oracle is what the corpus itself declares, never another engine:
//!
//! - `expectedOutputCount`: how many process steps of the sequence emit a
//!   non-null arbitrated output.
//! - `expectedOutputVector`: what the machine presents at the last step that
//!   emits: `mergedOutput`, its declared fold, on `POST /api/machines/:id/process`,
//!   not the arbiter's pick (RealityEngine_Machines#503; the same oracle as
//!   RealityEngine_CI `scripts/corpus-replay.py` and the Go R1).
//!
//! That reading of the two keys is this file's interpretation; no specification
//! defines them. R2 holds the declarations against the three reference engines,
//! and a disagreement there is a document-versus-engines case for the owner to
//! arbitrate, not something to settle here.
//!
//! Canonical keys are read first (`eventDimension`, `outputs[].vector`,
//! `inputEvent`, `events`). Where Rust answers with a non-canonical key, the
//! driver falls back so the downstream checks still measure something, and the
//! key itself is recorded as a failing check.
//!
//! Failures are ratcheted against `conformance/known-failures.json`: an
//! unlisted failure fails the run, and so does a listed one that now passes
//! (the entry is stale and must be removed). `R1_RECORD_KNOWN=1` rewrites the
//! file from the current failures with issue `UNCLASSIFIED`, which itself fails
//! until each entry names its issue.

use aws_lc_rs::digest;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use reality_engine::{Engine, app};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const SEED_DIMENSION: usize = 7680;
const UNCLASSIFIED: &str = "UNCLASSIFIED";
const DEFAULT_UPSTREAM_CI_REPO: &str = "https://github.com/jateeter/RealityEngine_CI.git";
const DEFAULT_UPSTREAM_MACHINES_REPO: &str =
    "https://github.com/jateeter/RealityEngine_Machines.git";
const MANIFEST_REL_PATH: &str = "config/regression-corpus.txt";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct ResolvedCorpus {
    manifest_source: String,
    manifest_sha256: String,
    corpus_dir: PathBuf,
    corpus_source: String,
    files: Vec<String>,
    excluded: Vec<String>,
    warnings: Vec<String>,
    cleanup_dirs: Vec<PathBuf>,
}

impl Drop for ResolvedCorpus {
    fn drop(&mut self) {
        for dir in &self.cleanup_dirs {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl ResolvedCorpus {
    fn summary_line(&self) -> String {
        format!(
            "corpus-replay: manifest={} sha256={} corpus={} files={} excluded={}",
            self.manifest_source,
            self.manifest_sha256,
            self.corpus_source,
            self.files.len(),
            self.excluded.len()
        )
    }
}

struct ResolveOptions {
    workspace_root: PathBuf,
    env_manifest: Option<String>,
    env_machines_dir: Option<String>,
    upstream_ci_repo: String,
    upstream_machines_repo: String,
    disable_upstream: bool,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn default_resolve_options(repo_root: &Path) -> ResolveOptions {
    let workspace_root = if let Some(ws) = non_empty_env("RE_WORKSPACE_ROOT") {
        PathBuf::from(ws)
    } else {
        let parent = repo_root.parent().unwrap_or(repo_root).to_path_buf();
        if parent.join("RealityEngine_Machines").is_dir() {
            parent
        } else {
            let alt = repo_root
                .ancestors()
                .nth(4)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| parent.clone());
            if alt.join("RealityEngine_Machines").is_dir() {
                alt
            } else {
                parent
            }
        }
    };
    ResolveOptions {
        workspace_root,
        env_manifest: non_empty_env("RE_CORPUS_MANIFEST"),
        env_machines_dir: non_empty_env("RE_MACHINES_DIR"),
        upstream_ci_repo: non_empty_env("RE_UPSTREAM_CI_REPO")
            .unwrap_or_else(|| DEFAULT_UPSTREAM_CI_REPO.to_owned()),
        upstream_machines_repo: non_empty_env("RE_UPSTREAM_MACHINES_REPO")
            .unwrap_or_else(|| DEFAULT_UPSTREAM_MACHINES_REPO.to_owned()),
        disable_upstream: std::env::var("RE_CORPUS_NO_UPSTREAM").as_deref() == Ok("1"),
    }
}

fn unique_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("{prefix}-{pid}-{n}"));
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
    Ok(dir)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn git_output(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn inspect_sibling_repo(name: &str, repo_dir: &Path) -> (String, Option<String>) {
    let Some(commit) =
        git_output(repo_dir, &["rev-parse", "--short=12", "HEAD"]).filter(|s| !s.is_empty())
    else {
        return (
            "unknown".to_owned(),
            Some(format!(
                "sibling {name} ({}): not a git checkout",
                repo_dir.display()
            )),
        );
    };
    let branch = git_output(repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "detached".to_owned());
    let Some(counts) = git_output(
        repo_dir,
        &["rev-list", "--left-right", "--count", "origin/main...HEAD"],
    ) else {
        return (
            commit.clone(),
            Some(format!(
                "sibling {name} at {commit} (branch {branch}): origin/main ref unavailable"
            )),
        );
    };
    let mut parts = counts.split_whitespace();
    let behind: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let ahead: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if branch != "main" || behind != 0 || ahead != 0 {
        return (
            commit.clone(),
            Some(format!(
                "sibling {name} is not at origin/main: commit={commit} branch={branch} behind={behind} ahead={ahead}"
            )),
        );
    }
    (commit, None)
}

fn sparse_fetch_upstream(
    repo_url: &str,
    sparse_paths: &[String],
) -> Result<(PathBuf, String), String> {
    let tmp_dir = unique_temp_dir("re-rust-corpus")?;
    let mut clone_ok = Command::new("git")
        .args([
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--branch",
            "main",
            repo_url,
        ])
        .arg(&tmp_dir)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !clone_ok {
        let _ = fs::remove_dir_all(&tmp_dir);
        let fallback = Command::new("git")
            .args([
                "clone", "--quiet", "--depth", "1", "--sparse", "--branch", "main", repo_url,
            ])
            .arg(&tmp_dir)
            .output()
            .map_err(|e| format!("git clone {repo_url}: {e}"))?;
        if !fallback.status.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "git clone {repo_url} failed: {}",
                String::from_utf8_lossy(&fallback.stderr).trim()
            ));
        }
        clone_ok = true;
    }
    if !clone_ok {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("git clone {repo_url} failed"));
    }
    let sp = Command::new("git")
        .arg("-C")
        .arg(&tmp_dir)
        .args(["sparse-checkout", "set", "--no-cone"])
        .args(sparse_paths)
        .output()
        .map_err(|e| format!("git sparse-checkout {repo_url}: {e}"))?;
    if !sp.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "git sparse-checkout {repo_url} failed: {}",
            String::from_utf8_lossy(&sp.stderr).trim()
        ));
    }
    let commit = git_output(&tmp_dir, &["rev-parse", "--short=12", "HEAD"])
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("read HEAD commit of {repo_url}")
        })?;
    Ok((tmp_dir, commit))
}

fn resolve_regression_corpus(opts: &ResolveOptions) -> Result<ResolvedCorpus, String> {
    let mut warnings = Vec::new();
    let mut cleanup_dirs = Vec::new();

    // Steps 1-4 for manifest.
    let (manifest_path, manifest_source) = if let Some(ref p) = opts.env_manifest {
        let path = PathBuf::from(p);
        if !path.is_file() {
            return Err(format!("RE_CORPUS_MANIFEST unreadable: {p}"));
        }
        (path, format!("env:{p}"))
    } else {
        let sibling_ci = opts.workspace_root.join("RealityEngine_CI");
        let sibling_manifest = sibling_ci.join(MANIFEST_REL_PATH);
        if sibling_manifest.is_file() {
            let (commit, warn) = inspect_sibling_repo("RealityEngine_CI", &sibling_ci);
            if let Some(w) = warn {
                warnings.push(w);
            }
            (sibling_manifest, format!("sibling:{commit}"))
        } else if opts.disable_upstream {
            return Err(format!(
                "manifest not found at {} and upstream fetch disabled",
                sibling_manifest.display()
            ));
        } else {
            let (tmp_dir, commit) =
                sparse_fetch_upstream(&opts.upstream_ci_repo, &[format!("/{MANIFEST_REL_PATH}")])?;
            let path = tmp_dir.join(MANIFEST_REL_PATH);
            cleanup_dirs.push(tmp_dir);
            (path, format!("upstream:{commit}"))
        }
    };

    let raw_manifest = fs::read(&manifest_path)
        .map_err(|e| format!("read manifest {}: {e}", manifest_path.display()))?;
    let manifest_sha256 = sha256_hex(&raw_manifest);
    let manifest_text = String::from_utf8_lossy(&raw_manifest);
    let entries: Vec<String> = manifest_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if entries.is_empty() {
        return Err(format!(
            "manifest {} declared 0 entries",
            manifest_path.display()
        ));
    }

    // Steps 1-4 for corpus directory.
    let (corpus_dir, corpus_source) = if let Some(ref d) = opts.env_machines_dir {
        let path = PathBuf::from(d);
        if !path.is_dir() {
            return Err(format!("RE_MACHINES_DIR unreadable: {d}"));
        }
        (path, format!("env:{d}"))
    } else {
        let sibling_repo = opts.workspace_root.join("RealityEngine_Machines");
        let sibling_machines = sibling_repo.join("machines");
        if sibling_machines.is_dir() {
            let (commit, warn) = inspect_sibling_repo("RealityEngine_Machines", &sibling_repo);
            if let Some(w) = warn {
                warnings.push(w);
            }
            (sibling_machines, format!("sibling:{commit}"))
        } else if opts.disable_upstream {
            return Err(format!(
                "corpus directory not found at {} and upstream fetch disabled",
                sibling_machines.display()
            ));
        } else {
            let mut sparse_paths = Vec::with_capacity(entries.len() + 1);
            sparse_paths.push("/semantics-manifest.json".to_owned());
            for entry in &entries {
                sparse_paths.push(format!("/machines/{entry}"));
            }
            let (tmp_dir, commit) =
                sparse_fetch_upstream(&opts.upstream_machines_repo, &sparse_paths)?;
            let dir = tmp_dir.join("machines");
            cleanup_dirs.push(tmp_dir);
            (dir, format!("upstream:{commit}"))
        }
    };

    let mut files = Vec::new();
    let mut excluded = Vec::new();
    for entry in entries {
        if corpus_dir.join(&entry).is_file() {
            files.push(entry);
        } else if entry.starts_with("domains/") {
            return Err(format!(
                "manifest entry {entry:?} missing from corpus {}",
                corpus_dir.display()
            ));
        } else {
            excluded.push(entry);
        }
    }
    if files.is_empty() {
        return Err(format!(
            "manifest {} matched 0 files in corpus {} (refusing count-based fallback)",
            manifest_path.display(),
            corpus_dir.display()
        ));
    }

    Ok(ResolvedCorpus {
        manifest_source,
        manifest_sha256,
        corpus_dir,
        corpus_source,
        files,
        excluded,
        warnings,
        cleanup_dirs,
    })
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .expect("request");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("router answers");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

/// One named check and its outcome.
#[derive(Default)]
struct Checks {
    results: BTreeMap<String, Result<String, String>>,
}

impl Checks {
    fn pass(&mut self, id: impl Into<String>, detail: impl Into<String>) {
        self.results.insert(id.into(), Ok(detail.into()));
    }
    fn fail(&mut self, id: impl Into<String>, detail: impl Into<String>) {
        self.results.insert(id.into(), Err(detail.into()));
    }
    /// Records the first failure of a check that many paths can hit, and a pass
    /// only if nothing has failed it.
    fn once(&mut self, id: &str, ok: bool, detail: &str) {
        match self.results.get(id) {
            Some(Err(_)) => {}
            _ if ok => {
                self.results
                    .entry(id.to_owned())
                    .or_insert_with(|| Ok(detail.to_owned()));
            }
            _ => {
                self.results.insert(id.to_owned(), Err(detail.to_owned()));
            }
        }
    }
}

fn parse_vector(value: &Value) -> Option<Vec<f64>> {
    let parsed;
    let array = match value {
        Value::String(text) => {
            parsed = serde_json::from_str::<Value>(text).ok()?;
            parsed.as_array()?
        }
        Value::Array(items) => items,
        _ => return None,
    };
    array.iter().map(Value::as_f64).collect()
}

fn same(a: &[f64], b: &[f64]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (x - y).abs() < 1e-9)
}

async fn replay_machine(rel_file: &str, definition: &Value, checks: &mut Checks) {
    let router = app(Engine::new(SEED_DIMENSION));
    let machine = definition.get("machine").unwrap_or(definition);

    // Corpus-load guard: the machine registers and keeps its events. A loader
    // reading retired key names registers it with zero (RealityEngine_Rust#3).
    let (status, registered) =
        call(&router, "POST", "/api/machines", Some(definition.clone())).await;
    let id = registered["machine"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let total_events = registered["machine"]["totalEvents"].as_u64().unwrap_or(0);
    let declared_events: usize = machine["sequences"]
        .as_array()
        .map(|s| {
            s.iter()
                .map(|q| q["events"].as_array().map_or(0, Vec::len))
                .sum()
        })
        .unwrap_or(0);
    if status != StatusCode::OK || id.is_empty() {
        checks.fail(
            format!("load:{rel_file}"),
            format!("POST /api/machines answered {status}"),
        );
        return;
    }
    if total_events as usize == declared_events && declared_events > 0 {
        checks.pass(format!("load:{rel_file}"), format!("{total_events} events"));
    } else {
        checks.fail(
            format!("load:{rel_file}"),
            format!("registered {total_events} events; the file declares {declared_events}"),
        );
    }

    let (_, config) = call(&router, "GET", "/api/config", None).await;
    let canonical_dimension = config["eventDimension"].as_u64();
    checks.once(
        "key:config.eventDimension",
        canonical_dimension.is_some(),
        "GET /api/config must report eventDimension",
    );
    let dimension = canonical_dimension
        .or_else(|| config["dimension"].as_u64())
        .unwrap_or(0) as usize;
    let offset = machine["perceptualMapping"]["input"]["offset"]
        .as_u64()
        .unwrap_or(0) as usize;

    let Some(sequences) = machine["inputSequences"].as_array() else {
        return;
    };
    for (index, sequence) in sequences.iter().enumerate() {
        let metadata = &sequence["metadata"];
        let expected_count = metadata["expectedOutputCount"].as_u64();
        let expected_vector = parse_vector(&metadata["expectedOutputVector"]);
        let name = sequence["name"].as_str().unwrap_or("unnamed");
        let check = format!("seq:{rel_file}#{index}");
        if expected_count.is_none() && expected_vector.is_none() {
            checks.results.insert(
                check,
                Ok(format!("no declared oracle ({name}); not compared")),
            );
            continue;
        }

        call(&router, "POST", "/api/engine/reset", None).await;
        let mut emitted: Vec<Vec<f64>> = Vec::new();
        let mut problem = None;
        for event in sequence["events"].as_array().into_iter().flatten() {
            let Some(values) = parse_vector(event) else {
                problem = Some("an event is not a numeric vector".to_owned());
                break;
            };
            if offset + values.len() > dimension {
                problem = Some(format!("input region ends past eventDimension {dimension}"));
                break;
            }
            let (status, response) = call(
                &router,
                "POST",
                &format!("/api/machines/{id}/process"),
                Some(json!({ "inputEvent": values })),
            )
            .await;
            if status != StatusCode::OK {
                problem = Some(format!("POST /api/machines/:id/process answered {status}"));
                break;
            }
            let result = response.get("result").unwrap_or(&response);
            checks.once(
                "key:machine-process.inputEvent",
                result.get("inputEvent").is_some(),
                "the transition must carry inputEvent",
            );
            // A step that emitted counts once; its value is what the machine
            // presents, the fold, which a refusing fold reports as null.
            if !result["machineOutput"].is_null() {
                emitted.push(parse_vector(&result["mergedOutput"]).unwrap_or_default());
            }
        }
        if let Some(problem) = problem {
            checks.fail(check, format!("{name}: {problem}"));
            continue;
        }

        let mut wrong = Vec::new();
        if let Some(count) = expected_count
            && emitted.len() as u64 != count
        {
            wrong.push(format!(
                "emitted {} outputs, declared {count}",
                emitted.len()
            ));
        }
        if let Some(vector) = &expected_vector {
            let matched_last = emitted.last().is_some_and(|last| same(last, vector));
            if !matched_last {
                // On a no-assertion fixture (e.g. IFRS_Sec01#2 declaring
                // expectedOutputVector [0,0,0,0] with no emission), check the
                // machine's output region in the perceptual space, matching Go R1.
                let out_offset = machine["perceptualMapping"]["output"]["offset"]
                    .as_u64()
                    .map(|v| v as usize);
                let mut matched_space = false;
                if let Some(out_off) = out_offset {
                    let (st_status, st_body) =
                        call(&router, "GET", "/api/perceptual-simulation/state", None).await;
                    if st_status == StatusCode::OK
                        && let Some(space) = parse_vector(&st_body["state"]["perceptualSpace"])
                        && out_off + vector.len() <= space.len()
                    {
                        matched_space = same(&space[out_off..out_off + vector.len()], vector);
                    }
                }
                if !matched_space {
                    match emitted.last() {
                        Some(last) => {
                            wrong.push(format!("last output {last:?}, declared {vector:?}"))
                        }
                        None => wrong.push(format!("no output, declared {vector:?}")),
                    }
                }
            }
        }
        if wrong.is_empty() {
            checks.pass(check, name.to_owned());
        } else {
            checks.fail(check, format!("{name}: {}", wrong.join("; ")));
        }
    }
}

#[tokio::test]
async fn r1_corpus_conformance() {
    let base = root().join("conformance");
    let resolved = resolve_regression_corpus(&default_resolve_options(&root()))
        .unwrap_or_else(|e| panic!("R1 corpus resolution failed: {e}"));
    for w in &resolved.warnings {
        println!("WARNING: {w}");
    }
    println!("{}", resolved.summary_line());

    let mut checks = Checks::default();
    for rel_file in &resolved.files {
        let definition = read_json(&resolved.corpus_dir.join(rel_file));
        replay_machine(rel_file, &definition, &mut checks).await;
    }
    // A shape check no output reached is reported as such, never left absent.
    checks
        .results
        .entry("shape:engine-process.outputs".to_owned())
        .or_insert_with(|| {
            Ok("not reached: no sequence emitted an output; not compared".to_owned())
        });

    let known_path = base.join("known-failures.json");
    let known: BTreeMap<String, Value> = if known_path.exists() {
        serde_json::from_value(read_json(&known_path)["entries"].clone()).unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    if std::env::var("R1_RECORD_KNOWN").as_deref() == Ok("1") {
        let entries: BTreeMap<_, _> = checks
            .results
            .iter()
            .filter_map(|(id, r)| r.as_ref().err().map(|d| (id, d)))
            .map(|(id, detail)| {
                let issue = known
                    .get(id)
                    .and_then(|e| e["issue"].as_str())
                    .unwrap_or(UNCLASSIFIED);
                (id.clone(), json!({ "issue": issue, "detail": detail }))
            })
            .collect();
        let body = json!({
            "schema": 1,
            "purpose": "R1 ratchet: every entry is a failure with an issue. Rewrite with R1_RECORD_KNOWN=1, then classify each UNCLASSIFIED entry by hand.",
            "entries": entries,
        });
        fs::write(
            &known_path,
            serde_json::to_string_pretty(&body).unwrap() + "\n",
        )
        .expect("write known failures");
    }

    let mut unexpected = Vec::new();
    let mut stale = Vec::new();
    let mut unclassified = Vec::new();
    let mut report = BTreeMap::new();
    let (mut passed, mut known_failing, mut not_compared) = (0, 0, 0);
    for (id, result) in &checks.results {
        let listed = known.get(id);
        let verdict = match (result, listed) {
            (Ok(detail), None) if detail.contains("not compared") => {
                not_compared += 1;
                "not-compared"
            }
            (Ok(_), None) => {
                passed += 1;
                "pass"
            }
            (Ok(_), Some(_)) => {
                stale.push(id.clone());
                "stale-known-failure"
            }
            (Err(_), Some(entry)) => {
                known_failing += 1;
                if entry["issue"].as_str().is_none_or(|i| i == UNCLASSIFIED) {
                    unclassified.push(id.clone());
                }
                "known-failure"
            }
            (Err(_), None) => {
                unexpected.push(id.clone());
                "UNEXPECTED-FAILURE"
            }
        };
        let detail = match result {
            Ok(d) | Err(d) => d,
        };
        report.insert(
            id.clone(),
            json!({ "verdict": verdict, "detail": detail, "known": listed }),
        );
    }
    let orphaned: Vec<_> = known
        .keys()
        .filter(|id| !checks.results.contains_key(*id))
        .cloned()
        .collect();

    let report_dir = root().join("target").join("conformance");
    fs::create_dir_all(&report_dir).expect("report dir");
    let summary = json!({
        "tier": "R1",
        "corpus": {
            "source": resolved.corpus_source,
            "fileCount": resolved.files.len(),
            "excluded": resolved.excluded,
        },
        "manifest": {
            "source": resolved.manifest_source,
            "sha256": resolved.manifest_sha256,
        },
        "warnings": resolved.warnings,
        "counts": {
            "pass": passed,
            "knownFailure": known_failing,
            "notCompared": not_compared,
            "unexpectedFailure": unexpected.len(),
            "staleKnownFailure": stale.len(),
            "orphanedKnownFailure": orphaned.len(),
        },
        "checks": report,
    });
    fs::write(
        report_dir.join("r1-report.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .expect("write report");

    println!(
        "R1: {passed} pass, {known_failing} known failure, {not_compared} not compared (no declared oracle), \
         {} unexpected, {} stale, {} orphaned; report: target/conformance/r1-report.json",
        unexpected.len(),
        stale.len(),
        orphaned.len()
    );
    for id in &unexpected {
        println!("  UNEXPECTED {id}: {:?}", checks.results[id]);
    }
    let mut problems = Vec::new();
    if !unexpected.is_empty() {
        problems.push(format!("{} unexpected failure(s)", unexpected.len()));
    }
    if !stale.is_empty() {
        problems.push(format!(
            "known failures that now pass, remove them: {stale:?}"
        ));
    }
    if !orphaned.is_empty() {
        problems.push(format!("known failures naming no check: {orphaned:?}"));
    }
    if !unclassified.is_empty() {
        problems.push(format!(
            "{} known failure(s) still {UNCLASSIFIED}",
            unclassified.len()
        ));
    }
    assert!(problems.is_empty(), "R1 failed: {}", problems.join("; "));
}

#[test]
fn corpus_resolution_contract() {
    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    let tmp = unique_temp_dir("re-rust-contract-test").expect("tmp dir");
    let ci_up = tmp.join("up-ci");
    let machines_up = tmp.join("up-machines");
    let empty_ws = tmp.join("empty-ws");
    fs::create_dir_all(ci_up.join("config")).unwrap();
    fs::create_dir_all(machines_up.join("machines/domains/a")).unwrap();
    fs::create_dir_all(machines_up.join("machines/domains/b")).unwrap();
    fs::create_dir_all(&empty_ws).unwrap();

    git_ok(&ci_up, &["init", "-b", "main"]);
    fs::write(
        ci_up.join(MANIFEST_REL_PATH),
        "# test\ndomains/a/M1.json\nrag_corrective_cycle.json\n",
    )
    .unwrap();
    git_ok(&ci_up, &["add", "."]);
    git_ok(&ci_up, &["commit", "-m", "init"]);
    let ci_sha = git_ok(&ci_up, &["rev-parse", "--short=12", "HEAD"]);

    git_ok(&machines_up, &["init", "-b", "main"]);
    fs::write(machines_up.join("machines/domains/a/M1.json"), "{}").unwrap();
    fs::write(machines_up.join("machines/domains/b/M2.json"), "{}").unwrap();
    fs::write(machines_up.join("semantics-manifest.json"), "{}").unwrap();
    git_ok(&machines_up, &["add", "."]);
    git_ok(&machines_up, &["commit", "-m", "init"]);
    let m_sha = git_ok(&machines_up, &["rev-parse", "--short=12", "HEAD"]);

    // Step 3: upstream fetch with no siblings.
    let res = resolve_regression_corpus(&ResolveOptions {
        workspace_root: empty_ws.clone(),
        env_manifest: None,
        env_machines_dir: None,
        upstream_ci_repo: ci_up.to_string_lossy().into_owned(),
        upstream_machines_repo: machines_up.to_string_lossy().into_owned(),
        disable_upstream: false,
    })
    .expect("step 3 upstream fetch");
    assert_eq!(res.manifest_source, format!("upstream:{ci_sha}"));
    assert_eq!(res.corpus_source, format!("upstream:{m_sha}"));
    assert_eq!(res.files, vec!["domains/a/M1.json"]);
    assert_eq!(res.excluded, vec!["rag_corrective_cycle.json"]);
    assert!(res.summary_line().contains("sha256="));
    drop(res);

    // Upstream manifest update changes what the next run replays.
    fs::write(
        ci_up.join(MANIFEST_REL_PATH),
        "domains/a/M1.json\ndomains/b/M2.json\n",
    )
    .unwrap();
    git_ok(&ci_up, &["add", "."]);
    git_ok(&ci_up, &["commit", "-m", "add M2"]);
    let res2 = resolve_regression_corpus(&ResolveOptions {
        workspace_root: empty_ws.clone(),
        env_manifest: None,
        env_machines_dir: None,
        upstream_ci_repo: ci_up.to_string_lossy().into_owned(),
        upstream_machines_repo: machines_up.to_string_lossy().into_owned(),
        disable_upstream: false,
    })
    .expect("step 3 after upstream update");
    assert_eq!(res2.files, vec!["domains/a/M1.json", "domains/b/M2.json"]);
    drop(res2);

    // Step 4: hard failure when unresolved.
    let err = resolve_regression_corpus(&ResolveOptions {
        workspace_root: empty_ws.clone(),
        env_manifest: None,
        env_machines_dir: None,
        upstream_ci_repo: ci_up.to_string_lossy().into_owned(),
        upstream_machines_repo: machines_up.to_string_lossy().into_owned(),
        disable_upstream: true,
    });
    assert!(err.is_err());

    // Step 1: explicit env vars win.
    let res_env = resolve_regression_corpus(&ResolveOptions {
        workspace_root: empty_ws,
        env_manifest: Some(ci_up.join(MANIFEST_REL_PATH).to_string_lossy().into_owned()),
        env_machines_dir: Some(machines_up.join("machines").to_string_lossy().into_owned()),
        upstream_ci_repo: String::new(),
        upstream_machines_repo: String::new(),
        disable_upstream: true,
    })
    .expect("step 1 explicit env");
    assert!(res_env.manifest_source.starts_with("env:"));
    assert!(res_env.corpus_source.starts_with("env:"));
    drop(res_env);

    let _ = fs::remove_dir_all(&tmp);
}
