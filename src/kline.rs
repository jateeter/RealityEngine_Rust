//! K-lines: episodes captured at their corpus boundaries while the engine
//! steps, kept in a persistent store per engine instance (RealityEngine_CI#603,
//! this repo's #81).
//!
//! SURFACE_SPEC.md governs: "Boundaries: where a K-line starts and ends",
//! "Paths that dwell, fork or merge", "Scope", "Identity, clock and parity",
//! "Managing K-lines during operation", "The K-line store" and "Record". This
//! is the RE half: the episode, its active lists, OSRE, OSRE(m) and scope.
//!
//! The tracker observes committed steps and never re-derives the transition
//! rule. At each step it reads, per sequence, which events matched and which
//! were activated (`sequenceResults`) and which are active afterwards (the
//! resident machines), and combines that with its own record of which K-line
//! holds which event. It follows C++ `kline.cpp` line for line, so the three
//! voters' records and this follower's are built the same way.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde_json::{Map, Value, json};

use crate::{Event, Machine, instance_clock::InstanceClock, step::TrajectoryEntry};

// ── JCS, SHA-256, the corpus fingerprint ────────────────────────────────────

/// RFC 8785 (JCS): keys in code-point order, numbers in ECMAScript form, the
/// minimal escapes. Keys here are ASCII, where UTF-8 byte order and JCS's
/// UTF-16 order agree.
pub(crate) fn jcs(value: &Value) -> String {
    let mut out = String::new();
    append_jcs(&mut out, value);
    out
}

fn append_jcs(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&crate::ecmascript_number(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => append_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_jcs(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_string(out, key);
                out.push(':');
                append_jcs(out, &map[key]);
            }
            out.push('}');
        }
    }
}

fn append_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Lower-case hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `sha256/resident-declared-v1` over (name, declared machine object) pairs.
pub(crate) fn corpus_fingerprint(declared: &[(String, Value)]) -> String {
    let mut lines: Vec<(String, String)> = declared
        .iter()
        .map(|(name, machine)| (name.clone(), sha256_hex(jcs(machine).as_bytes())))
        .collect();
    lines.sort();
    let all: String = lines
        .iter()
        .map(|(name, hex)| format!("{name}\t{hex}\n"))
        .collect();
    sha256_hex(all.as_bytes())
}

// ── Values ──────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub(crate) struct Stamp {
    pub(crate) instance: String,
    pub(crate) lamport: u64,
    pub(crate) commit: u64,
    pub(crate) step: i64,
}

impl Stamp {
    fn json(&self) -> Value {
        json!({ "instance": self.instance, "lamport": self.lamport, "commit": self.commit, "step": self.step })
    }

    fn from(v: &Value) -> Self {
        Self {
            instance: v["instance"].as_str().unwrap_or_default().to_owned(),
            lamport: number(&v["lamport"]) as u64,
            commit: number(&v["commit"]) as u64,
            step: number(&v["step"]) as i64,
        }
    }
}

fn number(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

pub(crate) const FEEDBACK_HOPS_DEFAULT: u64 = 3;
pub(crate) const FEEDBACK_HOPS_MAX: u64 = 16;
pub(crate) const STORE_MAX_BYTES_DEFAULT: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const STORE_MAX_BYTES_MAX: u64 = 9_007_199_254_740_991;
/// klineMaxSpan (SURFACE_SPEC "Windows", the span limit).
pub(crate) const MAX_SPAN_DEFAULT: u64 = 256;
pub(crate) const MAX_SPAN_MAX: u64 = 65_536;
/// klineQuietSteps (SURFACE_SPEC "Flow windows").
pub(crate) const QUIET_STEPS_DEFAULT: u64 = 3;
pub(crate) const QUIET_STEPS_MAX: u64 = 1_024;

#[derive(Clone, Debug)]
pub(crate) struct Controls {
    pub(crate) capture: bool,
    pub(crate) feedback_hops: u64,
    pub(crate) store_max_bytes: u64,
    /// Applied to K-lines that open after it changes.
    pub(crate) max_span: u64,
    /// Phase 2, flow windows: whether new flow K-lines open, and the quiet
    /// steps that close one (SURFACE_SPEC "Flow windows").
    pub(crate) flow_capture: bool,
    pub(crate) quiet_steps: u64,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            capture: false,
            feedback_hops: FEEDBACK_HOPS_DEFAULT,
            store_max_bytes: STORE_MAX_BYTES_DEFAULT,
            max_span: MAX_SPAN_DEFAULT,
            flow_capture: false,
            quiet_steps: QUIET_STEPS_DEFAULT,
        }
    }
}

/// A region (offset, length).
pub(crate) type Region = (i64, i64);

/// One machine's operation in a step's mergeBatch, by corpus name.
#[derive(Clone, Debug)]
pub(crate) struct Op {
    pub(crate) machine: String,
    pub(crate) region: Region,
    pub(crate) values: Vec<f64>,
    pub(crate) sequence_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ActiveEntry {
    pub(crate) machine: String,
    pub(crate) sequence: String,
    pub(crate) event: String,
    pub(crate) just_matched: bool,
}

/// What the tracker reads at a step's completion point.
pub(crate) struct StepView<'a> {
    pub(crate) step: i64,
    pub(crate) commit: u64,
    pub(crate) machines: &'a BTreeMap<String, Machine>,
    /// `machineResults` by machine id: `transitionResult` and `inputEvent`.
    pub(crate) results: &'a Map<String, Value>,
    pub(crate) isre: &'a TrajectoryEntry,
    pub(crate) osre: &'a TrajectoryEntry,
    pub(crate) ops: Vec<Op>,
    /// The held output regions after this step (re-kline/4, RealityEngine_CI#1134).
    pub(crate) held: Vec<crate::snapshot::Held>,
    pub(crate) fingerprint: String,
}

fn region_of(mapping: Option<&Value>) -> Region {
    let get = |k: &str| {
        mapping
            .and_then(|m| m.get(k))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as i64
    };
    (get("offset"), get("length"))
}

/// The machine's (input, output) regions, when it declares a mapping.
pub(crate) fn regions(m: &Machine) -> Option<(Region, Region)> {
    let mapping = m.raw.get("perceptualMapping").filter(|v| v.is_object())?;
    Some((
        region_of(mapping.get("input")),
        region_of(mapping.get("output")),
    ))
}

fn overlaps(a: Region, b: Region) -> bool {
    a.1 > 0 && b.1 > 0 && a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}

fn entry_json(e: &TrajectoryEntry, keep: &[Region]) -> Value {
    let nz: Vec<Value> = e
        .non_zero
        .iter()
        .filter(|(index, _)| {
            let index = *index as i64;
            keep.is_empty() || keep.iter().any(|r| index >= r.0 && index < r.0 + r.1)
        })
        .map(|(index, value)| json!({ "index": index, "value": value }))
        .collect();
    json!({ "stepNumber": e.step_number, "length": e.length, "nonZero": nz })
}

pub(crate) fn actives_json(mut list: Vec<ActiveEntry>) -> Value {
    list.sort_by(|a, b| {
        (&a.machine, &a.sequence, &a.event).cmp(&(&b.machine, &b.sequence, &b.event))
    });
    Value::Array(
        list.into_iter()
            .map(|e| json!({ "machine": e.machine, "sequence": e.sequence, "event": e.event, "justMatched": e.just_matched }))
            .collect(),
    )
}

/// The comparator an element is held to, under C++'s names.
fn comparator_of(declared: &str, machine: &str) -> &'static str {
    let name = if declared.is_empty() {
        machine
    } else {
        declared
    };
    match name {
        "equals" | "custom" => "equals",
        "threshold" => "threshold",
        "pattern" => "pattern",
        _ => "gte",
    }
}

/// The first comparison that failed for `event` against `input`.
fn difference_of(event: &Event, machine_algorithm: &str, input: &[f64], region: Region) -> Value {
    let mut idx = 0;
    if input.len() == event.elements.len() {
        for (i, (element, &actual)) in event.elements.iter().zip(input).enumerate() {
            let comparator = comparator_of(&element.comparator, machine_algorithm);
            let v = element.value;
            let ok = match comparator {
                "equals" => actual == v,
                "threshold" => (v - actual).abs() <= element.threshold.unwrap_or(0.1),
                "pattern" => 1.0 - (v - actual).abs() >= element.threshold.unwrap_or(0.5),
                _ => {
                    let t = element.threshold.unwrap_or(0.5);
                    (actual >= t) == (v >= t)
                }
            };
            if !ok {
                idx = i;
                break;
            }
        }
    }
    let element = event.elements.get(idx);
    let comparator = element.map_or(comparator_of("", machine_algorithm), |e| {
        comparator_of(&e.comparator, machine_algorithm)
    });
    let threshold = match (comparator, element) {
        ("threshold", Some(e)) => json!(e.threshold.unwrap_or(0.1)),
        ("pattern" | "gte", Some(e)) => json!(e.threshold.unwrap_or(0.5)),
        _ => Value::Null,
    };
    json!({
        "expected": [event.id],
        "elementIndex": idx,
        "cell": region.0 + idx as i64,
        "value": input.get(idx).copied().unwrap_or(0.0),
        "comparator": comparator,
        "threshold": threshold,
        "cells": [region.0, region.0 + region.1 - 1],
    })
}

pub(crate) fn initial_actives(m: &Machine) -> Vec<ActiveEntry> {
    let mut out = Vec::new();
    for (sid, seq) in &m.sequences {
        for (eid, ev) in &seq.events {
            if ev.initial {
                out.push(ActiveEntry {
                    machine: m.name.clone(),
                    sequence: sid.clone(),
                    event: eid.clone(),
                    just_matched: false,
                });
            }
        }
    }
    out
}

pub(crate) fn actives_of(m: &Machine) -> Vec<ActiveEntry> {
    let mut out = Vec::new();
    for (sid, seq) in &m.sequences {
        for (eid, ev) in &seq.events {
            if ev.active {
                out.push(ActiveEntry {
                    machine: m.name.clone(),
                    sequence: sid.clone(),
                    event: eid.clone(),
                    just_matched: ev.was_just_matched,
                });
            }
        }
    }
    out
}

// ── The store ───────────────────────────────────────────────────────────────

const SEAL_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub(crate) struct Meta {
    id: String,
    machine: String,
    sequence: String,
    outcome: String,
    close_commit: u64,
    line: usize,
    segment: String,
    offset: u64,
    /// re-kline/1, /2 or /3; empty for a composition record.
    format: String,
    kind: String,
    open_reason: String,
}

#[derive(Clone, Debug, Default)]
struct Segment {
    name: String,
    bytes: u64,
    sealed: bool,
    exported: bool,
    sha256: String,
    fingerprint: String,
    archived: bool,
    /// The K-line record format it holds, once it holds one.
    format: String,
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write failed: {}: {e}", tmp.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync failed: {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename failed: {}: {e}", path.display()))
}

/// `segment-<commit>.jsonl` -> commit.
fn segment_commit(name: &str) -> Option<u64> {
    name.strip_prefix("segment-")?
        .strip_suffix(".jsonl")?
        .parse()
        .ok()
}

/// The append-only store under `<INSTANCE_KLINE_DIR>/<uuid>/`. Without a
/// directory it keeps its lines in memory (an instance whose UUID was minted).
#[derive(Default)]
pub(crate) struct Store {
    dir: Option<PathBuf>,
    segments: Vec<Segment>,
    metas: Vec<Meta>,
    by_id: BTreeMap<String, usize>,
    /// sustain-end events per K-line: (through, raw line)
    events: BTreeMap<String, Vec<(i64, String)>>,
    lines: Vec<String>,
    appends: u64,
    warnings: Arc<Mutex<Vec<String>>>,
    last_controls: Controls,
    /// The control that bounds this store, named in its budget warning: the
    /// PE's ISRE composition store shares the format (`isreStoreMaxBytes`).
    budget_name: Option<&'static str>,
    /// Whether the directory has been read. Opening creates the directory and
    /// reads nothing (SURFACE_SPEC "The K-line store": boot reads no segment,
    /// RealityEngine_CI#1160); the first use reads it, as C++
    /// `Store::ensure_loaded` does.
    loaded: bool,
}

impl Store {
    pub(crate) fn open(dir: Option<PathBuf>) -> Result<Self, String> {
        let store = Self {
            loaded: dir.is_none(),
            dir,
            ..Self::default()
        };
        if let Some(dir) = &store.dir {
            fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        Ok(store)
    }

    /// Whether the directory has been read (an in-memory store always has).
    pub(crate) fn is_loaded(&self) -> bool {
        self.loaded || self.dir.is_none()
    }

    /// Reads the directory on first use: a K-line route, the first captured
    /// step, a budget or control change. Every later call is a no-op.
    pub(crate) fn ensure_loaded(&mut self) -> Result<(), String> {
        if self.is_loaded() {
            return Ok(());
        }
        self.loaded = true;
        match self.dir.clone() {
            Some(dir) => self.load(&dir),
            None => Ok(()),
        }
    }

    fn load(&mut self, dir: &Path) -> Result<(), String> {
        let mut known: BTreeMap<String, Segment> = BTreeMap::new();
        if let Ok(text) = fs::read_to_string(dir.join("manifest.json"))
            && let Ok(m) = serde_json::from_str::<Value>(&text)
        {
            for s in m["segments"].as_array().into_iter().flatten() {
                let seg = Segment {
                    name: s["segment"].as_str().unwrap_or_default().to_owned(),
                    sealed: s["sealed"].as_bool().unwrap_or(false),
                    exported: s["exported"].as_bool().unwrap_or(false),
                    sha256: s["sha256"].as_str().unwrap_or_default().to_owned(),
                    fingerprint: s["fingerprint"].as_str().unwrap_or_default().to_owned(),
                    archived: s["archived"].as_bool().unwrap_or(false),
                    bytes: 0,
                    format: s["format"].as_str().unwrap_or_default().to_owned(),
                };
                known.insert(seg.name.clone(), seg);
            }
        }
        let mut names: Vec<String> = fs::read_dir(dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
            .filter(|n| segment_commit(n).is_some())
            .collect();
        names.sort_by_key(|n| segment_commit(n));
        for name in names {
            let path = dir.join(&name);
            let mut bytes =
                fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            // A half-written last record is truncated: everything after the last newline.
            let good = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            if good != bytes.len() {
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_len(good as u64))
                    .map_err(|e| format!("cannot truncate {}: {e}", path.display()))?;
                bytes.truncate(good);
            }
            let mut seg = known.remove(&name).unwrap_or_default();
            seg.name = name.clone();
            seg.bytes = bytes.len() as u64;
            let mut offset = 0u64;
            for line in bytes.split(|b| *b == b'\n') {
                if offset >= bytes.len() as u64 {
                    break;
                }
                if let Ok(text) = std::str::from_utf8(line) {
                    self.index_line(text, &name, offset, 0);
                }
                offset += line.len() as u64 + 1;
            }
            if seg.format.is_empty()
                && let Some(m) = self
                    .metas
                    .iter()
                    .find(|m| m.segment == name && !m.format.is_empty())
            {
                seg.format = m.format.clone();
            }
            self.segments.push(seg);
        }
        self.write_index()
    }

    fn index_line(&mut self, raw: &str, segment: &str, offset: u64, line: usize) {
        let Ok(j) = serde_json::from_str::<Value>(raw) else {
            return; // an unparseable line inside a segment is not a record
        };
        match j["format"].as_str() {
            Some(f @ ("re-kline/1" | "re-kline/2" | "re-kline/3" | "re-kline/4")) => {
                let v2 = f != "re-kline/1";
                if let Some(seg) = self.segments.iter_mut().find(|s| s.name == segment)
                    && seg.format.is_empty()
                {
                    seg.format = f.to_owned();
                }
                // A re-kline/1 record reads as an episode departure.
                let meta = Meta {
                    format: f.to_owned(),
                    kind: if v2 {
                        j["kind"].as_str().unwrap_or("episode")
                    } else {
                        "episode"
                    }
                    .to_owned(),
                    open_reason: if v2 {
                        j["open"]["reason"].as_str().unwrap_or("departure")
                    } else {
                        "departure"
                    }
                    .to_owned(),
                    id: j["id"].as_str().unwrap_or_default().to_owned(),
                    machine: j["focal"]["machine"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    sequence: j["focal"]["sequence"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    outcome: j["outcome"].as_str().unwrap_or_default().to_owned(),
                    close_commit: number(&j["close"]["commit"]) as u64,
                    line,
                    segment: segment.to_owned(),
                    offset,
                };
                self.by_id.insert(meta.id.clone(), self.metas.len());
                self.metas.push(meta);
            }
            Some("re-isre-composition/1") => {
                let commit = number(&j["re"]["commit"]) as u64;
                let meta = Meta {
                    id: commit.to_string(),
                    close_commit: commit,
                    line,
                    segment: segment.to_owned(),
                    offset,
                    ..Meta::default()
                };
                self.by_id.insert(meta.id.clone(), self.metas.len());
                self.metas.push(meta);
            }
            Some("re-kline-event/1") => {
                self.events
                    .entry(j["kline"].as_str().unwrap_or_default().to_owned())
                    .or_default()
                    .push((number(&j["through"]) as i64, raw.to_owned()));
            }
            _ => {}
        }
    }

    fn active_segment(
        &mut self,
        fingerprint: &str,
        commit: u64,
        format: &str,
    ) -> Result<usize, String> {
        if let Some(last) = self.segments.last_mut()
            && !last.sealed
        {
            let other_corpus =
                !last.fingerprint.is_empty() && last.fingerprint != fingerprint && last.bytes > 0;
            // One K-line format per segment: a change seals it, as a
            // fingerprint change does (SURFACE_SPEC "Record", re-kline/2).
            let other_format =
                !format.is_empty() && !last.format.is_empty() && last.format != format;
            if !other_corpus && !other_format && last.bytes < SEAL_BYTES {
                if last.fingerprint.is_empty() {
                    last.fingerprint = fingerprint.to_owned();
                }
                return Ok(self.segments.len() - 1);
            }
            let i = self.segments.len() - 1;
            self.seal(i)?;
        }
        self.segments.push(Segment {
            name: format!("segment-{commit}.jsonl"),
            fingerprint: fingerprint.to_owned(),
            ..Segment::default()
        });
        self.write_manifest()?;
        Ok(self.segments.len() - 1)
    }

    fn seal(&mut self, i: usize) -> Result<(), String> {
        self.segments[i].sealed = true;
        if let Some(dir) = &self.dir {
            let bytes = fs::read(dir.join(&self.segments[i].name)).unwrap_or_default();
            self.segments[i].sha256 = sha256_hex(&bytes);
        }
        self.write_manifest()
    }

    /// Appends the step's lines (records and events, in order) and makes them
    /// durable before returning.
    pub(crate) fn append(
        &mut self,
        lines: &[Value],
        fingerprint: &str,
        commit: u64,
    ) -> Result<(), String> {
        if lines.is_empty() {
            return Ok(());
        }
        self.ensure_loaded()?;
        let format = lines
            .iter()
            .filter_map(|l| l["format"].as_str())
            .find(|f| {
                *f == "re-kline/1" || *f == "re-kline/2" || *f == "re-kline/3" || *f == "re-kline/4"
            })
            .unwrap_or_default()
            .to_owned();
        let si = self.active_segment(fingerprint, commit, &format)?;
        let name = self.segments[si].name.clone();
        let mut bytes = String::new();
        let mut raws = Vec::new();
        let mut offset = self.segments[si].bytes;
        for line in lines {
            let raw = jcs(line);
            raws.push((raw.clone(), offset));
            offset += raw.len() as u64 + 1;
            bytes.push_str(&raw);
            bytes.push('\n');
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(&name);
            let mut file = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o644)
                .open(&path)
                .map_err(|e| format!("cannot append to {}: {e}", path.display()))?;
            file.write_all(bytes.as_bytes())
                .map_err(|e| format!("append failed: {}: {e}", path.display()))?;
            // Durable before the step's completion is published.
            file.sync_all()
                .map_err(|e| format!("fsync failed: {}: {e}", path.display()))?;
        }
        let persistent = self.dir.is_some();
        for (raw, off) in raws {
            let line = if persistent {
                0
            } else {
                self.lines.push(raw.clone());
                self.lines.len() - 1
            };
            self.index_line(&raw, &name, off, line);
        }
        self.segments[si].bytes += bytes.len() as u64;
        // index.json is a cache rebuilt at boot: every 64 appends, not every step.
        self.appends += 1;
        if self.appends.is_multiple_of(64) {
            self.write_index()?;
        }
        Ok(())
    }

    fn checkpoint(&self, open: &Value) -> Result<(), String> {
        match &self.dir {
            Some(dir) => write_durable(
                &dir.join("open.json"),
                format!("{}\n", jcs(open)).as_bytes(),
            ),
            None => Ok(()),
        }
    }

    fn read_checkpoint(&self) -> Option<Value> {
        let dir = self.dir.as_ref()?;
        serde_json::from_str(&fs::read_to_string(dir.join("open.json")).ok()?).ok()
    }

    fn raw_at(&self, m: &Meta) -> String {
        let Some(dir) = &self.dir else {
            return self.lines.get(m.line).cloned().unwrap_or_default();
        };
        let Ok(bytes) = fs::read(dir.join(&m.segment)) else {
            return String::new();
        };
        let start = (m.offset as usize).min(bytes.len());
        let end = bytes[start..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |i| start + i);
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    }

    fn raw_events(&self, id: &str) -> Vec<String> {
        self.events
            .get(id)
            .map(|list| list.iter().map(|(_, raw)| raw.clone()).collect())
            .unwrap_or_default()
    }

    fn record_at(&self, m: &Meta) -> Value {
        let mut j: Value = serde_json::from_str(&self.raw_at(m)).unwrap_or(Value::Null);
        // A sustain-end appended later belongs on the record as served.
        if let Some(list) = self.events.get(&m.id)
            && let Some((through, _)) = list.last()
        {
            j["sustain"] = json!({ "through": through, "ended": true });
        }
        j
    }

    /// This store, its budget warnings naming `name`.
    pub(crate) fn with_budget_name(mut self, name: &'static str) -> Self {
        self.budget_name = Some(name);
        self
    }

    /// Every record whose commit lies in `[from, to]` (`to` None: no bound),
    /// ascending: (commit, its stored line, its segment).
    pub(crate) fn lines_between(&self, from: u64, to: Option<u64>) -> Vec<(u64, String, String)> {
        self.metas
            .iter()
            .filter(|m| m.close_commit >= from && to.is_none_or(|t| m.close_commit <= t))
            .map(|m| (m.close_commit, self.raw_at(m), m.segment.clone()))
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.metas.len()
    }

    fn record(&self, id: &str) -> Option<Value> {
        self.by_id.get(id).map(|i| self.record_at(&self.metas[*i]))
    }

    pub(crate) fn stats(&self, controls: &Controls) -> Value {
        let mut by_outcome: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_machine: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        let mut by_reason: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
        for m in &self.metas {
            *by_outcome.entry(m.outcome.clone()).or_default() += 1;
            if !m.format.is_empty() {
                // a K-line, not a composition record
                *by_reason.entry(m.open_reason.clone()).or_default() += 1;
                *by_kind.entry(m.kind.clone()).or_default() += 1;
            }
            *by_machine
                .entry(m.machine.clone())
                .or_default()
                .entry(m.outcome.clone())
                .or_default() += 1;
        }
        let live: Vec<&Segment> = self.segments.iter().filter(|s| !s.archived).collect();
        json!({
            "byOutcome": by_outcome,
            "byMachine": by_machine,
            "byOpenReason": by_reason,
            "byKind": by_kind,
            "segments": live.len(),
            "bytes": live.iter().map(|s| s.bytes).sum::<u64>(),
            "budget": controls.store_max_bytes,
            "warnings": self.compute_warnings(controls),
        })
    }

    fn compute_warnings(&self, controls: &Controls) -> Vec<String> {
        let sealed: u64 = self
            .segments
            .iter()
            .filter(|s| s.sealed && !s.archived)
            .map(|s| s.bytes)
            .sum();
        let unexported = self
            .segments
            .iter()
            .filter(|s| s.sealed && !s.archived && !s.exported)
            .count();
        if sealed > controls.store_max_bytes && unexported > 0 {
            vec![format!(
                "{} reached: {unexported} unexported sealed segment(s) are kept; export them to free space",
                self.budget_name.unwrap_or("klineStoreMaxBytes")
            )]
        } else {
            Vec::new()
        }
    }

    pub(crate) fn mark_exported(&mut self, names: &BTreeSet<String>) -> Result<(), String> {
        self.ensure_loaded()?;
        for s in &mut self.segments {
            if names.contains(&s.name) {
                s.exported = true;
            }
        }
        self.write_manifest()?;
        let controls = self.last_controls.clone();
        self.refresh_warnings(&controls);
        Ok(())
    }

    pub(crate) fn refresh_warnings(&mut self, controls: &Controls) {
        self.last_controls = controls.clone();
        // A budget change is a trigger: the warnings measure what is stored.
        let w = match self.ensure_loaded() {
            Ok(()) => self.compute_warnings(controls),
            Err(error) => vec![format!("K-line store unreadable: {error}")],
        };
        if let Ok(mut cache) = self.warnings.lock() {
            *cache = w;
        }
    }

    pub(crate) fn cached_warnings(&self) -> Vec<String> {
        self.warnings.lock().map(|w| w.clone()).unwrap_or_default()
    }

    pub(crate) fn enforce_budget(&mut self, controls: &Controls) -> Result<(), String> {
        self.ensure_loaded()?;
        let sealed_bytes = |segs: &[Segment]| -> u64 {
            segs.iter()
                .filter(|s| s.sealed && !s.archived)
                .map(|s| s.bytes)
                .sum()
        };
        let mut moved = false;
        while sealed_bytes(&self.segments) > controls.store_max_bytes {
            // Never evict an unexported segment.
            let Some(i) = self
                .segments
                .iter()
                .position(|s| s.sealed && s.exported && !s.archived)
            else {
                break;
            };
            if let Some(dir) = &self.dir {
                fs::create_dir_all(dir.join("archive")).map_err(|e| e.to_string())?;
                let name = &self.segments[i].name;
                fs::rename(dir.join(name), dir.join("archive").join(name))
                    .map_err(|e| e.to_string())?;
            }
            self.segments[i].archived = true;
            moved = true;
        }
        if moved {
            let gone: BTreeSet<String> = self
                .segments
                .iter()
                .filter(|s| s.archived)
                .map(|s| s.name.clone())
                .collect();
            self.metas.retain(|m| !gone.contains(&m.segment));
            self.by_id = self
                .metas
                .iter()
                .enumerate()
                .map(|(i, m)| (m.id.clone(), i))
                .collect();
            self.write_manifest()?;
            self.write_index()?;
        }
        self.refresh_warnings(controls);
        Ok(())
    }

    fn write_manifest(&self) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let segs: Vec<Value> = self
            .segments
            .iter()
            .map(|s| {
                json!({
                    "segment": s.name, "sealed": s.sealed, "exported": s.exported, "sha256": s.sha256,
                    "fingerprint": s.fingerprint, "archived": s.archived, "bytes": s.bytes,
                    "format": s.format,
                })
            })
            .collect();
        write_durable(
            &dir.join("manifest.json"),
            format!("{}\n", jcs(&json!({ "segments": segs }))).as_bytes(),
        )
    }

    fn write_index(&self) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let mut ids = Map::new();
        let mut counts: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        for m in &self.metas {
            ids.insert(
                m.id.clone(),
                json!({ "segment": m.segment, "offset": m.offset }),
            );
            *counts
                .entry(format!("{}\t{}", m.machine, m.sequence))
                .or_default()
                .entry(m.outcome.clone())
                .or_default() += 1;
        }
        write_durable(
            &dir.join("index.json"),
            format!("{}\n", jcs(&json!({ "ids": ids, "counts": counts }))).as_bytes(),
        )
    }
}

// ── The tracker ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct PathEntry {
    event: String,
    step: i64,
    milestone: bool,
    outputs: Value,
    /// A flow K-line's entries name their sequence (reading 18).
    sequence: String,
}

impl PathEntry {
    fn json(&self) -> Value {
        let mut j = json!({ "event": self.event, "step": self.step, "milestone": self.milestone, "outputs": self.outputs });
        if !self.sequence.is_empty() {
            j["sequence"] = json!(self.sequence);
        }
        j
    }
}

#[derive(Clone, Debug, Default)]
struct Open {
    id: String,
    machine: String,
    sequence: String,
    /// The event id that activated what it holds first.
    activator: String,
    open: Stamp,
    held: BTreeSet<String>,
    path: Vec<PathEntry>,
    refused_by: String,
    /// Projected onto the focal machine, step by step: what a record carries
    /// when the ring is gone (a shutdown).
    focal_pairs: Vec<Value>,
    focal_active_before: Value,
    focal_held_before: Value,
    input: Region,
    output: Region,
    // re-kline/2 (SURFACE_SPEC "Windows", "Readings that pin the rules")
    reason: String,
    rank: i64,
    continues: String,
    /// The K-lines spliced into this one, each at the first step it
    /// qualified, as checkpoint objects (SURFACE_SPEC "Splices", RealityEngine_CI#1103).
    spliced: Vec<Value>,
    max_span: i64,
    rest: i64,
    rest_in: BTreeMap<i64, f64>,
    rest_out: BTreeMap<i64, f64>,
    hist_isre: BTreeMap<i64, i64>,
    hist_osre: BTreeMap<i64, i64>,
    claim: String,
    // phase 2: a flow K-line (SURFACE_SPEC "Flow windows", readings 14-21)
    kind: String,
    quiet_steps: i64,
    quiet: i64,
    episodes: Vec<String>,
}

/// A machine's settled pair: (step, ISRE cells, OSRE cells); step -1 is the zero pair.
type SettledPair = (i64, BTreeMap<i64, f64>, BTreeMap<i64, f64>);

/// A continuation, opened at the start of the next step holding what its
/// predecessor held (reading 3).
#[derive(Clone, Debug)]
struct Carry {
    kind: String,
    machine: String,
    sequence: String,
    reason: String,
    continues: String,
    held: BTreeSet<String>,
}

fn rank_of(reason: &str) -> i64 {
    match reason {
        "continuation" => 0,
        "entry" => 1,
        _ => 3,
    }
}

fn cells_in(e: &TrajectoryEntry, r: Region) -> BTreeMap<i64, f64> {
    e.non_zero
        .iter()
        .filter(|(index, _)| {
            let index = *index as i64;
            index >= r.0 && index < r.0 + r.1
        })
        .map(|(index, value)| (*index as i64, *value))
        .collect()
}

/// The cells of `now` that differ from `rest`, compared exactly (reading 1).
fn deviation(now: &BTreeMap<i64, f64>, rest: &BTreeMap<i64, f64>) -> i64 {
    let changed = now.iter().filter(|(i, v)| rest.get(*i) != Some(*v)).count();
    let gone = rest.keys().filter(|i| !now.contains_key(*i)).count();
    (changed + gone) as i64
}

/// Reading 7: the record's path and pairs with each run folded into its first
/// step, `repeat` counting the further identical steps.
pub(crate) fn fold_runs(record: &mut Value) {
    let strip = |v: &Value, keys: &[&str]| -> Value {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            for k in keys {
                o.remove(*k);
            }
        }
        v
    };
    let mut groups: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    for e in record["path"].as_array().into_iter().flatten() {
        groups
            .entry(e["step"].as_i64().unwrap_or(0))
            .or_default()
            .push(strip(e, &["repeat"]));
    }
    let group_key = |step: i64| -> String {
        let g: Vec<Value> = groups
            .get(&step)
            .into_iter()
            .flatten()
            .map(|x| strip(x, &["step"]))
            .collect();
        jcs(&Value::Array(g))
    };
    let pair_key = |p: &Value| -> String {
        let mut q = strip(p, &["stepNumber", "repeat"]);
        for side in ["isre", "osre"] {
            if q[side].is_object() {
                q[side] = strip(&q[side], &["stepNumber"]);
            }
        }
        jcs(&q)
    };
    let mut pairs_out: Vec<Value> = Vec::new();
    let mut repeat_of: BTreeMap<i64, i64> = BTreeMap::new();
    let mut folded: BTreeSet<i64> = BTreeSet::new();
    let (mut run_start, mut prev_step, mut prev_key, mut prev_empty) =
        (-1i64, -2i64, String::new(), true);
    for p in record["pairs"].as_array().cloned().unwrap_or_default() {
        let s = p["stepNumber"].as_i64().unwrap_or(0);
        let empty = !groups.contains_key(&s);
        let key = format!("{}|{}", group_key(s), pair_key(&p));
        if run_start >= 0 && s == prev_step + 1 && key == prev_key && empty == prev_empty {
            let r = repeat_of.entry(run_start).or_default();
            *r += 1;
            let r = *r;
            folded.insert(s);
            if let Some(last) = pairs_out.last_mut() {
                last["repeat"] = json!(r);
            }
        } else {
            run_start = s;
            repeat_of.insert(s, 0);
            let mut q = p.clone();
            q["repeat"] = json!(0);
            pairs_out.push(q);
        }
        prev_step = s;
        prev_key = key;
        prev_empty = empty;
    }
    let mut path_out: Vec<Value> = Vec::new();
    for (step, entries) in &groups {
        if folded.contains(step) {
            continue;
        }
        for e in entries {
            let mut x = e.clone();
            x["repeat"] = json!(repeat_of.get(step).copied().unwrap_or(0));
            path_out.push(x);
        }
    }
    record["pairs"] = Value::Array(pairs_out);
    record["path"] = Value::Array(path_out);
}

#[derive(Clone, Debug)]
struct Sustain {
    id: String,
    machine: String,
    sequence: String,
    event: String,
    through: i64,
}

#[derive(Clone, Debug)]
struct Closed {
    open_step: i64,
    close_step: i64,
}

#[derive(Clone, Debug)]
struct StepRecord {
    step: i64,
    isre: TrajectoryEntry,
    osre: TrajectoryEntry,
    ops: Vec<Op>,
    /// Active lists of the machines whose list changed at this step (deltas).
    changed: BTreeMap<String, Vec<ActiveEntry>>,
    /// (machine, sequence) -> the K-line that asserted for it at this step.
    asserted: BTreeMap<(String, String), String>,
    /// machine -> (input, output) regions, as they stood
    regions: BTreeMap<String, (Region, Option<Region>)>,
    /// The held output regions after this step (#1134).
    held: Vec<crate::snapshot::Held>,
}

#[derive(Default)]
struct Touch {
    open_index: usize,
    is_new: bool,
    milestones: usize,
    close_outcome: String,
    difference: Value,
    subsumed_by: String,
    sustain_end_of: String,
    sustain_through: i64,
    machine: String,
    sequence: String,
    open_step: i64,
    rank: i64,
    activator: String,
    carry: Option<usize>,
    /// A flow K-line (phase 2): ticks after its machine's episodes.
    is_flow: bool,
    /// What it held at the start of the step: a departure, its initial event.
    start_held: BTreeSet<String>,
}

/// GET /api/klines filters.
#[derive(Default)]
pub(crate) struct ListFilter<'a> {
    pub(crate) outcome: Option<&'a str>,
    pub(crate) machine: Option<&'a str>,
    pub(crate) sequence: Option<&'a str>,
    pub(crate) kind: Option<&'a str>,
    pub(crate) open_reason: Option<&'a str>,
}

pub(crate) struct Tracker {
    instance: String,
    clock: Option<Arc<InstanceClock>>,
    /// The lamport when there is no clock (an engine built without one, in tests).
    fallback: u64,
    pub(crate) store: Store,
    pub(crate) controls: Controls,
    longest_path: i64,
    fingerprint: String,
    last_step: i64,
    last_commit: u64,
    open: Vec<Open>,
    sustain: Vec<Sustain>,
    closed: BTreeMap<String, Closed>,
    ring: Vec<StepRecord>,
    baseline: BTreeMap<String, Vec<ActiveEntry>>,
    /// The held output regions before `ring[0]` (#1134).
    baseline_held: Vec<crate::snapshot::Held>,
    current: BTreeMap<String, Vec<ActiveEntry>>,
    carries: Vec<Carry>,
    /// What each K-line that asserted at the last step was then: its open and path.
    asserters: BTreeMap<String, (Stamp, Vec<PathEntry>)>,
    /// Machine name -> `metadata.domain` (empty when undeclared).
    domains: BTreeMap<String, String>,
    baseline_set: bool,
    /// Each machine's settled pair (reading 15): absent is the zero pair.
    rest: BTreeMap<String, SettledPair>,
    /// The last captured step's K-line delta, for the step response
    /// (SURFACE_SPEC "The step's K-line delta", RealityEngine_CI#972).
    pub(crate) delta: StepDelta,
}

/// One captured step's K-line delta and what asserted at it: (machine,
/// sequence) -> K-line id. `step` is -1 until a step is captured.
#[derive(Clone)]
pub(crate) struct StepDelta {
    pub(crate) step: i64,
    pub(crate) opened: Vec<Value>,
    pub(crate) closed: Vec<Value>,
    pub(crate) sustain_ended: Vec<String>,
    pub(crate) asserted: BTreeMap<(String, String), String>,
}

impl Default for StepDelta {
    fn default() -> Self {
        Self {
            step: -1,
            opened: Vec::new(),
            closed: Vec::new(),
            sustain_ended: Vec::new(),
            asserted: BTreeMap::new(),
        }
    }
}

fn opened_json(kl: &Open, step: i64) -> Value {
    json!({
        "id": kl.id,
        "focal": { "machine": kl.machine, "sequence": if kl.kind == "flow" { Value::Null } else { json!(kl.sequence) } },
        "open": { "step": step, "reason": kl.reason },
        "continues": if kl.continues.is_empty() { Value::Null } else { json!(kl.continues) },
    })
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            instance: String::new(),
            clock: None,
            fallback: 0,
            store: Store::default(),
            controls: Controls::default(),
            longest_path: 7,
            fingerprint: String::new(),
            last_step: -1,
            last_commit: 0,
            open: Vec::new(),
            sustain: Vec::new(),
            closed: BTreeMap::new(),
            ring: Vec::new(),
            baseline: BTreeMap::new(),
            baseline_held: Vec::new(),
            current: BTreeMap::new(),
            carries: Vec::new(),
            asserters: BTreeMap::new(),
            domains: BTreeMap::new(),
            baseline_set: false,
            rest: BTreeMap::new(),
            delta: StepDelta::default(),
        }
    }
}

impl Tracker {
    pub(crate) fn new(clock: Arc<InstanceClock>, store: Store) -> Self {
        Self {
            instance: clock.instance().to_owned(),
            clock: Some(clock),
            store,
            ..Self::default()
        }
    }

    fn tick(&mut self) -> Result<u64, String> {
        match &self.clock {
            Some(clock) => clock.send(),
            None => {
                self.fallback += 1;
                Ok(self.fallback)
            }
        }
    }

    fn stamp(&self, lamport: u64, step: i64, commit: u64) -> Stamp {
        Stamp {
            instance: self.instance.clone(),
            lamport,
            commit,
            step,
        }
    }

    pub(crate) fn set_longest_path(&mut self, l: i64) {
        self.longest_path = l;
    }

    /// W = klineMaxSpan x (hops + 1) (SURFACE_SPEC "Windows", the span limit).
    fn ring_depth(&self) -> i64 {
        self.controls.max_span as i64 * (self.controls.feedback_hops as i64 + 1)
    }

    pub(crate) fn health_warnings(&self) -> Vec<String> {
        self.store.cached_warnings()
    }

    /// Whether the store has been read; the K-line read routes load it first
    /// (`ensure_loaded`) under the write lock, then read under the read lock.
    pub(crate) fn store_loaded(&self) -> bool {
        self.store.is_loaded()
    }

    pub(crate) fn ensure_loaded(&mut self) -> Result<(), String> {
        self.store.ensure_loaded()
    }

    pub(crate) fn refresh_budget(&mut self) {
        let controls = self.controls.clone();
        self.store.refresh_warnings(&controls);
    }

    fn record_for(&self, step: i64) -> Option<&StepRecord> {
        self.ring.iter().find(|r| r.step == step)
    }

    fn active_at(&self, machine: &str, step: i64) -> Vec<ActiveEntry> {
        // The newest change at or before `step`, else the state before the ring.
        for r in self.ring.iter().rev() {
            if r.step > step {
                continue;
            }
            if let Some(list) = r.changed.get(machine) {
                return list.clone();
            }
        }
        self.baseline.get(machine).cloned().unwrap_or_default()
    }

    /// The held regions of `machines` after `step`: the newest ring record at or
    /// before it, else the state before the ring, as `heldBefore` (#1134).
    fn held_at(&self, machines: &BTreeSet<String>, step: i64) -> Value {
        let held = self
            .ring
            .iter()
            .rev()
            .find(|r| r.step <= step)
            .map_or(&self.baseline_held, |r| &r.held);
        let scoped: Vec<crate::snapshot::Held> = held
            .iter()
            .filter(|h| machines.contains(&h.machine))
            .cloned()
            .collect();
        crate::snapshot::held_json(&scoped)
    }

    /// The active lists capture starts from, read from the running machines
    /// when capture starts mid-drive and after a restore, so a path already in
    /// flight opens an `entry` K-line (SURFACE_SPEC "Windows", openings).
    pub(crate) fn set_baseline(
        &mut self,
        machines: &BTreeMap<String, Machine>,
        held: Vec<crate::snapshot::Held>,
    ) {
        self.baseline.clear();
        self.baseline_held = held;
        self.current.clear();
        for m in machines.values() {
            self.baseline.insert(m.name.clone(), actives_of(m));
        }
        self.baseline_set = true;
    }

    /// Splices into `kl` at step `k` (SURFACE_SPEC "Splices", RealityEngine_CI#1103).
    /// K_i, which asserted cell c = v at step k-1 (v not -1), splices into `kl`,
    /// on another CES of the same machine or of any other machine, when an event
    /// `kl` held or opened on at the start of k reads c (its element there is not
    /// -1) and the fold placed v there (ISRE_k[c] = v). One splice per pair, at
    /// the first step it qualifies; it mutates neither. Returns the new ones.
    fn find_splices(
        &self,
        m: Option<&Machine>,
        kl: &Open,
        start_held: &BTreeSet<String>,
        k: i64,
        now_index: usize,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        let (Some(m), Some(before)) = (m, self.record_for(k - 1)) else {
            return out;
        };
        let Some(seq) = m.sequences.get(&kl.sequence) else {
            return out;
        };
        if start_held.is_empty() {
            return out;
        }
        let input = kl.input;
        let isre = cells_in(&self.ring[now_index].isre, input);
        let mut found: BTreeMap<String, (String, String, BTreeMap<i64, f64>)> = BTreeMap::new();
        for op in &before.ops {
            for (i, v) in op.values.iter().enumerate() {
                let i = i as i64;
                if i >= op.region.1 {
                    break;
                }
                let c = op.region.0 + i;
                if *v == -1.0
                    || c < input.0
                    || c >= input.0 + input.1
                    || isre.get(&c).copied().unwrap_or(0.0) != *v
                {
                    continue;
                }
                let idx = (c - input.0) as usize;
                let reads = start_held.iter().any(|e| {
                    seq.events
                        .get(e)
                        .is_some_and(|ev| ev.elements.get(idx).is_some_and(|el| !el.dont_care))
                });
                if !reads {
                    continue;
                }
                for sid in &op.sequence_ids {
                    // The same CES feeding itself is a star inside the member.
                    if op.machine == kl.machine && *sid == kl.sequence {
                        continue;
                    }
                    if let Some(id) = before.asserted.get(&(op.machine.clone(), sid.clone())) {
                        found
                            .entry(id.clone())
                            .or_insert_with(|| (op.machine.clone(), sid.clone(), BTreeMap::new()))
                            .2
                            .insert(c, *v);
                    }
                }
            }
        }
        for (from, (fm, fs, cells)) in found {
            let Some((from_open, from_path)) = self.asserters.get(&from) else {
                continue;
            };
            if from == kl.id || kl.spliced.iter().any(|sp| sp["from"] == from.as_str()) {
                continue;
            }
            out.push(json!({
                "from": from, "fromMachine": fm, "fromSequence": fs,
                "fromDomain": self.domains.get(&fm).cloned().unwrap_or_default(),
                "step": k,
                "cells": cells.iter().map(|(i, x)| json!([i, x])).collect::<Vec<_>>(),
                "fromOpen": from_open.json(),
                "prefix": from_path.iter().filter(|p| p.step < k).map(PathEntry::json).collect::<Vec<_>>(),
            }));
        }
        out
    }

    /// `kl`'s splice records, closing with `outcome` at `close`, in order of
    /// (step, from), each ticked after `kl`'s own record.
    fn splice_records(
        &mut self,
        kl: &Open,
        outcome: &str,
        close: &Stamp,
    ) -> Result<Vec<Value>, String> {
        let into_domain = self.domains.get(&kl.machine).cloned().unwrap_or_default();
        let domain_json = |d: &str| if d.is_empty() { Value::Null } else { json!(d) };
        let mut spliced = kl.spliced.clone();
        spliced.sort_by(|a, b| {
            (
                number(&a["step"]) as i64,
                a["from"].as_str().unwrap_or_default(),
            )
                .cmp(&(
                    number(&b["step"]) as i64,
                    b["from"].as_str().unwrap_or_default(),
                ))
        });
        let mut out = Vec::new();
        for sp in spliced {
            let step = number(&sp["step"]) as i64;
            let from_machine = sp["fromMachine"].as_str().unwrap_or_default();
            let from_domain = sp["fromDomain"].as_str().unwrap_or_default();
            let mut open = sp["fromOpen"].clone();
            open["reason"] = json!("splice");
            let change = if from_machine == kl.machine {
                "sequence"
            } else if from_domain == into_domain {
                "machine"
            } else {
                "domain"
            };
            let mut path: Vec<Value> = sp["prefix"].as_array().cloned().unwrap_or_default();
            path.extend(
                kl.path
                    .iter()
                    .filter(|p| p.step >= step)
                    .map(PathEntry::json),
            );
            let lamport = self.tick()?;
            out.push(json!({
                "format": "re-kline/4",
                "id": format!("{}:{}", self.instance, lamport),
                "kind": "splice",
                "corpus": { "algorithm": "sha256/resident-declared-v1", "fingerprint": self.fingerprint },
                "focal": { "machine": kl.machine, "sequence": kl.sequence },
                "outcome": outcome,
                "open": open,
                "close": close.json(),
                // The machine change at the splice point (owner, 2026-12-20).
                "splice": {
                    "step": step,
                    "cells": sp["cells"],
                    "change": change,
                    "from": { "kline": sp["from"], "machine": from_machine,
                              "sequence": sp["fromSequence"], "domain": domain_json(from_domain) },
                    "into": { "kline": kl.id, "machine": kl.machine,
                              "sequence": kl.sequence, "domain": domain_json(&into_domain) },
                },
                "path": path,
            }));
        }
        Ok(out)
    }

    /// A new K-line on `name`'s sequence `sid`, opened at `k` (its interest
    /// rest taken from step k-1, readings 1 and 2).
    #[allow(clippy::too_many_arguments)]
    fn new_open(
        &self,
        name: &str,
        m: &Machine,
        sid: &str,
        reason: &str,
        activator: &str,
        k: i64,
        commit: u64,
    ) -> Open {
        let (input, output) = regions(m).unwrap_or(((0, 0), (0, 0)));
        let mut kl = Open {
            machine: name.to_owned(),
            sequence: sid.to_owned(),
            activator: activator.to_owned(),
            reason: reason.to_owned(),
            rank: rank_of(reason),
            kind: "episode".to_owned(),
            quiet_steps: self.controls.quiet_steps as i64,
            max_span: self.controls.max_span as i64,
            rest: -1,
            open: self.stamp(0, k, commit),
            input,
            output,
            ..Open::default()
        };
        if let Some(r) = self.record_for(k - 1) {
            kl.rest = k - 1;
            kl.rest_in = cells_in(&r.isre, input);
            kl.rest_out = cells_in(&r.osre, output);
        }
        kl.focal_active_before = actives_json(self.active_at(name, k - 1));
        kl.focal_held_before = self.held_at(&BTreeSet::from([name.to_owned()]), k - 1);
        kl
    }

    /// A committed step (its commit tick already taken).
    pub(crate) fn on_step(&mut self, v: &StepView) -> Result<(), String> {
        if !self.controls.capture {
            return Ok(());
        }
        let k = v.step;
        self.fingerprint = v.fingerprint.clone();
        self.delta = StepDelta {
            step: v.step,
            ..StepDelta::default()
        };

        // Machines by corpus name, with their step results.
        let mut by_name: BTreeMap<&str, (&Machine, Option<&Value>)> = BTreeMap::new();
        for (id, m) in v.machines {
            by_name.insert(m.name.as_str(), (m, v.results.get(id)));
        }
        if self.ring.is_empty() && self.current.is_empty() && !self.baseline_set {
            for (name, (m, _)) in &by_name {
                self.baseline.insert((*name).to_owned(), initial_actives(m));
            }
        }
        self.baseline_set = false;

        // ── The step record (pushed now: closes this step read it) ──
        let mut rec = StepRecord {
            step: k,
            isre: v.isre.clone(),
            osre: v.osre.clone(),
            ops: v.ops.clone(),
            changed: BTreeMap::new(),
            asserted: BTreeMap::new(),
            regions: BTreeMap::new(),
            held: v.held.clone(),
        };
        let mut before_of: BTreeMap<String, Vec<ActiveEntry>> = BTreeMap::new();
        for (name, (m, _)) in &by_name {
            if let Some((input, output)) = regions(m) {
                rec.regions
                    .insert((*name).to_owned(), (input, Some(output)));
            }
            let now = actives_of(m);
            let before = match self.current.get(*name) {
                Some(list) => list.clone(),
                None => self
                    .baseline
                    .get(*name)
                    .cloned()
                    .unwrap_or_else(|| initial_actives(m)),
            };
            if now != before {
                rec.changed.insert((*name).to_owned(), now.clone());
            }
            before_of.insert((*name).to_owned(), before);
            self.current.insert((*name).to_owned(), now);
        }

        for (name, (m, _)) in &by_name {
            let domain = m.raw["metadata"]["domain"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            self.domains.insert((*name).to_owned(), domain);
        }

        // ── Boundaries, per sequence ──
        let mut touches: Vec<Touch> = Vec::new();
        let mut opened: Vec<Open> = Vec::new();
        let mut next_carries: Vec<Carry> = Vec::new();
        let carries = std::mem::take(&mut self.carries);
        let mut claims = 0usize;

        // Who held each event before this step.
        let mut holder: BTreeMap<(String, String, String), String> = BTreeMap::new();
        for kl in &self.open {
            for e in &kl.held {
                holder.insert(
                    (kl.machine.clone(), kl.sequence.clone(), e.clone()),
                    kl.id.clone(),
                );
            }
        }
        for s in &self.sustain {
            holder.insert(
                (s.machine.clone(), s.sequence.clone(), s.event.clone()),
                s.id.clone(),
            );
        }
        let mut still_open = vec![true; self.open.len()];

        for (name, (m, result)) in &by_name {
            let Some(result) = result else { continue };
            let transition = &result["transitionResult"];
            let input: Vec<f64> = result["inputEvent"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_f64)
                .collect();
            let in_region = regions(m).map_or((0, 0), |r| r.0);
            for (sid, seq) in &m.sequences {
                let Some(sr) = transition["sequenceResults"].get(sid) else {
                    continue;
                };
                let ids = |key: &str| -> BTreeSet<String> {
                    sr[key]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| e.as_str().map(str::to_owned))
                        .collect()
                };
                let matched = ids("matchedEvents");
                let activated = ids("activatedEvents");
                let events = &seq.events;
                let is_active = |e: &str| events.get(e).is_some_and(|ev| ev.active);
                let is_initial = |e: &str| events.get(e).is_some_and(|ev| ev.initial);
                let mut claimed: BTreeMap<String, String> = BTreeMap::new();
                let path_entry = |ev: &Event| PathEntry {
                    event: ev.id.clone(),
                    step: k,
                    milestone: !ev.outputs.is_empty() && !ev.next_ids.is_empty(),
                    outputs: Value::Array(ev.outputs.iter().map(|o| json!(o.vector)).collect()),
                    sequence: String::new(),
                };

                // 1. Continuations of the previous step's windowed closes.
                let first_new = opened.len();
                for c in carries
                    .iter()
                    .filter(|c| c.machine == *name && c.sequence == *sid)
                {
                    let activator = c.held.iter().next().cloned().unwrap_or_default();
                    let mut kl = self.new_open(name, m, sid, &c.reason, &activator, k, v.commit);
                    kl.held = c.held.clone();
                    kl.continues = c.continues.clone();
                    opened.push(kl);
                }
                // 2. Entries: a non-initial event active before k that no K-line holds.
                let mut carried: BTreeSet<String> = opened[first_new..]
                    .iter()
                    .flat_map(|kl| kl.held.iter().cloned())
                    .collect();
                for a in before_of.get(*name).into_iter().flatten() {
                    if a.sequence != *sid || !events.contains_key(&a.event) || is_initial(&a.event)
                    {
                        continue;
                    }
                    if holder.contains_key(&((*name).to_owned(), sid.clone(), a.event.clone()))
                        || carried.contains(&a.event)
                    {
                        continue;
                    }
                    let mut kl = self.new_open(name, m, sid, "entry", &a.event, k, v.commit);
                    kl.held.insert(a.event.clone());
                    carried.insert(a.event.clone());
                    opened.push(kl);
                }
                opened[first_new..]
                    .sort_by(|a, b| (a.rank, &a.activator).cmp(&(b.rank, &b.activator)));
                // What a K-line held before this step's advance.
                let mut pre_held = carried.clone();
                for (m_, s_, e_) in holder.keys() {
                    if m_ == name && s_ == sid {
                        pre_held.insert(e_.clone());
                    }
                }

                // 3. Advance and close every held K-line, older first.
                let mut mine: Vec<(bool, usize)> = (0..self.open.len())
                    .filter(|i| self.open[*i].machine == *name && self.open[*i].sequence == *sid)
                    .map(|i| (false, i))
                    .collect();
                mine.sort_by(|a, b| {
                    let (a, b) = (&self.open[a.1], &self.open[b.1]);
                    (a.open.step, a.rank, &a.activator).cmp(&(b.open.step, b.rank, &b.activator))
                });
                mine.extend((first_new..opened.len()).map(|i| (true, i)));
                for (is_new, i) in mine {
                    let kl: &mut Open = if is_new {
                        &mut opened[i]
                    } else {
                        &mut self.open[i]
                    };
                    let my_claim = if is_new {
                        if kl.claim.is_empty() {
                            claims += 1;
                            kl.claim = format!("#new:{claims}");
                        }
                        kl.claim.clone()
                    } else {
                        kl.id.clone()
                    };
                    let mut t = Touch {
                        open_index: i,
                        is_new,
                        machine: (*name).to_owned(),
                        sequence: sid.clone(),
                        open_step: kl.open.step,
                        rank: kl.rank,
                        activator: kl.activator.clone(),
                        start_held: kl.held.clone(),
                        ..Touch::default()
                    };
                    let mut next: BTreeSet<String> = BTreeSet::new();
                    let mut completed_by = String::new();
                    let mut first_failed = String::new();
                    let held: Vec<String> = kl.held.iter().cloned().collect();
                    for e in &held {
                        let Some(ev) = events.get(e) else { continue };
                        if matched.contains(e) {
                            kl.path.push(path_entry(ev));
                            if kl.path.last().is_some_and(|p| p.milestone) {
                                t.milestones += 1;
                            }
                            if ev.next_ids.is_empty() {
                                if completed_by.is_empty() {
                                    completed_by = e.clone();
                                }
                                continue;
                            }
                            for n in &ev.next_ids {
                                if n == e {
                                    // a dwell; an initial event that lists itself is no re-entry
                                    if !ev.initial && is_active(n) {
                                        next.insert(n.clone());
                                    }
                                    continue;
                                }
                                let h = holder.get(&((*name).to_owned(), sid.clone(), n.clone()));
                                if activated.contains(n) || is_initial(n) {
                                    // A successor it activated, or an initial event it re-enters.
                                    match claimed.get(n) {
                                        Some(c) if *c != my_claim => {
                                            if kl.refused_by.is_empty() {
                                                kl.refused_by = c.clone();
                                            }
                                        }
                                        _ if !activated.contains(n)
                                            && h.is_some_and(|h| *h != kl.id) =>
                                        {
                                            if kl.refused_by.is_empty() {
                                                kl.refused_by = h.cloned().unwrap_or_default();
                                            }
                                        }
                                        _ => {
                                            claimed.insert(n.clone(), my_claim.clone());
                                            next.insert(n.clone());
                                        }
                                    }
                                } else {
                                    match h {
                                        Some(h) if *h != kl.id => {
                                            if kl.refused_by.is_empty() {
                                                kl.refused_by = h.clone();
                                            }
                                        }
                                        Some(_) => {
                                            next.insert(n.clone()); // already this K-line's
                                        }
                                        None => {}
                                    }
                                }
                            }
                            // An event with outputs that is Active after it matches (a
                            // milestone): only when a matched event passed it Active again,
                            // its own self-loop included (RealityEngine_CI#1028).
                            if !ev.outputs.is_empty() && is_active(e) {
                                next.insert(e.clone());
                            }
                        } else if first_failed.is_empty() {
                            first_failed = e.clone();
                        }
                    }
                    if !completed_by.is_empty() {
                        t.close_outcome = "completed".to_owned();
                        self.sustain.push(Sustain {
                            id: String::new(),
                            machine: (*name).to_owned(),
                            sequence: sid.clone(),
                            event: completed_by,
                            through: k,
                        });
                        t.sustain_through = k;
                    } else if next.is_empty() {
                        if !kl.refused_by.is_empty() {
                            t.close_outcome = "subsumed".to_owned();
                            t.subsumed_by = kl.refused_by.clone();
                        } else {
                            t.close_outcome = "abandoned".to_owned();
                            let e = if first_failed.is_empty() {
                                kl.held.iter().next().cloned().unwrap_or_default()
                            } else {
                                first_failed
                            };
                            if let Some(ev) = events.get(&e) {
                                t.difference =
                                    difference_of(ev, &m.match_algorithm, &input, in_region);
                            }
                        }
                    } else if k - kl.open.step + 1 >= kl.max_span {
                        // Flow returning from another machine closes nothing: it
                        // splices (SURFACE_SPEC "Splices", RealityEngine_CI#1103).
                        t.close_outcome = "windowed".to_owned();
                        t.carry = Some(next_carries.len());
                        next_carries.push(Carry {
                            kind: "episode".to_owned(),
                            machine: (*name).to_owned(),
                            sequence: sid.clone(),
                            reason: "continuation".to_owned(),
                            continues: String::new(),
                            held: next.clone(),
                        });
                    }
                    kl.held = next;
                    if !is_new && !t.close_outcome.is_empty() {
                        still_open[i] = false;
                    }
                    touches.push(t);
                }

                // Sustains of this sequence.
                let closed = &self.closed;
                for s in &mut self.sustain {
                    if s.machine != *name || s.sequence != *sid || s.id.is_empty() {
                        continue;
                    }
                    if matched.contains(&s.event) {
                        s.through = k;
                    } else {
                        touches.push(Touch {
                            machine: (*name).to_owned(),
                            sequence: sid.clone(),
                            sustain_end_of: s.id.clone(),
                            sustain_through: s.through,
                            open_step: closed.get(&s.id).map_or(s.through, |c| c.open_step),
                            ..Touch::default()
                        });
                        s.through = -1; // removed below
                    }
                }

                // 4. Departures: an initial event no K-line holds matched.
                let mut held_now: BTreeSet<String> = BTreeSet::new();
                for kl in self
                    .open
                    .iter()
                    .filter(|kl| kl.machine == *name && kl.sequence == *sid)
                {
                    held_now.extend(kl.held.iter().cloned());
                }
                for kl in &opened[first_new..] {
                    held_now.extend(kl.held.iter().cloned());
                }
                for (eid, ev) in events {
                    if !ev.initial || !matched.contains(eid) || pre_held.contains(eid) {
                        continue;
                    }
                    let sustaining = self.sustain.iter().any(|s| {
                        s.machine == *name
                            && s.sequence == *sid
                            && s.event == *eid
                            && s.through == k
                    });
                    if sustaining {
                        continue;
                    }
                    let mut kl = self.new_open(name, m, sid, "departure", eid, k, v.commit);
                    kl.path.push(path_entry(ev));
                    let mut t = Touch {
                        is_new: true,
                        machine: (*name).to_owned(),
                        sequence: sid.clone(),
                        open_step: k,
                        rank: 3,
                        activator: eid.clone(),
                        start_held: BTreeSet::from([eid.clone()]),
                        ..Touch::default()
                    };
                    if kl.path.last().is_some_and(|p| p.milestone) {
                        t.milestones += 1;
                    }
                    if ev.next_ids.is_empty() {
                        // a one-event sequence opens and completes
                        t.close_outcome = "completed".to_owned();
                        self.sustain.push(Sustain {
                            id: String::new(),
                            machine: (*name).to_owned(),
                            sequence: sid.clone(),
                            event: eid.clone(),
                            through: k,
                        });
                        t.sustain_through = k;
                    } else {
                        for n in &ev.next_ids {
                            if n == eid {
                                continue; // an initial event that lists itself
                            }
                            if (activated.contains(n) || (is_initial(n) && !held_now.contains(n)))
                                && !claimed.contains_key(n)
                            {
                                claimed.insert(n.clone(), "#dep".to_owned());
                                kl.held.insert(n.clone());
                            }
                        }
                        if kl.held.is_empty() {
                            continue; // no successor activated: no departure
                        }
                    }
                    t.open_index = opened.len();
                    opened.push(kl);
                    touches.push(t);
                }
            }
        }
        self.sustain.retain(|s| s.through >= 0);

        // ── Flow windows (phase 2), per machine, after its sequences (readings 14-21) ──
        for (name, (m, result)) in &by_name {
            let Some(result) = result else { continue };
            let transition = &result["transitionResult"];
            let (in_region, out_region) = regions(m).unwrap_or(((0, 0), (0, 0)));
            let mut machine_matched: Vec<(String, &Event)> = Vec::new();
            for (sid, seq) in &m.sequences {
                let Some(sr) = transition["sequenceResults"].get(sid) else {
                    continue;
                };
                let mut ids: Vec<String> = sr["matchedEvents"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.as_str().map(str::to_owned))
                    .collect();
                ids.sort();
                ids.dedup();
                for e in ids {
                    if let Some(ev) = seq.events.get(&e) {
                        machine_matched.push((sid.clone(), ev));
                    }
                }
            }
            let final_matched = machine_matched.iter().any(|(_, ev)| ev.next_ids.is_empty());
            let non_initial_active = self.current.get(*name).into_iter().flatten().any(|a| {
                m.sequences
                    .get(&a.sequence)
                    .and_then(|s| s.events.get(&a.event))
                    .is_some_and(|ev| !ev.initial)
            });
            let at_rest = !final_matched && !non_initial_active;
            let cur_in = cells_in(&rec.isre, in_region);
            let cur_out = cells_in(&rec.osre, out_region);
            let (rest_step, rest_in, rest_out) =
                self.rest
                    .get(*name)
                    .cloned()
                    .unwrap_or((-1, BTreeMap::new(), BTreeMap::new()));
            let mut fi: Option<(bool, usize)> = (0..self.open.len())
                .find(|i| {
                    self.open[*i].kind == "flow" && self.open[*i].machine == *name && still_open[*i]
                })
                .map(|i| (false, i));
            let flow_open = |reason: &str| -> Open {
                let mut kl = self.new_open(name, m, "", reason, "", k, v.commit);
                kl.kind = "flow".to_owned();
                kl.rank = 0;
                kl.rest = rest_step;
                kl.rest_in = rest_in.clone();
                kl.rest_out = rest_out.clone();
                kl
            };
            if fi.is_none()
                && let Some(c) = carries
                    .iter()
                    .find(|c| c.kind == "flow" && c.machine == *name)
            {
                let mut kl = flow_open("continuation");
                kl.continues = c.continues.clone();
                opened.push(kl);
                fi = Some((true, opened.len() - 1));
            }
            if fi.is_none()
                && self.controls.flow_capture
                && (deviation(&cur_in, &rest_in) != 0
                    || deviation(&cur_out, &rest_out) != 0
                    || !at_rest)
            {
                opened.push(flow_open("departure"));
                fi = Some((true, opened.len() - 1));
            }
            let Some((is_new, i)) = fi else { continue };
            let quiet = at_rest
                && self.record_for(k - 1).is_some_and(|p| {
                    cells_in(&p.isre, in_region) == cur_in
                        && cells_in(&p.osre, out_region) == cur_out
                });
            let fl: &mut Open = if is_new {
                &mut opened[i]
            } else {
                &mut self.open[i]
            };
            for (sid, ev) in &machine_matched {
                fl.path.push(PathEntry {
                    event: ev.id.clone(),
                    step: k,
                    milestone: !ev.outputs.is_empty() && !ev.next_ids.is_empty(),
                    outputs: Value::Array(ev.outputs.iter().map(|o| json!(o.vector)).collect()),
                    sequence: sid.clone(),
                });
            }
            fl.quiet = if quiet { fl.quiet + 1 } else { 0 };
            let mut t = Touch {
                open_index: i,
                is_new,
                is_flow: true,
                machine: (*name).to_owned(),
                open_step: fl.open.step,
                ..Touch::default()
            };
            if fl.quiet >= fl.quiet_steps {
                t.close_outcome = "quiescent".to_owned();
                // The machine settled here (reading 15).
                self.rest.insert((*name).to_owned(), (k, cur_in, cur_out));
            } else if k - fl.open.step + 1 >= fl.max_span {
                t.close_outcome = "windowed".to_owned();
                t.carry = Some(next_carries.len());
                next_carries.push(Carry {
                    kind: "flow".to_owned(),
                    machine: (*name).to_owned(),
                    sequence: String::new(),
                    reason: "continuation".to_owned(),
                    continues: String::new(),
                    held: BTreeSet::new(),
                });
            }
            if !is_new && !t.close_outcome.is_empty() {
                still_open[i] = false;
            }
            touches.push(t);
        }

        self.ring.push(rec);
        let now_index = self.ring.len() - 1;

        // 5. Interest: step k on every K-line whose span covers it.
        for t in &touches {
            if !t.sustain_end_of.is_empty() {
                continue;
            }
            let now = &self.ring[now_index];
            let kl: &mut Open = if t.is_new {
                &mut opened[t.open_index]
            } else {
                &mut self.open[t.open_index]
            };
            let di = deviation(&cells_in(&now.isre, kl.input), &kl.rest_in);
            let dout = deviation(&cells_in(&now.osre, kl.output), &kl.rest_out);
            *kl.hist_isre.entry(di).or_default() += 1;
            *kl.hist_osre.entry(dout).or_default() += 1;
        }

        // ── Ticks, in record order (a stable sort) ──
        // A machine's flow K-line comes after its episodes (reading 20).
        touches.sort_by(|a, b| {
            (
                &a.machine,
                a.is_flow,
                &a.sequence,
                a.open_step,
                a.rank,
                &a.activator,
            )
                .cmp(&(
                    &b.machine,
                    b.is_flow,
                    &b.sequence,
                    b.open_step,
                    b.rank,
                    &b.activator,
                ))
        });
        let mut lines: Vec<Value> = Vec::new();
        for ti in 0..touches.len() {
            let t = &touches[ti];
            if !t.sustain_end_of.is_empty() {
                let l = self.tick()?;
                lines.push(json!({
                    "format": "re-kline-event/1", "kline": t.sustain_end_of, "event": "sustain-end",
                    "through": t.sustain_through, "at": self.stamp(l, k, v.commit).json(),
                }));
                self.delta.sustain_ended.push(t.sustain_end_of.clone());
                continue;
            }
            if t.is_flow {
                // A flow K-line: its machine's episodes that opened on this step,
                // ticked already (readings 19 and 20). It never splices.
                if t.is_new {
                    let lamport = self.tick()?;
                    let kl = &mut opened[t.open_index];
                    kl.open.lamport = lamport;
                    kl.id = format!("{}:{}", self.instance, lamport);
                }
                let episodes: Vec<String> = touches[..ti]
                    .iter()
                    .filter(|e| {
                        !e.is_flow
                            && e.is_new
                            && e.sustain_end_of.is_empty()
                            && e.machine == t.machine
                            && e.open_step == k
                    })
                    .map(|e| opened[e.open_index].id.clone())
                    .collect();
                let kl = if t.is_new {
                    &mut opened[t.open_index]
                } else {
                    &mut self.open[t.open_index]
                };
                kl.episodes.extend(episodes);
            } else if t.is_new {
                let lamport = self.tick()?;
                let id = format!("{}:{}", self.instance, lamport);
                let kl = &mut opened[t.open_index];
                kl.open.lamport = lamport;
                kl.id = id.clone();
            }
            if !t.is_flow {
                let m = by_name.get(t.machine.as_str()).map(|(m, _)| *m);
                let kl = if t.is_new {
                    &opened[t.open_index]
                } else {
                    &self.open[t.open_index]
                };
                let new = self.find_splices(m, kl, &t.start_held, k, now_index);
                let kl = if t.is_new {
                    &mut opened[t.open_index]
                } else {
                    &mut self.open[t.open_index]
                };
                kl.spliced.extend(new);
            }
            if t.is_new {
                let j = opened_json(&opened[t.open_index], k);
                self.delta.opened.push(j);
            }
            for _ in 0..t.milestones {
                self.tick()?;
            }
            // The pair of this step, projected onto the focal machine (shutdown record).
            let (machine, input, output) = {
                let kl = if t.is_new {
                    &opened[t.open_index]
                } else {
                    &self.open[t.open_index]
                };
                (kl.machine.clone(), kl.input, kl.output)
            };
            let now = &self.ring[now_index];
            let contribs: Vec<Value> = now
                .ops
                .iter()
                .filter(|op| op.machine == machine)
                .map(|op| {
                    json!({ "machine": op.machine, "region": { "offset": op.region.0, "length": op.region.1 }, "values": op.values })
                })
                .collect();
            let pair = json!({
                "stepNumber": k,
                "isre": entry_json(&now.isre, &[input]),
                "osre": entry_json(&now.osre, &[output]),
                "contributions": contribs,
            });
            {
                let kl = if t.is_new {
                    &mut opened[t.open_index]
                } else {
                    &mut self.open[t.open_index]
                };
                kl.focal_pairs.push(pair);
            }
            if !t.close_outcome.is_empty() {
                let lamport = self.tick()?;
                let close = self.stamp(lamport, k, v.commit);
                let kl = if t.is_new {
                    opened[t.open_index].clone()
                } else {
                    self.open[t.open_index].clone()
                };
                if t.close_outcome == "completed"
                    && let Some(s) = self.sustain.iter_mut().find(|s| {
                        s.id.is_empty() && s.machine == kl.machine && s.sequence == kl.sequence
                    })
                {
                    s.id = kl.id.clone();
                }
                self.closed.insert(
                    kl.id.clone(),
                    Closed {
                        open_step: kl.open.step,
                        close_step: k,
                    },
                );
                // Refused by a K-line that opened on this step: name it by its
                // id, assigned already, since the claimer comes first in record order.
                let subsumed_by = if t.subsumed_by.starts_with("#new:") {
                    opened
                        .iter()
                        .find(|o| o.claim == t.subsumed_by)
                        .map_or_else(|| t.subsumed_by.clone(), |o| o.id.clone())
                } else {
                    t.subsumed_by.clone()
                };
                lines.push(self.build_record(
                    &kl,
                    &t.close_outcome,
                    Value::Null,
                    &close,
                    t.difference.clone(),
                    &subsumed_by,
                    t.sustain_through,
                    true,
                ));
                let splices = self.splice_records(&kl, &t.close_outcome, &close)?;
                lines.extend(splices);
                self.delta.closed.push(json!({
                    "id": kl.id, "outcome": t.close_outcome, "reason": Value::Null,
                    "close": { "step": k }, "difference": t.difference.clone(),
                    "subsumedBy": if subsumed_by.is_empty() { Value::Null } else { json!(subsumed_by) },
                }));
                if let Some(ci) = t.carry {
                    let c = &mut next_carries[ci];
                    c.continues = kl.id.clone();
                }
            }
        }
        // What asserted this step: contributor and feed searches at later steps read it.
        let mut asserted = BTreeMap::new();
        for t in &touches {
            if !t.sustain_end_of.is_empty() {
                continue;
            }
            let kl = if t.is_new {
                &opened[t.open_index]
            } else {
                &self.open[t.open_index]
            };
            if t.milestones > 0 || t.close_outcome == "completed" {
                asserted.insert((kl.machine.clone(), kl.sequence.clone()), kl.id.clone());
            }
        }
        for s in &self.sustain {
            if s.through == k && !s.id.is_empty() {
                asserted.insert((s.machine.clone(), s.sequence.clone()), s.id.clone());
            }
        }
        // What each K-line that asserted at this step was then: a splice from it
        // at the next step takes its open and its path through this step (it may
        // have closed here, or be sustaining after an earlier completion).
        let mut next_asserters = BTreeMap::new();
        for id in asserted.values() {
            if next_asserters.contains_key(id) {
                continue;
            }
            let now = touches.iter().find_map(|t| {
                if !t.sustain_end_of.is_empty() {
                    return None;
                }
                let kl = if t.is_new {
                    &opened[t.open_index]
                } else {
                    &self.open[t.open_index]
                };
                (kl.id == *id).then(|| (kl.open.clone(), kl.path.clone()))
            });
            if let Some(a) = now.or_else(|| self.asserters.get(id).cloned()) {
                next_asserters.insert(id.clone(), a);
            }
        }
        self.asserters = next_asserters;
        self.delta.asserted = asserted.clone();
        self.ring[now_index].asserted.extend(asserted);

        // Keep what is still open.
        let mut keep: Vec<Open> = std::mem::take(&mut self.open)
            .into_iter()
            .zip(still_open)
            .filter_map(|(kl, open)| open.then_some(kl))
            .collect();
        for t in &touches {
            if t.is_new && t.sustain_end_of.is_empty() && t.close_outcome.is_empty() {
                keep.push(std::mem::take(&mut opened[t.open_index]));
            }
        }
        self.open = keep;
        self.carries = next_carries;

        self.last_step = k;
        self.last_commit = v.commit;
        self.persist_step(&lines)?;
        self.trim_ring();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_record(
        &self,
        k: &Open,
        outcome: &str,
        reason: Value,
        close: &Stamp,
        difference: Value,
        subsumed_by: &str,
        sustain_through: i64,
        ring_available: bool,
    ) -> Value {
        let mut scope: Vec<String> = vec![k.machine.clone()];
        let mut contributors: Vec<Value> = Vec::new();
        let mut truncated = false;
        let mut pairs = Value::Array(k.focal_pairs.clone());
        let mut active_before = k.focal_active_before.clone();
        if active_before.is_null() {
            active_before = json!([]);
        }
        let mut held_before = k.focal_held_before.clone();
        if held_before.is_null() {
            held_before = json!([]);
        }
        let mut active_after = json!([]);
        let mut shared: Vec<Value> = Vec::new();

        if ring_available {
            // Contributors through the recorded OSRE(m), hop by hop.
            let mut frontier: Vec<(String, i64, i64)> =
                vec![(k.machine.clone(), k.open.step, close.step)];
            let mut seen: BTreeSet<String> = BTreeSet::from([k.id.clone()]);
            let mut found: Vec<(u64, String, i64, String)> = Vec::new();
            let mut hop = 1u64;
            while !frontier.is_empty() {
                let mut next = Vec::new();
                for (machine, from, to) in &frontier {
                    let any = self.record_for(*to);
                    let mut region = if *machine == k.machine {
                        k.input
                    } else {
                        (0, 0)
                    };
                    if *machine != k.machine
                        && let Some(r) = any.and_then(|a| a.regions.get(machine))
                    {
                        region = r.0;
                    }
                    for s in *from..=*to {
                        let Some(prev) = self.record_for(s - 1) else {
                            if s > 0 {
                                truncated = true; // the ring no longer holds it
                            }
                            continue;
                        };
                        for op in &prev.ops {
                            if op.machine == *machine || !overlaps(op.region, region) {
                                continue;
                            }
                            for sq in &op.sequence_ids {
                                let Some(a) = prev.asserted.get(&(op.machine.clone(), sq.clone()))
                                else {
                                    continue;
                                };
                                if seen.contains(a) {
                                    continue;
                                }
                                if hop > self.controls.feedback_hops {
                                    truncated = true;
                                    continue;
                                }
                                seen.insert(a.clone());
                                let (from, to) = self
                                    .closed
                                    .get(a)
                                    .map_or((s - 1, s - 1), |c| (c.open_step, c.close_step));
                                found.push((hop, op.machine.clone(), from, a.clone()));
                                next.push((op.machine.clone(), from, to));
                            }
                        }
                    }
                }
                frontier = next;
                hop += 1;
            }
            found.sort();
            for (hops, machine, _, id) in found {
                contributors.push(json!({ "kline": id, "machine": machine, "hops": hops }));
                scope.push(machine);
            }
            scope.sort();
            scope.dedup();

            // Regions of the scope, as they stood at close.
            let mut inputs: Vec<Region> = Vec::new();
            let mut outputs: Vec<Region> = Vec::new();
            let in_scope: BTreeSet<&String> = scope.iter().collect();
            if let Some(last) = self.record_for(close.step) {
                for name in &scope {
                    let Some(r) = last.regions.get(name) else {
                        continue;
                    };
                    inputs.push(r.0);
                    if let Some(o) = r.1 {
                        outputs.push(o);
                    }
                }
                // Output cells shared with a machine outside the scope.
                let mut cells: BTreeSet<i64> = BTreeSet::new();
                for o in &outputs {
                    for (name, (_, out)) in &last.regions {
                        let Some(x) = out else { continue };
                        if in_scope.contains(name) {
                            continue;
                        }
                        for c in o.0.max(x.0)..(o.0 + o.1).min(x.0 + x.1) {
                            cells.insert(c);
                        }
                    }
                }
                shared = cells.into_iter().map(|c| json!(c)).collect();
            }
            let mut ps: Vec<Value> = Vec::new();
            for s in k.open.step..=close.step {
                let Some(r) = self.record_for(s) else {
                    continue;
                };
                let mut ops: Vec<&Op> = r
                    .ops
                    .iter()
                    .filter(|op| in_scope.contains(&op.machine))
                    .collect();
                ops.sort_by(|a, b| (a.region.0, &a.machine).cmp(&(b.region.0, &b.machine)));
                let contribs: Vec<Value> = ops
                    .into_iter()
                    .map(|op| json!({ "machine": op.machine, "region": { "offset": op.region.0, "length": op.region.1 }, "values": op.values }))
                    .collect();
                ps.push(json!({
                    "stepNumber": s,
                    "isre": entry_json(&r.isre, &inputs),
                    "osre": entry_json(&r.osre, &outputs),
                    "contributions": contribs,
                }));
            }
            if !ps.is_empty() {
                pairs = Value::Array(ps);
            }
            let mut before = Vec::new();
            let mut after = Vec::new();
            for name in &scope {
                before.extend(self.active_at(name, k.open.step - 1));
                after.extend(self.active_at(name, close.step));
            }
            active_before = actives_json(before);
            held_before = self.held_at(&scope.iter().cloned().collect(), k.open.step - 1);
            active_after = actives_json(after);
        } else {
            truncated = true; // the ring did not survive: scope is the focal machine alone
        }

        let completed = outcome == "completed";
        let mut open = k.open.json();
        open["reason"] = json!(if k.reason.is_empty() {
            "departure"
        } else {
            k.reason.as_str()
        });
        let hist = |h: &BTreeMap<i64, i64>| -> Value {
            Value::Array(h.iter().map(|(d, n)| json!([d, n])).collect())
        };
        let mut rec = json!({
            "format": "re-kline/4",
            "id": k.id,
            "kind": if k.kind.is_empty() { "episode" } else { k.kind.as_str() },
            "corpus": { "algorithm": "sha256/resident-declared-v1", "fingerprint": self.fingerprint },
            "focal": { "machine": k.machine, "sequence": if k.kind == "flow" { Value::Null } else { json!(k.sequence) } },
            "outcome": outcome,
            "reason": reason,
            "open": open,
            "continues": if k.continues.is_empty() { Value::Null } else { json!(k.continues) },
            "episodes": k.episodes,
            "interest": { "rest": if k.rest < 0 { Value::Null } else { json!(k.rest) },
                          "isre": hist(&k.hist_isre), "osre": hist(&k.hist_osre) },
            "window": { "maxSpan": k.max_span,
                        "quietSteps": if k.kind == "flow" { json!(k.quiet_steps) } else { Value::Null } },
            "close": close.json(),
            "path": k.path.iter().map(PathEntry::json).collect::<Vec<_>>(),
            "difference": difference,
            "subsumedBy": if subsumed_by.is_empty() { Value::Null } else { json!(subsumed_by) },
            "sustain": { "through": if completed { sustain_through } else { close.step }, "ended": !completed },
            "scope": scope,
            "contributors": contributors,
            "feedbackTruncated": truncated,
            "sharedCells": shared,
            "activeBefore": active_before,
            "heldBefore": held_before,
            "activeAfter": active_after,
            "pairs": pairs,
            "outputs": { "outputVector": null, "mergedOutputVector": null },
        });
        fold_runs(&mut rec);
        rec
    }

    fn sustain_end(&mut self, s: &Sustain) -> Result<Value, String> {
        let l = self.tick()?;
        Ok(json!({
            "format": "re-kline-event/1", "kline": s.id, "event": "sustain-end", "through": s.through,
            "at": self.stamp(l, self.last_step.max(0), self.last_commit).json(),
        }))
    }

    /// A reset: every open K-line closes `interrupted` ("reset") at the last
    /// committed step, and every sustain ends there.
    pub(crate) fn on_reset(&mut self) -> Result<(), String> {
        if !self.controls.capture {
            return Ok(());
        }
        let mut lines = Vec::new();
        let mut order: Vec<usize> = (0..self.open.len()).collect();
        order.sort_by(|a, b| {
            let (a, b) = (&self.open[*a], &self.open[*b]);
            (&a.machine, &a.sequence, a.open.step).cmp(&(&b.machine, &b.sequence, b.open.step))
        });
        for i in order {
            let lamport = self.tick()?;
            let close = self.stamp(lamport, self.last_step.max(0), self.last_commit);
            let kl = self.open[i].clone();
            self.closed.insert(
                kl.id.clone(),
                Closed {
                    open_step: kl.open.step,
                    close_step: close.step,
                },
            );
            lines.push(self.build_record(
                &kl,
                "interrupted",
                json!("reset"),
                &close,
                Value::Null,
                "",
                close.step,
                true,
            ));
            let splices = self.splice_records(&kl, "interrupted", &close)?;
            lines.extend(splices);
        }
        let mut sustains = std::mem::take(&mut self.sustain);
        sustains.sort_by(|a, b| {
            (&a.machine, &a.sequence, &a.id).cmp(&(&b.machine, &b.sequence, &b.id))
        });
        for s in &sustains {
            lines.push(self.sustain_end(s)?);
        }
        self.open.clear();
        self.carries.clear();
        self.asserters.clear();
        self.rest.clear(); // every machine's rest is the zero pair again (reading 15)
        self.persist_step(&lines)?;
        self.ring.clear();
        self.baseline.clear();
        self.baseline_held.clear();
        self.current.clear();
        self.baseline_set = false;
        self.last_step = -1;
        Ok(())
    }

    /// A machine removed at runtime: its open K-lines close `interrupted`
    /// ("machine-removed") and its sustains end.
    pub(crate) fn on_machine_removed(&mut self, machine: &str) -> Result<(), String> {
        if !self.controls.capture {
            return Ok(());
        }
        let mut lines = Vec::new();
        let (mut gone, keep): (Vec<Open>, Vec<Open>) = std::mem::take(&mut self.open)
            .into_iter()
            .partition(|kl| kl.machine == machine);
        self.open = keep;
        gone.sort_by(|a, b| (&a.sequence, a.open.step).cmp(&(&b.sequence, b.open.step)));
        for kl in &gone {
            let lamport = self.tick()?;
            let close = self.stamp(lamport, self.last_step.max(0), self.last_commit);
            self.closed.insert(
                kl.id.clone(),
                Closed {
                    open_step: kl.open.step,
                    close_step: close.step,
                },
            );
            lines.push(self.build_record(
                kl,
                "interrupted",
                json!("machine-removed"),
                &close,
                Value::Null,
                "",
                close.step,
                true,
            ));
            let splices = self.splice_records(kl, "interrupted", &close)?;
            lines.extend(splices);
        }
        let (ended, kept): (Vec<Sustain>, Vec<Sustain>) = std::mem::take(&mut self.sustain)
            .into_iter()
            .partition(|s| s.machine == machine);
        self.sustain = kept;
        for s in &ended {
            lines.push(self.sustain_end(s)?);
        }
        self.carries.retain(|c| c.machine != machine);
        self.rest.remove(machine);
        self.current.remove(machine);
        self.persist_step(&lines)
    }

    /// A re-deployment swapped in at the boundary after the last committed
    /// step (SURFACE_SPEC "Re-deployment", #972): the open K-lines of the
    /// `changed` sequences (changed or removed) close `interrupted`
    /// ("machine-redeployed") and their sustains end. A `removed` sequence's
    /// active events leave the active list; a changed one's stay, so an
    /// `entry` opens on them at the next step. Unchanged sequences' K-lines
    /// continue.
    pub(crate) fn on_machine_redeployed(
        &mut self,
        machine: &str,
        changed: &BTreeSet<String>,
        removed: &BTreeSet<String>,
    ) -> Result<(), String> {
        if !self.controls.capture || changed.is_empty() {
            return Ok(());
        }
        let hit = |m: &str, s: &str| m == machine && changed.contains(s);
        let mut lines = Vec::new();
        let (mut gone, keep): (Vec<Open>, Vec<Open>) = std::mem::take(&mut self.open)
            .into_iter()
            .partition(|kl| hit(&kl.machine, &kl.sequence));
        self.open = keep;
        gone.sort_by(|a, b| (&a.sequence, a.open.step).cmp(&(&b.sequence, b.open.step)));
        for kl in &gone {
            let lamport = self.tick()?;
            let close = self.stamp(lamport, self.last_step.max(0), self.last_commit);
            self.closed.insert(
                kl.id.clone(),
                Closed {
                    open_step: kl.open.step,
                    close_step: close.step,
                },
            );
            lines.push(self.build_record(
                kl,
                "interrupted",
                json!("machine-redeployed"),
                &close,
                Value::Null,
                "",
                close.step,
                true,
            ));
            let splices = self.splice_records(kl, "interrupted", &close)?;
            lines.extend(splices);
        }
        let (ended, kept): (Vec<Sustain>, Vec<Sustain>) = std::mem::take(&mut self.sustain)
            .into_iter()
            .partition(|s| hit(&s.machine, &s.sequence));
        self.sustain = kept;
        for s in &ended {
            lines.push(self.sustain_end(s)?);
        }
        self.carries.retain(|c| !hit(&c.machine, &c.sequence));
        if let Some(list) = self.current.get_mut(machine) {
            list.retain(|e| !removed.contains(&e.sequence));
        }
        self.persist_step(&lines)
    }

    fn checkpoint_json(&self) -> Value {
        let open: Vec<Value> = self
            .open
            .iter()
            .map(|kl| {
                json!({
                    "id": kl.id, "machine": kl.machine, "sequence": kl.sequence, "activator": kl.activator,
                    "open": kl.open.json(), "held": kl.held, "path": kl.path.iter().map(PathEntry::json).collect::<Vec<_>>(),
                    "refusedBy": kl.refused_by, "focalPairs": kl.focal_pairs,
                    "focalActiveBefore": if kl.focal_active_before.is_null() { json!([]) } else { kl.focal_active_before.clone() },
                    "focalHeldBefore": if kl.focal_held_before.is_null() { json!([]) } else { kl.focal_held_before.clone() },
                    "focalActiveAfter": actives_json(self.current.get(&kl.machine).cloned().unwrap_or_default()),
                    "input": { "offset": kl.input.0, "length": kl.input.1 },
                    "output": { "offset": kl.output.0, "length": kl.output.1 },
                    "reason": kl.reason, "rank": kl.rank, "continues": kl.continues,
                    "splices": kl.spliced, "maxSpan": kl.max_span, "rest": kl.rest,
                    "restIn": kl.rest_in.iter().map(|(i, x)| json!([i, x])).collect::<Vec<_>>(),
                    "restOut": kl.rest_out.iter().map(|(i, x)| json!([i, x])).collect::<Vec<_>>(),
                    "histIsre": kl.hist_isre.iter().map(|(d, n)| json!([d, n])).collect::<Vec<_>>(),
                    "histOsre": kl.hist_osre.iter().map(|(d, n)| json!([d, n])).collect::<Vec<_>>(),
                    "kind": if kl.kind.is_empty() { "episode" } else { kl.kind.as_str() },
                    "quietSteps": kl.quiet_steps, "quiet": kl.quiet, "episodes": kl.episodes,
                })
            })
            .collect();
        let sustains: Vec<Value> = self
            .sustain
            .iter()
            .map(|s| json!({ "id": s.id, "machine": s.machine, "sequence": s.sequence, "event": s.event, "through": s.through }))
            .collect();
        json!({
            "format": "re-kline-open/2", "step": self.last_step, "commit": self.last_commit,
            "fingerprint": self.fingerprint, "open": open, "sustain": sustains,
        })
    }

    fn persist_step(&mut self, lines: &[Value]) -> Result<(), String> {
        let fingerprint = self.fingerprint.clone();
        self.store.append(lines, &fingerprint, self.last_commit)?;
        self.store.checkpoint(&self.checkpoint_json())?;
        let controls = self.controls.clone();
        self.store.enforce_budget(&controls)
    }

    /// At boot, and when capture turns on: closes every K-line in the
    /// checkpoint `interrupted` ("shutdown") at its step, and ends every
    /// sustain there.
    fn recover(&mut self) -> Result<(), String> {
        let Some(cp) = self.store.read_checkpoint().filter(Value::is_object) else {
            return Ok(());
        };
        let step = number(&cp["step"]) as i64;
        let commit = number(&cp["commit"]) as u64;
        self.fingerprint = cp["fingerprint"].as_str().unwrap_or_default().to_owned();
        self.last_step = step;
        self.last_commit = commit;
        let mut lines = Vec::new();
        for o in cp["open"].as_array().into_iter().flatten() {
            let kl = Open {
                id: o["id"].as_str().unwrap_or_default().to_owned(),
                machine: o["machine"].as_str().unwrap_or_default().to_owned(),
                sequence: o["sequence"].as_str().unwrap_or_default().to_owned(),
                activator: o["activator"].as_str().unwrap_or_default().to_owned(),
                open: Stamp::from(&o["open"]),
                path: o["path"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| PathEntry {
                        event: p["event"].as_str().unwrap_or_default().to_owned(),
                        step: number(&p["step"]) as i64,
                        milestone: p["milestone"].as_bool().unwrap_or(false),
                        outputs: p["outputs"].clone(),
                        sequence: p["sequence"].as_str().unwrap_or_default().to_owned(),
                    })
                    .collect(),
                focal_pairs: o["focalPairs"].as_array().cloned().unwrap_or_default(),
                focal_active_before: o["focalActiveBefore"].clone(),
                // None in a checkpoint written before re-kline/4 (#1134).
                focal_held_before: o["focalHeldBefore"].clone(),
                // re-kline/2's window state; a re-kline-open/1 checkpoint has none.
                reason: o["reason"].as_str().unwrap_or("departure").to_owned(),
                continues: o["continues"].as_str().unwrap_or_default().to_owned(),
                spliced: o["splices"].as_array().cloned().unwrap_or_default(),
                max_span: o["maxSpan"].as_i64().unwrap_or(MAX_SPAN_DEFAULT as i64),
                rest: o["rest"].as_i64().unwrap_or(-1),
                hist_isre: o["histIsre"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|h| (h[0].as_i64().unwrap_or(0), h[1].as_i64().unwrap_or(0)))
                    .collect(),
                kind: o["kind"].as_str().unwrap_or("episode").to_owned(),
                quiet_steps: o["quietSteps"]
                    .as_i64()
                    .unwrap_or(QUIET_STEPS_DEFAULT as i64),
                episodes: o["episodes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect(),
                hist_osre: o["histOsre"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|h| (h[0].as_i64().unwrap_or(0), h[1].as_i64().unwrap_or(0)))
                    .collect(),
                ..Open::default()
            };
            let lamport = self.tick()?;
            let close = self.stamp(lamport, step, commit);
            let mut rec = self.build_record(
                &kl,
                "interrupted",
                json!("shutdown"),
                &close,
                Value::Null,
                "",
                step,
                false,
            );
            rec["activeAfter"] = o["focalActiveAfter"].clone();
            lines.push(rec);
            let splices = self.splice_records(&kl, "interrupted", &close)?;
            lines.extend(splices);
        }
        for s in cp["sustain"].as_array().into_iter().flatten() {
            let id = s["id"].as_str().unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            let lamport = self.tick()?;
            lines.push(json!({
                "format": "re-kline-event/1", "kline": id, "event": "sustain-end", "through": s["through"],
                "at": self.stamp(lamport, step, commit).json(),
            }));
        }
        self.open.clear();
        self.sustain.clear();
        self.persist_step(&lines)?;
        self.last_step = -1; // the engine's step count starts over
        Ok(())
    }

    /// klineCapture turned on (at boot or at runtime): capture starts afresh,
    /// first closing what the checkpoint holds, as at boot.
    pub(crate) fn start_capture(&mut self) -> Result<(), String> {
        self.open.clear();
        self.sustain.clear();
        self.carries.clear();
        self.asserters.clear();
        self.baseline_set = false;
        self.rest.clear();
        self.closed.clear();
        self.ring.clear();
        self.baseline.clear();
        self.baseline_held.clear();
        self.current.clear();
        self.last_step = -1;
        self.controls.capture = true;
        self.recover()
    }

    fn trim_ring(&mut self) {
        let mut keep_from = self.last_step - self.ring_depth().max(1);
        for kl in &self.open {
            keep_from = keep_from.min(kl.open.step - 1);
        }
        while self.ring.first().is_some_and(|r| r.step < keep_from) {
            let front = self.ring.remove(0);
            for (name, list) in front.changed {
                self.baseline.insert(name, list);
            }
            self.baseline_held = front.held;
        }
        // Closed K-lines are needed while their span is in the ring.
        self.closed.retain(|_, c| c.close_step >= keep_from - 1);
    }

    // ── Routes' bodies ──────────────────────────────────────────────────────

    pub(crate) fn open_json(&self) -> Value {
        let mut list: Vec<&Open> = self.open.iter().collect();
        list.sort_by(|a, b| {
            (&a.machine, &a.sequence, a.open.step).cmp(&(&b.machine, &b.sequence, b.open.step))
        });
        let open: Vec<Value> = list
            .into_iter()
            .map(|kl| {
                json!({
                    "id": kl.id, "kind": if kl.kind.is_empty() { "episode" } else { kl.kind.as_str() },
                    "focal": { "machine": kl.machine, "sequence": if kl.kind == "flow" { Value::Null } else { json!(kl.sequence) } },
                    "open": kl.open.json(), "path": kl.path.iter().map(PathEntry::json).collect::<Vec<_>>(),
                    "held": kl.held,
                })
            })
            .collect();
        json!({ "commit": self.last_commit, "open": open })
    }

    #[cfg(test)]
    pub(crate) fn list(
        &self,
        outcome: Option<&str>,
        machine: Option<&str>,
        sequence: Option<&str>,
        since: u64,
        limit: usize,
    ) -> Value {
        self.list_filtered(
            &ListFilter {
                outcome,
                machine,
                sequence,
                ..ListFilter::default()
            },
            since,
            limit,
        )
    }

    /// GET /api/klines with re-kline/2's filters (kind, openReason).
    pub(crate) fn list_filtered(&self, f: &ListFilter, since: u64, limit: usize) -> Value {
        let limit = if limit == 0 { 100 } else { limit }.clamp(1, 1000);
        let sel: Vec<&Meta> = self
            .store
            .metas
            .iter()
            .filter(|m| m.close_commit >= since)
            .filter(|m| f.outcome.is_none_or(|o| m.outcome == o))
            .filter(|m| f.machine.is_none_or(|x| m.machine == x))
            .filter(|m| f.sequence.is_none_or(|x| m.sequence == x))
            .filter(|m| f.kind.is_none_or(|x| m.kind == x))
            .filter(|m| f.open_reason.is_none_or(|x| m.open_reason == x))
            .collect();
        // A page holds whole commits: it stops before the commit that would
        // cross `limit`, unless that commit is the page's first.
        let mut out = Vec::new();
        let mut next = Value::Null;
        let mut i = 0;
        while i < sel.len() {
            let mut j = i;
            while j < sel.len() && sel[j].close_commit == sel[i].close_commit {
                j += 1;
            }
            if !out.is_empty() && out.len() + (j - i) > limit {
                next = json!(sel[i].close_commit);
                break;
            }
            for m in &sel[i..j] {
                out.push(self.store.record_at(m));
            }
            i = j;
            if out.len() >= limit && i < sel.len() {
                next = json!(sel[i].close_commit);
                break;
            }
        }
        json!({ "klines": out, "next": next })
    }

    pub(crate) fn get(&self, id: &str) -> Option<Value> {
        self.store.record(id)
    }

    pub(crate) fn stats(&self) -> Value {
        self.store.stats(&self.controls)
    }

    /// A `re-kline-bundle/4` (or /1-/3 for stored /1-/3 records): JSON Lines, header first. Marks the segments it
    /// covered as exported.
    pub(crate) fn export_bundle(
        &mut self,
        outcomes: &BTreeSet<String>,
        since: u64,
        machines: &BTreeSet<String>,
    ) -> Result<String, String> {
        self.store.ensure_loaded()?;
        let mut body = String::new();
        let mut count = 0usize;
        let mut segments = BTreeSet::new();
        // One record format per bundle: an export that spans the format change
        // stops at it (reading 13), and the next carries on from there.
        let mut format = String::new();
        for m in &self.store.metas {
            if m.close_commit < since
                || (!outcomes.is_empty() && !outcomes.contains(&m.outcome))
                || (!machines.is_empty() && !machines.contains(&m.machine))
            {
                continue;
            }
            if format.is_empty() {
                format = m.format.clone();
            } else if m.format != format {
                break;
            }
            body.push_str(&self.store.raw_at(m));
            body.push('\n');
            count += 1;
            for e in self.store.raw_events(&m.id) {
                body.push_str(&e);
                body.push('\n');
                count += 1;
            }
            segments.insert(m.segment.clone());
        }
        let v1 = format == "re-kline/1";
        let bundle_format = match format.as_str() {
            "re-kline/1" => "re-kline-bundle/1",
            "re-kline/2" => "re-kline-bundle/2",
            "re-kline/3" => "re-kline-bundle/3",
            _ => "re-kline-bundle/4",
        };
        let mut controls = json!({
            "klineCapture": self.controls.capture,
            "klineFeedbackHops": self.controls.feedback_hops,
            "klineStoreMaxBytes": self.controls.store_max_bytes,
        });
        if !v1 {
            controls["klineMaxSpan"] = json!(self.controls.max_span);
            controls["klineFlowCapture"] = json!(self.controls.flow_capture);
            controls["klineQuietSteps"] = json!(self.controls.quiet_steps);
        }
        let header = json!({
            "format": bundle_format,
            "source": { "instance": self.instance },
            "corpus": { "algorithm": "sha256/resident-declared-v1", "fingerprint": self.fingerprint },
            "controls": controls,
            "count": count,
            "sha256": sha256_hex(body.as_bytes()),
        });
        self.store.mark_exported(&segments)?;
        Ok(format!("{}\n{body}", jcs(&header)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_sorts_keys_and_writes_ecmascript_numbers() {
        let v = json!({ "b": 1.0, "a": [0.5, 2, "x\n"], "c": null });
        assert_eq!(jcs(&v), r#"{"a":[0.5,2,"x\n"],"b":1,"c":null}"#);
    }

    #[test]
    fn sha256_is_lower_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_page_holds_whole_commits() {
        let mut store = Store::default();
        let rec = |id: &str, commit: u64| {
            json!({ "format": "re-kline/1", "id": id, "focal": { "machine": "m", "sequence": "s" },
                    "outcome": "completed", "open": { "step": 0 }, "close": { "commit": commit, "step": 0 } })
        };
        store
            .append(&[rec("a", 1), rec("b", 1), rec("c", 2)], "f", 1)
            .unwrap();
        let tracker = Tracker {
            store,
            ..Tracker::default()
        };
        let page = tracker.list(None, None, None, 0, 1);
        assert_eq!(page["klines"].as_array().unwrap().len(), 2);
        assert_eq!(page["next"], json!(2));
    }

    /// RealityEngine_CI#1160: opening reads nothing; the first use reads the
    /// directory, and an append into an unread store keeps what was there.
    #[test]
    fn the_store_is_read_on_first_use_not_at_open() {
        let dir = std::env::temp_dir().join(format!(
            "re-kline-1160-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rec = |id: &str, commit: u64| {
            json!({ "format": "re-kline/1", "id": id, "focal": { "machine": "m", "sequence": "s" },
                    "outcome": "completed", "open": { "step": 0 }, "close": { "commit": commit, "step": 0 } })
        };
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("segment-1.jsonl"),
            format!("{}\n", jcs(&rec("a", 1))),
        )
        .unwrap();

        let store = Store::open(Some(dir.clone())).unwrap();
        assert!(!store.is_loaded());
        assert!(!dir.join("index.json").exists(), "open wrote index.json");

        let mut store = store;
        store.ensure_loaded().unwrap();
        assert!(dir.join("index.json").exists());
        assert_eq!(store.len(), 1);

        // An unread store that captures first still holds the earlier record.
        let mut fresh = Store::open(Some(dir.clone())).unwrap();
        fresh.append(&[rec("b", 2)], "f", 2).unwrap();
        assert_eq!(fresh.len(), 2);

        // A budget change is a trigger.
        let mut budget = Store::open(Some(dir.clone())).unwrap();
        budget.refresh_warnings(&Controls::default());
        assert!(budget.is_loaded());

        fs::remove_dir_all(&dir).unwrap();
    }
}
