use axum::{
    Json, Router,
    body::Bytes,
    extract::Query,
    extract::{Path, State, rejection::JsonRejection},
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    collections::{BTreeMap, VecDeque},
    fs,
    path::Path as FsPath,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

mod acs_vote;
mod arbitration;
mod auxiliary;
mod clones;
mod failsafe;
pub mod instance_clock;
mod kline;
mod machine_routes;
mod machine_view;
pub mod participant_clock;
pub mod pe;
mod qdrant;
mod runtime;
mod semantic_audit;
mod sequences;
mod simulation;
mod snapshot;
mod step;
pub mod tls;

use instance_clock::InstanceClock;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
pub struct EngineError {
    pub status: StatusCode,
    pub message: String,
}

impl EngineError {
    /// SURFACE_SPEC "CESs are disjoint": 422, nothing interned. The body is the
    /// spec's `{error, machine, events}`, carried as the message and served
    /// whole by `error_response`.
    fn not_disjoint(machine: &str, events: Vec<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message:
                json!({ "error": "CESs are not disjoint", "machine": machine, "events": events })
                    .to_string(),
        }
    }

    /// SURFACE_SPEC "A machine's alphabets": a machine that misuses the
    /// don't-care symbol -1 is refused the same way, `{error, machine, events}`.
    fn dont_care_misuse(machine: &str, events: Vec<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: json!({ "error": "don't-care symbol misused", "machine": machine, "events": events })
                .to_string(),
        }
    }

    /// A machine refused at interning (not disjoint, or the don't-care symbol
    /// misused): skipped at boot, 422 with its JSON body on a POST.
    fn is_interning_refusal(&self) -> bool {
        self.status == StatusCode::UNPROCESSABLE_ENTITY
            && (self.message.contains("\"CESs are not disjoint\"")
                || self.message.contains("\"don't-care symbol misused\""))
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

#[derive(Clone)]
struct Element {
    value: f64,
    comparator: String,
    threshold: Option<f64>,
    /// The don't-care symbol `{"value": -1}`: not a letter of the input
    /// alphabet, it accepts every input cell before any comparator is chosen
    /// (SURFACE_SPEC "A machine's alphabets", RealityEngine_CI#1029).
    dont_care: bool,
}

/// The element value that stands for "any value".
const DONT_CARE_SYMBOL: f64 = -1.0;

#[derive(Clone)]
struct Output {
    id: String,
    vector: Vec<f64>,
    metadata: Value,
    /// When the machine was loaded (ms), as C++ stamps a declared output.
    timestamp: u128,
}

#[derive(Clone)]
struct Event {
    id: String,
    initial: bool,
    active: bool,
    elements: Vec<Element>,
    outputs: Vec<Output>,
    next_ids: Vec<String>,
    /// The event's own `metadata`, as declared; `{}` when not.
    metadata: Value,
    was_just_matched: bool,
    predecessor_chain: Vec<String>,
}

#[derive(Clone)]
struct Sequence {
    id: String,
    /// As declared; `unnamed` when not, as C++ loads it.
    name: String,
    /// The sequence's own `metadata` object, `{}` when absent.
    metadata: Value,
    /// `schemaVersion`, as declared; empty when not.
    schema_version: String,
    events: BTreeMap<String, Event>,
    /// `deprecatedAt` and `replacedBy`, as declared; empty when not.
    deprecated_at: String,
    replaced_by: String,
    /// The `mutation-bus` interconnection this CES is bound to, or empty: it
    /// reads that edge's busInputRegion and writes its busOutputRegion
    /// (SURFACE_SPEC "Re-deployment", RealityEngine_CI#972).
    bus: String,
}

/// A `mutation-bus` edge's (busInputRegion, busOutputRegion), as (offset, length).
pub(crate) type BusRegions = ((usize, usize), (usize, usize));

#[derive(Clone)]
struct Machine {
    id: String,
    name: String,
    description: String,
    input_offset: usize,
    input_length: usize,
    match_algorithm: String,
    arbiter_rule: String,
    output_merge: String,
    output_alphabet_top: Option<usize>,
    /// The machine's output alphabet as a chain: every value of its
    /// outputEvents vectors, with 0 as its bottom, ascending (RealityEngine_CI
    /// docs/FOLD_PLACEMENT.md, "A chain fold reads each contribution as a
    /// member of the machine's output alphabet").
    output_alphabet: Vec<f64>,
    /// `perceptualMapping.outputCellRead` is `binary`: every contribution reads
    /// 0 when below 0.5, else 1, before any fold (RealityEngine_CI
    /// docs/FOLD_PLACEMENT.md, "How a contribution is read").
    binary_read: bool,
    raw: Value,
    /// The machine object as its corpus file or request body declared it,
    /// without what ingestion assigns (no `id`): the corpus fingerprint's input
    /// (SURFACE_SPEC "Corpus fingerprint").
    declared: Value,
    sequences: BTreeMap<String, Sequence>,
    /// SURFACE_SPEC.md, "`transitionsInhibited`": `true` accepts a Reality
    /// Event and does not pass it forward. Default `false`.
    transitions_inhibited: bool,
    /// The corpus file this machine was loaded from, by file name, or empty
    /// for a machine registered from a request body. Cloneability reads it
    /// (SURFACE_SPEC.md, "Cloneable machines"): a document handoff names its
    /// source by file stem and a bus edge its target by file name, and neither
    /// can be recovered from the normalised id. Not serialised.
    source_file: String,
    /// Set on a clone only: the template, the assetID and the dispatch
    /// envelope. Serialised only when set.
    clone_of: Option<String>,
    asset_id: String,
    envelope_id: String,
    /// The machine's `mutation-bus` interconnections by id, and the
    /// notification one's id (#972).
    buses: BTreeMap<String, BusRegions>,
    notification_bus: String,
}

/// CES coverage, as C++'s `CesCoverageRegistry` keeps it: counters since the
/// registry was created, recorded at every transition. An engine reset does not
/// clear it (SURFACE_SPEC.md, "CES coverage"): coverage is a record of what the
/// corpus has been shown to do, and a reset does not un-show it.
struct Coverage {
    /// (machine id, machine name) -> transitions observed
    steps: BTreeMap<(String, String), u64>,
    /// (machine id, machine name, sequence, event) -> times matched / activated
    matched: BTreeMap<(String, String, String, String), u64>,
    activated: BTreeMap<(String, String, String, String), u64>,
    /// (machine id, machine name, sequence) -> asserted outputs emitted
    outputs: BTreeMap<(String, String, String), u64>,
    /// (owner team, process status, RAG status, machine id) -> governance
    /// decisions joined onto merge operations
    paging: BTreeMap<(String, String, String, String), u64>,
    /// (machine id, machine name, sequence, replaced by) -> outputs a
    /// deprecated sequence asserted
    deprecated: BTreeMap<(String, String, String, String), u64>,
    started_at_ms: u128,
}

impl Default for Coverage {
    fn default() -> Self {
        Self {
            steps: BTreeMap::new(),
            matched: BTreeMap::new(),
            activated: BTreeMap::new(),
            outputs: BTreeMap::new(),
            paging: BTreeMap::new(),
            deprecated: BTreeMap::new(),
            started_at_ms: now_ms(),
        }
    }
}

impl Coverage {
    fn record_paging_decision(
        &mut self,
        owner_team: String,
        process_status: String,
        rag_status_code: String,
        machine_id: String,
    ) {
        *self
            .paging
            .entry((owner_team, process_status, rag_status_code, machine_id))
            .or_default() += 1;
    }

    fn record_deprecated_fire(
        &mut self,
        machine_id: &str,
        machine_name: &str,
        sequence_id: &str,
        replaced_by: &str,
    ) {
        *self
            .deprecated
            .entry((
                machine_id.to_owned(),
                machine_name.to_owned(),
                sequence_id.to_owned(),
                replaced_by.to_owned(),
            ))
            .or_default() += 1;
    }

    fn record(&mut self, id: &str, name: &str, result: &Value) {
        let machine = (id.to_owned(), name.to_owned());
        *self.steps.entry(machine.clone()).or_default() += 1;
        let should_output = result["arbiterMetadata"]["shouldOutput"]
            .as_bool()
            .unwrap_or(false);
        let Some(sequences) = result["sequenceResults"].as_object() else {
            return;
        };
        for (sequence, sr) in sequences {
            let key = |event: &Value| {
                (
                    machine.0.clone(),
                    machine.1.clone(),
                    sequence.clone(),
                    event.as_str().unwrap_or_default().to_owned(),
                )
            };
            for event in sr["matchedEvents"].as_array().into_iter().flatten() {
                *self.matched.entry(key(event)).or_default() += 1;
            }
            for event in sr["activatedEvents"].as_array().into_iter().flatten() {
                *self.activated.entry(key(event)).or_default() += 1;
            }
            let asserted = sr["assertedOutputs"].as_array().map_or(0, Vec::len) as u64;
            if should_output && asserted > 0 {
                *self
                    .outputs
                    .entry((machine.0.clone(), machine.1.clone(), sequence.clone()))
                    .or_default() += asserted;
            }
        }
    }
}

#[derive(Default)]
pub struct Engine {
    machines: BTreeMap<String, Machine>,
    dimension: usize,
    threshold: f64,
    step: u64,
    history: VecDeque<Value>,
    qdrant_url: String,
    collection_name: String,
    /// The corpus directory machines are loaded from; the on-disk catalog
    /// (`GET /api/machines/json/list`) and load-by-name read it.
    machines_dir: Option<std::path::PathBuf>,
    coverage: Coverage,
    /// `re:SequenceObservation` records for `GET /api/audit/semantics`
    /// (SEMANTIC_AUDIT_CONTRACT, #114). A reset keeps them unless asked
    /// (`clearAudit`).
    semantic_audit: semantic_audit::SemanticAudit,
    /// Bumped on every machine added or removed (`re_runtime_mapping_version`).
    mapping_version: u64,
    /// The instance's participant clock (RealityEngine_CI#296, #600). Never
    /// reset; shared with the request middleware, which ticks it on every
    /// receive and send.
    clock: Arc<InstanceClock>,
    /// (lamport, commit) at the newest committed step: what
    /// `GET /api/engine/clock` and the step's reply report.
    last_commit: (u64, u64),
    /// The step path: the perceptual space, the trajectories, step completion (#11).
    steps: step::StepState,
    /// Checkpoints by machine id, then checkpoint id: each a copy of the
    /// machine as it was running (`/api/machines/:id/checkpoints`).
    checkpoints: BTreeMap<String, BTreeMap<String, machine_routes::Checkpoint>>,
    /// The engine's own Critical Event Sequences and stored vectors
    /// (`/api/sequences`, `/api/vectors`): engine-scoped, never compared.
    sequence_store: BTreeMap<String, Sequence>,
    vector_store: BTreeMap<String, Value>,
    /// The declared rule for each contended output cell.
    arbitration: step::ArbitrationRegistry,
    /// The sampler's bookkeeping (`/api/sampler/*`); an engine reset keeps it.
    sampler: auxiliary::Sampler,
    /// Live clones and block generations (SURFACE_SPEC.md, "Cloneable
    /// machines"). A restart loses them all.
    clone_space: clones::Space,
    /// `clone.maxActive`: the bound on live clones of one template.
    clone_max_active: usize,
    /// `GET /api/machines/json/:name` serves the list form instead of the full
    /// form (RealityEngine_CI#886).
    machine_json_summary: bool,
    /// The id this instance was launched as (`INSTANCE_ID`, e.g. `rust-1`):
    /// the middle segment of every clone id. Without it nothing is cloned.
    engine_instance: String,
    /// K-lines (RealityEngine_CI#603, #81): the tracker and the instance's store.
    klines: kline::Tracker,
    /// The resident corpus's fingerprint (`sha256/resident-declared-v1`), and
    /// the `mapping_version` it was computed at.
    corpus_fingerprint: String,
    fingerprint_version: Option<u64>,
    /// Re-deployment (#972): the swaps the next committed step reports, and
    /// (step, swaps) for the step that reports them.
    pub(crate) pending_redeployed: Vec<Value>,
    /// Each machine's notification cell (#972): the band (offset, length)
    /// and the cells by machine name, from the corpus allocation; None
    /// without one.
    pub(crate) notification_band: Option<(usize, usize)>,
    pub(crate) notification_cells: BTreeMap<String, usize>,
    /// Prepared forms by machine id, (digest, machine), in arrival order.
    pub(crate) prepared: BTreeMap<String, Vec<(String, Machine)>>,
    pub(crate) redeployed_at: (i64, Vec<Value>),
    /// Runtime snapshots (RealityEngine_CI#287, #81): every retained step's
    /// active list, contributions and clock, and the snapshot store.
    retention: snapshot::Retention,
    snapshots: snapshot::Snapshots,
}

/// The id a corpus file's machine gets, on every engine: `machine-` and the
/// file stem lowercased, each character that is not an ASCII letter or digit
/// replaced by `-` (C++ `reality_engine_server.cpp`, LSP
/// `canonical-machine-id-fragment`). Load-by-name replaces the machine holding
/// it rather than adding a second one.
fn canonical_machine_id(stem: &str) -> String {
    let fragment: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("machine-{fragment}")
}

fn collect_json_files(
    directory: &FsPath,
    paths: &mut Vec<std::path::PathBuf>,
) -> Result<(), EngineError> {
    let unreadable = |what: String| EngineError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: what,
    };
    let entries = fs::read_dir(directory)
        .map_err(|error| unreadable(format!("could not read {}: {error}", directory.display())))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            unreadable(format!(
                "could not read entry in {}: {error}",
                directory.display()
            ))
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|error| {
            unreadable(format!("could not inspect {}: {error}", path.display()))
        })?;
        if file_type.is_dir() {
            collect_json_files(&path, paths)?;
        } else if file_type.is_file()
            && path.extension().and_then(|extension| extension.to_str()) == Some("json")
        {
            paths.push(path);
        }
    }
    Ok(())
}

/// The corpus OWL semantics manifest: `SEMANTICS_MANIFEST`, else the first
/// `semantics/abox-manifest.json` found walking up to six levels from the
/// machines directory, as C++ and LSP find it.
fn semantics_manifest(machines_dir: &FsPath) -> Option<Value> {
    let path = match std::env::var("SEMANTICS_MANIFEST") {
        Ok(explicit) if !explicit.is_empty() => std::path::PathBuf::from(explicit),
        _ => {
            let start = fs::canonicalize(machines_dir).ok()?;
            start
                .ancestors()
                .take(6)
                .map(|dir| dir.join("semantics").join("abox-manifest.json"))
                .find(|candidate| candidate.is_file())?
        }
    };
    let manifest: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    manifest.get("machines").filter(|m| m.is_object())?;
    Some(manifest)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn number(value: Option<&Value>, default: f64) -> f64 {
    value.and_then(Value::as_f64).unwrap_or(default)
}

fn integer(value: Option<&Value>, default: usize) -> usize {
    value
        .and_then(Value::as_u64)
        .and_then(|number| usize::try_from(number).ok())
        .unwrap_or(default)
}

fn string(value: Option<&Value>, default: &str) -> String {
    value.and_then(Value::as_str).unwrap_or(default).to_owned()
}

fn json_vector(value: Option<&Value>) -> Vec<f64> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_f64)
        .collect()
}

fn new_machine_id() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let timestamp = now_ms() & 0x0000_ffff_ffff_ffff;
    let counter = NEXT_ID.fetch_add(1, Ordering::Relaxed) as u128;
    format!(
        "machine-{:08x}-{:04x}-7{:03x}-8{:03x}-{:012x}",
        (timestamp >> 16) as u32,
        timestamp as u16,
        (counter & 0x0fff) as u16,
        ((counter >> 12) & 0x0fff) as u16,
        counter & 0x0000_ffff_ffff_ffff
    )
}

/// Refuses a retired Reality Event key. SURFACE_SPEC.md ("Reality Event key
/// names — migration complete") accepts only the canonical spelling, and the
/// machine schema rejects these with `not: { required: [...] }`. Reading the
/// canonical key alone is not enough: a legacy file would load as valid but
/// empty, the silent failure the migration section describes.
fn reject_retired_key(
    object: &Value,
    retired: &str,
    canonical: &str,
    at: &str,
) -> Result<(), EngineError> {
    if object.get(retired).is_some() {
        return Err(EngineError::bad_request(format!(
            "{at} uses the retired key `{retired}`; the canonical key is `{canonical}`"
        )));
    }
    Ok(())
}

fn version_base(name: &str) -> &str {
    if let Some((base, suffix)) = name.rsplit_once(" v")
        && suffix.parse::<u64>().is_ok()
    {
        base
    } else {
        name
    }
}

impl Machine {
    fn from_json(input: Value) -> Result<Self, EngineError> {
        let loaded_at = now_ms();
        let root = input
            .as_object()
            .ok_or_else(|| EngineError::bad_request("machine definition must be a JSON object"))?;
        if let Some(version) = root.get("version").and_then(Value::as_str) {
            let major = version.split('.').next().unwrap_or_default();
            if major != "1" {
                return Err(EngineError::bad_request(format!(
                    "unsupported machine version: {version}"
                )));
            }
        }

        let machine_value = root.get("machine").unwrap_or(&input);
        let machine = machine_value
            .as_object()
            .ok_or_else(|| EngineError::bad_request("machine must be a JSON object"))?;
        let name = string(machine.get("name"), "");
        if name.trim().is_empty() {
            return Err(EngineError::bad_request(
                "machine.name is required and must not be empty",
            ));
        }
        let id = string(root.get("id").or_else(|| machine.get("id")), "");

        let mapping = machine.get("perceptualMapping").unwrap_or(&Value::Null);
        let input_region = mapping.get("input").unwrap_or(&Value::Null);
        let binary_read = match mapping.get("outputCellRead") {
            None => false,
            Some(Value::String(read)) if read == "alphabet" => false,
            Some(Value::String(read)) if read == "binary" => true,
            Some(other) => {
                return Err(EngineError::bad_request(format!(
                    "{name}: outputCellRead {other} is not alphabet or binary"
                )));
            }
        };
        // mutation-bus interconnections (SURFACE_SPEC "Re-deployment", #972).
        let mut buses: BTreeMap<String, BusRegions> = BTreeMap::new();
        let mut notification_bus = String::new();
        for ic in machine
            .get("metadata")
            .and_then(|m| m.get("interconnections"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if ic.get("type").and_then(Value::as_str) != Some("mutation-bus") {
                continue;
            }
            let bus_id = string(ic.get("id"), "");
            let region_of = |key: &str| {
                ic.get(key)
                    .filter(|r| r.is_object())
                    .map(|r| (integer(r.get("offset"), 0), integer(r.get("length"), 0)))
            };
            let (Some(bus_in), Some(bus_out)) =
                (region_of("busInputRegion"), region_of("busOutputRegion"))
            else {
                return Err(EngineError::bad_request(
                    "mutation-bus interconnection needs id, busInputRegion and busOutputRegion",
                ));
            };
            if bus_id.is_empty() {
                return Err(EngineError::bad_request(
                    "mutation-bus interconnection needs id, busInputRegion and busOutputRegion",
                ));
            }
            if ic.get("role").and_then(Value::as_str) == Some("notification") {
                notification_bus = bus_id.clone();
            }
            buses.insert(bus_id, (bus_in, bus_out));
        }
        let sequences_json = machine
            .get("sequences")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let bad = ces_disjoint_violations(&sequences_json);
        if !bad.is_empty() {
            return Err(EngineError::not_disjoint(&name, bad));
        }
        let bad = dont_care_violations(&sequences_json);
        if !bad.is_empty() {
            return Err(EngineError::dont_care_misuse(&name, bad));
        }
        let mut sequences = BTreeMap::new();
        let mut first_event_width = 0;

        for (index, input_sequence) in machine
            .get("inputSequences")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            reject_retired_key(
                input_sequence,
                "vectors",
                "events",
                &format!("inputSequences[{index}]"),
            )?;
        }

        for sequence_json in sequences_json {
            let sequence_id = string(sequence_json.get("id"), "");
            if sequence_id.is_empty() {
                return Err(EngineError::bad_request(
                    "every sequence must have a non-empty id",
                ));
            }
            let at = format!("sequence {sequence_id}");
            reject_retired_key(&sequence_json, "vectors", "events", &at)?;
            // The schema requires at least one event. A sequence without any
            // can never fire, and is how a misread key used to load "successfully".
            let events_json = sequence_json
                .get("events")
                .and_then(Value::as_array)
                .filter(|events| !events.is_empty())
                .ok_or_else(|| EngineError::bad_request(format!("{at} has no events")))?;
            let mut events = BTreeMap::new();
            for event_json in events_json {
                let event_id = string(event_json.get("id"), "");
                if event_id.is_empty() {
                    return Err(EngineError::bad_request(format!(
                        "every event in {at} must have a non-empty id"
                    )));
                }
                let event_at = format!("event {event_id} in {at}");
                reject_retired_key(event_json, "outputVectors", "outputEvents", &event_at)?;
                reject_retired_key(event_json, "nextVectorIds", "nextEventIds", &event_at)?;
                let elements: Vec<Element> = event_json
                    .get("elements")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|element| {
                        let value = number(element.get("value"), 0.0);
                        Element {
                            value,
                            comparator: string(element.get("comparatorType"), "").to_lowercase(),
                            threshold: element.get("threshold").and_then(Value::as_f64),
                            dont_care: value == DONT_CARE_SYMBOL,
                        }
                    })
                    .collect();
                if first_event_width == 0 && !elements.is_empty() {
                    first_event_width = elements.len();
                }
                let outputs = event_json
                    .get("outputEvents")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                    .map(|(index, output)| Output {
                        id: string(output.get("id"), &format!("{event_id}-output-{index}")),
                        vector: json_vector(output.get("vector")),
                        metadata: output.get("metadata").cloned().unwrap_or_else(|| json!({})),
                        timestamp: loaded_at,
                    })
                    .collect();
                let initial = event_json
                    .get("isInitial")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let event = Event {
                    id: event_id.clone(),
                    initial,
                    active: initial,
                    elements,
                    outputs,
                    next_ids: event_json
                        .get("nextEventIds")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    metadata: event_json
                        .get("metadata")
                        .filter(|m| m.is_object())
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    was_just_matched: false,
                    predecessor_chain: Vec::new(),
                };
                if events.insert(event_id.clone(), event).is_some() {
                    return Err(EngineError::bad_request(format!(
                        "duplicate event id {event_id} in {at}"
                    )));
                }
            }
            if sequences
                .insert(
                    sequence_id.clone(),
                    Sequence {
                        id: sequence_id.clone(),
                        name: string(sequence_json.get("name"), "unnamed"),
                        metadata: sequence_json
                            .get("metadata")
                            .filter(|m| m.is_object())
                            .cloned()
                            .unwrap_or_else(|| json!({})),
                        schema_version: string(sequence_json.get("schemaVersion"), ""),
                        events,
                        deprecated_at: string(sequence_json.get("deprecatedAt"), ""),
                        replaced_by: string(sequence_json.get("replacedBy"), ""),
                        bus: {
                            let bus = string(sequence_json.get("bus"), "");
                            if !bus.is_empty() && !buses.contains_key(&bus) {
                                return Err(EngineError::bad_request(format!(
                                    "sequence {sequence_id} binds unknown bus {bus}"
                                )));
                            }
                            bus
                        },
                    },
                )
                .is_some()
            {
                return Err(EngineError::bad_request(format!(
                    "duplicate sequence id {sequence_id}"
                )));
            }
        }
        let input_length = integer(input_region.get("length"), first_event_width);
        let output_alphabet = output_alphabet(&sequences);
        for warning in comparator_warnings(&name, machine) {
            eprintln!("{warning}");
        }
        Ok(Self {
            id,
            name,
            description: string(machine.get("description"), ""),
            input_offset: integer(input_region.get("offset"), 0),
            input_length,
            match_algorithm: string(machine.get("matchAlgorithm"), "gte").to_lowercase(),
            arbiter_rule: string(machine.get("arbiterRule"), "passthrough").to_lowercase(),
            output_merge: string(machine.get("outputMergeTransformation"), "or").to_lowercase(),
            output_alphabet_top: mapping
                .get("outputAlphabetTop")
                .and_then(Value::as_u64)
                .and_then(|top| usize::try_from(top).ok()),
            output_alphabet,
            binary_read,
            raw: machine_value.clone(),
            declared: {
                let mut d = machine_value.clone();
                if let Some(o) = d.as_object_mut() {
                    o.remove("id");
                }
                d
            },
            sequences,
            transitions_inhibited: false,
            source_file: String::new(),
            clone_of: None,
            asset_id: String::new(),
            envelope_id: String::new(),
            buses,
            notification_bus,
        })
    }

    fn summary(&self) -> Value {
        let total_events = self
            .sequences
            .values()
            .map(|sequence| sequence.events.len())
            .sum::<usize>();
        json!({
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "sequenceCount": self.sequences.len(),
            "totalEvents": total_events,
            "sequenceIds": self.sequences.keys().collect::<Vec<_>>(),
            "perceptualMapping": self.raw.get("perceptualMapping").cloned().unwrap_or(Value::Null),
        })
    }

    fn version_name(&mut self, name: String, input_offset: usize) {
        self.name = name;
        self.raw["name"] = json!(self.name);
        if !self.raw["perceptualMapping"].is_object() {
            return;
        }
        let input_length = self.input_length;
        let mapping = self.raw["perceptualMapping"].as_object_mut().unwrap();
        let previous_output = mapping.get("output").cloned().unwrap_or_else(|| json!({}));
        let output_length = integer(previous_output.get("length"), 0);
        let output_offset = input_offset.saturating_add(input_length);
        mapping.insert(
            "input".to_owned(),
            json!({ "offset": input_offset, "length": input_length }),
        );
        mapping.insert(
            "output".to_owned(),
            json!({ "offset": output_offset, "length": output_length }),
        );
        self.input_offset = input_offset;
    }

    fn reset(&mut self) {
        for sequence in self.sequences.values_mut() {
            for event in sequence.events.values_mut() {
                event.active = event.initial;
                event.was_just_matched = false;
                event.predecessor_chain.clear();
            }
        }
    }

    fn transition(
        &mut self,
        input: &[f64],
        overriding: Option<&str>,
        bus_inputs: &BTreeMap<String, Vec<f64>>,
    ) -> Value {
        let timestamp = now_ms();
        let mut sequence_results = serde_json::Map::new();
        let mut all_outputs: Vec<(String, Output, Vec<String>)> = Vec::new();
        let mut sequence_output_count = 0;
        let mut main_sequences = 0;
        // A bus-bound CES's outputs, by bus: kept out of the arbiter and the
        // fold, presented on the bus's output region (#972).
        let mut bus_outputs: BTreeMap<String, Vec<Value>> = BTreeMap::new();

        for sequence in self.sequences.values_mut() {
            let zeros: Vec<f64>;
            let input: &[f64] = if sequence.bus.is_empty() {
                main_sequences += 1;
                input
            } else if let Some(bus_input) = bus_inputs.get(&sequence.bus) {
                bus_input
            } else {
                zeros = vec![0.0; self.buses.get(&sequence.bus).map_or(0, |r| r.0.1)];
                &zeros
            };
            for event in sequence.events.values_mut() {
                event.was_just_matched = false;
            }
            let active_ids: Vec<String> = sequence
                .events
                .values()
                .filter(|event| event.active)
                .map(|event| event.id.clone())
                .collect();
            let mut matched = Vec::new();
            let mut activated = Vec::new();
            let mut emitted = Vec::new();
            let mut pending: BTreeMap<String, Vec<String>> = BTreeMap::new();

            for event_id in active_ids {
                let Some(event) = sequence.events.get_mut(&event_id) else {
                    continue;
                };
                let matched_event = event.matches(input, &self.match_algorithm, overriding);
                if !matched_event {
                    if !event.initial {
                        event.active = false;
                        event.predecessor_chain.clear();
                    }
                    continue;
                }
                matched.push(event_id.clone());
                let mut provenance = event.predecessor_chain.clone();
                provenance.push(event.id.clone());
                if !event.outputs.is_empty() {
                    event.was_just_matched = true;
                }
                for output in event.outputs.iter().cloned() {
                    emitted.push(json!({
                        "id": output.id,
                        "vector": output.vector,
                        "metadata": output.metadata,
                        "timestamp": timestamp,
                        "provenance": provenance,
                    }));
                    if sequence.bus.is_empty() {
                        all_outputs.push((sequence.id.clone(), output, provenance.clone()));
                    } else {
                        bus_outputs.entry(sequence.bus.clone()).or_default().push(json!({
                            "sequenceId": sequence.id, "vector": output.vector, "provenance": provenance,
                        }));
                    }
                }
                // A matched non-initial event keeps nothing, final or not: the next
                // Active set is the initial events plus every follower of every
                // matched event, its own self-loop included (RealityEngine_CI#1028,
                // MACHINE_CONCEPT §1).
                if !event.initial {
                    event.active = false;
                    event.predecessor_chain.clear();
                }
                for next_id in &event.next_ids {
                    pending
                        .entry(next_id.clone())
                        .or_insert_with(|| provenance.clone());
                }
            }
            for (next_id, provenance) in pending {
                if let Some(next) = sequence.events.get_mut(&next_id)
                    && !next.active
                {
                    next.active = true;
                    next.predecessor_chain = provenance;
                    activated.push(next_id);
                }
            }
            if !emitted.is_empty() && sequence.bus.is_empty() {
                sequence_output_count += 1;
            }
            sequence_results.insert(
                sequence.id.clone(),
                json!({
                    "matchedEvents": matched,
                    "activatedEvents": activated,
                    "assertedOutputs": emitted,
                }),
            );
        }

        let has_output = match self.arbiter_rule.as_str() {
            "and" => main_sequences > 0 && sequence_output_count == main_sequences,
            "or" => sequence_output_count > 0,
            _ => !all_outputs.is_empty(),
        };
        let picked = if has_output {
            let asserted_outputs: Vec<Value> = all_outputs
                .iter()
                .map(|(_, source, prov)| {
                    json!({
                        "outputVectorId": source.id,
                        "vector": source.vector,
                        "provenance": prov,
                    })
                })
                .collect();
            all_outputs.first().map(|(_, output, provenance)| {
                // The pick is a new output, minted per transition, as every
                // engine mints it; `sources` names the outputs it came from and
                // `assertedOutputs` preserves every asserting member's vector
                // and provenance in canonical fold order (Machines#164 Reading 2).
                json!({
                    "id": format!("machine-output-{}", new_machine_id().trim_start_matches("machine-")),
                    "vector": output.vector,
                    "metadata": {
                        "arbiter": true,
                        "combinedFrom": all_outputs.len(),
                        "sources": all_outputs.iter().map(|(_, source, _)| source.id.clone()).collect::<Vec<_>>(),
                    },
                    "timestamp": timestamp,
                    "provenance": provenance,
                    "assertedOutputs": asserted_outputs,
                })
            })
        } else {
            None
        };
        let merged = if has_output {
            let vectors = all_outputs
                .iter()
                .map(|(_, output, _)| output.vector.as_slice())
                .collect::<Vec<_>>();
            fold_outputs_read(
                &vectors,
                &self.output_merge,
                self.output_alphabet_top,
                &self.output_alphabet,
                self.binary_read,
            )
        } else {
            None
        };
        let mut result = json!({
            "machineId": self.id,
            "inputEvent": input,
            "timestamp": timestamp,
            "sequenceResults": sequence_results,
            "machineOutput": picked,
            "mergedOutput": merged,
            "arbiterMetadata": {
                "rule": self.arbiter_rule,
                "totalInputs": main_sequences,
                "sequencesWithOutput": sequence_output_count,
                "shouldOutput": has_output,
            },
        });
        // Internal, taken off by the step before anything is serialised.
        if !bus_outputs.is_empty() {
            result["%busOutputs"] = json!(bus_outputs);
        }
        result
    }

    /// A Reality Event presented to this machine. Inhibited, it is accepted
    /// and not passed forward: the shape of a machine that matched nothing,
    /// no state change, nothing recorded (SURFACE_SPEC.md,
    /// "`transitionsInhibited`"; the arbiter metadata zeroed as C++ and LSP do).
    fn present(&mut self, input: &[f64], coverage: &mut Coverage) -> Value {
        let result = self.respond(input, None);
        if !self.transitions_inhibited {
            coverage.record(&self.id, &self.name, &result);
        }
        result
    }

    /// The transition result for `input`, without recording coverage: the step
    /// composes machines in parallel and records their coverage after the join.
    fn respond(&mut self, input: &[f64], overriding: Option<&str>) -> Value {
        let mut result = self.respond_with(input, overriding, &BTreeMap::new());
        if let Some(o) = result.as_object_mut() {
            o.remove("%busOutputs");
        }
        result
    }

    /// As `respond`, with each `mutation-bus` edge's input slice (#972).
    fn respond_with(
        &mut self,
        input: &[f64],
        overriding: Option<&str>,
        bus_inputs: &BTreeMap<String, Vec<f64>>,
    ) -> Value {
        if self.transitions_inhibited {
            let empty: serde_json::Map<String, Value> = self
                .sequences
                .keys()
                .map(|id| {
                    (
                        id.clone(),
                        json!({ "matchedEvents": [], "activatedEvents": [], "assertedOutputs": [] }),
                    )
                })
                .collect();
            return json!({
                "machineId": self.id,
                "inputEvent": input,
                "timestamp": now_ms(),
                "sequenceResults": empty,
                "machineOutput": null,
                "mergedOutput": null,
                "arbiterMetadata": {
                    "rule": self.arbiter_rule,
                    "totalInputs": 0,
                    "sequencesWithOutput": 0,
                    "shouldOutput": false,
                },
            });
        }
        self.transition(input, overriding, bus_inputs)
    }
}

impl Event {
    /// SURFACE_SPEC.md § "Comparators" (owner ruling on RealityEngine_CI#606):
    /// the element's `comparatorType`, else the machine's `matchAlgorithm`,
    /// else `gte`; `t` is the element's `threshold`, else the comparator's
    /// default. `gte` binarizes both sides at `t`: a `0` means "must be off".
    /// An explicit override (`matchAlgorithmOverride`) applies above all three.
    fn matches(&self, input: &[f64], machine_algorithm: &str, overriding: Option<&str>) -> bool {
        if input.len() != self.elements.len() {
            return false;
        }
        self.elements.iter().zip(input).all(|(element, &actual)| {
            if element.dont_care {
                // Decided before any comparator: the element's, the machine's
                // matchAlgorithm and an override all do not apply.
                return true;
            }
            let comparator = overriding.unwrap_or(if element.comparator.is_empty() {
                machine_algorithm
            } else {
                &element.comparator
            });
            let value = element.value;
            match comparator {
                "equals" | "custom" => actual == value,
                "threshold" => (value - actual).abs() <= element.threshold.unwrap_or(0.1),
                "pattern" => 1.0 - (value - actual).abs() >= element.threshold.unwrap_or(0.5),
                _ => {
                    let t = element.threshold.unwrap_or(0.5);
                    (actual >= t) == (value >= t)
                }
            }
        })
    }
}

/// A cell read as a member of the output chain (C++ `mv_value`): the chain
/// bottom for anything not positive (NaN included), else the nearest integer,
/// halves away from zero, saturated at 2^40. Rounded rather than truncated, so
/// an arbiter-scaled 2.9999999996 folds as 3 on every runtime.
/// Every `outputMergeTransformation` the fold knows.
const OUTPUT_MERGES: [&str; 10] = [
    "or",
    "and",
    "xor",
    "nor",
    "nand",
    "meet",
    "join",
    "discrete-median",
    "strong-conjunction",
    "strong-disjunction",
];

/// With the machine's output alphabet (ascending, 0 first) a cell reads as its
/// nearest member, a tie going to the larger (RealityEngine_CI
/// docs/FOLD_PLACEMENT.md, RealityEngine_Machines#503); without one, as the
/// nearest integer.
fn chain_member(cell: f64, alphabet: &[f64]) -> f64 {
    const CEILING: f64 = (1u64 << 40) as f64;
    // Not positive, NaN included, is the chain bottom.
    if cell.is_nan() || cell <= 0.0 {
        return 0.0;
    }
    let Some((&first, rest)) = alphabet.split_first() else {
        return cell.round().min(CEILING);
    };
    rest.iter().fold(first, |best, &member| {
        if (member - cell).abs() <= (best - cell).abs() {
            member
        } else {
            best
        }
    })
}

/// Every value of the machine's outputEvents vectors, with 0, ascending and unique.
fn output_alphabet(sequences: &BTreeMap<String, Sequence>) -> Vec<f64> {
    let mut values: Vec<f64> = std::iter::once(0.0)
        .chain(
            sequences
                .values()
                .flat_map(|sequence| sequence.events.values())
                .flat_map(|event| event.outputs.iter())
                .flat_map(|output| output.vector.iter().copied())
                .filter(|value| !value.is_nan()),
        )
        .collect();
    values.sort_by(f64::total_cmp);
    values.dedup();
    values
}

/// The ids of the events that misuse the don't-care symbol -1 (with
/// `threshold` or `comparatorType`, or in an outputEvents vector), sorted and unique.
fn dont_care_violations(sequences: &[Value]) -> Vec<String> {
    let mut bad: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for seq in sequences {
        for e in seq["events"].as_array().into_iter().flatten() {
            let id = e["id"].as_str().unwrap_or_default().to_owned();
            let misused_element = e["elements"].as_array().into_iter().flatten().any(|el| {
                el.get("value").and_then(Value::as_f64) == Some(DONT_CARE_SYMBOL)
                    && (el.get("threshold").is_some() || el.get("comparatorType").is_some())
            });
            let in_output = e["outputEvents"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|o| o["vector"].as_array().into_iter().flatten())
                .any(|c| c.as_f64() == Some(DONT_CARE_SYMBOL));
            if misused_element || in_output {
                bad.insert(id);
            }
        }
    }
    bad.into_iter().collect()
}

pub(crate) fn fold_outputs(
    vectors: &[&[f64]],
    transformation: &str,
    chain_top: Option<usize>,
) -> Option<Vec<f64>> {
    fold_outputs_over(vectors, transformation, chain_top, &[])
}

/// `fold_outputs` reading each contributed cell as a member of the machine's
/// output alphabet (ascending, 0 first); an empty alphabet reads integers.
pub(crate) fn fold_outputs_over(
    vectors: &[&[f64]],
    transformation: &str,
    chain_top: Option<usize>,
    alphabet: &[f64],
) -> Option<Vec<f64>> {
    fold_outputs_read(vectors, transformation, chain_top, alphabet, false)
}

/// The binary read: 0 when `x < 0.5`, else 1. The comparison is strict, so
/// 0.5 reads 1; NaN reads the don't-care -1, which abstains from the fold
/// (owner, 2026-12-14; RealityEngine_CI docs/FOLD_PLACEMENT.md).
fn binary_cell(x: f64) -> f64 {
    if x.is_nan() {
        DONT_CARE
    } else if x >= 0.5 {
        1.0
    } else {
        0.0
    }
}

/// The don't-care symbol. A binary-read NaN contribution reads it and abstains.
/// It is a reading, never a value: -1 is in no output alphabet, so a cell every
/// contribution abstains from presents 0, the value of a cell nothing asserts.
const DONT_CARE: f64 = -1.0;

/// The load's comparator warnings for a machine object (SURFACE_SPEC 1.6.0,
/// "The comparator names, and what a load does with any other"): one line per
/// distinct (field, name) that is not one of the four implemented
/// comparators, `matchAlgorithm` first, then `comparatorType` names sorted.
pub(crate) fn comparator_warnings(
    machine_name: &str,
    machine: &serde_json::Map<String, Value>,
) -> Vec<String> {
    fn reason(name: &str) -> Option<&'static str> {
        match name.to_lowercase().as_str() {
            "gte" | "equals" | "threshold" | "pattern" => None,
            "custom" => Some("is not implemented; matched as equals"),
            _ => Some("is unknown; matched as gte"),
        }
    }
    let mut out = Vec::new();
    if let Some(name) = machine.get("matchAlgorithm").and_then(Value::as_str)
        && let Some(r) = reason(name)
    {
        out.push(format!(
            "comparator warning: machine {machine_name}: matchAlgorithm {name:?} {r}"
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for sequence in machine
        .get("sequences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for event in sequence
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for element in event
                .get("elements")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(name) = element.get("comparatorType").and_then(Value::as_str)
                    && reason(name).is_some()
                {
                    names.insert(name.to_owned());
                }
            }
        }
    }
    for name in names {
        let r = reason(&name).unwrap_or_default();
        out.push(format!(
            "comparator warning: machine {machine_name}: comparatorType {name:?} {r}"
        ));
    }
    out
}

/// `fold_outputs_over` with the machine's declared read: `binary` reads every
/// contribution as 0 or 1 before any fold, Boolean gates included.
pub(crate) fn fold_outputs_read(
    vectors: &[&[f64]],
    transformation: &str,
    chain_top: Option<usize>,
    alphabet: &[f64],
    binary: bool,
) -> Option<Vec<f64>> {
    if vectors.is_empty() {
        return None;
    }
    if matches!(transformation, "strong-conjunction" | "strong-disjunction") && chain_top.is_none()
    {
        return None;
    }
    let width = vectors.iter().map(|vector| vector.len()).max().unwrap_or(0);
    let mut result = Vec::with_capacity(width);
    for index in 0..width {
        let raw: Vec<f64> = vectors
            .iter()
            .map(|vector| vector.get(index).copied().unwrap_or(0.0))
            .map(|cell| if binary { binary_cell(cell) } else { cell })
            .filter(|cell| !(binary && *cell == DONT_CARE))
            .collect();
        if raw.is_empty() {
            result.push(0.0);
            continue;
        }
        let asserted = raw.iter().filter(|cell| **cell != 0.0).count();
        // The chain folds read each cell as a chain member, C++ `mv_value`;
        // under the binary read the cell is already 0 or 1.
        let mut cells: Vec<f64> = raw
            .iter()
            .map(|cell| {
                if binary {
                    *cell
                } else {
                    chain_member(*cell, alphabet)
                }
            })
            .collect();
        if transformation == "join"
            && let Some(top) = chain_top
        {
            // Clamped to the chain top when one is declared, so arrival order
            // never decides (RealityEngine_CI#158).
            for cell in &mut cells {
                *cell = cell.min(top as f64);
            }
        }
        let value = match transformation {
            "and" => f64::from(asserted == cells.len()),
            "xor" => f64::from(asserted % 2 == 1),
            "nor" => f64::from(asserted == 0),
            "nand" => f64::from(asserted < cells.len()),
            "meet" => cells.into_iter().fold(f64::INFINITY, f64::min),
            "join" => cells.into_iter().fold(f64::NEG_INFINITY, f64::max),
            "discrete-median" => {
                let mut sorted = cells;
                sorted.sort_by(f64::total_cmp);
                sorted[(sorted.len() - 1) / 2]
            }
            "strong-disjunction" => cells
                .iter()
                .sum::<f64>()
                .min(chain_top.unwrap_or_default() as f64),
            "strong-conjunction" => {
                let top = chain_top.unwrap_or_default() as f64;
                (cells.iter().sum::<f64>() - top * (cells.len() - 1) as f64).max(0.0)
            }
            _ => f64::from(asserted > 0),
        };
        result.push(value);
    }
    Some(result)
}

impl Engine {
    pub fn new(dimension: usize) -> Self {
        Self {
            dimension,
            threshold: 0.5,
            qdrant_url: "http://localhost:4333".to_owned(),
            collection_name: "reality-events".to_owned(),
            clone_max_active: clones::MAX_ACTIVE_DEFAULT,
            machine_json_summary: false,
            ..Self::default()
        }
    }

    pub fn load_machine(&mut self, input: Value) -> Result<Value, EngineError> {
        let mut machine = Machine::from_json(input)?;
        let name_is_resident = self
            .machines
            .values()
            .any(|resident| resident.name == machine.name);
        if name_is_resident {
            let base = version_base(&machine.name).to_owned();
            let mut version = 2_u64;
            loop {
                let candidate = format!("{base} v{version}");
                if !self
                    .machines
                    .values()
                    .any(|resident| resident.name == candidate)
                {
                    machine.version_name(candidate, self.dimension);
                    let mapping = machine.raw.get("perceptualMapping");
                    if mapping.is_some_and(Value::is_object) {
                        let output = mapping.and_then(|value| value.get("output"));
                        self.dimension = self
                            .dimension
                            .saturating_add(machine.input_length)
                            .saturating_add(integer(
                                output.and_then(|region| region.get("length")),
                                0,
                            ));
                    }
                    break;
                }
                version = version.saturating_add(1);
            }
        }
        if machine.id.is_empty() || self.machines.contains_key(&machine.id) {
            machine.id = new_machine_id();
        }
        let summary = machine.summary();
        self.admit(machine);
        Ok(summary)
    }

    /// Makes `machine` resident under its own id, replacing any machine
    /// holding it, and widens the space to its mapping.
    /// Reads `<machines dir>/../domains/mutation-bus-allocation.json`, each
    /// machine's notification cell (SURFACE_SPEC "Re-deployment", #972).
    fn load_notification_allocation(&mut self, directory: &FsPath) {
        let file = directory
            .join("..")
            .join("domains")
            .join("mutation-bus-allocation.json");
        let Ok(raw) = fs::read_to_string(&file) else {
            return;
        };
        let Ok(alloc) = serde_json::from_str::<Value>(&raw) else {
            eprintln!("Reality Engine notification cells — allocation unreadable, none added");
            return;
        };
        let (Some(offset), Some(length)) = (
            alloc["band"]["offset"].as_u64(),
            alloc["band"]["length"].as_u64(),
        ) else {
            return;
        };
        self.notification_band = Some((offset as usize, length as usize));
        for (name, cell) in alloc["cells"].as_object().into_iter().flatten() {
            if let Some(cell) = cell.as_u64() {
                self.notification_cells.insert(name.clone(), cell as usize);
            }
        }
        eprintln!(
            "Reality Engine notification cells — {} allocated",
            self.notification_cells.len()
        );
    }

    /// Adds the machine's notification edge and its clearer CES, R = a -> !a,
    /// from the corpus allocation (owner, 2026-12-04; #972). A machine that
    /// declares its own notification edge, or a clone, gets nothing. Never in
    /// the declared form.
    pub(crate) fn add_notification(&mut self, machine: &mut Machine) {
        let Some((offset, length)) = self.notification_band else {
            return;
        };
        if machine.clone_of.is_some() || !machine.notification_bus.is_empty() {
            return;
        }
        let cell = match self.notification_cells.get(&machine.name) {
            Some(cell) => *cell,
            None => {
                let used: std::collections::BTreeSet<usize> =
                    self.notification_cells.values().copied().collect();
                let Some(free) = (offset..offset + length).find(|c| !used.contains(c)) else {
                    return;
                };
                self.notification_cells.insert(machine.name.clone(), free);
                free
            }
        };
        let bus = format!("mutation/{}", machine.name);
        machine.buses.insert(bus.clone(), ((cell, 1), (cell, 1)));
        machine.notification_bus = bus.clone();
        let region = json!({ "offset": cell, "length": 1 });
        let edge = json!({ "id": bus, "type": "mutation-bus", "role": "notification",
            "busInputRegion": region, "busOutputRegion": region, "synthesized": true });
        if !machine.raw["metadata"].is_object() {
            machine.raw["metadata"] = json!({});
        }
        let mut ics = machine.raw["metadata"]["interconnections"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        ics.push(edge);
        machine.raw["metadata"]["interconnections"] = json!(ics);
        let event = Event {
            id: "mutation-notify-a".to_owned(),
            initial: true,
            active: true,
            elements: vec![Element {
                value: 1.0,
                comparator: String::new(),
                threshold: Some(0.5),
                dont_care: false,
            }],
            outputs: vec![Output {
                id: "mutation-notify-not-a".to_owned(),
                vector: vec![0.0],
                metadata: json!({}),
                timestamp: now_ms(),
            }],
            next_ids: Vec::new(),
            metadata: json!({}),
            was_just_matched: false,
            predecessor_chain: Vec::new(),
        };
        machine.sequences.insert(
            "mutation-notify-clear".to_owned(),
            Sequence {
                id: "mutation-notify-clear".to_owned(),
                name: "R = a -> !a".to_owned(),
                metadata: json!({ "synthesized": true }),
                schema_version: String::new(),
                events: BTreeMap::from([(event.id.clone(), event)]),
                deprecated_at: String::new(),
                replaced_by: String::new(),
                bus,
            },
        );
    }

    fn admit(&mut self, mut machine: Machine) {
        self.add_notification(&mut machine);
        machine.raw["id"] = json!(machine.id);
        let mapping = machine.raw.get("perceptualMapping");
        if let Some(mapping) = mapping {
            let input = mapping.get("input");
            let output = mapping.get("output");
            self.dimension = self
                .dimension
                .max(machine.input_offset.saturating_add(machine.input_length))
                .max(
                    integer(output.and_then(|region| region.get("offset")), 0)
                        .saturating_add(integer(output.and_then(|region| region.get("length")), 0)),
                )
                .max(integer(input.and_then(|region| region.get("offset")), 0));
        }
        for ((in_offset, in_length), (out_offset, out_length)) in machine.buses.values() {
            self.dimension = self
                .dimension
                .max(in_offset.saturating_add(*in_length))
                .max(out_offset.saturating_add(*out_length));
        }
        self.machines.insert(machine.id.clone(), machine);
        self.mapping_version += 1;
    }

    pub fn load_directory(&mut self, directory: &FsPath) -> Result<usize, EngineError> {
        if !directory.exists() {
            return Ok(0);
        }
        self.machines_dir = Some(directory.to_path_buf());
        self.load_notification_allocation(directory);

        let mut paths = Vec::new();
        collect_json_files(directory, &mut paths)?;
        paths.sort();
        let mut loaded = 0;
        for path in paths {
            let contents = fs::read_to_string(&path).map_err(|error| EngineError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("could not read {}: {error}", path.display()),
            })?;
            let mut definition: Value =
                serde_json::from_str(&contents).map_err(|error| EngineError {
                    status: StatusCode::BAD_REQUEST,
                    message: format!("invalid machine JSON in {}: {error}", path.display()),
                })?;
            let file_id = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .ok_or_else(|| {
                    EngineError::bad_request(format!(
                        "machine file has no UTF-8 name: {}",
                        path.display()
                    ))
                })?;
            let id = canonical_machine_id(file_id);
            if let Some(object) = definition.as_object_mut() {
                object.insert("id".to_owned(), json!(id));
            }
            match self.load_machine(definition) {
                Ok(_) => {}
                // Not interned, logged with the reason; the rest of the corpus loads.
                Err(error) if error.is_interning_refusal() => {
                    eprintln!("Refused {}: {}", path.display(), error.message);
                    continue;
                }
                Err(error) => {
                    return Err(EngineError {
                        status: error.status,
                        message: format!("{}: {}", path.display(), error.message),
                    });
                }
            }
            self.record_source_file(&id, &path);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// `GET /api/machines/json/list`: the corpus as it lies on disk, recursively,
    /// never the resident machines (that is `GET /api/machines`).
    ///
    /// A catalog of files, never opened (SURFACE_SPEC "The corpus file
    /// catalog"; owner ruling 2026-12-02, RealityEngine_CI#677 option C):
    /// `filename`, `relFile` and, where the semantics manifest has the file,
    /// `semanticsIri`/`semanticsHash` by path key. `name`, `description`,
    /// `version`, `metadata` and `sequenceCount` are gone from every runtime.
    fn machine_catalog(&self) -> Result<Vec<Value>, EngineError> {
        let Some(directory) = self.machines_dir.as_deref().filter(|d| d.exists()) else {
            return Ok(Vec::new());
        };
        let mut paths = Vec::new();
        collect_json_files(directory, &mut paths)?;
        paths.sort();
        let manifest = semantics_manifest(directory);
        let semantics = manifest.as_ref().and_then(|m| m.get("machines"));
        Ok(paths
            .iter()
            .filter_map(|path| {
                let rel_file = path
                    .strip_prefix(directory)
                    .ok()?
                    .to_str()?
                    .replace('\\', "/");
                let mut row = json!({
                    "filename": path.file_name()?.to_str()?,
                    "relFile": rel_file,
                });
                // Manifest keys are "<domain>/<stem>": domains/<d>/X.json is d/X, else core/X.
                let key = rel_file
                    .strip_prefix("domains/")
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("core/{rel_file}"));
                let key = key.strip_suffix(".json").unwrap_or(&key);
                if let Some(entry) = semantics.and_then(|s| s.get(key)) {
                    row["semanticsIri"] = entry.get("iri").cloned().unwrap_or(Value::Null);
                    row["semanticsHash"] = entry.get("sha256").cloned().unwrap_or(Value::Null);
                }
                Some(row)
            })
            .collect())
    }

    /// `GET /api/machines/json/:name`: load a corpus file by basename, the flat
    /// path first and then a recursive search (corpus stems are globally
    /// unique). The machine takes its canonical id and replaces any machine
    /// already holding it, as the startup load would have.
    fn load_by_name(&mut self, name: &str) -> Result<Value, EngineError> {
        if name.contains("..") || name.contains('/') || name.contains('\\') {
            return Err(EngineError::bad_request(format!(
                "Invalid machine name: {name}"
            )));
        }
        let filename = if name.ends_with(".json") {
            name.to_owned()
        } else {
            format!("{name}.json")
        };
        let not_found = || EngineError::not_found(format!("Machine file not found: {name}"));
        let directory = self.machines_dir.clone().ok_or_else(not_found)?;
        let flat = directory.join(&filename);
        let path = if flat.is_file() {
            flat
        } else {
            let mut paths = Vec::new();
            collect_json_files(&directory, &mut paths)?;
            paths.sort();
            paths
                .into_iter()
                .find(|p| p.file_name().and_then(|f| f.to_str()) == Some(filename.as_str()))
                .ok_or_else(not_found)?
        };
        let contents = fs::read_to_string(&path).map_err(|_| not_found())?;
        let mut definition: Value = serde_json::from_str(&contents).map_err(|error| {
            EngineError::bad_request(format!("invalid machine JSON in {filename}: {error}"))
        })?;
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
        let id = canonical_machine_id(stem);
        if let Some(object) = definition.as_object_mut() {
            object.insert("id".to_owned(), json!(id));
        }
        // Validate before replacing, so a bad file leaves the resident machine.
        Machine::from_json(definition.clone())?;
        self.machines.remove(&id);
        let summary = self.load_machine(definition)?;
        self.record_source_file(&id, &path);
        // The full form, as `GET /api/machines/:id` serves it; with
        // machineJsonSummary on, the list form, as `GET /api/machines` lists
        // it (RealityEngine_CI#886). It served the load summary, which has no
        // sequences.
        let full = !self.machine_json_summary;
        Ok(self
            .machines
            .get(&id)
            .map(|m| m.to_json(full))
            .unwrap_or(summary))
    }

    /// Keeps the corpus file name on the machine just loaded under `id`.
    fn record_source_file(&mut self, id: &str, path: &FsPath) {
        if let (Some(machine), Some(name)) = (
            self.machines.get_mut(id),
            path.file_name().and_then(|f| f.to_str()),
        ) {
            machine.source_file = name.to_owned();
        }
    }

    /// `GET /api/machines`: every resident machine, in canonical order, in
    /// list form.
    pub fn list_machines(&self) -> Vec<Value> {
        self.machines_in_canonical_order()
            .into_iter()
            .map(|machine| machine.to_json(false))
            .collect()
    }

    /// `GET /api/machines/:id`: the machine in full, as it is running.
    pub fn machine(&self, id: &str) -> Option<Value> {
        self.machines
            .get(id)
            .map(|machine| json!({ "machine": machine.to_json(true) }))
    }

    pub fn remove_machine(&mut self, id: &str) -> bool {
        // Its open K-lines close `interrupted` ("machine-removed").
        if self.klines.controls.capture
            && let Some(name) = self.machines.get(id).map(|m| m.name.clone())
            && let Err(error) = self.klines.on_machine_removed(&name)
        {
            kline_failed(&mut self.klines, &error);
        }
        let removed = self.machines.remove(id).is_some();
        if removed {
            self.mapping_version += 1;
        }
        removed
    }

    /// `max(offset + length)` over the input and output regions of every
    /// resident machine: the floor `PUT /api/config/dimension` may not go below.
    fn required_dimension(&self) -> usize {
        self.machines
            .values()
            .map(|machine| {
                let output = machine
                    .raw
                    .get("perceptualMapping")
                    .and_then(|m| m.get("output"));
                let output_end = integer(output.and_then(|r| r.get("offset")), 0)
                    .saturating_add(integer(output.and_then(|r| r.get("length")), 0));
                machine
                    .input_offset
                    .saturating_add(machine.input_length)
                    .max(output_end)
            })
            .max()
            .unwrap_or(0)
    }

    /// SURFACE_SPEC.md, "PUT /api/config/dimension is read-only downward":
    /// refused below either bound, naming which one; never clamped.
    fn widen_to(&mut self, requested: usize) -> Result<Value, EngineError> {
        let required = self.required_dimension();
        let current = self.dimension;
        if requested < required.max(current) {
            let why = if requested < required {
                format!("the {required} the resident corpus requires")
            } else {
                format!("the {current} this engine already holds")
            };
            return Err(EngineError::bad_request(format!(
                "dimension {requested} is below {why}; the perceptual space is read-only downward"
            )));
        }
        self.dimension = requested;
        Ok(json!({
            "success": true,
            "dimension": self.dimension,
            "requiredDimension": required,
        }))
    }

    /// SURFACE_SPEC.md, "`/api/engine/config`": every control this engine
    /// carries, sorted by name, each in the five-field shape.
    ///
    /// Only controls this engine acts on are carried: "a control that reports a
    /// value it does not act on is worse than an absent one". All eight
    /// universal controls are acted on.
    fn controls(&self) -> Vec<Value> {
        let control = |name: &str, value: Value, default: Value| json!({ "name": name, "scope": "engine", "value": value, "default": default, "mutable": true });
        let c = &self.steps.controls;
        let inhibited: serde_json::Map<String, Value> = self
            .machines
            .values()
            .map(|machine| (machine.id.clone(), json!(machine.transitions_inhibited)))
            .collect();
        vec![
            control(
                "arbitrationRetention",
                json!(c.arbitration_retention),
                json!(false),
            ),
            control(
                "arbitrationWindow",
                json!(c.arbitration_window),
                json!(arbitration::WINDOW_DEFAULT),
            ),
            control(
                "clone.maxActive",
                json!(self.clone_max_active),
                json!(clones::MAX_ACTIVE_DEFAULT),
            ),
            control(
                "historyLimit",
                json!(c.history_limit),
                json!(step::HISTORY_LIMIT_DEFAULT),
            ),
            control(
                "includeActiveRegions",
                json!(c.include_active_regions),
                json!(true),
            ),
            control(
                "includeMachineResults",
                json!(c.include_machine_results),
                json!(true),
            ),
            control(
                "includePerceptualSpace",
                json!(c.include_perceptual_space),
                json!(true),
            ),
            control(
                "klineCapture",
                json!(self.klines.controls.capture),
                json!(false),
            ),
            control(
                "klineFeedbackHops",
                json!(self.klines.controls.feedback_hops),
                json!(kline::FEEDBACK_HOPS_DEFAULT),
            ),
            control(
                "klineFlowCapture",
                json!(self.klines.controls.flow_capture),
                json!(false),
            ),
            control(
                "klineMaxSpan",
                json!(self.klines.controls.max_span),
                json!(kline::MAX_SPAN_DEFAULT),
            ),
            control(
                "klineQuietSteps",
                json!(self.klines.controls.quiet_steps),
                json!(kline::QUIET_STEPS_DEFAULT),
            ),
            control(
                "klineStoreMaxBytes",
                json!(self.klines.controls.store_max_bytes),
                json!(kline::STORE_MAX_BYTES_DEFAULT),
            ),
            control(
                "machineJsonSummary",
                json!(self.machine_json_summary),
                json!(false),
            ),
            control("phaseDetail", json!(c.phase_detail), json!(false)),
            json!({
                "name": "transitionsInhibited",
                "scope": "machine",
                "value": inhibited,
                "default": false,
                "mutable": true,
            }),
        ]
    }

    fn control(&self, name: &str) -> Result<Value, EngineError> {
        self.controls()
            .into_iter()
            .find(|c| c["name"] == name)
            .ok_or_else(|| EngineError::not_found(format!("Unknown control: {name}")))
    }

    /// `PUT /api/engine/config/:control`: a write that lands nowhere is an
    /// error, never a 200. For the machine-scoped control a body naming a
    /// machine sets that machine (404 if absent); one omitting it sets every
    /// machine, as C++ does.
    fn set_control(&mut self, name: &str, body: &Value) -> Result<Value, EngineError> {
        self.control(name)?;
        let value = &body["value"];
        let boolean = || {
            value.as_bool().ok_or_else(|| {
                EngineError::bad_request(format!("{name} requires a boolean `value`"))
            })
        };
        let controls = &mut self.steps.controls;
        match name {
            "arbitrationRetention" => {
                // Off is the legacy escape: it drops what was kept, restoring
                // the memory profile as well as the shape. On retains from the
                // next committed step.
                controls.arbitration_retention = boolean()?;
                if !controls.arbitration_retention {
                    self.steps.retained.clear();
                }
            }
            "arbitrationWindow" => {
                let window = value
                    .as_f64()
                    .filter(|n| {
                        *n >= 0.0 && *n <= arbitration::WINDOW_MAX as f64 && n.fract() == 0.0
                    })
                    .ok_or_else(|| {
                        EngineError::bad_request(format!(
                            "arbitrationWindow requires a whole-number `value` in [0, {}]",
                            arbitration::WINDOW_MAX
                        ))
                    })?;
                // Narrowing evicts at once.
                controls.arbitration_window = window as usize;
                let latest = self.steps.completed();
                self.steps.prune_arbitration(latest);
            }
            "clone.maxActive" => {
                // Lowering it below the live count refuses new clones of that
                // template until the count falls; it never recycles one.
                let bound = value
                    .as_f64()
                    .filter(|n| *n >= 0.0 && *n <= clones::BLOCKS as f64 && n.fract() == 0.0)
                    .ok_or_else(|| {
                        EngineError::bad_request(format!(
                            "clone.maxActive requires a whole-number `value` in [0, {}]",
                            clones::BLOCKS
                        ))
                    })?;
                self.clone_max_active = bound as usize;
            }
            "historyLimit" => {
                // Refused rather than cast: -1 as a size bounds nothing.
                let limit = value
                    .as_f64()
                    .filter(|n| *n >= 0.0 && n.fract() == 0.0)
                    .ok_or_else(|| {
                        EngineError::bad_request(
                            "historyLimit requires a non-negative whole-number `value`",
                        )
                    })?;
                controls.history_limit = limit as usize;
                self.steps.trim_history();
            }
            "includeActiveRegions" => controls.include_active_regions = boolean()?,
            "includeMachineResults" => controls.include_machine_results = boolean()?,
            "includePerceptualSpace" => controls.include_perceptual_space = boolean()?,
            "machineJsonSummary" => self.machine_json_summary = boolean()?,
            "phaseDetail" => controls.phase_detail = boolean()?,
            // Off stops capture and leaves the store untouched; on starts
            // afresh, closing what the checkpoint holds (SURFACE_SPEC "Controls").
            "klineCapture" => {
                let on = boolean()?;
                if on && !self.klines.controls.capture {
                    if let Err(error) = self.klines.start_capture() {
                        kline_failed(&mut self.klines, &error);
                    } else {
                        // Mid-drive: the paths in flight open `entry` K-lines.
                        self.klines
                            .set_baseline(&self.machines, self.held_snapshot());
                    }
                } else if !on {
                    self.klines.controls.capture = false;
                }
            }
            // Phase 2, flow windows (SURFACE_SPEC "Flow windows"): both apply at open.
            "klineFlowCapture" => self.klines.controls.flow_capture = boolean()?,
            "klineQuietSteps" => {
                let n = value
                    .as_f64()
                    .filter(|n| {
                        *n >= 1.0 && *n <= kline::QUIET_STEPS_MAX as f64 && n.fract() == 0.0
                    })
                    .ok_or_else(|| {
                        EngineError::bad_request(format!(
                            "klineQuietSteps requires a whole-number `value` in [1, {}]",
                            kline::QUIET_STEPS_MAX
                        ))
                    })?;
                self.klines.controls.quiet_steps = n as u64;
            }
            "klineMaxSpan" => {
                // applied to K-lines that open after it changes (SURFACE_SPEC "Windows")
                let n = value
                    .as_f64()
                    .filter(|n| *n >= 1.0 && *n <= kline::MAX_SPAN_MAX as f64 && n.fract() == 0.0)
                    .ok_or_else(|| {
                        EngineError::bad_request(format!(
                            "klineMaxSpan requires a whole-number `value` in [1, {}]",
                            kline::MAX_SPAN_MAX
                        ))
                    })?;
                self.klines.controls.max_span = n as u64;
            }
            "klineFeedbackHops" | "klineStoreMaxBytes" => {
                let max = if name == "klineFeedbackHops" {
                    kline::FEEDBACK_HOPS_MAX
                } else {
                    kline::STORE_MAX_BYTES_MAX
                };
                let n = value
                    .as_f64()
                    .filter(|n| *n >= 0.0 && *n <= max as f64 && n.fract() == 0.0)
                    .ok_or_else(|| {
                        EngineError::bad_request(format!(
                            "{name} requires a whole-number `value` in [0, {max}]"
                        ))
                    })?;
                if name == "klineFeedbackHops" {
                    self.klines.controls.feedback_hops = n as u64;
                } else {
                    self.klines.controls.store_max_bytes = n as u64;
                    self.klines.refresh_budget();
                }
            }
            _ => {
                let value = boolean()?;
                match body["machine"].as_str() {
                    Some(id) => {
                        self.machines
                            .get_mut(id)
                            .ok_or_else(|| {
                                EngineError::not_found(format!("Machine not found: {id}"))
                            })?
                            .transitions_inhibited = value;
                    }
                    None => self
                        .machines
                        .values_mut()
                        .for_each(|m| m.transitions_inhibited = value),
                }
            }
        }
        self.control(name)
    }

    /// `DELETE /api/engine/config/:control`: restore the declared default.
    fn reset_control(&mut self, name: &str) -> Result<Value, EngineError> {
        self.control(name)?;
        let controls = &mut self.steps.controls;
        let defaults = step::StepControls::default();
        match name {
            "arbitrationRetention" => {
                controls.arbitration_retention = defaults.arbitration_retention;
                self.steps.retained.clear();
            }
            "arbitrationWindow" => {
                controls.arbitration_window = defaults.arbitration_window;
                let latest = self.steps.completed();
                self.steps.prune_arbitration(latest);
            }
            "clone.maxActive" => self.clone_max_active = clones::MAX_ACTIVE_DEFAULT,
            "historyLimit" => {
                controls.history_limit = defaults.history_limit;
                self.steps.trim_history();
            }
            "includeActiveRegions" => {
                controls.include_active_regions = defaults.include_active_regions;
            }
            "includeMachineResults" => {
                controls.include_machine_results = defaults.include_machine_results;
            }
            "includePerceptualSpace" => {
                controls.include_perceptual_space = defaults.include_perceptual_space;
            }
            "machineJsonSummary" => self.machine_json_summary = false,
            "phaseDetail" => controls.phase_detail = defaults.phase_detail,
            "klineCapture" => self.klines.controls.capture = false,
            "klineFeedbackHops" => {
                self.klines.controls.feedback_hops = kline::FEEDBACK_HOPS_DEFAULT
            }
            "klineMaxSpan" => self.klines.controls.max_span = kline::MAX_SPAN_DEFAULT,
            "klineFlowCapture" => self.klines.controls.flow_capture = false,
            "klineQuietSteps" => self.klines.controls.quiet_steps = kline::QUIET_STEPS_DEFAULT,
            "klineStoreMaxBytes" => {
                self.klines.controls.store_max_bytes = kline::STORE_MAX_BYTES_DEFAULT;
                self.klines.refresh_budget();
            }
            _ => self
                .machines
                .values_mut()
                .for_each(|m| m.transitions_inhibited = false),
        }
        self.control(name)
    }

    /// `GET /api/metrics`: the CES coverage exposition the three engines share
    /// (names, HELP and TYPE text, label order and series order as C++'s
    /// `CesCoverageRegistry::to_prometheus_text`), then the runtime gauges.
    ///
    /// The step phases are present only while `phaseDetail` is on: absent
    /// rather than zero, since zero would claim a measurement.
    /// `re_step_phase_detail` is always present.
    fn metrics_text(&self) -> String {
        use std::fmt::Write;
        let esc = |v: &str| {
            v.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        };
        let labels = |pairs: &[(&str, &str)]| {
            let mut out = String::from("{runtime=\"rust\"");
            for (k, v) in pairs {
                let _ = write!(out, ",{k}=\"{}\"", esc(v));
            }
            out.push('}');
            out
        };
        let base = "{runtime=\"rust\"}";
        let mut out = String::new();
        let total_sequences: usize = self.machines.values().map(|m| m.sequences.len()).sum();
        let total_events: usize = self
            .machines
            .values()
            .flat_map(|m| m.sequences.values())
            .map(|s| s.events.len())
            .sum();
        let gauge = |out: &mut String, name: &str, help: &str, value: String| {
            let _ = write!(
                out,
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name}{base} {value}\n"
            );
        };
        gauge(
            &mut out,
            "ces_machines_total",
            "Number of machines loaded into the reality engine.",
            self.machines.len().to_string(),
        );
        gauge(
            &mut out,
            "ces_sequences_total",
            "Number of sequences across all registered machines.",
            total_sequences.to_string(),
        );
        gauge(
            &mut out,
            "ces_vectors_total",
            "Number of event vectors across all registered machines.",
            total_events.to_string(),
        );

        let c = &self.coverage;
        out.push_str("# HELP ces_vector_matched_total Number of times a vector matched its input during a transition phase.\n# TYPE ces_vector_matched_total counter\n");
        for ((id, name, seq, ev), n) in &c.matched {
            let _ = writeln!(
                out,
                "ces_vector_matched_total{} {n}",
                labels(&[
                    ("machine", name),
                    ("machine_id", id),
                    ("sequence", seq),
                    ("vector", ev)
                ])
            );
        }
        out.push_str("# HELP ces_vector_activated_total Number of times a vector was activated as a successor in a transition.\n# TYPE ces_vector_activated_total counter\n");
        for ((id, name, seq, ev), n) in &c.activated {
            let _ = writeln!(
                out,
                "ces_vector_activated_total{} {n}",
                labels(&[
                    ("machine", name),
                    ("machine_id", id),
                    ("sequence", seq),
                    ("vector", ev)
                ])
            );
        }
        out.push_str("# HELP ces_sequence_outputs_total Number of asserted outputs emitted by a sequence.\n# TYPE ces_sequence_outputs_total counter\n");
        for ((id, name, seq), n) in &c.outputs {
            let _ = writeln!(
                out,
                "ces_sequence_outputs_total{} {n}",
                labels(&[("machine", name), ("machine_id", id), ("sequence", seq)])
            );
        }
        out.push_str("# HELP ces_machine_steps_total Number of process_input calls observed for this machine.\n# TYPE ces_machine_steps_total counter\n");
        for ((id, name), n) in &c.steps {
            let _ = writeln!(
                out,
                "ces_machine_steps_total{} {n}",
                labels(&[("machine", name), ("machine_id", id)])
            );
        }
        out.push_str("# HELP ces_paging_decisions_total Number of governance-resolved paging decisions issued by the engine.\n# TYPE ces_paging_decisions_total counter\n");
        for ((team, status, rag, id), n) in &c.paging {
            let name = self.machines.get(id).map_or("", |m| m.name.as_str());
            let _ = writeln!(
                out,
                "ces_paging_decisions_total{} {n}",
                labels(&[
                    ("owner_team", team),
                    ("process_status", status),
                    ("rag_status_code", rag),
                    ("machine_id", id),
                    ("machine", name)
                ])
            );
        }
        out.push_str("# HELP ces_deprecated_fires_total Number of times a deprecated sequence emitted output.\n# TYPE ces_deprecated_fires_total counter\n");
        for ((id, name, seq, replaced_by), n) in &c.deprecated {
            let _ = writeln!(
                out,
                "ces_deprecated_fires_total{} {n}",
                labels(&[
                    ("machine", name),
                    ("machine_id", id),
                    ("sequence", seq),
                    ("replaced_by", replaced_by)
                ])
            );
        }
        // Zero baselines, so a dashboard can plot every machine before it fires.
        for m in self.machines.values() {
            let l = labels(&[("machine", &m.name), ("machine_id", &m.id)]);
            let _ = writeln!(out, "ces_vector_matched_total{l} 0");
            let _ = writeln!(out, "ces_vector_activated_total{l} 0");
            let _ = writeln!(out, "ces_sequence_outputs_total{l} 0");
            let _ = writeln!(out, "ces_deprecated_fires_total{l} 0");
            if !c.steps.keys().any(|(id, _)| id == &m.id) {
                let _ = writeln!(out, "ces_machine_steps_total{l} 0");
            }
        }

        let per_machine = |out: &mut String,
                           name: &str,
                           help: &str,
                           kind: &str,
                           value: &dyn Fn(&Machine) -> usize| {
            let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
            for m in self.machines.values() {
                let _ = writeln!(
                    out,
                    "{name}{} {}",
                    labels(&[("machine", &m.name), ("machine_id", &m.id)]),
                    value(m)
                );
            }
        };
        per_machine(
            &mut out,
            "ces_unfired_sequences",
            "Number of sequences in this machine that have never emitted output.",
            "gauge",
            &|m| {
                m.sequences
                    .keys()
                    .filter(|s| {
                        !c.outputs
                            .contains_key(&(m.id.clone(), m.name.clone(), (*s).clone()))
                    })
                    .count()
            },
        );
        per_machine(
            &mut out,
            "ces_unfired_vectors",
            "Number of vectors in this machine that have never matched or activated.",
            "gauge",
            &|m| {
                m.sequences
                    .values()
                    .flat_map(|s| s.events.keys().map(move |e| (s.id.clone(), e.clone())))
                    .filter(|(s, e)| {
                        let key = (m.id.clone(), m.name.clone(), s.clone(), e.clone());
                        !c.matched.contains_key(&key) && !c.activated.contains_key(&key)
                    })
                    .count()
            },
        );
        per_machine(
            &mut out,
            "ces_machine_sequence_count",
            "Total sequences declared by this machine.",
            "gauge",
            &|m| m.sequences.len(),
        );
        per_machine(
            &mut out,
            "ces_machine_vector_count",
            "Total vectors declared by this machine.",
            "gauge",
            &|m| m.sequences.values().map(|s| s.events.len()).sum(),
        );
        let uptime = now_ms().saturating_sub(c.started_at_ms) as f64 / 1000.0;
        gauge(
            &mut out,
            "ces_registry_uptime_seconds",
            "Seconds since the coverage registry was instantiated.",
            uptime.to_string(),
        );

        gauge(
            &mut out,
            "re_runtime_dimension",
            "Current dimension of the shared perceptual space.",
            self.dimension.to_string(),
        );
        gauge(
            &mut out,
            "re_runtime_required_dimension",
            "Max(offset+length) across all registered machine mappings.",
            self.required_dimension().to_string(),
        );
        gauge(
            &mut out,
            "re_runtime_mapping_version",
            "Monotonic version bumped on every add/remove_machine.",
            self.mapping_version.to_string(),
        );
        let controls = &self.steps.controls;
        if controls.phase_detail {
            out.push_str("# HELP re_step_phase_seconds_total Cumulative wall clock per phase of a step.\n# TYPE re_step_phase_seconds_total counter\n");
            for (phase, spent) in step::STEP_PHASES.iter().zip(controls.phase_time) {
                let _ = writeln!(
                    out,
                    "re_step_phase_seconds_total{} {:.9}",
                    labels(&[("phase", phase)]),
                    spent.as_secs_f64()
                );
            }
            out.push_str("# HELP re_step_phase_detail_steps_total Steps the universal step phases were measured over.\n# TYPE re_step_phase_detail_steps_total counter\n");
            let _ = writeln!(
                out,
                "re_step_phase_detail_steps_total{base} {}",
                controls.measured_steps
            );
        }
        gauge(
            &mut out,
            "re_step_phase_detail",
            "Whether step phase timing (phaseDetail) is on.",
            u8::from(controls.phase_detail).to_string(),
        );
        out
    }

    fn stats(&self) -> Value {
        json!({
            "machineCount": self.machines.len(),
            "step": self.step,
            "dimension": self.dimension,
        })
    }

    fn history(&self) -> Value {
        json!({ "history": self.history })
    }

    /// SURFACE_SPEC.md, "The instance clock": `{instance, lamport, commit,
    /// step}` for the newest committed step, plus `headers`, the inbound
    /// `RE-Clock` headers since boot. Only the step path (`POST /api/perceive`)
    /// commits a step, as in C++ (`onStepCommitted`); the process routes do not.
    fn clock(&self) -> Value {
        let mut out = self.clock_json(self.last_commit, self.steps.completed());
        let (received, missing, rejected) = self.clock.header_counts();
        out["headers"] = json!({ "received": received, "missing": missing, "rejected": rejected });
        out
    }

    /// `{instance, lamport, commit, step}`: a committed step's clock.
    pub(crate) fn clock_json(
        &self,
        (lamport, commit): (u64, u64),
        step: impl serde::Serialize,
    ) -> Value {
        json!({
            "instance": self.clock.instance(),
            "lamport": lamport,
            "commit": commit,
            "step": step,
        })
    }

    fn record_history(&mut self, result: Value) {
        const HISTORY_LIMIT: usize = 256;
        if self.history.len() == HISTORY_LIMIT {
            self.history.pop_front();
        }
        self.history.push_back(result);
    }

    pub fn process_machine(&mut self, id: &str, input: &[f64]) -> Result<Value, EngineError> {
        let machine = self
            .machines
            .get_mut(id)
            .ok_or_else(|| EngineError::not_found(format!("machine {id} not found")))?;
        if machine.input_length != 0 && input.len() != machine.input_length {
            return Err(EngineError::bad_request(format!(
                "input vector length {} does not match machine input length {}",
                input.len(),
                machine.input_length
            )));
        }
        self.step += 1;
        let mut result = machine.present(input, &mut self.coverage);
        self.record_history(result.clone());
        // The transition response carries no machineId, as C++ and LSP answer
        // the single-machine routes: the caller named the machine.
        if let Some(object) = result.as_object_mut() {
            object.remove("machineId");
        }
        Ok(result)
    }

    pub fn process_all(&mut self, input: &[f64]) -> Value {
        self.step += 1;
        let timestamp = now_ms();
        let universal = self.dimension > 0 && input.len() == self.dimension;
        let coverage = &mut self.coverage;
        let outputs: Vec<Value> = self
            .machines
            .values_mut()
            .filter_map(|machine| {
                let machine_input = if universal {
                    let start = machine.input_offset;
                    let end = start.saturating_add(machine.input_length);
                    input.get(start..end)?
                } else {
                    input
                };
                if machine.input_length != 0 && machine_input.len() != machine.input_length {
                    return None;
                }
                // SURFACE_SPEC.md, "POST /api/engine/process": outputs =
                // [{ **r.machineOutput, "mergedOutput": r.mergedOutput } for r in results if r.machineOutput].
                // One arbitrated output per machine that fired, carrying both
                // `assertedOutputs` (every firing member) and `mergedOutput`
                // (RealityEngine_Machines#164 Reading 2).
                let mut result = machine.present(machine_input, coverage);
                let mut output = result.get_mut("machineOutput")?.take();
                if output.is_null() {
                    return None;
                }
                let merged = result
                    .get_mut("mergedOutput")
                    .map(Value::take)
                    .unwrap_or(Value::Null);
                if let Some(obj) = output.as_object_mut() {
                    obj.insert("mergedOutput".to_string(), merged);
                }
                Some(output)
            })
            .collect();
        let result = json!({
            "inputEvent": input,
            "timestamp": timestamp,
            "outputs": outputs,
        });
        self.record_history(result.clone());
        result
    }

    pub fn reset(&mut self, clear_audit: bool) {
        // A reset releases every prepared re-deployment (#972).
        self.prepared.clear();
        self.reset_space();
        self.step = 0;
        if clear_audit {
            self.history.clear();
            self.semantic_audit.clear();
        }
    }

    /// Every machine back to its initial Reality Events, and the step state
    /// to its start (C++ `PerceptualSpaceRuntime::reset`).
    fn reset_space(&mut self) {
        // Every open K-line closes `interrupted` ("reset").
        if self.klines.controls.capture
            && let Err(error) = self.klines.on_reset()
        {
            kline_failed(&mut self.klines, &error);
        }
        for machine in self.machines.values_mut() {
            machine.reset();
        }
        self.steps.reset();
        self.retention.on_reset();
    }

    fn health(&self) -> Value {
        let mut out = json!({
            "status": "healthy",
            "timestamp": now_ms(),
            "version": VERSION,
        });
        // The K-line store's budget warnings, when there are any: an
        // unexported population is kept, never dropped, and the store still
        // writes, so status stays (SURFACE_SPEC "The K-line store").
        let warnings = self.klines.health_warnings();
        if !warnings.is_empty() {
            out["warnings"] = json!(warnings);
        }
        out
    }

    /// The fingerprint and longest path of the resident corpus, recomputed
    /// when machines are added or removed.
    fn refresh_corpus_facts(&mut self) {
        if self.fingerprint_version == Some(self.mapping_version) {
            return;
        }
        fn walk(
            events: &BTreeMap<String, Event>,
            id: &str,
            seen: &mut std::collections::BTreeSet<String>,
        ) -> i64 {
            let Some(event) = events.get(id) else {
                return 0;
            };
            seen.insert(id.to_owned());
            let best = event
                .next_ids
                .iter()
                .filter(|n| !seen.contains(*n))
                .cloned()
                .collect::<Vec<_>>()
                .iter()
                .map(|n| walk(events, n, seen))
                .max()
                .unwrap_or(0);
            seen.remove(id);
            best + 1
        }
        let mut declared = Vec::new();
        let mut longest = 1;
        for m in self.machines.values() {
            let body = if m.declared.is_object() {
                m.declared.clone()
            } else {
                json!({ "name": m.name })
            };
            declared.push((m.name.clone(), body));
            for sequence in m.sequences.values() {
                for (id, event) in &sequence.events {
                    if event.initial {
                        longest = longest.max(walk(&sequence.events, id, &mut Default::default()));
                    }
                }
            }
        }
        self.corpus_fingerprint = kline::corpus_fingerprint(&declared);
        self.klines.set_longest_path(longest);
        self.fingerprint_version = Some(self.mapping_version);
    }

    /// K-lines that closed at this step are stored before its completion is
    /// published (#603): where arbitration retention commits.
    pub(crate) fn capture_klines(
        &mut self,
        step: i64,
        commit: u64,
        results: &serde_json::Map<String, Value>,
        isre: &step::TrajectoryEntry,
        osre: &step::TrajectoryEntry,
        ops: Vec<kline::Op>,
    ) {
        // The step reports its corpus whatever capture says (#972), and the
        // re-deployments swapped in before it.
        self.refresh_corpus_facts();
        let mut swaps = std::mem::take(&mut self.pending_redeployed);
        swaps.sort_by(|a, b| a["machine"].as_str().cmp(&b["machine"].as_str()));
        self.redeployed_at = (step, swaps);
        if !self.klines.controls.capture {
            return;
        }
        let view = kline::StepView {
            step,
            commit,
            machines: &self.machines,
            results,
            isre,
            osre,
            ops,
            held: self.held_snapshot(),
            fingerprint: self.corpus_fingerprint.clone(),
        };
        if let Err(error) = self.klines.on_step(&view) {
            kline_failed(&mut self.klines, &error);
        }
    }
}

impl Engine {
    /// What a step reports beside its clock (SURFACE_SPEC 1.3.0,
    /// RealityEngine_CI#972): the corpus it ran under, its K-line delta (null
    /// with capture off), what was re-deployed before it, and on each merge
    /// entry the K-lines that asserted it.
    pub(crate) fn apply_step_facts(&self, out: &mut Value, step: i64) {
        let capture = self.klines.controls.capture;
        let delta = (capture && self.klines.delta.step == step).then_some(&self.klines.delta);
        out["corpus"] = json!({ "algorithm": "sha256/resident-declared-v1", "fingerprint": self.corpus_fingerprint });
        out["klines"] = if capture {
            json!({
                "opened": delta.map_or(Vec::new(), |d| d.opened.clone()),
                "closed": delta.map_or(Vec::new(), |d| d.closed.clone()),
                "sustainEnded": delta.map_or(Vec::new(), |d| d.sustain_ended.clone()),
            })
        } else {
            Value::Null
        };
        out["redeployed"] = json!(if self.redeployed_at.0 == step {
            self.redeployed_at.1.clone()
        } else {
            Vec::new()
        });
        if let Some(batch) = out["mergeBatch"].as_array_mut() {
            for op in batch {
                let machine = op["machineName"].as_str().unwrap_or("").to_owned();
                let mut ids: Vec<String> = op["sequenceIds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str())
                    .filter_map(|s| {
                        delta
                            .and_then(|d| d.asserted.get(&(machine.clone(), s.to_owned())).cloned())
                    })
                    .collect();
                ids.sort();
                ids.dedup();
                op["klines"] = json!(ids);
            }
        }
    }
}

type SharedEngine = Arc<RwLock<Engine>>;

fn error_response(error: EngineError) -> (StatusCode, Json<Value>) {
    if error.is_interning_refusal()
        && let Ok(body) = serde_json::from_str::<Value>(&error.message)
    {
        return (error.status, Json(body));
    }
    (error.status, Json(json!({ "error": error.message })))
}

/// The event ids that break CES disjointness, sorted and unique: a repeated
/// role in a sequence, or a nextEventIds entry naming an event outside it.
fn ces_disjoint_violations(sequences: &[Value]) -> Vec<String> {
    let mut bad: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for seq in sequences {
        let events = seq["events"].as_array().cloned().unwrap_or_default();
        let mut own: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for e in &events {
            let id = e["id"].as_str().unwrap_or_default().to_owned();
            if !own.insert(id.clone()) {
                bad.insert(id);
            }
        }
        for e in &events {
            for n in e["nextEventIds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !own.contains(n) {
                    bad.insert(n.to_owned());
                }
            }
        }
    }
    bad.into_iter().collect()
}

fn json_rejection(error: JsonRejection) -> (StatusCode, Json<Value>) {
    error_response(EngineError::bad_request(error.to_string()))
}

fn lock_error() -> EngineError {
    EngineError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: "engine state is unavailable".to_owned(),
    }
}

async fn root(State(engine): State<SharedEngine>) -> Json<Value> {
    let health = engine
        .read()
        .map(|state| state.health())
        .unwrap_or_else(|_| json!({ "status": "unavailable", "version": VERSION }));
    Json(json!({ "name": "Reality Engine", "version": VERSION, "health": health }))
}

async fn health(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.health()))
}

async fn config(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    // SURFACE_SPEC.md, "GET /api/config": exactly these four keys.
    // `eventDimension` is the width actually held. The Qdrant keys name the
    // store this engine will use (owner decision, RealityEngine_Rust#6).
    Ok(Json(json!({
        "eventDimension": state.dimension,
        "matchThreshold": state.threshold,
        "qdrantUrl": state.qdrant_url,
        "collectionName": state.collection_name,
    })))
}

async fn put_dimension(
    State(engine): State<SharedEngine>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let requested = query
        .get("dimension")
        .filter(|raw| !raw.is_empty())
        .ok_or_else(|| {
            error_response(EngineError::bad_request(
                "dimension query parameter is required",
            ))
        })?
        .parse::<usize>()
        .map_err(|_| error_response(EngineError::bad_request("dimension must be an integer")))?;
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state.widen_to(requested).map(Json).map_err(error_response)
}

/// SURFACE_SPEC.md, "PUT /api/config/threshold" (owner ruling on
/// RealityEngine_CI#674): a finite number is stored and reported by
/// `GET /api/config`; an absent parameter changes nothing; anything else is a
/// 400. No engine uses the value when matching; it is held to become a learning
/// knob (RealityEngine_CI#675).
async fn put_threshold(
    State(engine): State<SharedEngine>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let requested = match query.get("threshold").filter(|raw| !raw.is_empty()) {
        Some(raw) => Some(
            raw.parse::<f64>()
                .ok()
                .filter(|t| t.is_finite())
                .ok_or_else(|| {
                    error_response(EngineError::bad_request("threshold must be a number"))
                })?,
        ),
        None => None,
    };
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    if let Some(threshold) = requested {
        state.threshold = threshold;
    }
    Ok(Json(
        json!({ "success": true, "threshold": state.threshold }),
    ))
}

async fn engine_config(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(json!({ "controls": state.controls() })))
}

/// A store that cannot be written stops capture rather than the engine, and
/// says so; the steps themselves are unaffected.
fn kline_failed(tracker: &mut kline::Tracker, error: &str) {
    eprintln!("reality-engine: K-line capture stopped: {error}");
    tracker.controls.capture = false;
}

/// The tracker and store for this instance: `<INSTANCE_KLINE_DIR>/<uuid>/`,
/// else the clock directory's sibling `klines/`. A minted UUID keeps its
/// K-lines in memory. `RE_KLINE_CAPTURE=1` turns capture on at boot.
fn kline_tracker(clock: &Arc<InstanceClock>) -> Result<kline::Tracker, EngineError> {
    let uuid = std::env::var("INSTANCE_UUID")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let dir = (!uuid.is_empty() && uuid == clock.instance()).then(|| {
        let set = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let parent = set("INSTANCE_KLINE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                let clock_dir = set("INSTANCE_CLOCK_DIR")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| {
                        std::path::PathBuf::from(set("HOME").unwrap_or_else(|| ".".to_owned()))
                            .join(".reality-engine")
                            .join("clock")
                    });
                clock_dir
                    .parent()
                    .map(FsPath::to_path_buf)
                    .unwrap_or_default()
                    .join("klines")
            });
        parent.join(&uuid)
    });
    let store = kline::Store::open(dir.clone()).map_err(EngineError::internal)?;
    let mut tracker = kline::Tracker::new(Arc::clone(clock), store);
    if matches!(
        std::env::var("RE_KLINE_CAPTURE").as_deref(),
        Ok("1" | "true")
    ) {
        eprintln!(
            "reality-engine: K-line capture on, store {}",
            dir.as_ref()
                .map_or("in memory".to_owned(), |d| d.display().to_string())
        );
        tracker.start_capture().map_err(EngineError::internal)?;
    }
    // Boot reads no segment (SURFACE_SPEC "The K-line store", RealityEngine_CI#1160):
    // the store is read on its first use, as on C++, so the budget is not
    // refreshed here.
    Ok(tracker)
}

/// `GET /api/klines?outcome=&machine=&sequence=&since=&limit=`.
/// Reads the K-line store before a K-line route reads it (RealityEngine_CI#1160).
/// The first route to arrive takes the write lock to load; every later one
/// sees it loaded under the read lock and goes straight on.
fn load_klines(engine: &SharedEngine) -> Result<(), (StatusCode, Json<Value>)> {
    if engine
        .read()
        .map_err(|_| error_response(lock_error()))?
        .klines
        .store_loaded()
    {
        return Ok(());
    }
    engine
        .write()
        .map_err(|_| error_response(lock_error()))?
        .klines
        .ensure_loaded()
        .map_err(|e| error_response(EngineError::internal(e)))
}

async fn klines_list(
    State(engine): State<SharedEngine>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let get = |key: &str| query.get(key).map(String::as_str).filter(|v| !v.is_empty());
    let number = |key: &str, default: u64| match get(key) {
        None => Some(default),
        Some(v) => v.parse::<u64>().ok(),
    };
    let (Some(since), Some(limit)) = (number("since", 0), number("limit", 100)) else {
        return Err(error_response(EngineError::bad_request(
            "since and limit are non-negative integers",
        )));
    };
    load_klines(&engine)?;
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    let filter = kline::ListFilter {
        outcome: get("outcome"),
        machine: get("machine"),
        sequence: get("sequence"),
        kind: get("kind"),
        open_reason: get("openReason"),
    };
    Ok(Json(state.klines.list_filtered(
        &filter,
        since,
        limit.min(usize::MAX as u64) as usize,
    )))
}

async fn klines_open(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    load_klines(&engine)?;
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.klines.open_json()))
}

async fn klines_stats(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    load_klines(&engine)?;
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.klines.stats()))
}

async fn kline_get(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    load_klines(&engine)?;
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    state
        .klines
        .get(&id)
        .map(Json)
        .ok_or_else(|| error_response(EngineError::not_found(format!("no K-line {id}"))))
}

/// `POST /api/klines/export {outcome, since, machines}`: a `re-kline-bundle/1`.
async fn klines_export(State(engine): State<SharedEngine>, body: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let set = |key: &str| -> std::collections::BTreeSet<String> {
        body[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let since = body["since"].as_f64().map_or(0, |n| n.max(0.0) as u64);
    let Ok(mut state) = engine.write() else {
        return error_response(lock_error()).into_response();
    };
    match state
        .klines
        .export_bundle(&set("outcome"), since, &set("machines"))
    {
        Ok(bundle) => (
            [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
            bundle,
        )
            .into_response(),
        Err(error) => error_response(EngineError::internal(error)).into_response(),
    }
}

async fn engine_control(
    State(engine): State<SharedEngine>,
    Path(name): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    state.control(&name).map(Json).map_err(error_response)
}

async fn put_engine_control(
    State(engine): State<SharedEngine>,
    Path(name): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(body) = body.map_err(json_rejection)?;
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state
        .set_control(&name, &body)
        .map(Json)
        .map_err(error_response)
}

async fn delete_engine_control(
    State(engine): State<SharedEngine>,
    Path(name): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state.reset_control(&name).map(Json).map_err(error_response)
}

async fn metrics(
    State(engine): State<SharedEngine>,
) -> Result<([(axum::http::HeaderName, &'static str); 1], String), (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics_text(),
    ))
}

async fn engine_stats(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.stats()))
}

async fn engine_clock(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.clock()))
}

async fn engine_history(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(state.history()))
}

async fn list_machines(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    Ok(Json(json!({ "machines": state.list_machines() })))
}

async fn machine_catalog(
    State(engine): State<SharedEngine>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    let machines = state.machine_catalog().map_err(error_response)?;
    Ok(Json(json!({ "machines": machines })))
}

async fn load_machine_by_name(
    State(engine): State<SharedEngine>,
    Path(name): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state
        .load_by_name(&name)
        .map(|machine| {
            Json(json!({
                "success": true,
                "machine": machine,
                "message": "Machine loaded successfully",
            }))
        })
        .map_err(error_response)
}

async fn add_machine(
    State(engine): State<SharedEngine>,
    input: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(input) = input.map_err(json_rejection)?;
    let declared = if input["machine"].is_object() {
        &input["machine"]
    } else {
        &input
    };
    let requested_name = declared["name"].clone();
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    let summary = state.load_machine(input).map_err(error_response)?;
    // C++'s answer: the machine as ingested, in full (a versioned name, a
    // minted id), and whether its name was versioned on a clash.
    let id = summary["id"].as_str().unwrap_or_default();
    let machine = state
        .machines
        .get(id)
        .map_or(summary.clone(), |m| m.to_json(true));
    Ok(Json(json!({
        "success": true,
        "versioned": summary["name"] != requested_name,
        "machine": machine,
    })))
}

async fn get_machine(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let state = engine.read().map_err(|_| error_response(lock_error()))?;
    state
        .machine(&id)
        .map(Json)
        .ok_or_else(|| error_response(EngineError::not_found("Machine not found")))
}

async fn delete_machine(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    if state.clone_space.is_clone(&id) {
        return Err(clones::clone_refused());
    }
    if state.remove_machine(&id) {
        Ok(Json(json!({ "success": true, "id": id })))
    } else {
        Err(error_response(EngineError::not_found(format!(
            "machine {id} not found"
        ))))
    }
}

/// Reads the input under the one key the route takes, as C++, LSP and Scala
/// do: `inputEvent` on the single-machine transition routes, `vector` on
/// `POST /api/engine/process`.
fn input_from_body(body: &Value, key: &str) -> Result<Vec<f64>, EngineError> {
    let vector = body
        .get(key)
        .ok_or_else(|| EngineError::bad_request(format!("request must include {key}")))?;
    let values = vector
        .as_array()
        .ok_or_else(|| EngineError::bad_request(format!("{key} must be an array")))?;
    values
        .iter()
        .map(|value| {
            value.as_f64().ok_or_else(|| {
                EngineError::bad_request(format!("{key} values must be finite numbers"))
            })
        })
        .collect()
}

async fn process_machine(
    State(engine): State<SharedEngine>,
    Path(id): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(body) = body.map_err(json_rejection)?;
    let input = input_from_body(&body, "inputEvent").map_err(error_response)?;
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    // The transition result itself, at the top level, as all three engines answer.
    state
        .process_machine(&id, &input)
        .map(Json)
        .map_err(error_response)
}

/// The instance's ACS voter, or why it cannot vote.
type AcsVoter = Arc<Result<acs_vote::Voter, String>>;

async fn process_all(
    State(engine): State<SharedEngine>,
    axum::Extension(voter): axum::Extension<AcsVoter>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(body) = body.map_err(json_rejection)?;
    // A vote (SURFACE_SPEC 1.7.0, RealityEngine_CI#1175) commits nothing: it
    // never takes the engine lock.
    if let Some(vote) = body.get("acsVote") {
        let refuse =
            |status: StatusCode, message: String| (status, Json(json!({ "error": message })));
        for key in ["vector", "sparseVector", "domainVectors"] {
            if body.get(key).is_some() {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    format!("a vote (acsVote) carries no {key}"),
                ));
            }
        }
        let voter = voter.as_ref().as_ref().map_err(|why| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("this instance cannot vote: {why}"),
            )
        })?;
        let verdict = voter.vote(vote).map_err(|e| {
            refuse(
                StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
                e.message,
            )
        })?;
        return Ok(Json(json!({ "result": { "acsVerdict": verdict } })));
    }
    let input = input_from_body(&body, "vector").map_err(error_response)?;
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    Ok(Json(json!({ "result": state.process_all(&input) })))
}

async fn reset(
    State(engine): State<SharedEngine>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let body: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).map_err(|error| {
            error_response(EngineError::bad_request(format!(
                "invalid JSON body: {error}"
            )))
        })?
    };
    let clear_audit = query
        .get("clearAudit")
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
        || body
            .get("clearAudit")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let mut state = engine.write().map_err(|_| error_response(lock_error()))?;
    state.reset(clear_audit);
    Ok(Json(json!({
        "success": true,
        "message": "engine reset",
        "auditCleared": clear_audit,
    })))
}

pub fn app(engine: Engine) -> Router {
    // The ACS vote's policy and key, read once at boot (SURFACE_SPEC 1.7.0,
    // RealityEngine_CI#1175); an instance without them answers a vote 503.
    let voter = acs_vote::voter_from_env(engine.clock.instance());
    app_with_voter(engine, voter)
}

fn app_with_voter(engine: Engine, voter: Result<acs_vote::Voter, String>) -> Router {
    let voter: AcsVoter = Arc::new(voter);
    let clock = Arc::clone(&engine.clock);
    let state = Arc::new(RwLock::new(engine));
    Router::new()
        .route("/", get(root))
        .route("/api", get(root))
        .route("/api/health", get(health))
        .route("/api/config", get(config))
        .route("/api/config/dimension", put(put_dimension))
        .route("/api/config/threshold", put(put_threshold))
        .route("/api/machines", get(list_machines).post(add_machine))
        .route("/api/machines/json/list", get(machine_catalog))
        .route("/api/machines/cloneable", get(clones::cloneable))
        .route(
            "/api/engine/clone/machine/{machine_id}",
            post(clones::clone_machine),
        )
        .route(
            "/api/engine/recycle/machine/{clone_id}",
            post(clones::recycle),
        )
        .route("/api/engine/clones", get(clones::clones))
        .route("/api/machines/json/{name}", get(load_machine_by_name))
        .route(
            "/api/machines/{id}",
            get(get_machine)
                .put(machine_routes::replace)
                .patch(machine_routes::patch)
                .delete(delete_machine),
        )
        .route("/api/machines/{id}/prepare", post(machine_routes::prepare))
        .route("/api/machines/{id}/prepared", get(machine_routes::prepared))
        .route("/api/machines/{id}/swap", post(machine_routes::swap))
        .route("/api/machines/{id}/process", post(process_machine))
        .route("/api/machines/{id}/export", get(machine_view::export))
        .route(
            "/api/machines/{id}/process-universal",
            post(machine_routes::process_universal),
        )
        .route(
            "/api/machines/process-universal/all",
            post(machine_routes::process_universal_all),
        )
        .route("/api/machines/{id}/whatif", post(machine_routes::whatif))
        .route(
            "/api/machines/{id}/whatif-universal",
            post(machine_routes::whatif_universal),
        )
        .route("/api/machines/json/import", post(machine_routes::import))
        .route(
            "/api/machines/{id}/checkpoints",
            get(machine_routes::checkpoints).post(machine_routes::checkpoint),
        )
        .route(
            "/api/machines/{machine}/checkpoints/{checkpoint}/restore",
            post(machine_routes::restore),
        )
        .route(
            "/api/machines/{machine}/checkpoints/{checkpoint}",
            delete(machine_routes::delete_checkpoint),
        )
        .route("/api/machine-graph", get(machine_view::machine_graph))
        .route("/api/vectors", post(sequences::store_vector))
        .route("/api/vectors/search", post(sequences::search_vectors))
        .route(
            "/api/vectors/{id}",
            get(sequences::vector).delete(sequences::delete_vector),
        )
        .route(
            "/api/sequences",
            get(sequences::list).post(sequences::create),
        )
        .route("/api/sequences/persist", post(sequences::persist))
        .route(
            "/api/sequences/{id}",
            get(sequences::sequence).delete(sequences::delete_sequence),
        )
        .route("/api/sequences/{id}/reset", post(sequences::reset_sequence))
        .route("/api/sequences/{id}/vectors", post(sequences::add_event))
        .route("/api/buses/semantic", get(machine_view::semantic_buses))
        .route("/api/buses/semantic/{id}", get(machine_view::semantic_bus))
        .route("/api/engine/process", post(process_all))
        .route("/api/engine/stats", get(engine_stats))
        .route("/api/engine/config", get(engine_config))
        .route(
            "/api/engine/config/{control}",
            get(engine_control)
                .put(put_engine_control)
                .delete(delete_engine_control),
        )
        .route("/api/metrics", get(metrics))
        .route("/api/engine/history", get(engine_history))
        .route("/api/engine/clock", get(engine_clock))
        .route("/api/arbitration", get(arbitration::arbitration))
        .route("/api/runtime/snapshot", post(snapshot::capture))
        .route("/api/runtime/snapshots", get(snapshot::list))
        .route("/api/runtime/snapshots/nearest", post(snapshot::nearest))
        .route(
            "/api/runtime/snapshot/{id}",
            get(snapshot::get).delete(snapshot::delete),
        )
        .route("/api/runtime/restore", post(snapshot::restore))
        .route("/api/klines", get(klines_list))
        .route("/api/klines/open", get(klines_open))
        .route("/api/klines/stats", get(klines_stats))
        .route("/api/klines/export", post(klines_export))
        .route("/api/klines/{id}", get(kline_get))
        .route("/api/perceive", post(step::perceive))
        .route("/api/engine/isre-history", get(step::isre_history))
        .route("/api/engine/osre-history", get(step::osre_history))
        .route("/api/engine/steps/{n}/pair", get(step::step_pair))
        .route("/api/engine/stream", get(simulation::stream))
        .route("/api/engine/active", get(simulation::active))
        .route(
            "/api/perceptual-simulation/configure/chunk",
            post(simulation::configure_chunk),
        )
        .route(
            "/api/perceptual-simulation/configure/commit",
            post(simulation::configure_commit),
        )
        .route("/api/perceptual-simulation/start", post(simulation::start))
        .route("/api/perceptual-simulation/stop", post(simulation::stop))
        .route("/api/perceptual-simulation/step", post(simulation::step))
        .route("/api/perceptual-simulation/reset", post(simulation::reset))
        .route("/api/perceptual-simulation/state", get(simulation::state))
        .route(
            "/api/perceptual-simulation/history",
            get(simulation::history),
        )
        .route("/api/engine/reset", post(reset))
        .route(
            "/api/engine/failsafe",
            get(failsafe::get_failsafe).put(failsafe::put_failsafe),
        )
        .route(
            "/api/engine/failsafe/activate",
            post(failsafe::activate_failsafe),
        )
        .route(
            "/api/engine/failsafe/release",
            post(failsafe::release_failsafe),
        )
        .route("/api/audit/semantics", get(semantic_audit::audit_semantics))
        .route("/api/runtime/metrics", get(runtime::metrics))
        .route("/api/runtime/vector-space", get(runtime::vector_space))
        .route(
            "/api/runtime/storage-footprint",
            get(runtime::storage_footprint),
        )
        .route(
            "/api/runtime/options",
            get(runtime::options).patch(runtime::patch_options),
        )
        .route("/api/sampler/start", post(auxiliary::sampler_start))
        .route("/api/sampler/stop", post(auxiliary::sampler_stop))
        .route("/api/sampler/sample", post(auxiliary::sampler_sample))
        .route("/api/sampler/stats", get(auxiliary::sampler_stats))
        .route("/api/perception/observe", post(auxiliary::observe))
        .route("/api/perception/diagnostic", post(auxiliary::diagnostic))
        .route("/api/governance/route", get(auxiliary::governance_route))
        .route("/api/demo/multi-step", get(auxiliary::demo_multi_step))
        .route("/api/demo/data-center", get(auxiliary::demo_data_center))
        .route("/api/demo/kleene-star", get(auxiliary::demo_kleene_star))
        .fallback(|method: Method, uri: Uri| async move {
            unsupported_or(Layer::Re, &method, &uri, StatusCode::NOT_FOUND)
        })
        .method_not_allowed_fallback(|method: Method, uri: Uri| async move {
            unsupported_or(Layer::Re, &method, &uri, StatusCode::METHOD_NOT_ALLOWED)
        })
        .layer(axum::middleware::map_response(ecmascript_numbers))
        .layer(axum::middleware::from_fn_with_state(
            clock,
            participant_clock::server,
        ))
        .layer(axum::Extension(voter))
        .with_state(state)
}

/// Every JSON body leaves with its numbers in ECMAScript `Number::toString`
/// form, which is `JSON.stringify`'s and what the three engines emit (C++
/// `reality::json::format_double`, RealityEngine_CI#91): `1`, not serde_json's
/// `1.0`; `0.0000015`, not `1.5e-6`; `1e+21`, not `1e21`. One rule for every
/// route, applied here rather than at each value (#33).
async fn ecmascript_numbers(response: Response) -> Response {
    let is_json = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !is_json {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "response body unreadable",
        )
            .into_response();
    };
    let rewritten = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| ecmascript_json(&value).ok())
        .unwrap_or_else(|| bytes.to_vec());
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(rewritten))
}

/// `value` serialized with ECMAScript number formatting.
pub fn ecmascript_json(value: &Value) -> serde_json::Result<Vec<u8>> {
    use serde::Serialize;
    let mut out = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out,
        EcmaFormatter,
    ))?;
    Ok(out)
}

struct EcmaFormatter;

impl serde_json::ser::Formatter for EcmaFormatter {
    fn write_f64<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        value: f64,
    ) -> std::io::Result<()> {
        writer.write_all(ecmascript_number(value).as_bytes())
    }

    fn write_f32<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        value: f32,
    ) -> std::io::Result<()> {
        writer.write_all(ecmascript_number(f64::from(value)).as_bytes())
    }
}

/// ECMA-262 `Number::toString` for a finite double (6.1.6.1.20): the shortest
/// round-trip digits `s` (k of them) with the decimal point at `n`; integer form
/// up to 1e21, plain decimals down to 1e-6, exponential outside. A non-finite
/// value is `null`, as `JSON.stringify` writes it.
pub fn ecmascript_number(value: f64) -> String {
    if !value.is_finite() {
        return "null".to_owned();
    }
    if value == 0.0 {
        return "0".to_owned(); // -0 too
    }
    // `{:e}` is Rust's shortest round-trip form: `1.5e-6`, `1e21`.
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').expect("{:e} has an exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i64;
    let n = exponent
        .parse::<i64>()
        .expect("{:e} exponent is an integer")
        + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let sign = if n - 1 < 0 { '-' } else { '+' };
        let e = (n - 1).abs();
        if k == 1 {
            format!("{digits}e{sign}{e}")
        } else {
            format!("{}.{}e{sign}{e}", &digits[..1], &digits[1..])
        }
    };
    if value < 0.0 {
        format!("-{body}")
    } else {
        body
    }
}

/// SURFACE_SPEC.md's route tables, vendored by `scripts/refresh-surface.sh` and
/// pinned to the spec's commit: the routes this engine is answerable for.
const SPEC_ROUTES: &str = include_str!("../conformance/surface/spec-routes.json");

/// The service a router answers for: the specification's layers it owns.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layer {
    /// The Reality Engine, phase 2 included.
    Re,
    /// The Perception Engine.
    Pe,
}

/// A layer's specified routes as `(method, path)`, the path in the spec's own
/// form (`:param` placeholders). The other service's are not this process's
/// to answer.
fn specified_routes(layer: Layer) -> &'static [(String, String)] {
    static RE: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
    static PE: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
    let (cell, layers): (_, &[&str]) = match layer {
        Layer::Re => (&RE, &["RE", "RE-phase2"]),
        Layer::Pe => (&PE, &["PE"]),
    };
    cell.get_or_init(|| {
        let spec: Value = serde_json::from_str(SPEC_ROUTES).expect("vendored spec-routes.json");
        spec["routes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|route| route["layer"].as_str().is_some_and(|l| layers.contains(&l)))
            .filter_map(|route| {
                Some((
                    route["method"].as_str()?.to_owned(),
                    route["path"].as_str()?.to_owned(),
                ))
            })
            .collect()
    })
}

/// The specified route a request this router does not serve was addressed to,
/// as `"<METHOD> <path>"`; the most literal one when several templates match.
/// `SSE` and `WS` routes are reached with `GET`.
fn specified_surface(layer: Layer, method: &Method, path: &str) -> Option<String> {
    let requested: Vec<&str> = path.split('/').collect();
    specified_routes(layer)
        .iter()
        .filter(|(spec_method, _)| {
            spec_method == method.as_str()
                || (method == Method::GET && matches!(spec_method.as_str(), "SSE" | "WS"))
        })
        .filter_map(|(spec_method, template)| {
            let segments: Vec<&str> = template.split('/').collect();
            let matches = segments.len() == requested.len()
                && segments
                    .iter()
                    .zip(&requested)
                    .all(|(t, r)| (t.starts_with(':') && !r.is_empty()) || t == r);
            let literal = segments.iter().filter(|t| !t.starts_with(':')).count();
            matches.then(|| (literal, format!("{spec_method} {template}")))
        })
        .max_by_key(|(literal, _)| *literal)
        .map(|(_, surface)| surface)
}

/// SURFACE_SPEC.md, "An unimplemented route answers `unsupported`": a specified
/// route this engine does not implement answers 501 with the participation
/// state, never silence. Anything else keeps the router's own `otherwise`.
pub(crate) fn unsupported_or(
    layer: Layer,
    method: &Method,
    uri: &Uri,
    otherwise: StatusCode,
) -> Response {
    match specified_surface(layer, method, uri.path()) {
        Some(surface) => (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({
                "error": format!("{surface} is not implemented by this runtime"),
                "participation": "unsupported",
                "surface": surface,
            })),
        )
            .into_response(),
        None => otherwise.into_response(),
    }
}

pub fn engine_from_environment() -> Result<Engine, EngineError> {
    let dimension = std::env::var("VECTOR_DIMENSION")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(7680);
    // Before the corpus loads, so an allocated instance that cannot keep its
    // clock, or whose UUID another live process holds, fails at once rather
    // than after the load (RealityEngine_CI#296).
    let clock = InstanceClock::boot().map_err(|message| EngineError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message,
    })?;
    eprintln!(
        "reality-engine: instance {}, lamport {}, commit {}",
        clock.instance(),
        clock.lamport(),
        clock.commit()
    );
    let mut engine = Engine::new(dimension);
    engine.last_commit = (clock.lamport(), clock.commit());
    engine.clock = Arc::new(clock);
    // K-lines (#603, #81): the store opens whatever capture says, so the
    // routes always answer from it.
    engine.klines = kline_tracker(&engine.clock)?;
    // RE_SNAPSHOT_STORE: memory (default), file:<dir>, off; never a boot failure.
    engine.snapshots = snapshot::Snapshots::from_environment();
    // SURFACE_SPEC.md, "POST /api/engine/clone/machine/:machineId": the id
    // this instance was launched as, the middle segment of a clone id.
    engine.engine_instance = std::env::var("INSTANCE_ID").unwrap_or_default();
    // SURFACE_SPEC.md, "GET /api/config": the Qdrant store's address and
    // collection, as C++, LSP and Scala report them.
    if let Ok(url) = std::env::var("QDRANT_URL") {
        engine.qdrant_url = url;
    }
    if let Ok(name) = std::env::var("COLLECTION_NAME") {
        engine.collection_name = name;
    }
    let machine_directory = std::env::var("MACHINES_DIR")
        .unwrap_or_else(|_| "../RealityEngine_Machines/machines".to_owned());
    let loaded = engine.load_directory(FsPath::new(&machine_directory))?;
    engine.arbitration = step::ArbitrationRegistry::load(FsPath::new(&machine_directory));
    // The corpus-load count is the check that catches a misread key
    // (SURFACE_SPEC.md, "Reality Event key names"); report it at every start.
    let events: usize = engine
        .machines
        .values()
        .flat_map(|machine| machine.sequences.values())
        .map(|sequence| sequence.events.len())
        .sum();
    eprintln!(
        "reality-engine: loaded {loaded} machines, {events} events from {machine_directory}; eventDimension {}",
        engine.dimension
    );
    Ok(engine)
}

pub async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::var("REALITY_ENGINE_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(5801);
    // Lane TLS (RealityEngine_CI#668, #72): RE_TLS_CERT set means TLS 1.3 with
    // a client certificate required at the handshake, and no plaintext
    // listener. A configuration that cannot be loaded stops the RE.
    let tls = match tls::Settings::serving()? {
        Some(settings) => Some(tls::server_config(&settings, true)?),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    match tls {
        Some(config) => {
            eprintln!("reality-engine: {}", tls::startup_line(port, false));
            tls::serve(listener, app(engine_from_environment()?), config, false).await?;
        }
        None => axum::serve(listener, app(engine_from_environment()?)).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    fn machine_definition() -> Value {
        json!({
            "version": "1.0.0",
            "machine": {
                "name": "two-step",
                "perceptualMapping": {
                    "input": { "offset": 0, "length": 1 },
                    "output": { "offset": 1, "length": 1 }
                },
                "sequences": [{
                    "id": "sequence",
                    "events": [
                        {
                            "id": "start",
                            "isInitial": true,
                            "elements": [{ "value": 1, "comparatorType": "equals" }],
                            "nextEventIds": ["finish"]
                        },
                        {
                            "id": "finish",
                            "elements": [{ "value": 0, "comparatorType": "equals" }],
                            "outputEvents": [{ "id": "out", "vector": [1] }]
                        }
                    ]
                }]
            }
        })
    }

    /// SEMANTIC_AUDIT_CONTRACT.md (#114): a step records one
    /// re:SequenceObservation per matched step; the completing one carries the
    /// determination; a reset keeps the trail unless `clearAudit` asks.
    #[tokio::test]
    async fn steps_leave_a_semantic_audit_trail_that_only_clear_audit_resets() {
        let mut definition = machine_definition();
        definition["machine"]["sequences"][0]["events"][1]["outputEvents"][0]["metadata"] =
            json!({ "action": "emergency-dispatch", "ragStatusCode": "RED" });
        let mut engine = Engine::new(8);
        engine.load_machine(definition).unwrap();
        let app = app(engine);

        let (status, empty) = send(&app, "GET", "/api/audit/semantics", None).await;
        assert_eq!(status, StatusCode::OK, "an empty trail is 200, never 404");
        assert_eq!(empty, json!({ "records": [], "count": 0 }));

        for value in [1.0, 0.0] {
            let mut vector = vec![0.0; 8];
            vector[0] = value;
            send(
                &app,
                "POST",
                "/api/perceive",
                Some(json!({ "vector": vector })),
            )
            .await;
        }
        let (_, trail) = send(&app, "GET", "/api/audit/semantics", None).await;
        let records = trail["records"].as_array().unwrap();
        assert_eq!(trail["count"], json!(records.len()));
        let last = records.last().unwrap();
        assert_eq!(last["type"], "re:SequenceObservation");
        assert_eq!(last["machineName"], "two-step");
        assert_eq!(last["sequenceId"], "sequence");
        assert_eq!(last["stepId"], "finish");
        assert_eq!(last["completed"], true);
        assert_eq!(last["actionCode"], "emergency-dispatch");
        assert_eq!(last["ragStatus"], "RED");
        assert_eq!(
            last["machineIri"],
            Value::Null,
            "no semantics manifest here"
        );
        let first = &records[0];
        assert_eq!(
            (first["stepId"].clone(), first["completed"].clone()),
            (json!("start"), json!(false))
        );
        assert_eq!(first["actionCode"], Value::Null);

        let (_, limited) = send(&app, "GET", "/api/audit/semantics?limit=1", None).await;
        assert_eq!(
            limited["records"],
            json!([last]),
            "the newest, oldest first"
        );

        let (_, kept) = send(&app, "POST", "/api/engine/reset", Some(json!({}))).await;
        assert_eq!(kept["auditCleared"], false);
        let (_, after) = send(&app, "GET", "/api/audit/semantics", None).await;
        assert_eq!(
            after["count"], trail["count"],
            "a plain reset keeps the trail"
        );

        let (_, cleared) = send(&app, "POST", "/api/engine/reset?clearAudit=true", None).await;
        assert_eq!(cleared["auditCleared"], true);
        let (_, after) = send(&app, "GET", "/api/audit/semantics", None).await;
        assert_eq!(after["count"], 0);
    }

    #[test]
    fn event_successors_activate_after_current_transition_and_emit_next_cycle() {
        let mut engine = Engine::new(8);
        let machine_id = engine.load_machine(machine_definition()).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let first = engine.process_machine(&machine_id, &[1.0]).unwrap();
        assert_eq!(
            first["sequenceResults"]["sequence"]["matchedEvents"][0],
            "start"
        );
        assert_eq!(
            first["sequenceResults"]["sequence"]["activatedEvents"][0],
            "finish"
        );
        assert!(first["machineOutput"].is_null());

        let second = engine.process_machine(&machine_id, &[0.0]).unwrap();
        assert_eq!(second["machineOutput"]["vector"][0], 1.0);
        assert_eq!(second["mergedOutput"][0], 1.0);

        // The pick's metadata is exactly these three keys, as C++ and LSP emit
        // it (owner ruling on RealityEngine_Scala#248, 2026-12-03;
        // SURFACE_SPEC "A combined machine output reports both where it came
        // from and what it is"). The machine-output parity stage compares it
        // field by field.
        let mut keys: Vec<&str> = second["machineOutput"]["metadata"]
            .as_object()
            .expect("pick metadata is an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["arbiter", "combinedFrom", "sources"]);
    }

    #[test]
    fn reset_restores_initial_events_and_clears_match_state() {
        let mut engine = Engine::new(8);
        let machine_id = engine.load_machine(machine_definition()).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        engine.process_machine(&machine_id, &[1.0]).unwrap();
        engine.process_machine(&machine_id, &[0.0]).unwrap();
        engine.reset(false);
        assert_eq!(engine.history.len(), 2);
        let result = engine.process_machine(&machine_id, &[1.0]).unwrap();
        assert_eq!(
            result["sequenceResults"]["sequence"]["matchedEvents"][0],
            "start"
        );
        engine.reset(true);
        assert!(engine.history.is_empty());
    }

    /// The transition rule (RealityEngine_CI#1028, MACHINE_CONCEPT §1; owner,
    /// 2026-12-20). Each CES is a regular expression and the Active attribute is
    /// a parse of it: initial events are always Active, so a word may start at
    /// any step, and a final event presents at step t exactly when the run of
    /// ISREs ending at t is a word. A matched event keeps nothing; the next
    /// Active set is the initial events plus every follower of every matched
    /// event, its own self-loop included. Letters are two-cell vectors under
    /// equals: a = (1, 0), b = (0, 1), c = (1, 1).
    fn rule_letter(l: char) -> [f64; 2] {
        match l {
            'a' => [1.0, 0.0],
            'b' => [0.0, 1.0],
            _ => [1.0, 1.0],
        }
    }

    /// (id, letter, initial, final, followers)
    type RuleEvent = (&'static str, char, bool, bool, &'static [&'static str]);

    fn rule_machine(events: &[RuleEvent]) -> Value {
        let events: Vec<Value> = events
            .iter()
            .map(|(id, letter, initial, fin, next)| {
                let l = rule_letter(*letter);
                let mut e = json!({
                    "id": id, "isInitial": initial,
                    "elements": [{ "value": l[0] }, { "value": l[1] }],
                    "nextEventIds": next,
                });
                if *fin {
                    e["outputEvents"] = json!([{ "id": format!("{id}-out"), "vector": [1] }]);
                }
                e
            })
            .collect();
        json!({ "version": "1.0.0", "machine": {
            "name": "Rule", "matchAlgorithm": "equals", "arbiterRule": "passthrough",
            "perceptualMapping": { "input": { "offset": 0, "length": 2 }, "output": { "offset": 2, "length": 1 } },
            "sequences": [{ "id": "s", "events": events }],
        }})
    }

    /// The steps (1-based) at which the CES presented an output.
    fn rule_presentations(events: &[RuleEvent], series: &str) -> Vec<usize> {
        let mut engine = Engine::new(8);
        let id = engine.load_machine(rule_machine(events)).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut got = Vec::new();
        for (i, l) in series.chars().enumerate() {
            let r = engine.process_machine(&id, &rule_letter(l)).unwrap();
            if !r["sequenceResults"]["s"]["assertedOutputs"]
                .as_array()
                .unwrap()
                .is_empty()
            {
                got.push(i + 1);
            }
        }
        got
    }

    #[test]
    fn the_transition_rule_is_the_parse_of_the_expression() {
        // c*(a+b)*c: words c, cc, cac, cbc, caac, ...; a lone c is a word, so the
        // final c is initial as well.
        let c_star_ab_star_c: &[RuleEvent] = &[
            ("e1", 'c', true, false, &["e1", "e2", "e3", "e4"]),
            ("e2", 'a', false, false, &["e2", "e3", "e4"]),
            ("e3", 'b', false, false, &["e2", "e3", "e4"]),
            ("e4", 'c', true, true, &[]),
        ];
        let c_ab_c: &[RuleEvent] = &[
            ("e1", 'c', true, false, &["e2", "e3"]),
            ("e2", 'a', false, false, &["e4"]),
            ("e3", 'b', false, false, &["e4"]),
            ("e4", 'c', false, true, &[]),
        ];
        let ccc: &[RuleEvent] = &[
            ("e1", 'c', true, false, &["e2"]),
            ("e2", 'c', false, false, &["e3"]),
            ("e3", 'c', false, true, &[]),
        ];
        let c_star: &[RuleEvent] = &[("e1", 'c', true, true, &["e1"])];
        let ab_plus: &[RuleEvent] = &[
            ("a", 'a', true, false, &["b"]),
            ("b", 'b', false, true, &["b"]),
        ];
        // (a+b)+c: the RealityEngine_CI#1028 probe CES (written there as (a+b)*c).
        let ab_plus_c: &[RuleEvent] = &[
            ("a", 'a', true, false, &["a", "b", "c"]),
            ("b", 'b', true, false, &["a", "b", "c"]),
            ("c", 'c', false, true, &[]),
        ];
        let cases: &[(&str, &[RuleEvent], &str, &[usize])] = &[
            ("c*(a+b)*c <c>", c_star_ab_star_c, "c", &[1]),
            ("c*(a+b)*c <c,c,c>", c_star_ab_star_c, "ccc", &[1, 2, 3]),
            ("c*(a+b)*c <c,a,c>", c_star_ab_star_c, "cac", &[1, 3]),
            ("c*(a+b)*c <c,a,b,c>", c_star_ab_star_c, "cabc", &[1, 4]),
            ("c*(a+b)*c <a,c>", c_star_ab_star_c, "ac", &[2]),
            ("c(a+b)c <c,c,c>", c_ab_c, "ccc", &[]),
            ("c(a+b)c <c,a,c>", c_ab_c, "cac", &[3]),
            ("c(a+b)c <c,b,c>", c_ab_c, "cbc", &[3]),
            ("ccc <c,c>", ccc, "cc", &[]),
            ("ccc <c,c,c>", ccc, "ccc", &[3]),
            ("ccc <c,c,a,c>", ccc, "ccac", &[]),
            ("c* <c>", c_star, "c", &[1]),
            ("c* <c,c,c>", c_star, "ccc", &[1, 2, 3]),
            ("ab+ <a,b,b>", ab_plus, "abb", &[2, 3]),
            ("ab+ <a,b,a,b>", ab_plus, "abab", &[2, 4]),
            ("(a+b)+c <a,c,c>", ab_plus_c, "acc", &[2]),
            ("(a+b)+c <a,c,a,c>", ab_plus_c, "acac", &[2, 4]),
        ];
        for (name, ces, series, want) in cases {
            assert_eq!(rule_presentations(ces, series), *want, "{name}");
        }
    }

    /// A matched final event is inactive at the next step unless a matched event
    /// passed it Active; a matched non-initial event without followers likewise;
    /// a final event that does not match presents nothing and passes nothing on.
    #[test]
    fn a_matched_event_keeps_nothing() {
        let mut engine = Engine::new(8);
        let id = engine
            .load_machine(rule_machine(&[
                ("a", 'a', true, false, &["b", "d"]),
                ("b", 'b', false, true, &[]),
                ("d", 'b', false, false, &[]),
            ]))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        engine.process_machine(&id, &rule_letter('a')).unwrap();
        let r = engine.process_machine(&id, &rule_letter('b')).unwrap();
        assert_eq!(
            r["sequenceResults"]["s"]["matchedEvents"],
            json!(["b", "d"])
        );
        // Nothing passed b or d Active: the next b matches nothing.
        let r = engine.process_machine(&id, &rule_letter('b')).unwrap();
        assert_eq!(r["sequenceResults"]["s"]["matchedEvents"], json!([]));
        engine.process_machine(&id, &rule_letter('a')).unwrap();
        let r = engine.process_machine(&id, &rule_letter('c')).unwrap();
        assert_eq!(r["sequenceResults"]["s"]["assertedOutputs"], json!([]));
        assert_eq!(r["sequenceResults"]["s"]["activatedEvents"], json!([]));
    }

    #[test]
    fn output_merge_uses_full_collection_and_refuses_missing_chain_top() {
        assert_eq!(
            fold_outputs(&[&[1.0, 0.0], &[0.0, 1.0]], "or", None),
            Some(vec![1.0, 1.0])
        );
        assert_eq!(
            fold_outputs(&[&[2.0], &[2.0]], "strong-conjunction", None),
            None
        );
        assert_eq!(
            fold_outputs(&[&[2.0], &[2.0]], "strong-conjunction", Some(3)),
            Some(vec![1.0])
        );
    }

    #[test]
    fn machine_versions_and_required_names_are_validated() {
        let mut invalid_version = machine_definition();
        invalid_version["version"] = json!("2.0.0");
        assert!(Engine::new(1).load_machine(invalid_version).is_err());

        let mut missing_name = machine_definition();
        missing_name["machine"]
            .as_object_mut()
            .unwrap()
            .remove("name");
        assert!(Engine::new(1).load_machine(missing_name).is_err());
    }

    /// SURFACE_SPEC.md, "POST /api/engine/process": outputs[] holds each firing
    /// machine's arbitrated output itself, and nothing for a machine that did not fire.
    #[tokio::test]
    async fn engine_process_outputs_are_the_arbitrated_outputs() {
        let app = app(Engine::new(8));
        let post = |uri: &str, body: Value| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let response = app
            .clone()
            .oneshot(post("/api/machines", machine_definition()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut outputs = Vec::new();
        for first_cell in [1.0, 0.0] {
            let mut universal = vec![0.0; 8];
            universal[0] = first_cell;
            let response = app
                .clone()
                .oneshot(post("/api/engine/process", json!({ "vector": universal })))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            outputs.push(body["result"]["outputs"].clone());
        }

        assert_eq!(
            outputs[0],
            json!([]),
            "a machine that did not fire contributes nothing"
        );
        let fired = outputs[1].as_array().unwrap();
        assert_eq!(fired.len(), 1);
        let output = &fired[0];
        assert_eq!(output["vector"], json!([1]));
        assert_eq!(output["mergedOutput"], json!([1]));
        assert_eq!(output["metadata"]["sources"], json!(["out"]));
        assert!(output["provenance"].is_array(), "{output}");
        assert_eq!(
            output["assertedOutputs"],
            json!([{
                "outputVectorId": "out",
                "vector": [1],
                "provenance": output["provenance"],
            }])
        );
        for wrapper_key in ["machineId", "machineOutput", "sequenceResults"] {
            assert!(
                output.get(wrapper_key).is_none(),
                "{wrapper_key} in {output}"
            );
        }
    }

    async fn send(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// SURFACE_SPEC 1.7.0 (RealityEngine_CI#1175): a vote is answered with a
    /// signed verdict and commits nothing: no history, no clock tick, no step.
    #[tokio::test]
    async fn engine_process_acs_vote_commits_nothing() {
        let mut engine = Engine::new(8);
        engine.load_machine(machine_definition()).unwrap();
        let uuid = engine.clock.instance().to_string();
        let policy = json!({"policyVersion": "re-a2a-policy-v0.1", "default": {"disposition": "deny"},
            "rules": [{"id": "r", "hook": "protocols/MCP/tools/call",
                "when": {"field": "request.name", "op": "eq", "value": "re.read_state"},
                "then": {"disposition": "allow", "reason": "read"}}]});
        let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let app = app_with_voter(engine, acs_vote::Voter::new(policy, key, &uuid));
        let (_, active0) = send(&app, "GET", "/api/engine/active", None).await;
        let (_, clock0) = send(&app, "GET", "/api/engine/clock", None).await;
        let vote = json!({"acsVote": {"voteId": "vote-1", "hook": "protocols/MCP/tools/call",
            "request": {"name": "re.read_state"}}});
        let (status, body) = send(&app, "POST", "/api/engine/process", Some(vote)).await;
        let verdict = &body["result"]["acsVerdict"];
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(verdict["verdict"], "allow");
        assert_eq!(verdict["ruleId"], "r");
        assert_eq!(verdict["instanceUuid"], json!(uuid));
        assert_eq!(verdict["signature"].as_str().map(str::len), Some(64));
        let (_, history) = send(&app, "GET", "/api/engine/history", None).await;
        assert_eq!(history["history"], json!([]), "a vote recorded history");
        let (_, active1) = send(&app, "GET", "/api/engine/active", None).await;
        assert_eq!(active1, active0, "a vote moved active events");
        let (_, clock1) = send(&app, "GET", "/api/engine/clock", None).await;
        for k in ["instance", "lamport", "commit", "step"] {
            assert_eq!(clock1[k], clock0[k], "a vote ticked the clock ({k})");
        }
        let with_vector = json!({"acsVote": {"voteId": "v", "hook": "h"}, "vector": [1]});
        let (status, _) = send(&app, "POST", "/api/engine/process", Some(with_vector)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let no_id = json!({"acsVote": {"hook": "h"}});
        let (status, _) = send(&app, "POST", "/api/engine/process", Some(no_id)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let unkeyed = app_with_voter(
            Engine::new(8),
            Err("INSTANCE_ACS_KEY_FILE is not set".into()),
        );
        let vote = json!({"acsVote": {"voteId": "v", "hook": "h"}});
        let (status, _) = send(&unkeyed, "POST", "/api/engine/process", Some(vote)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    fn loaded_app() -> (Router, String) {
        let mut engine = Engine::new(8);
        let id = engine.load_machine(machine_definition()).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        (app(engine), id)
    }

    /// A step reports its corpus whatever K-line capture says (SURFACE_SPEC
    /// 1.3.0, #972). Capture is off by default, and the fingerprint was empty
    /// there while the four other voters reported it (CI#839).
    #[tokio::test]
    async fn a_step_reports_its_corpus_fingerprint_with_capture_off() {
        let (app, _) = loaded_app();
        let (_, config) = send(&app, "GET", "/api/engine/config", None).await;
        let capture = config["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "klineCapture")
            .unwrap();
        assert_eq!(capture["value"], json!(false), "precondition: capture off");
        let (status, r) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": vec![0.0; 8] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let fingerprint = r["corpus"]["fingerprint"].as_str().unwrap_or_default();
        assert_eq!(fingerprint.len(), 64, "a sha256 hex digest: {r}");
        assert_eq!(r["corpus"]["algorithm"], "sha256/resident-declared-v1");
    }

    /// SURFACE_SPEC.md, "`/api/engine/config`": the five-field shape, sorted by
    /// name, with only the controls this engine acts on.
    #[tokio::test]
    async fn engine_config_carries_the_controls_this_engine_acts_on() {
        let (app, id) = loaded_app();
        let (status, body) = send(&app, "GET", "/api/engine/config", None).await;
        assert_eq!(status, StatusCode::OK);
        let engine = |name: &str, value: Value| json!({ "name": name, "scope": "engine", "value": value, "default": value, "mutable": true });
        assert_eq!(
            body,
            json!({ "controls": [
                engine("arbitrationRetention", json!(false)),
                engine("arbitrationWindow", json!(1)),
                engine("clone.maxActive", json!(8)),
                engine("historyLimit", json!(250)),
                engine("includeActiveRegions", json!(true)),
                engine("includeMachineResults", json!(true)),
                engine("includePerceptualSpace", json!(true)),
                engine("klineCapture", json!(false)),
                engine("klineFeedbackHops", json!(3)),
                engine("klineFlowCapture", json!(false)),
                engine("klineMaxSpan", json!(256)),
                engine("klineQuietSteps", json!(3)),
                engine("klineStoreMaxBytes", json!(2147483648_u64)),
                engine("machineJsonSummary", json!(false)),
                engine("phaseDetail", json!(false)),
                {
                    "name": "transitionsInhibited",
                    "scope": "machine",
                    "value": { id.clone(): false },
                    "default": false,
                    "mutable": true,
                },
            ] })
        );
        // Byte order matches C++ (std::map keys): default, mutable, name, scope, value.
        let request = Request::builder()
            .uri("/api/engine/config/transitionsInhibited")
            .body(Body::empty())
            .unwrap();
        let bytes = to_bytes(
            app.clone().oneshot(request).await.unwrap().into_body(),
            usize::MAX,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(bytes.to_vec()).unwrap().starts_with(
                "{\"default\":false,\"mutable\":true,\"name\":\"transitionsInhibited\""
            ),
            "field order"
        );
        // A control the specification does not declare does not exist.
        let (status, _) = send(&app, "GET", "/api/engine/config/noSuchControl", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// K-lines (RealityEngine_CI#603, #81): off by default; with capture on, a
    /// departure on `start` and the final `finish` close one `completed`
    /// K-line, stored before the step's completion, with its path, sustain and
    /// the open table; an abandoned path names its first failed comparison; a
    /// reset closes what is open `interrupted`; and an export is a bundle whose
    /// header hashes its record lines.
    fn kl_event(id: &str, values: &[i64], initial: bool, next: &[&str], out: &[i64]) -> Value {
        let mut e = json!({
            "id": id,
            // A don't-care is a bare {"value":-1}: a threshold beside it is refused.
            "elements": values
                .iter()
                .map(|v| if *v == -1 { json!({ "value": -1 }) } else { json!({ "value": v, "threshold": 0.5 }) })
                .collect::<Vec<_>>(),
            "isInitial": initial,
        });
        if !next.is_empty() {
            e["nextEventIds"] = json!(next);
        }
        if !out.is_empty() {
            e["outputEvents"] = json!([{ "id": format!("{id}-out"), "vector": out }]);
        }
        e
    }

    fn kl_machine(name: &str, input: (i64, i64), output: (i64, i64), events: Vec<Value>) -> Value {
        json!({ "version": "1.0.0", "machine": {
            "name": name, "description": "kline test", "arbiterRule": "PASSTHROUGH", "matchAlgorithm": "gte",
            "perceptualMapping": { "input": { "offset": input.0, "length": input.1 },
                                   "output": { "offset": output.0, "length": output.1 } },
            "sequences": [{ "id": "seq", "name": "seq", "events": events }],
        }})
    }

    /// The splice from K-line `from` into K-line `into` (SURFACE_SPEC "Splices").
    fn kl_splice<'a>(recs: &'a [Value], from: &Value, into: &Value) -> Option<&'a Value> {
        recs.iter().find(|r| {
            r["kind"] == "splice"
                && r["splice"]["from"]["kline"] == *from
                && r["splice"]["into"]["kline"] == *into
        })
    }

    async fn kl_drive(app: &Router, steps: &[&[(usize, f64)]]) {
        for cells in steps {
            let (_, config) = send(app, "GET", "/api/config", None).await;
            let width = config["eventDimension"].as_u64().unwrap() as usize;
            let mut v = vec![0.0; width];
            for (i, x) in cells.iter() {
                v[*i] = *x;
            }
            let (status, body) =
                send(app, "POST", "/api/perceive", Some(json!({ "vector": v }))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }

    async fn kl_records(app: &Router) -> Vec<Value> {
        let (_, body) = send(app, "GET", "/api/klines?limit=1000", None).await;
        body["klines"].as_array().cloned().unwrap_or_default()
    }

    fn kl_find<'a>(
        recs: &'a [Value],
        machine: &str,
        key: &str,
        value: &str,
        open_step: i64,
    ) -> Option<&'a Value> {
        recs.iter().find(|r| {
            r["kind"] != "splice"
                && r["focal"]["machine"] == machine
                && (if key == "reason" {
                    &r["open"]["reason"]
                } else {
                    &r["outcome"]
                }) == value
                && r["open"]["step"] == open_step
        })
    }

    fn kl_word(r: &Value) -> Vec<String> {
        r["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let rep = p["repeat"].as_i64().unwrap_or(0);
                let run = if rep > 0 {
                    format!("x{}", rep + 1)
                } else {
                    String::new()
                };
                format!("{}@{}{run}", p["event"].as_str().unwrap(), p["step"])
            })
            .collect()
    }

    /// SURFACE_SPEC "Windows", phase 1, the cases C++ `tests/kline_tests.cpp`
    /// re-kline/4 (RealityEngine_CI#1134): a K-line records the held output
    /// regions before it opened, the case C++ tests/kline_tests.cpp "heldBefore" covers.
    #[tokio::test]
    async fn kline_held_before() {
        let app = app(Engine::new(32));
        let m = kl_machine(
            "One",
            (0, 2),
            (2, 1),
            vec![kl_event("o0", &[1, 1], true, &[], &[1])],
        );
        let (status, body) = send(&app, "POST", "/api/machines", Some(m)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _) = send(
            &app,
            "PUT",
            "/api/engine/config/klineCapture",
            Some(json!({"value": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // 0: presents into [2,3), single-shot; 1: the region is held, its cell -1;
        // 2: a new K-line, opened over the held region.
        kl_drive(&app, &[&[(0, 1.0), (1, 1.0)], &[], &[(0, 1.0), (1, 1.0)]]).await;
        let recs = kl_records(&app).await;
        let first = kl_find(&recs, "One", "outcome", "completed", 0).expect("the first completes");
        assert_eq!(first["heldBefore"], json!([]));
        let second =
            kl_find(&recs, "One", "outcome", "completed", 2).expect("the second completes");
        assert_eq!(
            second["heldBefore"],
            json!([{"machine": "One", "region": {"offset": 2, "length": 1}, "latched": []}])
        );
    }

    /// covers (RealityEngine_CI#911).
    #[tokio::test]
    async fn kline_windows_phase_one() {
        let app = app(Engine::new(32));
        let on = |app: &Router, name: &'static str, value: Value| {
            let app = app.clone();
            async move {
                let (status, body) = send(
                    &app,
                    "PUT",
                    &format!("/api/engine/config/{name}"),
                    Some(json!({ "value": value })),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{name}: {body}");
            }
        };
        for m in [kl_machine(
            "Loop",
            (0, 2),
            (2, 1),
            vec![
                kl_event("a", &[1, 1], true, &["b", "c"], &[]),
                kl_event("b", &[1, 0], false, &["b", "a"], &[]),
                kl_event("c", &[0, 1], false, &[], &[1]),
            ],
        )] {
            let (status, body) = send(&app, "POST", "/api/machines", Some(m)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        on(&app, "klineCapture", json!(true)).await;
        // The loop: a b b a c, one K-line, a re-entry into its initial event.
        kl_drive(
            &app,
            &[
                &[(0, 1.0), (1, 1.0)],
                &[(0, 1.0)],
                &[(0, 1.0)],
                &[(0, 1.0), (1, 1.0)],
                &[(1, 1.0)],
            ],
        )
        .await;
        let recs = kl_records(&app).await;
        let c = kl_find(&recs, "Loop", "outcome", "completed", 0).expect("the loop completes");
        assert_eq!(c["format"], "re-kline/4");
        assert_eq!(kl_word(c), ["a@0", "b@1x2", "a@3", "c@4"]);
        assert!(
            c.get("chain").is_none(),
            "chain is retired (RealityEngine_CI#1103)"
        );
        assert_eq!(c["window"], json!({ "maxSpan": 256, "quietSteps": null }));
        assert!(c["interest"]["rest"].is_null());
        assert_eq!(recs.len(), 1, "no other K-line: {recs:?}");

        // A path longer than klineMaxSpan, the span changed mid-drive.
        let app = app_with_machines(vec![kl_machine(
            "Long",
            (0, 2),
            (2, 1),
            vec![
                kl_event("l1", &[1, 1], true, &["l2"], &[]),
                kl_event("l2", &[1, 0], false, &["l3"], &[]),
                kl_event("l3", &[0, 1], false, &["l4"], &[]),
                kl_event("l4", &[1, 0], false, &["l5"], &[]),
                kl_event("l5", &[0, 1], false, &["l6"], &[]),
                kl_event("l6", &[0, 0], false, &[], &[1]),
            ],
        )])
        .await;
        on(&app, "klineCapture", json!(true)).await;
        on(&app, "klineMaxSpan", json!(3)).await;
        kl_drive(&app, &[&[(0, 1.0), (1, 1.0)]]).await;
        on(&app, "klineMaxSpan", json!(100)).await;
        kl_drive(
            &app,
            &[&[(0, 1.0)], &[(1, 1.0)], &[(0, 1.0)], &[(1, 1.0)], &[]],
        )
        .await;
        let recs = kl_records(&app).await;
        let w = kl_find(&recs, "Long", "outcome", "windowed", 0).expect("windowed");
        let c = kl_find(&recs, "Long", "reason", "continuation", 3).expect("continuation");
        assert_eq!(w["close"]["step"], json!(2));
        assert_eq!(w["window"]["maxSpan"], json!(3));
        assert_eq!(c["outcome"], "completed");
        assert_eq!(c["continues"], w["id"]);
        assert_eq!(c["activeBefore"], w["activeAfter"]);
        assert_eq!(c["window"]["maxSpan"], json!(100));
        assert_eq!(c["interest"]["rest"], json!(2));

        // Capture turned on mid-drive opens an entry for the path in flight.
        on(&app, "klineCapture", json!(false)).await;
        kl_drive(&app, &[&[(0, 1.0), (1, 1.0)], &[(0, 1.0)]]).await;
        on(&app, "klineCapture", json!(true)).await;
        kl_drive(&app, &[&[(1, 1.0)], &[(0, 1.0)], &[(1, 1.0)], &[]]).await;
        let recs = kl_records(&app).await;
        let e = recs
            .iter()
            .find(|r| {
                r["focal"]["machine"] == "Long"
                    && r["open"]["reason"] == "entry"
                    && r["path"][0]["event"] == "l3"
            })
            .expect("an entry K-line");
        assert_eq!(e["outcome"], "completed", "{e}");

        // Splices: RS1 into RS2, and RS2 back into RS1 (RealityEngine_CI#1103).
        let app = app_with_machines(vec![
            kl_machine(
                "RS1",
                (0, 2),
                (2, 1),
                vec![
                    kl_event("a", &[1, 0], true, &["b"], &[]),
                    kl_event("b", &[1, 0], false, &["b", "c"], &[1]),
                    kl_event("c", &[0, 1], false, &[], &[0]),
                ],
            ),
            kl_machine(
                "RS2",
                (2, 1),
                (1, 1),
                vec![
                    kl_event("a2", &[1], true, &["b2"], &[]),
                    kl_event("b2", &[1], false, &[], &[1]),
                ],
            ),
        ])
        .await;
        on(&app, "klineCapture", json!(true)).await;
        kl_drive(
            &app,
            &[
                &[(0, 1.0)],           // 0: RS1 departs (X)
                &[(0, 1.0)],           // 1: X's milestone b writes cell 2 = 1
                &[(0, 1.0), (2, 1.0)], // 2: RS2 departs on a2 (Y): X splices into Y
                &[(0, 1.0), (2, 1.0)], // 3: Y completes on b2, writing cell 1 = 1
                &[(1, 1.0)],           // 4: X's c reads cell 1: Y splices into X
            ],
        )
        .await;
        let recs = kl_records(&app).await;
        let x = kl_find(&recs, "RS1", "outcome", "completed", 0).expect("RS1 completes");
        let y = kl_find(&recs, "RS2", "outcome", "completed", 2).expect("RS2 completes");
        assert_eq!(x["close"]["step"], json!(4));
        assert_eq!(y["close"]["step"], json!(3));
        for r in &recs {
            assert_ne!(r["outcome"], "fed-back", "nothing closes fed-back");
            assert_ne!(r["open"]["reason"], "feedback", "nothing opens on feedback");
        }
        let xy = kl_splice(&recs, &x["id"], &y["id"]).expect("X splices into Y");
        assert_eq!(xy["format"], "re-kline/4");
        assert_eq!(xy["outcome"], "completed");
        assert_eq!(xy["splice"]["step"], json!(2));
        assert_eq!(kline::jcs(&xy["splice"]["cells"]), "[[2,1]]");
        assert_eq!(xy["open"]["step"], json!(0));
        assert_eq!(xy["open"]["reason"], "splice");
        assert_eq!(xy["close"]["step"], json!(3));
        assert_eq!(kl_word(xy), ["a@0", "b@1", "a2@2", "b2@3"]);
        assert_eq!(xy["focal"]["machine"], "RS2");
        assert_eq!(xy["splice"]["change"], "machine");
        assert_eq!(xy["splice"]["from"]["machine"], "RS1");
        assert_eq!(xy["splice"]["into"]["machine"], "RS2");
        assert!(
            xy["splice"]["from"]["domain"].is_null() && xy["splice"]["into"]["domain"].is_null()
        );
        let yx = kl_splice(&recs, &y["id"], &x["id"]).expect("Y splices back into X");
        assert_eq!(yx["splice"]["step"], json!(4));
        assert_eq!(kline::jcs(&yx["splice"]["cells"]), "[[1,1]]");
        assert_eq!(kl_word(yx), ["a2@2", "b2@3", "c@4"]);
        assert_eq!(yx["open"]["step"], json!(2));
        assert_eq!(yx["close"]["step"], json!(4));
        // The splices mutated neither.
        assert!(x.get("splice").is_none() && y.get("splice").is_none());
        assert_eq!(kl_word(x).first().map(String::as_str), Some("a@0"));
        assert_eq!(kl_word(x).last().map(String::as_str), Some("c@4"));

        // The machine change at the splice point (owner, 2026-12-20): sequence.
        let two = json!({ "version": "1.0.0", "machine": {
            "name": "Two", "description": "kline test", "metadata": { "domain": "alpha" },
            "arbiterRule": "PASSTHROUGH", "matchAlgorithm": "gte",
            "perceptualMapping": { "input": { "offset": 10, "length": 2 }, "output": { "offset": 11, "length": 1 } },
            "sequences": [
                { "id": "p", "name": "p", "events": [
                    kl_event("p1", &[1, -1], true, &["p2"], &[]), kl_event("p2", &[1, -1], false, &[], &[1]) ] },
                { "id": "q", "name": "q", "events": [
                    kl_event("q1", &[-1, 1], true, &["q2"], &[]), kl_event("q2", &[-1, 1], false, &[], &[1]) ] },
            ],
        }});
        let app = app_with_machines(vec![two]).await;
        on(&app, "klineCapture", json!(true)).await;
        kl_drive(
            &app,
            &[&[(10, 1.0)], &[(10, 1.0)], &[(11, 1.0)], &[(11, 1.0)]],
        )
        .await;
        let recs = kl_records(&app).await;
        let pk = kl_find(&recs, "Two", "outcome", "completed", 0).expect("P completes");
        let qk = kl_find(&recs, "Two", "outcome", "completed", 2).expect("Q completes");
        let sp = kl_splice(&recs, &pk["id"], &qk["id"])
            .expect("a splice between two CESs of one machine");
        assert_eq!(sp["splice"]["change"], "sequence");
        assert_eq!(sp["splice"]["from"]["sequence"], "p");
        assert_eq!(sp["splice"]["into"]["sequence"], "q");
        assert_eq!(sp["splice"]["from"]["domain"], "alpha");
        assert_eq!(sp["splice"]["into"]["domain"], "alpha");
        assert_eq!(kl_word(sp), ["p1@0", "p2@1", "q1@2", "q2@3"]);

        // Domain.
        let with_domain = |mut m: Value, d: &str| {
            m["machine"]["metadata"] = json!({ "domain": d });
            m
        };
        let app = app_with_machines(vec![
            with_domain(
                kl_machine(
                    "D1",
                    (20, 1),
                    (21, 1),
                    vec![
                        kl_event("d1a", &[1], true, &["d1b"], &[]),
                        kl_event("d1b", &[1], false, &[], &[1]),
                    ],
                ),
                "alpha",
            ),
            with_domain(
                kl_machine(
                    "D2",
                    (21, 1),
                    (22, 1),
                    vec![
                        kl_event("d2a", &[1], true, &["d2b"], &[]),
                        kl_event("d2b", &[1], false, &[], &[1]),
                    ],
                ),
                "beta",
            ),
        ])
        .await;
        on(&app, "klineCapture", json!(true)).await;
        kl_drive(
            &app,
            &[&[(20, 1.0)], &[(20, 1.0)], &[(21, 1.0)], &[(21, 1.0)]],
        )
        .await;
        let recs = kl_records(&app).await;
        let a = kl_find(&recs, "D1", "outcome", "completed", 0).expect("D1 completes");
        let b = kl_find(&recs, "D2", "outcome", "completed", 2).expect("D2 completes");
        let sp = kl_splice(&recs, &a["id"], &b["id"]).expect("D1 splices into D2");
        assert_eq!(sp["splice"]["change"], "domain");
        assert_eq!(sp["splice"]["from"]["domain"], "alpha");
        assert_eq!(sp["splice"]["into"]["domain"], "beta");

        // Self-feed: one member, one run.
        let app = app_with_machines(vec![kl_machine(
            "Self",
            (0, 2),
            (1, 1),
            vec![
                kl_event("s1", &[1, 0], true, &["s2"], &[]),
                kl_event("s2", &[1, 1], false, &["s2", "s3"], &[1]),
                kl_event("s3", &[0, 0], false, &[], &[0]),
            ],
        )])
        .await;
        on(&app, "klineCapture", json!(true)).await;
        kl_drive(
            &app,
            &[
                &[(0, 1.0)],
                &[(0, 1.0), (1, 1.0)],
                &[(0, 1.0), (1, 1.0)],
                &[(0, 1.0), (1, 1.0)],
                &[],
            ],
        )
        .await;
        let recs = kl_records(&app).await;
        let s = kl_find(&recs, "Self", "outcome", "completed", 0).expect("self-feed completes");
        assert_eq!(kl_word(s), ["s1@0", "s2@1x3", "s3@4"]);
        assert!(
            recs.iter().all(|r| r["kind"] != "splice"),
            "self-feed never splices"
        );
        assert_eq!(recs.len(), 1);

        // CESs that are not disjoint: 422, nothing interned.
        let bad = json!({ "version": "1.0.0", "machine": {
            "name": "ND", "perceptualMapping": { "input": { "offset": 0, "length": 1 }, "output": { "offset": 1, "length": 1 } },
            "sequences": [
                { "id": "one", "events": [kl_event("x", &[1], true, &["y"], &[])] },
                { "id": "two", "events": [kl_event("y", &[1], true, &[], &[1])] },
            ],
        }});
        let (status, body) = send(&app, "POST", "/api/machines", Some(bad)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(
            body,
            json!({ "error": "CESs are not disjoint", "machine": "ND", "events": ["y"] })
        );
    }

    /// SURFACE_SPEC "Flow windows" (readings 14-21): the cases C++ covers.
    #[tokio::test]
    async fn kline_flow_windows() {
        let flow = || {
            kl_machine(
                "Flow",
                (0, 2),
                (2, 1),
                vec![
                    kl_event("f1", &[1, 1], true, &["f2"], &[]),
                    kl_event("f2", &[1, 0], false, &[], &[1]),
                ],
            )
        };
        let put = |app: &Router, name: &'static str, value: Value| {
            let app = app.clone();
            async move {
                let (status, body) = send(
                    &app,
                    "PUT",
                    &format!("/api/engine/config/{name}"),
                    Some(json!({ "value": value })),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{name}: {body}");
            }
        };
        let app = app_with_machines(vec![flow()]).await;
        put(&app, "klineCapture", json!(true)).await;
        put(&app, "klineFlowCapture", json!(true)).await;
        kl_drive(
            &app,
            &[
                &[(0, 1.0)],
                &[],
                &[],
                &[],
                &[],
                &[(0, 1.0), (1, 1.0)],
                &[(0, 1.0)],
                &[],
                &[],
                &[],
                &[],
            ],
        )
        .await;
        let recs = kl_records(&app).await;
        let a = kl_find(&recs, "Flow", "outcome", "quiescent", 0).expect("a quiescent flow K-line");
        assert_eq!(a["kind"], "flow");
        assert!(a["focal"]["sequence"].is_null());
        assert_eq!(a["close"]["step"], json!(4));
        assert_eq!(a["episodes"], json!([]));
        assert_eq!(a["window"]["quietSteps"], json!(3));
        assert_eq!(
            a["interest"],
            json!({ "isre": [[0, 4], [1, 1]], "osre": [[0, 5]], "rest": null })
        );
        let b = kl_find(&recs, "Flow", "outcome", "quiescent", 5)
            .expect("the flow K-line with its episode");
        let e = kl_find(&recs, "Flow", "outcome", "completed", 5).expect("the episode");
        assert_eq!(b["close"]["step"], json!(10));
        assert_eq!(b["episodes"], json!([e["id"]]));
        assert_eq!(kl_word(b), ["f1@5", "f2@6"]);
        assert_eq!(b["path"][0]["sequence"], "seq");
        assert_eq!(b["interest"]["rest"], json!(4));

        let app = app_with_machines(vec![flow()]).await;
        put(&app, "klineCapture", json!(true)).await;
        put(&app, "klineFlowCapture", json!(true)).await;
        put(&app, "klineMaxSpan", json!(2)).await;
        kl_drive(&app, &[&[(0, 1.0)], &[(1, 1.0)], &[(0, 1.0)]]).await;
        put(&app, "klineFlowCapture", json!(false)).await;
        kl_drive(&app, &[&[], &[], &[], &[]]).await;
        let recs = kl_records(&app).await;
        let w = kl_find(&recs, "Flow", "outcome", "windowed", 0).expect("windowed");
        let c = kl_find(&recs, "Flow", "reason", "continuation", 2).expect("its continuation");
        assert_eq!(c["continues"], w["id"]);
        assert_eq!(c["kind"], "flow");
        assert_eq!(c["activeBefore"], w["activeAfter"]);
    }

    async fn app_with_machines(machines: Vec<Value>) -> Router {
        let app = app(Engine::new(32));
        for m in machines {
            let (status, body) = send(&app, "POST", "/api/machines", Some(m)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        app
    }

    #[tokio::test]
    async fn klines_are_captured_at_their_boundaries() {
        let (app, _) = loaded_app();
        let push = |v: f64| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    "POST",
                    "/api/perceive",
                    Some(json!({ "vector": [v] })),
                )
                .await
            }
        };
        // Off: nothing is captured. A completed start-finish, then start again,
        // so `finish` is Active (passed by `start`) when capture turns on. A
        // matched event keeps nothing (RealityEngine_CI#1028), so only a path in
        // flight leaves an event Active for an entry K-line to open on.
        push(1.0).await;
        push(0.0).await;
        push(1.0).await;
        let (_, body) = send(&app, "GET", "/api/klines", None).await;
        assert_eq!(body, json!({ "klines": [], "next": null }));

        let (status, _) = send(
            &app,
            "PUT",
            "/api/engine/config/klineCapture",
            Some(json!({ "value": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        push(1.0).await; // opens on `start`, holding `finish`
        let (_, open) = send(&app, "GET", "/api/klines/open", None).await;
        assert_eq!(open["open"][0]["held"], json!(["finish"]), "{open}");
        push(0.0).await; // `finish` matches: completed
        let (_, body) = send(&app, "GET", "/api/klines", None).await;
        let klines = body["klines"].as_array().unwrap();
        // Capture started with `finish` Active from the uncaptured drive and no
        // K-line holding it: an `entry` opens and is abandoned when
        // `start`'s value fails it (SURFACE_SPEC "Windows", openings).
        assert_eq!(klines.len(), 2, "{body}");
        assert_eq!(
            (
                klines[0]["open"]["reason"].clone(),
                klines[0]["outcome"].clone()
            ),
            (json!("entry"), json!("abandoned")),
            "{body}"
        );
        let k = &klines[1];
        assert_eq!(k["outcome"], "completed");
        assert_eq!(
            k["focal"],
            json!({ "machine": "two-step", "sequence": "sequence" })
        );
        let path: Vec<&str> = k["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["event"].as_str().unwrap())
            .collect();
        assert_eq!(path, ["start", "finish"]);
        assert_eq!(k["sustain"], json!({ "through": 4, "ended": false }));
        assert_eq!(k["scope"], json!(["two-step"]));
        let id = k["id"].as_str().unwrap().to_owned();
        let (status, one) = send(&app, "GET", &format!("/api/klines/{id}"), None).await;
        assert_eq!((status, one["id"].clone()), (StatusCode::OK, json!(id)));

        // `start` again (finish ends its sustain), then a value `finish`
        // refuses: abandoned, with the comparison that failed.
        push(1.0).await;
        push(0.5).await;
        let (_, body) = send(
            &app,
            "GET",
            "/api/klines?outcome=abandoned&openReason=departure",
            None,
        )
        .await;
        let abandoned = &body["klines"][0];
        assert_eq!(
            abandoned["difference"]["expected"],
            json!(["finish"]),
            "{body}"
        );
        assert_eq!(abandoned["difference"]["comparator"], "equals");
        assert_eq!(abandoned["difference"]["value"], json!(0.5));
        let (_, one) = send(&app, "GET", &format!("/api/klines/{id}"), None).await;
        assert_eq!(one["sustain"]["ended"], json!(true), "{one}");

        // A reset closes the open K-line interrupted.
        push(1.0).await;
        send(&app, "POST", "/api/engine/reset", Some(json!({}))).await;
        let (_, body) = send(&app, "GET", "/api/klines?outcome=interrupted", None).await;
        assert_eq!(body["klines"][0]["reason"], "reset", "{body}");

        let (_, stats) = send(&app, "GET", "/api/klines/stats", None).await;
        assert_eq!(
            stats["byOutcome"],
            json!({ "abandoned": 2, "completed": 1, "interrupted": 1 })
        );
        assert_eq!(stats["byOpenReason"], json!({ "departure": 3, "entry": 1 }));
        assert_eq!(stats["byKind"], json!({ "episode": 4 }));

        let request = Request::builder()
            .method("POST")
            .uri("/api/klines/export")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let (header, records) = text.split_once('\n').unwrap();
        let header: Value = serde_json::from_str(header).unwrap();
        assert_eq!(header["format"], "re-kline-bundle/4");
        assert_eq!(header["controls"]["klineMaxSpan"], json!(256));
        assert_eq!(
            header["sha256"],
            json!(kline::sha256_hex(records.as_bytes()))
        );
        assert!(text.ends_with('\n'));

        let (status, _) = send(&app, "GET", "/api/klines?since=x", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send(&app, "GET", "/api/klines/no-such", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Each engine control acts: the include defaults shape the next push, a
    /// request's own flag still overrides, historyLimit bounds the step
    /// history, and a bad value is refused rather than stored.
    #[tokio::test]
    async fn the_step_controls_act_and_restore_their_defaults() {
        let (app, _) = loaded_app();
        let config = |name: &str| format!("/api/engine/config/{name}");
        let push = |body: Value| {
            let app = app.clone();
            async move { send(&app, "POST", "/api/perceive", Some(body)).await.1 }
        };
        for name in [
            "includeMachineResults",
            "includePerceptualSpace",
            "includeActiveRegions",
        ] {
            let (status, body) =
                send(&app, "PUT", &config(name), Some(json!({ "value": false }))).await;
            assert_eq!(
                (status, &body["value"]),
                (StatusCode::OK, &json!(false)),
                "{name}"
            );
        }
        let step = push(json!({ "vector": [1] })).await;
        let keys: Vec<&str> = step
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "clock",
                "corpus",
                "eventBus",
                "klines",
                "mergeBatch",
                "redeployed",
                "stepNumber",
                "timestamp"
            ]
        );
        let step = push(json!({ "vector": [1], "includeMachineResults": true })).await;
        assert!(
            step["machineResults"].is_object(),
            "the request overrides the default"
        );
        for name in [
            "includeMachineResults",
            "includePerceptualSpace",
            "includeActiveRegions",
        ] {
            let (_, body) = send(&app, "DELETE", &config(name), None).await;
            assert_eq!(body["value"], json!(true), "{name}");
        }
        assert!(push(json!({ "vector": [1] })).await["activeRegions"].is_array());

        for bad in [json!(-1), json!(1.5), json!("2")] {
            let (status, _) = send(
                &app,
                "PUT",
                &config("historyLimit"),
                Some(json!({ "value": bad })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (status, _) = send(
            &app,
            "PUT",
            &config("phaseDetail"),
            Some(json!({ "value": 1 })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        send(
            &app,
            "PUT",
            &config("historyLimit"),
            Some(json!({ "value": 2 })),
        )
        .await;
        let (_, history) = send(&app, "GET", "/api/perceptual-simulation/history", None).await;
        let numbers: Vec<_> = history["history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["stepNumber"].clone())
            .collect();
        assert_eq!(
            numbers,
            [json!(2), json!(1)],
            "narrowed at once, newest kept"
        );
        let (_, body) = send(&app, "DELETE", &config("historyLimit"), None).await;
        assert_eq!(body["value"], json!(250));
    }

    /// SURFACE_SPEC.md, "`phaseDetail`: step phase timing": absent while off,
    /// one measured step per push while on, counters that survive a reset.
    #[tokio::test]
    async fn phase_detail_times_the_five_step_phases() {
        let (app, _) = loaded_app();
        let metrics = || {
            let app = app.clone();
            async move {
                let request = Request::builder()
                    .uri("/api/metrics")
                    .body(Body::empty())
                    .unwrap();
                let bytes = to_bytes(app.oneshot(request).await.unwrap().into_body(), usize::MAX)
                    .await
                    .unwrap();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let text = metrics().await;
        assert!(
            text.contains("re_step_phase_detail{runtime=\"rust\"} 0"),
            "{text}"
        );
        assert!(
            !text.contains("re_step_phase_seconds_total"),
            "absent while off"
        );
        send(
            &app,
            "PUT",
            "/api/engine/config/phaseDetail",
            Some(json!({ "value": true })),
        )
        .await;
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        send(&app, "POST", "/api/engine/reset", None).await;
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        let text = metrics().await;
        assert!(
            text.contains("re_step_phase_detail{runtime=\"rust\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("re_step_phase_detail_steps_total{runtime=\"rust\"} 2"),
            "{text}"
        );
        for phase in step::STEP_PHASES {
            assert!(
                text.contains(&format!(
                    "re_step_phase_seconds_total{{runtime=\"rust\",phase=\"{phase}\"}} "
                )),
                "{phase} in {text}"
            );
        }
        send(&app, "DELETE", "/api/engine/config/phaseDetail", None).await;
        assert!(!metrics().await.contains("re_step_phase_seconds_total"));
    }

    /// SURFACE_SPEC.md, "`only` selector": presence selects, an unknown id
    /// selects nothing, and a name resolves through machineResults.
    #[tokio::test]
    async fn the_only_selector_keeps_what_it_attributes() {
        let mut engine = Engine::new(8);
        engine.load_machine(rival("writer-a", 1.0)).unwrap();
        engine.load_machine(rival("writer-b", 1.0)).unwrap();
        let app = app(engine);
        let push = |only: Value| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    "POST",
                    "/api/perceive",
                    Some(json!({ "vector": [1], "only": only })),
                )
                .await
                .1
            }
        };
        let names = |step: &Value, field: &str| -> Vec<String> {
            let mut out: Vec<String> = match &step[field] {
                Value::Object(results) => results
                    .values()
                    .map(|r| r["machineName"].as_str().unwrap().to_owned())
                    .collect(),
                Value::Array(ops) => ops
                    .iter()
                    .map(|op| op["machineName"].as_str().unwrap_or("").to_owned())
                    .collect(),
                _ => Vec::new(),
            };
            out.sort();
            out
        };
        let all = push(Value::Null).await;
        assert_eq!(names(&all, "machineResults"), ["writer-a", "writer-b"]);
        let one = push(json!({ "machineNames": ["writer-b"] })).await;
        assert_eq!(names(&one, "machineResults"), ["writer-b"]);
        assert_eq!(one["activeRegions"].as_array().unwrap().len(), 1);
        assert!(
            one["mergeBatch"]
                .as_array()
                .unwrap()
                .iter()
                .all(|op| op["machineName"] == "writer-b")
        );
        assert_eq!(
            one["perceptualSpace"], all["perceptualSpace"],
            "the computation is unchanged"
        );
        for nothing in [json!({}), json!({ "sequenceIds": ["no-such-sequence"] })] {
            let none = push(nothing.clone()).await;
            assert_eq!(none["machineResults"], json!({}), "{nothing}");
            assert_eq!(none["mergeBatch"], json!([]), "{nothing}");
            assert_eq!(none["activeRegions"], json!([]), "{nothing}");
        }
    }

    /// An explicit `matchAlgorithmOverride` applies above every element's own
    /// comparator; an unknown one is refused.
    #[tokio::test]
    async fn match_algorithm_override_applies_above_the_elements() {
        let (app, id) = loaded_app();
        let matched = |step: &Value| {
            step["machineResults"][&id]["transitionResult"]["sequenceResults"]["sequence"]["matchedEvents"].clone()
        };
        // `start` asks `equals 1`; 0.7 matches it only under gte.
        let (_, step) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0.7] })),
        )
        .await;
        assert_eq!(matched(&step), json!([]));
        let (_, step) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0.7], "matchAlgorithmOverride": "GTE" })),
        )
        .await;
        assert_eq!(matched(&step), json!(["start"]));
        let (status, body) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1], "matchAlgorithmOverride": "fuzzy" })),
        )
        .await;
        // Owner ruling, 2026-11-01: a 500, as C++ answers it.
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "Unknown comparator type: fuzzy");
    }

    #[tokio::test]
    async fn transitions_inhibited_writes_and_resets() {
        let (app, id) = loaded_app();
        let uri = "/api/engine/config/transitionsInhibited";
        let (status, body) = send(
            &app,
            "PUT",
            uri,
            Some(json!({ "machine": id, "value": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["value"][&id], true);
        let (status, _) = send(
            &app,
            "PUT",
            uri,
            Some(json!({ "machine": "machine-absent", "value": true })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(&app, "PUT", uri, Some(json!({ "value": "yes" }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, body) = send(&app, "PUT", uri, Some(json!({ "value": false }))).await;
        assert_eq!(body["value"][&id], false, "no machine named: every machine");
        send(&app, "PUT", uri, Some(json!({ "value": true }))).await;
        let (status, body) = send(&app, "DELETE", uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["value"][&id], false,
            "DELETE restores the declared default"
        );
    }

    /// SURFACE_SPEC.md, "`transitionsInhibited`": accepted, not passed forward.
    #[tokio::test]
    async fn an_inhibited_machine_accepts_and_does_not_flow() {
        let (app, id) = loaded_app();
        let process = |v: f64| json!({ "inputEvent": [v] });
        send(
            &app,
            "PUT",
            "/api/engine/config/transitionsInhibited",
            Some(json!({ "machine": id, "value": true })),
        )
        .await;
        let (status, r) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/process"),
            Some(process(1.0)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "accepted, not refused");
        assert!(r["machineOutput"].is_null());
        assert_eq!(r["sequenceResults"]["sequence"]["matchedEvents"], json!([]));
        assert_eq!(r["arbiterMetadata"]["shouldOutput"], false);
        let mut universal = vec![0.0; 8];
        universal[0] = 1.0;
        let (_, r) = send(
            &app,
            "POST",
            "/api/engine/process",
            Some(json!({ "vector": universal })),
        )
        .await;
        assert_eq!(r["result"]["outputs"], json!([]));

        // No state changed while inhibited: once it flows, start then finish fires.
        send(
            &app,
            "DELETE",
            "/api/engine/config/transitionsInhibited",
            None,
        )
        .await;
        send(
            &app,
            "POST",
            &format!("/api/machines/{id}/process"),
            Some(process(1.0)),
        )
        .await;
        let (_, r) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/process"),
            Some(process(0.0)),
        )
        .await;
        assert_eq!(r["machineOutput"]["vector"], json!([1]));
    }

    #[test]
    fn numbers_take_the_ecmascript_form() {
        for (value, wire) in [
            (1.0, "1"),
            (-3.0, "-3"),
            (0.0, "0"),
            (-0.0, "0"),
            (0.5, "0.5"),
            (-3.25, "-3.25"),
            (100.0, "100"),
            (0.1 + 0.2, "0.30000000000000004"),
            (1234567.0, "1234567"),
            (1.5e-6, "0.0000015"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (2.5e-7, "2.5e-7"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (f64::NAN, "null"),
        ] {
            assert_eq!(ecmascript_number(value), wire, "{value:e}");
        }
    }

    #[tokio::test]
    async fn the_wire_carries_integral_values_as_integers() {
        let (app, id) = loaded_app();
        let uri = format!("/api/machines/{id}/process");
        let request = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "inputEvent": [1.0] }).to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains(r#""inputEvent":[1]"#), "{text}");
        assert!(!text.contains("1.0"), "{text}");
        // A fraction keeps its digits.
        let (_, config) = send(&app, "GET", "/api/config", None).await;
        assert_eq!(config["matchThreshold"], json!(0.5));
    }

    /// Every RE route is now served (the snapshot routes were the last), so
    /// the unsupported fallback has nothing left to declare on the RE; an
    /// unknown route is the router's own 404 or 405, never a declaration.
    #[tokio::test]
    async fn every_specified_re_route_is_served() {
        let (app, id) = loaded_app();
        for (method, uri) in [
            ("POST", "/api/runtime/snapshot"),
            ("GET", "/api/runtime/snapshots"),
            ("POST", "/api/runtime/restore"),
            ("DELETE", "/api/runtime/snapshot/abc"),
        ] {
            let (status, body) = send(&app, method, uri, Some(json!({}))).await;
            assert_ne!(
                status,
                StatusCode::NOT_IMPLEMENTED,
                "{method} {uri}: {body}"
            );
            assert!(
                body.get("participation").is_none(),
                "{method} {uri}: {body}"
            );
        }
        // A served route still answers, and anything the spec does not define
        // is the router's own 404 or 405, not a declaration.
        let (status, _) = send(&app, "GET", &format!("/api/machines/{id}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = send(&app, "GET", "/api/not-in-the-spec", None).await;
        assert_eq!((status, body), (StatusCode::NOT_FOUND, Value::Null));
        let (status, body) = send(&app, "PATCH", "/api/engine/reset", None).await;
        assert_eq!(
            (status, body),
            (StatusCode::METHOD_NOT_ALLOWED, Value::Null)
        );
        // The engine answers for its own routes only, not the PE's.
        let (status, _) = send(&app, "GET", "/api/sources", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Runtime snapshots (RealityEngine_CI#287, #81): a snapshot over the
    /// retained steps round-trips through a reset (same digest, same next
    /// OSRE as an engine that was never reset), a tampered body is refused
    /// 422, another corpus 409, a span outside retention 410, and an unknown
    /// id 404.
    #[tokio::test]
    async fn a_snapshot_round_trips_through_a_reset() {
        let (app, _) = loaded_app();
        let push = |v: f64| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    "POST",
                    "/api/perceive",
                    Some(json!({ "vector": [v] })),
                )
                .await
                .1
            }
        };
        let (status, body) = send(&app, "POST", "/api/runtime/snapshot", Some(json!({}))).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::GONE, json!("no step is retained"))
        );
        push(1.0).await; // step 0: `finish` armed
        let (status, taken) = send(&app, "POST", "/api/runtime/snapshot", Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{taken}");
        let id = taken["id"].as_str().unwrap().to_owned();
        assert_eq!(taken["digest"], json!(format!("sha256:{id}")));
        assert_eq!(taken["span"], json!({ "from": 0, "to": 0 }));
        let (_, snap) = send(&app, "GET", &format!("/api/runtime/snapshot/{id}"), None).await;
        assert_eq!(snap["format"], "re-snapshot/1");
        assert_eq!(snap["kline"]["activeAfter"][0]["event"], "finish", "{snap}");
        let (_, listed) = send(&app, "GET", "/api/runtime/snapshots", None).await;
        assert_eq!(listed["snapshots"][0]["id"], json!(id));
        // Nearest (#900): its own state finds it; malformed input is 422.
        let state = &snap["kline"]["pairs"][0]["isre"];
        let (status, near) = send(
            &app,
            "POST",
            "/api/runtime/snapshots/nearest",
            Some(json!({ "isre": { "length": state["length"], "nonZero": state["nonZero"] } })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{near}");
        assert_eq!(near["snapshots"][0]["id"], json!(id), "{near}");
        assert_eq!(near["snapshots"][0]["score"], json!(1), "{near}");
        for bad in [json!({ "isre": "x" }), json!({ "isre": state, "limit": 0 })] {
            let (status, _) = send(&app, "POST", "/api/runtime/snapshots/nearest", Some(bad)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }

        // Never reset: step 1 with 0 fires `finish`.
        let reference = push(0.0).await;
        send(&app, "POST", "/api/engine/reset", Some(json!({}))).await;
        let (status, restored) = send(
            &app,
            "POST",
            "/api/runtime/restore",
            Some(json!({ "id": id })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{restored}");
        assert_eq!(restored, json!({ "digest": snap["digest"], "step": 0 }));
        let replayed = push(0.0).await;
        assert_eq!(replayed["stepNumber"], reference["stepNumber"]);
        // A restored event starts a fresh predecessor chain (SURFACE_SPEC
        // "Restore"): the OSRE values match; provenance does not carry.
        for key in ["region", "values", "sequenceIds"] {
            assert_eq!(
                replayed["mergeBatch"][0][key], reference["mergeBatch"][0][key],
                "{key}"
            );
        }

        let mut tampered = snap.clone();
        tampered["kline"]["span"]["to"] = json!(9);
        let (status, _) = send(
            &app,
            "POST",
            "/api/runtime/restore",
            Some(json!({ "snapshot": tampered })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let mut other = snap.clone();
        other["corpus"]["fingerprint"] = json!("0");
        other["digest"] = json!(snapshot::digest_of(&other));
        let (status, body) = send(
            &app,
            "POST",
            "/api/runtime/restore",
            Some(json!({ "snapshot": other })),
        )
        .await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::CONFLICT, json!("corpus mismatch"))
        );
        let (status, _) = send(
            &app,
            "POST",
            "/api/runtime/snapshot",
            Some(json!({ "from": 99 })),
        )
        .await;
        assert_eq!(status, StatusCode::GONE);
        let (status, _) = send(&app, "GET", "/api/runtime/snapshot/abc", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) =
            send(&app, "DELETE", &format!("/api/runtime/snapshot/{id}"), None).await;
        assert_eq!((status, body), (StatusCode::OK, json!({ "deleted": id })));
    }

    /// The test machine, renamed and writing `value` to the same output cell.
    fn rival(name: &str, value: f64) -> Value {
        let mut definition = machine_definition();
        definition["machine"]["name"] = json!(name);
        // `join` keeps the magnitude; the default `or` folds to presence.
        definition["machine"]["outputMergeTransformation"] = json!("join");
        definition["machine"]["sequences"][0]["events"][1]["outputEvents"][0]["vector"] =
            json!([value]);
        definition
    }

    #[tokio::test]
    async fn a_step_commits_its_isre_and_osre_and_publishes_the_pair() {
        let (app, id) = loaded_app();
        // Step 0 arms `finish`; nothing is output.
        let (status, step0) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{step0}");
        assert_eq!(step0["stepNumber"], 0);
        assert_eq!(step0["mergeBatch"], json!([]));
        assert_eq!(step0["eventBus"], json!([]));
        assert_eq!(step0["machineResults"][&id]["machineName"], "two-step");
        assert_eq!(step0["machineResults"][&id]["outputRegion"], Value::Null);
        assert!(
            step0["machineResults"][&id]["transitionResult"]
                .get("machineId")
                .is_none()
        );
        assert_eq!(
            step0["activeRegions"],
            json!([{ "offset": 0, "length": 1, "machineId": id, "type": "input" }])
        );
        // Step 1 fires it: cell 1 is written.
        let (_, step1) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        assert_eq!(step1["stepNumber"], 1);
        assert_eq!(
            step1["mergeBatch"][0]["region"],
            json!({ "offset": 1, "length": 1 })
        );
        assert_eq!(step1["mergeBatch"][0]["values"], json!([1]));
        assert_eq!(step1["mergeBatch"][0]["sequenceIds"], json!(["sequence"]));
        assert_eq!(step1["perceptualSpace"][1], 1);
        assert_eq!(step1["perceptualSpaceIsDebugProjection"], true);

        let (status, pair) = send(&app, "GET", "/api/engine/steps/0/pair", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            pair,
            json!({ "stepNumber": 0,
            "isre": { "stepNumber": 0, "length": 8, "nonZero": [{ "index": 0, "value": 1 }] },
            "osre": { "stepNumber": 0, "length": 8, "nonZero": [] } })
        );
        let (_, pair) = send(&app, "GET", "/api/engine/steps/1/pair", None).await;
        assert_eq!(pair["isre"]["nonZero"], json!([]));
        assert_eq!(pair["osre"]["nonZero"], json!([{ "index": 1, "value": 1 }]));

        let (_, history) = send(&app, "GET", "/api/engine/osre-history?from=1", None).await;
        assert_eq!(history["history"].as_array().unwrap().len(), 1);
        let (_, history) = send(&app, "GET", "/api/engine/isre-history?limit=1", None).await;
        assert_eq!(history["history"][0]["stepNumber"], 0);
        assert_eq!(history["history"].as_array().unwrap().len(), 1);

        // commit ticked once per committed step; lamport also ticks on every
        // receive and send, so it is at least commit (#600).
        let (_, clock) = send(&app, "GET", "/api/engine/clock", None).await;
        assert_eq!(
            (clock["commit"].clone(), clock["step"].clone()),
            (json!(2), json!(1))
        );
        assert!(clock["lamport"].as_u64().unwrap() >= 2, "{clock}");
        // A reset restarts the numbering and the histories; the clock keeps its
        // lamport and commit.
        let kept = (clock["lamport"].clone(), clock["commit"].clone());
        send(&app, "POST", "/api/engine/reset", None).await;
        let (_, clock) = send(&app, "GET", "/api/engine/clock", None).await;
        assert_eq!(
            (
                clock["lamport"].clone(),
                clock["commit"].clone(),
                clock["step"].clone()
            ),
            (kept.0, kept.1, json!(-1))
        );
        let (status, _) = send(&app, "GET", "/api/engine/steps/0/pair?timeoutMs=0", None).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        let (_, step) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "sparseVector": [{ "index": 0, "value": 1 }] })),
        )
        .await;
        assert_eq!(step["stepNumber"], 0);
    }

    /// The test machine with governance: two sequences firing on the same
    /// step, GREEN and RED, so the join has to choose.
    fn governed() -> Value {
        let mut definition = machine_definition();
        let mut red = definition["machine"]["sequences"][0].clone();
        red["id"] = json!("alarm");
        red["deprecatedAt"] = json!("2026-01-01");
        red["replacedBy"] = json!("sequence");
        red["events"][1]["outputEvents"][0]["metadata"] = json!({ "action": "page-now" });
        definition["machine"]["sequences"]
            .as_array_mut()
            .unwrap()
            .push(red);
        definition["machine"]["metadata"] = json!({
            "governance": {
                "ownerTeam": "plant-ops", "runbook": "https://runbooks/x",
                "contact": { "primary": "ops@example.org" },
                "sla": { "error": 900, "info": null }
            },
            "triggerConfig": { "rules": [
                { "sequenceId": "sequence", "outputMatches": [1], "ragStatusCode": "GREEN",
                  "processStatus": "info", "description": "fine" },
                { "sequenceId": "alarm", "outputMatches": [1], "ragStatusCode": "RED",
                  "processStatus": "error", "governance": { "ownerTeam": "night-shift" } }
            ] }
        });
        definition
    }

    #[tokio::test]
    async fn governance_joins_the_contributors_and_marks_deprecation() {
        let mut engine = Engine::new(8);
        engine.load_machine(governed()).unwrap();
        let app = app(engine);
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let (_, step) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        let op = &step["mergeBatch"][0];
        assert_eq!(op["sequenceIds"], json!(["alarm", "sequence"]));
        let governance = &op["governance"];
        // RED beats GREEN; the decision travels whole, with the winner's action.
        assert_eq!(governance["sequenceId"], "alarm");
        assert_eq!(governance["ragStatusCode"], "RED");
        assert_eq!(governance["actionCode"], "page-now");
        assert_eq!(
            governance["ownerTeam"], "night-shift",
            "the rule override wins"
        );
        assert_eq!(
            governance["runbook"], "https://runbooks/x",
            "the machine default fills the rest"
        );
        assert_eq!(governance["slaSeconds"], 900);
        assert_eq!(
            governance["contact"],
            json!({ "primary": "ops@example.org" })
        );
        assert_eq!(governance["escalationPolicy"], Value::Null);
        assert_eq!(governance["source"], "rule-with-override");
        assert_eq!(governance["hasMachineGovernance"], true);
        assert!(
            governance.get("description").is_none(),
            "absent when the rule has none"
        );
        assert_eq!(op["deprecation"]["since"], "2026-01-01");
        assert_eq!(op["deprecation"]["replacedBy"], "sequence");
        assert!(op["deprecation"]["ageDays"].as_i64().unwrap() > 0);

        // The counters: one joined decision for the operation, one fire for
        // the deprecated sequence's asserted output.
        let request = Request::builder()
            .uri("/api/metrics")
            .body(Body::empty())
            .unwrap();
        let bytes = to_bytes(
            app.clone().oneshot(request).await.unwrap().into_body(),
            usize::MAX,
        )
        .await
        .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let line = |prefix: &str, labels: &[&str]| {
            text.lines()
                .find(|l| l.starts_with(prefix) && labels.iter().all(|label| l.contains(label)))
                .unwrap_or_else(|| panic!("no {prefix} {labels:?} in\n{text}"))
                .to_owned()
        };
        assert!(
            line(
                "ces_paging_decisions_total{",
                &[
                    "owner_team=\"night-shift\"",
                    "process_status=\"error\"",
                    "rag_status_code=\"RED\""
                ],
            )
            .ends_with(" 1")
        );
        assert!(
            line(
                "ces_deprecated_fires_total{",
                &["sequence=\"alarm\"", "replaced_by=\"sequence\""],
            )
            .ends_with(" 1")
        );
    }

    #[tokio::test]
    async fn an_event_bus_write_latches_into_later_steps() {
        let mut engine = Engine::new(8);
        let producer = engine.load_machine(machine_definition()).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut meta = rival("meta", 1.0);
        meta["machine"]["perceptualMapping"] = json!({
            "input": { "offset": 6, "length": 1 }, "output": { "offset": 7, "length": 1 } });
        meta["machine"]["metadata"] = json!({ "compose": { "subscriptions": [
            { "producerMachineId": producer, "producerSequenceId": "sequence", "bitOffset": 6 } ] } });
        engine.load_machine(meta).unwrap();
        let app = app(engine);
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let (_, fired) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        assert_eq!(fired["eventBus"][0]["producerSequenceId"], "sequence");
        assert_eq!(fired["eventBus"][0]["bitOffset"], 6);
        assert_eq!(
            fired["eventBus"][0]["provenance"],
            json!(["start", "finish"])
        );
        assert_eq!(
            fired["perceptualSpace"][6], 1,
            "written after OSRE, into the space"
        );
        let (_, pair) = send(&app, "GET", "/api/engine/steps/1/pair", None).await;
        assert!(
            !pair["osre"]["nonZero"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["index"] == 6)
        );
        // The bit reaches the machines next step, over a caller's zeros.
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        let (_, pair) = send(&app, "GET", "/api/engine/steps/2/pair", None).await;
        assert!(
            pair["isre"]["nonZero"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["index"] == 6)
        );
        // A reset unlatches it.
        send(&app, "POST", "/api/engine/reset", None).await;
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        let (_, pair) = send(&app, "GET", "/api/engine/steps/0/pair", None).await;
        assert_eq!(pair["isre"]["nonZero"], json!([]));
    }

    #[tokio::test]
    async fn a_pair_waiter_wakes_at_the_completion_point() {
        let (app, _) = loaded_app();
        let waiter = tokio::spawn({
            let app = app.clone();
            async move { send(&app, "GET", "/api/engine/steps/0/pair?timeoutMs=5000", None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !waiter.is_finished(),
            "the waiter answered before step 0 existed"
        );
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let (status, pair) = waiter.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pair["stepNumber"], 0);
    }

    #[tokio::test]
    async fn the_pair_route_answers_every_status() {
        let (app, _) = loaded_app();
        for (uri, status) in [
            ("/api/engine/steps/x/pair", StatusCode::BAD_REQUEST),
            ("/api/engine/steps/-1/pair", StatusCode::BAD_REQUEST),
            (
                "/api/engine/steps/0/pair?timeoutMs=60001",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/engine/steps/0/pair?timeoutMs=abc",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/engine/steps/0/pair?timeoutMs=0",
                StatusCode::REQUEST_TIMEOUT,
            ),
        ] {
            let (got, body) = send(&app, "GET", uri, None).await;
            assert_eq!(got, status, "{uri}: {body}");
            assert!(body["error"].is_string(), "{uri}: {body}");
        }
        // Past the 1024-entry capacity, step 0 is resolved and gone.
        for _ in 0..1025 {
            send(&app, "POST", "/api/perceive", Some(json!({ "vector": [0], "includeMachineResults": false, "includePerceptualSpace": false }))).await;
        }
        let (status, body) = send(&app, "GET", "/api/engine/steps/0/pair?timeoutMs=0", None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::GONE, json!("step 0 is no longer retained"))
        );
        let (status, _) = send(&app, "GET", "/api/engine/steps/1/pair?timeoutMs=0", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn perceive_takes_one_input_and_honours_the_include_flags() {
        let (app, _) = loaded_app();
        let (status, body) = send(&app, "POST", "/api/perceive", Some(json!({}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "Provide exactly one of: vector, sparseVector, domainVectors"
        );
        let (_, step) = send(&app, "POST", "/api/perceive", Some(json!({ "domainVectors": [{ "offset": 0, "values": [1] }], "compact": true, "includePerceptualSpace": false, "includeActiveRegions": false }))).await;
        let keys: Vec<&str> = step
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "clock",
                "corpus",
                "eventBus",
                "klines",
                "mergeBatch",
                "redeployed",
                "stepNumber",
                "timestamp"
            ]
        );
    }

    #[tokio::test]
    async fn a_contended_cell_resolves_and_the_batch_is_in_canonical_order() {
        let mut engine = Engine::new(8);
        engine.load_machine(rival("zulu", 1.0)).unwrap();
        engine.load_machine(rival("alpha", 3.0)).unwrap();
        let app = app(engine);
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let (_, step) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [0] })),
        )
        .await;
        let names: Vec<&str> = step["mergeBatch"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["machineName"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["alpha", "zulu"]);
        // Both write cell 1; PRECEDENCE between equal-rank machines keeps the larger.
        let (_, pair) = send(&app, "GET", "/api/engine/steps/1/pair", None).await;
        assert_eq!(pair["osre"]["nonZero"], json!([{ "index": 1, "value": 3 }]));
    }

    /// SURFACE_SPEC.md, "Arbitration retention and the instance clock": the
    /// legacy object while off; retained steps keyed by step, under their clock,
    /// in the window, while on; the five `?step=N` answers; a reset drops them.
    #[tokio::test]
    async fn arbitration_records_are_retained_by_step_under_the_clock() {
        let mut engine = Engine::new(8);
        engine.load_machine(rival("zulu", 1.0)).unwrap();
        engine.load_machine(rival("alpha", 3.0)).unwrap();
        let app = app(engine);
        let push = |vector: f64| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    "POST",
                    "/api/perceive",
                    Some(json!({ "vector": [vector] })),
                )
                .await
            }
        };
        let config = |name: &str, value: Value| {
            let app = app.clone();
            let uri = format!("/api/engine/config/{name}");
            async move { send(&app, "PUT", &uri, Some(json!({ "value": value }))).await }
        };
        let read = |query: &str| {
            let app = app.clone();
            let uri = format!("/api/arbitration{query}");
            async move { send(&app, "GET", &uri, None).await }
        };

        // Off: the legacy object, the latest step only.
        push(1.0).await;
        push(0.0).await;
        let (status, legacy) = read("").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(legacy["count"], json!(1));
        let record = &legacy["records"][0];
        assert_eq!(
            (record["instant"].clone(), record["cell"].clone()),
            (json!(1), json!(1))
        );
        assert_eq!(record["rule"], "PRECEDENCE");
        assert_eq!(record["resolved"], json!(3));
        let origins: Vec<&str> = record["contributors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["cesId"].as_str().unwrap())
            .collect();
        assert_eq!(origins, ["sequence", "sequence"]);
        assert_eq!(record["contributors"][0]["determinism"], "deterministic");
        assert_eq!(record["contributors"][0]["outputVectorId"], "0");
        assert_eq!(
            record["suppressed"][0]["value"],
            json!(1),
            "the smaller writer is set aside"
        );
        let (status, _) = read("?step=1").await;
        assert_eq!(status, StatusCode::CONFLICT);

        // On: retained from the next step, keyed by step, under its clock.
        config("arbitrationRetention", json!(true)).await;
        assert_eq!(
            read("").await.1,
            json!([]),
            "nothing retained before it was on"
        );
        let (status, _) = read("?step=1").await;
        assert_eq!(status, StatusCode::GONE, "ran before retention was on");
        push(1.0).await;
        push(0.0).await;
        let (_, steps) = read("").await;
        assert_eq!(
            steps.as_array().unwrap().len(),
            1,
            "the default window is one"
        );
        assert_eq!(steps[0]["clock"]["step"], json!(3));
        let (_, mut clock) = send(&app, "GET", "/api/engine/clock", None).await;
        clock.as_object_mut().unwrap().remove("headers");
        assert_eq!(steps[0]["clock"], clock, "the clock it committed at");
        config("arbitrationWindow", json!(2)).await;
        push(1.0).await;
        let (_, steps) = read("").await;
        let numbers: Vec<_> = steps
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["clock"]["step"].clone())
            .collect();
        assert_eq!(numbers, [json!(3), json!(4)], "oldest first");
        assert_eq!(read("?step=4").await.0, StatusCode::OK);
        assert_eq!(read("?step=9").await.0, StatusCode::NOT_FOUND);
        assert_eq!(read("?step=-1").await.0, StatusCode::BAD_REQUEST);
        for bad in [json!(-1), json!(1025), json!(1.5), json!(true)] {
            assert_eq!(
                config("arbitrationWindow", bad.clone()).await.0,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
        config("arbitrationWindow", json!(1)).await;
        assert_eq!(
            read("?step=3").await.0,
            StatusCode::GONE,
            "narrowing evicts at once"
        );

        // A reset drops every retained step and the latest records; the
        // lamport keeps counting.
        let lamport = clock["lamport"].as_u64().unwrap();
        send(&app, "POST", "/api/engine/reset", None).await;
        assert_eq!(read("").await.1, json!([]));
        assert_eq!(read("?step=0").await.0, StatusCode::NOT_FOUND);
        push(1.0).await;
        let (_, steps) = read("").await;
        assert_eq!(steps[0]["clock"]["step"], json!(0));
        assert!(steps[0]["clock"]["lamport"].as_u64().unwrap() > lamport);
        // Off again: the escape drops what was kept.
        config("arbitrationRetention", json!(false)).await;
        assert!(read("").await.1["records"].is_array());
    }

    #[tokio::test]
    async fn clock_reports_the_instance_and_no_committed_step() {
        let (app, id) = loaded_app();
        let (status, before) = send(&app, "GET", "/api/engine/clock", None).await;
        assert_eq!(status, StatusCode::OK);
        let instance = before["instance"].as_str().unwrap();
        assert!(instance_clock::canonical_uuid(instance), "{instance}");
        assert_eq!(
            (&before["lamport"], &before["commit"]),
            (&json!(0), &json!(0))
        );
        assert_eq!(before["step"], -1);
        // Neither process route commits a step, and a reset leaves the clock.
        let uri = format!("/api/machines/{id}/process");
        send(&app, "POST", &uri, Some(json!({ "inputEvent": [1.0] }))).await;
        send(
            &app,
            "POST",
            "/api/engine/process",
            Some(json!({ "inputEvent": [1.0] })),
        )
        .await;
        send(&app, "POST", "/api/engine/reset", None).await;
        let (_, mut after) = send(&app, "GET", "/api/engine/clock", None).await;
        // `headers` counts the requests in between; the clock itself is unmoved.
        let mut before = before;
        before.as_object_mut().unwrap().remove("headers");
        after.as_object_mut().unwrap().remove("headers");
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn metrics_report_ces_coverage_and_survive_reset() {
        let (app, id) = loaded_app();
        for v in [1.0, 0.0] {
            send(
                &app,
                "POST",
                &format!("/api/machines/{id}/process"),
                Some(json!({ "inputEvent": [v] })),
            )
            .await;
        }
        send(&app, "POST", "/api/engine/reset", None).await;
        let request = Request::builder()
            .uri("/api/metrics")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let text = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let labels = format!("machine=\"two-step\",machine_id=\"{id}\"");
        for line in [
            "ces_machines_total{runtime=\"rust\"} 1".to_owned(),
            "ces_vectors_total{runtime=\"rust\"} 2".to_owned(),
            format!("ces_machine_steps_total{{runtime=\"rust\",{labels}}} 2"),
            format!(
                "ces_vector_matched_total{{runtime=\"rust\",{labels},sequence=\"sequence\",vector=\"start\"}} 1"
            ),
            format!(
                "ces_sequence_outputs_total{{runtime=\"rust\",{labels},sequence=\"sequence\"}} 1"
            ),
            format!("ces_unfired_sequences{{runtime=\"rust\",{labels}}} 0"),
            format!("ces_unfired_vectors{{runtime=\"rust\",{labels}}} 0"),
            "re_runtime_required_dimension{runtime=\"rust\"} 2".to_owned(),
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing `{line}` in\n{text}"
            );
        }
        // phaseDetail is off, so its phases are absent rather than zero; the
        // gauge saying so is always there.
        assert!(!text.contains("re_step_phase_seconds_total"), "{text}");
        assert!(
            text.contains("re_step_phase_detail{runtime=\"rust\"} 0"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "ces_deprecated_fires_total{{runtime=\"rust\",{labels}}} 0"
            )),
            "the zero baseline: {text}"
        );
    }

    #[tokio::test]
    async fn config_reports_the_canonical_keys() {
        let app = app(Engine::new(8));
        let (status, config) = send(&app, "GET", "/api/config", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            config,
            json!({
                "eventDimension": 8,
                "matchThreshold": 0.5,
                "qdrantUrl": "http://localhost:4333",
                "collectionName": "reality-events",
            })
        );
    }

    /// SURFACE_SPEC.md, "PUT /api/config/dimension is read-only downward".
    #[tokio::test]
    async fn put_dimension_is_read_only_downward() {
        // machine_definition() maps input [0:1] and output [1:2]: it requires 2.
        let mut engine = Engine::new(4);
        engine.load_machine(machine_definition()).unwrap();
        let app = app(engine);
        let width = |app: Router| async move {
            send(&app, "GET", "/api/config", None).await.1["eventDimension"].clone()
        };

        for (uri, wanted) in [
            (
                "/api/config/dimension",
                "dimension query parameter is required",
            ),
            (
                "/api/config/dimension?dimension=wide",
                "dimension must be an integer",
            ),
            (
                "/api/config/dimension?dimension=1",
                "below the 2 the resident corpus requires",
            ),
            (
                "/api/config/dimension?dimension=3",
                "below the 4 this engine already holds",
            ),
        ] {
            let (status, body) = send(&app, "PUT", uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            let error = body["error"].as_str().unwrap();
            assert!(error.contains(wanted), "{uri}: {error}");
            assert_eq!(width(app.clone()).await, 4, "{uri} must not mutate");
        }

        let (status, body) = send(&app, "PUT", "/api/config/dimension?dimension=16", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "success": true, "dimension": 16, "requiredDimension": 2 })
        );
        assert_eq!(width(app.clone()).await, 16);

        // At the width already held: applied, nothing changes.
        let (status, body) = send(&app, "PUT", "/api/config/dimension?dimension=16", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["dimension"], 16);
    }

    #[tokio::test]
    async fn put_threshold_is_stored_and_reported() {
        let app = app(Engine::new(8));
        let (status, body) = send(&app, "PUT", "/api/config/threshold?threshold=0.7", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "success": true, "threshold": 0.7 }));
        assert_eq!(
            send(&app, "GET", "/api/config", None).await.1["matchThreshold"],
            0.7
        );

        // No parameter changes nothing; an unparseable one is refused.
        let (_, body) = send(&app, "PUT", "/api/config/threshold", None).await;
        assert_eq!(body["threshold"], 0.7);
        // SURFACE_SPEC.md: present but not a whole finite number is a 400.
        for invalid in ["high", "0.7abc", "nan", "inf"] {
            let uri = format!("/api/config/threshold?threshold={invalid}");
            let (status, body) = send(&app, "PUT", &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
            assert!(body["error"].is_string(), "{invalid}: {body}");
        }
        assert_eq!(
            send(&app, "GET", "/api/config", None).await.1["matchThreshold"],
            0.7
        );
    }

    #[tokio::test]
    async fn transition_responses_use_the_canonical_input_key() {
        let mut engine = Engine::new(8);
        let id = engine.load_machine(machine_definition()).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let result = engine.process_machine(&id, &[1.0]).unwrap();
        assert_eq!(result["inputEvent"], json!([1.0]));
        assert!(result.get("inputVector").is_none());
    }

    #[tokio::test]
    async fn api_accepts_machines_and_processes_transitions() {
        let app = app(Engine::new(8));
        let invalid_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/machines")
                    .header("content-type", "application/json")
                    .body(Body::from("{"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/machines")
                    .header("content-type", "application/json")
                    .body(Body::from(machine_definition().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let registered: Value = serde_json::from_slice(&body).unwrap();
        let machine_id = registered["machine"]["id"].as_str().unwrap();

        for (vector, expecting_output) in [(json!([1.0]), false), (json!([0.0]), true)] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/machines/{machine_id}/process"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({ "inputEvent": vector.clone() }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            // The transition result itself, at the top level, as the engines answer.
            let result: Value = serde_json::from_slice(&body).unwrap();
            // Echoed in the engines' number form: the input's numbers, as
            // ECMAScript writes them (#33).
            assert_eq!(
                ecmascript_json(&result["inputEvent"]).unwrap(),
                ecmascript_json(&vector).unwrap()
            );
            if expecting_output {
                assert_eq!(result["machineOutput"]["vector"][0], 1.0);
            } else {
                assert!(result["machineOutput"].is_null());
            }
        }

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/engine/reset?clearAudit=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/engine/history")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let history: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(history["history"], json!([]));
    }

    #[test]
    fn duplicate_machine_names_are_versioned_and_regions_reallocated() {
        let mut engine = Engine::new(8);
        let first = engine.load_machine(machine_definition()).unwrap();
        let second = engine.load_machine(machine_definition()).unwrap();
        assert_eq!(first["name"], "two-step");
        assert_eq!(second["name"], "two-step v2");
        assert_ne!(first["id"], second["id"]);
        assert_eq!(second["perceptualMapping"]["input"]["offset"], 8);
        assert_eq!(second["perceptualMapping"]["output"]["offset"], 9);
    }

    #[test]
    fn canonical_keys_load_every_event() {
        let loaded = Engine::new(8).load_machine(machine_definition()).unwrap();
        assert_eq!(loaded["totalEvents"], 2);
    }

    #[test]
    fn retired_event_keys_are_rejected_by_name() {
        // (the retired key, a mutation that writes the fixture with it)
        type Case = (&'static str, fn(&mut Value));
        let cases: [Case; 4] = [
            ("vectors", |m| {
                let sequence = &mut m["machine"]["sequences"][0];
                let events = sequence.as_object_mut().unwrap().remove("events").unwrap();
                sequence["vectors"] = events;
            }),
            ("outputVectors", |m| {
                let event = &mut m["machine"]["sequences"][0]["events"][1];
                let outputs = event
                    .as_object_mut()
                    .unwrap()
                    .remove("outputEvents")
                    .unwrap();
                event["outputVectors"] = outputs;
            }),
            ("nextVectorIds", |m| {
                let event = &mut m["machine"]["sequences"][0]["events"][0];
                let next = event
                    .as_object_mut()
                    .unwrap()
                    .remove("nextEventIds")
                    .unwrap();
                event["nextVectorIds"] = next;
            }),
            ("vectors", |m| {
                m["machine"]["inputSequences"] = json!([{ "name": "legacy", "vectors": [[1]] }]);
            }),
        ];
        for (retired, make_legacy) in cases {
            let mut definition = machine_definition();
            make_legacy(&mut definition);
            let error = Engine::new(8).load_machine(definition).err().unwrap();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert!(
                error.message.contains(&format!("`{retired}`")),
                "{retired}: {}",
                error.message
            );
        }
    }

    #[test]
    fn a_sequence_without_events_is_a_load_error() {
        let mut definition = machine_definition();
        definition["machine"]["sequences"][0]["events"] = json!([]);
        let error = Engine::new(8).load_machine(definition).err().unwrap();
        assert!(error.message.contains("has no events"), "{}", error.message);
    }

    #[test]
    fn a_failing_machine_file_is_named() {
        let directory = std::env::temp_dir().join(new_machine_id());
        fs::create_dir_all(&directory).unwrap();
        let mut legacy = machine_definition();
        legacy["machine"]["sequences"][0]["events"] = json!([]);
        fs::write(directory.join("broken.json"), legacy.to_string()).unwrap();

        let error = Engine::new(8).load_directory(&directory).err().unwrap();
        fs::remove_dir_all(&directory).unwrap();
        assert!(error.message.contains("broken.json"), "{}", error.message);
    }

    fn event_with(comparator: &str, value: f64, threshold: Option<f64>) -> Event {
        Event {
            id: "e".to_owned(),
            initial: true,
            active: true,
            elements: vec![Element {
                value,
                comparator: comparator.to_owned(),
                threshold,
                dont_care: false,
            }],
            outputs: Vec::new(),
            next_ids: Vec::new(),
            metadata: json!({}),
            was_just_matched: false,
            predecessor_chain: Vec::new(),
        }
    }

    /// SURFACE_SPEC.md § "Comparators", one non-binary input per rule.
    #[test]
    fn comparators_follow_the_engines() {
        // (comparator, value, threshold, input, accepts)
        let cases = [
            // gte binarizes both sides at t (default 0.5)
            ("gte", 1.0, None, 0.95, true),
            ("gte", 1.0, None, 0.4, false),
            ("gte", 0.0, None, 0.4, true),
            ("gte", 0.0, None, 1.0, false), // a 0 means "must be off", not "any input"
            ("gte", 1.0, Some(0.8), 0.7, false),
            ("gte", 1.0, Some(0.8), 0.85, true),
            // threshold: abs(value - input) <= t (default 0.1)
            ("threshold", 0.5, None, 0.55, true),
            ("threshold", 0.5, None, 0.7, false),
            ("threshold", 0.5, Some(0.3), 0.7, true),
            // pattern: 1 - abs(value - input) >= t (default 0.5)
            ("pattern", 1.0, None, 0.6, true),
            ("pattern", 1.0, None, 0.4, false),
            ("pattern", 1.0, Some(0.9), 0.85, false),
            // equals is exact; custom is its alias
            ("equals", 1.0, None, 1.0, true),
            ("equals", 1.0, None, 0.99, false),
            ("custom", 1.0, None, 0.99, false),
        ];
        for (comparator, value, threshold, input, accepts) in cases {
            let event = event_with(comparator, value, threshold);
            assert_eq!(
                event.matches(&[input], "gte", None),
                accepts,
                "{comparator} value {value} threshold {threshold:?} input {input}"
            );
        }
    }

    #[test]
    fn comparator_precedence_is_element_then_machine_then_gte() {
        // No element comparator: the machine's matchAlgorithm applies.
        let event = event_with("", 1.0, None);
        assert!(!event.matches(&[0.95], "equals", None));
        assert!(event.matches(&[0.95], "gte", None));
        // The element's own comparatorType wins over the machine's.
        let event = event_with("gte", 1.0, None);
        assert!(event.matches(&[0.95], "equals", None));

        // A matchAlgorithm on the event itself is not read, as in every engine.
        let mut definition = machine_definition();
        definition["machine"]["matchAlgorithm"] = json!("equals");
        let start = &mut definition["machine"]["sequences"][0]["events"][0];
        start["elements"] = json!([{ "value": 1 }]);
        start["matchAlgorithm"] = json!("gte");
        let mut engine = Engine::new(8);
        let id = engine.load_machine(definition).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let result = engine.process_machine(&id, &[0.95]).unwrap();
        assert!(
            result["sequenceResults"]["sequence"]["matchedEvents"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "machine-level equals applies, not the event's gte: {result}"
        );
    }

    #[test]
    fn declared_machine_ids_are_kept_when_available() {
        let mut definition = machine_definition();
        definition["id"] = json!("machine-declared");
        let loaded = Engine::new(8).load_machine(definition).unwrap();
        assert_eq!(loaded["id"], "machine-declared");
    }

    #[test]
    fn machine_files_load_recursively_with_file_stem_ids() {
        let directory = std::env::temp_dir().join(new_machine_id());
        let nested = directory.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            nested.join("fixture.json"),
            machine_definition().to_string(),
        )
        .unwrap();

        let mut engine = Engine::new(8);
        assert_eq!(engine.load_directory(&directory).unwrap(), 1);
        assert!(engine.machine("machine-fixture").is_some());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn canonical_machine_ids_match_the_engines() {
        assert_eq!(
            canonical_machine_id("AGX001_aquaculture-water-quality-stability"),
            "machine-agx001-aquaculture-water-quality-stability"
        );
        assert_eq!(canonical_machine_id("RS2"), "machine-rs2");
    }

    /// A corpus at `<root>/machines` with a nested and a top-level file, and a
    /// semantics manifest at `<root>/semantics` naming only the nested one.
    fn corpus_fixture() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(new_machine_id());
        let nested = root.join("machines").join("domains").join("energy");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(root.join("semantics")).unwrap();
        fs::write(
            nested.join("EGX_Test-One.json"),
            machine_definition().to_string(),
        )
        .unwrap();
        let mut top = machine_definition();
        top["machine"]["name"] = json!("top-level");
        fs::write(root.join("machines").join("Top.json"), top.to_string()).unwrap();
        fs::write(
            root.join("semantics").join("abox-manifest.json"),
            json!({ "machines": { "energy/EGX_Test-One": {
                "iri": "https://realityengine.example.org/machines/energy/EGX_Test-One#machine",
                "sha256": "abc123",
            } } })
            .to_string(),
        )
        .unwrap();
        root
    }

    #[tokio::test]
    async fn json_list_is_the_corpus_on_disk() {
        let root = corpus_fixture();
        let mut engine = Engine::new(8);
        engine.load_directory(&root.join("machines")).unwrap();
        let app = app(engine);
        let (status, body) = send(&app, "GET", "/api/machines/json/list", None).await;
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(status, StatusCode::OK);
        let rows = body["machines"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let nested = rows
            .iter()
            .find(|r| r["filename"] == "EGX_Test-One.json")
            .unwrap();
        assert_eq!(nested["relFile"], "domains/energy/EGX_Test-One.json");
        let mut keys: Vec<&str> = nested
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["filename", "relFile", "semanticsHash", "semanticsIri"],
            "a catalog of files: nothing read from inside them (RealityEngine_CI#677)"
        );
        assert_eq!(
            nested["semanticsIri"],
            "https://realityengine.example.org/machines/energy/EGX_Test-One#machine"
        );
        assert_eq!(nested["semanticsHash"], "abc123");
        let top = rows.iter().find(|r| r["filename"] == "Top.json").unwrap();
        assert_eq!(top["relFile"], "Top.json");
        assert!(
            top.get("semanticsHash").is_none(),
            "no manifest entry, no key: {top}"
        );
    }

    #[tokio::test]
    async fn json_name_loads_by_basename_and_replaces() {
        let root = corpus_fixture();
        let mut engine = Engine::new(8);
        engine.load_directory(&root.join("machines")).unwrap();
        let app = app(engine);

        let (status, body) = send(&app, "GET", "/api/machines/json/EGX_Test-One", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["success"], true);
        assert_eq!(body["machine"]["id"], "machine-egx-test-one");
        assert_eq!(body["machine"]["name"], "two-step");

        // Loading it again replaces the machine; it does not add a second.
        let (status, _) = send(&app, "GET", "/api/machines/json/EGX_Test-One.json", None).await;
        assert_eq!(status, StatusCode::OK);
        let (_, listed) = send(&app, "GET", "/api/machines", None).await;
        let ids: Vec<_> = listed["machines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(ids.contains(&"machine-egx-test-one".to_owned()), "{ids:?}");

        let (status, _) = send(&app, "GET", "/api/machines/json/Absent", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(&app, "GET", "/api/machines/json/..%2Fsecret", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        fs::remove_dir_all(&root).unwrap();
    }

    /// SURFACE_SPEC.md, "`/api/perceptual-simulation` has one behaviour on
    /// every runtime" (RealityEngine_CI#489).
    #[tokio::test]
    async fn a_perceptual_simulation_walks_its_committed_sequence() {
        let (app, id) = loaded_app();
        let sim = |route: &str| format!("/api/perceptual-simulation/{route}");
        // Nothing committed: a caller precondition, so 400, never 500.
        for route in ["step", "start", "configure/commit"] {
            let (status, body) = send(&app, "POST", &sim(route), None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
            assert!(body["error"].is_string(), "{route}: {body}");
        }
        let (_, body) = send(
            &app,
            "POST",
            &sim("configure/chunk"),
            Some(json!({ "events": [[1]] })),
        )
        .await;
        assert_eq!(body, json!({ "success": true, "bufferedEvents": 1 }));
        let (status, _) = send(&app, "POST", &sim("configure/commit"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "no region buffered yet");
        let chunk = json!({
            "events": [[0], [1]],
            "config": { "inputRegion": { "offset": 0, "length": 1 }, "stepDelayMs": 1, "maxSteps": 2 },
        });
        let (_, body) = send(&app, "POST", &sim("configure/chunk"), Some(chunk)).await;
        assert_eq!(body["bufferedEvents"], json!(3));
        let (_, body) = send(&app, "POST", &sim("configure/commit"), None).await;
        assert_eq!(body, json!({ "success": true }));

        // The walk writes sequence[n] at the region, over what step n-1 left.
        let (_, first) = send(&app, "POST", &sim("step"), None).await;
        assert_eq!(first["step"]["stepNumber"], json!(0));
        assert_eq!(
            first["step"]["machineResults"][&id]["inputEvent"],
            json!([1])
        );
        let (_, second) = send(&app, "POST", &sim("step"), None).await;
        assert_eq!(second["step"]["stepNumber"], json!(1));
        assert_eq!(second["step"]["perceptualSpace"][1], json!(1), "{second}");
        // maxSteps bounds the walk before the sequence's end.
        let (_, done) = send(&app, "POST", &sim("step"), None).await;
        assert_eq!(done, json!({ "done": true, "success": true }));
        let (_, state) = send(&app, "GET", &sim("state"), None).await;
        let state = &state["state"];
        assert_eq!(state["currentStep"], json!(2));
        assert_eq!(state["isRunning"], json!(false));
        assert_eq!(state["machines"][0]["id"], json!(id));
        assert_eq!(state["perceptualSpace"].as_array().unwrap().len(), 8);
        let (_, history) = send(&app, "GET", &sim("history"), None).await;
        let numbers: Vec<_> = history["history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["stepNumber"].clone())
            .collect();
        assert_eq!(numbers, [json!(1), json!(0)], "newest first");

        // The reset rewinds the walk and keeps it committed; start auto-plays
        // it to the end, and the run stops by itself.
        send(&app, "POST", &sim("reset"), None).await;
        let (_, state) = send(&app, "GET", &sim("state"), None).await;
        assert_eq!(state["state"]["currentStep"], json!(0));
        let (_, body) = send(&app, "POST", &sim("start"), None).await;
        assert_eq!(body, json!({ "success": true }));
        let mut state = Value::Null;
        for _ in 0..200 {
            state = send(&app, "GET", &sim("state"), None).await.1;
            if state["state"]["isRunning"] == json!(false) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(state["state"]["currentStep"], json!(2), "{state}");
        assert_eq!(state["state"]["isRunning"], json!(false));
    }

    #[tokio::test]
    async fn active_events_are_each_machines_running_reality_events() {
        let (app, id) = loaded_app();
        let active = |body: Value| -> Vec<String> {
            body["activeEvents"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    assert_eq!(entry["machineId"], json!(id));
                    assert_eq!(entry["sequenceId"], json!("sequence"));
                    assert_eq!(entry["vector"]["state"], json!("active"));
                    entry["vector"]["id"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        let (_, body) = send(&app, "GET", "/api/engine/active", None).await;
        assert_eq!(
            body["activeEvents"][0]["vector"]["elements"],
            json!([{ "value": 1, "comparatorType": "equals" }])
        );
        assert_eq!(active(body), ["start"]);
        send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        let (_, body) = send(&app, "GET", "/api/engine/active", None).await;
        // The initial event stays active; its successor joins it.
        assert_eq!(
            active(body),
            ["finish", "start"],
            "as the machine is running, not as registered"
        );
    }

    /// SURFACE_SPEC.md, "Streaming events": `data: <json>` per pushed step.
    #[tokio::test]
    async fn the_step_stream_carries_each_pushed_step() {
        use futures_util::StreamExt;
        let (app, _) = loaded_app();
        let request = Request::builder()
            .uri("/api/engine/stream")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let mut frames = response.into_body().into_data_stream();
        let mut text = String::new();
        let (_, pushed) = send(
            &app,
            "POST",
            "/api/perceive",
            Some(json!({ "vector": [1] })),
        )
        .await;
        while !text.contains("data: ") || !text.ends_with("\n\n") {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
                .await
                .expect("a step on the stream")
                .unwrap()
                .unwrap();
            text.push_str(std::str::from_utf8(&frame).unwrap());
        }
        assert!(text.starts_with(": connected\n\n"), "{text}");
        let data = text
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(data).unwrap(), pushed);
        assert!(
            !data.contains(".0,"),
            "ECMAScript numbers on the stream too: {data}"
        );
    }

    /// #20 workstream 3: the PE's SSE stream carries a state update for each
    /// change, as `GET /api/state` would answer it.
    #[tokio::test]
    async fn the_pe_event_stream_carries_state_updates() {
        use futures_util::StreamExt;
        let app = pe::pe_app(pe::PerceptionEngine::new(2));
        let request = Request::builder()
            .uri("/api/events")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let mut frames = response.into_body().into_data_stream();
        send(
            &app,
            "PATCH",
            "/api/config",
            Some(json!({ "matchAlgorithm": "equals" })),
        )
        .await;
        let mut text = String::new();
        while !text.contains("data: ") || !text.ends_with("\n\n") {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
                .await
                .expect("a state update on the stream")
                .unwrap()
                .unwrap();
            text.push_str(std::str::from_utf8(&frame).unwrap());
        }
        assert!(text.starts_with(": connected\n\n"), "{text}");
        let data: Value =
            serde_json::from_str(text.lines().find_map(|l| l.strip_prefix("data: ")).unwrap())
                .unwrap();
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(data, json!({ "type": "state-update", "state": state }));
        assert_eq!(data["state"]["assembledVector"], json!([0, 0]));
    }

    /// #13 slice 1: canonical order, the list and full forms, and the export
    /// as a corpus document.
    #[tokio::test]
    async fn machines_are_shown_in_canonical_order_and_exported_as_declared() {
        let mut engine = Engine::new(8);
        let mut zulu = rival("zulu", 1.0);
        zulu["machine"]["metadata"] = json!({ "domain": "a-domain" });
        zulu["machine"]["arbiterRule"] = json!("OR");
        zulu["machine"]["inputSequences"] = json!([{ "id": "seed", "events": [[1]] }]);
        engine.load_machine(zulu).unwrap();
        engine.load_machine(rival("alpha", 3.0)).unwrap();
        let app = app(engine);
        let (_, list) = send(&app, "GET", "/api/machines", None).await;
        let machines = list["machines"].as_array().unwrap();
        let names: Vec<&str> = machines
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["alpha", "zulu"], "no domain sorts before a-domain");
        let zulu = &machines[1];
        assert_eq!(
            zulu["sequences"],
            json!([{ "id": "sequence", "name": "unnamed", "initialEventIds": ["start"] }])
        );
        assert_eq!(
            zulu["metadata"]["inputSequences"][0]["id"], "seed",
            "stashed in metadata"
        );
        assert_eq!(zulu["arbiterRule"], "or");
        let id = zulu["id"].as_str().unwrap();

        let (_, detail) = send(&app, "GET", &format!("/api/machines/{id}"), None).await;
        let events = &detail["machine"]["sequences"][0]["events"];
        assert_eq!(events[1]["id"], "start");
        assert_eq!(events[1]["state"], "active");
        assert_eq!(
            detail["machine"]["sequences"][0]["outputEventIds"],
            json!(["finish"])
        );

        let (_, export) = send(&app, "GET", &format!("/api/machines/{id}/export"), None).await;
        assert_eq!(export["version"], "1.0.0");
        assert_eq!(export["machine"]["arbiterRule"], "OR");
        assert_eq!(export["machine"]["inputSequences"][0]["id"], "seed");
        assert!(
            export["machine"]["metadata"]
                .get("inputSequences")
                .is_none()
        );
        let (status, body) = send(&app, "GET", "/api/machines/nope/export", None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::NOT_FOUND, json!("Machine not found"))
        );

        // Both write the same cell, so neither's output overlaps the other's input.
        let (_, graph) = send(&app, "GET", "/api/machine-graph", None).await;
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(graph["edges"], json!([]));
    }

    /// #13 slice 2: what-if persists nothing, the universal drive advances,
    /// a checkpoint restores, PATCH keeps the machine's control state, and a
    /// definition that is not one is refused.
    #[tokio::test]
    async fn the_machine_family_drives_patches_and_restores() {
        let (app, id) = loaded_app();
        let active = |app: Router, id: String| async move {
            let (_, body) = send(&app, "GET", &format!("/api/machines/{id}"), None).await;
            body["machine"]["sequences"][0]["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["isActive"] == json!(true))
                .map(|e| e["id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let universal = json!({ "universalInputSpace": [1, 0, 0] });
        let (_, whatif) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/whatif-universal"),
            Some(universal.clone()),
        )
        .await;
        assert_eq!(
            whatif["sequenceResults"]["sequence"]["matchedEvents"],
            json!(["start"])
        );
        assert!(whatif.get("machineId").is_none());
        assert_eq!(
            active(app.clone(), id.clone()).await,
            ["start"],
            "a what-if persists nothing"
        );

        let (_, cp) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/checkpoints"),
            Some(json!({ "label": "start" })),
        )
        .await;
        let cp = cp["checkpointId"].as_str().unwrap().to_owned();
        let (_, list) = send(
            &app,
            "GET",
            &format!("/api/machines/{id}/checkpoints"),
            None,
        )
        .await;
        assert_eq!(list[0]["label"], "start");

        let (_, drive) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/process-universal"),
            Some(universal),
        )
        .await;
        assert_eq!(
            drive["inputEvent"],
            json!([1]),
            "sliced at the input region"
        );
        assert_eq!(active(app.clone(), id.clone()).await, ["finish", "start"]);
        send(
            &app,
            "POST",
            &format!("/api/machines/{id}/checkpoints/{cp}/restore"),
            None,
        )
        .await;
        assert_eq!(
            active(app.clone(), id.clone()).await,
            ["start"],
            "restored as it was running"
        );
        let (status, _) = send(
            &app,
            "POST",
            &format!("/api/machines/{id}/checkpoints/nope/restore"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, gone) = send(
            &app,
            "DELETE",
            &format!("/api/machines/{id}/checkpoints/{cp}"),
            None,
        )
        .await;
        assert_eq!(gone, json!({ "success": true }));

        send(
            &app,
            "PUT",
            "/api/engine/config/transitionsInhibited",
            Some(json!({ "machine": id, "value": true })),
        )
        .await;
        let (_, patched) = send(
            &app,
            "PATCH",
            &format!("/api/machines/{id}"),
            Some(json!({ "description": "d", "metadata": { "k": 1 } })),
        )
        .await;
        assert_eq!(patched["machine"]["description"], "d");
        assert_eq!(patched["machine"]["metadata"]["k"], json!(1));
        let (_, control) = send(&app, "GET", "/api/engine/config/transitionsInhibited", None).await;
        assert_eq!(
            control["value"][&id],
            json!(true),
            "PATCH keeps the machine's control state"
        );

        let (status, _) = send(
            &app,
            "PUT",
            &format!("/api/machines/{id}"),
            Some(json!({ "version": "1.0.0", "machine": 7 })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, imported) = send(
            &app,
            "POST",
            "/api/machines/json/import",
            Some(machine_definition()),
        )
        .await;
        assert_ne!(imported["machine"]["id"], json!(id), "import mints an id");
        let (_, all) = send(
            &app,
            "POST",
            "/api/machines/process-universal/all",
            Some(json!({ "universalInputSpace": [0] })),
        )
        .await;
        assert_eq!(all["results"].as_object().unwrap().len(), 2);
    }

    /// #46: the PE skeleton. State before any source or push, configuration,
    /// a layer-local reset, and every other PE route declared unsupported.
    #[tokio::test]
    async fn the_pe_skeleton_reports_state_and_declares_the_rest() {
        let app = pe::pe_app(pe::PerceptionEngine::new(4));
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(
            state,
            json!({
                "sources": [],
                "assembledVector": [0, 0, 0, 0],
                "globalStep": 0,
                "auto": { "running": false, "intervalMs": 1000 },
                "lastPush": null,
                "matchAlgorithm": "gte",
                "perceptionDimension": 4,
            })
        );
        let (_, body) = send(&app, "GET", "/api/health", None).await;
        assert_eq!(body["status"], "healthy");
        assert!(body["timestamp"].is_number() && body["version"].is_string());

        let (status, body) = send(
            &app,
            "PATCH",
            "/api/config",
            Some(json!({ "matchAlgorithm": "equals" })),
        )
        .await;
        assert_eq!(
            (status, body),
            (
                StatusCode::OK,
                // With the ISRE composition controls (#603) and the frame
                // starter (#972) in force.
                json!({ "success": true, "matchAlgorithm": "equals",
                        "isreCapture": false, "isreStoreMaxBytes": 2147483648_u64,
                        "frameStarter": "off", "frameOracle": null, "frameSelect": [] })
            )
        );
        // The exact name only, as C++ reads it; a non-string is ignored.
        let (status, body) = send(
            &app,
            "PATCH",
            "/api/config",
            Some(json!({ "matchAlgorithm": "GTE" })),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "Unknown match algorithm: GTE");
        let (_, body) = send(
            &app,
            "PATCH",
            "/api/config",
            Some(json!({ "matchAlgorithm": 3 })),
        )
        .await;
        assert_eq!(body["matchAlgorithm"], "equals");
        let (status, body) = send(&app, "POST", "/api/reset", None).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::OK,
                json!({ "success": true, "auditCleared": false })
            )
        );

        // Every specified PE route is served now; an integration that is not
        // configured answers its own state (the MQTT bridge, off).
        let (status, body) = send(&app, "GET", "/api/mqtt/status", None).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "enabled": false }))
        );
        // The RE's routes are not the PE's to answer, nor are unspecified ones.
        for uri in ["/api/engine/stats", "/api/not-in-the-spec"] {
            let (status, body) = send(&app, "GET", uri, None).await;
            assert_eq!(
                (status, body),
                (StatusCode::NOT_FOUND, Value::Null),
                "{uri}"
            );
        }
    }

    /// The chain folds read cells as chain members, as C++ `mv_value` does:
    /// a lone 0.5 joins to 1 (an IFRS machine's arbitrated `[0.5, 0, 0, 0]`
    /// presents `[1, 0, 0, 0]` on every voter), nothing positive is 0, and a
    /// join is clamped to a declared chain top whatever the arrival order.
    #[test]
    fn chain_folds_read_cells_as_chain_members() {
        let fold = |vectors: &[&[f64]], t: &str, top: Option<usize>| {
            fold_outputs(vectors, t, top).unwrap()
        };
        assert_eq!(
            fold(&[&[0.5, 0.0, 0.0, 0.0]], "join", None),
            vec![1.0, 0.0, 0.0, 0.0]
        );
        assert_eq!(
            fold(&[&[2.9999999996], &[f64::NAN], &[-1.0]], "join", None),
            vec![3.0]
        );
        assert_eq!(fold(&[&[1.0], &[3.0], &[5.0]], "join", Some(3)), vec![3.0]);
        assert_eq!(fold(&[&[5.0], &[3.0], &[1.0]], "join", Some(3)), vec![3.0]);
        assert_eq!(fold(&[&[0.4], &[2.0]], "meet", None), vec![0.0]);
        assert_eq!(
            fold(&[&[1.4], &[2.6], &[0.2], &[3.0]], "discrete-median", None),
            vec![1.0]
        );
        assert_eq!(
            fold(&[&[0.6], &[0.6]], "strong-disjunction", Some(1)),
            vec![1.0]
        );
        assert_eq!(fold(&[&[0.5], &[1.0]], "or", None), vec![1.0]);
    }

    /// #20 workstream 2: sources are declared inactive and earn activity by a
    /// value, compose live over seed, and a reset validates rather than
    /// assigns. Interning is one test source per machine, skip-if-present.
    #[tokio::test]
    async fn pe_sources_earn_activity_and_compose_live_over_seed() {
        let mut engine = pe::PerceptionEngine::new(4);
        let machines = json!({ "machines": [
            {
                "id": "machine-two-step", "name": "Two Step",
                "perceptualMapping": { "input": { "offset": 0, "length": 2 }, "output": { "offset": 2, "length": 1 } },
                "metadata": { "inputSequences": [
                    { "name": "Walk", "events": [[1, 0], [0, 1]] },
                    { "name": "Empty", "events": [] },
                ] },
            },
            { "id": "machine-unmapped", "name": "Unmapped", "metadata": { "inputSequences": [{ "events": [[1]] }] } },
        ] });
        assert_eq!(
            engine.bootstrap(&machines).to_json(),
            json!({ "created": 1, "errors": [], "machinesSeen": 2, "skipped": 1, "success": true })
        );
        assert_eq!(engine.bootstrap(&machines).to_json()["skipped"], json!(2));
        let app = pe::pe_app(engine);

        let (_, body) = send(&app, "GET", "/api/sources", None).await;
        let seed = &body["sources"][0];
        assert_eq!(
            (
                &seed["id"],
                &seed["name"],
                &seed["active"],
                &seed["metadata"]
            ),
            (
                &json!("test-machine-two-step"),
                &json!("Two Step / Walk"),
                &json!(true),
                &json!({ "segments": [{ "name": "Walk", "length": 2 }] })
            )
        );

        // A sensor asking to be active is declared inactive; its value earns it.
        let (_, body) = send(
            &app,
            "POST",
            "/api/sources",
            Some(json!({ "type": "sensor", "name": "Live", "sensorId": "s", "active": true, "region": { "offset": 1, "length": 2 } })),
        )
        .await;
        assert_eq!(
            (&body["source"]["active"], &body["source"]["lastUpdated"]),
            (&json!(false), &Value::Null)
        );
        let sensor_id = body["source"]["id"].as_str().unwrap().to_owned();
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["assembledVector"], json!([1, 0, 0, 0]));
        let (status, _) = send(
            &app,
            "POST",
            "/api/sensors/s",
            Some(json!({ "values": [0.5, 3] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // Live over seed on the shared cell, clamped to [0, 1].
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["assembledVector"], json!([1, 0.5, 1, 0]));
        let (status, body) = send(
            &app,
            "POST",
            "/api/sensors/none",
            Some(json!({ "values": [1] })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (
                StatusCode::NOT_FOUND,
                Some("No sensor source with sensorId \"none\"")
            )
        );

        // A pause is honoured; reset re-arms what validates, and the space
        // grows to a region past it.
        let (_, body) = send(
            &app,
            "POST",
            "/api/sources",
            Some(json!({ "name": "Far", "pattern": "constant", "dcOffset": 0.75, "active": false, "region": { "offset": 5, "length": 1 } })),
        )
        .await;
        assert_eq!(body["source"]["active"], json!(false));
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["perceptionDimension"], json!(6));
        send(&app, "POST", "/api/reset", None).await;
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["assembledVector"], json!([1, 0.5, 1, 0, 0, 0.75]));

        let (status, body) = send(
            &app,
            "PATCH",
            &format!("/api/sources/{sensor_id}"),
            Some(json!({ "pattern": "chaos", "ttlMs": 1 })),
        )
        .await;
        assert_eq!(
            (status, body["source"]["ttlMs"].clone()),
            (StatusCode::OK, json!(1))
        );
        let (status, _) = send(
            &app,
            "POST",
            "/api/sources",
            Some(json!({ "pattern": "chaos" })),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (status, _) = send(&app, "DELETE", &format!("/api/sources/{sensor_id}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = send(&app, "DELETE", &format!("/api/sources/{sensor_id}"), None).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::NOT_FOUND,
                json!({ "error": "Source not found" })
            )
        );
        let (_, body) = send(&app, "GET", "/api/sources/contention", None).await;
        assert_eq!(
            body,
            json!({ "transition": 0, "cells": [], "folds": [], "counters": [] })
        );
    }

    /// #20 workstream 4, slice D: localAI with no configuration allows
    /// nothing, records every attempt, and bootstraps its bridge sensors.
    #[tokio::test]
    async fn localai_denies_by_default_and_records_every_attempt() {
        let app = pe::pe_app(pe::PerceptionEngine::new(4).with_re_url("http://127.0.0.1:9"));
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/localai/invoke",
            Some(json!({ "method": "GET" })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("localAI invocation requires endpoint or path")
            )
        );
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/localai/invoke",
            Some(json!({ "path": "health", "correlationId": "c-1", "machineName": "M", "sequenceId": "" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            (
                &body["endpoint"],
                &body["method"],
                &body["correlationId"],
                &body["error"]
            ),
            (
                &json!("/health"),
                &json!("POST"),
                &json!("c-1"),
                &json!("localAI endpoint is not allowed")
            )
        );
        let (_, ledger) = send(&app, "GET", "/api/integrations/localai/ledger", None).await;
        let record = &ledger["records"][0];
        assert_eq!(
            (
                &record["success"],
                &record["machineName"],
                record.get("sequenceId"),
                record.get("operationId")
            ),
            (&json!(false), &json!("M"), None, None)
        );
        let (_, body) = send(&app, "POST", "/api/integrations/localai/bootstrap", None).await;
        assert_eq!(body["registeredSensors"].as_array().map(Vec::len), Some(3));
        assert_eq!(body["registeredSensors"][0]["active"], json!(false));
        // No RE answers, so each bridge machine fails, whether or not the
        // default machine directory exists beside this checkout.
        assert_eq!(body["failedMachines"].as_array().map(Vec::len), Some(5));
        assert_eq!(body["importedMachines"], json!([]));
        let (_, body) = send(&app, "POST", "/api/integrations/localai/bootstrap", None).await;
        assert_eq!(
            body["skippedSensors"],
            json!([
                "localai_rag_retrieval",
                "localai_rag_grading",
                "localai_agent_activity"
            ])
        );
    }

    /// `POST /api/machines` answers the machine as ingested, in full, and
    /// whether its name was versioned (C++).
    #[tokio::test]
    async fn adding_a_machine_answers_it_in_full() {
        let app = app(Engine::new(8));
        let (_, first) = send(&app, "POST", "/api/machines", Some(machine_definition())).await;
        assert_eq!(first["versioned"], json!(false));
        assert!(
            first["machine"]["sequences"].is_array() && first["machine"]["arbiterRule"].is_string()
        );
        let (_, second) = send(&app, "POST", "/api/machines", Some(machine_definition())).await;
        assert_eq!(
            (&second["versioned"], &second["machine"]["name"]),
            (&json!(true), &json!("two-step v2"))
        );
    }

    /// #20 workstream 4, slice B: the ingest routes, through the signal path,
    /// with no configuration loaded.
    #[tokio::test]
    async fn integration_ingest_lands_through_the_signal_path() {
        let app = pe::pe_app(pe::PerceptionEngine::new(4));
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/completions",
            Some(json!({ "agent": "Nurse Bot", "provider": "ollama", "region": { "offset": 0, "length": 2 }, "values": [1, 0.5] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["completion"]["sensorId"],
            json!("agent.nurse-bot.completion")
        );
        assert_eq!(
            (
                &body["signal"]["source"]["name"],
                &body["signal"]["source"]["ttlMs"],
                &body["signal"]["source"]["origin"]
            ),
            (
                &json!("agent:ollama/Nurse Bot/completion"),
                &json!(300000),
                &json!("ollama")
            )
        );
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/completions",
            Some(json!({ "sourceMappingId": "none", "values": [1] })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (
                StatusCode::NOT_FOUND,
                Some("Unknown sourceMappingId \"none\"")
            )
        );

        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/healthkit/ingest",
            Some(json!({ "samples": [
                { "type": "HKQuantityTypeIdentifierHeartRate", "sourceName": "Apple Watch", "value": 0.25, "sourceMapping": { "region": { "offset": 2, "length": 1 } } },
                { "type": "HKQuantityTypeIdentifierStepCount", "value": 1 },
            ] })),
        )
        .await;
        assert_eq!(status, StatusCode::MULTI_STATUS);
        assert_eq!(
            body["resolved"][0]["sensorId"],
            json!("hk.heartrate.apple-watch")
        );
        assert_eq!(
            body["unmapped"][0]["reason"],
            json!(
                "no registry mapping (declare healthkit:HKQuantityTypeIdentifierStepCount[:<sourceName>])"
            )
        );

        // CareKit's default mapping is not configured here.
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/carekit/ingest",
            Some(json!({ "taskId": "t", "value": 1 })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("Unknown sourceMappingId \"carekit-task\"")
            )
        );
        let (status, body) = send(
            &app,
            "POST",
            "/api/integrations/carekit/ingest",
            Some(json!({ "sourceMapping": { "id": "x" }, "sourceMappingId": "", "taskId": "t", "value": 1, "region": { "offset": 3, "length": 1 } })),
        )
        .await;
        assert_eq!(
            (status, &body["results"][0]["sensorId"]),
            (StatusCode::OK, &json!("carekit.task-event"))
        );
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["assembledVector"], json!([1, 0.5, 0.25, 1]));
    }

    /// #20 workstream 4, slice A: the integration status routes, with no
    /// configuration loaded. OpenAI is not asked without a key.
    #[tokio::test]
    async fn integration_status_reports_the_settings_in_force() {
        let app = pe::pe_app(pe::PerceptionEngine::new(2));
        let (_, body) = send(&app, "GET", "/api/integrations/status", None).await;
        assert_eq!(
            (
                &body["loaded"],
                &body["path"],
                &body["integrationCount"],
                &body["ollama"]["model"]
            ),
            (
                &json!(false),
                &Value::Null,
                &json!(0),
                &json!("nemotron-3-nano:4b-mlx")
            )
        );
        assert_eq!(
            body["acp"]["completionSourceMappingId"],
            json!("acp-openclaw-completion")
        );
        // The OpenAI route's provider is the local LLM, asked with or without
        // a key (owner ruling, 2026-11-01); whether it answers depends on the host.
        let (_, body) = send(&app, "GET", "/api/integrations/openai/status", None).await;
        assert_eq!(
            (&body["baseUrl"], &body["model"], &body["hasApiKey"]),
            (
                &json!("http://localhost:11434/v1"),
                &json!("nemotron-3-nano:4b-mlx"),
                &json!(false)
            )
        );
        assert_ne!(body["error"], json!("OPENAI_API_KEY is not configured"));
        let (_, body) = send(&app, "GET", "/api/integrations/healthkit/status", None).await;
        assert_eq!(
            (&body["contract"]["auth"], &body["scope"]["declared"]),
            (&json!("none"), &json!(false))
        );
        let (_, body) = send(&app, "GET", "/api/integrations/carekit/status", None).await;
        assert_eq!(body["contract"]["auth"], json!("external-transport"));
        let (_, body) = send(&app, "GET", "/api/integrations/acp/status", None).await;
        assert_eq!(
            (&body["gatewayUrl"], &body["noWaitDispatch"]),
            (&json!("ws://127.0.0.1:18789"), &json!(true))
        );
    }

    /// #20: `POST /api/signals` registers a sensor live from the value it
    /// arrives with, under a declared `sensorId` or a minted one.
    #[tokio::test]
    async fn signals_register_live_sensors_and_feed_them() {
        let app = pe::pe_app(pe::PerceptionEngine::new(4));
        for (body, status, error) in [
            (
                json!({ "sensorId": "s" }),
                StatusCode::BAD_REQUEST,
                "values must be a non-empty array",
            ),
            (
                json!({ "values": [1] }),
                StatusCode::BAD_REQUEST,
                "signal requires sensorId or region",
            ),
            (
                json!({ "sensorId": "ghost", "values": [1] }),
                StatusCode::NOT_FOUND,
                "No sensor source with sensorId \"ghost\"",
            ),
        ] {
            let (got, body) = send(&app, "POST", "/api/signals", Some(body)).await;
            assert_eq!((got, body["error"].as_str()), (status, Some(error)));
        }
        let (_, body) = send(
            &app,
            "POST",
            "/api/signals",
            Some(json!({ "sensorId": "healthkit.sleep", "origin": "healthkit", "region": { "offset": 0, "length": 2 }, "values": [0.5, 2] })),
        )
        .await;
        let source = &body["source"];
        assert_eq!(
            (
                &source["id"],
                &source["name"],
                &source["active"],
                &source["ttlMs"],
                &source["origin"]
            ),
            (
                &json!("healthkit.sleep"),
                &json!("healthkit.sleep"),
                &json!(true),
                &json!(30000),
                &json!("healthkit")
            )
        );
        let (_, body) = send(
            &app,
            "POST",
            "/api/signals",
            Some(json!({ "region": { "offset": 2, "length": 1 }, "values": [1] })),
        )
        .await;
        assert_eq!(body["source"]["name"], json!("external/signal"));
        assert!(
            body["source"]["sensorId"]
                .as_str()
                .unwrap()
                .starts_with("external-sensor-")
        );
        let (_, body) = send(
            &app,
            "POST",
            "/api/signals",
            Some(json!({ "sensorId": "healthkit.sleep", "values": [0.25] })),
        )
        .await;
        assert_eq!(body["source"]["lastValue"], json!([0.25]));
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["assembledVector"], json!([0.25, 0, 1, 0]));
    }

    /// #20 workstream 3: a push drives the PE's RE, adopts the space it
    /// returns, advances the sources and records the transition; what the
    /// caller asks to see trims only the reply.
    #[tokio::test]
    async fn a_pe_push_drives_its_re_and_advances() {
        let mut definition = machine_definition();
        definition["machine"]["inputSequences"] = json!([{ "name": "Walk", "events": [[1], [0]] }]);
        let mut engine = Engine::new(8);
        engine.load_machine(definition).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let re_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(std::future::IntoFuture::into_future(axum::serve(
            listener,
            app(engine),
        )));
        let app = pe::pe_app(pe::PerceptionEngine::new(8).with_re_url(re_url));

        let (_, body) = send(&app, "POST", "/api/sources/bootstrap-from-machines", None).await;
        assert_eq!(body["created"], json!(1));
        let (status, body) = send(&app, "POST", "/api/push", Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&body["success"], &body["globalStep"], &body["error"]),
            (&json!(true), &json!(1), &Value::Null)
        );
        let keys: Vec<&String> = body["step"].as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "activeRegions",
                "clock",
                "corpus",
                "eventBus",
                "klines",
                "machineResults",
                "mergeBatch",
                "perceptualSpace",
                "perceptualSpaceIsDebugProjection",
                "redeployed",
                "stepNumber",
                "timestamp"
            ]
        );
        // The seed's cursor moved to its second vector; the state's lastPush
        // is the step, whole.
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["lastPush"]["stepNumber"], body["step"]["stepNumber"]);
        assert_eq!(state["assembledVector"][0], json!(0));
        let (_, contention) = send(&app, "GET", "/api/sources/contention", None).await;
        assert_eq!(contention["transition"], json!(0));

        let (_, body) = send(&app, "POST", "/api/push", Some(json!({ "compact": true }))).await;
        assert!(body["step"].get("machineResults").is_none());
        assert_eq!(body["globalStep"], json!(2));
        let (_, body) = send(&app, "POST", "/api/push", Some(json!({ "only": {} }))).await;
        assert_eq!(
            (&body["step"]["machineResults"], &body["step"]["mergeBatch"]),
            (&json!({}), &json!([]))
        );

        let (status, body) = send(&app, "POST", "/api/push", Some(json!({ "async": true }))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let endpoint = body["statusEndpoint"].as_str().unwrap().to_owned();
        let mut job = Value::Null;
        for _ in 0..50 {
            job = send(&app, "GET", &endpoint, None).await.1;
            if job["status"] == "completed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            (&job["status"], &job["result"]["globalStep"]),
            (&json!("completed"), &json!(4))
        );
        let (status, _) = send(&app, "GET", "/api/push/none", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (_, body) = send(
            &app,
            "POST",
            "/api/auto/start",
            Some(json!({ "intervalMs": -5 })),
        )
        .await;
        assert_eq!(body, json!({ "success": true, "intervalMs": 1000 }));
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(
            state["auto"],
            json!({ "running": true, "intervalMs": 1000 })
        );
        send(&app, "POST", "/api/auto/stop", None).await;
        let (_, state) = send(&app, "GET", "/api/state", None).await;
        assert_eq!(state["auto"]["running"], json!(false));

        // A PE whose RE does not answer reports the failed push, as C++ does.
        let orphan = pe::pe_app(pe::PerceptionEngine::new(8).with_re_url("http://127.0.0.1:9"));
        let (status, body) = send(&orphan, "POST", "/api/push", Some(json!({}))).await;
        assert_eq!(
            (status, &body["success"], &body["step"]),
            (StatusCode::OK, &json!(false), &Value::Null)
        );
    }

    /// #10: `/api/runtime/*`. Options and `/api/engine/config` are one state.
    #[tokio::test]
    async fn runtime_routes_report_and_share_one_state() {
        let (app, id) = loaded_app();
        let (_, body) = send(&app, "GET", "/api/runtime/vector-space", None).await;
        assert_eq!(
            body,
            json!({ "dimension": 8, "requiredDimension": 2, "encoding": "dense-float64-clamped-0-1", "mappingVersion": 1 })
        );
        let (_, body) = send(&app, "GET", "/api/runtime/storage-footprint", None).await;
        assert_eq!(body["perMachine"][0]["machineId"], json!(id));
        assert_eq!(
            (
                &body["totalCells"],
                &body["totalPackedBytes"],
                &body["cumulativeShrinkFactor"],
                &body["widthHistogram"]["8"]
            ),
            (&json!(2), &json!(2), &json!(8), &json!(1))
        );
        let (_, body) = send(&app, "GET", "/api/runtime/metrics", None).await;
        assert_eq!(
            body["domainWorkerPool"],
            json!({ "semantics": "scoped-threads" })
        );

        // A field of the wrong type is ignored, as on C++.
        let (status, body) = send(
            &app,
            "PATCH",
            "/api/runtime/options",
            Some(
                json!({ "historyLimit": 2.9, "phaseDetail": true, "includeMachineResults": "no" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "historyLimit": 2, "includeActiveRegions": true, "includeMachineResults": true, "includePerceptualSpace": true, "phaseDetail": true })
        );
        let (_, control) = send(&app, "GET", "/api/engine/config/historyLimit", None).await;
        assert_eq!(control["value"], json!(2));
        send(
            &app,
            "PUT",
            "/api/engine/config/phaseDetail",
            Some(json!({ "value": false })),
        )
        .await;
        let (_, body) = send(&app, "GET", "/api/runtime/options", None).await;
        assert_eq!(body["phaseDetail"], json!(false));
        let (status, _) = send(
            &app,
            "PATCH",
            "/api/runtime/options",
            Some(json!({ "historyLimit": -1 })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// #13 slice 4: the sampler, the perception routes, governance/route and
    /// the demos.
    #[tokio::test]
    async fn the_auxiliary_routes_answer_as_cpp_does() {
        let mut definition = machine_definition();
        definition["machine"]["metadata"] = json!({
            "governance": { "ownerTeam": "ops", "sla": { "RED": 60 } },
            "triggerConfig": { "rules": [
                { "sequenceId": "sequence", "outputMatches": [1, 0], "processStatus": "RED" }
            ] }
        });
        let mut engine = Engine::new(8);
        let id = engine.load_machine(definition).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let app = app(engine);

        // The sampler keeps its bookkeeping across a reset.
        let (_, body) = send(
            &app,
            "POST",
            "/api/sampler/start",
            Some(json!({ "intervalMs": 250.7 })),
        )
        .await;
        assert_eq!(
            body["stats"],
            json!({ "isRunning": true, "sampleCount": 0, "bufferSize": 0, "strategy": "manual", "intervalMs": 250 })
        );
        let (_, body) = send(
            &app,
            "POST",
            "/api/sampler/sample",
            Some(json!({ "data": [1, "x"] })),
        )
        .await;
        assert_eq!(body["result"]["inputEvent"], json!([1, 0]));
        send(&app, "POST", "/api/sampler/stop", None).await;
        send(&app, "POST", "/api/engine/reset", Some(json!({}))).await;
        let (_, body) = send(&app, "GET", "/api/sampler/stats", None).await;
        assert_eq!(
            (&body["stats"]["isRunning"], &body["stats"]["sampleCount"]),
            (&json!(false), &json!(1))
        );

        let (_, body) = send(
            &app,
            "POST",
            "/api/perception/observe",
            Some(json!({ "data": [2] })),
        )
        .await;
        assert_eq!(
            (&body["inputEvent"], &body["transformations"]),
            (&json!([2]), &json!([]))
        );
        let (_, body) = send(
            &app,
            "POST",
            "/api/perception/diagnostic",
            Some(json!({ "universalInputSpace": [0, 3] })),
        )
        .await;
        assert_eq!(
            body["universalSpace"],
            json!({ "dimension": 8, "nonZeroValues": [{ "index": 1, "value": 3 }] })
        );
        assert_eq!(body["machineMappings"][0]["resolvedInput"], json!([0]));

        // A trailing separator opens no value, and a token is read as strtod reads it.
        let route = |values: &str| {
            format!("/api/governance/route?machineId={id}&sequenceId=sequence&values={values}")
        };
        let (status, body) = send(&app, "GET", &route("1,0abc,"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (
                &body["decision"]["ownerTeam"],
                &body["decision"]["slaSeconds"],
                &body["decision"]["source"]
            ),
            (&json!("ops"), &json!(60), &json!("rule-only"))
        );
        let (status, body) = send(&app, "GET", &route("1,0,9"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            body["error"],
            "No triggerConfig rule matches (sequenceId=sequence, values=1,0,9)"
        );
        let (status, _) = send(&app, "GET", "/api/governance/route?machineId=x", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, body) = send(&app, "GET", "/api/demo/kleene-star", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            body["error"],
            "Kleene Star Operator machine not found. Please ensure KleeneStar.json is loaded."
        );
    }

    /// #13 slice 3: the engine's own sequence and vector stores.
    #[tokio::test]
    async fn sequences_and_vectors_are_engine_scoped_stores() {
        let app = app(Engine::new(8));
        let event = |id: &str, initial: bool, output: bool| {
            json!({
                "id": id, "isInitial": initial, "elements": [{ "value": 1 }],
                "outputEvents": if output { json!([{ "id": "o", "vector": [1] }]) } else { json!([]) },
            })
        };
        let (status, body) = send(
            &app,
            "POST",
            "/api/sequences",
            Some(json!({ "id": "s", "events": [event("a", false, false)] })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"].as_array().unwrap().len(),
            2,
            "every failure, as an array"
        );
        let (_, created) = send(
            &app,
            "POST",
            "/api/sequences",
            Some(json!({ "id": "s", "name": "S", "events": [event("a", true, true)] })),
        )
        .await;
        assert_eq!(created["sequence"]["initialEventIds"], json!(["a"]));
        assert_eq!(created["sequence"]["events"][0]["matchAlgorithm"], "gte");
        send(
            &app,
            "POST",
            "/api/sequences/s/vectors",
            Some(event("b", false, false)),
        )
        .await;
        let (_, got) = send(&app, "GET", "/api/sequences/s", None).await;
        assert_eq!(got["sequence"]["events"].as_array().unwrap().len(), 2);
        assert_eq!(
            send(&app, "POST", "/api/sequences/s/reset", None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, "DELETE", "/api/sequences/s", None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, "DELETE", "/api/sequences/s", None).await.0,
            StatusCode::NOT_FOUND
        );

        let (_, stored) = send(
            &app,
            "POST",
            "/api/vectors",
            Some(json!({ "vector": [1, 0] })),
        )
        .await;
        assert!(
            stored["vector"]["id"]
                .as_str()
                .unwrap()
                .starts_with("vector-")
        );
        send(
            &app,
            "POST",
            "/api/vectors",
            Some(json!({ "id": "w", "elements": [{ "value": 0 }, 1] })),
        )
        .await;
        let (_, found) = send(
            &app,
            "POST",
            "/api/vectors/search",
            Some(json!({ "vector": [1, 0], "threshold": 0.5 })),
        )
        .await;
        let results = found["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "w scores 0 and falls under the threshold");
        assert_eq!(results[0]["score"], json!(1));
        assert_eq!(
            send(&app, "GET", "/api/vectors/nope", None).await.0,
            StatusCode::NOT_FOUND
        );
        let (_, deleted) = send(&app, "DELETE", "/api/vectors/w", None).await;
        assert_eq!(deleted, json!({ "success": true, "id": "w" }));
    }

    /// RealityEngine_Rust#14: starting from default VECTOR_DIMENSION (7680),
    /// loading a machine mapped above 16,944 grows the engine dimension so the
    /// full corpus fits without an explicit startup dimension override.
    #[test]
    fn dimension_grows_on_high_offset_machine() {
        let mut engine = Engine::new(7680);
        assert_eq!(engine.dimension, 7680);
        let definition = json!({
            "version": "1.0.0",
            "machine": {
                "id": "high-offset-machine",
                "name": "High Offset Machine",
                "perceptualMapping": {
                    "input": { "offset": 16940, "length": 4 },
                    "output": { "offset": 16944, "length": 4 }
                },
                "sequences": [{
                    "id": "seq-high",
                    "events": [{
                        "id": "e0",
                        "isInitial": true,
                        "elements": [
                            { "value": 1, "comparatorType": "equals" },
                            { "value": 0, "comparatorType": "equals" },
                            { "value": 0, "comparatorType": "equals" },
                            { "value": 0, "comparatorType": "equals" }
                        ],
                        "nextEventIds": [],
                        "outputEvents": [{ "id": "out0", "vector": [1, 0, 0, 0] }]
                    }]
                }]
            }
        });
        engine.load_machine(definition).unwrap();
        assert_eq!(engine.dimension, 16948);
    }

    /// RealityEngine_Rust#14: concurrent POST /api/engine/process calls
    /// interleaved with machine registration and engine reset observe atomic
    /// engine steps (never a torn output set or error).
    #[tokio::test]
    async fn concurrent_process_register_and_reset_stay_atomic() {
        let (app, _) = loaded_app();
        let mut handles = Vec::new();
        for i in 0..8 {
            let app_clone = app.clone();
            handles.push(tokio::spawn(async move {
                let (status, body) = send(
                    &app_clone,
                    "POST",
                    "/api/engine/process",
                    Some(json!({ "vector": [1, 0, 0, 0, 0, 0, 0, 0] })),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "call {i}: {body}");
                let outputs = body["result"]["outputs"].as_array().expect("outputs array");
                let ids: std::collections::HashSet<&str> = outputs
                    .iter()
                    .filter_map(|o| o["machineId"].as_str())
                    .collect();
                assert_eq!(
                    ids.len(),
                    outputs.len(),
                    "duplicate or torn machine outputs in call {i}"
                );
            }));
        }
        let app_reg = app.clone();
        handles.push(tokio::spawn(async move {
            let mut extra = machine_definition();
            extra["machine"]["id"] = json!("concurrent-extra");
            extra["machine"]["name"] = json!("Concurrent Extra");
            extra["machine"]["perceptualMapping"] = json!({
                "input": { "offset": 4, "length": 1 },
                "output": { "offset": 5, "length": 1 }
            });
            let (status, body) = send(&app_reg, "POST", "/api/machines", Some(extra)).await;
            assert!(
                status == StatusCode::OK || status == StatusCode::CREATED,
                "register status {status}: {body}"
            );
        }));
        let app_reset = app.clone();
        handles.push(tokio::spawn(async move {
            let (status, body) =
                send(&app_reset, "POST", "/api/engine/reset", Some(json!({}))).await;
            assert_eq!(status, StatusCode::OK, "reset: {body}");
        }));
        for handle in handles {
            handle.await.unwrap();
        }
    }
}

#[cfg(test)]
mod dont_care_tests {
    use super::*;

    fn parse(doc: Value) -> Result<Machine, EngineError> {
        Machine::from_json(doc)
    }

    // The RS flip-flop SET event with R as a don't care, under equals so that
    // -1 read as a letter would never match.
    fn dont_care_set() -> Value {
        json!({"id": "dc", "name": "DC", "matchAlgorithm": "equals",
            "perceptualMapping": {"input": {"offset": 0, "length": 2}, "output": {"offset": 2, "length": 2}},
            "sequences": [{"id": "set", "events": [
                {"id": "e", "isInitial": true, "elements": [{"value": 1}, {"value": -1}],
                 "outputEvents": [{"id": "o", "vector": [1, 0]}]}]}]})
    }

    #[test]
    fn dont_care_matches_any_value() {
        let machine = parse(dont_care_set()).unwrap();
        let event = &machine.sequences["set"].events["e"];
        assert!(event.elements[1].dont_care && !event.elements[0].dont_care);
        for overriding in [
            None,
            Some("equals"),
            Some("gte"),
            Some("threshold"),
            Some("pattern"),
        ] {
            for input in [[1.0, 0.0], [1.0, 1.0], [1.0, 0.5], [1.0, 7.0]] {
                assert!(
                    event.matches(&input, &machine.match_algorithm, overriding),
                    "{overriding:?} {input:?}"
                );
            }
            assert!(!event.matches(&[0.0, 1.0], &machine.match_algorithm, overriding));
        }
    }

    #[test]
    fn dont_care_misuse_is_refused() {
        for (element, output) in [
            (json!({"value": -1, "threshold": 0.5}), json!([1])),
            (json!({"value": -1, "comparatorType": "equals"}), json!([1])),
            (json!({"value": 1}), json!([1, -1])),
        ] {
            let error = parse(json!({"id": "bad", "name": "Bad", "sequences": [{"id": "s", "events": [
                {"id": "e", "isInitial": true, "elements": [element], "outputEvents": [{"id": "o", "vector": output}]}]}]}))
            .err()
            .unwrap();
            assert!(error.is_interning_refusal());
            assert_eq!(
                serde_json::from_str::<Value>(&error.message).unwrap(),
                json!({"error": "don't-care symbol misused", "machine": "Bad", "events": ["e"]})
            );
        }
        assert!(
            parse(
                json!({"id": "ok", "name": "Ok", "sequences": [{"id": "s", "events": [
            {"id": "e", "isInitial": true, "elements": [{"value": -1.0, "metadata": {}}]}]}]})
            )
            .is_ok()
        );
    }

    #[test]
    fn fold_over_output_alphabet() {
        let ifrs = [0.0, 0.5, 1.0];
        assert_eq!(
            fold_outputs_over(&[&[0.5, 0.0, 0.0, 0.0]], "join", None, &ifrs).unwrap(),
            vec![0.5, 0.0, 0.0, 0.0]
        );
        assert_eq!(
            fold_outputs_over(
                &[&[0.5, 0.0, 0.0, 0.0], &[0.0, 1.0, 0.0, 0.0]],
                "join",
                None,
                &ifrs
            )
            .unwrap(),
            vec![0.5, 1.0, 0.0, 0.0]
        );
        assert_eq!(
            fold_outputs_over(
                &[&[1.0, 0.0, 2.9999999996, -1.0], &[1.0, 1.0, 1.0]],
                "join",
                None,
                &[0.0, 1.0, 2.0, 3.0]
            )
            .unwrap(),
            vec![1.0, 1.0, 3.0, 0.0]
        );
        assert_eq!(chain_member(0.75, &ifrs), 1.0);
        assert_eq!(
            parse(dont_care_set()).unwrap().output_alphabet,
            vec![0.0, 1.0]
        );
    }

    // RealityEngine_CI docs/FOLD_PLACEMENT.md "How a contribution is read".
    #[test]
    fn fold_binary_read() {
        let ifrs = [0.0, 0.5, 1.0];
        let read = |v: &[&[f64]], t: &str| fold_outputs_read(v, t, None, &ifrs, true).unwrap();
        assert_eq!(
            read(&[&[0.5, 0.49999, 0.0, 1.0]], "join"),
            vec![1.0, 0.0, 0.0, 1.0]
        );
        assert_eq!(
            read(&[&[0.5, 0.0, 0.0, 0.0], &[0.0, 1.0, 0.0, 0.0]], "join"),
            vec![1.0, 1.0, 0.0, 0.0]
        );
        assert_eq!(
            read(&[&[0.3, 0.5, 0.0, 0.0]], "or"),
            vec![0.0, 1.0, 0.0, 0.0]
        );
        assert_eq!(read(&[&[0.5, 0.4], &[1.0, 1.0]], "and"), vec![1.0, 0.0]);
        // NaN reads -1, the don't-care, and abstains (owner, 2026-12-14).
        assert_eq!(read(&[&[f64::NAN, 2.0]], "join"), vec![0.0, 1.0]);
        assert_eq!(read(&[&[f64::NAN], &[1.0]], "and"), vec![1.0]);
        assert_eq!(read(&[&[f64::NAN], &[0.0]], "or"), vec![0.0]);
        assert_eq!(read(&[&[f64::NAN], &[f64::NAN]], "nor"), vec![0.0]);
        assert_eq!(
            fold_outputs_read(&[&[2.0, 0.0]], "join", None, &[0.0, 2.0], true).unwrap(),
            vec![1.0, 0.0]
        );
        assert_eq!(
            fold_outputs_read(&[&[0.5, 0.0, 0.0, 0.0]], "join", None, &ifrs, false).unwrap(),
            vec![0.5, 0.0, 0.0, 0.0]
        );
    }

    fn cell_read(read: Option<Value>) -> Value {
        let mut mapping =
            json!({"input": {"offset": 0, "length": 1}, "output": {"offset": 1, "length": 1}});
        if let Some(r) = read {
            mapping["outputCellRead"] = r;
        }
        json!({"id": "r", "name": "R", "perceptualMapping": mapping, "sequences": [{"id": "s", "events": [
            {"id": "e", "isInitial": true, "elements": [{"value": 1}], "outputEvents": [{"vector": [0.5]}]}]}]})
    }

    #[test]
    fn output_cell_read_declaration() {
        assert!(!parse(cell_read(None)).unwrap().binary_read);
        assert!(
            !parse(cell_read(Some(json!("alphabet"))))
                .unwrap()
                .binary_read
        );
        assert!(parse(cell_read(Some(json!("binary")))).unwrap().binary_read);
        for bad in [json!("Binary"), json!("round"), json!(1), Value::Null] {
            assert!(
                parse(cell_read(Some(bad.clone()))).is_err(),
                "{bad} accepted"
            );
        }
    }

    #[test]
    fn comparator_warning_lines() {
        let doc = json!({"name": "W", "matchAlgorithm": "Custom", "sequences": [{"id": "s", "events": [
            {"id": "a", "isInitial": true, "elements": [
                {"value": 1, "comparatorType": "exact"}, {"value": 1, "comparatorType": "fuzzy"},
                {"value": 1, "comparatorType": "exact"}, {"value": 1, "comparatorType": "EQUALS"}]}]}]});
        assert_eq!(
            comparator_warnings("W", doc.as_object().unwrap()),
            vec![
                "comparator warning: machine W: matchAlgorithm \"Custom\" is not implemented; matched as equals",
                "comparator warning: machine W: comparatorType \"exact\" is unknown; matched as gte",
                "comparator warning: machine W: comparatorType \"fuzzy\" is unknown; matched as gte",
            ]
        );
    }
}

/// Whether the output a final event presents is latched: the event's
/// `latchedOutput`, else its CES's, else the machine's, else single-shot
/// (SURFACE_SPEC "Latched and single-shot outputs", 1.6.3).
pub(crate) fn output_latched(machine: &Machine, sequence_id: &str, event_id: &str) -> bool {
    let raw = &machine.raw;
    let sequence = raw
        .get("sequences")
        .and_then(Value::as_array)
        .and_then(|s| s.iter().find(|s| s["id"].as_str() == Some(sequence_id)));
    let event = sequence
        .and_then(|s| s["events"].as_array())
        .and_then(|e| e.iter().find(|e| e["id"].as_str() == Some(event_id)));
    [event, sequence, Some(raw)]
        .into_iter()
        .flatten()
        .find_map(|declared| declared.get("latchedOutput").and_then(Value::as_bool))
        .unwrap_or(false)
}
