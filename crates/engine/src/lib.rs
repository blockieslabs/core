//! Deterministic Blockies transaction engine.
//!
//! Reference implementation of the A1 transaction phases used by the RT-* vectors:
//! event phase (reducers FIFO with budget), process phase (bounded steps, dispatch, effects),
//! value phase (compute/fold with statuses), terminal cleanup, generation commit and snapshot.
//! Behaviours are injected closures standing in for A2 script/WASM adapters.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;

use blockies_validate::{authorize_event, validate_value, Diagnostic};
use serde::Serialize;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractViolation(pub String);

impl fmt::Display for ContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ContractViolation {}

fn contract<T>(message: impl Into<String>) -> Result<T, ContractViolation> {
    Err(ContractViolation(message.into()))
}

pub type ReducerFn = Box<dyn Fn(&Value, &Value, &Value) -> Result<(Value, Vec<Value>), String>>;
pub type ComputeFn = Box<dyn Fn(&Value, &Value, &Value) -> Result<Value, String>>;
pub type StepFn = Box<dyn Fn(&Value) -> Result<Value, String>>;

#[derive(Default)]
pub struct Behaviors {
    pub reducers: HashMap<String, ReducerFn>,
    pub computes: HashMap<String, ComputeFn>,
    pub steps: HashMap<String, StepFn>,
}

impl Behaviors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_reducer<F>(mut self, id: impl Into<String>, f: F) -> Self
    where
        F: Fn(&Value, &Value, &Value) -> Result<(Value, Vec<Value>), String> + 'static,
    {
        self.reducers.insert(id.into(), Box::new(f));
        self
    }

    pub fn with_compute<F>(mut self, id: impl Into<String>, f: F) -> Self
    where
        F: Fn(&Value, &Value, &Value) -> Result<Value, String> + 'static,
    {
        self.computes.insert(id.into(), Box::new(f));
        self
    }

    pub fn with_step<F>(mut self, id: impl Into<String>, f: F) -> Self
    where
        F: Fn(&Value) -> Result<Value, String> + 'static,
    {
        self.steps.insert(id.into(), Box::new(f));
        self
    }
}

// ---------- document helpers ----------

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object().and_then(|map| map.get(key))
}

fn arr(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    field(value, key).and_then(Value::as_str)
}

fn bp_by_ref(doc: &Value, reference: &Value) -> Option<Value> {
    let embedded = field(field(doc, "definitions")?, "embedded")?;
    arr(field(embedded, "blueprints"))
        .iter()
        .find(|bp| {
            field(bp, "id") == field(reference, "id")
                && field(bp, "version") == field(reference, "version")
                && field(bp, "digest") == field(reference, "digest")
        })
        .cloned()
}

fn proc_by_ref(doc: &Value, reference: &Value) -> Option<Value> {
    let embedded = field(field(doc, "definitions")?, "embedded")?;
    arr(field(embedded, "processes"))
        .iter()
        .find(|proc| {
            field(proc, "id") == field(reference, "id")
                && field(proc, "version") == field(reference, "version")
                && field(proc, "digest") == field(reference, "digest")
        })
        .cloned()
}

fn bp_of_blockie(doc: &Value, bid: &str) -> Option<Value> {
    let blockie = field(doc, "blockies")?.get(bid)?;
    if !blockie.is_object() {
        return None;
    }
    let reference = field(blockie, "blueprint")?;
    bp_by_ref(doc, reference)
}

fn ports_of(bp: Option<&Value>) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    for port in arr(bp.and_then(|bp| field(bp, "ports"))) {
        if let Some(id) = str_field(port, "id") {
            out.insert(id.to_owned(), port.clone());
        }
    }
    out
}

fn active_runs(doc: &Value) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    for (rid, run) in field(doc, "runs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if run.is_object() && blockies_validate::is_active_status(str_field(run, "status")) {
            out.insert(rid.clone(), run.clone());
        }
    }
    out
}

fn run_for_host(doc: &Value, bid: &str) -> Option<(String, Value)> {
    active_runs(doc)
        .into_iter()
        .find(|(_, run)| str_field(run, "host") == Some(bid))
}

fn resolve_alias_in_targets(doc: &Value, endpoint: &Value) -> Vec<(String, String)> {
    if !endpoint.is_object() {
        return Vec::new();
    }
    if let Some(bid) = str_field(endpoint, "blockie") {
        return vec![(
            bid.to_owned(),
            str_field(endpoint, "port").unwrap_or("").to_owned(),
        )];
    }
    let Some(cid) = str_field(endpoint, "composite") else {
        return Vec::new();
    };
    let Some(comp) = field(doc, "composites").and_then(|c| c.get(cid)) else {
        return Vec::new();
    };
    let alias_id = str_field(endpoint, "alias").unwrap_or("");
    let alias = arr(field(comp, "aliases"))
        .iter()
        .find(|alias| str_field(alias, "id") == Some(alias_id));
    let Some(alias) = alias else {
        return Vec::new();
    };
    if str_field(alias, "direction") != Some("in") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for reference in arr(field(alias, "refs")) {
        if let Some(bid) = str_field(reference, "blockie") {
            out.push((
                bid.to_owned(),
                str_field(reference, "port").unwrap_or("").to_owned(),
            ));
        } else if let Some(nested_cid) = str_field(reference, "composite") {
            let nested_alias = str_field(reference, "alias").unwrap_or("");
            out.extend(resolve_alias_in_targets(
                doc,
                &json!({"composite": nested_cid, "alias": nested_alias}),
            ));
        }
    }
    out
}

fn resolve_output_endpoint(
    doc: &Value,
    endpoint: &Value,
    seen: &mut HashSet<String>,
) -> Option<(String, Value)> {
    if !endpoint.is_object() {
        return None;
    }
    let key = endpoint.to_string();
    if !seen.insert(key) {
        return None;
    }
    if let Some(bid) = str_field(endpoint, "blockie") {
        return Some((
            "blockie".into(),
            json!({"blockie": bid, "port": field(endpoint, "port").cloned().unwrap_or(Value::Null)}),
        ));
    }
    let cid = str_field(endpoint, "composite")?;
    let comp = field(doc, "composites")?.get(cid)?;
    let alias_id = str_field(endpoint, "alias").unwrap_or("");
    let alias = arr(field(comp, "aliases"))
        .iter()
        .find(|alias| str_field(alias, "id") == Some(alias_id))?;
    if str_field(alias, "direction") != Some("out") {
        return None;
    }
    let reference = arr(field(alias, "refs")).first()?;
    if let Some(fold) = str_field(reference, "fold") {
        return Some(("fold".into(), json!({"composite": cid, "fold": fold})));
    }
    if let Some(bid) = str_field(reference, "blockie") {
        return Some((
            "blockie".into(),
            json!({"blockie": bid, "port": field(reference, "port").cloned().unwrap_or(Value::Null)}),
        ));
    }
    if let Some(nested_cid) = str_field(reference, "composite") {
        let nested_alias = str_field(reference, "alias").unwrap_or("");
        return resolve_output_endpoint(
            doc,
            &json!({"composite": nested_cid, "alias": nested_alias}),
            seen,
        );
    }
    None
}

fn output_key(bid: &str, port: &str) -> String {
    format!("{bid}\u{0}{port}")
}

fn number_add(a: &Value, b: &Value) -> Value {
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return json!(x + y);
    }
    let x = a.as_f64().unwrap_or(0.0);
    let y = b.as_f64().unwrap_or(0.0);
    json!(x + y)
}

fn number_lt(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return x < y;
    }
    a.as_f64().unwrap_or(0.0) < b.as_f64().unwrap_or(0.0)
}

// ---------- value evaluator ----------

pub struct ValueEvaluator<'a> {
    pub doc: Value,
    pub process_outputs: HashMap<String, Value>,
    pub behaviors: &'a Behaviors,
    input_sources: HashMap<String, Value>,
    compute_cache: HashMap<String, HashMap<String, (String, Value)>>,
    fold_cache: HashMap<String, (String, Value)>,
    computing: HashSet<String>,
}

impl<'a> ValueEvaluator<'a> {
    pub fn new(
        doc: &Value,
        process_outputs: &HashMap<String, Value>,
        behaviors: &'a Behaviors,
    ) -> Self {
        let mut input_sources = HashMap::new();
        for conn in arr(field(doc, "connections")) {
            if !conn.is_object() {
                continue;
            }
            let destination = field(conn, "to").cloned().unwrap_or(Value::Null);
            let source = field(conn, "from").cloned().unwrap_or(Value::Null);
            for (bid, port) in resolve_alias_in_targets(doc, &destination) {
                input_sources.insert(output_key(&bid, &port), source.clone());
            }
        }
        Self {
            doc: doc.clone(),
            process_outputs: process_outputs.clone(),
            behaviors,
            input_sources,
            compute_cache: HashMap::new(),
            fold_cache: HashMap::new(),
            computing: HashSet::new(),
        }
    }

    pub fn resolve_endpoint(
        &mut self,
        endpoint: &Value,
    ) -> Result<(String, Value), ContractViolation> {
        if !endpoint.is_object() {
            return Ok(("unavailable".into(), Value::Null));
        }
        let resolved = resolve_output_endpoint(&self.doc, endpoint, &mut HashSet::new());
        let Some((kind, payload)) = resolved else {
            return Ok(("unavailable".into(), Value::Null));
        };
        if kind == "blockie" {
            let bid = str_field(&payload, "blockie").unwrap_or("").to_owned();
            let port_id = str_field(&payload, "port").unwrap_or("").to_owned();
            let bp = bp_of_blockie(&self.doc, &bid);
            let ports = ports_of(bp.as_ref());
            let Some(port) = ports.get(&port_id) else {
                return Ok(("unavailable".into(), Value::Null));
            };
            if str_field(port, "direction") != Some("out")
                || str_field(port, "kind") != Some("value")
            {
                return Ok(("unavailable".into(), Value::Null));
            }
            if str_field(port, "producer") == Some("process") {
                if run_for_host(&self.doc, &bid).is_none() {
                    return Ok(("unavailable".into(), Value::Null));
                }
                let key = output_key(&bid, &port_id);
                if let Some(value) = self.process_outputs.get(&key) {
                    return Ok(("available".into(), value.clone()));
                }
                return Ok(("unavailable".into(), Value::Null));
            }
            let outputs = self.evaluate_blockie(&bid)?;
            return Ok(outputs
                .get(&port_id)
                .cloned()
                .unwrap_or_else(|| ("stalled".into(), Value::Null)));
        }
        if kind == "fold" {
            let cid = str_field(&payload, "composite").unwrap_or("").to_owned();
            let fid = str_field(&payload, "fold").unwrap_or("").to_owned();
            return self.evaluate_fold(&cid, &fid);
        }
        Ok(("unavailable".into(), Value::Null))
    }

    pub fn evaluate_blockie(
        &mut self,
        bid: &str,
    ) -> Result<HashMap<String, (String, Value)>, ContractViolation> {
        if let Some(cached) = self.compute_cache.get(bid) {
            return Ok(cached.clone());
        }
        if self.computing.contains(bid) {
            return Ok(HashMap::new());
        }
        self.computing.insert(bid.to_owned());
        let bp = bp_of_blockie(&self.doc, bid);
        let blockie = field(&self.doc, "blockies")
            .and_then(|b| b.get(bid))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let bp_ports = ports_of(bp.as_ref());
        let out_ports: Vec<Value> = bp_ports
            .values()
            .filter(|port| {
                str_field(port, "direction") == Some("out")
                    && str_field(port, "kind") == Some("value")
                    && str_field(port, "producer") == Some("compute")
            })
            .cloned()
            .collect();
        let mut result: HashMap<String, (String, Value)> = HashMap::new();
        for port in &out_ports {
            if let Some(id) = str_field(port, "id") {
                result.insert(id.to_owned(), ("stalled".into(), Value::Null));
            }
        }
        if !out_ports.is_empty() {
            let in_ports: Vec<Value> = bp_ports
                .values()
                .filter(|port| {
                    str_field(port, "direction") == Some("in")
                        && str_field(port, "kind") == Some("value")
                })
                .cloned()
                .collect();
            let mut inputs: HashMap<String, (String, Value)> = HashMap::new();
            for port in &in_ports {
                let Some(port_id) = str_field(port, "id") else {
                    continue;
                };
                let source = self.input_sources.get(&output_key(bid, port_id)).cloned();
                let resolved = match source {
                    Some(source) => self.resolve_endpoint(&source)?,
                    None => ("unavailable".into(), Value::Null),
                };
                inputs.insert(port_id.to_owned(), resolved);
            }
            if !in_ports.is_empty() && inputs.values().any(|(status, _)| status != "available") {
                for port in &out_ports {
                    if let Some(id) = str_field(port, "id") {
                        result.insert(id.to_owned(), ("stalled".into(), Value::Null));
                    }
                }
            } else {
                let bp_id = bp.as_ref().and_then(|bp| str_field(bp, "id")).unwrap_or("");
                let compute_result = match self.behaviors.computes.get(bp_id) {
                    None => None,
                    Some(compute) => {
                        let state = field(&blockie, "state").cloned().unwrap_or(Value::Null);
                        let config = field(&blockie, "config").cloned().unwrap_or(Value::Null);
                        let mut available = Map::new();
                        for (key, (status, value)) in &inputs {
                            if status == "available" {
                                available.insert(key.clone(), value.clone());
                            }
                        }
                        Some(compute(&state, &config, &Value::Object(available)))
                    }
                };
                match compute_result {
                    None => {
                        for port in &out_ports {
                            if let Some(id) = str_field(port, "id") {
                                result.insert(id.to_owned(), ("stalled".into(), Value::Null));
                            }
                        }
                    }
                    Some(Err(_)) => {
                        for port in &out_ports {
                            if let Some(id) = str_field(port, "id") {
                                result.insert(id.to_owned(), ("error".into(), Value::Null));
                            }
                        }
                    }
                    Some(Ok(values)) => {
                        let Some(values_map) = values.as_object() else {
                            for port in &out_ports {
                                if let Some(id) = str_field(port, "id") {
                                    result.insert(id.to_owned(), ("error".into(), Value::Null));
                                }
                            }
                            self.computing.remove(bid);
                            self.compute_cache.insert(bid.to_owned(), result.clone());
                            return Ok(result);
                        };
                        for port in &out_ports {
                            let Some(pid) = str_field(port, "id") else {
                                continue;
                            };
                            let Some(value) = values_map.get(pid) else {
                                result.insert(pid.to_owned(), ("stalled".into(), Value::Null));
                                continue;
                            };
                            let port_type = field(port, "type").cloned().unwrap_or(Value::Null);
                            let mut probe = Vec::new();
                            validate_value(
                                &port_type,
                                value,
                                &mut probe,
                                &format!("/compute/{bid}/{pid}"),
                            );
                            if !probe.is_empty() {
                                self.computing.remove(bid);
                                return contract(format!(
                                    "compute output type violation at /compute/{bid}/{pid}"
                                ));
                            }
                            result.insert(pid.to_owned(), ("available".into(), value.clone()));
                        }
                    }
                }
            }
        }
        self.computing.remove(bid);
        self.compute_cache.insert(bid.to_owned(), result.clone());
        Ok(result)
    }

    pub fn evaluate_fold(
        &mut self,
        cid: &str,
        fid: &str,
    ) -> Result<(String, Value), ContractViolation> {
        let key = format!("{cid}\u{0}{fid}");
        if let Some(cached) = self.fold_cache.get(&key) {
            return Ok(cached.clone());
        }
        let comp = field(&self.doc, "composites")
            .and_then(|c| c.get(cid))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let Some(fold) = arr(field(&comp, "folds"))
            .iter()
            .find(|fold| str_field(fold, "id") == Some(fid))
            .cloned()
        else {
            return Ok(("unavailable".into(), Value::Null));
        };
        let select = field(&fold, "select").cloned().unwrap_or_else(|| json!({}));
        let selected_refs: Vec<Value> = if str_field(&select, "kind") == Some("members") {
            arr(field(&select, "members")).to_vec()
        } else {
            arr(field(&comp, "members"))
                .iter()
                .filter(|edge| str_field(edge, "role") == Some("member"))
                .filter_map(|edge| field(edge, "entity").cloned())
                .collect()
        };
        let port = str_field(&fold, "port").unwrap_or("");
        let mut values: Vec<Value> = Vec::new();
        for reference in &selected_refs {
            let (status, value) = if let Some(bid) = str_field(reference, "blockie") {
                let bp = bp_of_blockie(&self.doc, bid);
                if !ports_of(bp.as_ref()).contains_key(port) {
                    self.fold_cache
                        .insert(key.clone(), ("stalled".into(), Value::Null));
                    return Ok(("stalled".into(), Value::Null));
                }
                self.resolve_endpoint(&json!({"blockie": bid, "port": port}))?
            } else {
                let nested_cid = str_field(reference, "composite").unwrap_or("");
                self.resolve_endpoint(&json!({"composite": nested_cid, "alias": port}))?
            };
            if status != "available" {
                self.fold_cache
                    .insert(key.clone(), ("stalled".into(), Value::Null));
                return Ok(("stalled".into(), Value::Null));
            }
            values.push(value);
        }
        if values.is_empty() {
            let outcome = match field(&fold, "emptyValue") {
                Some(value) => ("available".into(), value.clone()),
                None => ("stalled".into(), Value::Null),
            };
            self.fold_cache.insert(key, outcome.clone());
            return Ok(outcome);
        }
        let op = str_field(&fold, "op").unwrap_or("");
        let result = match op {
            "sum" => Some(
                values
                    .iter()
                    .fold(json!(0), |acc, value| number_add(&acc, value)),
            ),
            "count" => Some(json!(values.len())),
            "min" => values
                .iter()
                .cloned()
                .reduce(|a, b| if number_lt(&b, &a) { b } else { a }),
            "max" => values
                .iter()
                .cloned()
                .reduce(|a, b| if number_lt(&a, &b) { b } else { a }),
            "collect" => Some(Value::Array(values)),
            _ => None,
        };
        let outcome = match result {
            Some(value) => ("available".into(), value),
            None => ("error".into(), Value::Null),
        };
        self.fold_cache.insert(key, outcome.clone());
        Ok(outcome)
    }
}

// ---------- transaction state ----------

#[derive(Debug, Clone, Serialize)]
pub struct TxOutcome {
    pub status: String,
    pub generation: u64,
    pub diagnostics: Vec<Diagnostic>,
    pub trace: Vec<Value>,
}

struct TxContext {
    trace: Vec<Value>,
    deferred_events: Vec<Value>,
    stepped: HashSet<String>,
    steps_used: usize,
    changed: bool,
    pending_outbox: Vec<Value>,
}

struct RuntimeData {
    ready: BTreeMap<String, u64>,
    pending_events: Vec<Value>,
    event_counter: u64,
    effect_counter: u64,
    outbox: Vec<Value>,
    effect_grants: BTreeSet<String>,
    effect_results_delivered: BTreeSet<String>,
}

pub struct Runtime {
    doc: Value,
    generation: u64,
    behaviors: Behaviors,
    runtime: RuntimeData,
    event_budget: usize,
    step_budget: usize,
    process_outputs: HashMap<String, Value>,
    read_baselines: HashMap<String, Value>,
    last_result: Option<TxOutcome>,
}

impl Runtime {
    pub fn new(
        document: &Value,
        behaviors: Behaviors,
        effect_grants: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            doc: document.clone(),
            generation: 0,
            behaviors,
            runtime: RuntimeData {
                ready: BTreeMap::new(),
                pending_events: Vec::new(),
                event_counter: 0,
                effect_counter: 0,
                outbox: Vec::new(),
                effect_grants: effect_grants.into_iter().collect(),
                effect_results_delivered: BTreeSet::new(),
            },
            event_budget: 1000,
            step_budget: 1000,
            process_outputs: HashMap::new(),
            read_baselines: HashMap::new(),
            last_result: None,
        }
    }

    pub fn with_budgets(mut self, event_budget: usize, step_budget: usize) -> Self {
        self.event_budget = event_budget;
        self.step_budget = step_budget;
        self
    }

    pub fn submit_event(&mut self, event: &Value, roles: &BTreeSet<String>) -> TxOutcome {
        self.submit_event_ex(event, roles, false, false)
    }

    pub fn submit_event_ex(
        &mut self,
        event: &Value,
        roles: &BTreeSet<String>,
        owner: bool,
        internal: bool,
    ) -> TxOutcome {
        if !internal {
            let diagnostics = authorize_event(&self.doc, event, roles, owner);
            if !diagnostics.is_empty() {
                let outcome = TxOutcome {
                    status: "rejected".into(),
                    generation: self.generation,
                    diagnostics,
                    trace: Vec::new(),
                };
                self.last_result = Some(outcome.clone());
                return outcome;
            }
        }
        let normalised = self.normalise_event(event);
        self.run_transaction(vec![normalised])
    }

    pub fn next_transaction(&mut self) -> Option<TxOutcome> {
        let pending = std::mem::take(&mut self.runtime.pending_events);
        if pending.is_empty() && self.runtime.ready.is_empty() {
            return None;
        }
        let outcome = self.run_transaction(pending);
        Some(outcome)
    }

    pub fn drain(&mut self, max_transactions: usize) -> Vec<TxOutcome> {
        let mut results = Vec::new();
        for _ in 0..max_transactions {
            let Some(outcome) = self.next_transaction() else {
                break;
            };
            results.push(outcome);
        }
        results
    }

    pub fn read_committed(&self) -> Value {
        self.doc.clone()
    }

    pub fn document(&self) -> &Value {
        &self.doc
    }

    /// Replace the World document after a document operation and invalidate derived runtime state.
    pub fn replace_document(&mut self, document: Value) {
        self.doc = document;
        self.process_outputs.clear();
        self.read_baselines.clear();
        self.runtime.ready.clear();
        self.runtime.pending_events.clear();
        self.runtime.outbox.clear();
        self.last_result = None;
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    pub fn behaviors_mut(&mut self) -> &mut Behaviors {
        &mut self.behaviors
    }

    pub fn grant_effect(&mut self, name: &str) {
        self.runtime.effect_grants.insert(name.to_owned());
    }

    pub fn submit_internal_event(&mut self, event: &Value) -> TxOutcome {
        self.submit_event_ex(event, &BTreeSet::new(), false, true)
    }

    pub fn process_outputs(&self) -> &HashMap<String, Value> {
        &self.process_outputs
    }

    pub fn behaviors(&self) -> &Behaviors {
        &self.behaviors
    }

    pub fn read_trace(&self, outcome: Option<&TxOutcome>) -> Vec<Value> {
        outcome
            .or(self.last_result.as_ref())
            .map(|result| result.trace.clone())
            .unwrap_or_default()
    }

    fn normalise_event(&mut self, event: &Value) -> Value {
        let mut ev = event.clone();
        if let Some(map) = ev.as_object_mut() {
            if !map.contains_key("id") {
                map.insert(
                    "id".into(),
                    Value::String(format!("ext-{}", self.runtime.event_counter + 1)),
                );
            }
            if !map.contains_key("origin") {
                map.insert("origin".into(), Value::String("principal".into()));
            }
        }
        self.runtime.event_counter += 1;
        ev
    }

    fn abort(
        &mut self,
        violation: ContractViolation,
        trace: Vec<Value>,
        ready_before: BTreeMap<String, u64>,
    ) -> TxOutcome {
        self.runtime.ready = ready_before;
        let outcome = TxOutcome {
            status: "aborted".into(),
            generation: self.generation,
            diagnostics: vec![Diagnostic::new("E_CONTRACT", violation.0, "")],
            trace,
        };
        self.last_result = Some(outcome.clone());
        outcome
    }

    fn run_transaction(&mut self, initial_events: Vec<Value>) -> TxOutcome {
        let mut staged = self.doc.clone();
        let mut staged_outputs = self.process_outputs.clone();
        let mut ctx = TxContext {
            trace: Vec::new(),
            deferred_events: Vec::new(),
            stepped: HashSet::new(),
            steps_used: 0,
            changed: false,
            pending_outbox: Vec::new(),
        };
        let ready_before = self.runtime.ready.clone();

        // event phase
        let mut queue: VecDeque<Value> = initial_events.into_iter().collect();
        let mut processed = 0usize;
        while let Some(ev) = queue.pop_front() {
            if processed >= self.event_budget {
                return self.abort(
                    ContractViolation("event budget exhausted".into()),
                    ctx.trace,
                    ready_before,
                );
            }
            processed += 1;
            if let Err(violation) = self.deliver_event(
                &mut ctx,
                &mut staged,
                &mut staged_outputs,
                &ev,
                Some(&mut queue),
                false,
            ) {
                return self.abort(violation, ctx.trace, ready_before);
            }
        }
        // process phase
        if let Err(violation) = self.process_phase(&mut ctx, &mut staged, &mut staged_outputs) {
            return self.abort(violation, ctx.trace, ready_before);
        }
        // terminal cleanup before value phase
        self.terminal_cleanup(&mut ctx, &mut staged, &mut staged_outputs);
        // value phase
        let mut evaluator = ValueEvaluator::new(&staged, &staged_outputs, &self.behaviors);
        if let Err(violation) = Self::evaluate_all_values(&mut evaluator) {
            return self.abort(violation, ctx.trace, ready_before);
        }
        // prepare / commit
        self.doc = staged;
        self.process_outputs = staged_outputs;
        self.runtime.pending_events = ctx.deferred_events;
        self.runtime.outbox.extend(ctx.pending_outbox);
        self.generation += 1;
        if let Err(violation) = Self::schedule_dependency_wakes(
            &self.doc,
            &mut self.read_baselines,
            &mut self.runtime.ready,
            self.generation,
            &mut evaluator,
        ) {
            return self.abort(violation, ctx.trace, ready_before);
        }
        ctx.trace
            .push(json!({"phase": "commit", "generation": self.generation}));
        let outcome = TxOutcome {
            status: "committed".into(),
            generation: self.generation,
            diagnostics: Vec::new(),
            trace: ctx.trace,
        };
        self.last_result = Some(outcome.clone());
        outcome
    }

    fn deliver_event(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        staged_outputs: &mut HashMap<String, Value>,
        ev: &Value,
        queue: Option<&mut VecDeque<Value>>,
        process_phase: bool,
    ) -> Result<(), ContractViolation> {
        let endpoint = field(ev, "endpoint").cloned().unwrap_or(Value::Null);
        if str_field(&endpoint, "composite").is_some() {
            let targets = resolve_alias_in_targets(staged, &endpoint);
            let mut queue = queue;
            for (bid, port_id) in targets {
                self.deliver_blockie_input(
                    ctx,
                    staged,
                    staged_outputs,
                    &bid,
                    &port_id,
                    ev,
                    queue.as_deref_mut(),
                    process_phase,
                )?;
            }
            return Ok(());
        }
        if let Some(bid) = str_field(&endpoint, "blockie").map(str::to_owned) {
            let port_id = str_field(&endpoint, "port").unwrap_or("").to_owned();
            self.deliver_blockie_input(
                ctx,
                staged,
                staged_outputs,
                &bid,
                &port_id,
                ev,
                queue,
                process_phase,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_blockie_input(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        staged_outputs: &mut HashMap<String, Value>,
        bid: &str,
        port_id: &str,
        ev: &Value,
        queue: Option<&mut VecDeque<Value>>,
        process_phase: bool,
    ) -> Result<(), ContractViolation> {
        let bp = bp_of_blockie(staged, bid);
        let ports = ports_of(bp.as_ref());
        let Some(port) = ports.get(port_id) else {
            return contract(format!(
                "event target {bid}.{port_id} is not an event input"
            ));
        };
        if str_field(port, "direction") != Some("in") || str_field(port, "kind") != Some("event") {
            return contract(format!(
                "event target {bid}.{port_id} is not an event input"
            ));
        }
        let mut probe = Vec::new();
        validate_value(
            field(port, "type").unwrap_or(&Value::Null),
            field(ev, "payload").unwrap_or(&Value::Null),
            &mut probe,
            &format!("/event/{bid}/{port_id}"),
        );
        if !probe.is_empty() {
            return contract("event payload type violation");
        }
        let active = run_for_host(staged, bid);
        let mut claimed_run: Option<String> = None;
        if let Some((rid, run)) = &active {
            let proc = proc_by_ref(staged, field(run, "definition").unwrap_or(&Value::Null));
            if let Some(proc) = proc {
                let host = field(&proc, "host").cloned().unwrap_or_else(|| json!({}));
                if arr(field(&host, "claims"))
                    .iter()
                    .any(|claim| claim.as_str() == Some(port_id))
                {
                    claimed_run = Some(rid.clone());
                }
            }
        }
        if let Some(rid) = claimed_run {
            if process_phase && ctx.stepped.contains(&rid) {
                ctx.deferred_events.push(ev.clone());
                return Ok(());
            }
            let event_id = str_field(ev, "id").unwrap_or("").to_owned();
            let delivery_id = format!("{event_id}:{bid}.{port_id}");
            let mut item = Map::new();
            item.insert("delivery".into(), Value::String(delivery_id));
            item.insert("event".into(), Value::String(event_id.clone()));
            item.insert("port".into(), Value::String(port_id.to_owned()));
            item.insert(
                "payload".into(),
                field(ev, "payload").cloned().unwrap_or(Value::Null),
            );
            if let Some(causation) = field(ev, "causation").filter(|value| !value.is_null()) {
                item.insert("causation".into(), causation.clone());
            }
            {
                let run = staged
                    .get_mut("runs")
                    .and_then(|runs| runs.get_mut(&rid))
                    .ok_or_else(|| ContractViolation("claimed run missing".into()))?;
                let run_map = run.as_object_mut().unwrap();
                let inbox = run_map
                    .entry("inbox")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(items) = inbox.as_array_mut() {
                    items.push(Value::Object(item));
                }
                if matches!(
                    run_map.get("status").and_then(Value::as_str),
                    Some("waiting" | "queued")
                ) {
                    run_map.insert("status".into(), Value::String("queued".into()));
                    run_map.remove("wait");
                }
            }
            self.runtime.ready.insert(rid.clone(), self.generation + 1);
            ctx.trace.push(json!({
                "phase": "event",
                "kind": "inbox_append",
                "event": event_id,
                "run": rid,
                "port": port_id,
            }));
            return Ok(());
        }
        // reducer-owned input
        let bp_id = bp.as_ref().and_then(|bp| str_field(bp, "id")).unwrap_or("");
        let Some(reducer) = self.behaviors.reducers.get(bp_id) else {
            return contract(format!("no reducer for unclaimed input {bid}.{port_id}"));
        };
        let blockie = field(staged, "blockies")
            .and_then(|b| b.get(bid))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let state = field(&blockie, "state").cloned().unwrap_or(Value::Null);
        let config = field(&blockie, "config").cloned().unwrap_or(Value::Null);
        let reducer_event = json!({
            "port": port_id,
            "payload": field(ev, "payload").cloned().unwrap_or(Value::Null),
            "event": field(ev, "id").cloned().unwrap_or(Value::Null),
            "causation": field(ev, "causation").cloned().unwrap_or(Value::Null),
        });
        let (new_state, emissions) = reducer(&state, &config, &reducer_event)
            .map_err(|message| ContractViolation(format!("reducer failure: {message}")))?;
        let bp_state_type = bp
            .as_ref()
            .and_then(|bp| field(bp, "state"))
            .and_then(|state| field(state, "type"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut state_probe = Vec::new();
        validate_value(
            &bp_state_type,
            &new_state,
            &mut state_probe,
            &format!("/blockies/{bid}/state"),
        );
        if !state_probe.is_empty() {
            return contract("reducer state type violation");
        }
        if let Some(blockie) = staged
            .get_mut("blockies")
            .and_then(|blockies| blockies.get_mut(bid))
        {
            blockie["state"] = new_state;
        }
        ctx.changed = true;
        ctx.trace.push(json!({
            "phase": "event",
            "kind": "reduce",
            "blockie": bid,
            "port": port_id,
        }));
        let causation = field(ev, "id").cloned().unwrap_or(Value::Null);
        let mut queue = queue;
        for emission in emissions {
            let out_port = str_field(&emission, "port").unwrap_or("").to_owned();
            let payload = field(&emission, "payload").cloned().unwrap_or(Value::Null);
            self.emit_output_event(
                ctx,
                staged,
                staged_outputs,
                bid,
                &out_port,
                payload,
                &causation,
                queue.as_deref_mut(),
                false,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_output_event(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        staged_outputs: &mut HashMap<String, Value>,
        bid: &str,
        out_port: &str,
        payload: Value,
        causation: &Value,
        mut queue: Option<&mut VecDeque<Value>>,
        process_phase: bool,
    ) -> Result<(), ContractViolation> {
        let connections = arr(field(staged, "connections")).to_vec();
        for conn in connections {
            if !conn.is_object() {
                continue;
            }
            let from = field(&conn, "from").cloned().unwrap_or(Value::Null);
            let Some((kind, reference)) =
                resolve_output_endpoint(staged, &from, &mut HashSet::new())
            else {
                continue;
            };
            if kind != "blockie"
                || str_field(&reference, "blockie") != Some(bid)
                || str_field(&reference, "port") != Some(out_port)
            {
                continue;
            }
            let new_ev = json!({
                "id": self.next_event_id(),
                "endpoint": field(&conn, "to").cloned().unwrap_or(Value::Null),
                "payload": payload,
                "origin": "in-world",
                "emitter": bid,
                "causation": causation,
            });
            if process_phase {
                self.deliver_process_event(ctx, staged, staged_outputs, &new_ev)?;
            } else if let Some(queue) = queue.as_deref_mut() {
                queue.push_back(new_ev);
            } else {
                self.deliver_event(ctx, staged, staged_outputs, &new_ev, None, false)?;
            }
        }
        Ok(())
    }

    fn next_event_id(&mut self) -> String {
        self.runtime.event_counter += 1;
        format!("evt-{}", self.runtime.event_counter)
    }

    fn deliver_process_event(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        _staged_outputs: &mut HashMap<String, Value>,
        ev: &Value,
    ) -> Result<(), ContractViolation> {
        let endpoint = field(ev, "endpoint").cloned().unwrap_or(Value::Null);
        let targets: Vec<(String, String)> = if let Some(cid) = str_field(&endpoint, "composite") {
            let alias = str_field(&endpoint, "alias").unwrap_or("");
            resolve_alias_in_targets(staged, &json!({"composite": cid, "alias": alias}))
        } else if let Some(bid) = str_field(&endpoint, "blockie") {
            vec![(
                bid.to_owned(),
                str_field(&endpoint, "port").unwrap_or("").to_owned(),
            )]
        } else {
            Vec::new()
        };
        for (bid, port_id) in targets {
            let mut claimed = false;
            if let Some((rid, run)) = run_for_host(staged, &bid) {
                let proc = proc_by_ref(staged, field(&run, "definition").unwrap_or(&Value::Null));
                let is_claimed = proc.is_some_and(|proc| {
                    let host = field(&proc, "host").cloned().unwrap_or_else(|| json!({}));
                    arr(field(&host, "claims"))
                        .iter()
                        .any(|claim| claim.as_str() == Some(port_id.as_str()))
                });
                if is_claimed {
                    claimed = true;
                    if !ctx.stepped.contains(&rid) {
                        let event_id = str_field(ev, "id").unwrap_or("").to_owned();
                        let mut item = Map::new();
                        item.insert(
                            "delivery".into(),
                            Value::String(format!("{event_id}:{bid}.{port_id}")),
                        );
                        item.insert("event".into(), Value::String(event_id.clone()));
                        item.insert("port".into(), Value::String(port_id.clone()));
                        item.insert(
                            "payload".into(),
                            field(ev, "payload").cloned().unwrap_or(Value::Null),
                        );
                        if let Some(causation) =
                            field(ev, "causation").filter(|value| !value.is_null())
                        {
                            item.insert("causation".into(), causation.clone());
                        }
                        if let Some(run) =
                            staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid))
                        {
                            let run_map = run.as_object_mut().unwrap();
                            let inbox = run_map
                                .entry("inbox")
                                .or_insert_with(|| Value::Array(Vec::new()));
                            if let Some(items) = inbox.as_array_mut() {
                                items.push(Value::Object(item));
                            }
                            if matches!(
                                run_map.get("status").and_then(Value::as_str),
                                Some("waiting" | "queued")
                            ) {
                                run_map.insert("status".into(), Value::String("queued".into()));
                                run_map.remove("wait");
                            }
                        }
                        self.runtime.ready.insert(rid.clone(), self.generation + 1);
                        ctx.trace.push(json!({
                            "phase": "process",
                            "kind": "dispatch",
                            "event": event_id,
                            "run": rid,
                            "port": port_id,
                            "endpoint": endpoint,
                            "causation": field(ev, "causation").cloned().unwrap_or(Value::Null),
                        }));
                    } else {
                        ctx.deferred_events.push(ev.clone());
                    }
                }
            }
            if !claimed {
                ctx.deferred_events.push(ev.clone());
            }
        }
        Ok(())
    }

    fn process_phase(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        staged_outputs: &mut HashMap<String, Value>,
    ) -> Result<(), ContractViolation> {
        loop {
            let mut candidates: Vec<(u64, String)> = Vec::new();
            for (rid, ready_gen) in &self.runtime.ready {
                let run = field(staged, "runs").and_then(|runs| runs.get(rid));
                let Some(run) = run.filter(|run| run.is_object()) else {
                    continue;
                };
                if ctx.stepped.contains(rid) {
                    continue;
                }
                if !blockies_validate::is_active_status(str_field(run, "status")) {
                    continue;
                }
                candidates.push((*ready_gen, rid.clone()));
            }
            if candidates.is_empty() {
                break;
            }
            if ctx.steps_used >= self.step_budget {
                break;
            }
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let (_, rid) = candidates[0].clone();
            self.runtime.ready.remove(&rid);
            ctx.stepped.insert(rid.clone());
            ctx.steps_used += 1;
            let run = field(staged, "runs")
                .and_then(|runs| runs.get(&rid))
                .cloned()
                .ok_or_else(|| ContractViolation("run disappeared".into()))?;
            let host = str_field(&run, "host").unwrap_or("").to_owned();
            let proc = proc_by_ref(staged, field(&run, "definition").unwrap_or(&Value::Null));
            let blockie = field(staged, "blockies")
                .and_then(|blockies| blockies.get(&host))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let bp = bp_of_blockie(staged, &host);
            let mut evaluator = ValueEvaluator::new(staged, staged_outputs, &self.behaviors);
            let mut reads = Map::new();
            let proc_host = proc
                .as_ref()
                .and_then(|proc| field(proc, "host"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            for port_id in arr(field(&proc_host, "reads")) {
                let port_id = port_id.as_str().unwrap_or("");
                let source = evaluator
                    .input_sources
                    .get(&output_key(&host, port_id))
                    .cloned();
                let (status, value) = match source {
                    Some(source) => evaluator.resolve_endpoint(&source)?,
                    None => ("unavailable".into(), Value::Null),
                };
                let mut read = Map::new();
                read.insert("status".into(), Value::String(status.clone()));
                if status == "available" {
                    read.insert("value".into(), value);
                }
                reads.insert(port_id.to_owned(), Value::Object(read));
            }
            let mut snapshot_map = Map::new();
            snapshot_map.insert("generation".into(), json!(self.generation));
            snapshot_map.insert(
                "state".into(),
                field(&run, "state").cloned().unwrap_or(Value::Null),
            );
            snapshot_map.insert(
                "config".into(),
                field(&blockie, "config").cloned().unwrap_or(Value::Null),
            );
            snapshot_map.insert("reads".into(), Value::Object(reads));
            snapshot_map.insert(
                "inbox".into(),
                field(&run, "inbox").cloned().unwrap_or_else(|| json!([])),
            );
            if let Some(grant) = field(&run, "grant") {
                snapshot_map.insert("grant".into(), grant.clone());
            }
            let snapshot = Value::Object(snapshot_map);
            let proc_id = proc
                .as_ref()
                .and_then(|proc| str_field(proc, "id"))
                .unwrap_or("")
                .to_owned();
            let Some(step_fn) = self.behaviors.steps.get(&proc_id) else {
                return contract(format!("no step adapter for process {proc_id}"));
            };
            let was_cancelling = str_field(&run, "status") == Some("cancelling");
            let step_result = step_fn(&snapshot);
            let result = match step_result {
                Err(message) => {
                    // run-local failure commits
                    ctx.trace.push(json!({
                        "phase": "process",
                        "kind": "step_throw",
                        "run": rid,
                        "error": message,
                    }));
                    if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                        run["status"] = json!("failed");
                        run["ack"] = json!("unacknowledged");
                        if let Some(map) = run.as_object_mut() {
                            map.remove("wait");
                            map.insert("inbox".into(), json!([]));
                        }
                    }
                    staged_outputs.remove(&output_key(&host, "result"));
                    let prefix = format!("{host}\u{0}");
                    staged_outputs.retain(|key, _| !key.starts_with(&prefix));
                    self.runtime.ready.remove(&rid);
                    ctx.changed = true;
                    continue;
                }
                Ok(result) => result,
            };
            if !result.is_object() || field(&result, "state").is_none() {
                return contract("step result must contain state");
            }
            if field(&result, "wait").is_some() && field(&result, "outcome").is_some() {
                return contract("step result cannot contain both wait and outcome");
            }
            let state_type = proc
                .as_ref()
                .and_then(|proc| field(proc, "stateType"))
                .cloned()
                .unwrap_or(Value::Null);
            let mut probe = Vec::new();
            validate_value(
                &state_type,
                field(&result, "state").unwrap_or(&Value::Null),
                &mut probe,
                &format!("/runs/{rid}/state"),
            );
            if !probe.is_empty() {
                return contract("step state type violation");
            }
            let first_event = arr(field(&snapshot, "inbox"))
                .first()
                .and_then(|item| field(item, "event"))
                .cloned()
                .unwrap_or(Value::Null);
            ctx.trace.push(json!({
                "phase": "process",
                "kind": "step",
                "run": rid,
                "causation": first_event,
            }));
            if was_cancelling {
                if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                    run["state"] = field(&result, "state").cloned().unwrap_or(Value::Null);
                    run["status"] = json!("cancelled");
                    run["ack"] = json!("unacknowledged");
                    if let Some(map) = run.as_object_mut() {
                        map.remove("wait");
                        map.insert("inbox".into(), json!([]));
                    }
                }
                let prefix = format!("{host}\u{0}");
                staged_outputs.retain(|key, _| !key.starts_with(&prefix));
                ctx.changed = true;
                continue;
            }
            if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                run["state"] = field(&result, "state").cloned().unwrap_or(Value::Null);
                if let Some(map) = run.as_object_mut() {
                    map.insert("inbox".into(), json!([]));
                }
            }
            let host_ports = ports_of(bp.as_ref());
            let host_contract = proc
                .as_ref()
                .and_then(|proc| field(proc, "host"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let causation = arr(field(&snapshot, "inbox"))
                .first()
                .and_then(|item| field(item, "event"))
                .cloned()
                .unwrap_or(Value::Null);
            // publish
            for (port_id, value) in field(&result, "publish")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                let Some(port) = host_ports.get(port_id) else {
                    return contract(format!("undeclared publish port {port_id}"));
                };
                let mut publish_probe = Vec::new();
                validate_value(
                    field(port, "type").unwrap_or(&Value::Null),
                    value,
                    &mut publish_probe,
                    &format!("/publish/{port_id}"),
                );
                if !publish_probe.is_empty() {
                    return contract("publish value type violation");
                }
                if str_field(port, "kind") == Some("value")
                    && str_field(port, "producer") == Some("process")
                    && arr(field(&host_contract, "publishes"))
                        .iter()
                        .any(|item| item.as_str() == Some(port_id.as_str()))
                {
                    staged_outputs.insert(output_key(&host, port_id), value.clone());
                } else if str_field(port, "kind") == Some("event")
                    && arr(field(&host_contract, "emits"))
                        .iter()
                        .any(|item| item.as_str() == Some(port_id.as_str()))
                {
                    self.emit_output_event(
                        ctx,
                        staged,
                        staged_outputs,
                        &host,
                        port_id,
                        value.clone(),
                        &causation,
                        None,
                        true,
                    )?;
                } else {
                    return contract(format!(
                        "port {port_id} is not declared for publish/emits by this Run"
                    ));
                }
            }
            // dispatch
            for disp in arr(field(&result, "dispatch")) {
                let run_now = field(staged, "runs")
                    .and_then(|runs| runs.get(&rid))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                self.validate_dispatch(staged, &run_now, disp)?;
                let target = field(disp, "to").cloned().unwrap_or(Value::Null);
                let port = field(disp, "port").cloned().unwrap_or(Value::Null);
                let endpoint = if str_field(&target, "blockie").is_some() {
                    json!({"blockie": field(&target,"blockie").cloned().unwrap_or(Value::Null), "port": port})
                } else {
                    json!({"composite": field(&target,"composite").cloned().unwrap_or(Value::Null), "alias": port})
                };
                let ev = json!({
                    "id": self.next_event_id(),
                    "endpoint": endpoint,
                    "payload": field(disp, "payload").cloned().unwrap_or(Value::Null),
                    "origin": "in-world",
                    "emitter": host,
                    "causation": causation,
                });
                self.deliver_process_event(ctx, staged, staged_outputs, &ev)?;
            }
            // effects
            for req in arr(field(&result, "effects")) {
                self.validate_effect_request(proc.as_ref(), req)?;
                self.runtime.effect_counter += 1;
                let name = str_field(req, "name").unwrap_or("").to_owned();
                let completion_port = proc
                    .as_ref()
                    .and_then(|proc| field(proc, "effects"))
                    .and_then(|effects| effects.get(&name))
                    .and_then(|decl| str_field(decl, "completionPort"))
                    .unwrap_or("")
                    .to_owned();
                ctx.pending_outbox.push(json!({
                    "id": format!("eff-{}", self.runtime.effect_counter),
                    "run": rid,
                    "host": host,
                    "name": name,
                    "request": field(req, "request").cloned().unwrap_or(Value::Null),
                    "idempotencyKey": field(req, "idempotencyKey").cloned().unwrap_or(Value::Null),
                    "completionPort": completion_port,
                    "status": "pending",
                }));
            }
            // outcome / wait / continue
            if let Some(outcome) = field(&result, "outcome") {
                let status = if let Some(map) = outcome.as_object() {
                    map.get("status").cloned().unwrap_or(Value::Null)
                } else {
                    outcome.clone()
                };
                let status = status.as_str().unwrap_or("");
                if status != "succeeded" && status != "failed" {
                    return contract("step outcome must be succeeded or failed");
                }
                if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                    run["status"] = json!(status);
                    run["ack"] = json!("unacknowledged");
                    if let Some(map) = run.as_object_mut() {
                        map.remove("wait");
                    }
                }
                self.runtime.ready.remove(&rid);
                let prefix = format!("{host}\u{0}");
                staged_outputs.retain(|key, _| !key.starts_with(&prefix));
            } else if let Some(wait) = field(&result, "wait") {
                let reason = str_field(wait, "reason").unwrap_or("");
                if !wait.is_object()
                    || ![
                        "inbox",
                        "human_permission",
                        "human_question",
                        "human_auth",
                        "external_service",
                        "timer",
                        "dependency",
                    ]
                    .contains(&reason)
                {
                    return contract("invalid wait condition");
                }
                if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                    run["status"] = json!("waiting");
                    run["wait"] = wait.clone();
                }
            } else {
                if let Some(run) = staged.get_mut("runs").and_then(|runs| runs.get_mut(&rid)) {
                    run["status"] = json!("queued");
                }
                self.runtime.ready.insert(rid.clone(), self.generation + 1);
            }
            ctx.changed = true;
        }
        Ok(())
    }

    fn validate_dispatch(
        &self,
        staged: &Value,
        run: &Value,
        disp: &Value,
    ) -> Result<(), ContractViolation> {
        let Some(grant) = field(run, "grant").filter(|grant| grant.is_object()) else {
            return contract("Run has no dispatch grant");
        };
        let target = field(disp, "to").cloned().unwrap_or(Value::Null);
        if !arr(field(grant, "memberSet"))
            .iter()
            .any(|member| member == &target)
        {
            return contract("dispatch target outside memberSet");
        }
        let Some(port) = field(disp, "port").and_then(Value::as_str) else {
            return contract("dispatch requires a port");
        };
        if let Some(bid) = str_field(&target, "blockie") {
            let bp = bp_of_blockie(staged, bid);
            let ports = ports_of(bp.as_ref());
            let Some(port_def) = ports.get(port) else {
                return contract("dispatch target is not an event input");
            };
            if str_field(port_def, "direction") != Some("in")
                || str_field(port_def, "kind") != Some("event")
            {
                return contract("dispatch target is not an event input");
            }
        }
        Ok(())
    }

    fn validate_effect_request(
        &self,
        proc: Option<&Value>,
        req: &Value,
    ) -> Result<(), ContractViolation> {
        if !req.is_object() || !str_field(req, "idempotencyKey").is_some_and(|key| !key.is_empty())
        {
            return contract("effect request requires non-empty idempotencyKey");
        }
        let decls = proc
            .and_then(|proc| field(proc, "effects"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let name = str_field(req, "name").unwrap_or("");
        let Some(decl) = field(&decls, name) else {
            return contract(format!("undeclared effect {name}"));
        };
        if !self.runtime.effect_grants.contains(name) {
            return contract(format!("effect {name} is not granted by the host"));
        }
        let mut probe = Vec::new();
        validate_value(
            field(decl, "request").unwrap_or(&Value::Null),
            field(req, "request").unwrap_or(&Value::Null),
            &mut probe,
            &format!("/effects/{name}"),
        );
        if !probe.is_empty() {
            return contract("effect request type violation");
        }
        Ok(())
    }

    fn terminal_cleanup(
        &mut self,
        ctx: &mut TxContext,
        staged: &mut Value,
        staged_outputs: &mut HashMap<String, Value>,
    ) {
        let run_ids: Vec<String> = field(staged, "runs")
            .and_then(Value::as_object)
            .map(|runs| runs.keys().cloned().collect())
            .unwrap_or_default();
        for rid in &run_ids {
            let run = field(staged, "runs")
                .and_then(|runs| runs.get(rid))
                .cloned()
                .unwrap_or(Value::Null);
            if !run.is_object() || !blockies_validate::is_terminal_status(str_field(&run, "status"))
            {
                continue;
            }
            let host = str_field(&run, "host").unwrap_or("").to_owned();
            let prefix = format!("{host}\u{0}");
            staged_outputs.retain(|key, _| !key.starts_with(&prefix));
            if let Some(grant) = field(&run, "grant").cloned() {
                let cid = str_field(&grant, "composite").unwrap_or("");
                if let Some(comp) = staged.get_mut("composites").and_then(|c| c.get_mut(cid)) {
                    let manager_run = comp
                        .as_object()
                        .and_then(|map| map.get("manager"))
                        .and_then(|manager| str_field(manager, "run"))
                        .unwrap_or("")
                        .to_owned();
                    if manager_run == *rid {
                        if let Some(map) = comp.as_object_mut() {
                            map.remove("manager");
                        }
                        let epoch = comp
                            .get("designationEpoch")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        comp["designationEpoch"] = json!(epoch + 1);
                    }
                }
                if let Some(run_map) = staged
                    .get_mut("runs")
                    .and_then(|runs| runs.get_mut(rid))
                    .and_then(Value::as_object_mut)
                {
                    run_map.remove("grant");
                }
                ctx.changed = true;
            }
            let composite_ids: Vec<String> = field(staged, "composites")
                .and_then(Value::as_object)
                .map(|map| map.keys().cloned().collect())
                .unwrap_or_default();
            for cid in composite_ids {
                if let Some(comp) = staged.get_mut("composites").and_then(|c| c.get_mut(&cid)) {
                    let is_manager = comp
                        .as_object()
                        .and_then(|map| map.get("manager"))
                        .is_some_and(|manager| str_field(manager, "run") == Some(rid));
                    if is_manager {
                        if let Some(map) = comp.as_object_mut() {
                            map.remove("manager");
                        }
                        let epoch = comp
                            .get("designationEpoch")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        comp["designationEpoch"] = json!(epoch + 1);
                        ctx.changed = true;
                    }
                }
            }
        }
        for rid in run_ids {
            let is_terminal_grant = field(staged, "runs")
                .and_then(|runs| runs.get(&rid))
                .is_some_and(|run| {
                    blockies_validate::is_terminal_status(str_field(run, "status"))
                        && field(run, "grant").is_some()
                });
            if is_terminal_grant {
                if let Some(run_map) = staged
                    .get_mut("runs")
                    .and_then(|runs| runs.get_mut(&rid))
                    .and_then(Value::as_object_mut)
                {
                    run_map.remove("grant");
                }
                ctx.changed = true;
            }
        }
    }

    fn evaluate_all_values(evaluator: &mut ValueEvaluator<'_>) -> Result<(), ContractViolation> {
        let ids: Vec<String> = field(&evaluator.doc, "blockies")
            .and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        for bid in ids {
            evaluator.evaluate_blockie(&bid)?;
        }
        let composites = field(&evaluator.doc, "composites")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (cid, comp) in composites {
            for fold in arr(field(&comp, "folds")) {
                let fid = str_field(fold, "id").unwrap_or("");
                evaluator.evaluate_fold(&cid, fid)?;
            }
        }
        Ok(())
    }

    fn schedule_dependency_wakes(
        doc: &Value,
        read_baselines: &mut HashMap<String, Value>,
        ready: &mut BTreeMap<String, u64>,
        generation: u64,
        evaluator: &mut ValueEvaluator<'_>,
    ) -> Result<(), ContractViolation> {
        let runs = field(doc, "runs")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (rid, run) in runs {
            if str_field(&run, "status") != Some("waiting") {
                continue;
            }
            let wait = field(&run, "wait").cloned().unwrap_or_else(|| json!({}));
            if str_field(&wait, "reason") != Some("dependency") {
                continue;
            }
            let host = str_field(&run, "host").unwrap_or("").to_owned();
            let proc = proc_by_ref(doc, field(&run, "definition").unwrap_or(&Value::Null));
            let reads = proc
                .as_ref()
                .and_then(|proc| field(proc, "host"))
                .map(|host| arr(field(host, "reads")).to_vec())
                .unwrap_or_default();
            let mut current = Map::new();
            for port_id in reads {
                let port_id = port_id.as_str().unwrap_or("");
                let source = evaluator
                    .input_sources
                    .get(&output_key(&host, port_id))
                    .cloned();
                let (status, value) = match source {
                    Some(source) => evaluator.resolve_endpoint(&source)?,
                    None => ("unavailable".into(), Value::Null),
                };
                current.insert(port_id.to_owned(), json!([status, value]));
            }
            let current = Value::Object(current);
            match read_baselines.get(&rid) {
                None => {
                    read_baselines.insert(rid.clone(), current);
                }
                Some(baseline) if baseline != &current => {
                    read_baselines.insert(rid.clone(), current);
                    ready.insert(rid, generation);
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    // ---------- effects ----------

    pub fn deliver_effect_completion(
        &mut self,
        request: &Value,
        status: &str,
        value: Value,
        error: Option<&str>,
    ) -> TxOutcome {
        let request_id = str_field(request, "id").unwrap_or("").to_owned();
        if self.runtime.effect_results_delivered.contains(&request_id) {
            return TxOutcome {
                status: "duplicate_ignored".into(),
                generation: self.generation,
                diagnostics: Vec::new(),
                trace: Vec::new(),
            };
        }
        if status == "ok" {
            let run_id = str_field(request, "run").unwrap_or("");
            let run = field(&self.doc, "runs")
                .and_then(|runs| runs.get(run_id))
                .cloned()
                .unwrap_or(Value::Null);
            let proc = proc_by_ref(&self.doc, field(&run, "definition").unwrap_or(&Value::Null));
            let effect_name = str_field(request, "name").unwrap_or("");
            let result_type = proc
                .as_ref()
                .and_then(|proc| field(proc, "effects"))
                .and_then(|effects| effects.get(effect_name))
                .and_then(|decl| field(decl, "result"))
                .cloned()
                .unwrap_or(Value::Null);
            let mut probe = Vec::new();
            validate_value(&result_type, &value, &mut probe, "/completion/value");
            if !probe.is_empty() {
                return self.abort(
                    ContractViolation("effect completion value type violation".into()),
                    Vec::new(),
                    self.runtime.ready.clone(),
                );
            }
        }
        let mut payload = Map::new();
        payload.insert(
            "effect".into(),
            field(request, "name").cloned().unwrap_or(Value::Null),
        );
        payload.insert("request".into(), Value::String(request_id.clone()));
        payload.insert("status".into(), Value::String(status.to_owned()));
        if status == "ok" {
            payload.insert("value".into(), value);
        }
        if let Some(error) = error {
            payload.insert("error".into(), Value::String(error.to_owned()));
        }
        let host = str_field(request, "host").unwrap_or("").to_owned();
        let port = str_field(request, "completionPort")
            .unwrap_or("")
            .to_owned();
        let run_id = str_field(request, "run").unwrap_or("").to_owned();
        let run = field(&self.doc, "runs")
            .and_then(|runs| runs.get(&run_id))
            .cloned();
        let discard = match &run {
            None => true,
            Some(run) => {
                blockies_validate::is_terminal_status(str_field(run, "status"))
                    || str_field(run, "host") != Some(host.as_str())
            }
        };
        if discard {
            self.runtime.effect_results_delivered.insert(request_id);
            return TxOutcome {
                status: "discarded_terminal".into(),
                generation: self.generation,
                diagnostics: Vec::new(),
                trace: Vec::new(),
            };
        }
        let event = json!({
            "id": format!("effdone-{request_id}"),
            "endpoint": {"blockie": host, "port": port},
            "payload": Value::Object(payload),
            "origin": "effect-executor",
            "effectRequest": request_id,
        });
        let outcome = self.submit_event_ex(&event, &BTreeSet::new(), false, true);
        if outcome.status == "committed" {
            self.runtime.effect_results_delivered.insert(request_id);
        }
        outcome
    }

    pub fn outbox(&self) -> &[Value] {
        &self.runtime.outbox
    }

    pub fn take_outbox(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.runtime.outbox)
    }
}
