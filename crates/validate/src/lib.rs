//! Reference validator for the Blockies protocol (0.x drafts).
//!
//! Validates cross-references, invariants, value types and objective authority over parsed JSON.
//! This is the deterministic A1 validation pass; it never reads time, I/O or environment.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::Serialize;
use serde_json::{json, Map, Value};

pub const ACTIVE_RUN_STATUSES: &[&str] =
    &["queued", "running", "waiting", "suspended", "cancelling"];
pub const TERMINAL_RUN_STATUSES: &[&str] = &["succeeded", "failed", "cancelled"];
pub const FOLD_OPS: &[&str] = &["sum", "count", "min", "max", "collect"];
pub const ORDERED_PRIMITIVES: &[&str] = &[
    "integer", "number", "decimal", "string", "date", "time", "datetime", "duration",
];
pub const NUMERIC_PRIMITIVES: &[&str] = &["integer", "number", "decimal"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    pub path: String,
}

impl Diagnostic {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            path: path.into(),
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}: {}", self.code, self.message)
        } else {
            write!(f, "{} at {}: {}", self.code, self.path, self.message)
        }
    }
}

pub fn is_active_status(status: Option<&str>) -> bool {
    status.is_some_and(|value| ACTIVE_RUN_STATUSES.contains(&value))
}

pub fn is_terminal_status(status: Option<&str>) -> bool {
    status.is_some_and(|value| TERMINAL_RUN_STATUSES.contains(&value))
}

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

fn is_blockie_ref(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("blockie").is_some_and(Value::is_string))
}

fn is_composite_ref(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("composite").is_some_and(Value::is_string))
}

fn entity_key(value: &Value) -> Option<String> {
    if is_blockie_ref(value) {
        return Some(format!(
            "blockie:{}",
            value.get("blockie").and_then(Value::as_str).unwrap()
        ));
    }
    if is_composite_ref(value) {
        return Some(format!(
            "composite:{}",
            value.get("composite").and_then(Value::as_str).unwrap()
        ));
    }
    None
}

fn def_key(definition: &Value) -> String {
    let id = field(definition, "id")
        .map(Value::to_string)
        .unwrap_or_default();
    let version = field(definition, "version")
        .map(Value::to_string)
        .unwrap_or_default();
    let digest = field(definition, "digest")
        .map(Value::to_string)
        .unwrap_or_default();
    format!("{id}\u{1}{version}\u{1}{digest}")
}

fn kind_key(kind: &str, definition: &Value) -> String {
    format!("{kind}\u{1}{}", def_key(definition))
}

fn id_version_key(kind: &str, id: Option<&Value>, version: Option<&Value>) -> String {
    let id = id.map(Value::to_string).unwrap_or_default();
    let version = version.map(Value::to_string).unwrap_or_default();
    format!("{kind}\u{1}{id}\u{1}{version}")
}

fn stable_key(value: &Value) -> String {
    value.to_string()
}

// ---------- BTS assignability and value validation ----------

pub fn types_assignable(src: &Value, tgt: &Value) -> bool {
    if src == tgt {
        return true;
    }
    let (Some(s), Some(t)) = (src.as_object(), tgt.as_object()) else {
        return false;
    };
    let sk = s.get("kind").and_then(Value::as_str);
    let tk = t.get("kind").and_then(Value::as_str);
    if tk == Some("unknown") {
        return true;
    }
    if sk == Some("unknown") {
        return false;
    }
    if sk == Some("primitive") && tk == Some("primitive") {
        let sn = s.get("name").and_then(Value::as_str);
        let tn = t.get("name").and_then(Value::as_str);
        if sn == tn {
            return true;
        }
        return sn == Some("integer") && matches!(tn, Some("number") | Some("decimal"));
    }
    if sk == Some("literal") {
        return types_assignable(&value_type(s.get("value").unwrap_or(&Value::Null)), tgt);
    }
    if sk == Some("enum") {
        if tk == Some("string") {
            return true;
        }
        if tk == Some("union") {
            return arr(t.get("variants"))
                .iter()
                .all(|variant| types_assignable(src, variant));
        }
        return false;
    }
    if tk == Some("union") {
        return arr(t.get("variants"))
            .iter()
            .any(|variant| types_assignable(src, variant));
    }
    if sk == Some("union") {
        return arr(s.get("variants"))
            .iter()
            .all(|variant| types_assignable(variant, tgt));
    }
    if sk == Some("array") && tk == Some("array") {
        return types_assignable(
            s.get("items").unwrap_or(&Value::Null),
            t.get("items").unwrap_or(&Value::Null),
        );
    }
    if sk == Some("map") && tk == Some("map") {
        return types_assignable(
            s.get("values").unwrap_or(&Value::Null),
            t.get("values").unwrap_or(&Value::Null),
        );
    }
    if sk == Some("tuple") && tk == Some("tuple") {
        let s_items = arr(s.get("items"));
        let t_items = arr(t.get("items"));
        return s_items.len() == t_items.len()
            && s_items
                .iter()
                .zip(t_items)
                .all(|(a, b)| types_assignable(a, b));
    }
    if sk == Some("record") && tk == Some("record") {
        let s_props = s.get("properties").and_then(Value::as_object);
        let t_props = t.get("properties").and_then(Value::as_object);
        let (Some(s_props), Some(t_props)) = (s_props, t_props) else {
            return false;
        };
        if t.get("additional_properties").and_then(Value::as_bool) != Some(true)
            && s_props.keys().any(|key| !t_props.contains_key(key))
        {
            return false;
        }
        for (key, t_type) in t_props {
            if let Some(s_type) = s_props.get(key) {
                if !types_assignable(s_type, t_type) {
                    return false;
                }
            }
        }
        return true;
    }
    false
}

pub fn value_type(value: &Value) -> Value {
    match value {
        Value::Null => json!({"kind":"primitive","name":"null"}),
        Value::Bool(_) => json!({"kind":"primitive","name":"boolean"}),
        Value::Number(number) => {
            if number.is_i64() || number.is_u64() {
                json!({"kind":"primitive","name":"integer"})
            } else {
                json!({"kind":"primitive","name":"number"})
            }
        }
        Value::String(_) => json!({"kind":"primitive","name":"string"}),
        Value::Array(_) => json!({"kind":"array","items":{"kind":"unknown"}}),
        Value::Object(map) => {
            let mut properties = Map::new();
            for (key, item) in map {
                properties.insert(key.clone(), value_type(item));
            }
            json!({"kind":"record","properties":properties,"additional_properties":true})
        }
    }
}

pub fn valid_decimal(value: &Value) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let body = text.strip_prefix('-').unwrap_or(text);
    let (whole, fraction) = match body.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (body, None),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if whole.len() > 1 && whole.starts_with('0') {
        return false;
    }
    if let Some(frac) = fraction {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

pub fn validate_value(t: &Value, value: &Value, diags: &mut Vec<Diagnostic>, path: &str) {
    let Some(object) = t.as_object() else {
        return;
    };
    let Some(kind) = object.get("kind").and_then(Value::as_str) else {
        return;
    };
    if kind == "unknown" {
        return;
    }
    if kind == "primitive" {
        let name = object.get("name").and_then(Value::as_str);
        let ok = match name {
            Some("null") => value.is_null(),
            Some("boolean") => value.is_boolean(),
            Some("integer") => value.is_i64() || value.is_u64(),
            Some("number") => value.is_number(),
            Some("decimal") => valid_decimal(value),
            Some("string" | "bytes" | "date" | "time" | "datetime") => value.is_string(),
            Some("duration") => value.is_i64() || value.is_u64(),
            _ => false,
        };
        if !ok {
            diags.push(Diagnostic::new(
                "E_TYPE",
                format!(
                    "value does not validate against {}",
                    name.unwrap_or("unknown")
                ),
                path,
            ));
        }
        return;
    }
    if kind == "literal" {
        if value != object.get("value").unwrap_or(&Value::Null) {
            diags.push(Diagnostic::new(
                "E_TYPE",
                "value does not match literal",
                path,
            ));
        }
        return;
    }
    if kind == "enum" {
        let values = arr(object.get("values"));
        if !values.iter().any(|item| item == value) {
            diags.push(Diagnostic::new("E_TYPE", "value not in enum", path));
        }
        return;
    }
    if kind == "array" {
        let Some(items) = value.as_array() else {
            diags.push(Diagnostic::new("E_TYPE", "expected array", path));
            return;
        };
        let item_type = object.get("items").unwrap_or(&Value::Null);
        for (i, item) in items.iter().enumerate() {
            validate_value(item_type, item, diags, &format!("{path}/{i}"));
        }
        return;
    }
    if kind == "tuple" {
        let items = arr(object.get("items"));
        let Some(values) = value.as_array() else {
            diags.push(Diagnostic::new(
                "E_TYPE",
                "tuple length/shape mismatch",
                path,
            ));
            return;
        };
        if values.len() != items.len() {
            diags.push(Diagnostic::new(
                "E_TYPE",
                "tuple length/shape mismatch",
                path,
            ));
            return;
        }
        for (i, (item_type, item)) in items.iter().zip(values).enumerate() {
            validate_value(item_type, item, diags, &format!("{path}/{i}"));
        }
        return;
    }
    if kind == "record" {
        let Some(map) = value.as_object() else {
            diags.push(Diagnostic::new("E_TYPE", "expected record", path));
            return;
        };
        let props = object
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if object.get("additional_properties").and_then(Value::as_bool) != Some(true) {
            for key in map.keys() {
                if !props.contains_key(key) {
                    diags.push(Diagnostic::new(
                        "E_TYPE",
                        format!("undeclared record property {key}"),
                        format!("{path}/{key}"),
                    ));
                }
            }
        }
        for (key, prop_type) in &props {
            if let Some(item) = map.get(key) {
                validate_value(prop_type, item, diags, &format!("{path}/{key}"));
            }
        }
        return;
    }
    if kind == "map" {
        let Some(map) = value.as_object() else {
            diags.push(Diagnostic::new("E_TYPE", "expected map", path));
            return;
        };
        let values_type = object.get("values").unwrap_or(&Value::Null);
        for (key, item) in map {
            validate_value(values_type, item, diags, &format!("{path}/{key}"));
        }
        return;
    }
    if kind == "union" {
        let variants = arr(object.get("variants"));
        for (i, variant) in variants.iter().enumerate() {
            let mut probe = Vec::new();
            validate_value(variant, value, &mut probe, path);
            if probe.is_empty() {
                if let Some(map) = value.as_object() {
                    if map.len() == 2
                        && map.contains_key("variant")
                        && map.contains_key("value")
                        && map.get("variant") == Some(&json!(i))
                    {
                        return;
                    }
                }
            }
        }
        for variant in variants {
            let mut probe = Vec::new();
            validate_value(variant, value, &mut probe, path);
            if probe.is_empty() {
                return;
            }
        }
        diags.push(Diagnostic::new(
            "E_TYPE",
            "value matches no union variant",
            path,
        ));
    }
}

// ---------- Validator ----------

pub struct Validator {
    doc: Value,
    published: Value,
    embedded: Value,
    composites: Value,
    blockies: Value,
    runs: Value,
    defs: HashMap<String, Value>,
    defs_by_idver: HashMap<String, Vec<Value>>,
    bp_ports_cache: HashMap<String, HashMap<String, Value>>,
    diags: Vec<Diagnostic>,
}

impl Validator {
    pub fn new(document: &Value, published: Option<&Value>) -> Self {
        let doc = document.clone();
        let published_value = published.cloned().unwrap_or_else(|| json!({}));
        let embedded = field(&doc, "definitions")
            .and_then(|defs| field(defs, "embedded"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let composites = field(&doc, "composites")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let blockies = field(&doc, "blockies")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let runs = field(&doc, "runs").cloned().unwrap_or_else(|| json!({}));
        Self {
            doc,
            published: published_value,
            embedded,
            composites,
            blockies,
            runs,
            defs: HashMap::new(),
            defs_by_idver: HashMap::new(),
            bp_ports_cache: HashMap::new(),
            diags: Vec::new(),
        }
    }

    fn err(&mut self, code: &str, message: impl Into<String>, path: impl Into<String>) {
        self.diags.push(Diagnostic::new(code, message, path));
    }

    fn blockie_ids(&self) -> Vec<String> {
        self.blockies
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn composite_ids(&self) -> Vec<String> {
        self.composites
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn index_kind(&mut self, kind: &str, list_key: &str, items: Vec<Value>) {
        let mut seen_idver: HashSet<String> = HashSet::new();
        for (i, item) in items.iter().enumerate() {
            let key = kind_key(kind, item);
            if self.defs.contains_key(&key) {
                let id = str_field(item, "id").unwrap_or("");
                let version = str_field(item, "version").unwrap_or("");
                self.err(
                    "E_REF",
                    format!("duplicate {kind} definition {id}@{version}"),
                    format!("/definitions/embedded/{list_key}/{i}"),
                );
            }
            let idver = id_version_key("", field(item, "id"), field(item, "version"));
            if seen_idver.contains(&idver) {
                self.err(
                    "E_REF",
                    format!("duplicate {kind} id/version {idver}"),
                    format!("/definitions/embedded/{list_key}/{i}"),
                );
            }
            seen_idver.insert(idver);
            self.defs.insert(key, item.clone());
            let iv_key = id_version_key(kind, field(item, "id"), field(item, "version"));
            self.defs_by_idver
                .entry(iv_key)
                .or_default()
                .push(item.clone());
        }
        let pub_items = field(&self.published, kind)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in pub_items {
            if item.is_null() {
                continue;
            }
            let key = kind_key(kind, &item);
            self.defs.insert(key, item.clone());
            let iv_key = id_version_key(kind, field(&item, "id"), field(&item, "version"));
            self.defs_by_idver.entry(iv_key).or_default().push(item);
        }
    }

    pub fn index_definitions(&mut self) {
        let embedded = self.embedded.clone();
        for (kind, list_key) in [
            ("blueprint", "blueprints"),
            ("process", "processes"),
            ("composite", "composites"),
        ] {
            let items = field(&embedded, list_key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            self.index_kind(kind, list_key, items);
        }
        let published = self.published.clone();
        let doc = self.doc.clone();
        let pub_refs = field(&doc, "definitions")
            .and_then(|d| field(d, "published"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        for (kind, list_key) in [
            ("blueprint", "blueprints"),
            ("process", "processes"),
            ("composite", "composites"),
        ] {
            let registry = field(&published, kind)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let reg_by_key: HashMap<String, Value> = registry
                .iter()
                .filter(|item| item.is_object())
                .map(|item| (def_key(item), item.clone()))
                .collect();
            let refs = field(&pub_refs, list_key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for (i, reference) in refs.iter().enumerate() {
                if !reference.is_object() {
                    self.err(
                        "E_SCHEMA",
                        "published definition entry must be a DefRef",
                        format!("/definitions/published/{list_key}/{i}"),
                    );
                    continue;
                }
                if !reg_by_key.contains_key(&def_key(reference)) {
                    self.err(
                        "E_UNRESOLVED",
                        format!("published {kind} reference does not resolve to registry entry"),
                        format!("/definitions/published/{list_key}/{i}"),
                    );
                }
            }
        }
    }

    pub fn resolve(
        &mut self,
        reference: &Value,
        kind: &str,
        path: &str,
        required: bool,
    ) -> Option<Value> {
        let Some(map) = reference.as_object() else {
            if required {
                self.err("E_SCHEMA", format!("invalid {kind} DefRef"), path);
            }
            return None;
        };
        if !(map.contains_key("id") && map.contains_key("version") && map.contains_key("digest")) {
            if required {
                self.err("E_SCHEMA", format!("invalid {kind} DefRef"), path);
            }
            return None;
        }
        let key = kind_key(kind, reference);
        if let Some(found) = self.defs.get(&key) {
            return Some(found.clone());
        }
        let iv_key = id_version_key(kind, field(reference, "id"), field(reference, "version"));
        if self.defs_by_idver.contains_key(&iv_key) {
            let id = str_field(reference, "id").unwrap_or("");
            let version = str_field(reference, "version").unwrap_or("");
            self.err(
                "E_REF",
                format!("{kind} digest mismatch for {id}@{version}"),
                path,
            );
            return None;
        }
        if required {
            let id = str_field(reference, "id").unwrap_or("");
            let version = str_field(reference, "version").unwrap_or("");
            self.err(
                "E_UNRESOLVED",
                format!("unresolved {kind} reference {id}@{version}"),
                path,
            );
        }
        None
    }

    fn ports_of_blueprint(&mut self, bp: &Value) -> HashMap<String, Value> {
        let key = def_key(bp);
        if let Some(cached) = self.bp_ports_cache.get(&key) {
            return cached.clone();
        }
        let mut out = HashMap::new();
        for port in arr(field(bp, "ports")) {
            if let Some(id) = str_field(port, "id") {
                out.insert(id.to_owned(), port.clone());
            }
        }
        self.bp_ports_cache.insert(key, out.clone());
        out
    }

    fn blockie_bp(&mut self, blockie_id: &str) -> Option<Value> {
        let blockie = self.blockies.get(blockie_id)?.clone();
        if !blockie.is_object() {
            return None;
        }
        let reference = field(&blockie, "blueprint")?.clone();
        self.resolve(
            &reference,
            "blueprint",
            &format!("/blockies/{blockie_id}/blueprint"),
            false,
        )
    }

    // ---------- blockies ----------

    pub fn check_blockies(&mut self) {
        let blockies = self.blockies.clone();
        let Some(map) = blockies.as_object() else {
            return;
        };
        for (bid, blockie) in map {
            if !blockie.is_object() {
                continue;
            }
            if str_field(blockie, "id") != Some(bid.as_str()) {
                self.err(
                    "E_REF",
                    "Blockie map key and id disagree",
                    format!("/blockies/{bid}/id"),
                );
            }
            let Some(reference) = field(blockie, "blueprint").cloned() else {
                continue;
            };
            let bp = self.resolve(
                &reference,
                "blueprint",
                &format!("/blockies/{bid}/blueprint"),
                true,
            );
            if let Some(bp) = bp {
                let state_type = field(&bp, "state")
                    .and_then(|state| field(state, "type"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let config_type = field(&bp, "config")
                    .and_then(|config| field(config, "type"))
                    .cloned()
                    .unwrap_or(Value::Null);
                validate_value(
                    &state_type,
                    field(blockie, "state").unwrap_or(&Value::Null),
                    &mut self.diags,
                    &format!("/blockies/{bid}/state"),
                );
                validate_value(
                    &config_type,
                    field(blockie, "config").unwrap_or(&Value::Null),
                    &mut self.diags,
                    &format!("/blockies/{bid}/config"),
                );
            }
        }
    }

    // ---------- composite definitions ----------

    fn check_alias_refs_local(
        &mut self,
        aliases: &[Value],
        folds: &[Value],
        nodes: Option<&HashMap<String, Value>>,
        comp: Option<&Value>,
        path: &str,
    ) {
        let mut seen_alias: HashSet<Option<String>> = HashSet::new();
        let mut seen_fold: HashSet<Option<String>> = HashSet::new();
        for fold in folds {
            if !fold.is_object() {
                continue;
            }
            let fid = str_field(fold, "id").map(str::to_owned);
            if !seen_fold.insert(fid.clone()) {
                self.err(
                    "E_REF",
                    format!("duplicate fold id {}", fid.as_deref().unwrap_or("null")),
                    format!("{path}/folds/{}", fid.as_deref().unwrap_or("null")),
                );
            }
        }
        let fold_ids: HashSet<String> = folds
            .iter()
            .filter_map(|fold| str_field(fold, "id").map(str::to_owned))
            .collect();
        for (ai, alias) in aliases.iter().enumerate() {
            if !alias.is_object() {
                continue;
            }
            let aid = str_field(alias, "id").map(str::to_owned);
            let apath = format!("{path}/aliases/{ai}");
            if !seen_alias.insert(aid.clone()) {
                self.err(
                    "E_REF",
                    format!("duplicate alias id {}", aid.as_deref().unwrap_or("null")),
                    &apath,
                );
            }
            let refs = arr(field(alias, "refs"));
            if str_field(alias, "direction") == Some("out")
                && str_field(alias, "kind") == Some("value")
                && refs.len() != 1
            {
                self.err(
                    "E_INVARIANT",
                    "value output alias must have exactly one binding",
                    &apath,
                );
            }
            if refs.is_empty() {
                self.err(
                    "E_INVARIANT",
                    "alias must have at least one binding",
                    &apath,
                );
            }
            for (ri, reference) in refs.iter().enumerate() {
                let rpath = format!("{apath}/refs/{ri}");
                if !reference.is_object() {
                    continue;
                }
                if let Some(fold) = field(reference, "fold") {
                    if !(str_field(alias, "kind") == Some("value")
                        && str_field(alias, "direction") == Some("out"))
                    {
                        self.err(
                            "E_INVARIANT",
                            "fold binding is only legal on a value/out alias",
                            &rpath,
                        );
                    }
                    if !fold.as_str().is_some_and(|f| fold_ids.contains(f)) {
                        self.err(
                            "E_REF",
                            format!("alias references missing fold {fold}"),
                            &rpath,
                        );
                    }
                    continue;
                }
                if let Some(nodes) = nodes {
                    let node_id = str_field(reference, "node").unwrap_or("");
                    let Some(node) = nodes.get(node_id) else {
                        self.err(
                            "E_REF",
                            format!("alias references missing node {node_id}"),
                            &rpath,
                        );
                        continue;
                    };
                    self.check_alias_target_local(alias, node, reference, &rpath);
                } else if let Some(comp) = comp {
                    self.check_alias_target_entity(alias, comp, reference, &rpath);
                }
            }
        }
    }

    fn check_alias_target_local(
        &mut self,
        alias: &Value,
        node: &Value,
        reference: &Value,
        path: &str,
    ) {
        if let Some(bp_ref) = field(node, "blueprint").cloned() {
            let bp = self.resolve(
                &bp_ref,
                "blueprint",
                &format!("{path}/node/blueprint"),
                true,
            );
            let Some(bp) = bp else { return };
            let ports = self.ports_of_blueprint(&bp);
            let port_id = str_field(reference, "port").unwrap_or("");
            let port = ports.get(port_id);
            if field(reference, "alias").is_some()
                || field(reference, "port").is_none_or(Value::is_null)
                || port.is_none()
            {
                self.err("E_REF", "template alias names undeclared node port", path);
                return;
            }
            let port = port.unwrap();
            if str_field(node, "role") == Some("part") {
                self.err("E_INVARIANT", "alias binds a Part node", path);
            }
            if str_field(port, "direction") != str_field(alias, "direction")
                || str_field(port, "kind") != str_field(alias, "kind")
            {
                self.err(
                    "E_TYPE",
                    "alias direction/kind does not match node port",
                    path,
                );
            }
        } else {
            let nested_ref = field(node, "composite").cloned().unwrap_or(Value::Null);
            let nested = self.resolve(
                &nested_ref,
                "composite",
                &format!("{path}/node/composite"),
                true,
            );
            let Some(nested) = nested else { return };
            if str_field(node, "role") != Some("member") {
                self.err(
                    "E_INVARIANT",
                    "nested Composite template node must be role member",
                    path,
                );
            }
            let alias_id = str_field(reference, "alias");
            let target = arr(field(&nested, "aliases"))
                .iter()
                .find(|item| str_field(item, "id") == alias_id);
            if field(reference, "port").is_some_and(|value| !value.is_null()) || target.is_none() {
                self.err(
                    "E_REF",
                    "template alias names missing nested Composite alias",
                    path,
                );
                return;
            }
            let target = target.unwrap();
            if str_field(target, "direction") != str_field(alias, "direction")
                || str_field(target, "kind") != str_field(alias, "kind")
            {
                self.err(
                    "E_TYPE",
                    "alias direction/kind does not match nested alias",
                    path,
                );
            }
        }
    }

    fn check_alias_target_entity(
        &mut self,
        alias: &Value,
        comp: &Value,
        reference: &Value,
        path: &str,
    ) {
        if field(reference, "fold").is_some() {
            return;
        }
        if let Some(bid) = str_field(reference, "blockie").map(str::to_owned) {
            if !self.blockies.get(&bid).is_some_and(Value::is_object) {
                self.err(
                    "E_REF",
                    format!("alias references missing Blockie {bid}"),
                    path,
                );
                return;
            }
            let edge = arr(field(comp, "members"))
                .iter()
                .find(|edge| field(edge, "entity") == Some(&json!({"blockie": bid})));
            let Some(edge) = edge else {
                self.err(
                    "E_INVARIANT",
                    format!("alias binding for {bid} is not a direct child"),
                    path,
                );
                return;
            };
            if str_field(edge, "role") == Some("part") {
                self.err("E_INVARIANT", "alias binds a Part", path);
            }
            let Some(bp) = self.blockie_bp(&bid) else {
                return;
            };
            let ports = self.ports_of_blueprint(&bp);
            let port_id = str_field(reference, "port").unwrap_or("");
            let Some(port) = ports.get(port_id) else {
                self.err(
                    "E_REF",
                    format!("alias names undeclared port {port_id} on {bid}"),
                    path,
                );
                return;
            };
            if str_field(port, "direction") != str_field(alias, "direction")
                || str_field(port, "kind") != str_field(alias, "kind")
            {
                self.err(
                    "E_TYPE",
                    "alias kind/direction does not match target port",
                    path,
                );
            }
            let port_type = field(port, "type").cloned().unwrap_or(Value::Null);
            let alias_type = field(alias, "type").cloned().unwrap_or(Value::Null);
            if str_field(alias, "direction") == Some("out")
                && !types_assignable(&port_type, &alias_type)
            {
                self.err("E_TYPE", "alias type widens child output contract", path);
            }
            if str_field(alias, "direction") == Some("in")
                && !types_assignable(&alias_type, &port_type)
            {
                self.err(
                    "E_TYPE",
                    "alias input type not assignable to target port",
                    path,
                );
            }
        } else if let Some(cid) = str_field(reference, "composite").map(str::to_owned) {
            let Some(comp_value) = self.composites.get(&cid).cloned() else {
                self.err(
                    "E_REF",
                    format!("alias references missing Composite {cid}"),
                    path,
                );
                return;
            };
            let edge = arr(field(comp, "members"))
                .iter()
                .find(|edge| field(edge, "entity") == Some(&json!({"composite": cid})));
            let Some(edge) = edge else {
                self.err(
                    "E_INVARIANT",
                    format!("alias binding for {cid} is not a direct child"),
                    path,
                );
                return;
            };
            if str_field(edge, "role") != Some("member") {
                self.err(
                    "E_INVARIANT",
                    "nested Composite binding must target a role member",
                    path,
                );
            }
            let alias_id = str_field(reference, "alias");
            let target = arr(field(&comp_value, "aliases"))
                .iter()
                .find(|item| str_field(item, "id") == alias_id);
            let Some(target) = target else {
                self.err(
                    "E_REF",
                    format!(
                        "alias references missing nested alias {}",
                        alias_id.unwrap_or("null")
                    ),
                    path,
                );
                return;
            };
            if str_field(target, "direction") != str_field(alias, "direction")
                || str_field(target, "kind") != str_field(alias, "kind")
            {
                self.err(
                    "E_TYPE",
                    "alias kind/direction does not match nested alias",
                    path,
                );
            }
        } else {
            self.err("E_SCHEMA", "unknown alias binding form", path);
        }
    }

    fn check_folds_common(
        &mut self,
        folds: &[Value],
        path: &str,
        selected_ports: Option<&[(Option<Value>, String)]>,
    ) {
        for (fi, fold) in folds.iter().enumerate() {
            if !fold.is_object() {
                continue;
            }
            let fpath = format!("{path}/folds/{fi}");
            let op = str_field(fold, "op").unwrap_or("");
            if !FOLD_OPS.contains(&op) {
                self.err("E_SCHEMA", format!("unknown fold operation {op}"), &fpath);
            }
            let result = field(fold, "resultType").cloned().unwrap_or(Value::Null);
            let selected = field(fold, "select").cloned().unwrap_or(Value::Null);
            if str_field(&selected, "kind") == Some("all") {
                if let Some(ports) = selected_ports {
                    if ports.is_empty() && field(fold, "emptyValue").is_none() {
                        self.err(
                            "E_INVARIANT",
                            "empty fold selection requires emptyValue",
                            &fpath,
                        );
                    }
                }
            }
            if let Some(empty) = field(fold, "emptyValue") {
                validate_value(
                    &result,
                    empty,
                    &mut self.diags,
                    &format!("{fpath}/emptyValue"),
                );
            }
            if let Some(ports) = selected_ports {
                if !ports.is_empty() {
                    let mut port_types: Vec<Value> = Vec::new();
                    for (port, ppath) in ports {
                        let Some(port) = port else {
                            continue;
                        };
                        if str_field(port, "kind") != Some("value")
                            || str_field(port, "direction") != Some("out")
                        {
                            self.err("E_TYPE", "fold must select a value output", ppath);
                            continue;
                        }
                        port_types.push(field(port, "type").cloned().unwrap_or(Value::Null));
                    }
                    if let Some(ptype) = port_types.first().cloned() {
                        if op == "count" {
                            let expected = json!({"kind":"primitive","name":"integer"});
                            if result != expected {
                                self.err("E_TYPE", "count fold resultType must be integer", &fpath);
                            }
                        } else if op == "collect" {
                            let expected = json!({"kind":"array","items":ptype});
                            if !types_assignable(&expected, &result)
                                || !types_assignable(&result, &expected)
                            {
                                self.err(
                                    "E_TYPE",
                                    "collect fold resultType must be array<operand>",
                                    &fpath,
                                );
                            }
                        } else if matches!(op, "sum" | "min" | "max") {
                            if !port_types
                                .iter()
                                .all(|t| types_assignable(t, &ptype) && types_assignable(&ptype, t))
                            {
                                self.err("E_TYPE", "fold operands must share one type", &fpath);
                            }
                            if !(types_assignable(&ptype, &result)
                                && types_assignable(&result, &ptype))
                            {
                                self.err(
                                    "E_TYPE",
                                    format!("{op} fold resultType must match operand type"),
                                    &fpath,
                                );
                            }
                            let pname = if str_field(&ptype, "kind") == Some("primitive") {
                                str_field(&ptype, "name").unwrap_or("")
                            } else {
                                ""
                            };
                            if op == "sum" && !NUMERIC_PRIMITIVES.contains(&pname) {
                                self.err("E_TYPE", "sum fold requires numeric operands", &fpath);
                            }
                            if matches!(op, "min" | "max") && !ORDERED_PRIMITIVES.contains(&pname) {
                                self.err(
                                    "E_TYPE",
                                    format!("{op} fold requires ordered operands"),
                                    &fpath,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn check_composite_definitions(&mut self) {
        let definitions = arr(field(&self.embedded, "composites")).to_vec();
        for (i, definition) in definitions.iter().enumerate() {
            let path = format!("/definitions/embedded/composites/{i}");
            if !definition.is_object() {
                continue;
            }
            let mut nodes: HashMap<String, Value> = HashMap::new();
            let mut brain_count = 0usize;
            let mut non_brain = 0usize;
            for node in arr(field(definition, "nodes")) {
                if !node.is_object() {
                    continue;
                }
                let nid = str_field(node, "id").unwrap_or("").to_owned();
                if nodes.contains_key(&nid) {
                    self.err(
                        "E_REF",
                        format!("duplicate template node id {nid}"),
                        format!("{path}/nodes/{nid}"),
                    );
                }
                nodes.insert(nid.clone(), node.clone());
                let role = str_field(node, "role").unwrap_or("");
                if role == "brain" {
                    brain_count += 1;
                } else {
                    non_brain += 1;
                }
                if matches!(role, "brain" | "part")
                    && (field(node, "blueprint").is_none() || field(node, "composite").is_some())
                {
                    self.err(
                        "E_INVARIANT",
                        format!("{role} template node must be a Blueprint node"),
                        format!("{path}/nodes/{nid}"),
                    );
                }
                if let Some(bp_ref) = field(node, "blueprint").cloned() {
                    let bp = self.resolve(
                        &bp_ref,
                        "blueprint",
                        &format!("{path}/nodes/{nid}/blueprint"),
                        true,
                    );
                    if let (Some(bp), Some(config)) = (bp, field(node, "config")) {
                        let config_type = field(&bp, "config")
                            .and_then(|c| field(c, "type"))
                            .cloned()
                            .unwrap_or(Value::Null);
                        validate_value(
                            &config_type,
                            config,
                            &mut self.diags,
                            &format!("{path}/nodes/{nid}/config"),
                        );
                    }
                } else if let Some(composite_ref) = field(node, "composite").cloned() {
                    if role != "member" {
                        self.err(
                            "E_INVARIANT",
                            "nested Composite template node must be role member",
                            format!("{path}/nodes/{nid}"),
                        );
                    }
                    self.resolve(
                        &composite_ref,
                        "composite",
                        &format!("{path}/nodes/{nid}/composite"),
                        true,
                    );
                } else {
                    self.err(
                        "E_INVARIANT",
                        "template node needs blueprint or composite",
                        format!("{path}/nodes/{nid}"),
                    );
                }
            }
            if brain_count != 1 {
                self.err(
                    "E_INVARIANT",
                    "Composite definition must have exactly one brain node",
                    &path,
                );
            }
            if non_brain < 1 {
                self.err(
                    "E_INVARIANT",
                    "Composite definition needs at least one non-brain node",
                    &path,
                );
            }
            let aliases = arr(field(definition, "aliases")).to_vec();
            let folds = arr(field(definition, "folds")).to_vec();
            self.check_alias_refs_local(&aliases, &folds, Some(&nodes), None, &path);
            for (fi, fold) in folds.iter().enumerate() {
                if !fold.is_object() {
                    continue;
                }
                let fpath = format!("{path}/folds/{fi}");
                let sel = field(fold, "select").cloned().unwrap_or_else(|| json!({}));
                let mut selected_nodes: Vec<Value> = Vec::new();
                match str_field(&sel, "kind") {
                    Some("all") => {
                        selected_nodes = nodes
                            .values()
                            .filter(|node| str_field(node, "role") == Some("member"))
                            .cloned()
                            .collect();
                    }
                    Some("nodes") => {
                        for nid in arr(field(&sel, "nodes")) {
                            let Some(nid_str) = nid.as_str() else {
                                continue;
                            };
                            match nodes.get(nid_str) {
                                None => self.err(
                                    "E_REF",
                                    format!("fold selects unknown node {nid_str}"),
                                    &fpath,
                                ),
                                Some(node) if str_field(node, "role") != Some("member") => self
                                    .err(
                                        "E_INVARIANT",
                                        "fold may select only role member nodes",
                                        &fpath,
                                    ),
                                Some(node) => selected_nodes.push(node.clone()),
                            }
                        }
                    }
                    _ => {}
                }
                let mut selected_ports: Vec<(Option<Value>, String)> = Vec::new();
                for node in &selected_nodes {
                    if let Some(bp_ref) = field(node, "blueprint").cloned() {
                        let bp = self.resolve(
                            &bp_ref,
                            "blueprint",
                            &format!("{fpath}/node/blueprint"),
                            false,
                        );
                        if let Some(bp) = bp {
                            let ports = self.ports_of_blueprint(&bp);
                            let port_id = str_field(fold, "port").unwrap_or("");
                            selected_ports.push((ports.get(port_id).cloned(), fpath.clone()));
                        }
                    } else {
                        let nested_ref = field(node, "composite").cloned().unwrap_or(Value::Null);
                        let nested = self.resolve(
                            &nested_ref,
                            "composite",
                            &format!("{fpath}/node/composite"),
                            false,
                        );
                        if let Some(nested) = nested {
                            let port_id = str_field(fold, "port");
                            let target = arr(field(&nested, "aliases"))
                                .iter()
                                .find(|a| str_field(a, "id") == port_id);
                            match target {
                                Some(target) => selected_ports.push((
                                    Some(json!({
                                        "direction": field(target, "direction").cloned().unwrap_or(Value::Null),
                                        "kind": field(target, "kind").cloned().unwrap_or(Value::Null),
                                        "type": field(target, "type").cloned().unwrap_or(Value::Null),
                                    })),
                                    fpath.clone(),
                                )),
                                None => self.err(
                                    "E_REF",
                                    format!(
                                        "fold selects missing nested alias {}",
                                        port_id.unwrap_or("null")
                                    ),
                                    &fpath,
                                ),
                            }
                        }
                    }
                }
                self.check_folds_common(std::slice::from_ref(fold), &path, Some(&selected_ports));
            }
            if let Some(pres) = field(definition, "presentation") {
                if let Some(body) = field(pres, "body").and_then(Value::as_str) {
                    if !nodes.contains_key(body) {
                        self.err(
                            "E_REF",
                            "template presentation body must name a local node",
                            format!("{path}/presentation/body"),
                        );
                    }
                }
            }
        }
    }

    // ---------- composites ----------

    pub fn check_composites(&mut self) {
        let composite_ids = self.composite_ids();
        let blockie_ids = self.blockie_ids();
        let mut all_entities: HashSet<String> = HashSet::new();
        for id in &blockie_ids {
            all_entities.insert(format!("blockie:{id}"));
        }
        for id in &composite_ids {
            all_entities.insert(format!("composite:{id}"));
        }
        let mut parent: HashMap<String, String> = HashMap::new();
        let composites = self.composites.clone();
        let Some(composite_map) = composites.as_object() else {
            return;
        };
        for (cid, comp) in composite_map {
            if !comp.is_object() {
                continue;
            }
            if str_field(comp, "id") != Some(cid.as_str()) {
                self.err(
                    "E_REF",
                    "Composite map key and id disagree",
                    format!("/composites/{cid}/id"),
                );
            }
            let cpath = format!("/composites/{cid}");
            let edges = arr(field(comp, "members")).to_vec();
            let mut brain_edges = 0usize;
            let mut nonbrain = 0usize;
            let mut seen_entities: HashSet<String> = HashSet::new();
            for (ei, edge) in edges.iter().enumerate() {
                let epath = format!("{cpath}/members/{ei}");
                if !edge.is_object() {
                    continue;
                }
                let Some(entity) = field(edge, "entity") else {
                    self.err("E_REF", "membership edge missing entity", &epath);
                    continue;
                };
                let Some(ekey) = entity_key(entity) else {
                    self.err(
                        "E_REF",
                        format!("membership edge references missing entity {entity}"),
                        &epath,
                    );
                    continue;
                };
                if !all_entities.contains(&ekey) {
                    self.err(
                        "E_REF",
                        format!("membership edge references missing entity {entity}"),
                        &epath,
                    );
                    continue;
                }
                if !seen_entities.insert(ekey.clone()) {
                    self.err(
                        "E_INVARIANT",
                        "duplicate membership edge for entity",
                        &epath,
                    );
                }
                if parent.contains_key(&ekey) {
                    self.err(
                        "E_INVARIANT",
                        format!("entity {ekey} is a member of two Composites"),
                        &epath,
                    );
                }
                parent.insert(ekey.clone(), format!("composite:{cid}"));
                let role = str_field(edge, "role").unwrap_or("");
                if role == "brain" {
                    brain_edges += 1;
                    if !ekey.starts_with("blockie:") {
                        self.err("E_INVARIANT", "Brain must be a Blockie", &epath);
                    }
                } else {
                    nonbrain += 1;
                    if role == "part" {
                        if !ekey.starts_with("blockie:") {
                            self.err("E_INVARIANT", "Part must be a Blockie", &epath);
                        } else {
                            let host = ekey.trim_start_matches("blockie:");
                            if self.blockie_has_active_run(host) {
                                self.err("E_INVARIANT", "Part hosting an active Run", &epath);
                            }
                        }
                    }
                }
            }
            if brain_edges != 1 {
                self.err(
                    "E_INVARIANT",
                    "Composite must have exactly one Brain",
                    &cpath,
                );
            }
            if nonbrain < 1 {
                self.err(
                    "E_INVARIANT",
                    "Composite must have at least one non-Brain child",
                    &cpath,
                );
            }
            let origin = field(comp, "origin").cloned().unwrap_or_else(|| json!({}));
            if str_field(&origin, "kind") == Some("template") {
                let definition_ref = field(&origin, "definition").cloned().unwrap_or(Value::Null);
                let definition = self.resolve(
                    &definition_ref,
                    "composite",
                    &format!("{cpath}/origin/definition"),
                    true,
                );
                let member_map = field(&origin, "memberMap")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if let Some(definition) = definition {
                    let mut nodes: HashMap<String, Value> = HashMap::new();
                    for node in arr(field(&definition, "nodes")) {
                        if let Some(id) = str_field(node, "id") {
                            nodes.insert(id.to_owned(), node.clone());
                        }
                    }
                    if edges.len() != nodes.len() {
                        self.err(
                            "E_INVARIANT",
                            "template-origin membership changed without fork",
                            &cpath,
                        );
                    }
                    for (ei, edge) in edges.iter().enumerate() {
                        let prov = field(edge, "provenance").cloned().unwrap_or(Value::Null);
                        let tpl_id = str_field(&prov, "template").unwrap_or("");
                        let Some(node) = nodes.get(tpl_id) else {
                            self.err(
                                "E_INVARIANT",
                                "template provenance does not match pinned definition",
                                format!("{cpath}/members/{ei}"),
                            );
                            continue;
                        };
                        if str_field(edge, "role") != str_field(node, "role") {
                            self.err(
                                "E_INVARIANT",
                                "template edge role does not match definition node",
                                format!("{cpath}/members/{ei}"),
                            );
                        }
                        let mapped = member_map.get(tpl_id);
                        if mapped.is_none() || mapped != field(edge, "entity") {
                            self.err(
                                "E_INVARIANT",
                                "template memberMap is missing/mismatched for edge",
                                format!("{cpath}/members/{ei}"),
                            );
                        }
                    }
                }
            }
            if let Some(pres) = field(comp, "presentation") {
                if let Some(body) = field(pres, "body") {
                    let valid = entity_key(body).is_some_and(|key| seen_entities.contains(&key));
                    if !valid {
                        self.err(
                            "E_INVARIANT",
                            "presentation.body is not a direct child",
                            format!("{cpath}/presentation/body"),
                        );
                    }
                }
                if let Some(renderer) = field(pres, "renderer") {
                    if renderer.is_object() {
                        for kind in ["blueprint", "process", "composite"] {
                            let key = id_version_key(
                                kind,
                                field(renderer, "id"),
                                field(renderer, "version"),
                            );
                            if let Some(candidates) = self.defs_by_idver.get(&key).cloned() {
                                for candidate in candidates {
                                    if field(&candidate, "digest") == field(renderer, "digest") {
                                        self.err(
                                            "E_REF",
                                            format!("presentation.renderer resolves to a {kind} definition, not a renderer package"),
                                            format!("{cpath}/presentation/renderer"),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let aliases = arr(field(comp, "aliases")).to_vec();
            let folds = arr(field(comp, "folds")).to_vec();
            self.check_alias_refs_local(&aliases, &folds, None, Some(comp), &cpath);
            for (fi, fold) in folds.iter().enumerate() {
                if !fold.is_object() {
                    continue;
                }
                let fpath = format!("{cpath}/folds/{fi}");
                let sel = field(fold, "select").cloned().unwrap_or_else(|| json!({}));
                let mut selected_edges: Vec<Value> = Vec::new();
                match str_field(&sel, "kind") {
                    Some("all") => {
                        selected_edges = edges
                            .iter()
                            .filter(|edge| str_field(edge, "role") == Some("member"))
                            .cloned()
                            .collect();
                    }
                    Some("members") => {
                        for reference in arr(field(&sel, "members")) {
                            let key = entity_key(reference);
                            let edge = edges
                                .iter()
                                .find(|edge| field(edge, "entity").and_then(entity_key) == key);
                            match edge {
                                None => self.err(
                                    "E_INVARIANT",
                                    "fold selects a non-member entity",
                                    &fpath,
                                ),
                                Some(edge) if str_field(edge, "role") != Some("member") => self
                                    .err(
                                        "E_INVARIANT",
                                        "fold may select only role member children",
                                        &fpath,
                                    ),
                                Some(edge) => selected_edges.push(edge.clone()),
                            }
                        }
                    }
                    _ => {}
                }
                let mut selected_ports: Vec<(Option<Value>, String)> = Vec::new();
                let port_id = str_field(fold, "port").unwrap_or("");
                for edge in &selected_edges {
                    let Some(ekey) = field(edge, "entity").and_then(entity_key) else {
                        continue;
                    };
                    if let Some(bid) = ekey.strip_prefix("blockie:") {
                        if let Some(bp) = self.blockie_bp(bid) {
                            let ports = self.ports_of_blueprint(&bp);
                            match ports.get(port_id) {
                                Some(port) => {
                                    selected_ports.push((Some(port.clone()), fpath.clone()))
                                }
                                None => self.err(
                                    "E_REF",
                                    format!("fold selects Member without declared port {port_id}"),
                                    &fpath,
                                ),
                            }
                        }
                    } else if let Some(cid) = ekey.strip_prefix("composite:") {
                        let nested = self
                            .composites
                            .get(cid)
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        let target = arr(field(&nested, "aliases"))
                            .iter()
                            .find(|a| str_field(a, "id") == Some(port_id));
                        match target {
                            Some(target) => selected_ports.push((
                                Some(json!({
                                    "direction": field(target, "direction").cloned().unwrap_or(Value::Null),
                                    "kind": field(target, "kind").cloned().unwrap_or(Value::Null),
                                    "type": field(target, "type").cloned().unwrap_or(Value::Null),
                                })),
                                fpath.clone(),
                            )),
                            None => self.err(
                                "E_REF",
                                format!("fold selects nested Composite without alias {port_id}"),
                                &fpath,
                            ),
                        }
                    }
                }
                self.check_folds_common(std::slice::from_ref(fold), &cpath, Some(&selected_ports));
            }
            if let Some(manager) = field(comp, "manager") {
                let run_id = str_field(manager, "run").unwrap_or("");
                let run = self.runs.get(run_id).cloned();
                match run {
                    None => self.err(
                        "E_REF",
                        format!("manager run {run_id} does not exist"),
                        format!("{cpath}/manager"),
                    ),
                    Some(run) => {
                        let host = str_field(&run, "host").unwrap_or("");
                        let edge = edges
                            .iter()
                            .find(|edge| field(edge, "entity") == Some(&json!({"blockie": host})));
                        let managed = edge.is_some_and(|edge| {
                            matches!(str_field(edge, "role"), Some("brain" | "member"))
                        });
                        if !managed {
                            self.err(
                                "E_INVARIANT",
                                "manager host is not a direct Brain/Member",
                                format!("{cpath}/manager"),
                            );
                        }
                        if !is_active_status(str_field(&run, "status")) {
                            self.err(
                                "E_INVARIANT",
                                "manager run is not occupied",
                                format!("{cpath}/manager"),
                            );
                        }
                        let grant = field(&run, "grant");
                        if !grant.is_some_and(|g| str_field(g, "composite") == Some(cid)) {
                            self.err(
                                "E_INVARIANT",
                                "designated manager lacks a matching grant",
                                format!("{cpath}/manager"),
                            );
                        }
                    }
                }
            } else {
                let runs_snapshot = self.runs.clone();
                for (rid, run) in runs_snapshot.as_object().into_iter().flatten() {
                    if let Some(grant) = field(run, "grant") {
                        if str_field(grant, "composite") == Some(cid) {
                            self.err(
                                "E_INVARIANT",
                                "grant exists without a designation naming that Run",
                                format!("/runs/{rid}/grant"),
                            );
                        }
                    }
                }
            }
        }
        // containment cycle detection
        let composites_for_dfs = self.composites.clone();
        let mut visiting: HashSet<String> = HashSet::new();
        let mut done: HashSet<String> = HashSet::new();
        fn dfs(
            node: &str,
            composites: &Value,
            visiting: &mut HashSet<String>,
            done: &mut HashSet<String>,
            diags: &mut Vec<Diagnostic>,
        ) {
            if done.contains(node) {
                return;
            }
            if !visiting.insert(node.to_owned()) {
                diags.push(Diagnostic::new(
                    "E_INVARIANT",
                    "Composite containment cycle",
                    "/composites",
                ));
                return;
            }
            if let Some(cid) = node.strip_prefix("composite:") {
                let comp = composites.get(cid).cloned().unwrap_or_else(|| json!({}));
                for edge in arr(field(&comp, "members")) {
                    if let Some(ek) = field(edge, "entity").and_then(entity_key) {
                        if ek.starts_with("composite:") {
                            dfs(&ek, composites, visiting, done, diags);
                        }
                    }
                }
            }
            visiting.remove(node);
            done.insert(node.to_owned());
        }
        for cid in &composite_ids {
            dfs(
                &format!("composite:{cid}"),
                &composites_for_dfs,
                &mut visiting,
                &mut done,
                &mut self.diags,
            );
        }
    }

    fn blockie_has_active_run(&self, bid: &str) -> bool {
        self.runs.as_object().into_iter().flatten().any(|(_, run)| {
            str_field(run, "host") == Some(bid) && is_active_status(str_field(run, "status"))
        })
    }

    // ---------- runs ----------

    pub fn check_runs(&mut self) {
        let runs = self.runs.clone();
        let Some(run_map) = runs.as_object() else {
            return;
        };
        let mut active_per_host: HashMap<String, usize> = HashMap::new();
        for (rid, run) in run_map {
            if !run.is_object() {
                continue;
            }
            let rpath = format!("/runs/{rid}");
            if str_field(run, "id") != Some(rid.as_str()) {
                self.err(
                    "E_REF",
                    "Run map key and id disagree",
                    format!("{rpath}/id"),
                );
            }
            let host = str_field(run, "host").unwrap_or("");
            if !self.blockies.get(host).is_some_and(Value::is_object) {
                self.err(
                    "E_REF",
                    format!("run host {host} does not exist"),
                    format!("{rpath}/host"),
                );
                continue;
            }
            let status = str_field(run, "status");
            if is_active_status(status) {
                *active_per_host.entry(host.to_owned()).or_insert(0) += 1;
            }
            if status == Some("waiting") && field(run, "wait").is_none() {
                self.err("E_INVARIANT", "waiting run requires wait", &rpath);
            }
            if status != Some("waiting") && field(run, "wait").is_some() {
                self.err("E_INVARIANT", "wait is legal only while waiting", &rpath);
            }
            if let Some(parent) = self.find_parent_composite(&format!("blockie:{host}")) {
                let comp = self
                    .composites
                    .get(&parent)
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let edge = arr(field(&comp, "members"))
                    .iter()
                    .find(|edge| field(edge, "entity") == Some(&json!({"blockie": host})));
                if let Some(edge) = edge {
                    if str_field(edge, "role") == Some("part") && is_active_status(status) {
                        self.err("E_INVARIANT", "Part hosts an active Run", &rpath);
                    }
                }
            }
            let definition_ref = field(run, "definition").cloned().unwrap_or(Value::Null);
            let definition = self.resolve(
                &definition_ref,
                "process",
                &format!("{rpath}/definition"),
                true,
            );
            if let Some(definition) = definition.clone() {
                if let Some(bp) = self.blockie_bp(host) {
                    let ports = self.ports_of_blueprint(&bp);
                    let host_cfg = field(&definition, "host")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    let claims: Vec<String> = arr(host_cfg.get("claims"))
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    for p in &claims {
                        match ports.get(p) {
                            None => self.err(
                                "E_REF",
                                format!("claimed input {p} not declared by host Blueprint"),
                                format!("{rpath}/definition"),
                            ),
                            Some(port) => {
                                if !(str_field(port, "direction") == Some("in")
                                    && str_field(port, "kind") == Some("event")
                                    && field(port, "claimable").and_then(Value::as_bool)
                                        == Some(true))
                                {
                                    self.err(
                                        "E_INVARIANT",
                                        format!("claimed input {p} is not a claimable event input"),
                                        format!("{rpath}/definition"),
                                    );
                                }
                            }
                        }
                    }
                    for p in arr(host_cfg.get("publishes")) {
                        let p = p.as_str().unwrap_or("");
                        match ports.get(p) {
                            None => self.err(
                                "E_REF",
                                format!("published output {p} not declared by host Blueprint"),
                                format!("{rpath}/definition"),
                            ),
                            Some(port) => {
                                if !(str_field(port, "direction") == Some("out")
                                    && str_field(port, "kind") == Some("value")
                                    && str_field(port, "producer") == Some("process"))
                                {
                                    self.err(
                                        "E_INVARIANT",
                                        format!("published output {p} is not a producer:process value output"),
                                        format!("{rpath}/definition"),
                                    );
                                }
                            }
                        }
                    }
                    for p in arr(host_cfg.get("emits")) {
                        let p = p.as_str().unwrap_or("");
                        match ports.get(p) {
                            None => self.err(
                                "E_REF",
                                format!("emitted output {p} not declared by host Blueprint"),
                                format!("{rpath}/definition"),
                            ),
                            Some(port) => {
                                if !(str_field(port, "direction") == Some("out")
                                    && str_field(port, "kind") == Some("event"))
                                {
                                    self.err(
                                        "E_INVARIANT",
                                        format!("emitted output {p} is not an event output"),
                                        format!("{rpath}/definition"),
                                    );
                                }
                            }
                        }
                    }
                    for p in arr(host_cfg.get("reads")) {
                        let p = p.as_str().unwrap_or("");
                        match ports.get(p) {
                            None => self.err(
                                "E_REF",
                                format!("read input {p} not declared by host Blueprint"),
                                format!("{rpath}/definition"),
                            ),
                            Some(port) => {
                                if !(str_field(port, "direction") == Some("in")
                                    && str_field(port, "kind") == Some("value"))
                                {
                                    self.err(
                                        "E_INVARIANT",
                                        format!("read port {p} is not a value input"),
                                        format!("{rpath}/definition"),
                                    );
                                }
                            }
                        }
                    }
                    for (effect_name, decl) in field(&definition, "effects")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flatten()
                    {
                        if !decl.is_object() {
                            continue;
                        }
                        let cp = str_field(decl, "completionPort").unwrap_or("");
                        let port = ports.get(cp);
                        let port_ok = port.is_some_and(|port| {
                            str_field(port, "direction") == Some("in")
                                && str_field(port, "kind") == Some("event")
                                && field(port, "claimable").and_then(Value::as_bool) == Some(true)
                        });
                        if !port_ok {
                            self.err(
                                "E_INVARIANT",
                                format!("effect {effect_name} completionPort {cp} is not a claimable event input"),
                                format!("{rpath}/definition"),
                            );
                        }
                        if !claims.iter().any(|claim| claim == cp) {
                            self.err(
                                "E_INVARIANT",
                                format!("effect {effect_name} completionPort {cp} is not in host.claims"),
                                format!("{rpath}/definition"),
                            );
                        }
                    }
                }
                let state_type = field(&definition, "stateType")
                    .cloned()
                    .unwrap_or(Value::Null);
                validate_value(
                    &state_type,
                    field(run, "state").unwrap_or(&Value::Null),
                    &mut self.diags,
                    &format!("{rpath}/state"),
                );
            }
            if let Some(grant) = field(run, "grant").filter(|grant| grant.is_object()) {
                let cid = str_field(grant, "composite").unwrap_or("");
                match self.composites.get(cid).cloned() {
                    None => self.err(
                        "E_REF",
                        format!("grant references missing Composite {cid}"),
                        format!("{rpath}/grant"),
                    ),
                    Some(comp) => {
                        let manager = field(&comp, "manager");
                        if !manager.is_some_and(|m| str_field(m, "run") == Some(rid.as_str())) {
                            self.err(
                                "E_INVARIANT",
                                "grant exists without a designation naming that Run",
                                format!("{rpath}/grant"),
                            );
                        }
                        if field(grant, "epoch") != field(&comp, "designationEpoch") {
                            self.err(
                                "E_INVARIANT",
                                "grant epoch differs from Composite designationEpoch",
                                format!("{rpath}/grant/epoch"),
                            );
                        }
                        let mut members: HashMap<String, Value> = HashMap::new();
                        for edge in arr(field(&comp, "members")) {
                            if let Some(ek) = field(edge, "entity").and_then(entity_key) {
                                members.insert(ek, edge.clone());
                            }
                        }
                        let mut seen_ms: HashSet<Option<String>> = HashSet::new();
                        for (i, ent) in arr(field(grant, "memberSet")).iter().enumerate() {
                            let ek = entity_key(ent);
                            if !seen_ms.insert(ek.clone()) {
                                self.err(
                                    "E_INVARIANT",
                                    "duplicate memberSet entry",
                                    format!("{rpath}/grant/memberSet/{i}"),
                                );
                            }
                            match ek.and_then(|key| members.get(&key)) {
                                None => self.err(
                                    "E_INVARIANT",
                                    "dispatch target outside memberSet/membership",
                                    format!("{rpath}/grant/memberSet/{i}"),
                                ),
                                Some(edge) if str_field(edge, "role") == Some("part") => self.err(
                                    "E_INVARIANT",
                                    "dispatch grant lists a Part",
                                    format!("{rpath}/grant/memberSet/{i}"),
                                ),
                                Some(_) => {}
                            }
                        }
                    }
                }
            }
        }
        for (host, count) in active_per_host {
            if count > 1 {
                self.err(
                    "E_INVARIANT",
                    format!("Blockie {host} hosts more than one active Run"),
                    format!("/blockies/{host}"),
                );
            }
        }
        for rid in run_map.keys() {
            let mut seen: HashSet<String> = HashSet::new();
            let mut cur: Option<String> = Some(rid.clone());
            while let Some(current) = cur {
                let Some(run) = self.runs.get(&current) else {
                    break;
                };
                let Some(parent) = str_field(run, "parent").map(str::to_owned) else {
                    break;
                };
                if !seen.insert(parent.clone()) || parent == *rid {
                    self.err(
                        "E_INVARIANT",
                        "process parentage cycle",
                        format!("/runs/{rid}"),
                    );
                    break;
                }
                cur = Some(parent);
            }
        }
        for (rid, run) in run_map {
            if let Some(wait) = field(run, "wait").filter(|wait| wait.is_object()) {
                let reason = str_field(wait, "reason").unwrap_or("");
                let valid = [
                    "inbox",
                    "human_permission",
                    "human_question",
                    "human_auth",
                    "external_service",
                    "timer",
                    "dependency",
                ];
                if !valid.contains(&reason) {
                    self.err(
                        "E_INVARIANT",
                        format!("unknown wait reason {reason}"),
                        format!("/runs/{rid}/wait"),
                    );
                }
            }
        }
    }

    fn find_parent_composite(&self, ekey: &str) -> Option<String> {
        for (cid, comp) in self.composites.as_object()? {
            for edge in arr(field(comp, "members")) {
                if field(edge, "entity").and_then(entity_key).as_deref() == Some(ekey) {
                    return Some(cid.clone());
                }
            }
        }
        None
    }

    fn endpoint_info(&mut self, endpoint: &Value) -> Option<Value> {
        if !endpoint.is_object() {
            return None;
        }
        if let Some(bid) = str_field(endpoint, "blockie").map(str::to_owned) {
            let port_id = str_field(endpoint, "port").unwrap_or("");
            if !self.blockies.get(&bid).is_some_and(Value::is_object) {
                return None;
            }
            let bp = self.blockie_bp(&bid)?;
            let ports = self.ports_of_blueprint(&bp);
            let port = ports.get(port_id)?;
            return Some(json!({
                "kind":"blockie",
                "entity": format!("blockie:{bid}"),
                "port": port,
                "direction": field(port,"direction").cloned().unwrap_or(Value::Null),
                "port_kind": field(port,"kind").cloned().unwrap_or(Value::Null),
                "type": field(port,"type").cloned().unwrap_or(Value::Null),
            }));
        }
        if let Some(cid) = str_field(endpoint, "composite").map(str::to_owned) {
            let alias_id = str_field(endpoint, "alias").unwrap_or("");
            let comp = self.composites.get(&cid)?.clone();
            let alias = arr(field(&comp, "aliases"))
                .iter()
                .find(|alias| str_field(alias, "id") == Some(alias_id))?
                .clone();
            return Some(json!({
                "kind":"composite",
                "entity": format!("composite:{cid}"),
                "alias": alias,
                "direction": field(&alias,"direction").cloned().unwrap_or(Value::Null),
                "port_kind": field(&alias,"kind").cloned().unwrap_or(Value::Null),
                "type": field(&alias,"type").cloned().unwrap_or(Value::Null),
            }));
        }
        None
    }

    fn resolve_output_node(&self, endpoint: &Value, seen: &mut HashSet<String>) -> Option<String> {
        if !endpoint.is_object() {
            return None;
        }
        let marker = format!("endpoint:{}", stable_key(endpoint));
        if !seen.insert(marker) {
            return None;
        }
        if let Some(bid) = str_field(endpoint, "blockie") {
            let port = str_field(endpoint, "port").unwrap_or("");
            if self.blockies.get(bid).is_some_and(Value::is_object) {
                return serde_json::to_string(&json!(["blockie", bid, port])).ok();
            }
        }
        if let Some(cid) = str_field(endpoint, "composite") {
            let alias_id = str_field(endpoint, "alias").unwrap_or("");
            if let Some(comp) = self.composites.get(cid) {
                if let Some(alias) = arr(field(comp, "aliases"))
                    .iter()
                    .find(|alias| str_field(alias, "id") == Some(alias_id))
                {
                    if str_field(alias, "direction") == Some("out") {
                        let mut node: Option<String> = None;
                        for reference in arr(field(alias, "refs")) {
                            if let Some(fold) = str_field(reference, "fold") {
                                return serde_json::to_string(&json!(["fold", cid, fold])).ok();
                            }
                            if let Some(bid) = str_field(reference, "blockie") {
                                node = self.resolve_output_node(
                                    &json!({"blockie": bid, "port": field(reference,"port").cloned().unwrap_or(Value::Null)}),
                                    seen,
                                );
                            } else if let Some(nested_cid) = str_field(reference, "composite") {
                                node = self.resolve_output_node(
                                    &json!({"composite": nested_cid, "alias": field(reference,"alias").cloned().unwrap_or(Value::Null)}),
                                    seen,
                                );
                            }
                            if node.is_some() {
                                return node;
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn resolve_input_targets(&self, endpoint: &Value) -> Vec<(String, String)> {
        let Some(map) = endpoint.as_object() else {
            return Vec::new();
        };
        if let (Some(bid), Some(port)) = (
            map.get("blockie").and_then(Value::as_str),
            map.get("port").and_then(Value::as_str),
        ) {
            return vec![(bid.to_owned(), port.to_owned())];
        }
        let (Some(cid), Some(alias_id)) = (
            map.get("composite").and_then(Value::as_str),
            map.get("alias").and_then(Value::as_str),
        ) else {
            return Vec::new();
        };
        let Some(comp) = self.composites.get(cid) else {
            return Vec::new();
        };
        let alias = arr(field(comp, "aliases"))
            .iter()
            .find(|alias| str_field(alias, "id") == Some(alias_id));
        let Some(alias) = alias else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for reference in arr(field(alias, "refs")) {
            if let (Some(bid), Some(port)) = (
                str_field(reference, "blockie"),
                str_field(reference, "port"),
            ) {
                out.push((bid.to_owned(), port.to_owned()));
            } else if let (Some(nested_cid), Some(nested_alias)) = (
                str_field(reference, "composite"),
                str_field(reference, "alias"),
            ) {
                out.extend(self.resolve_input_targets(
                    &json!({"composite": nested_cid, "alias": nested_alias}),
                ));
            }
        }
        out
    }

    pub fn check_connections(&mut self) {
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut incoming_value_count: HashMap<String, usize> = HashMap::new();
        let conns = arr(field(&self.doc, "connections")).to_vec();
        for (i, conn) in conns.iter().enumerate() {
            if !conn.is_object() {
                continue;
            }
            let path = format!("/connections/{i}");
            let cid = str_field(conn, "id").unwrap_or("");
            if !seen_ids.insert(cid.to_owned()) {
                self.err("E_REF", format!("duplicate connection id {cid}"), &path);
            }
            let src = field(conn, "from").cloned().unwrap_or(Value::Null);
            let dst = field(conn, "to").cloned().unwrap_or(Value::Null);
            let sinfo = self.endpoint_info(&src);
            let dinfo = self.endpoint_info(&dst);
            if sinfo.is_none() {
                self.err(
                    "E_REF",
                    "connection source endpoint does not resolve",
                    format!("{path}/from"),
                );
            }
            if dinfo.is_none() {
                self.err(
                    "E_REF",
                    "connection target endpoint does not resolve",
                    format!("{path}/to"),
                );
            }
            let (Some(sinfo), Some(dinfo)) = (sinfo, dinfo) else {
                continue;
            };
            if str_field(&sinfo, "direction") != Some("out") {
                self.err(
                    "E_INVARIANT",
                    "connection source must be an output endpoint",
                    format!("{path}/from"),
                );
            }
            if str_field(&dinfo, "direction") != Some("in") {
                self.err(
                    "E_INVARIANT",
                    "connection target must be an input endpoint",
                    format!("{path}/to"),
                );
            }
            if str_field(&sinfo, "port_kind") != str_field(&dinfo, "port_kind") {
                self.err("E_TYPE", "connection endpoints differ in kind", &path);
            } else if str_field(&sinfo, "direction") == Some("out")
                && str_field(&dinfo, "direction") == Some("in")
                && !types_assignable(
                    field(&sinfo, "type").unwrap_or(&Value::Null),
                    field(&dinfo, "type").unwrap_or(&Value::Null),
                )
            {
                self.err(
                    "E_TYPE",
                    "connection source type not assignable to target type",
                    &path,
                );
            }
            let sinfo_entity = str_field(&sinfo, "entity").unwrap_or("").to_owned();
            let dinfo_entity = str_field(&dinfo, "entity").unwrap_or("").to_owned();
            if str_field(&sinfo, "kind") == Some("blockie") {
                if let Some(parent) = self.find_parent_composite(&sinfo_entity) {
                    let other_parent = self.find_parent_composite(&dinfo_entity);
                    if dinfo_entity != format!("composite:{parent}")
                        && other_parent.as_deref() != Some(parent.as_str())
                    {
                        self.err(
                            "E_INVARIANT",
                            "connection addresses a member port from outside its Composite",
                            &path,
                        );
                    }
                }
            }
            if str_field(&dinfo, "kind") == Some("blockie") {
                if let Some(parent) = self.find_parent_composite(&dinfo_entity) {
                    let other_parent = self.find_parent_composite(&sinfo_entity);
                    if sinfo_entity != format!("composite:{parent}")
                        && other_parent.as_deref() != Some(parent.as_str())
                    {
                        self.err(
                            "E_INVARIANT",
                            "connection addresses a member port from outside its Composite",
                            &path,
                        );
                    }
                }
            }
            if str_field(&dinfo, "port_kind") == Some("value")
                && str_field(&dinfo, "direction") == Some("in")
            {
                let key = format!("endpoint:{}", stable_key(&dst));
                let count = incoming_value_count.entry(key).or_insert(0);
                *count += 1;
                if *count > 1 {
                    self.err(
                        "E_INVARIANT",
                        "value input has more than one producer",
                        format!("{path}/to"),
                    );
                }
            }
        }

        let mut adjacency: HashMap<String, BTreeSet<String>> = HashMap::new();
        fn add_edge(
            adjacency: &mut HashMap<String, BTreeSet<String>>,
            a: Option<&str>,
            b: Option<&str>,
        ) {
            let (Some(a), Some(b)) = (a, b) else { return };
            adjacency.entry(a.to_owned()).or_default();
            adjacency.entry(b.to_owned()).or_default();
            adjacency
                .entry(a.to_owned())
                .or_default()
                .insert(b.to_owned());
        }
        for conn in &conns {
            if !conn.is_object() {
                continue;
            }
            let src = field(conn, "from").cloned().unwrap_or(Value::Null);
            let dst = field(conn, "to").cloned().unwrap_or(Value::Null);
            let src_info = self.endpoint_info(&src);
            let dst_info = self.endpoint_info(&dst);
            let (Some(src_info), Some(dst_info)) = (src_info, dst_info) else {
                continue;
            };
            if str_field(&src_info, "port_kind") != Some("value") {
                continue;
            }
            if str_field(&src_info, "direction") != Some("out")
                || str_field(&dst_info, "direction") != Some("in")
            {
                continue;
            }
            let source_node = self.resolve_output_node(&src, &mut HashSet::new());
            for (target_bid, _target_port) in self.resolve_input_targets(&dst) {
                if let Some(bp) = self.blockie_bp(&target_bid) {
                    for port in arr(field(&bp, "ports")) {
                        if str_field(port, "direction") == Some("out")
                            && str_field(port, "kind") == Some("value")
                            && str_field(port, "producer") == Some("compute")
                        {
                            let port_id = str_field(port, "id").unwrap_or("");
                            let target_node =
                                serde_json::to_string(&json!(["blockie", target_bid, port_id]))
                                    .unwrap_or_default();
                            add_edge(&mut adjacency, source_node.as_deref(), Some(&target_node));
                        }
                    }
                }
            }
        }
        for (cid, comp) in self.composites.as_object().into_iter().flatten() {
            if !comp.is_object() {
                continue;
            }
            for fold in arr(field(comp, "folds")) {
                if !fold.is_object() {
                    continue;
                }
                let fnode = serde_json::to_string(&json!([
                    "fold",
                    cid,
                    field(fold, "id").cloned().unwrap_or(Value::Null)
                ]))
                .unwrap_or_default();
                let sel = field(fold, "select").cloned().unwrap_or_else(|| json!({}));
                let edges: Vec<Value> = match str_field(&sel, "kind") {
                    Some("all") => arr(field(comp, "members")).to_vec(),
                    Some("members") => arr(field(&sel, "members"))
                        .iter()
                        .map(|reference| json!({"entity": reference}))
                        .collect(),
                    _ => Vec::new(),
                };
                let fold_port = str_field(fold, "port").unwrap_or("");
                for edge in &edges {
                    let Some(ekey) = field(edge, "entity").and_then(entity_key) else {
                        continue;
                    };
                    let mut node: Option<String> = None;
                    if let Some(bid) = ekey.strip_prefix("blockie:") {
                        node = serde_json::to_string(&json!(["blockie", bid, fold_port])).ok();
                    } else if let Some(nested_cid) = ekey.strip_prefix("composite:") {
                        let nested = self
                            .composites
                            .get(nested_cid)
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        if let Some(target) = arr(field(&nested, "aliases"))
                            .iter()
                            .find(|a| str_field(a, "id") == Some(fold_port))
                        {
                            for reference in arr(field(target, "refs")) {
                                if let Some(bid) = str_field(reference, "blockie") {
                                    node = serde_json::to_string(&json!([
                                        "blockie",
                                        bid,
                                        field(reference, "port").cloned().unwrap_or(Value::Null)
                                    ]))
                                    .ok();
                                    break;
                                }
                                if let Some(fold_ref) = str_field(reference, "fold") {
                                    node = serde_json::to_string(&json!([
                                        "fold",
                                        field(&nested, "id").cloned().unwrap_or(Value::Null),
                                        fold_ref
                                    ]))
                                    .ok();
                                    break;
                                }
                            }
                        }
                    }
                    add_edge(&mut adjacency, node.as_deref(), Some(&fnode));
                }
            }
        }
        let mut color: HashMap<String, u8> = HashMap::new();
        fn visit(
            node: &str,
            adjacency: &HashMap<String, BTreeSet<String>>,
            color: &mut HashMap<String, u8>,
            diags: &mut Vec<Diagnostic>,
        ) {
            color.insert(node.to_owned(), 1);
            if let Some(next_nodes) = adjacency.get(node) {
                for next in next_nodes {
                    if color.get(next) == Some(&1) {
                        diags.push(Diagnostic::new(
                            "E_INVARIANT",
                            "value dependency cycle",
                            "/connections",
                        ));
                        return;
                    }
                    if color.get(next).copied().unwrap_or(0) == 0 {
                        visit(next, adjacency, color, diags);
                    }
                }
            }
            color.insert(node.to_owned(), 2);
        }
        let nodes: Vec<String> = adjacency.keys().cloned().collect();
        for node in nodes {
            if color.get(&node).copied().unwrap_or(0) == 0 {
                visit(&node, &adjacency, &mut color, &mut self.diags);
            }
        }
    }

    pub fn check_placements(&mut self) {
        let placements = field(&self.doc, "placements")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for eid in placements.keys() {
            let in_blockies = self.blockies.get(eid).is_some_and(Value::is_object);
            let in_composites = self.composites.get(eid).is_some_and(Value::is_object);
            if !in_blockies && !in_composites {
                self.err(
                    "E_REF",
                    format!("placement key {eid} is not a Blockie or Composite"),
                    format!("/placements/{eid}"),
                );
            }
        }
    }

    pub fn check_policy(&mut self) {
        let Some(policy) = field(&self.doc, "policy")
            .filter(|p| p.is_object())
            .cloned()
        else {
            return;
        };
        let mut seen_roles: HashSet<Option<String>> = HashSet::new();
        for (ri, role) in arr(field(&policy, "roles")).iter().enumerate() {
            if !role.is_object() {
                continue;
            }
            let rid = str_field(role, "id").map(str::to_owned);
            if !seen_roles.insert(rid.clone()) {
                self.err(
                    "E_REF",
                    format!("duplicate role id {}", rid.as_deref().unwrap_or("null")),
                    format!("/policy/roles/{ri}/id"),
                );
            }
            for (gi, grant) in arr(field(role, "grants")).iter().enumerate() {
                let gpath = format!("/policy/roles/{ri}/grants/{gi}");
                if !grant.is_object() {
                    continue;
                }
                let verb = str_field(grant, "verb").unwrap_or("");
                if !["deliver", "read", "mutate", "run"].contains(&verb) {
                    self.err(
                        "E_INVARIANT",
                        format!("unknown grant verb {verb}"),
                        format!("{gpath}/verb"),
                    );
                }
                let scope = field(grant, "scope").cloned().unwrap_or(Value::Null);
                let Some(scope_map) = scope.as_object() else {
                    self.err(
                        "E_SCHEMA",
                        "grant scope must use exactly one scope form",
                        format!("{gpath}/scope"),
                    );
                    continue;
                };
                if scope_map.len() != 1 {
                    self.err(
                        "E_SCHEMA",
                        "grant scope must use exactly one scope form",
                        format!("{gpath}/scope"),
                    );
                    continue;
                }
                if let Some(entities) = scope_map.get("entities") {
                    let Some(entities_arr) = entities.as_array() else {
                        self.err(
                            "E_SCHEMA",
                            "entities scope must be a non-empty list",
                            format!("{gpath}/scope"),
                        );
                        continue;
                    };
                    if entities_arr.is_empty() {
                        self.err(
                            "E_SCHEMA",
                            "entities scope must be a non-empty list",
                            format!("{gpath}/scope"),
                        );
                    }
                    for (ei, entity) in entities_arr.iter().enumerate() {
                        let ek = entity_key(entity);
                        let missing = match ek.as_deref() {
                            None => true,
                            Some(key) if key.starts_with("blockie:") => !self
                                .blockies
                                .get(key.trim_start_matches("blockie:"))
                                .is_some_and(Value::is_object),
                            Some(key) if key.starts_with("composite:") => !self
                                .composites
                                .get(key.trim_start_matches("composite:"))
                                .is_some_and(Value::is_object),
                            _ => true,
                        };
                        if missing {
                            self.err(
                                "E_REF",
                                "grant entity scope names a missing entity",
                                format!("{gpath}/scope/entities/{ei}"),
                            );
                        }
                    }
                }
                if let Some(endpoints) = scope_map.get("endpoints") {
                    let Some(endpoints_arr) = endpoints.as_array() else {
                        self.err(
                            "E_SCHEMA",
                            "endpoints scope must be a non-empty list",
                            format!("{gpath}/scope"),
                        );
                        continue;
                    };
                    if endpoints_arr.is_empty() {
                        self.err(
                            "E_SCHEMA",
                            "endpoints scope must be a non-empty list",
                            format!("{gpath}/scope"),
                        );
                    }
                    for (ei, endpoint) in endpoints_arr.iter().enumerate() {
                        let epath = format!("{gpath}/scope/endpoints/{ei}");
                        let info = self.endpoint_info(endpoint);
                        let Some(info) = info else {
                            self.err("E_REF", "grant endpoint does not resolve", epath);
                            continue;
                        };
                        if str_field(&info, "kind") == Some("blockie") {
                            let entity = str_field(&info, "entity").unwrap_or("");
                            if self.find_parent_composite(entity).is_some() {
                                self.err(
                                    "E_INVARIANT",
                                    "grant names a child port from outside its Composite",
                                    epath,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn check_all(&mut self) -> Vec<Diagnostic> {
        self.index_definitions();
        self.check_blockies();
        self.check_composite_definitions();
        self.check_placements();
        self.check_composites();
        self.check_runs();
        self.check_connections();
        self.check_policy();
        std::mem::take(&mut self.diags)
    }
}

pub fn validate_world(document: &Value, published: Option<&Value>) -> Vec<Diagnostic> {
    Validator::new(document, published).check_all()
}

// ---------- authority helpers ----------

pub fn effective_grants(doc: &Value, role_ids: &BTreeSet<String>) -> Vec<Value> {
    let mut roles: HashMap<&str, &Value> = HashMap::new();
    for role in arr(field(field(doc, "policy").unwrap_or(&Value::Null), "roles")) {
        if let Some(id) = str_field(role, "id") {
            roles.insert(id, role);
        }
    }
    let mut out = Vec::new();
    for rid in role_ids {
        if let Some(role) = roles.get(rid.as_str()) {
            for grant in arr(field(role, "grants")) {
                if grant.is_object() {
                    out.push(grant.clone());
                }
            }
        }
    }
    out
}

pub fn grant_covers_entity(grant: &Value, verb: &str, ekey: &str) -> bool {
    if str_field(grant, "verb") != Some(verb) {
        return false;
    }
    let scope = field(grant, "scope").cloned().unwrap_or_else(|| json!({}));
    if field(&scope, "world").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if let Some(entities) = field(&scope, "entities") {
        return arr(Some(entities))
            .iter()
            .any(|entity| entity_key(entity).as_deref() == Some(ekey));
    }
    false
}

pub fn grant_covers_endpoint(
    grant: &Value,
    verb: &str,
    endpoint: &Value,
    endpoint_owner: Option<&str>,
) -> bool {
    if str_field(grant, "verb") != Some(verb) {
        return false;
    }
    let scope = field(grant, "scope").cloned().unwrap_or_else(|| json!({}));
    if field(&scope, "world").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if let Some(endpoints) = field(&scope, "endpoints") {
        return arr(Some(endpoints)).iter().any(|ep| ep == endpoint);
    }
    if let (Some(entities), Some(owner)) = (field(&scope, "entities"), endpoint_owner) {
        return arr(Some(entities))
            .iter()
            .any(|entity| entity_key(entity).as_deref() == Some(owner));
    }
    false
}

pub fn ep_matches_entity_scope(entities: &[Value], endpoint: &Value) -> bool {
    if !endpoint.is_object() {
        return false;
    }
    if let Some(bid) = str_field(endpoint, "blockie") {
        return entities
            .iter()
            .any(|entity| is_blockie_ref(entity) && str_field(entity, "blockie") == Some(bid));
    }
    if let Some(cid) = str_field(endpoint, "composite") {
        return entities
            .iter()
            .any(|entity| is_composite_ref(entity) && str_field(entity, "composite") == Some(cid));
    }
    false
}

pub fn authorize_event(
    doc: &Value,
    event: &Value,
    role_ids: &BTreeSet<String>,
    owner: bool,
) -> Vec<Diagnostic> {
    if owner {
        return Vec::new();
    }
    let endpoint = field(event, "endpoint").cloned().unwrap_or(Value::Null);
    let grants = effective_grants(doc, role_ids);
    let covered = grants.iter().any(|grant| {
        if str_field(grant, "verb") != Some("deliver") {
            return false;
        }
        let scope = field(grant, "scope").cloned().unwrap_or_else(|| json!({}));
        if field(&scope, "world").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        if grant_covers_endpoint(grant, "deliver", &endpoint, None) {
            return true;
        }
        if let Some(entities) = field(&scope, "entities") {
            return ep_matches_entity_scope(arr(Some(entities)), &endpoint);
        }
        false
    });
    if covered {
        Vec::new()
    } else {
        vec![Diagnostic::new(
            "E_AUTHORITY",
            "deliver grant does not cover event endpoint",
            "/event/endpoint",
        )]
    }
}

pub fn authorize_command(
    doc: &Value,
    command: &Value,
    role_ids: &BTreeSet<String>,
    owner: bool,
) -> Vec<Diagnostic> {
    if owner {
        return Vec::new();
    }
    let op = str_field(command, "operation").unwrap_or("");
    let args = field(command, "args").cloned().unwrap_or_else(|| json!({}));
    let grants = effective_grants(doc, role_ids);
    let mut required: Vec<(String, String)> = Vec::new();
    match op {
        "connect" => {
            for key in ["from", "to"] {
                if let Some(endpoint) = field(&args, key) {
                    if let Some(bid) = str_field(endpoint, "blockie") {
                        required.push(("mutate".into(), format!("blockie:{bid}")));
                    } else if let Some(cid) = str_field(endpoint, "composite") {
                        required.push(("mutate".into(), format!("composite:{cid}")));
                    }
                }
            }
        }
        "remove_member" => required.push((
            "mutate".into(),
            format!(
                "composite:{}",
                field(&args, "composite")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ),
        )),
        "add_member" => {
            required.push((
                "mutate".into(),
                format!(
                    "composite:{}",
                    field(&args, "composite")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ),
            ));
            if let Some(ek) = field(&args, "entity").and_then(entity_key) {
                required.push(("mutate".into(), ek));
            }
        }
        "set_config" | "delete_blockie" | "set_placement" | "clear_placement" => {
            let id = field(&args, "blockie")
                .or_else(|| field(&args, "entity"))
                .and_then(Value::as_str)
                .unwrap_or("");
            required.push(("mutate".into(), format!("blockie:{id}")));
        }
        "designate" | "handoff" | "set_presentation" | "dissolve" | "replace_brain" | "save_as"
        | "fork" => {
            let id = field(&args, "composite")
                .and_then(Value::as_str)
                .unwrap_or("");
            required.push(("mutate".into(), format!("composite:{id}")));
        }
        "attach_run" | "cancel_run" | "suspend_run" | "resume_run" | "acknowledge_run" => {
            let mut host = field(&args, "host")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if host.is_none() {
                if let Some(run_id) = field(&args, "run").and_then(Value::as_str) {
                    host = field(field(doc, "runs").unwrap_or(&Value::Null), run_id)
                        .and_then(|run| str_field(run, "host"))
                        .map(str::to_owned);
                }
            }
            required.push((
                "run".into(),
                format!("blockie:{}", host.unwrap_or_else(|| "undefined".into())),
            ));
        }
        "set_policy" | "register_definition" | "create_blockie" | "instantiate" => {
            let has_parent = field(&args, "parent").is_some_and(|v| !v.is_null());
            if matches!(op, "create_blockie" | "instantiate") && has_parent {
                let id = field(&args, "parent").and_then(Value::as_str).unwrap_or("");
                required.push(("mutate".into(), format!("composite:{id}")));
            } else if op == "instantiate"
                && field(&args, "placement")
                    .and_then(|placement| field(placement, "scope"))
                    .is_some()
            {
                // explicit placement scope; no world mutate required
            } else {
                let has_world_mutate = grants.iter().any(|grant| {
                    str_field(grant, "verb") == Some("mutate")
                        && field(field(grant, "scope").unwrap_or(&Value::Null), "world")
                            .and_then(Value::as_bool)
                            == Some(true)
                });
                if !has_world_mutate {
                    return vec![Diagnostic::new(
                        "E_AUTHORITY",
                        format!("{op} requires world mutate"),
                        "/command",
                    )];
                }
                return Vec::new();
            }
        }
        _ => {}
    }
    let mut diags = Vec::new();
    for (verb, ekey) in required {
        if ekey.ends_with(":undefined")
            || !grants
                .iter()
                .any(|grant| grant_covers_entity(grant, &verb, &ekey))
        {
            diags.push(Diagnostic::new(
                "E_AUTHORITY",
                format!("{op} requires {verb} on {ekey}"),
                "/command",
            ));
        }
    }
    diags
}

/// Convenience: convert a slice of role ids to the sorted set used by the authority helpers.
pub fn role_set(roles: &[&str]) -> BTreeSet<String> {
    roles.iter().map(|role| (*role).to_owned()).collect()
}
