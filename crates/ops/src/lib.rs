//! Reference document operations for Blockies templates (BCS §4/§14).
//!
//! - `save_as`: grouping -> immutable Composite definition (recursive for nested groupings)
//! - `instantiate`: Composite definition -> fresh Composite/Blockies + provenance/memberMap
//! - `fork`: template-origin Composite -> grouping with identity/provenance preserved
//!
//! Pure functions over `serde_json::Value`; the production typed document model will wrap these.

use std::collections::{BTreeMap, BTreeSet};

use blockies_benc::definition_digest;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError(pub String);

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OpError {}

fn fail<T>(message: impl Into<String>) -> Result<T, OpError> {
    Err(OpError(message.into()))
}

fn object(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn object_mut(value: &mut Value) -> Result<&mut Map<String, Value>, OpError> {
    value
        .as_object_mut()
        .ok_or_else(|| OpError("expected object".into()))
}

fn array_mut(value: &mut Value) -> Result<&mut Vec<Value>, OpError> {
    value
        .as_array_mut()
        .ok_or_else(|| OpError("expected array".into()))
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key)
}

fn opt_field<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    field(value?, key)
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    field(value, key).and_then(Value::as_str)
}

fn entity_parts(reference: &Value) -> Result<(String, String), OpError> {
    let Some(map) = object(reference) else {
        return fail(format!("invalid entity ref: {reference}"));
    };
    if map.len() == 1 {
        if let Some(id) = map.get("blockie").and_then(Value::as_str) {
            return Ok(("blockie".into(), id.into()));
        }
        if let Some(id) = map.get("composite").and_then(Value::as_str) {
            return Ok(("composite".into(), id.into()));
        }
    }
    fail(format!("invalid entity ref: {reference}"))
}

pub fn defref(definition: &Value) -> Value {
    json!({
        "id": field(definition, "id").cloned().unwrap_or(Value::Null),
        "version": field(definition, "version").cloned().unwrap_or(Value::Null),
        "digest": field(definition, "digest").cloned().unwrap_or(Value::Null),
    })
}

fn find_blueprint(doc: &Value, reference: &Value) -> Result<Value, OpError> {
    let blueprints = opt_field(
        opt_field(field(doc, "definitions"), "embedded"),
        "blueprints",
    )
    .and_then(Value::as_array);
    for bp in blueprints.into_iter().flatten() {
        if field(bp, "id") == field(reference, "id")
            && field(bp, "version") == field(reference, "version")
            && field(bp, "digest") == field(reference, "digest")
        {
            return Ok(bp.clone());
        }
    }
    fail(format!("blueprint not found: {reference}"))
}

fn find_composite_definition(doc: &Value, reference: &Value) -> Result<Value, OpError> {
    let defs = opt_field(
        opt_field(field(doc, "definitions"), "embedded"),
        "composites",
    )
    .and_then(Value::as_array);
    for definition in defs.into_iter().flatten() {
        if field(definition, "id") == field(reference, "id")
            && field(definition, "version") == field(reference, "version")
            && field(definition, "digest") == field(reference, "digest")
        {
            return Ok(definition.clone());
        }
    }
    fail(format!("composite definition not found: {reference}"))
}

fn new_local_id(role: &str, counters: &mut BTreeMap<String, usize>) -> String {
    if role == "brain" {
        return "brain".into();
    }
    let count = counters.entry(role.to_owned()).or_insert(0);
    *count += 1;
    format!("{role}_{}", *count - 1)
}

pub fn save_as(
    doc: &Value,
    composite_id: &str,
    definition_id: &str,
    version: &str,
) -> Result<Value, OpError> {
    let mut out = doc.clone();
    let comp = opt_field(field(&out, "composites"), composite_id).cloned();
    let Some(comp) = comp else {
        return fail(format!("Composite {composite_id} does not exist"));
    };
    if str_field(field(&comp, "origin").unwrap_or(&Value::Null), "kind") != Some("grouping") {
        return fail("save_as requires origin grouping");
    }
    let root = object_mut(&mut out)?;
    let definitions = root
        .entry("definitions")
        .or_insert_with(|| Value::Object(Map::new()));
    let definitions_map = object_mut(definitions)?;
    let embedded = definitions_map
        .entry("embedded")
        .or_insert_with(|| Value::Object(Map::new()));
    let embedded_map = object_mut(embedded)?;
    embedded_map
        .entry("composites")
        .or_insert_with(|| Value::Array(Vec::new()));
    if !embedded_map["composites"].is_array() {
        return fail("definitions.embedded.composites must be an array");
    }
    save_composite(
        &mut out,
        composite_id,
        definition_id,
        version,
        &mut Vec::new(),
    )?;
    Ok(out)
}

fn save_composite(
    doc: &mut Value,
    cid: &str,
    def_id: &str,
    version: &str,
    stack: &mut Vec<String>,
) -> Result<Value, OpError> {
    if stack.iter().any(|item| item == cid) {
        return fail("recursive Composite save");
    }
    let c = opt_field(field(doc, "composites"), cid)
        .cloned()
        .ok_or_else(|| OpError(format!("missing member Composite {cid}")))?;
    if str_field(field(&c, "origin").unwrap_or(&Value::Null), "kind") != Some("grouping") {
        return fail("nested template instances are referenced, not re-saved");
    }

    let mut nodes: Vec<Value> = Vec::new();
    let mut entity_to_node: BTreeMap<String, String> = BTreeMap::new();
    let mut counters: BTreeMap<String, usize> = BTreeMap::new();
    let members = field(&c, "members")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for edge in &members {
        let entity = field(edge, "entity").cloned().unwrap_or(Value::Null);
        let (kind, id) = entity_parts(&entity)?;
        let role = str_field(edge, "role").unwrap_or("member");
        let local = new_local_id(role, &mut counters);
        if kind == "blockie" {
            let blockie = opt_field(field(doc, "blockies"), &id)
                .cloned()
                .ok_or_else(|| OpError(format!("missing member Blockie {id}")))?;
            let node = json!({
                "id": local,
                "role": str_field(edge, "role").unwrap_or("member"),
                "blueprint": field(&blockie, "blueprint").cloned().unwrap_or(Value::Null),
                "config": field(&blockie, "config").cloned().unwrap_or_else(|| json!({})),
            });
            entity_to_node.insert(format!("blockie:{id}"), local.clone());
            nodes.push(node);
        } else {
            let nested = opt_field(field(doc, "composites"), &id)
                .cloned()
                .ok_or_else(|| OpError(format!("missing member Composite {id}")))?;
            let nested_ref = if str_field(field(&nested, "origin").unwrap_or(&Value::Null), "kind")
                == Some("template")
            {
                field(
                    field(&nested, "origin").unwrap_or(&Value::Null),
                    "definition",
                )
                .cloned()
                .unwrap_or(Value::Null)
            } else {
                stack.push(cid.to_owned());
                let nested_def =
                    save_composite(doc, &id, &format!("{def_id}.{local}"), version, stack)?;
                stack.pop();
                defref(&nested_def)
            };
            let node = json!({
                "id": local,
                "role": "member",
                "composite": nested_ref,
            });
            entity_to_node.insert(format!("composite:{id}"), local.clone());
            nodes.push(node);
        }
    }

    let mut aliases: Vec<Value> = Vec::new();
    for alias in field(&c, "aliases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut new_refs: Vec<Value> = Vec::new();
        for reference in field(alias, "refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if field(reference, "fold").is_some() {
                new_refs.push(
                    json!({ "fold": field(reference, "fold").cloned().unwrap_or(Value::Null) }),
                );
            } else if let Some(bid) = str_field(reference, "blockie") {
                let Some(node) = entity_to_node.get(&format!("blockie:{bid}")) else {
                    return fail("alias references an entity outside the Composite");
                };
                new_refs.push(json!({
                    "node": node,
                    "port": field(reference, "port").cloned().unwrap_or(Value::Null),
                }));
            } else if let Some(composite_id) = str_field(reference, "composite") {
                let Some(node) = entity_to_node.get(&format!("composite:{composite_id}")) else {
                    return fail("alias references an entity outside the Composite");
                };
                new_refs.push(json!({
                    "node": node,
                    "alias": field(reference, "alias").cloned().unwrap_or(Value::Null),
                }));
            } else {
                return fail(format!("unknown alias binding {reference}"));
            }
        }
        aliases.push(json!({
            "id": field(alias, "id").cloned().unwrap_or(Value::Null),
            "direction": field(alias, "direction").cloned().unwrap_or(Value::Null),
            "kind": field(alias, "kind").cloned().unwrap_or(Value::Null),
            "type": field(alias, "type").cloned().unwrap_or(Value::Null),
            "refs": new_refs,
        }));
    }

    let mut folds: Vec<Value> = Vec::new();
    for fold in field(&c, "folds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let select = field(fold, "select").unwrap_or(&Value::Null);
        let new_select = if str_field(select, "kind") == Some("all") {
            json!({ "kind": "all" })
        } else {
            let mut selected: Vec<Value> = Vec::new();
            for member in field(select, "members")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let (kind, id) = entity_parts(member)?;
                let Some(node) = entity_to_node.get(&format!("{kind}:{id}")) else {
                    return fail("fold selects an entity outside the Composite");
                };
                selected.push(Value::String(node.clone()));
            }
            json!({ "kind": "nodes", "nodes": selected })
        };
        let mut new_fold = Map::new();
        new_fold.insert(
            "id".into(),
            field(fold, "id").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert(
            "op".into(),
            field(fold, "op").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert("select".into(), new_select);
        new_fold.insert(
            "port".into(),
            field(fold, "port").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert(
            "resultType".into(),
            field(fold, "resultType").cloned().unwrap_or(Value::Null),
        );
        if let Some(empty) = field(fold, "emptyValue") {
            new_fold.insert("emptyValue".into(), empty.clone());
        }
        folds.push(Value::Object(new_fold));
    }

    let mut definition = Map::new();
    definition.insert("id".into(), Value::String(def_id.to_owned()));
    definition.insert("version".into(), Value::String(version.to_owned()));
    definition.insert("nodes".into(), Value::Array(nodes));
    definition.insert("aliases".into(), Value::Array(aliases));
    definition.insert("folds".into(), Value::Array(folds));
    if let Some(pres) = field(&c, "presentation").filter(|value| value.is_object()) {
        let mut new_pres = Map::new();
        new_pres.insert(
            "label".into(),
            field(pres, "label").cloned().unwrap_or(Value::Null),
        );
        if let Some(renderer) = field(pres, "renderer") {
            new_pres.insert("renderer".into(), renderer.clone());
        }
        if let Some(body) = field(pres, "body") {
            let (kind, id) = entity_parts(body)?;
            let Some(node) = entity_to_node.get(&format!("{kind}:{id}")) else {
                return fail("presentation body is not a direct child");
            };
            new_pres.insert("body".into(), Value::String(node.clone()));
        }
        definition.insert("presentation".into(), Value::Object(new_pres));
    }
    let digest = definition_digest(&Value::Object(definition.clone()))
        .map_err(|e| OpError(e.to_string()))?;
    definition.insert("digest".into(), Value::String(digest));
    let definition_value = Value::Object(definition);
    let root = object_mut(doc)?;
    let definitions = root
        .get_mut("definitions")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| OpError("definitions must be an object".into()))?;
    let embedded = definitions
        .get_mut("embedded")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| OpError("definitions.embedded must be an object".into()))?;
    let composites = embedded
        .entry("composites")
        .or_insert_with(|| Value::Array(Vec::new()));
    array_mut(composites)?.push(definition_value.clone());
    Ok(definition_value)
}

pub fn fork(doc: &Value, composite_id: &str) -> Result<Value, OpError> {
    let mut out = doc.clone();
    let root = object_mut(&mut out)?;
    let composites = root
        .get_mut("composites")
        .ok_or_else(|| OpError(format!("Composite {composite_id} does not exist")))?;
    let comp = composites
        .as_object_mut()
        .and_then(|map| map.get_mut(composite_id))
        .ok_or_else(|| OpError(format!("Composite {composite_id} does not exist")))?;
    if str_field(field(comp, "origin").unwrap_or(&Value::Null), "kind") != Some("template") {
        return fail("fork requires origin template");
    }
    let comp_map = object_mut(comp)?;
    comp_map.insert("origin".into(), json!({ "kind": "grouping" }));
    if let Some(members) = comp_map.get_mut("members").and_then(Value::as_array_mut) {
        for edge in members {
            if let Some(edge_map) = edge.as_object_mut() {
                edge_map.insert("provenance".into(), Value::String("grouping".into()));
            }
        }
    }
    Ok(out)
}

pub fn instantiate<F>(
    doc: &Value,
    definition_ref: &Value,
    mut id_factory: F,
    placement: Option<&Value>,
) -> Result<(Value, String), OpError>
where
    F: FnMut(&str) -> String,
{
    let mut out = doc.clone();
    let mut make_id = |kind: &str| id_factory(kind);
    let (new_id, _) = instantiate_def(&mut out, definition_ref, &mut make_id)?;
    if let Some(placement) = placement {
        let root = object_mut(&mut out)?;
        let placements = root
            .entry("placements")
            .or_insert_with(|| Value::Object(Map::new()));
        let placements_map = object_mut(placements)?;
        placements_map.insert(new_id.clone(), placement.clone());
    }
    Ok((out, new_id))
}

fn instantiate_def(
    doc: &mut Value,
    reference: &Value,
    make_id: &mut dyn FnMut(&str) -> String,
) -> Result<(String, Value), OpError> {
    let definition = find_composite_definition(doc, reference)?;
    let comp_id = make_id("composite");
    let mut members: Vec<Value> = Vec::new();
    let mut member_map = Map::new();
    let mut node_entity: BTreeMap<String, Value> = BTreeMap::new();

    for node in field(&definition, "nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let node_id = str_field(node, "id").unwrap_or("").to_owned();
        let entity = if let Some(bp_ref) = field(node, "blueprint") {
            let bp = find_blueprint(doc, bp_ref)?;
            let bid = make_id("blockie");
            let initial = field(field(&bp, "state").unwrap_or(&Value::Null), "initial")
                .cloned()
                .unwrap_or(Value::Null);
            let config = if let Some(config) = field(node, "config") {
                config.clone()
            } else {
                field(field(&bp, "config").unwrap_or(&Value::Null), "defaults")
                    .cloned()
                    .unwrap_or(Value::Null)
            };
            let root = object_mut(doc)?;
            let blockies = root
                .entry("blockies")
                .or_insert_with(|| Value::Object(Map::new()));
            let blockies_map = object_mut(blockies)?;
            blockies_map.insert(
                bid.clone(),
                json!({
                    "id": bid,
                    "blueprint": bp_ref.clone(),
                    "config": config,
                    "state": initial,
                }),
            );
            json!({ "blockie": bid })
        } else {
            let nested_ref = field(node, "composite").cloned().unwrap_or(Value::Null);
            let (nested_id, _) = instantiate_def(doc, &nested_ref, make_id)?;
            json!({ "composite": nested_id })
        };
        node_entity.insert(node_id.clone(), entity.clone());
        member_map.insert(node_id.clone(), entity.clone());
        members.push(json!({
            "entity": entity,
            "role": field(node, "role").cloned().unwrap_or(Value::Null),
            "provenance": { "template": node_id },
        }));
    }

    let mut aliases: Vec<Value> = Vec::new();
    for alias in field(&definition, "aliases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut new_refs: Vec<Value> = Vec::new();
        for reference in field(alias, "refs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if field(reference, "fold").is_some() {
                new_refs.push(
                    json!({ "fold": field(reference, "fold").cloned().unwrap_or(Value::Null) }),
                );
            } else if let (Some(node_id), Some(alias_id)) =
                (str_field(reference, "node"), str_field(reference, "alias"))
            {
                let Some(entity) = node_entity.get(node_id) else {
                    return fail("template alias alias-ref does not name a Composite node");
                };
                let Some(nested_id) = str_field(entity, "composite") else {
                    return fail("template alias alias-ref does not name a Composite node");
                };
                new_refs.push(json!({ "composite": nested_id, "alias": alias_id }));
            } else if let (Some(node_id), Some(port)) =
                (str_field(reference, "node"), str_field(reference, "port"))
            {
                let Some(entity) = node_entity.get(node_id) else {
                    return fail("template alias port-ref does not name a Blockie node");
                };
                let Some(bid) = str_field(entity, "blockie") else {
                    return fail("template alias port-ref does not name a Blockie node");
                };
                new_refs.push(json!({ "blockie": bid, "port": port }));
            } else {
                return fail(format!("unknown template alias binding {reference}"));
            }
        }
        aliases.push(json!({
            "id": field(alias, "id").cloned().unwrap_or(Value::Null),
            "direction": field(alias, "direction").cloned().unwrap_or(Value::Null),
            "kind": field(alias, "kind").cloned().unwrap_or(Value::Null),
            "type": field(alias, "type").cloned().unwrap_or(Value::Null),
            "refs": new_refs,
        }));
    }

    let mut folds: Vec<Value> = Vec::new();
    for fold in field(&definition, "folds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let select = field(fold, "select").unwrap_or(&Value::Null);
        let new_select = if str_field(select, "kind") == Some("all") {
            json!({ "kind": "all" })
        } else {
            let mut selected: Vec<Value> = Vec::new();
            for node_id in field(select, "nodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(node_id) = node_id.as_str() else {
                    return fail("template fold node id must be a string");
                };
                let Some(entity) = node_entity.get(node_id) else {
                    return fail(format!("template fold selects unknown node {node_id}"));
                };
                selected.push(entity.clone());
            }
            json!({ "kind": "members", "members": selected })
        };
        let mut new_fold = Map::new();
        new_fold.insert(
            "id".into(),
            field(fold, "id").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert(
            "op".into(),
            field(fold, "op").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert("select".into(), new_select);
        new_fold.insert(
            "port".into(),
            field(fold, "port").cloned().unwrap_or(Value::Null),
        );
        new_fold.insert(
            "resultType".into(),
            field(fold, "resultType").cloned().unwrap_or(Value::Null),
        );
        if let Some(empty) = field(fold, "emptyValue") {
            new_fold.insert("emptyValue".into(), empty.clone());
        }
        folds.push(Value::Object(new_fold));
    }

    let mut composite = Map::new();
    composite.insert("id".into(), Value::String(comp_id.clone()));
    composite.insert(
        "origin".into(),
        json!({
            "kind": "template",
            "definition": defref(&definition),
            "memberMap": Value::Object(member_map),
        }),
    );
    composite.insert("designationEpoch".into(), json!(0));
    composite.insert("members".into(), Value::Array(members));
    composite.insert("aliases".into(), Value::Array(aliases));
    composite.insert("folds".into(), Value::Array(folds));
    if let Some(pres) = field(&definition, "presentation").filter(|value| value.is_object()) {
        let mut new_pres = Map::new();
        new_pres.insert(
            "label".into(),
            field(pres, "label").cloned().unwrap_or(Value::Null),
        );
        if let Some(renderer) = field(pres, "renderer") {
            new_pres.insert("renderer".into(), renderer.clone());
        }
        if let Some(body) = field(pres, "body") {
            let Some(body_id) = body.as_str() else {
                return fail("template presentation body is not a node");
            };
            let Some(entity) = node_entity.get(body_id) else {
                return fail("template presentation body is not a node");
            };
            new_pres.insert("body".into(), entity.clone());
        }
        composite.insert("presentation".into(), Value::Object(new_pres));
    }
    let composite_value = Value::Object(composite);
    let root = object_mut(doc)?;
    let composites = root
        .entry("composites")
        .or_insert_with(|| Value::Object(Map::new()));
    let composites_map = object_mut(composites)?;
    composites_map.insert(comp_id.clone(), composite_value.clone());
    Ok((comp_id, composite_value))
}

/// Collect references from a JSON value (used for diagnostics in tests).
pub fn entity_refs(value: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    fn walk(value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if map.len() == 1 {
                    if let Some(bid) = map.get("blockie").and_then(Value::as_str) {
                        out.insert(format!("blockie:{bid}"));
                    }
                    if let Some(cid) = map.get("composite").and_then(Value::as_str) {
                        out.insert(format!("composite:{cid}"));
                    }
                }
                for item in map.values() {
                    walk(item, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            _ => {}
        }
    }
    walk(value, &mut out);
    out
}
