use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use blockies_validate::{authorize_command, validate_world};
use serde_json::{json, Value};

fn docs_dir() -> PathBuf {
    if let Ok(value) = std::env::var("BLOCKIES_DOCS") {
        return PathBuf::from(value);
    }
    for candidate in [
        "docs",
        "../docs",
        "../../docs",
        "../../../docs",
        "../../../../docs",
    ] {
        let path = PathBuf::from(candidate);
        if path.join("schema/examples/trace-a.json").exists() {
            return path;
        }
    }
    panic!("cannot locate Blockies docs directory");
}

fn read_json(relative: &str) -> Value {
    let path = docs_dir().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("valid JSON")
}

fn path_index(segment: &Value) -> Option<usize> {
    segment.as_u64().map(|n| n as usize)
}

fn apply_operation(document: &mut Value, operation: &Value) {
    let path = operation
        .get("path")
        .and_then(Value::as_array)
        .expect("operation path");
    let kind = operation
        .get("op")
        .and_then(Value::as_str)
        .expect("operation op");
    let mut current = document;
    for segment in &path[..path.len() - 1] {
        current = match segment {
            Value::String(key) => current
                .as_object_mut()
                .unwrap_or_else(|| panic!("path missing: {path:?}"))
                .get_mut(key)
                .unwrap_or_else(|| panic!("path missing: {path:?}")),
            Value::Number(_) => {
                let index = path_index(segment).expect("index");
                current
                    .as_array_mut()
                    .unwrap_or_else(|| panic!("path missing: {path:?}"))
                    .get_mut(index)
                    .unwrap_or_else(|| panic!("path missing: {path:?}"))
            }
            _ => panic!("invalid path segment"),
        };
    }
    let last = path.last().expect("path non-empty");
    match kind {
        "set" => {
            let value = operation.get("value").cloned().unwrap_or(Value::Null);
            match last {
                Value::String(key) => {
                    current
                        .as_object_mut()
                        .unwrap_or_else(|| panic!("set path not object: {path:?}"))
                        .insert(key.clone(), value);
                }
                Value::Number(_) => {
                    let index = path_index(last).expect("index");
                    current
                        .as_array_mut()
                        .unwrap_or_else(|| panic!("set path not array: {path:?}"))[index] = value;
                }
                _ => panic!("invalid path segment"),
            }
        }
        "remove" => match last {
            Value::String(key) => {
                current
                    .as_object_mut()
                    .unwrap_or_else(|| panic!("remove path not object: {path:?}"))
                    .remove(key);
            }
            Value::Number(_) => {
                let index = path_index(last).expect("index");
                current
                    .as_array_mut()
                    .unwrap_or_else(|| panic!("remove path not array: {path:?}"))
                    .remove(index);
            }
            _ => panic!("invalid path segment"),
        },
        "append" => {
            let value = operation.get("value").cloned().unwrap_or(Value::Null);
            match last {
                Value::String(key) => {
                    current
                        .as_object_mut()
                        .unwrap_or_else(|| panic!("append path not object: {path:?}"))
                        .get_mut(key)
                        .unwrap_or_else(|| panic!("append path missing: {path:?}"))
                        .as_array_mut()
                        .unwrap_or_else(|| panic!("append target not array: {path:?}"))
                        .push(value);
                }
                _ => panic!("invalid append path segment"),
            }
        }
        other => panic!("unknown operation {other}"),
    }
}

fn load_fixture(base: &str, operations: &[Value]) -> Value {
    let mut document = read_json(&format!("schema/{base}"));
    for operation in operations {
        apply_operation(&mut document, operation);
    }
    document
}

fn operations_of(vector: &Value) -> &[Value] {
    vector
        .get("operations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

#[test]
fn positive_examples_pass_validator() {
    let examples_dir = docs_dir().join("schema/examples");
    let mut names: Vec<String> = fs::read_dir(&examples_dir)
        .expect("examples dir")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .collect();
    names.sort();
    assert!(names.len() >= 3);
    for name in names {
        let document = read_json(&format!("schema/examples/{name}"));
        let diagnostics = validate_world(&document, None);
        assert!(
            diagnostics.is_empty(),
            "{name}: positive example rejected: {}",
            diagnostics
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
}

#[test]
fn validator_document_vectors_reject_mutations() {
    let manifest = read_json("schema/fixtures/validator-mutations.json");
    let vectors = manifest
        .get("document_vectors")
        .and_then(Value::as_array)
        .expect("document_vectors");
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();
    for vector in vectors {
        let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
        let base = vector.get("base").and_then(Value::as_str).expect("base");
        let document = load_fixture(base, operations_of(vector));
        let diagnostics = validate_world(&document, None);
        if diagnostics.is_empty() {
            failures.push(format!("{id}: invalid mutation was accepted"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn validator_command_vectors_require_authority() {
    let manifest = read_json("schema/fixtures/validator-mutations.json");
    let vectors = manifest
        .get("command_vectors")
        .and_then(Value::as_array)
        .expect("command_vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
        let base = vector.get("base").and_then(Value::as_str).expect("base");
        let document = load_fixture(base, operations_of(vector));
        let base_diags = validate_world(&document, None);
        assert!(
            base_diags.is_empty(),
            "{id}: premise document is invalid: {}",
            base_diags[0]
        );
        let roles: BTreeSet<String> = vector
            .get("roles")
            .and_then(Value::as_array)
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let command = vector.get("command").expect("command");
        let diagnostics = authorize_command(&document, command, &roles, false);
        assert!(
            !diagnostics.is_empty(),
            "{id}: command mutation was authorised"
        );
    }
}

#[test]
fn operation_authority_vector() {
    let mut doc = read_json("schema/examples/trace-a.json");
    doc["policy"] = json!({
        "roles": [{
            "id": "composer",
            "grants": [{ "verb": "mutate", "scope": { "entities": [{ "composite": "C" }] } }]
        }]
    });
    let roles: BTreeSet<String> = ["composer".to_owned()].into_iter().collect();
    let ok = authorize_command(
        &doc,
        &json!({"operation": "save_as", "args": {"composite": "C"}}),
        &roles,
        false,
    );
    assert!(ok.is_empty());
    let denied = authorize_command(
        &doc,
        &json!({"operation": "save_as", "args": {"composite": "C"}}),
        &BTreeSet::new(),
        false,
    );
    assert!(!denied.is_empty());
    let inst_ok = authorize_command(
        &doc,
        &json!({"operation": "instantiate", "args": {"definition": {}}}),
        &roles,
        false,
    );
    assert!(!inst_ok.is_empty());
}
