use std::fs;
use std::path::PathBuf;

use blockies_schema::validate_schema;
use serde_json::Value;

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
        if path.join("schema/blockies-0.schema.json").exists() {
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
                .and_then(|map| map.get_mut(key))
                .unwrap_or_else(|| panic!("path missing: {path:?}")),
            Value::Number(_) => {
                let index = segment.as_u64().expect("index") as usize;
                current
                    .as_array_mut()
                    .and_then(|items| items.get_mut(index))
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
                        .expect("set object")
                        .insert(key.clone(), value);
                }
                Value::Number(_) => {
                    let index = last.as_u64().expect("index") as usize;
                    current.as_array_mut().expect("set array")[index] = value;
                }
                _ => panic!("invalid path segment"),
            }
        }
        "remove" => match last {
            Value::String(key) => {
                current.as_object_mut().expect("remove object").remove(key);
            }
            Value::Number(_) => {
                let index = last.as_u64().expect("index") as usize;
                current.as_array_mut().expect("remove array").remove(index);
            }
            _ => panic!("invalid path segment"),
        },
        "append" => {
            let value = operation.get("value").cloned().unwrap_or(Value::Null);
            match last {
                Value::String(key) => {
                    current
                        .as_object_mut()
                        .and_then(|map| map.get_mut(key))
                        .and_then(Value::as_array_mut)
                        .unwrap_or_else(|| panic!("append array missing: {path:?}"))
                        .push(value);
                }
                _ => panic!("invalid append path segment"),
            }
        }
        other => panic!("unknown operation {other}"),
    }
}

#[test]
fn positive_examples_pass_schema() {
    let mut names: Vec<String> = fs::read_dir(docs_dir().join("schema/examples"))
        .expect("examples dir")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .collect();
    names.sort();
    assert!(names.len() >= 3);
    for name in names {
        let document = read_json(&format!("schema/examples/{name}"));
        let errors = validate_schema(&document);
        assert!(
            errors.is_empty(),
            "{name}: schema rejected positive example: {}",
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
}

#[test]
fn schema_mutation_vectors_are_rejected() {
    let manifest = read_json("schema/fixtures/schema-mutations.json");
    let base = manifest.get("base").and_then(Value::as_str).expect("base");
    let base_document = read_json(&format!("schema/{base}"));
    let vectors = manifest
        .get("vectors")
        .and_then(Value::as_array)
        .expect("vectors");
    assert_eq!(vectors.len(), 15);
    let mut failures = Vec::new();
    for vector in vectors {
        let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
        let mut document = base_document.clone();
        for operation in vector
            .get("operations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            apply_operation(&mut document, operation);
        }
        if validate_schema(&document).is_empty() {
            failures.push(format!("{id}: mutation was accepted by the schema"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
