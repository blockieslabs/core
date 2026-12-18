//! Schema-shape pass for the Blockies World document.
//!
//! Embeds `docs/schema/blockies-0.schema.json` at build time and evaluates the JSON Schema
//! 2020-12 subset that schema uses (type/ref/combinators/if-then-else/contains/array/object/string
//! keywords). This keeps A1 deterministic and WASM-friendly without runtime file I/O.

use std::sync::OnceLock;

use serde::Serialize;
use serde_json::Value;

const SCHEMA_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/blockies-0.schema.json"));

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaError {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

fn schema_root() -> &'static Value {
    static ROOT: OnceLock<Value> = OnceLock::new();
    ROOT.get_or_init(|| serde_json::from_str(SCHEMA_JSON).expect("embedded schema is valid JSON"))
}

fn resolve_pointer<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    if reference == "#" {
        return Some(root);
    }
    let pointer = reference.strip_prefix("#/")?;
    let mut current = root;
    for raw in pointer.split('/') {
        let part = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map.get(&part)?,
            Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn type_matches(instance: &Value, name: &str) -> bool {
    match name {
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "string" => instance.is_string(),
        "boolean" => instance.is_boolean(),
        "null" => instance.is_null(),
        "number" => instance.is_number(),
        "integer" => match instance {
            Value::Number(number) => {
                number.is_i64()
                    || number.is_u64()
                    || number.as_f64().is_some_and(|value| value.fract() == 0.0)
            }
            _ => false,
        },
        _ => false,
    }
}

fn as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number
            .as_f64()
            .or_else(|| number.as_i64().map(|n| n as f64))
            .or_else(|| number.as_u64().map(|n| n as f64)),
        _ => None,
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                return xi == yi;
            }
            match (as_f64(a), as_f64(b)) {
                (Some(xf), Some(yf)) => xf == yf,
                _ => false,
            }
        }
        _ => a == b,
    }
}

fn push_error(errors: &mut Vec<SchemaError>, path: &str, message: impl Into<String>) {
    errors.push(SchemaError {
        path: path.to_owned(),
        message: message.into(),
    });
}

fn is_valid(root: &Value, schema: &Value, instance: &Value, path: &str) -> bool {
    let mut errors = Vec::new();
    validate_node(root, schema, instance, path, &mut errors);
    errors.is_empty()
}

fn validate_node(
    root: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
    errors: &mut Vec<SchemaError>,
) {
    let Some(schema_obj) = schema.as_object() else {
        return;
    };

    if let Some(reference) = schema_obj.get("$ref").and_then(Value::as_str) {
        match resolve_pointer(root, reference) {
            Some(target) => validate_node(root, target, instance, path, errors),
            None => push_error(errors, path, format!("unresolved $ref {reference}")),
        }
    }

    if let Some(type_schema) = schema_obj.get("type") {
        let names: Vec<&str> = match type_schema {
            Value::String(name) => vec![name.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !names.is_empty() && !names.iter().any(|name| type_matches(instance, name)) {
            push_error(errors, path, format!("expected type {}", names.join(" | ")));
            return;
        }
    }

    if let Some(constant) = schema_obj.get("const") {
        if !values_equal(instance, constant) {
            push_error(errors, path, "value does not match const");
        }
    }
    if let Some(options) = schema_obj.get("enum").and_then(Value::as_array) {
        if !options.iter().any(|option| values_equal(instance, option)) {
            push_error(errors, path, "value is not in enum");
        }
    }

    if let Some(text) = instance.as_str() {
        let length = text.chars().count() as u64;
        if let Some(min) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if length < min {
                push_error(errors, path, format!("string shorter than minLength {min}"));
            }
        }
        if let Some(max) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if length > max {
                push_error(errors, path, format!("string longer than maxLength {max}"));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            match regex_lite::Regex::new(pattern) {
                Ok(regex) => {
                    if !regex.is_match(text) {
                        push_error(
                            errors,
                            path,
                            format!("string does not match pattern {pattern}"),
                        );
                    }
                }
                Err(message) => {
                    push_error(errors, path, format!("invalid schema pattern: {message}"))
                }
            }
        }
    }

    if instance.is_number() {
        if let Some(value) = as_f64(instance) {
            if let Some(min) = schema_obj.get("minimum").and_then(as_f64) {
                if value < min {
                    push_error(errors, path, format!("number below minimum {min}"));
                }
            }
            if let Some(min) = schema_obj.get("exclusiveMinimum").and_then(as_f64) {
                if value <= min {
                    push_error(
                        errors,
                        path,
                        format!("number not above exclusiveMinimum {min}"),
                    );
                }
            }
        }
    }

    if let Some(object) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(key) {
                    push_error(errors, path, format!("missing required property {key:?}"));
                }
            }
        }
        let properties = schema_obj.get("properties").and_then(Value::as_object);
        if let Some(properties) = properties {
            for (key, subschema) in properties {
                if let Some(value) = object.get(key) {
                    validate_node(root, subschema, value, &format!("{path}/{key}"), errors);
                }
            }
        }
        if let Some(additional) = schema_obj.get("additionalProperties") {
            match additional {
                Value::Bool(false) => {
                    if let Some(properties) = properties {
                        for key in object.keys() {
                            if !properties.contains_key(key) {
                                push_error(
                                    errors,
                                    path,
                                    format!("additional property {key:?} is not allowed"),
                                );
                            }
                        }
                    }
                }
                Value::Bool(true) => {}
                subschema => {
                    for (key, value) in object {
                        if properties.is_some_and(|properties| properties.contains_key(key)) {
                            continue;
                        }
                        validate_node(root, subschema, value, &format!("{path}/{key}"), errors);
                    }
                }
            }
        }
    }

    if let Some(array) = instance.as_array() {
        if let Some(min) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (array.len() as u64) < min {
                push_error(errors, path, format!("array shorter than minItems {min}"));
            }
        }
        if let Some(max) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (array.len() as u64) > max {
                push_error(errors, path, format!("array longer than maxItems {max}"));
            }
        }
        if schema_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            'outer: for i in 0..array.len() {
                for j in (i + 1)..array.len() {
                    if values_equal(&array[i], &array[j]) {
                        push_error(errors, path, "array items must be unique");
                        break 'outer;
                    }
                }
            }
        }
        if let Some(items_schema) = schema_obj.get("items") {
            for (i, item) in array.iter().enumerate() {
                validate_node(root, items_schema, item, &format!("{path}/{i}"), errors);
            }
        }
        if let Some(contains) = schema_obj.get("contains") {
            let matching = array
                .iter()
                .enumerate()
                .filter(|(i, item)| is_valid(root, contains, item, &format!("{path}/{i}")))
                .count() as u64;
            let min = schema_obj
                .get("minContains")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            if matching < min {
                push_error(
                    errors,
                    path,
                    format!("array has {matching} matching items, requires at least {min}"),
                );
            }
            if let Some(max) = schema_obj.get("maxContains").and_then(Value::as_u64) {
                if matching > max {
                    push_error(
                        errors,
                        path,
                        format!("array has {matching} matching items, allows at most {max}"),
                    );
                }
            }
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for subschema in all_of {
            validate_node(root, subschema, instance, path, errors);
        }
    }
    if let Some(any_of) = schema_obj.get("anyOf").and_then(Value::as_array) {
        if !any_of
            .iter()
            .any(|subschema| is_valid(root, subschema, instance, path))
        {
            push_error(errors, path, "value matches no anyOf branch");
        }
    }
    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let matches = one_of
            .iter()
            .filter(|subschema| is_valid(root, subschema, instance, path))
            .count();
        if matches != 1 {
            push_error(
                errors,
                path,
                format!("value matches {matches} oneOf branches, expected 1"),
            );
        }
    }
    if let Some(not_schema) = schema_obj.get("not") {
        if is_valid(root, not_schema, instance, path) {
            push_error(errors, path, "value matches forbidden not schema");
        }
    }
    if let Some(if_schema) = schema_obj.get("if") {
        if is_valid(root, if_schema, instance, path) {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_node(root, then_schema, instance, path, errors);
            }
        } else if let Some(else_schema) = schema_obj.get("else") {
            validate_node(root, else_schema, instance, path, errors);
        }
    }
}

/// Validate a parsed World document against the canonical Blockies JSON Schema subset.
pub fn validate_schema(document: &Value) -> Vec<SchemaError> {
    let root = schema_root();
    let mut errors = Vec::new();
    validate_node(root, root, document, "", &mut errors);
    errors
}
