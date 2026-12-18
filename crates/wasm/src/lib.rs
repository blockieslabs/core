//! Handle-based WebAssembly boundary for the Blockies A1 core.
//!
//! The World stays in memory behind `CoreWorld` / `WorldHandle`; JS passes and receives JSON
//! strings for envelopes, snapshots, diagnostics and traces. All parsing is strict.

use std::collections::BTreeSet;

use blockies_benc::{
    canonical_text, definition_digest as compute_definition_digest, parse_json_strict,
};
use blockies_bts::BtsType;
use blockies_engine::{Behaviors, Runtime};
use blockies_schema::validate_schema as schema_errors;
use blockies_validate::{
    authorize_command as validate_command, authorize_event as validate_event,
    validate_world as world_errors, Diagnostic,
};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

fn parse_core(text: &str, what: &str) -> Result<Value, String> {
    parse_json_strict(text).map_err(|error| format!("{what}: {error}"))
}

fn check_document_core(document: &Value) -> Result<(), String> {
    let schema = schema_errors(document);
    let world = world_errors(document, None);
    if schema.is_empty() && world.is_empty() {
        return Ok(());
    }
    let report = json!({"schema": schema, "validator": world});
    Err(serde_json::to_string(&report).unwrap_or_else(|_| "invalid document".into()))
}

fn parse_roles(roles_json: &str) -> Result<BTreeSet<String>, String> {
    let roles_value = parse_core(roles_json, "roles")?;
    let array = roles_value
        .as_array()
        .ok_or_else(|| "roles must be a JSON array of strings".to_owned())?;
    Ok(array
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect())
}

/// Core handle used natively and wrapped by the WASM boundary.
#[derive(Debug, Clone)]
pub struct CoreWorld {
    doc: Value,
    generation: u32,
}

impl CoreWorld {
    pub fn load(document_json: &str) -> Result<Self, String> {
        let document = parse_core(document_json, "world")?;
        check_document_core(&document)?;
        Ok(Self {
            doc: document,
            generation: 0,
        })
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn snapshot(&self) -> String {
        serde_json::to_string(&self.doc).unwrap_or_else(|_| "null".into())
    }

    pub fn document(&self) -> &Value {
        &self.doc
    }

    pub fn validate_json(&self) -> Result<String, String> {
        let diagnostics = world_errors(&self.doc, None);
        serde_json::to_string(&diagnostics).map_err(|error| error.to_string())
    }

    pub fn schema_errors_json(&self) -> Result<String, String> {
        serde_json::to_string(&schema_errors(&self.doc)).map_err(|error| error.to_string())
    }

    pub fn save_as(&mut self, composite_id: &str, definition_id: &str) -> Result<(), String> {
        let updated = blockies_ops::save_as(&self.doc, composite_id, definition_id, "1.0.0")
            .map_err(|error| error.to_string())?;
        check_document_core(&updated)?;
        self.doc = updated;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    pub fn fork(&mut self, composite_id: &str) -> Result<(), String> {
        let updated =
            blockies_ops::fork(&self.doc, composite_id).map_err(|error| error.to_string())?;
        check_document_core(&updated)?;
        self.doc = updated;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    pub fn instantiate(
        &mut self,
        definition_ref_json: &str,
        placement_json: Option<&str>,
    ) -> Result<String, String> {
        let reference = parse_core(definition_ref_json, "definition ref")?;
        let placement = match placement_json {
            Some(text) if !text.trim().is_empty() && text.trim() != "null" => {
                Some(parse_core(text, "placement")?)
            }
            _ => None,
        };
        let mut counter = 0usize;
        let existing = self.doc.clone();
        let (updated, id) = blockies_ops::instantiate(
            &self.doc,
            &reference,
            |kind| loop {
                counter += 1;
                let candidate = format!("inst_{kind}_{counter}");
                let collision = existing["blockies"].get(&candidate).is_some()
                    || existing["composites"].get(&candidate).is_some();
                if !collision {
                    break candidate;
                }
            },
            placement.as_ref(),
        )
        .map_err(|error| error.to_string())?;
        check_document_core(&updated)?;
        self.doc = updated;
        self.generation = self.generation.saturating_add(1);
        Ok(id)
    }

    pub fn submit_event(
        &mut self,
        event_json: &str,
        roles_json: &str,
        owner: bool,
    ) -> Result<String, String> {
        let event = parse_core(event_json, "event")?;
        let roles = parse_roles(roles_json)?;
        let mut runtime = Runtime::new(&self.doc, Behaviors::new(), Vec::<String>::new());
        let outcome = runtime.submit_event_ex(&event, &roles, owner, false);
        self.doc = runtime.read_committed();
        self.generation = u32::try_from(outcome.generation).unwrap_or(u32::MAX);
        serde_json::to_string(&outcome).map_err(|error| error.to_string())
    }
}

// ---------- pure core helpers for the JS free functions ----------

pub fn validate_schema_json(document_json: &str) -> Result<String, String> {
    let document = parse_core(document_json, "world")?;
    serde_json::to_string(&schema_errors(&document)).map_err(|error| error.to_string())
}

pub fn validate_world_json(document_json: &str) -> Result<String, String> {
    let document = parse_core(document_json, "world")?;
    serde_json::to_string(&world_errors(&document, None)).map_err(|error| error.to_string())
}

pub fn authorize_event_json(
    document_json: &str,
    event_json: &str,
    roles_json: &str,
    owner: bool,
) -> Result<String, String> {
    let document = parse_core(document_json, "world")?;
    let event = parse_core(event_json, "event")?;
    let roles = parse_roles(roles_json)?;
    let diagnostics: Vec<Diagnostic> = validate_event(&document, &event, &roles, owner);
    serde_json::to_string(&diagnostics).map_err(|error| error.to_string())
}

pub fn authorize_command_json(
    document_json: &str,
    command_json: &str,
    roles_json: &str,
    owner: bool,
) -> Result<String, String> {
    let document = parse_core(document_json, "world")?;
    let command = parse_core(command_json, "command")?;
    let roles = parse_roles(roles_json)?;
    let diagnostics: Vec<Diagnostic> = validate_command(&document, &command, &roles, owner);
    serde_json::to_string(&diagnostics).map_err(|error| error.to_string())
}

pub fn definition_digest_json(definition_json: &str) -> Result<String, String> {
    let definition = parse_core(definition_json, "definition")?;
    compute_definition_digest(&definition).map_err(|error| error.to_string())
}

pub fn canonical_value_json(type_json: &str, value_json: &str) -> Result<String, String> {
    let type_value = parse_core(type_json, "type")?;
    let ty = BtsType::from_value(type_value).map_err(|error| error.to_string())?;
    let value = parse_core(value_json, "value")?;
    canonical_text(&ty, &value).map_err(|error| error.to_string())
}

// ---------- wasm-bindgen boundary ----------

fn js_error(message: impl Into<String>) -> JsValue {
    JsValue::from_str(&message.into())
}

#[wasm_bindgen]
pub struct WorldHandle {
    inner: CoreWorld,
}

#[wasm_bindgen]
impl WorldHandle {
    pub fn load(document_json: &str) -> Result<WorldHandle, JsValue> {
        CoreWorld::load(document_json)
            .map(|inner| WorldHandle { inner })
            .map_err(js_error)
    }

    pub fn generation(&self) -> u32 {
        self.inner.generation()
    }

    pub fn snapshot(&self) -> String {
        self.inner.snapshot()
    }

    pub fn export(&self) -> String {
        self.inner.snapshot()
    }

    pub fn validate(&self) -> Result<String, JsValue> {
        self.inner.validate_json().map_err(js_error)
    }

    pub fn schema_errors(&self) -> Result<String, JsValue> {
        self.inner.schema_errors_json().map_err(js_error)
    }

    pub fn save_as(&mut self, composite_id: &str, definition_id: &str) -> Result<(), JsValue> {
        self.inner
            .save_as(composite_id, definition_id)
            .map_err(js_error)
    }

    pub fn fork(&mut self, composite_id: &str) -> Result<(), JsValue> {
        self.inner.fork(composite_id).map_err(js_error)
    }

    pub fn instantiate(
        &mut self,
        definition_ref_json: &str,
        placement_json: Option<String>,
    ) -> Result<String, JsValue> {
        self.inner
            .instantiate(definition_ref_json, placement_json.as_deref())
            .map_err(js_error)
    }

    pub fn submit_event(
        &mut self,
        event_json: &str,
        roles_json: &str,
        owner: bool,
    ) -> Result<String, JsValue> {
        self.inner
            .submit_event(event_json, roles_json, owner)
            .map_err(js_error)
    }
}

#[wasm_bindgen]
pub fn validate_schema(document_json: &str) -> Result<String, JsValue> {
    validate_schema_json(document_json).map_err(js_error)
}

#[wasm_bindgen]
pub fn validate_world(document_json: &str) -> Result<String, JsValue> {
    validate_world_json(document_json).map_err(js_error)
}

#[wasm_bindgen]
pub fn authorize_event(
    document_json: &str,
    event_json: &str,
    roles_json: &str,
    owner: bool,
) -> Result<String, JsValue> {
    authorize_event_json(document_json, event_json, roles_json, owner).map_err(js_error)
}

#[wasm_bindgen]
pub fn authorize_command(
    document_json: &str,
    command_json: &str,
    roles_json: &str,
    owner: bool,
) -> Result<String, JsValue> {
    authorize_command_json(document_json, command_json, roles_json, owner).map_err(js_error)
}

#[wasm_bindgen]
pub fn definition_digest(definition_json: &str) -> Result<String, JsValue> {
    definition_digest_json(definition_json).map_err(js_error)
}

#[wasm_bindgen]
pub fn canonical_value(type_json: &str, value_json: &str) -> Result<String, JsValue> {
    canonical_value_json(type_json, value_json).map_err(js_error)
}
