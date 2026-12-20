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

type StepCallback = Box<dyn Fn(&Value) -> Result<Value, String>>;
type ComputeCallback = Box<dyn Fn(&Value, &Value, &Value) -> Result<Value, String>>;
type ReducerCallback = Box<dyn Fn(&Value, &Value, &Value) -> Result<(Value, Vec<Value>), String>>;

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
pub struct CoreWorld {
    runtime: Runtime,
}

impl CoreWorld {
    fn from_document(document: Value, generation: u32) -> Self {
        let mut runtime = Runtime::new(&document, Behaviors::new(), Vec::<String>::new());
        runtime.set_generation(u64::from(generation));
        Self { runtime }
    }

    pub fn load(document_json: &str) -> Result<Self, String> {
        let document = parse_core(document_json, "world")?;
        check_document_core(&document)?;
        Ok(Self::from_document(document, 0))
    }

    pub fn restore(document_json: &str, generation: u32) -> Result<Self, String> {
        let document = parse_core(document_json, "world")?;
        check_document_core(&document)?;
        Ok(Self::from_document(document, generation))
    }

    pub fn generation(&self) -> u32 {
        u32::try_from(self.runtime.generation()).unwrap_or(u32::MAX)
    }

    pub fn snapshot(&self) -> String {
        serde_json::to_string(self.runtime.document()).unwrap_or_else(|_| "null".into())
    }

    pub fn document(&self) -> &Value {
        self.runtime.document()
    }

    pub fn validate_json(&self) -> Result<String, String> {
        let diagnostics = world_errors(self.runtime.document(), None);
        serde_json::to_string(&diagnostics).map_err(|error| error.to_string())
    }

    pub fn schema_errors_json(&self) -> Result<String, String> {
        serde_json::to_string(&schema_errors(self.runtime.document()))
            .map_err(|error| error.to_string())
    }

    fn replace_document(&mut self, document: Value) -> Result<(), String> {
        check_document_core(&document)?;
        let next_generation = self.runtime.generation() + 1;
        self.runtime.replace_document(document);
        self.runtime.set_generation(next_generation);
        Ok(())
    }

    pub fn save_as(&mut self, composite_id: &str, definition_id: &str) -> Result<(), String> {
        let updated = blockies_ops::save_as(
            self.runtime.document(),
            composite_id,
            definition_id,
            "1.0.0",
        )
        .map_err(|error| error.to_string())?;
        self.replace_document(updated)
    }

    pub fn fork(&mut self, composite_id: &str) -> Result<(), String> {
        let updated = blockies_ops::fork(self.runtime.document(), composite_id)
            .map_err(|error| error.to_string())?;
        self.replace_document(updated)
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
        let existing = self.runtime.document().clone();
        let (updated, id) = blockies_ops::instantiate(
            self.runtime.document(),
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
        self.replace_document(updated)?;
        Ok(id)
    }

    pub fn grant_effect(&mut self, name: &str) {
        self.runtime.grant_effect(name);
    }

    pub fn submit_event(
        &mut self,
        event_json: &str,
        roles_json: &str,
        owner: bool,
    ) -> Result<String, String> {
        let event = parse_core(event_json, "event")?;
        let roles = parse_roles(roles_json)?;
        let outcome = self.runtime.submit_event_ex(&event, &roles, owner, false);
        serde_json::to_string(&outcome).map_err(|error| error.to_string())
    }

    pub fn submit_internal_event(&mut self, event_json: &str) -> Result<String, String> {
        let event = parse_core(event_json, "event")?;
        let outcome = self.runtime.submit_internal_event(&event);
        serde_json::to_string(&outcome).map_err(|error| error.to_string())
    }

    pub fn next_transaction(&mut self) -> Result<Option<String>, String> {
        match self.runtime.next_transaction() {
            None => Ok(None),
            Some(outcome) => serde_json::to_string(&outcome)
                .map(Some)
                .map_err(|error| error.to_string()),
        }
    }

    pub fn take_outbox(&mut self) -> Result<String, String> {
        serde_json::to_string(&self.runtime.take_outbox()).map_err(|error| error.to_string())
    }

    pub fn deliver_effect_completion_json(
        &mut self,
        request_json: &str,
        status: &str,
        value_json: &str,
        error: Option<&str>,
    ) -> Result<String, String> {
        if status != "ok" && status != "error" {
            return Err("effect completion status must be ok or error".into());
        }
        let request = parse_core(request_json, "effect request")?;
        let value = if value_json.trim().is_empty() {
            Value::Null
        } else {
            parse_core(value_json, "effect value")?
        };
        let outcome = self
            .runtime
            .deliver_effect_completion(&request, status, value, error);
        serde_json::to_string(&outcome).map_err(|error| error.to_string())
    }

    pub fn register_step_callback(&mut self, process_id: &str, callback: StepCallback) {
        self.runtime
            .behaviors_mut()
            .steps
            .insert(process_id.to_owned(), callback);
    }

    pub fn register_compute_callback(&mut self, blueprint_id: &str, callback: ComputeCallback) {
        self.runtime
            .behaviors_mut()
            .computes
            .insert(blueprint_id.to_owned(), callback);
    }

    pub fn register_reducer_callback(&mut self, blueprint_id: &str, callback: ReducerCallback) {
        self.runtime
            .behaviors_mut()
            .reducers
            .insert(blueprint_id.to_owned(), callback);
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

    pub fn restore(document_json: &str, generation: u32) -> Result<WorldHandle, JsValue> {
        CoreWorld::restore(document_json, generation)
            .map(|inner| WorldHandle { inner })
            .map_err(js_error)
    }

    pub fn submit_internal_event(&mut self, event_json: &str) -> Result<String, JsValue> {
        self.inner
            .submit_internal_event(event_json)
            .map_err(js_error)
    }

    pub fn next_transaction(&mut self) -> Result<Option<String>, JsValue> {
        self.inner.next_transaction().map_err(js_error)
    }

    pub fn take_outbox(&mut self) -> Result<String, JsValue> {
        self.inner.take_outbox().map_err(js_error)
    }

    pub fn grant_effect(&mut self, name: &str) {
        self.inner.grant_effect(name);
    }

    pub fn deliver_effect_completion(
        &mut self,
        request_json: &str,
        status: &str,
        value_json: &str,
        error: Option<String>,
    ) -> Result<String, JsValue> {
        self.inner
            .deliver_effect_completion_json(request_json, status, value_json, error.as_deref())
            .map_err(js_error)
    }

    pub fn register_step(
        &mut self,
        process_id: &str,
        callback: js_sys::Function,
    ) -> Result<(), JsValue> {
        let function = callback;
        self.inner.register_step_callback(
            process_id,
            Box::new(move |snapshot| {
                let arg = string_handle(snapshot)?;
                let result = function
                    .call1(&JsValue::NULL, &arg)
                    .map_err(|error| format!("step adapter threw: {error:?}"))?;
                let text = result
                    .as_string()
                    .ok_or_else(|| "step adapter must return a JSON string".to_owned())?;
                let outcome: Value = serde_json::from_str(&text)
                    .map_err(|error| format!("step adapter JSON: {error}"))?;
                match outcome.get("status").and_then(Value::as_str) {
                    Some("ok") => Ok(outcome.get("result").cloned().unwrap_or(Value::Null)),
                    Some(status) => Err(format!(
                        "step adapter {status}: {}",
                        outcome.get("error").and_then(Value::as_str).unwrap_or("")
                    )),
                    None => Err("step adapter returned an invalid outcome".to_owned()),
                }
            }),
        );
        Ok(())
    }

    pub fn register_compute(
        &mut self,
        blueprint_id: &str,
        callback: js_sys::Function,
    ) -> Result<(), JsValue> {
        let function = callback;
        self.inner.register_compute_callback(
            blueprint_id,
            Box::new(move |state, config, inputs| {
                let state_arg = string_handle(state)?;
                let config_arg = string_handle(config)?;
                let inputs_arg = string_handle(inputs)?;
                let result = function
                    .call3(&JsValue::NULL, &state_arg, &config_arg, &inputs_arg)
                    .map_err(|error| format!("compute adapter threw: {error:?}"))?;
                let text = result
                    .as_string()
                    .ok_or_else(|| "compute adapter must return a JSON string".to_owned())?;
                serde_json::from_str(&text)
                    .map_err(|error| format!("compute adapter JSON: {error}"))
            }),
        );
        Ok(())
    }

    pub fn register_reducer(
        &mut self,
        blueprint_id: &str,
        callback: js_sys::Function,
    ) -> Result<(), JsValue> {
        let function = callback;
        self.inner.register_reducer_callback(
            blueprint_id,
            Box::new(move |state, config, event| {
                let state_arg = string_handle(state)?;
                let config_arg = string_handle(config)?;
                let event_arg = string_handle(event)?;
                let result = function
                    .call3(&JsValue::NULL, &state_arg, &config_arg, &event_arg)
                    .map_err(|error| format!("reducer adapter threw: {error:?}"))?;
                let text = result
                    .as_string()
                    .ok_or_else(|| "reducer adapter must return a JSON string".to_owned())?;
                let parsed: Value = serde_json::from_str(&text)
                    .map_err(|error| format!("reducer adapter JSON: {error}"))?;
                let Some(items) = parsed.as_array() else {
                    return Err("reducer adapter must return [state, emissions]".to_owned());
                };
                if items.len() != 2 {
                    return Err("reducer adapter must return [state, emissions]".to_owned());
                }
                let emissions = items[1].as_array().cloned().unwrap_or_default();
                Ok((items[0].clone(), emissions))
            }),
        );
        Ok(())
    }
}

fn string_handle(value: &Value) -> Result<JsValue, String> {
    serde_json::to_string(value)
        .map(|text| JsValue::from_str(&text))
        .map_err(|error| error.to_string())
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
