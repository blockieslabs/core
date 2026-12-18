//! Runs the A0 conformance vectors against the A1 Rust crates.

use std::fs;
use std::process::ExitCode;

use blockies_benc::{canonical_bytes, canonical_text, definition_digest, parse_json_strict};
use blockies_bts::BtsType;
use serde_json::Value;

fn main() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "../docs/schema/fixtures/benc-vectors.json".to_owned());
    match run(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("benc vector check failed: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let fixture: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid fixture JSON: {e}"))?;

    let normalise = fixture
        .get("normalise")
        .and_then(Value::as_array)
        .ok_or_else(|| "fixture.normalise must be an array".to_owned())?;
    let reject = fixture
        .get("reject")
        .and_then(Value::as_array)
        .ok_or_else(|| "fixture.reject must be an array".to_owned())?;
    let reject_types = fixture
        .get("rejectTypes")
        .and_then(Value::as_array)
        .ok_or_else(|| "fixture.rejectTypes must be an array".to_owned())?;
    let digests = fixture
        .get("digests")
        .and_then(Value::as_array)
        .ok_or_else(|| "fixture.digests must be an array".to_owned())?;

    let mut passed = 0usize;

    for vector in normalise {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "normalise vector missing id".to_owned())?;
        let ty_value = vector
            .get("type")
            .ok_or_else(|| format!("{id}: missing type"))?
            .clone();
        let ty = BtsType::from_value(ty_value).map_err(|e| format!("{id}: invalid type: {e}"))?;
        let input = vector
            .get("input")
            .ok_or_else(|| format!("{id}: missing input"))?;
        let expected = vector
            .get("bytes")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{id}: missing bytes"))?;
        let actual = canonical_text(&ty, input).map_err(|e| format!("{id}: {e}"))?;
        if actual != expected {
            return Err(format!("{id}: expected bytes {expected:?}, got {actual:?}"));
        }
        // N-3 idempotence.
        let reparsed = parse_json_strict(&actual).map_err(|e| format!("{id}: reparsing: {e}"))?;
        let again =
            canonical_text(&ty, &reparsed).map_err(|e| format!("{id}: idempotence: {e}"))?;
        if again != actual {
            return Err(format!("{id}: idempotence failed: {actual:?} -> {again:?}"));
        }
        passed += 1;
    }

    for vector in reject {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "reject vector missing id".to_owned())?;
        let ty_value = vector
            .get("type")
            .ok_or_else(|| format!("{id}: missing type"))?
            .clone();
        let ty = BtsType::from_value(ty_value).map_err(|e| format!("{id}: invalid type: {e}"))?;
        if let Some(raw) = vector.get("raw").and_then(Value::as_str) {
            match parse_json_strict(raw) {
                Err(_) => {
                    passed += 1;
                    continue;
                }
                Ok(value) => {
                    if canonical_bytes(&ty, &value).is_ok() {
                        return Err(format!("{id}: rejection vector was accepted"));
                    }
                }
            }
        } else {
            let input = vector
                .get("input")
                .ok_or_else(|| format!("{id}: missing input/raw"))?;
            if canonical_bytes(&ty, input).is_ok() {
                return Err(format!("{id}: rejection vector was accepted"));
            }
        }
        passed += 1;
    }

    for vector in reject_types {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "rejectTypes vector missing id".to_owned())?;
        let ty_value = vector
            .get("type")
            .ok_or_else(|| format!("{id}: missing type"))?
            .clone();
        if BtsType::from_value(ty_value).is_ok() {
            return Err(format!("{id}: invalid type expression was accepted"));
        }
        passed += 1;
    }

    for vector in digests {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "digest vector missing id".to_owned())?;
        let expected = vector
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{id}: missing digest"))?;
        let definitions = vector
            .get("definitions")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{id}: missing definitions"))?;
        for definition in definitions {
            let actual = definition_digest(definition).map_err(|e| format!("{id}: {e}"))?;
            if actual != expected {
                return Err(format!(
                    "{id}: expected digest {expected:?}, got {actual:?}"
                ));
            }
        }
        passed += 1;
    }

    println!(
        "benc vector check passed: {} normalise, {} reject, {} rejectTypes, {} digests ({} checks)",
        normalise.len(),
        reject.len(),
        reject_types.len(),
        digests.len(),
        passed
    );
    Ok(())
}
