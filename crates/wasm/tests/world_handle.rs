use std::fs;
use std::path::PathBuf;

use blockies_wasm::{
    canonical_value_json, definition_digest_json, validate_schema_json, validate_world_json,
    CoreWorld,
};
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

fn read_text(relative: &str) -> String {
    fs::read_to_string(docs_dir().join(relative)).expect("fixture file")
}

#[test]
fn loads_and_round_trips_positive_examples() {
    let examples_dir = docs_dir().join("schema/examples");
    let mut names: Vec<String> = fs::read_dir(examples_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .collect();
    names.sort();
    assert!(names.len() >= 3);
    for name in names {
        let text = read_text(&format!("schema/examples/{name}"));
        let world = CoreWorld::load(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
        let exported = world.snapshot();
        let round_trip: Value = serde_json::from_str(&exported).unwrap();
        let original: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(round_trip, original);
        let second = CoreWorld::load(&exported).unwrap();
        assert_eq!(second.snapshot(), exported);
    }
}

#[test]
fn rejects_invalid_json_duplicate_keys_and_schema_mutations() {
    assert!(CoreWorld::load(r#"{"a":1,"a":2}"#).is_err());
    let trace = read_text("schema/examples/trace-a.json");
    let mut document: Value = serde_json::from_str(&trace).unwrap();
    document["blockies"]["pixelA"]["placement"] =
        serde_json::json!({"transform": {"translate": [0, 0], "scale": 1}});
    assert!(CoreWorld::load(&serde_json::to_string(&document).unwrap()).is_err());
    assert!(CoreWorld::load("not json").is_err());
}

#[test]
fn handle_operations_and_free_functions_work() {
    let trace = read_text("schema/examples/trace-a.json");
    let mut world = CoreWorld::load(&trace).unwrap();
    assert_eq!(world.validate_json().unwrap(), "[]");
    assert_eq!(world.schema_errors_json().unwrap(), "[]");
    world.save_as("C", "org.example.saved.gauge").unwrap();
    assert_eq!(world.generation(), 1);
    let saved = world.snapshot();
    assert!(saved.contains("org.example.saved.gauge"));
    let errors: Value = serde_json::from_str(&validate_schema_json(&saved).unwrap()).unwrap();
    assert_eq!(errors, serde_json::json!([]));
    let world_errors: Value = serde_json::from_str(&validate_world_json(&saved).unwrap()).unwrap();
    assert_eq!(world_errors, serde_json::json!([]));

    let mut origin_world =
        CoreWorld::load(&read_text("schema/examples/template-origin.json")).unwrap();
    origin_world.fork("TplGauge").unwrap();
    assert_eq!(origin_world.generation(), 1);
    let forked = origin_world.snapshot();
    let errors: Value = serde_json::from_str(&validate_world_json(&forked).unwrap()).unwrap();
    assert_eq!(errors, serde_json::json!([]));

    let template_text = read_text("schema/examples/template-gauge.json");
    let template: Value = serde_json::from_str(&template_text).unwrap();
    let definition = template["definitions"]["embedded"]["composites"][0].clone();
    let reference = serde_json::json!({
        "id": definition["id"],
        "version": definition["version"],
        "digest": definition["digest"],
    });
    let mut template_world = CoreWorld::load(&template_text).unwrap();
    let new_id = template_world
        .instantiate(&serde_json::to_string(&reference).unwrap(), None)
        .unwrap();
    assert_eq!(new_id, "inst_composite_1");
    assert_eq!(template_world.generation(), 1);
    let errors: Value =
        serde_json::from_str(&validate_world_json(&template_world.snapshot()).unwrap()).unwrap();
    assert_eq!(errors, serde_json::json!([]));
}

#[test]
fn benc_free_functions_work() {
    let ty = r#"{"kind":"primitive","name":"decimal"}"#;
    assert_eq!(canonical_value_json(ty, r#""12.50""#).unwrap(), r#""12.5""#);
    let definition =
        r#"{"id":"org.example.gauge","version":"1.0.0","name":"Gauge","digest":"sha256:ignored"}"#;
    let digest = definition_digest_json(definition).unwrap();
    assert!(digest.starts_with("sha256:"));
    assert_eq!(digest.len(), 71);
}

#[test]
fn delivers_auction_effect_completion_and_ignores_duplicates() {
    let text = read_text("schema/examples/auction-midnight.json");
    let mut world = CoreWorld::load(&text).unwrap();
    world.grant_effect("payment.authorize");
    world.register_step_callback(
        "auction.proc.pay",
        Box::new(|snapshot| {
            let ports: Vec<&str> = snapshot["inbox"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item["port"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            let state = snapshot["state"].as_i64().unwrap_or(0) + 1;
            if ports.contains(&"on_charge") {
                Ok(serde_json::json!({
                    "state": state,
                    "effects": [{
                        "name": "payment.authorize",
                        "request": "100",
                        "idempotencyKey": "pay-42"
                    }],
                    "wait": {"reason": "inbox"}
                }))
            } else {
                let result = snapshot["inbox"]
                    .as_array()
                    .and_then(|items| items.first())
                    .and_then(|item| item["payload"]["status"].as_str());
                Ok(serde_json::json!({
                    "state": state,
                    "publish": {"settled": result == Some("ok")},
                    "wait": {"reason": "inbox"}
                }))
            }
        }),
    );

    let charge = world
        .submit_event(
            r#"{"id":"charge-1","endpoint":{"blockie":"settlement42","port":"on_charge"},"payload":{},"origin":"auctioneer"}"#,
            r#"["auctioneer"]"#,
            false,
        )
        .unwrap();
    let charge_value: Value = serde_json::from_str(&charge).unwrap();
    assert_eq!(charge_value["status"], "committed");
    assert_eq!(charge_value["generation"], 1);
    let outbox: Value = serde_json::from_str(&world.take_outbox().unwrap()).unwrap();
    assert_eq!(outbox.as_array().unwrap().len(), 1);
    let request = serde_json::to_string(&outbox[0]).unwrap();

    let completed = world
        .deliver_effect_completion_json(&request, "ok", "true", None)
        .unwrap();
    let completed_value: Value = serde_json::from_str(&completed).unwrap();
    assert_eq!(completed_value["status"], "committed");
    assert_eq!(completed_value["generation"], 2);
    let snapshot: Value = serde_json::from_str(&world.snapshot()).unwrap();
    assert_eq!(snapshot["runs"]["R_pay"]["state"], 2);

    let duplicate = world
        .deliver_effect_completion_json(&request, "ok", "true", None)
        .unwrap();
    let duplicate_value: Value = serde_json::from_str(&duplicate).unwrap();
    assert_eq!(duplicate_value["status"], "duplicate_ignored");
    assert_eq!(duplicate_value["generation"], 2);
    assert_eq!(world.generation(), 2);
    assert!(world
        .deliver_effect_completion_json(&request, "maybe", "null", None)
        .is_err());
}

