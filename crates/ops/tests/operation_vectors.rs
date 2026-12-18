use std::fs;
use std::path::PathBuf;

use blockies_ops::{defref, fork, instantiate, save_as};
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

fn load(name: &str) -> Value {
    let path = docs_dir().join("schema/examples").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("valid example JSON")
}

#[test]
fn op1_save_as_captures_nodes_without_child_identity() {
    let saved = save_as(
        &load("trace-a.json"),
        "C",
        "org.example.saved.gauge",
        "1.0.0",
    )
    .unwrap();
    let defs = saved["definitions"]["embedded"]["composites"]
        .as_array()
        .unwrap();
    let definitions: Vec<&Value> = defs
        .iter()
        .filter(|d| d["id"] == "org.example.saved.gauge")
        .collect();
    assert_eq!(definitions.len(), 1);
    let definition = definitions[0];
    assert_eq!(definition["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(
        definition["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["role"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>(),
        ["brain", "part"].into_iter().map(String::from).collect()
    );
    let text = definition.to_string();
    assert!(!text.contains("computerM"));
    assert!(!text.contains("pixelA"));
    for alias in definition["aliases"].as_array().unwrap() {
        let refs = alias["refs"].as_array().unwrap();
        assert!(!refs.is_empty());
        assert!(refs[0].get("node").is_some());
    }
    for node in definition["nodes"].as_array().unwrap() {
        assert!(node.get("config").is_some());
        assert!(node.get("blueprint").is_some());
    }
    let digest = definition["digest"].as_str().unwrap();
    assert!(digest.starts_with("sha256:"));
    assert_eq!(digest.len(), 71);
}

#[test]
fn op1_save_as_rejects_template_origin() {
    assert!(save_as(&load("template-origin.json"), "TplGauge", "bad", "1.0.0").is_err());
}

#[test]
fn op2_instantiate_template_gauge() {
    let doc = load("template-gauge.json");
    let definition = doc["definitions"]["embedded"]["composites"][0].clone();
    let reference = defref(&definition);
    let mut count = 0usize;
    let ids = |kind: &str| {
        count += 1;
        format!("new_{kind}_{count}")
    };
    let placement = json!({ "transform": { "translate": [10, 20], "scale": 1 } });
    let (new_doc, comp_id) = instantiate(&doc, &reference, ids, Some(&placement)).unwrap();
    let comp = &new_doc["composites"][&comp_id];
    assert_eq!(comp["origin"]["kind"], "template");
    assert_eq!(comp["origin"]["definition"], reference);
    let member_map = comp["origin"]["memberMap"].as_object().unwrap();
    assert_eq!(
        member_map
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        ["brain", "part0"].into_iter().map(String::from).collect()
    );
    for edge in comp["members"].as_array().unwrap() {
        let template = edge["provenance"]["template"].as_str().unwrap();
        assert!(template == "brain" || template == "part0");
    }
    assert_eq!(comp["designationEpoch"], 0);
    assert_eq!(new_doc["placements"][&comp_id], placement);
    let brain_id = member_map["brain"]["blockie"].as_str().unwrap();
    let part_id = member_map["part0"]["blockie"].as_str().unwrap();
    assert!(doc["blockies"].get(brain_id).is_none());
    assert!(doc["blockies"].get(part_id).is_none());
    assert_eq!(
        new_doc["blockies"][part_id]["config"],
        json!({ "index": 0 })
    );
    assert_eq!(
        comp["aliases"][0]["refs"],
        json!([{ "blockie": brain_id, "port": "count" }])
    );
    assert_eq!(comp["presentation"]["body"], json!({ "blockie": brain_id }));
}

#[test]
fn op2_instantiate_saved_grouping() {
    let saved = save_as(
        &load("trace-a.json"),
        "C",
        "org.example.saved.gauge",
        "1.0.0",
    )
    .unwrap();
    let definition = saved["definitions"]["embedded"]["composites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "org.example.saved.gauge")
        .unwrap()
        .clone();
    let mut count = 0usize;
    let ids = |kind: &str| {
        count += 1;
        format!("copy_{kind}_{count}")
    };
    let (doc2, comp_id) = instantiate(&saved, &defref(&definition), ids, None).unwrap();
    let comp2 = &doc2["composites"][&comp_id];
    assert_eq!(comp2["members"].as_array().unwrap().len(), 3);
    assert_eq!(comp2["aliases"].as_array().unwrap().len(), 3);
    assert!(!comp2["members"].to_string().contains("computerM"));
}

#[test]
fn op2_instantiate_rejects_missing_definition() {
    let doc = load("template-gauge.json");
    let missing =
        json!({ "id": "missing", "version": "1", "digest": format!("sha256:{}", "0".repeat(64)) });
    let result = instantiate(&doc, &missing, |kind| kind.to_owned(), None);
    assert!(result.is_err());
}

#[test]
fn op3_fork_preserves_identity_and_interface() {
    let doc = load("template-origin.json");
    let before = doc["composites"]["TplGauge"].clone();
    let forked = fork(&doc, "TplGauge").unwrap();
    let comp = &forked["composites"]["TplGauge"];
    assert_eq!(comp["origin"], json!({ "kind": "grouping" }));
    for edge in comp["members"].as_array().unwrap() {
        assert_eq!(edge["provenance"], "grouping");
    }
    let entities = |value: &Value| -> Vec<Value> {
        value["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["entity"].clone())
            .collect()
    };
    assert_eq!(entities(comp), entities(&before));
    assert_eq!(comp["aliases"], before["aliases"]);
    assert_eq!(comp["designationEpoch"], before["designationEpoch"]);
    assert!(comp["origin"].get("definition").is_none());
    assert!(comp["origin"].get("memberMap").is_none());
}

#[test]
fn op3_fork_rejects_grouping() {
    assert!(fork(&load("trace-a.json"), "C").is_err());
}
