use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

use blockies_engine::{Behaviors, Runtime, ValueEvaluator};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn digest(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let bytes = hasher.finalize();
    let mut hex = String::new();
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("sha256:{hex}")
}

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

fn load_example(name: &str) -> Value {
    let path = docs_dir().join("schema/examples").join(name);
    let text = fs::read_to_string(&path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn prim(name: &str) -> Value {
    json!({"kind": "primitive", "name": name})
}

fn rec(props: Value, additional: bool) -> Value {
    json!({"kind": "record", "properties": props, "additional_properties": additional})
}

fn defref(definition: &Value) -> Value {
    json!({
        "id": definition["id"],
        "version": definition["version"],
        "digest": definition["digest"],
    })
}

fn make_bp(bp_id: &str, ports: Value, opts: Value) -> Value {
    let mut bp = json!({
        "id": bp_id,
        "version": "1.0.0",
        "digest": digest(&format!("bp:{bp_id}")),
        "appearance": {
            "geometry": {"kind": "rect", "width": 1, "height": 1},
            "renderer": {"id": "renderer.test", "version": "1", "digest": digest("renderer")},
        },
        "state": {"type": opts.get("stateType").cloned().unwrap_or_else(|| rec(json!({}), false)), "initial": opts.get("initial").cloned().unwrap_or_else(|| json!({}))},
        "config": {"type": opts.get("configType").cloned().unwrap_or_else(|| rec(json!({}), false)), "defaults": opts.get("defaults").cloned().unwrap_or_else(|| json!({}))},
        "ports": ports,
    });
    let mut logic = serde_json::Map::new();
    if let Some(outputs) = opts.get("computeOutputs").and_then(Value::as_array) {
        logic.insert(
            "compute".into(),
            json!({"module": digest(&format!("compute:{bp_id}")), "export": "compute", "outputs": outputs}),
        );
    }
    if let Some(handles) = opts.get("reduceHandles").and_then(Value::as_array) {
        logic.insert(
            "reduce".into(),
            json!({"module": digest(&format!("reduce:{bp_id}")), "export": "reduce", "handles": handles}),
        );
    }
    if !logic.is_empty() {
        bp["logic"] = Value::Object(logic);
    }
    bp
}

fn make_proc(proc_id: &str, claims: Value, reads: Value, publishes: Value, emits: Value) -> Value {
    json!({
        "id": proc_id,
        "version": "1.0.0",
        "digest": digest(&format!("proc:{proc_id}")),
        "stateType": prim("integer"),
        "host": {"claims": claims, "reads": reads, "publishes": publishes, "emits": emits},
        "step": {"runtime": "test.ts/1", "module": digest(&format!("step:{proc_id}")), "export": "step"},
        "wake": [{"reason": "inbox"}],
    })
}

fn make_world(
    blueprints: Vec<Value>,
    processes: Vec<Value>,
    blockies: Value,
    composites: Value,
    connections: Vec<Value>,
    runs: Value,
    policy: Value,
) -> Value {
    json!({
        "protocol": "blockies/0.1",
        "id": "world_test",
        "frame": {"id": "frame_main", "space": "2d"},
        "definitions": {
            "published": {"blueprints": [], "processes": [], "composites": []},
            "embedded": {"blueprints": blueprints, "processes": processes, "composites": []},
        },
        "blockies": blockies,
        "composites": composites,
        "placements": {},
        "connections": connections,
        "runs": runs,
        "policy": policy,
    })
}

fn add_blockie(blockies: &mut Value, bid: &str, bp: &Value, state: Value) {
    blockies[bid] = json!({
        "id": bid,
        "blueprint": defref(bp),
        "config": {},
        "state": state,
    });
}

fn make_run(
    rid: &str,
    host: &str,
    proc: &Value,
    status: &str,
    state: Value,
    grant: Option<Value>,
) -> Value {
    let mut run = json!({
        "id": rid,
        "host": host,
        "definition": defref(proc),
        "status": status,
        "ack": "unacknowledged",
        "state": state,
        "inbox": [],
    });
    if status == "waiting" {
        run["wait"] = json!({"reason": "inbox"});
    }
    if let Some(grant) = grant {
        run["grant"] = grant;
    }
    run
}

fn deliver_world_policy() -> Value {
    json!({"roles": [{"id": "operator", "grants": [{"verb": "deliver", "scope": {"world": true}}]}]})
}

fn load_trace_a() -> Value {
    let mut doc = load_example("trace-a.json");
    doc["policy"] = json!({
        "roles": [{
            "id": "audience",
            "grants": [{"verb": "deliver", "scope": {"endpoints": [{"composite": "C", "alias": "press"}]}}]
        }]
    });
    doc
}

fn roles(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn press_event(id: &str) -> Value {
    json!({"id": id, "endpoint": {"composite": "C", "alias": "press"}, "payload": {}, "origin": "audience"})
}

fn setup_button() -> (Rc<Cell<bool>>, Rc<Cell<usize>>, Behaviors) {
    let fail = Rc::new(Cell::new(false));
    let calls = Rc::new(Cell::new(0usize));
    let fail_step = fail.clone();
    let call_step = calls.clone();
    let behaviors = Behaviors::new()
        .with_compute("org.example.lamp", |_s, _c, inputs| {
            Ok(json!({"shown": inputs["lit"].clone()}))
        })
        .with_step("org.example.press", move |_snapshot| {
            call_step.set(call_step.get() + 1);
            if fail_step.get() {
                return Err("boom".into());
            }
            Ok(json!({"state": true, "publish": {"result": true}, "wait": {"reason": "inbox"}}))
        });
    (fail, calls, behaviors)
}

#[test]
fn rt_a_1_press_commits_one_generation() {
    let (_fail, calls, behaviors) = setup_button();
    let mut rt = Runtime::new(&load_trace_a(), behaviors, []);
    let outcome = rt.submit_event(&press_event("press-1"), &roles(&["audience"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    let committed = rt.read_committed();
    assert_eq!(committed["runs"]["R1"]["status"], "waiting");
    assert_eq!(committed["runs"]["R1"]["wait"]["reason"], "inbox");
    assert_eq!(committed["runs"]["R1"]["inbox"], json!([]));
    assert_eq!(committed["runs"]["R1"]["state"], true);
    assert_eq!(committed["blockies"]["lamp"]["state"], false);
    let mut evaluator = ValueEvaluator::new(&committed, rt.process_outputs(), rt.behaviors());
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "computerM", "port": "result"}))
            .unwrap(),
        ("available".into(), json!(true))
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"composite": "C", "alias": "lit"}))
            .unwrap(),
        ("available".into(), json!(true))
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "lamp", "port": "shown"}))
            .unwrap(),
        ("available".into(), json!(true))
    );
    assert_eq!(calls.get(), 1);
}

#[test]
fn rt_a_2_step_failure_revokes_manager_in_one_generation() {
    let (fail, _calls, behaviors) = setup_button();
    let mut rt = Runtime::new(&load_trace_a(), behaviors, []);
    rt.submit_event(&press_event("press-1"), &roles(&["audience"]));
    fail.set(true);
    let outcome = rt.submit_event(&press_event("press-2"), &roles(&["audience"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 2);
    let committed = rt.read_committed();
    assert_eq!(committed["runs"]["R1"]["status"], "failed");
    assert_eq!(committed["runs"]["R1"]["ack"], "unacknowledged");
    assert!(committed["runs"]["R1"].get("grant").is_none());
    assert!(committed["composites"]["C"].get("manager").is_none());
    assert_eq!(committed["composites"]["C"]["designationEpoch"], 2);
    assert_eq!(
        committed["composites"]["C"]["members"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let mut evaluator = ValueEvaluator::new(&committed, rt.process_outputs(), rt.behaviors());
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "computerM", "port": "result"}))
            .unwrap()
            .0,
        "unavailable"
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"composite": "C", "alias": "lit"}))
            .unwrap()
            .0,
        "unavailable"
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "lamp", "port": "shown"}))
            .unwrap()
            .0,
        "stalled"
    );
}

#[test]
fn rt_a_3_unauthorised_delivery_is_rejected_before_staging() {
    let step_calls = Rc::new(Cell::new(0usize));
    let reduce_calls = Rc::new(Cell::new(0usize));
    let step_count = step_calls.clone();
    let reduce_count = reduce_calls.clone();
    let behaviors = Behaviors::new()
        .with_compute("org.example.lamp", |_s, _c, inputs| {
            Ok(json!({"shown": inputs["lit"].clone()}))
        })
        .with_reducer("org.example.computer", move |state, _config, _event| {
            reduce_count.set(reduce_count.get() + 1);
            Ok((state.clone(), Vec::new()))
        })
        .with_step("org.example.press", move |_snapshot| {
            step_count.set(step_count.get() + 1);
            Ok(json!({"state": true, "wait": {"reason": "inbox"}}))
        });
    let mut rt = Runtime::new(&load_trace_a(), behaviors, []);
    let event = json!({"id": "press-unauth", "endpoint": {"composite": "C", "alias": "press"}, "payload": {}, "origin": "stranger"});
    let outcome = rt.submit_event(&event, &BTreeSet::new());
    assert_eq!(outcome.status, "rejected");
    assert_eq!(outcome.generation, 0);
    assert!(outcome.trace.is_empty());
    assert_eq!(step_calls.get(), 0);
    assert_eq!(reduce_calls.get(), 0);
}

fn setup_rt_b() -> (Value, Behaviors, Rc<Cell<usize>>, Rc<Cell<usize>>) {
    let mgr_bp = make_bp(
        "mgr_bp",
        json!([
            {"id": "on_task", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "on_done", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "in", "direction": "in", "kind": "value", "type": prim("integer")},
        ]),
        json!({"stateType": prim("integer"), "initial": 0}),
    );
    let worker_bp = make_bp(
        "worker_bp",
        json!([
            {"id": "on_task", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "out", "direction": "out", "kind": "value", "type": prim("integer"), "producer": "process"},
            {"id": "done", "direction": "out", "kind": "event", "type": rec(json!({}), false)},
        ]),
        json!({"stateType": prim("integer"), "initial": 0}),
    );
    let mgr_proc = make_proc(
        "mgr_proc",
        json!(["on_task", "on_done"]),
        json!([]),
        json!([]),
        json!([]),
    );
    let worker_proc = make_proc(
        "worker_proc",
        json!(["on_task"]),
        json!([]),
        json!(["out"]),
        json!(["done"]),
    );
    let mut blockies = json!({});
    add_blockie(&mut blockies, "M", &mgr_bp, json!(0));
    add_blockie(&mut blockies, "W1", &worker_bp, json!(0));
    add_blockie(&mut blockies, "W2", &worker_bp, json!(0));
    let comp = json!({
        "id": "C",
        "origin": {"kind": "grouping"},
        "designationEpoch": 1,
        "members": [
            {"entity": {"blockie": "M"}, "role": "brain", "provenance": "grouping"},
            {"entity": {"blockie": "W1"}, "role": "member", "provenance": "grouping"},
            {"entity": {"blockie": "W2"}, "role": "member", "provenance": "grouping"},
        ],
        "manager": {"run": "R1"},
        "aliases": [{"id": "task", "direction": "in", "kind": "event", "type": rec(json!({}), false), "refs": [{"blockie": "M", "port": "on_task"}]}],
        "folds": [],
    });
    let grant = json!({
        "composite": "C", "epoch": 1,
        "memberSet": [{"blockie": "M"}, {"blockie": "W1"}, {"blockie": "W2"}],
    });
    let runs = json!({
        "R1": make_run("R1", "M", &mgr_proc, "waiting", json!(0), Some(grant)),
        "RW1": make_run("RW1", "W1", &worker_proc, "waiting", json!(0), None),
        "RW2": make_run("RW2", "W2", &worker_proc, "waiting", json!(0), None),
    });
    let connections = vec![
        json!({"id": "c_done", "from": {"blockie": "W2", "port": "done"}, "to": {"blockie": "M", "port": "on_done"}}),
        json!({"id": "c_out_in", "from": {"blockie": "W2", "port": "out"}, "to": {"blockie": "M", "port": "in"}}),
    ];
    let doc = make_world(
        vec![mgr_bp, worker_bp],
        vec![mgr_proc, worker_proc],
        blockies,
        json!({"C": comp}),
        connections,
        runs,
        deliver_world_policy(),
    );
    let mgr_calls = Rc::new(Cell::new(0usize));
    let worker_calls = Rc::new(Cell::new(0usize));
    let mgr_count = mgr_calls.clone();
    let worker_count = worker_calls.clone();
    let behaviors = Behaviors::new()
        .with_step("mgr_proc", move |snapshot| {
            mgr_count.set(mgr_count.get() + 1);
            let ports: Vec<&str> = snapshot["inbox"].as_array().unwrap().iter().filter_map(|i| i["port"].as_str()).collect();
            let state = snapshot["state"].as_i64().unwrap_or(0) + 1;
            if ports.contains(&"on_task") {
                Ok(json!({"state": state, "dispatch": [{"to": {"blockie": "W2"}, "port": "on_task", "payload": {}}], "wait": {"reason": "inbox"}}))
            } else {
                Ok(json!({"state": state, "wait": {"reason": "inbox"}}))
            }
        })
        .with_step("worker_proc", move |snapshot| {
            worker_count.set(worker_count.get() + 1);
            let state = snapshot["state"].as_i64().unwrap_or(0) + 1;
            Ok(json!({"state": state, "publish": {"out": 40 + state, "done": {}}, "wait": {"reason": "inbox"}}))
        });
    (doc, behaviors, mgr_calls, worker_calls)
}

fn task_event(id: &str) -> Value {
    json!({"id": id, "endpoint": {"composite": "C", "alias": "task"}, "payload": {}, "origin": "operator"})
}

#[test]
fn rt_b_1_delegate_steps_each_run_once() {
    let (doc, behaviors, mgr_calls, worker_calls) = setup_rt_b();
    let mut rt = Runtime::new(&doc, behaviors, []);
    let outcome = rt.submit_event(&task_event("task-1"), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    assert_eq!(mgr_calls.get(), 1);
    assert_eq!(worker_calls.get(), 1);
    let dispatch_trace: Vec<&Value> = outcome
        .trace
        .iter()
        .filter(|t| t["kind"] == "dispatch")
        .collect();
    assert_eq!(dispatch_trace.len(), 1);
    assert_ne!(dispatch_trace[0]["event"], "task-1");
    assert_eq!(dispatch_trace[0]["causation"], "task-1");
    let committed = rt.read_committed();
    assert_eq!(committed["runs"]["RW2"]["inbox"], json!([]));
    let mut evaluator = ValueEvaluator::new(&committed, rt.process_outputs(), rt.behaviors());
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "W2", "port": "out"}))
            .unwrap(),
        ("available".into(), json!(41))
    );
    assert_eq!(mgr_calls.get(), 1);
}

#[test]
fn rt_b_2_completion_arrives_in_later_transaction() {
    let (doc, behaviors, mgr_calls, worker_calls) = setup_rt_b();
    let mut rt = Runtime::new(&doc, behaviors, []);
    rt.submit_event(&task_event("task-1"), &roles(&["operator"]));
    let outcome = rt.next_transaction().expect("later transaction");
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 2);
    assert_eq!(mgr_calls.get(), 2);
    assert_eq!(worker_calls.get(), 1);
    let committed = rt.read_committed();
    assert_eq!(committed["runs"]["R1"]["inbox"], json!([]));
    assert_eq!(committed["runs"]["R1"]["state"], 2);
}

type Snapshots = Rc<RefCell<Vec<Value>>>;

fn setup_rt_c() -> (Value, Behaviors, Rc<Cell<usize>>, Snapshots) {
    let source_bp = make_bp(
        "source_bp",
        json!([
            {"id": "set", "direction": "in", "kind": "event", "type": rec(json!({}), false)},
            {"id": "lit", "direction": "out", "kind": "value", "type": prim("boolean"), "producer": "compute"},
        ]),
        json!({"stateType": prim("boolean"), "initial": false, "reduceHandles": ["set"], "computeOutputs": ["lit"]}),
    );
    let part_bp = make_bp(
        "part_bp",
        json!([]),
        json!({"stateType": rec(json!({}), false), "initial": {}}),
    );
    let sup_bp = make_bp(
        "sup_bp",
        json!([
            {"id": "watch", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "A", "direction": "in", "kind": "value", "type": prim("boolean")},
            {"id": "B", "direction": "in", "kind": "value", "type": prim("boolean")},
        ]),
        json!({"stateType": prim("integer"), "initial": 0}),
    );
    let sup_proc = make_proc(
        "sup_proc",
        json!(["watch"]),
        json!(["A", "B"]),
        json!([]),
        json!([]),
    );
    let mut blockies = json!({});
    add_blockie(&mut blockies, "sourceA", &source_bp, json!(false));
    add_blockie(&mut blockies, "partA", &part_bp, json!({}));
    add_blockie(&mut blockies, "sourceB", &source_bp, json!(false));
    add_blockie(&mut blockies, "partB", &part_bp, json!({}));
    add_blockie(&mut blockies, "S", &sup_bp, json!(0));
    let mut comps = serde_json::Map::new();
    for (cid, brain, part) in [("C_A", "sourceA", "partA"), ("C_B", "sourceB", "partB")] {
        comps.insert(cid.into(), json!({
            "id": cid,
            "origin": {"kind": "grouping"},
            "designationEpoch": 0,
            "members": [
                {"entity": {"blockie": brain}, "role": "brain", "provenance": "grouping"},
                {"entity": {"blockie": part}, "role": "part", "provenance": "grouping"},
            ],
            "aliases": [
                {"id": "set", "direction": "in", "kind": "event", "type": rec(json!({}), false), "refs": [{"blockie": brain, "port": "set"}]},
                {"id": "lit", "direction": "out", "kind": "value", "type": prim("boolean"), "refs": [{"blockie": brain, "port": "lit"}]},
            ],
            "folds": [],
        }));
    }
    let runs = json!({"R_s": make_run("R_s", "S", &sup_proc, "waiting", json!(0), None)});
    let connections = vec![
        json!({"id": "cA", "from": {"composite": "C_A", "alias": "lit"}, "to": {"blockie": "S", "port": "A"}}),
        json!({"id": "cB", "from": {"composite": "C_B", "alias": "lit"}, "to": {"blockie": "S", "port": "B"}}),
    ];
    let doc = make_world(
        vec![source_bp, part_bp, sup_bp],
        vec![sup_proc],
        blockies,
        Value::Object(comps),
        connections,
        runs,
        deliver_world_policy(),
    );
    let sup_calls = Rc::new(Cell::new(0usize));
    let snapshots = Rc::new(RefCell::new(Vec::new()));
    let count = sup_calls.clone();
    let snaps = snapshots.clone();
    let behaviors = Behaviors::new()
        .with_reducer("source_bp", |state, _config, _event| Ok((json!(!state.as_bool().unwrap_or(false)), Vec::new())))
        .with_compute("source_bp", |state, _config, _inputs| Ok(json!({"lit": state.as_bool().unwrap_or(false)})))
        .with_step("sup_proc", move |snapshot| {
            count.set(count.get() + 1);
            snaps.borrow_mut().push(snapshot.clone());
            Ok(json!({"state": snapshot["state"].as_i64().unwrap_or(0) + 1, "wait": {"reason": "dependency"}}))
        });
    (doc, behaviors, sup_calls, snapshots)
}

#[test]
fn rt_c_1_supervisor_reads_without_composite_authority() {
    let (doc, behaviors, sup_calls, snapshots) = setup_rt_c();
    let mut rt = Runtime::new(&doc, behaviors, []);
    let outcome = rt.submit_event(&json!({"id": "watch-1", "endpoint": {"blockie": "S", "port": "watch"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    assert_eq!(sup_calls.get(), 1);
    let snapshot = snapshots.borrow().last().cloned().unwrap();
    assert_eq!(snapshot["reads"]["A"]["status"], "available");
    assert_eq!(snapshot["reads"]["B"]["status"], "available");
    assert_eq!(snapshot["reads"]["A"]["value"], false);
    assert_eq!(snapshot["reads"]["B"]["value"], false);
    let committed = rt.read_committed();
    for comp in committed["composites"].as_object().unwrap().values() {
        for edge in comp["members"].as_array().unwrap() {
            assert_ne!(edge["entity"], json!({"blockie": "S"}));
        }
    }
    assert_eq!(committed["runs"]["R_s"]["wait"]["reason"], "dependency");
}

#[test]
fn rt_c_2_dependency_wake_schedules_next_transaction() {
    let (doc, behaviors, sup_calls, snapshots) = setup_rt_c();
    let mut rt = Runtime::new(&doc, behaviors, []);
    rt.submit_event(&json!({"id": "watch-1", "endpoint": {"blockie": "S", "port": "watch"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    let outcome = rt.submit_event(&json!({"id": "setA-1", "endpoint": {"composite": "C_A", "alias": "set"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 2);
    assert_eq!(sup_calls.get(), 1);
    let next = rt.next_transaction().expect("next transaction");
    assert_eq!(next.status, "committed");
    assert_eq!(next.generation, 3);
    assert_eq!(sup_calls.get(), 2);
    let snapshot = snapshots.borrow().last().cloned().unwrap();
    assert_eq!(snapshot["reads"]["A"]["value"], true);
    assert_eq!(snapshot["reads"]["B"]["value"], false);
}

#[test]
fn rt_d_1_nested_dispatch_through_public_alias() {
    let mgr_bp = make_bp(
        "mgr_bp",
        json!([
            {"id": "refresh", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "total", "direction": "out", "kind": "value", "type": prim("number"), "producer": "process"},
        ]),
        json!({"stateType": prim("integer"), "initial": 0}),
    );
    let part_bp = make_bp(
        "part_bp",
        json!([]),
        json!({"stateType": rec(json!({}), false), "initial": {}}),
    );
    let fin_proc = make_proc(
        "fin_proc",
        json!(["refresh"]),
        json!([]),
        json!(["total"]),
        json!([]),
    );
    let comp_proc = make_proc(
        "comp_proc",
        json!(["refresh"]),
        json!([]),
        json!([]),
        json!([]),
    );
    let mut blockies = json!({});
    for (bid, bp, state) in [
        ("CompBrain", &mgr_bp, json!(0)),
        ("FinBrain", &mgr_bp, json!(0)),
        ("FinPart", &part_bp, json!({})),
        ("OpsBrain", &mgr_bp, json!(0)),
        ("OpsPart", &part_bp, json!({})),
    ] {
        add_blockie(&mut blockies, bid, bp, state);
    }
    let child_comp = |cid: &str, brain: &str, part: &str, run: &str| {
        json!({
            "id": cid, "origin": {"kind": "grouping"}, "designationEpoch": 1,
            "members": [
                {"entity": {"blockie": brain}, "role": "brain", "provenance": "grouping"},
                {"entity": {"blockie": part}, "role": "part", "provenance": "grouping"},
            ],
            "manager": {"run": run},
            "aliases": [
                {"id": "refresh", "direction": "in", "kind": "event", "type": rec(json!({}), false), "refs": [{"blockie": brain, "port": "refresh"}]},
                {"id": "total", "direction": "out", "kind": "value", "type": prim("number"), "refs": [{"blockie": brain, "port": "total"}]},
            ],
            "folds": [],
        })
    };
    let comps = json!({
        "Finance": child_comp("Finance", "FinBrain", "FinPart", "RFin"),
        "Ops": child_comp("Ops", "OpsBrain", "OpsPart", "ROps"),
        "Company": {
            "id": "Company", "origin": {"kind": "grouping"}, "designationEpoch": 1,
            "members": [
                {"entity": {"blockie": "CompBrain"}, "role": "brain", "provenance": "grouping"},
                {"entity": {"composite": "Finance"}, "role": "member", "provenance": "grouping"},
                {"entity": {"composite": "Ops"}, "role": "member", "provenance": "grouping"},
            ],
            "manager": {"run": "RComp"},
            "aliases": [
                {"id": "refresh", "direction": "in", "kind": "event", "type": rec(json!({}), false), "refs": [{"blockie": "CompBrain", "port": "refresh"}]},
                {"id": "revenue", "direction": "out", "kind": "value", "type": prim("number"), "refs": [{"composite": "Finance", "alias": "total"}]},
            ],
            "folds": [],
        },
    });
    let runs = json!({
        "RComp": make_run("RComp", "CompBrain", &comp_proc, "waiting", json!(0), Some(json!({"composite": "Company", "epoch": 1, "memberSet": [{"blockie": "CompBrain"}, {"composite": "Finance"}, {"composite": "Ops"}]}))),
        "RFin": make_run("RFin", "FinBrain", &fin_proc, "waiting", json!(0), Some(json!({"composite": "Finance", "epoch": 1, "memberSet": [{"blockie": "FinBrain"}]}))),
        "ROps": make_run("ROps", "OpsBrain", &fin_proc, "waiting", json!(0), Some(json!({"composite": "Ops", "epoch": 1, "memberSet": [{"blockie": "OpsBrain"}]}))),
    });
    let doc = make_world(
        vec![mgr_bp, part_bp],
        vec![fin_proc, comp_proc],
        blockies,
        comps,
        vec![],
        runs,
        deliver_world_policy(),
    );
    let comp_calls = Rc::new(Cell::new(0usize));
    let fin_calls = Rc::new(Cell::new(0usize));
    let comp_count = comp_calls.clone();
    let fin_count = fin_calls.clone();
    let behaviors = Behaviors::new()
        .with_step("fin_proc", move |snapshot| {
            fin_count.set(fin_count.get() + 1);
            Ok(json!({"state": snapshot["state"].as_i64().unwrap_or(0) + 1, "publish": {"total": 42}, "wait": {"reason": "inbox"}}))
        })
        .with_step("comp_proc", move |snapshot| {
            comp_count.set(comp_count.get() + 1);
            Ok(json!({"state": snapshot["state"].as_i64().unwrap_or(0) + 1, "dispatch": [{"to": {"composite": "Finance"}, "port": "refresh", "payload": {}}], "wait": {"reason": "inbox"}}))
        });
    let mut rt = Runtime::new(&doc, behaviors, []);
    let outcome = rt.submit_event(&json!({"id": "refresh-1", "endpoint": {"composite": "Company", "alias": "refresh"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    assert_eq!(comp_calls.get(), 1);
    assert_eq!(fin_calls.get(), 1);
    let dispatch_trace: Vec<&Value> = outcome
        .trace
        .iter()
        .filter(|t| t["kind"] == "dispatch")
        .collect();
    assert!(!dispatch_trace.is_empty());
    assert_eq!(
        dispatch_trace[0]["endpoint"],
        json!({"composite": "Finance", "alias": "refresh"})
    );
    assert!(!Value::Array(
        dispatch_trace
            .iter()
            .map(|t| t["endpoint"].clone())
            .collect()
    )
    .to_string()
    .contains("FinBrain"));
    let committed = rt.read_committed();
    let mut evaluator = ValueEvaluator::new(&committed, rt.process_outputs(), rt.behaviors());
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"composite": "Company", "alias": "revenue"}))
            .unwrap(),
        ("available".into(), json!(42))
    );
    let public_text = committed["composites"]["Company"]["aliases"].to_string();
    assert!(!public_text.contains("FinBrain"));
    assert!(!public_text.contains("FinPart"));
}

fn setup_rt_e() -> (Value, Behaviors, Rc<Cell<usize>>) {
    let host_bp = make_bp(
        "effect_host_bp",
        json!([
            {"id": "on_start", "direction": "in", "kind": "event", "type": rec(json!({}), false), "claimable": true},
            {"id": "payment_result", "direction": "in", "kind": "event", "type": rec(json!({}), true), "claimable": true},
            {"id": "status", "direction": "out", "kind": "value", "type": prim("string"), "producer": "process"},
        ]),
        json!({"stateType": prim("integer"), "initial": 0}),
    );
    let mut payer = make_proc(
        "payer",
        json!(["on_start", "payment_result"]),
        json!([]),
        json!(["status"]),
        json!([]),
    );
    payer["effects"] = json!({
        "payment.authorize": {
            "request": prim("string"),
            "result": prim("boolean"),
            "completionPort": "payment_result",
        }
    });
    let mut blockies = json!({});
    add_blockie(&mut blockies, "host", &host_bp, json!(0));
    let runs = json!({"R": make_run("R", "host", &payer, "waiting", json!(0), None)});
    let doc = make_world(
        vec![host_bp],
        vec![payer],
        blockies,
        json!({}),
        vec![],
        runs,
        deliver_world_policy(),
    );
    let calls = Rc::new(Cell::new(0usize));
    let step_calls = calls.clone();
    let behaviors = Behaviors::new().with_step("payer", move |snapshot| {
        step_calls.set(step_calls.get() + 1);
        let ports: Vec<&str> = snapshot["inbox"].as_array().unwrap().iter().filter_map(|i| i["port"].as_str()).collect();
        let state = snapshot["state"].as_i64().unwrap_or(0) + 1;
        if ports.contains(&"on_start") {
            Ok(json!({"state": state, "effects": [{"name": "payment.authorize", "request": "100", "idempotencyKey": "pay-1"}], "wait": {"reason": "inbox"}}))
        } else {
            Ok(json!({"state": state, "publish": {"status": "ok"}, "wait": {"reason": "inbox"}}))
        }
    });
    (doc, behaviors, calls)
}

#[test]
fn rt_e_1_effect_request_and_later_completion() {
    let (doc, behaviors, calls) = setup_rt_e();
    let mut rt = Runtime::new(&doc, behaviors, ["payment.authorize".to_owned()]);
    let outcome = rt.submit_event(&json!({"id": "start-1", "endpoint": {"blockie": "host", "port": "on_start"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    assert_eq!(calls.get(), 1);
    assert_eq!(rt.outbox().len(), 1);
    assert_eq!(rt.outbox()[0]["name"], "payment.authorize");
    assert_eq!(rt.read_committed()["runs"]["R"]["status"], "waiting");
    let outbox = rt.take_outbox();
    let request = &outbox[0];
    let outcome2 = rt.deliver_effect_completion(request, "ok", json!(true), None);
    assert_eq!(outcome2.status, "committed");
    assert_eq!(outcome2.generation, 2);
    assert_eq!(calls.get(), 2);
    let committed = rt.read_committed();
    assert_eq!(committed["runs"]["R"]["inbox"], json!([]));
    assert_eq!(committed["runs"]["R"]["state"], 2);
    assert_eq!(committed["runs"]["R"]["status"], "waiting");
}

#[test]
fn rt_e_2_duplicate_completion_ignored() {
    let (doc, behaviors, calls) = setup_rt_e();
    let mut rt = Runtime::new(&doc, behaviors, ["payment.authorize".to_owned()]);
    rt.submit_event(&json!({"id": "start-1", "endpoint": {"blockie": "host", "port": "on_start"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    let request = rt.take_outbox()[0].clone();
    rt.deliver_effect_completion(&request, "ok", json!(true), None);
    let before = calls.get();
    let duplicate = rt.deliver_effect_completion(&request, "ok", json!(true), None);
    assert_eq!(duplicate.status, "duplicate_ignored");
    assert_eq!(duplicate.generation, 2);
    assert_eq!(calls.get(), before);
}

#[test]
fn rt_e_3_ungranted_effect_aborts_with_no_outbox() {
    let (doc, behaviors, _calls) = setup_rt_e();
    let mut rt = Runtime::new(&doc, behaviors, []);
    let before = rt.read_committed();
    let outcome = rt.submit_event(&json!({"id": "start-2", "endpoint": {"blockie": "host", "port": "on_start"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "aborted");
    assert_eq!(outcome.generation, 0);
    assert!(rt.outbox().is_empty());
    assert_eq!(rt.read_committed(), before);
}

#[test]
fn rt_v_1_compute_error_stalls_downstream_without_fallback() {
    let counter_bp = make_bp(
        "counter_bp",
        json!([
            {"id": "increment", "direction": "in", "kind": "event", "type": rec(json!({}), false)},
            {"id": "count", "direction": "out", "kind": "value", "type": prim("integer"), "producer": "compute"},
        ]),
        json!({"stateType": prim("integer"), "initial": 0, "reduceHandles": ["increment"], "computeOutputs": ["count"]}),
    );
    let gauge_bp = make_bp(
        "gauge_bp",
        json!([
            {"id": "count", "direction": "in", "kind": "value", "type": prim("integer")},
            {"id": "level", "direction": "out", "kind": "value", "type": prim("integer"), "producer": "compute"},
        ]),
        json!({"stateType": rec(json!({}), false), "initial": {}, "computeOutputs": ["level"]}),
    );
    let panel_bp = make_bp(
        "panel_bp",
        json!([
            {"id": "level", "direction": "in", "kind": "value", "type": prim("integer")},
            {"id": "display", "direction": "out", "kind": "value", "type": prim("string"), "producer": "compute"},
        ]),
        json!({"stateType": rec(json!({}), false), "initial": {}, "computeOutputs": ["display"]}),
    );
    let mut blockies = json!({});
    add_blockie(&mut blockies, "counter", &counter_bp, json!(0));
    add_blockie(&mut blockies, "gauge", &gauge_bp, json!({}));
    add_blockie(&mut blockies, "panel", &panel_bp, json!({}));
    let connections = vec![
        json!({"id": "c1", "from": {"blockie": "counter", "port": "count"}, "to": {"blockie": "gauge", "port": "count"}}),
        json!({"id": "c2", "from": {"blockie": "gauge", "port": "level"}, "to": {"blockie": "panel", "port": "level"}}),
    ];
    let doc = make_world(
        vec![counter_bp, gauge_bp, panel_bp],
        vec![],
        blockies,
        json!({}),
        connections,
        json!({}),
        deliver_world_policy(),
    );
    let gauge_calls = Rc::new(Cell::new(0usize));
    let panel_calls = Rc::new(Cell::new(0usize));
    let gauge_count = gauge_calls.clone();
    let panel_count = panel_calls.clone();
    let behaviors = Behaviors::new()
        .with_reducer("counter_bp", |state, _config, _event| {
            Ok((json!(state.as_i64().unwrap_or(0) + 1), Vec::new()))
        })
        .with_compute("counter_bp", |state, _config, _inputs| {
            Ok(json!({"count": state}))
        })
        .with_compute("gauge_bp", move |_state, _config, _inputs| {
            gauge_count.set(gauge_count.get() + 1);
            Err("divide by zero".into())
        })
        .with_compute("panel_bp", move |_state, _config, inputs| {
            panel_count.set(panel_count.get() + 1);
            Ok(json!({"display": inputs["level"].to_string()}))
        });
    let mut rt = Runtime::new(&doc, behaviors, []);
    let outcome = rt.submit_event(&json!({"id": "inc-1", "endpoint": {"blockie": "counter", "port": "increment"}, "payload": {}, "origin": "operator"}), &roles(&["operator"]));
    assert_eq!(outcome.status, "committed");
    assert_eq!(outcome.generation, 1);
    assert_eq!(gauge_calls.get(), 1);
    assert_eq!(panel_calls.get(), 0);
    let committed = rt.read_committed();
    let mut evaluator = ValueEvaluator::new(&committed, rt.process_outputs(), rt.behaviors());
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "counter", "port": "count"}))
            .unwrap(),
        ("available".into(), json!(1))
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "gauge", "port": "level"}))
            .unwrap()
            .0,
        "error"
    );
    assert_eq!(
        evaluator
            .resolve_endpoint(&json!({"blockie": "panel", "port": "display"}))
            .unwrap()
            .0,
        "stalled"
    );
}
