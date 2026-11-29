//! The cases of `fixtures/bundles/cases.json`: a committed bundle, the named edits that tamper
//! with a copy of it, the inputs, and the exit status and axis results that the verifier gives.

mod common;

use common::*;
use serde_json::Value;
use task_runtime_conformance::verifier::verify;

fn cases() -> Value {
    read_json(&fixtures().join("bundles/cases.json"))
}

#[test]
fn every_case_gives_its_exit_status_and_its_axes() {
    let all = cases();
    let mut failures = Vec::new();
    for case in all["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("a name");
        let dir = tempfile::tempdir().expect("a temporary directory");
        let bundle = copy_bundle(case["base"].as_str().expect("a base"), dir.path());
        for edit in case["tamper"].as_array().into_iter().flatten() {
            tamper(&bundle, edit);
        }
        let inputs = inputs_of(case, &all, dir.path());
        let report = serde_json::to_value(verify(&bundle, &inputs)).expect("the report serializes");
        for (pointer, expected) in case["expect"].as_object().expect("expectations") {
            let found = report.pointer(pointer).unwrap_or(&Value::Null);
            if found != expected {
                failures.push(format!(
                    "{name}: {pointer} is {found}, expected {expected}\n  schema {} chain {}",
                    report["schema"], report["chain"]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_case_names_a_committed_bundle_and_has_a_distinct_name() {
    let all = cases();
    let mut names = std::collections::BTreeSet::new();
    for case in all["cases"].as_array().expect("cases") {
        assert!(names.insert(case["name"].as_str().expect("a name")));
        assert!(fixtures()
            .join("bundles")
            .join(case["base"].as_str().expect("a base"))
            .join("manifest.json")
            .is_file());
    }
}
