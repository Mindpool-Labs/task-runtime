//! Properties of every report: a valid signature never sits beside a key that is not trusted, the
//! evaluation time never changes a value at the marker, and no input makes the verifier panic.

mod common;

use common::*;
use serde_json::Value;
use task_runtime_conformance::verifier::report::{AxisResult, SignatureOutcome};
use task_runtime_conformance::verifier::{verify, VerifierInputs};

fn report_of(case: &Value, defaults: &Value) -> Value {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = copy_bundle(case["base"].as_str().expect("a base"), dir.path());
    for edit in case["tamper"].as_array().into_iter().flatten() {
        tamper(&bundle, edit);
    }
    let inputs = inputs_of(case, defaults, dir.path());
    serde_json::to_value(verify(&bundle, &inputs)).expect("the report serializes")
}

#[test]
fn a_valid_signature_never_sits_beside_a_key_that_is_not_valid() {
    let outcomes = [
        SignatureOutcome::Unsigned,
        SignatureOutcome::Verified,
        SignatureOutcome::Forged,
        SignatureOutcome::KeyUntrusted("a reason".to_owned()),
    ];
    for outcome in &outcomes {
        let (signature, key_trust) = outcome.axes();
        if signature.result == AxisResult::Valid {
            assert_eq!(key_trust.result, AxisResult::Valid, "{outcome:?}");
        }
        if outcome.is_signed() {
            assert_ne!(signature.result, AxisResult::NotApplicable);
        } else {
            assert_eq!(signature.result, AxisResult::NotApplicable);
            assert_eq!(key_trust.result, AxisResult::NotApplicable);
        }
    }
    let all = read_json(&fixtures().join("bundles/cases.json"));
    for case in all["cases"].as_array().expect("cases") {
        let report = report_of(case, &all);
        if report["signature"]["result"] == "valid" {
            assert_eq!(
                report["key_trust"]["result"], "valid",
                "{}: a valid signature needs a trusted key",
                case["name"]
            );
        }
    }
}

#[test]
fn completeness_is_never_valid() {
    // Gaps between two rows of the file are not marked, so no input proves a complete file.
    let all = read_json(&fixtures().join("bundles/cases.json"));
    for case in all["cases"].as_array().expect("cases") {
        let report = report_of(case, &all);
        assert_ne!(
            report["completeness"]["result"], "valid",
            "{}",
            case["name"]
        );
    }
}

#[test]
fn an_unsigned_bundle_never_has_a_valid_signature() {
    let all = read_json(&fixtures().join("bundles/cases.json"));
    for case in all["cases"].as_array().expect("cases") {
        if case["base"].as_str() != Some("signed-dispatch") {
            let report = report_of(case, &all);
            assert_ne!(report["signature"]["result"], "valid", "{}", case["name"]);
            assert_ne!(report["key_trust"]["result"], "valid", "{}", case["name"]);
        }
    }
}

#[test]
fn two_evaluation_times_give_equal_values_at_the_marker() {
    for base in [
        "signed-dispatch",
        "unsigned-dispatch",
        "admin-dispatch",
        "drained-dispatch",
    ] {
        let run = |at: &str| {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let bundle = copy_bundle(base, dir.path());
            let inputs = VerifierInputs {
                evaluation_time: instant(at),
                trust_store: Some(fixtures().join("trust/keys.toml")),
                status_history: Some(fixtures().join("trust/status-history-withdrawn-later.json")),
                verifier_policy: None,
                expected_head: None,
            };
            serde_json::to_value(verify(&bundle, &inputs)).expect("the report serializes")
        };
        let early = run("2026-11-01T00:00:00.000+00:00");
        let late = run("2026-12-31T00:00:00.000+00:00");
        assert_eq!(
            early["dispatches"][0]["at_dispatch"], late["dispatches"][0]["at_dispatch"],
            "{base}"
        );
        assert_ne!(
            early["dispatches"][0]["current_status"], late["dispatches"][0]["current_status"],
            "{base}: the current status reads the evaluation time"
        );
    }
}

#[test]
fn garbage_gives_a_report_and_never_a_panic() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let inputs = VerifierInputs {
        evaluation_time: instant("2026-11-28T12:00:00.000+00:00"),
        trust_store: None,
        status_history: None,
        verifier_policy: None,
        expected_head: None,
    };
    let manifests: [&[u8]; 8] = [
        b"",
        b"{}",
        b"null",
        b"[]",
        b"\"text\"",
        b"{\"schema_version\":\"1.0\"}",
        b"{\"schema_version\":7}",
        &[0xff, 0xfe, 0x00, 0x80],
    ];
    for (index, manifest) in manifests.iter().enumerate() {
        let bundle = dir.path().join(format!("garbage-{index}"));
        std::fs::create_dir_all(&bundle).expect("a directory");
        std::fs::write(bundle.join("manifest.json"), manifest).expect("writes");
        let report = verify(&bundle, &inputs);
        assert!(
            matches!(report.exit_status, 4 | 5),
            "{index}: {}",
            report.exit_status
        );
    }
    assert_eq!(verify(&dir.path().join("missing"), &inputs).exit_status, 5);
    assert_eq!(verify(dir.path(), &inputs).exit_status, 5);
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").expect("writes");
    assert_eq!(verify(&file, &inputs).exit_status, 5);
}
