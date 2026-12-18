//! The committed JSON schemas: each parses as a closed draft 2020-12 schema, the committed bundle
//! manifests match the manifest schema, every verifier report of the bundle matrix matches the
//! report schema, and conformance reports match the conformance schema.

mod common;

use common::schema::{check_schema, load, schemas_dir, validate};
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;
use task_runtime_conformance::runner::{
    case_ids, run, CaseReport, CaseStatus, ConformanceReport, Options, ReportError, Summary,
    REPORT_SCHEMA_VERSION,
};
use task_runtime_conformance::verifier::verify;

/// One named change to a document.
type Edit = Box<dyn Fn(&mut Value)>;

const NAMES: [&str; 5] = [
    "evidence-bundle-manifest-v1.schema.json",
    "verifier-report-v1.schema.json",
    "conformance-report-v1.schema.json",
    "bridge-interrupt-v1.schema.json",
    "sub-grant-v1.schema.json",
];

fn committed_manifests() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(fixtures().join("bundles"))
        .expect("the bundle directory reads")
        .flatten()
        .map(|entry| entry.path().join("manifest.json"))
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found
}

#[test]
fn each_schema_is_a_closed_draft_2020_12_schema() {
    let mut listed: Vec<String> = std::fs::read_dir(schemas_dir())
        .expect("the schema directory reads")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    listed.sort();
    let mut expected: Vec<String> = NAMES.iter().map(|name| (*name).to_owned()).collect();
    expected.sort();
    assert_eq!(listed, expected);
    for name in NAMES {
        let schema = load(name);
        assert_eq!(
            schema["$schema"],
            json!("https://json-schema.org/draft/2020-12/schema"),
            "{name}"
        );
        assert_eq!(schema["type"], json!("object"), "{name}");
        assert_eq!(schema["additionalProperties"], json!(false), "{name}");
        assert!(
            schema["$id"].as_str().is_some_and(|id| id.ends_with(name)),
            "{name}"
        );
        check_schema(&schema).unwrap_or_else(|problem| panic!("{name}: {problem}"));
    }
}

#[test]
fn every_digest_member_uses_the_sha_256_pattern() {
    fn walk(node: &Value, name: &str, at: &str) {
        match node {
            Value::Object(map) => {
                if let Some(pattern) = map.get("pattern").and_then(Value::as_str) {
                    if pattern.contains("sha-256") {
                        assert!(
                            pattern == "^sha-256:[0-9a-f]{64}$"
                                || pattern == "^[0-9]+:sha-256:[0-9a-f]{64}$",
                            "{name} {at}: {pattern}"
                        );
                    }
                }
                for (key, child) in map {
                    walk(child, name, &format!("{at}/{key}"));
                }
            }
            Value::Array(list) => list.iter().for_each(|child| walk(child, name, at)),
            _ => {}
        }
    }
    for name in NAMES {
        walk(&load(name), name, "#");
    }
}

#[test]
fn the_committed_manifests_match_the_manifest_schema() {
    let schema = load(NAMES[0]);
    let manifests = committed_manifests();
    assert_eq!(manifests.len(), 5);
    for path in manifests {
        let manifest = read_json(&path);
        let errors = validate(&schema, &manifest);
        assert!(errors.is_empty(), "{}: {errors:?}", path.display());
    }
}

#[test]
fn the_manifest_schema_refuses_a_changed_manifest() {
    let schema = load(NAMES[0]);
    let base = read_json(&fixtures().join("bundles/signed-dispatch/manifest.json"));
    let edits: Vec<(&str, Edit)> = vec![
        ("an unknown member", Box::new(|m| m["extra"] = json!(1))),
        (
            "a missing member",
            Box::new(|m| {
                m.as_object_mut().map(|o| o.remove("task_id"));
            }),
        ),
        (
            "an uppercase digest",
            Box::new(|m| {
                m["manifest_digest"] = json!(format!("sha-256:{}", "A".repeat(64)));
            }),
        ),
        (
            "another digest suite",
            Box::new(|m| {
                m["manifest_digest"] = json!(format!("sha-512:{}", "0".repeat(64)));
            }),
        ),
        (
            "major version 2",
            Box::new(|m| m["schema_version"] = json!("2.0")),
        ),
        (
            "a numeric version",
            Box::new(|m| m["schema_version"] = json!(1)),
        ),
        (
            "a short signature",
            Box::new(|m| m["signature"]["ed25519_hex"] = json!("00")),
        ),
        (
            "a path outside the records",
            Box::new(|m| m["records"][0]["path"] = json!("../x.json")),
        ),
        (
            "a float size",
            Box::new(|m| m["records"][0]["bytes"] = json!(1.5)),
        ),
        (
            "an unknown redaction class",
            Box::new(|m| m["redaction"]["class"] = json!("none")),
        ),
        (
            "an unknown record member",
            Box::new(|m| m["records"][0]["extra"] = json!(true)),
        ),
        (
            "a chain path elsewhere",
            Box::new(|m| m["chain"]["path"] = json!("other.jsonl")),
        ),
        (
            "a chain object with no row",
            Box::new(|m| m["chain"]["rows"] = json!(0)),
        ),
    ];
    for (what, edit) in edits {
        let mut changed = base.clone();
        edit(&mut changed);
        assert!(
            !validate(&schema, &changed).is_empty(),
            "{what} must be refused"
        );
    }
    let mut unsigned = base.clone();
    unsigned["signature"] = Value::Null;
    unsigned["chain"] = Value::Null;
    assert!(
        validate(&schema, &unsigned).is_empty(),
        "a null signature and chain are allowed"
    );
}

#[test]
fn every_verifier_report_of_the_bundle_matrix_matches_the_report_schema() {
    let schema = load(NAMES[1]);
    let all = read_json(&fixtures().join("bundles/cases.json"));
    let mut checked = 0;
    for case in all["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("a name");
        let dir = tempfile::tempdir().expect("a temporary directory");
        let bundle = copy_bundle(case["base"].as_str().expect("a base"), dir.path());
        for edit in case["tamper"].as_array().into_iter().flatten() {
            tamper(&bundle, edit);
        }
        let inputs = inputs_of(case, &all, dir.path());
        let report: Value =
            serde_json::from_slice(&verify(&bundle, &inputs).to_canonical_bytes()).expect("JSON");
        let errors = validate(&schema, &report);
        assert!(errors.is_empty(), "{name}: {errors:?}");
        checked += 1;
    }
    assert!(checked > 100);
}

#[test]
fn the_report_schema_refuses_a_changed_report() {
    let schema = load(NAMES[1]);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = copy_bundle("unsigned-dispatch", dir.path());
    let all = read_json(&fixtures().join("bundles/cases.json"));
    let inputs = inputs_of(&json!({"inputs": {}}), &all, dir.path());
    let base: Value =
        serde_json::from_slice(&verify(&bundle, &inputs).to_canonical_bytes()).expect("JSON");
    assert!(validate(&schema, &base).is_empty());
    assert!(!base["dispatches"]
        .as_array()
        .expect("dispatches")
        .is_empty());
    let edits: Vec<(&str, Edit)> = vec![
        ("exit status 1", Box::new(|r| r["exit_status"] = json!(1))),
        (
            "an unknown axis result",
            Box::new(|r| r["chain"]["result"] = json!("maybe")),
        ),
        (
            "a missing axis",
            Box::new(|r| {
                r.as_object_mut().map(|o| o.remove("freshness"));
            }),
        ),
        (
            "a lowercase reason",
            Box::new(|r| r["completeness"]["reason_code"] = json!("no_anchor")),
        ),
        ("version 2", Box::new(|r| r["schema_version"] = json!("2"))),
        (
            "a not-applicable verdict at dispatch",
            Box::new(|r| {
                r["dispatches"][0]["at_dispatch"]["overall"]["result"] = json!("not_applicable");
            }),
        ),
        (
            "an unknown current status",
            Box::new(|r| {
                r["dispatches"][0]["current_status"]["support"] = json!("supported");
            }),
        ),
        (
            "an extra member",
            Box::new(|r| r["external_inputs"]["extra"] = json!(null)),
        ),
    ];
    for (what, edit) in edits {
        let mut changed = base.clone();
        edit(&mut changed);
        assert!(
            !validate(&schema, &changed).is_empty(),
            "{what} must be refused"
        );
    }
}

#[test]
fn conformance_reports_match_the_conformance_schema() {
    let schema = load(NAMES[2]);
    let report = run(&Options {
        fixtures: fixtures(),
        cases: vec!["CONF-007".to_owned(), "CONF-019".to_owned()],
    })
    .expect("the runner runs");
    let value: Value =
        serde_json::from_slice(&report.to_canonical_bytes().expect("canonical bytes"))
            .expect("JSON");
    let errors = validate(&schema, &value);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(value["summary"]["total"], json!(2));

    let failed = ConformanceReport {
        schema_version: REPORT_SCHEMA_VERSION,
        cases: vec![CaseReport {
            id: "CONF-012".to_owned(),
            status: CaseStatus::Failed,
            detail: "a failure".to_owned(),
        }],
        summary: Summary {
            total: 1,
            passed: 0,
            failed: 1,
        },
    };
    let value: Value =
        serde_json::from_slice(&failed.to_canonical_bytes().expect("canonical bytes"))
            .expect("JSON");
    assert!(validate(&schema, &value).is_empty());
    assert_eq!(value["cases"][0]["status"], json!("failed"));

    for (what, changed) in [
        ("an unknown status", {
            let mut v = value.clone();
            v["cases"][0]["status"] = json!("skipped");
            v
        }),
        ("a malformed identifier", {
            let mut v = value.clone();
            v["cases"][0]["id"] = json!("CONF-12");
            v
        }),
        ("an identifier below the registered cases", {
            let mut v = value.clone();
            v["cases"][0]["id"] = json!("CONF-000");
            v
        }),
        ("an identifier above the registered cases", {
            let mut v = value.clone();
            v["cases"][0]["id"] = json!("CONF-032");
            v
        }),
        ("the former identifier form", {
            let mut v = value.clone();
            v["cases"][0]["id"] = json!(["T", "C-012"].concat());
            v
        }),
        ("a numeric version", {
            let mut v = value.clone();
            v["schema_version"] = json!(1);
            v
        }),
        ("an extra member", {
            let mut v = value.clone();
            v["summary"]["skipped"] = json!(0);
            v
        }),
    ] {
        assert!(
            !validate(&schema, &changed).is_empty(),
            "{what} must be refused"
        );
    }
}

#[test]
fn the_conformance_schema_pins_exactly_the_registered_case_identifiers() {
    let schema = load(NAMES[2]);
    let pinned: Vec<&str> = schema["properties"]["cases"]["items"]["properties"]["id"]["enum"]
        .as_array()
        .expect("the identifiers are an enum")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected: Vec<String> = (1..=31).map(|n| format!("CONF-{n:03}")).collect();
    assert_eq!(pinned, expected);
    assert_eq!(pinned, case_ids());
    assert_eq!(
        schema["properties"]["cases"]["maxItems"],
        json!(pinned.len())
    );
    assert_eq!(schema["properties"]["schema_version"]["const"], json!("1"));
    assert_eq!(
        load(NAMES[1])["properties"]["schema_version"]["const"],
        json!("1"),
        "both report forms carry the version as the string 1"
    );
}

fn case(id: &str, status: CaseStatus) -> CaseReport {
    CaseReport {
        id: id.to_owned(),
        status,
        detail: "a detail".to_owned(),
    }
}

fn report_of(cases: Vec<CaseReport>, summary: (u64, u64, u64)) -> ConformanceReport {
    ConformanceReport {
        schema_version: REPORT_SCHEMA_VERSION,
        cases,
        summary: Summary {
            total: summary.0,
            passed: summary.1,
            failed: summary.2,
        },
    }
}

#[test]
fn a_consumed_report_must_agree_with_its_cases() {
    let sound = report_of(
        vec![
            case("CONF-001", CaseStatus::Passed),
            case("CONF-002", CaseStatus::Passed),
        ],
        (2, 2, 0),
    );
    assert_eq!(sound.check(), Ok(()));
    assert!(sound.all_passed());
    let bytes = sound.to_canonical_bytes().expect("canonical bytes");
    assert_eq!(ConformanceReport::from_slice(&bytes), Ok(sound));

    let lying = report_of(vec![case("CONF-001", CaseStatus::Failed)], (1, 1, 0));
    assert_eq!(lying.check(), Err(ReportError::Summary));
    assert!(
        !lying.all_passed(),
        "a summary with no failure does not hide a failed case"
    );
    for (what, report, expected) in [
        ("no case", report_of(vec![], (0, 0, 0)), ReportError::Empty),
        (
            "an unknown case",
            report_of(vec![case("CONF-999", CaseStatus::Passed)], (1, 1, 0)),
            ReportError::UnknownCase("CONF-999".to_owned()),
        ),
        (
            "a repeated case",
            report_of(
                vec![
                    case("CONF-003", CaseStatus::Passed),
                    case("CONF-003", CaseStatus::Passed),
                ],
                (2, 2, 0),
            ),
            ReportError::Order("CONF-003".to_owned()),
        ),
        (
            "cases out of order",
            report_of(
                vec![
                    case("CONF-004", CaseStatus::Passed),
                    case("CONF-002", CaseStatus::Passed),
                ],
                (2, 2, 0),
            ),
            ReportError::Order("CONF-002".to_owned()),
        ),
        (
            "a total that is too large",
            report_of(vec![case("CONF-001", CaseStatus::Passed)], (2, 1, 0)),
            ReportError::Summary,
        ),
    ] {
        assert_eq!(report.check(), Err(expected.clone()), "{what}");
        assert!(!report.all_passed(), "{what}");
        let bytes = serde_json::to_vec(&report).expect("the report serializes");
        assert_eq!(
            ConformanceReport::from_slice(&bytes),
            Err(expected),
            "{what}"
        );
    }
    for malformed in [
        &br#"{"schema_version":1,"cases":[],"summary":{"total":0,"passed":0,"failed":0}}"#[..],
        br#"{"schema_version":"2","cases":[{"id":"CONF-001","status":"passed","detail":""}],"summary":{"total":1,"passed":1,"failed":0}}"#,
        br#"{"schema_version":"1","schema_version":"1","cases":[{"id":"CONF-001","status":"passed","detail":""}],"summary":{"total":1,"passed":1,"failed":0}}"#,
        br#"{"schema_version":"1","cases":[{"id":"CONF-001","status":"passed","detail":"","extra":0}],"summary":{"total":1,"passed":1,"failed":0}}"#,
    ] {
        assert_eq!(
            ConformanceReport::from_slice(malformed),
            Err(ReportError::Malformed),
            "{}",
            String::from_utf8_lossy(malformed)
        );
    }
}

#[test]
fn review_and_interrupt_fixtures_are_closed() {
    let mut grant: Value =
        serde_json::from_str(include_str!("../../../fixtures/critic-grant.json")).unwrap();
    let mut event: Value =
        serde_json::from_str(include_str!("../../../fixtures/bridge-watermark.json")).unwrap();
    assert_eq!(validate(&load(NAMES[3]), &event), Vec::<String>::new());
    assert_eq!(validate(&load(NAMES[4]), &grant), Vec::<String>::new());
    event["effective_deadline_ms"] = json!(0);
    grant["allowed_action_classes"] = json!(["write"]);
    assert!(!validate(&load(NAMES[3]), &event).is_empty());
    assert!(!validate(&load(NAMES[4]), &grant).is_empty());
}
