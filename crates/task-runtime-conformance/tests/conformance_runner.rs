//! The conformance runner binary: every case passes, `--case` selects cases, the JSON form is one
//! canonical object that matches the committed schema, and a refused command line exits with 2.

mod common;

use common::schema::{load, validate};
use common::*;
use serde_json::{json, Value};
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_task-runtime-conformance"))
        .args(args)
        .output()
        .expect("the runner starts")
}

fn fixtures_arg() -> String {
    fixtures()
        .canonicalize()
        .expect("the fixtures resolve")
        .display()
        .to_string()
}

fn json_of(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("the output is JSON")
}

#[test]
fn every_case_passes_and_the_json_report_matches_the_schema() {
    let fixtures = fixtures_arg();
    let output = run(&["--fixtures", &fixtures, "--json"]);
    let report = json_of(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let cases = report["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 31);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(case["id"], json!(format!("CONF-{:03}", index + 1)));
        assert_eq!(case["status"], json!("passed"), "{case}");
        assert!(case["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()));
    }
    assert_eq!(
        report["summary"],
        json!({"total": 31, "passed": 31, "failed": 0})
    );
    let errors = validate(&load("conformance-report-v1.schema.json"), &report);
    assert!(errors.is_empty(), "{errors:?}");

    // The output is the canonical form of the report, followed by one line feed.
    let mut canonical = task_runtime_core::canonical::bytes(&report).expect("canonical bytes");
    canonical.push(b'\n');
    assert_eq!(output.stdout, canonical);
    assert!(output.stderr.is_empty());
}

#[test]
fn the_case_flag_selects_cases_in_identifier_order() {
    let fixtures = fixtures_arg();
    let output = run(&[
        "--fixtures",
        &fixtures,
        "--json",
        "--case",
        "CONF-019",
        "--case",
        "CONF-005",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let report = json_of(&output);
    let ids: Vec<&str> = report["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter_map(|case| case["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["CONF-005", "CONF-019"]);
    assert_eq!(report["summary"]["total"], json!(2));
}

#[test]
fn the_text_form_names_each_case_and_ends_with_a_summary() {
    let fixtures = fixtures_arg();
    let output = run(&["--fixtures", &fixtures, "--case", "CONF-007"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).expect("the text is UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("CONF-007 pass: "), "{text}");
    assert_eq!(lines[1], "summary: 1 total, 1 passed, 0 failed");
}

#[test]
fn an_unknown_case_or_a_missing_fixture_directory_exits_with_two() {
    let fixtures = fixtures_arg();
    let unknown = run(&["--fixtures", &fixtures, "--case", "CONF-099"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("CONF-099"));

    let dir = tempfile::tempdir().expect("a temporary directory");
    let empty = dir.path().display().to_string();
    let missing = run(&["--fixtures", &empty, "--case", "CONF-001"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());

    let absent = dir.path().join("absent").display().to_string();
    assert_eq!(run(&["--fixtures", &absent]).status.code(), Some(2));
    assert_eq!(run(&["--unknown-flag"]).status.code(), Some(2));
}

#[test]
fn the_default_fixture_directory_is_relative_to_the_working_directory() {
    let root = fixtures().canonicalize().expect("the fixtures resolve");
    let output = Command::new(env!("CARGO_BIN_EXE_task-runtime-conformance"))
        .current_dir(root.parent().expect("the repository root"))
        .args(["--case", "CONF-005", "--json"])
        .output()
        .expect("the runner starts");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json_of(&output)["summary"]["passed"], json!(1));
}
