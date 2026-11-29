//! The command: its exit status, its report, and its handling of a fault in the command line.

mod common;

use common::*;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};
use task_runtime_core::canonical;
use task_runtime_core::strict_json::{self, StrictMode};

const AT: &str = "2026-11-28T12:00:00.000+00:00";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_task-runtime-verify"))
        .args(args)
        .output()
        .expect("the command runs")
}

fn path(path: &Path) -> String {
    path.to_str().expect("a text path").to_owned()
}

fn bundle_args(bundle: &str) -> Vec<String> {
    let trust = path(&fixtures().join("trust/keys.toml"));
    let history = path(&fixtures().join("trust/status-history.json"));
    vec![
        path(&fixtures().join("bundles").join(bundle)),
        "--at".to_owned(),
        AT.to_owned(),
        "--trust".to_owned(),
        trust,
        "--history".to_owned(),
        history,
    ]
}

fn run_with(args: Vec<String>) -> Output {
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&borrowed)
}

#[test]
fn a_bundle_that_verifies_exits_with_zero_and_writes_one_canonical_object() {
    let mut args = bundle_args("signed-dispatch");
    args.push("--json".to_owned());
    let output = run_with(args);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).expect("text");
    let body = text
        .strip_suffix('\n')
        .expect("one line feed ends the report");
    let report: Value = strict_json::from_slice(body.as_bytes(), StrictMode::NoFloats)
        .expect("the strict parser reads the report");
    assert_eq!(
        canonical::bytes(&report).expect("canonical"),
        body.as_bytes()
    );
    assert_eq!(report["schema_version"], "1");
    assert_eq!(report["exit_status"], 0);
    assert_eq!(report["signature"]["result"], "valid");
    assert_eq!(report["key_trust"]["result"], "valid");
    assert_eq!(
        report["external_inputs"]["verifier_policy_digest"],
        Value::Null
    );
    assert!(report["external_inputs"]["trust_store_digest"].is_string());
    assert_eq!(report["external_inputs"]["anchor"], Value::Null);
    assert_eq!(report["external_inputs"]["evaluation_time"], AT);
    assert_eq!(
        report["dispatches"].as_array().expect("dispatches").len(),
        1
    );
}

#[test]
fn the_text_form_ends_with_the_exit_status() {
    let output = run_with(bundle_args("unsigned-dispatch"));
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).expect("text");
    assert!(text.trim_end().ends_with("exit status   0"), "{text}");
}

#[test]
fn a_tampered_bundle_exits_with_two_and_the_report_says_so() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = copy_bundle("unsigned-dispatch", dir.path());
    tamper(
        &bundle,
        &serde_json::json!({"op": "flip_byte", "path": "records/actions/000001.json", "find": "\"adapter_version\":\""}),
    );
    let mut args = bundle_args("unsigned-dispatch");
    args[0] = path(&bundle);
    args.push("--json".to_owned());
    let output = run_with(args);
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).expect("a report");
    assert_eq!(report["exit_status"], 2);
    assert_eq!(report["schema"]["result"], "invalid");
}

#[test]
fn an_anchor_on_the_command_line_reaches_the_report() {
    let rows = rows_of(&fixtures().join("bundles/unsigned-dispatch"));
    let (seq, hash) = rows.last().expect("a row");
    let mut args = bundle_args("unsigned-dispatch");
    args.push("--expected-head".to_owned());
    args.push(format!("{seq}:{hash}"));
    args.push("--json".to_owned());
    let output = run_with(args);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("a report");
    assert_eq!(report["freshness"]["result"], "valid");
    assert_eq!(report["completeness"]["result"], "unknown");
    assert_eq!(report["completeness"]["reason_code"], "GAPS_NOT_MARKED");
    assert_eq!(report["external_inputs"]["anchor"], format!("{seq}:{hash}"));
}

#[test]
fn a_fault_in_the_command_line_exits_with_five_and_not_with_two() {
    let bundle = path(&fixtures().join("bundles/unsigned-dispatch"));
    let wrong_suite = format!("5:sha-512:{}", "0".repeat(64));
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec![&bundle],
        vec![&bundle, "--at", "yesterday"],
        vec![&bundle, "--at", AT, "--expected-head", "12"],
        vec![&bundle, "--at", AT, "--expected-head", "x:sha-256:00"],
        vec![&bundle, "--at", AT, "--expected-head", &wrong_suite],
        vec![&bundle, "--at", AT, "--unknown"],
        vec![&bundle, "--at", AT, "--trust"],
    ];
    for args in cases {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(5), "{args:?}");
    }
    assert_eq!(run(&["--help"]).status.code(), Some(0));
}

/// Runs the command with a standard stream whose reader has already gone, as when a pipe ends in
/// a command that exits at once.
fn run_with_closed_stream(args: Vec<String>, closed_stderr: bool) -> Option<i32> {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_task-runtime-verify"));
    command.args(args);
    if closed_stderr {
        command.stderr(writer);
    } else {
        command.stdout(writer);
    }
    command.status().expect("the command runs").code()
}

#[test]
fn a_closed_output_stream_never_changes_the_exit_status() {
    let text = bundle_args("unsigned-dispatch");
    assert_eq!(run_with_closed_stream(text, false), Some(0));
    let mut json = bundle_args("unsigned-dispatch");
    json.push("--json".to_owned());
    assert_eq!(run_with_closed_stream(json, false), Some(0));
    let mut tampered = bundle_args("unsigned-dispatch");
    tampered.push("--policy".to_owned());
    tampered.push(path(&fixtures().join("trust/verifier-policy.json")));
    tampered.push("--expected-head".to_owned());
    tampered.push(format!("1:sha-256:{}", "a".repeat(64)));
    assert_eq!(run_with_closed_stream(tampered, false), Some(2));
    let usage = vec![
        "bundle".to_owned(),
        "--at".to_owned(),
        "yesterday".to_owned(),
    ];
    assert_eq!(run_with_closed_stream(usage, true), Some(5));
}

#[test]
fn a_file_name_with_control_characters_adds_no_line_to_the_text_form() {
    let dir = tempfile::tempdir().expect("a directory");
    let bundle = copy_bundle("unsigned-dispatch", dir.path());
    std::fs::write(bundle.join("x\nexit status   0\n\u{1b}[2Jy"), b"").expect("a file");
    let mut args = bundle_args("unsigned-dispatch");
    args[0] = path(&bundle);
    let output = run_with(args);
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stdout).expect("text");
    assert!(!text.contains('\u{1b}'), "{text:?}");
    let names = [
        "schema",
        "chain",
        "signature",
        "key_trust",
        "freshness",
        "completeness",
        "dispatch",
        "exit status",
    ];
    for line in text.lines() {
        assert!(names.iter().any(|name| line.starts_with(name)), "{line:?}");
    }
    let statuses: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("exit status"))
        .collect();
    assert_eq!(statuses, ["exit status   2"]);
}
