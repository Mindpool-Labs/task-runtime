//! The `task-runtime` program: its parsing, its exit statuses, and the offline evidence verifier.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const AT: &str = "2026-11-28T12:00:00.000+00:00";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn text(path: &Path) -> String {
    path.to_str().expect("a text path").to_owned()
}

fn run(args: &[String], socket: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_task-runtime"));
    command.args(args).env_remove("TASK_RUNTIME_SOCKET");
    if let Some(socket) = socket {
        command.env("TASK_RUNTIME_SOCKET", socket);
    }
    command.output().expect("the command runs")
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|item| (*item).to_owned()).collect()
}

fn verify_args(bundle: &Path) -> Vec<String> {
    vec![
        "evidence".to_owned(),
        "verify".to_owned(),
        text(bundle),
        "--at".to_owned(),
        AT.to_owned(),
        "--trust".to_owned(),
        text(&fixtures().join("trust/keys.toml")),
        "--history".to_owned(),
        text(&fixtures().join("trust/status-history.json")),
    ]
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the directory is made");
    for entry in std::fs::read_dir(from).expect("the directory reads") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("the file is copied");
        }
    }
}

#[test]
fn help_succeeds_and_a_bad_command_line_exits_with_two() {
    assert_eq!(run(&args(&["--help"]), None).status.code(), Some(0));
    assert_eq!(run(&args(&["task", "--help"]), None).status.code(), Some(0));
    assert_eq!(
        run(&args(&["no-such-command"]), None).status.code(),
        Some(2)
    );
    assert_eq!(run(&args(&["task", "start"]), None).status.code(), Some(2));
    assert_eq!(
        run(&args(&["profile", "accept", "p", "1", "--key", "k"]), None)
            .status
            .code(),
        Some(2),
        "the provenance is required"
    );
}

#[test]
fn an_unreachable_socket_exits_with_three_and_names_the_path() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let socket = dir.path().join("absent.sock");
    let output = run(&args(&["status"]), Some(&socket));
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8(output.stderr).expect("text");
    assert!(stderr.contains("absent.sock"), "{stderr}");

    let output = run(
        &args(&["--socket", &text(&socket), "--json", "task", "show", "t"]),
        None,
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "a malformed identifier is refused before the socket opens"
    );
}

#[test]
fn a_local_input_that_cannot_be_read_exits_with_two() {
    let output = run(
        &args(&["task", "grant", "--file", "/nonexistent/grant.json"]),
        None,
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn the_offline_verifier_accepts_a_signed_bundle_and_refuses_a_tampered_one() {
    let mut list = verify_args(&fixtures().join("bundles/signed-dispatch"));
    list.push("--json".to_owned());
    let output = run(&list, None);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON report");
    assert_eq!(report["exit_status"], 0);
    assert_eq!(report["signature"]["result"], "valid");

    let output = run(
        &verify_args(&fixtures().join("bundles/signed-dispatch")),
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    let plain = String::from_utf8(output.stdout).expect("text");
    assert!(plain.trim_end().ends_with("exit status   0"), "{plain}");

    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = dir.path().join("signed-dispatch");
    copy_tree(&fixtures().join("bundles/signed-dispatch"), &bundle);
    let record = bundle.join("records/actions/000001.json");
    let mut bytes = std::fs::read(&record).expect("the record reads");
    let find = b"\"adapter_version\":\"";
    let at = bytes
        .windows(find.len())
        .position(|window| window == find)
        .expect("the record names its adapter version")
        + find.len();
    bytes[at] += 1;
    std::fs::write(&record, bytes).expect("the record is changed");
    let output = run(&verify_args(&bundle), None);
    assert_eq!(output.status.code(), Some(2), "a tampered bundle");
}

#[test]
fn the_offline_verifier_refuses_a_bad_instant_or_anchor() {
    let mut list = verify_args(&fixtures().join("bundles/signed-dispatch"));
    list[4] = "yesterday".to_owned();
    assert_eq!(run(&list, None).status.code(), Some(2));
    let mut list = verify_args(&fixtures().join("bundles/signed-dispatch"));
    list.push("--expected-head".to_owned());
    list.push("x".to_owned());
    assert_eq!(run(&list, None).status.code(), Some(2));
}

#[test]
fn a_backup_that_does_not_exist_fails_the_offline_check() {
    let output = run(&args(&["backup", "--verify", "/nonexistent/backup"]), None);
    assert_eq!(output.status.code(), Some(1));
}
