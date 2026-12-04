//! The command line model: each subcommand parses to the method and parameters that it sends.

use clap::Parser;
use std::path::Path;
use task_runtime_cli::args::{
    ApprovalCommand, Cli, Command, EvidenceCommand, ProfileCommand, Provenance, ReconcileCommand,
    RestoreCommand, TaskCommand, DEFAULT_SOCKET,
};

fn parse(list: &[&str]) -> Cli {
    let mut full = vec!["task-runtime"];
    full.extend_from_slice(list);
    Cli::try_parse_from(full).expect("the command line parses")
}

#[test]
fn the_socket_and_json_flags_are_global() {
    let cli = parse(&["status", "--json", "--socket", "/run/x.sock"]);
    assert!(cli.json);
    assert_eq!(cli.socket, Path::new("/run/x.sock"));
    assert!(matches!(cli.command, Command::Status));
}

#[test]
fn an_explicit_socket_flag_names_the_path() {
    // The variable may be set in the shell that runs the tests, so only the flag form is pinned.
    let cli = parse(&["--socket", DEFAULT_SOCKET, "health"]);
    assert_eq!(cli.socket, Path::new(DEFAULT_SOCKET));
}

#[test]
fn profile_subcommands_parse() {
    let cli = parse(&[
        "profile",
        "accept",
        "prof_00000000000000000000000000000001",
        "1.0.0",
        "--provenance",
        "publisher",
        "--key",
        "k1",
    ]);
    let Command::Profile(ProfileCommand::Accept {
        profile,
        provenance,
        key,
    }) = cli.command
    else {
        panic!("a profile accept");
    };
    assert_eq!(profile.profile_version, "1.0.0");
    assert_eq!(provenance, Provenance::Publisher);
    assert_eq!(key, "k1");
    assert!(matches!(
        parse(&["profile", "list"]).command,
        Command::Profile(ProfileCommand::List)
    ));
}

#[test]
fn task_and_approval_subcommands_parse() {
    let cli = parse(&[
        "task",
        "create",
        "--task-id",
        "task_1",
        "--org",
        "org_1",
        "--workflow",
        "change-review",
        "--workflow-version",
        "1",
        "--input",
        "input.json",
        "--trigger-kind",
        "schedule",
        "--trigger-ref",
        "cron:1",
        "--retention-class",
        "default",
    ]);
    assert!(matches!(
        cli.command,
        Command::Task(TaskCommand::Create {
            workflow_version: 1,
            ..
        })
    ));
    assert!(matches!(
        parse(&["approval", "approve", "apr_1", "--nonce", "n", "--key", "k"]).command,
        Command::Approval(ApprovalCommand::Approve { .. })
    ));
    assert!(Cli::try_parse_from(["task-runtime", "approval", "approve", "apr_1"]).is_err());
}

#[test]
fn evidence_reconcile_and_restore_subcommands_parse() {
    assert!(matches!(
        parse(&[
            "evidence",
            "export",
            "task_1",
            "--name",
            "b1",
            "--sign-with",
            "k"
        ])
        .command,
        Command::Evidence(EvidenceCommand::Export {
            sign_with: Some(_),
            ..
        })
    ));
    assert!(matches!(
        parse(&[
            "evidence",
            "verify",
            "dir",
            "--at",
            "2026-01-01T00:00:00.000+00:00"
        ])
        .command,
        Command::Evidence(EvidenceCommand::Verify(_))
    ));
    assert!(matches!(
        parse(&[
            "reconcile",
            "record",
            "act_1",
            "--outcome",
            "failed",
            "--evidence-ref",
            "r"
        ])
        .command,
        Command::Reconcile(ReconcileCommand::Record { .. })
    ));
    assert!(matches!(
        parse(&["reconcile", "clear-quarantine", "task_1"]).command,
        Command::Reconcile(ReconcileCommand::ClearQuarantine { .. })
    ));
    assert!(matches!(
        parse(&["restore", "prepare", "--backup", "b", "--state-dir", "s"]).command,
        Command::Restore(RestoreCommand::Prepare { .. })
    ));
    assert!(matches!(parse(&["recover"]).command, Command::Recover));
    assert!(matches!(
        parse(&["backup", "/var/backups/one"]).command,
        Command::Backup(_)
    ));
}
