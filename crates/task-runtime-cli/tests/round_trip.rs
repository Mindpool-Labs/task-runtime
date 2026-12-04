//! The command line against a real daemon. Each run gets one end of a kernel Unix socket pair, and
//! the daemon reads the credentials of the peer from the kernel.

#[path = "../../task-runtime-daemon/tests/support/mod.rs"]
mod support;

use clap::Parser;
use serde_json::{json, Value};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use support::*;
use task_runtime_cli::args::Cli;
use task_runtime_cli::commands::{run, EXIT_OK, EXIT_REFUSED};

/// What one run of the command line wrote, and its exit status.
struct Ran {
    status: u8,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(self.out.trim_end()).expect("one JSON line")
    }
}

/// Runs the command line with `--json` over a new connection to the daemon.
async fn cli(daemon: &Daemon, list: &[&str]) -> Ran {
    let stream = daemon.connect_std().await;
    let mut full = vec!["task-runtime".to_owned(), "--json".to_owned()];
    full.extend(list.iter().map(|item| (*item).to_owned()));
    tokio::task::spawn_blocking(move || {
        let cli = Cli::try_parse_from(full).expect("the command line parses");
        let slot = Mutex::new(Some(stream));
        let connect = |_: &std::path::Path| -> std::io::Result<UnixStream> {
            slot.lock()
                .expect("the slot")
                .take()
                .ok_or_else(|| std::io::Error::other("one connection per run"))
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = run(cli, &connect, &mut out, &mut err);
        Ran {
            status,
            out: String::from_utf8(out).expect("text"),
            err: String::from_utf8(err).expect("text"),
        }
    })
    .await
    .expect("the run ends")
}

async fn ok(daemon: &Daemon, list: &[&str]) -> Value {
    let ran = cli(daemon, list).await;
    assert_eq!(ran.status, EXIT_OK, "{list:?}: {} {}", ran.out, ran.err);
    ran.json()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_the_kernel_peer() {
    let mut daemon = Daemon::start().await;
    let status = ok(&daemon, &["status"]).await;
    assert_eq!(status["peer"]["uid"], json!(daemon.uid));
    assert_eq!(ok(&daemon, &["health"]).await, json!({"serving": true}));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_exits_with_one_and_carries_the_reason() {
    let mut daemon = Daemon::start().await;
    daemon.write_role_map(&role_map_for(daemon.uid, r#"["audit_consumer"]"#));
    let ran = cli(&daemon, &["recover"]).await;
    assert_eq!(ran.status, EXIT_REFUSED);
    assert_eq!(
        ran.json()["error"]["reason_code"],
        json!("AUTH_ROLE_DENIED")
    );

    daemon.write_role_map(&role_map_for(daemon.uid.wrapping_add(1), ALL_ROLES));
    let ran = cli(&daemon, &["status"]).await;
    assert_eq!(ran.status, EXIT_REFUSED, "{}", ran.err);
    assert_eq!(
        ran.json()["error"]["reason_code"],
        json!("AUTH_PEER_UNMAPPED")
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_runs_through_the_command_line_to_a_verified_bundle() {
    let mut daemon = Daemon::start().await;
    let root = daemon.root.clone();
    let path = |name: &str| root.join(name).to_string_lossy().into_owned();

    let accepted = ok(
        &daemon,
        &[
            "profile",
            "accept",
            PROFILE_ID,
            "1.0.0",
            "--provenance",
            "administrator",
            "--key",
            "accept-1",
        ],
    )
    .await;
    assert_eq!(accepted["decision"], json!("accepted"));
    let listed = ok(&daemon, &["profile", "list"]).await;
    assert_eq!(listed["profiles"][0]["current"], accepted);

    std::fs::write(root.join("input.json"), input_text(2)).expect("the input file");
    let task = task_id(2);
    let created = ok(
        &daemon,
        &[
            "task",
            "create",
            "--task-id",
            task.as_str(),
            "--org",
            ORG,
            "--workflow",
            "change-review",
            "--workflow-version",
            "1",
            "--input",
            &path("input.json"),
            "--trigger-kind",
            "person",
            "--trigger-ref",
            "person:operator-1",
            "--retention-class",
            "default",
        ],
    )
    .await;
    assert_eq!(created["state"], json!("Ready"));
    std::fs::write(
        root.join("grant.json"),
        serde_json::to_vec(&grant_params(2)).expect("the grant serializes"),
    )
    .expect("the grant file");
    ok(&daemon, &["task", "grant", "--file", &path("grant.json")]).await;
    let started = ok(&daemon, &["task", "start", task.as_str()]).await;
    assert_eq!(started["state"], json!("Running"));

    std::fs::write(
        root.join("proposal.json"),
        serde_json::to_vec(&proposal(42)).expect("the proposal serializes"),
    )
    .expect("the proposal file");
    let evaluation = ok(
        &daemon,
        &[
            "authority",
            "evaluate",
            task.as_str(),
            "--adapter",
            "merge_change",
            "--proposal",
            &path("proposal.json"),
        ],
    )
    .await;
    assert_eq!(evaluation["approval_required"], json!(true));

    // The harness of the task proposes the action through its bridge, not the command line.
    daemon
        .runtime
        .propose_action(&task, 1, proposal(42), "merge_change", "req-cli-42")
        .await
        .expect("the proposal is recorded");

    let pending = ok(&daemon, &["approval", "list", "--org", ORG]).await;
    let approval = pending["approvals"][0]["approval_id"]
        .as_str()
        .expect("one approval")
        .to_owned();
    let view = ok(&daemon, &["approval", "show", &approval]).await;
    let nonce = view["nonce"].as_str().expect("a nonce").to_owned();
    let approved = ok(
        &daemon,
        &[
            "approval",
            "approve",
            &approval,
            "--nonce",
            &nonce,
            "--key",
            "approve-1",
        ],
    )
    .await;
    assert_eq!(approved["approval_id"], json!(approval));

    let shown = ok(&daemon, &["task", "show", task.as_str()]).await;
    assert_eq!(shown["attempts"].as_array().map(Vec::len), Some(1));
    let tasks = ok(&daemon, &["task", "list", "--org", ORG]).await;
    assert_eq!(tasks["tasks"].as_array().map(Vec::len), Some(1));

    let exported = ok(
        &daemon,
        &[
            "evidence",
            "export",
            task.as_str(),
            "--name",
            "cli-bundle",
            "--sign-with",
            "audit-key-1",
        ],
    )
    .await;
    let bundle = exported["path"].as_str().expect("a path").to_owned();
    let trust = fixture("trust/keys.toml");
    let verified = cli(
        &daemon,
        &[
            "evidence",
            "verify",
            &bundle,
            "--at",
            NOW,
            "--trust",
            &trust.to_string_lossy(),
        ],
    )
    .await;
    let report = verified.json();
    assert_eq!(report["chain"]["result"], json!("valid"), "{report}");
    assert_eq!(report["signature"]["result"], json!("valid"), "{report}");

    let backup = path("backup-1");
    ok(&daemon, &["backup", &backup]).await;
    let checked = ok(&daemon, &["backup", "--verify", &backup]).await;
    assert!(checked.is_object());
    let begin = cli(&daemon, &["restore", "begin"]).await;
    assert_eq!(begin.status, EXIT_REFUSED, "no restore is pending");

    let cancelled = ok(&daemon, &["task", "cancel", task.as_str()]).await;
    assert_eq!(cancelled["task_id"], json!(task));
    ok(&daemon, &["recover"]).await;
    let withdrawn = ok(
        &daemon,
        &[
            "profile",
            "withdraw",
            PROFILE_ID,
            "1.0.0",
            "--key",
            "withdraw-1",
        ],
    )
    .await;
    assert_eq!(withdrawn["decision"], json!("withdrawn"));
    daemon.shutdown().await;
}
