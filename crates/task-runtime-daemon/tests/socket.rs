//! The local API over kernel Unix sockets: the peer-credential role check, the frame bounds, the
//! connection limits, the shutdown, and a task from its creation to its evidence bundle.

mod support;

use serde_json::{json, Value};
use std::time::Duration;
use support::*;
use task_runtime_conformance::verifier::report::AxisResult;
use task_runtime_conformance::verifier::{verify, VerifierInputs};
use task_runtime_core::local_api::{Call, Empty, MAX_FRAME_BYTES};
use task_runtime_daemon::server::ServeOptions;
use task_runtime_runtime::runtime::Principal;

#[tokio::test]
async fn health_and_status_answer_over_the_socket() {
    let mut daemon = Daemon::start().await;
    assert_eq!(
        daemon.ok("health", json!({})).await,
        json!({"serving": true})
    );
    let status = daemon.ok("status", json!({})).await;
    assert_eq!(status["peer"]["uid"], json!(daemon.uid));
    assert_eq!(status["peer"]["roles"].as_array().map(Vec::len), Some(6));
    assert_eq!(status["restore_pending"], json!(false));
    assert_eq!(
        status["database_epoch"],
        json!("db_00000000000000000000000000000001")
    );

    let mut client = daemon.connect().await;
    let typed = client.typed(Call::Status(Empty {})).await;
    assert!(typed.ok);
    daemon.shutdown().await;
}

#[tokio::test]
async fn an_unmapped_peer_is_refused_and_closed() {
    let mut daemon = Daemon::start().await;
    daemon.write_role_map(&role_map_for(daemon.uid.wrapping_add(1), ALL_ROLES));
    let mut client = daemon.connect().await;
    // The refusal arrives before the peer writes a frame.
    let answer = client.read().await.expect("a refusal");
    assert_eq!(answer.id, None);
    assert_eq!(reason(&answer), "AUTH_PEER_UNMAPPED");
    assert!(client.read().await.is_none(), "the connection closes");
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_peer_removed_from_the_map_is_refused_at_its_next_frame() {
    let mut daemon = Daemon::start().await;
    let mut client = daemon.connect().await;
    assert!(client.call("health", json!({})).await.ok);
    daemon.write_role_map(&role_map_for(daemon.uid.wrapping_add(1), ALL_ROLES));
    let answer = client.call("health", json!({})).await;
    assert_eq!(reason(&answer), "AUTH_PEER_UNMAPPED");
    assert!(client.read().await.is_none(), "the connection closes");
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_mapped_peer_without_the_role_is_denied_and_stays_connected() {
    let mut daemon = Daemon::start().await;
    daemon.write_role_map(&role_map_for(daemon.uid, r#"["audit_consumer"]"#));
    let mut client = daemon.connect().await;
    let denied = client.call("task.create", create_params(1)).await;
    assert_eq!(reason(&denied), "AUTH_ROLE_DENIED");
    let denied = client
        .call("backup", json!({"dest": "/nonexistent/b"}))
        .await;
    assert_eq!(reason(&denied), "AUTH_ROLE_DENIED");
    let listed = client.call("task.list", json!({"org_id": ORG})).await;
    assert!(listed.ok, "an audit consumer reads the tasks");
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_profile_call_without_the_role_gets_one_refusal_in_either_restore_state() {
    let mut daemon = Daemon::start().await;
    let accept = json!({
        "profile_id": PROFILE_ID,
        "profile_version": "1.0.0",
        "provenance": "administrator",
        "idempotency_key": "accept-r",
    });
    let withdraw = json!({
        "profile_id": PROFILE_ID,
        "profile_version": "1.0.0",
        "idempotency_key": "withdraw-r",
    });
    let marker = daemon.root.join("state").join("restore-pending.json");
    daemon.write_role_map(&role_map_for(daemon.uid, r#"["audit_consumer"]"#));
    for pending in [false, true] {
        if pending {
            std::fs::write(&marker, b"{}").expect("the marker is written");
        }
        let denied = daemon.call("profile.accept", accept.clone()).await;
        assert_eq!(reason(&denied), "AUTH_ROLE_DENIED", "pending {pending}");
        let denied = daemon.call("profile.withdraw", withdraw.clone()).await;
        assert_eq!(reason(&denied), "AUTH_ROLE_DENIED", "pending {pending}");
    }
    // A caller with the role learns of the pending restore.
    daemon.write_role_map(&role_map_for(daemon.uid, ALL_ROLES));
    let quarantined = daemon.call("profile.accept", accept).await;
    assert_eq!(reason(&quarantined), "QUARANTINED_RESTORE");
    std::fs::remove_file(&marker).expect("the marker is removed");
    daemon.shutdown().await;
}

#[tokio::test]
async fn the_peer_cannot_name_its_own_identity() {
    let mut daemon = Daemon::start().await;
    let mut client = daemon.connect().await;
    let answer = client.call("status", json!({"uid": 0})).await;
    assert_eq!(reason(&answer), "INPUT_AMBIGUOUS");
    let answer = client.call("task.delete", json!({})).await;
    assert_eq!(reason(&answer), "SCHEMA_UNSUPPORTED");
    assert!(client.call("health", json!({})).await.ok);
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_malformed_frame_is_refused_and_closes_the_connection() {
    let mut daemon = Daemon::start().await;
    for line in [
        &b"not json\n"[..],
        b"{\"v\":1,\"id\":\"1\",\"id\":\"2\",\"method\":\"health\"}\n",
        b"{\"v\":1,\"id\":\"1\",\"method\":\"health\",\"role\":\"issuer\"}\n",
        b"[1]\n",
    ] {
        let mut client = daemon.connect().await;
        client.send_raw(line).await;
        let answer = client.read().await.expect("a refusal");
        assert_eq!(answer.id, None);
        assert_eq!(reason(&answer), "INPUT_AMBIGUOUS");
        assert!(client.read().await.is_none(), "the connection closes");
    }
    let mut client = daemon.connect().await;
    client.send_raw(b"{\"v\":1,\"id\":\"1\"").await;
    drop(client);
    assert!(
        daemon.call("health", json!({})).await.ok,
        "the server still serves"
    );
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_frame_at_the_bound_passes_and_one_past_it_closes_the_connection() {
    let mut daemon = Daemon::start().await;
    let head = br#"{"v":1,"id":"big","method":"health","params":{}}"#;
    let mut line = head.to_vec();
    line.resize(MAX_FRAME_BYTES - 1, b' ');
    line.push(b'\n');
    let mut client = daemon.connect().await;
    client.send_raw(&line).await;
    let answer = client.read().await.expect("an answer");
    assert!(answer.ok, "a frame of exactly the bound is served");

    // One byte more than the bound leaves no room for the line break.
    let mut client = daemon.connect().await;
    let oversized = vec![b' '; MAX_FRAME_BYTES];
    client.send_raw(&oversized).await;
    let answer = client.read().await.expect("a refusal");
    assert_eq!(reason(&answer), "INPUT_AMBIGUOUS");
    assert!(client.read().await.is_none(), "the connection closes");
    daemon.shutdown().await;
}

#[tokio::test]
async fn an_idle_connection_times_out() {
    let mut daemon = Daemon::start_with(|path| ServeOptions {
        read_timeout: Duration::from_millis(200),
        ..ServeOptions::new(path)
    })
    .await;
    let mut client = daemon.connect().await;
    let answer = client.read().await.expect("a refusal");
    assert_eq!(reason(&answer), "INPUT_AMBIGUOUS");
    assert!(client.read().await.is_none());
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_connection_past_the_limit_is_refused() {
    let mut daemon = Daemon::start_with(|path| ServeOptions {
        max_connections: 1,
        ..ServeOptions::new(path)
    })
    .await;
    let mut first = daemon.connect().await;
    assert!(first.call("health", json!({})).await.ok);
    let mut second = daemon.connect().await;
    let answer = second.read().await.expect("a refusal");
    assert_eq!(reason(&answer), "DEPENDENCY_UNAVAILABLE");
    assert!(second.read().await.is_none());
    assert!(first.call("health", json!({})).await.ok);

    // A closed connection gives its slot back.
    drop(first);
    let mut served = false;
    for _ in 0..100 {
        let mut next = daemon.connect().await;
        // A refused connection gets its refusal at once; a served one waits for a frame.
        match tokio::time::timeout(Duration::from_millis(50), next.read()).await {
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(_) => {
                assert!(next.call("health", json!({})).await.ok);
                served = true;
                break;
            }
        }
    }
    assert!(served, "the slot of a closed connection is free again");
    daemon.shutdown().await;
}

#[tokio::test]
async fn shutdown_lets_a_running_call_finish_and_accepts_no_new_connection() {
    let mut daemon = Daemon::start().await;
    let mut open = daemon.connect().await;
    assert!(open.call("health", json!({})).await.ok);
    daemon.shutdown().await;
    assert!(open.read().await.is_none(), "the open connection is closed");
    assert!(daemon.try_connect().await.is_none(), "no new connection");
}

fn bundle_ok(bundle: &std::path::Path) {
    let report = verify(
        bundle,
        &VerifierInputs {
            evaluation_time: at(NOW),
            trust_store: Some(fixture("trust/keys.toml")),
            status_history: None,
            verifier_policy: None,
            expected_head: None,
        },
    );
    assert_eq!(
        report.schema.result,
        AxisResult::Valid,
        "{:?}",
        report.schema
    );
    assert_eq!(report.chain.result, AxisResult::Valid, "{:?}", report.chain);
    assert_eq!(
        report.signature.result,
        AxisResult::Valid,
        "{:?}",
        report.signature
    );
}

#[tokio::test]
async fn a_task_goes_from_creation_through_approval_to_a_verified_bundle() {
    let mut daemon = Daemon::start().await;
    let mut client = daemon.connect().await;

    let profiles = client.call("profile.list", json!({})).await;
    assert!(profiles.ok);
    let accepted = client
        .call(
            "profile.accept",
            json!({
                "profile_id": PROFILE_ID,
                "profile_version": "1.0.0",
                "provenance": "administrator",
                "idempotency_key": "accept-1",
            }),
        )
        .await;
    assert!(accepted.ok, "{:?}", accepted.error);
    let decision = accepted.result.expect("a decision");
    assert_eq!(decision["decision"], json!("accepted"));
    assert_eq!(decision["decided_by"], json!("local:operator-1"));
    let replay = client
        .call(
            "profile.accept",
            json!({
                "profile_id": PROFILE_ID,
                "profile_version": "1.0.0",
                "provenance": "administrator",
                "idempotency_key": "accept-1",
            }),
        )
        .await;
    assert_eq!(replay.result, Some(decision.clone()), "the key replays");
    let shown = daemon
        .ok(
            "profile.show",
            json!({"profile_id": PROFILE_ID, "profile_version": "1.0.0"}),
        )
        .await;
    assert_eq!(shown["current"], decision);

    let task = daemon.ok("task.create", create_params(1)).await;
    assert_eq!(task["state"], json!("Ready"));
    let grant = daemon.ok("task.grant", grant_params(1)).await;
    assert_eq!(grant["task_id"], json!(task_id(1)));
    let started = daemon
        .ok("task.start", json!({"task_id": task_id(1)}))
        .await;
    assert_eq!(started["state"], json!("Running"));

    let evaluation = daemon
        .ok(
            "authority.evaluate",
            json!({"task_id": task_id(1), "adapter_id": "merge_change", "proposal": proposal(42)}),
        )
        .await;
    assert_eq!(evaluation["approval_required"], json!(true));

    // The harness of the task proposes the action through its bridge, not the local API.
    let attempt = daemon
        .runtime
        .propose_action(&task_id(1), 1, proposal(42), "merge_change", "req-42")
        .await
        .expect("the proposal is recorded");

    let pending = daemon.ok("approval.list", json!({"org_id": ORG})).await;
    let list = pending["approvals"].as_array().expect("a list");
    assert_eq!(list.len(), 1);
    let approval_id = list[0]["approval_id"].clone();
    assert_eq!(list[0]["action_id"], json!(attempt.action_id));
    assert!(list[0].get("nonce").is_none(), "a list holds no nonce");
    let view = daemon
        .ok("approval.show", json!({"approval_id": approval_id}))
        .await;
    let nonce = view["nonce"].as_str().expect("a nonce").to_owned();

    let wrong = daemon
        .call(
            "approval.approve",
            json!({"approval_id": approval_id, "nonce": "wrong", "idempotency_key": "approve-1"}),
        )
        .await;
    assert!(!wrong.ok, "a wrong nonce is refused");
    let approved = daemon
        .ok(
            "approval.approve",
            json!({"approval_id": approval_id, "nonce": nonce, "idempotency_key": "approve-2"}),
        )
        .await;
    assert_eq!(approved["approval_id"], approval_id);

    let shown = daemon.ok("task.show", json!({"task_id": task_id(1)})).await;
    assert_eq!(shown["task"]["task_id"], json!(task_id(1)));
    assert_eq!(shown["attempts"].as_array().map(Vec::len), Some(1));
    assert_eq!(shown["grants"].as_array().map(Vec::len), Some(1));
    let binding = daemon
        .ok(
            "authority.binding",
            json!({"task_id": task_id(1), "action_id": attempt.action_id}),
        )
        .await;
    assert!(binding.is_object());
    let tasks = daemon.ok("task.list", json!({"org_id": ORG})).await;
    assert_eq!(tasks["tasks"].as_array().map(Vec::len), Some(1));

    let exported = daemon
        .ok(
            "evidence.export",
            json!({"task_id": task_id(1), "name": "bundle-1", "sign_with": "audit-key-1"}),
        )
        .await;
    let path = std::path::PathBuf::from(exported["path"].as_str().expect("a path"));
    assert!(path.starts_with(&daemon.bundles));
    bundle_ok(&path);

    let cancelled = daemon
        .ok("task.cancel", json!({"task_id": task_id(1)}))
        .await;
    assert_eq!(cancelled["task_id"], json!(task_id(1)));

    let recovered = daemon.ok("recover", json!({})).await;
    assert!(recovered["manual"].is_array());
    let dest = daemon.root.join("backup-1");
    let backup = daemon
        .ok("backup", json!({"dest": dest.to_string_lossy()}))
        .await;
    assert!(backup["manifest"].is_object());
    assert!(dest.join("manifest.json").is_file());
    let begin = daemon.call("restore.begin", json!({})).await;
    assert_eq!(reason(&begin), "INPUT_AMBIGUOUS", "no restore is pending");

    let withdrawn = daemon
        .ok(
            "profile.withdraw",
            json!({"profile_id": PROFILE_ID, "profile_version": "1.0.0", "idempotency_key": "w-1"}),
        )
        .await;
    assert_eq!(withdrawn["decision"], json!("withdrawn"));
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_relative_backup_destination_is_refused() {
    let mut daemon = Daemon::start().await;
    let answer = daemon.call("backup", json!({"dest": "relative/b"})).await;
    assert_eq!(reason(&answer), "INPUT_AMBIGUOUS");
    // The runtime itself still refuses an unmapped principal that never reached the socket.
    let refused = daemon
        .runtime
        .status(&Principal {
            uid: daemon.uid.wrapping_add(1),
        })
        .await
        .expect_err("an unmapped principal");
    assert_eq!(refused.reason_code.to_string(), "AUTH_PEER_UNMAPPED");
    let value: Value = daemon.ok("health", json!({})).await;
    assert_eq!(value["serving"], json!(true));
    daemon.shutdown().await;
}

#[tokio::test]
async fn organization_methods_check_role_and_scope_on_every_call() {
    let mut d = Daemon::start().await;
    let mut client = d.connect().await;
    let apply =
        json!({"bundle_json":" ".repeat(65537),"signature":{"key_id":"test","signature_hex":"00"}});
    assert_eq!(
        reason(&client.call("org_policy.apply", apply.clone()).await),
        "INPUT_AMBIGUOUS"
    );
    d.write_role_map(&role_map_for(d.uid, r#"["audit_consumer"]"#));
    assert_eq!(
        reason(&client.call("org_policy.apply", apply).await),
        "AUTH_ROLE_DENIED"
    );
    assert_eq!(reason(&client.call("org_policy.clear_restore_fence",json!({"org_id":ORG,"database_epoch":"db_00000000000000000000000000000001","policy_revision":2})).await),"AUTH_ROLE_DENIED");
    for method in ["org_policy.show", "org_budget.snapshot"] {
        assert!(client.call(method, json!({})).await.ok);
        assert_eq!(
            reason(
                &client
                    .call(
                        method,
                        json!({"org_id":"org_ffffffffffffffffffffffffffffffff"})
                    )
                    .await
            ),
            "AUTH_ROLE_DENIED"
        );
    }
    d.write_role_map(&role_map_for(d.uid, r#"["issuer"]"#));
    assert_eq!(
        reason(&client.call("org_budget.snapshot", json!({})).await),
        "AUTH_ROLE_DENIED"
    );
    d.shutdown().await;
}
