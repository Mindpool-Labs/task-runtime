//! Session ownership, restart recovery and administrative containment.
mod support;
use neuronedge_os_types::{BootSessionEpoch, ContainmentDisposition, TaskId, TenantId};
use std::sync::Arc;
use support::*;
use task_runtime_core::{
    reason::ReasonCode,
    records::{action_intent::ActionState, action_receipt::OutcomeState},
    state::TaskState,
};
fn refused<T>(result: Result<T, task_runtime_core::error::RuntimeError>, reason: ReasonCode) {
    assert_eq!(
        result.err().expect("operation must be refused").reason_code,
        reason
    );
}

fn boot(n: u32) -> BootSessionEpoch {
    BootSessionEpoch::parse(&format!("boot_{n:032x}")).unwrap()
}
fn tenant() -> TenantId {
    TenantId::parse(ORG).unwrap()
}
fn task(n: u32) -> TaskId {
    TaskId::parse(task_id(n).as_str()).unwrap()
}
fn bind(h: &Harness) {
    let map = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    h.write_role_map(&format!(
        r#"{map}
[[entries]]
uid = 1010
roles = ["harness_bridge"]
person_subject = "local:operator-1"
org_ids = ["{ORG}", "{OTHER_ORG}"]

[[entries]]
uid = 1011
roles = ["runtime_administrator"]
person_subject = "local:other"
org_ids = ["{OTHER_ORG}"]
"#
    ));
}
#[tokio::test]
async fn only_the_bound_peer_can_open_close_and_reopen_before_containment() {
    let f = plain(1).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let p = principal(1010);
    let t = tenant();
    let other = TenantId::parse(OTHER_ORG).unwrap();
    let b = rt.boot_session_epoch().clone();
    let id = task(1);
    for uid in [ISSUER, 1005, 1007] {
        refused(
            rt.open_session(&principal(uid), &t, &id, &b).await,
            if uid == 1005 {
                ReasonCode::AuthorityDenied
            } else {
                ReasonCode::AuthRoleDenied
            },
        );
    }
    refused(
        rt.open_session(&p, &other, &id, &b).await,
        ReasonCode::AuthorityDenied,
    );
    let s = rt.open_session(&p, &t, &id, &b).await.unwrap();
    assert_eq!(s.session_id.as_str().len(), 37);
    refused(
        rt.open_session(&p, &t, &id, &b).await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(
        rt.validate_active_session(&p, &t, &s.session_id, &b)
            .await
            .unwrap(),
        s
    );
    refused(
        rt.validate_active_session(&p, &t, &s.session_id, &boot(2))
            .await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.close_session_cleanly(&principal(1005), &t, &s.session_id, &b)
            .await,
        ReasonCode::AuthorityDenied,
    );
    rt.close_session_cleanly(&p, &t, &s.session_id, &b)
        .await
        .unwrap();
    refused(
        rt.validate_active_session(&p, &t, &s.session_id, &b).await,
        ReasonCode::AuthorityDenied,
    );
    let rt = f.h.restart();
    let next = rt.boot_session_epoch();
    assert!(rt
        .quarantine_unresolved_prior_boot_sessions(next)
        .await
        .unwrap()
        .is_empty());
    let s2 = rt.open_session(&p, &t, &id, next).await.unwrap();
    assert_ne!(s.session_id, s2.session_id);
    refused(
        rt.commit_session_tombstone(&other, &id, &s2.session_id, "test", "operator", next)
            .await,
        ReasonCode::AuthorityDenied,
    );
    let fence = rt
        .commit_session_tombstone(&t, &id, &s2.session_id, "test", "operator", next)
        .await
        .unwrap();
    assert_eq!(fence.disposition, ContainmentDisposition::Draining);
    refused(
        rt.mark_session_tombstone_contained(&other, &s2.session_id)
            .await,
        ReasonCode::AuthorityDenied,
    );
    rt.mark_session_tombstone_contained(&t, &s2.session_id)
        .await
        .unwrap();
    let retry = rt
        .commit_session_tombstone(&t, &id, &s2.session_id, "retry", "other", next)
        .await
        .unwrap();
    assert_eq!(retry.disposition, ContainmentDisposition::Contained);
    assert_eq!(retry.reason, "test");
    assert_eq!(
        rt.quarantine_unresolved_prior_boot_sessions(next)
            .await
            .unwrap(),
        vec![retry]
    );
    refused(
        rt.open_session(&p, &t, &id, next).await,
        ReasonCode::AuthorityDenied,
    );
}
#[tokio::test]
async fn crash_before_fence_blocks_reopen_and_dispatch() {
    let f = plain(2).await;
    bind(&f.h);
    let a = f.approved().await;
    let p = principal(1010);
    let s =
        f.h.runtime
            .open_session(&p, &tenant(), &task(2), f.h.runtime.boot_session_epoch())
            .await
            .unwrap();
    let rt = f.h.restart();
    let next = rt.boot_session_epoch();
    refused(
        rt.open_session(&p, &tenant(), &task(2), next).await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.dispatch(&a.task_id, &a.action_id).await,
        ReasonCode::AuthorityDenied,
    );
    let fences = rt
        .quarantine_unresolved_prior_boot_sessions(next)
        .await
        .unwrap();
    assert_eq!(fences.len(), 1);
    assert_eq!(fences[0].session_id, s.session_id);
    assert_eq!(fences[0].reason, "unresolved_prior_boot_session");
    assert_eq!(fences, rt.list_session_tombstones().await.unwrap());
    refused(
        rt.open_session(&p, &tenant(), &task(2), next).await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.close_session_cleanly(
            &p,
            &tenant(),
            &s.session_id,
            f.h.runtime.boot_session_epoch(),
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.dispatch(&a.task_id, &a.action_id).await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(f.h.target.sent(), 0);
}
#[tokio::test]
async fn only_the_tenant_administrator_can_contain_without_issuer_authority() {
    let f = plain(3).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let id = task_id(3);
    let grants = f.task().grant_ids;
    assert!(!grants.is_empty());
    for uid in [1007, 1010, ISSUER, 1011] {
        refused(
            rt.contain_task_as_admin(&principal(uid), &tenant(), &id)
                .await,
            ReasonCode::AuthRoleDenied,
        );
    }
    refused(
        rt.contain_task_as_admin(&principal(1011), &TenantId::parse(OTHER_ORG).unwrap(), &id)
            .await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(f.task().state, TaskState::Running);
    refused(
        rt.contain_task_as_admin(&principal(RUNTIME_ADMIN), &tenant(), &task_id(99))
            .await,
        ReasonCode::AuthorityDenied,
    );
    let cancelled = rt
        .contain_task_as_admin(&principal(RUNTIME_ADMIN), &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(cancelled.state, TaskState::Cancelled);
    for grant in grants {
        assert!(f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
    }
    refused(
        rt.open_session(
            &principal(1010),
            &tenant(),
            &task(3),
            f.h.runtime.boot_session_epoch(),
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
}

#[tokio::test]
async fn close_then_replace_cannot_escape_a_delayed_tombstone() {
    let f = plain(4).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let (p, t, id, b) = (
        principal(1010),
        tenant(),
        task(4),
        rt.boot_session_epoch().clone(),
    );
    let first = rt.open_session(&p, &t, &id, &b).await.unwrap();
    rt.close_session_cleanly(&p, &t, &first.session_id, &b)
        .await
        .unwrap();
    let replacement = rt.open_session(&p, &t, &id, &b).await.unwrap();
    rt.commit_session_tombstone(&t, &id, &first.session_id, "late", "host", &b)
        .await
        .unwrap();
    let rows = rt.list_session_tombstones().await.unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|row| row.session_id == replacement.session_id));
    assert_eq!(
        rt.open_session(&p, &t, &id, &b)
            .await
            .unwrap_err()
            .reason_code,
        task_runtime_core::reason::ReasonCode::AuthorityDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_opens_have_one_winner_and_recheck_the_person() {
    let f = plain(5).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let open = || {
        let gate = barrier.clone();
        let rt = rt.clone();
        tokio::spawn(async move {
            gate.wait().await;
            rt.open_session(
                &principal(1010),
                &tenant(),
                &task(5),
                rt.boot_session_epoch(),
            )
            .await
        })
    };
    let (a, b) = tokio::join!(open(), open());
    let (winner, error) = match (a.unwrap(), b.unwrap()) {
        (Ok(s), Err(e)) | (Err(e), Ok(s)) => (s, e),
        _ => panic!("exactly one open must succeed"),
    };
    assert_eq!(error.reason_code, ReasonCode::AuthorityDenied);
    let roles = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    f.h.write_role_map(&roles.replace("uid = 1005", "uid = 1010"));
    refused(
        rt.validate_active_session(
            &principal(1010),
            &tenant(),
            &winner.session_id,
            rt.boot_session_epoch(),
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
}

fn pause_credential(
    h: &Harness,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (entered, wait) = tokio::sync::oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    h.secrets.resolve_hook.arm(1, move || {
        entered.send(()).unwrap();
        resume
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
    });
    (wait, release)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn containment_during_dispatch_blocks_the_first_send() {
    for admin in [false, true] {
        let f = plain(6).await;
        bind(&f.h);
        let rt = &f.h.runtime;
        let a = f.approved().await;
        let b = rt.boot_session_epoch();
        let s = rt
            .open_session(&principal(1010), &tenant(), &task(6), b)
            .await
            .unwrap();
        let (wait, release) = pause_credential(&f.h);
        let dispatch = rt.clone();
        let action = a.clone();
        let pending =
            tokio::spawn(
                async move { dispatch.dispatch(&action.task_id, &action.action_id).await },
            );
        tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.h.attempt(&a.action_id).state, ActionState::Dispatching);
        if admin {
            let t = rt
                .contain_task_as_admin(&principal(RUNTIME_ADMIN), &tenant(), &a.task_id)
                .await
                .unwrap();
            assert!(t.cancel_requested_at.is_some());
            assert_eq!(
                rt.list_session_tombstones().await.unwrap()[0].reason,
                "admin_containment"
            );
        } else {
            rt.commit_session_tombstone(&tenant(), &task(6), &s.session_id, "stop", "host", b)
                .await
                .unwrap();
        }
        let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
        let reason: String = db
            .query_row(
                "SELECT reason FROM task_quarantines WHERE task_id=? AND tenant_id=?",
                [a.task_id.as_str(), ORG],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reason, if admin { "admin_containment" } else { "stop" });
        refused(
            rt.issue_grant(&principal(ISSUER), &a.task_id, grant_request(6, 77))
                .await,
            ReasonCode::AuthorityDenied,
        );
        release.send(()).unwrap();
        let receipt = pending.await.unwrap().unwrap();
        assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
        assert_eq!(
            receipt.outcome_reason_code,
            Some(ReasonCode::AuthorityDenied)
        );
        if admin {
            assert_eq!(f.task().state, TaskState::Cancelled);
        }
        assert_eq!(f.h.target.sent(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn live_and_crashed_sessions_block_resume_dispatch_and_inference() {
    for crash in [false, true] {
        let counter = Arc::new(CountInference::default());
        let f = world(
            7,
            Setup {
                inference: Some(counter.clone()),
                ..Setup::default()
            },
            None,
            None,
        )
        .await;
        bind(&f.h);
        let rt = &f.h.runtime;
        let id = task_id(7);
        let grant = inference_grant_request(7, 7, 1000);
        let grant_id = grant.grant_id.clone();
        rt.issue_grant(&principal(ISSUER), &id, grant)
            .await
            .unwrap();
        let a = f.approved().await;
        let s = rt
            .open_session(
                &principal(1010),
                &tenant(),
                &task(7),
                rt.boot_session_epoch(),
            )
            .await
            .unwrap();
        let ledger = || {
            f.h.admin
                .read(|tx| tx.get_ledger_versioned(&support::id(ORG), &grant_id))
                .unwrap()
                .unwrap()
                .ledger
        };
        let epoch = f.task().run_epoch;
        let checked = if crash {
            let restarted = f.h.restart();
            refused(
                restarted
                    .request_inference(&id, epoch, inference_probe())
                    .await,
                ReasonCode::AuthorityDenied,
            );
            refused(
                restarted.resume_task(&principal(ISSUER), &id).await,
                ReasonCode::AuthorityDenied,
            );
            restarted
                .quarantine_unresolved_prior_boot_sessions(restarted.boot_session_epoch())
                .await
                .unwrap();
            restarted
        } else {
            let (wait, release) = pause_credential(&f.h);
            let run = rt.clone();
            let pending = tokio::spawn(async move {
                run.request_inference(&task_id(7), epoch, inference_probe())
                    .await
            });
            tokio::time::timeout(std::time::Duration::from_secs(5), wait)
                .await
                .unwrap()
                .unwrap();
            assert!(ledger().reserved.get("tokens") > 0);
            rt.commit_session_tombstone(
                &tenant(),
                &task(7),
                &s.session_id,
                "stop",
                "host",
                rt.boot_session_epoch(),
            )
            .await
            .unwrap();
            release.send(()).unwrap();
            refused(pending.await.unwrap(), ReasonCode::AuthorityDenied);
            assert_eq!(f.task().state, TaskState::Running);
            rt.clone()
        };
        refused(
            checked.resume_task(&principal(ISSUER), &id).await,
            ReasonCode::AuthorityDenied,
        );
        refused(
            checked
                .request_inference(&id, epoch, inference_probe())
                .await,
            ReasonCode::AuthorityDenied,
        );
        refused(
            checked.dispatch(&id, &a.action_id).await,
            ReasonCode::AuthorityDenied,
        );
        assert_eq!(f.h.target.sent(), 0);
        assert_no_inference(&f.h.admin, &counter);
        assert_eq!(ledger().reserved.get("tokens"), 0);
        assert_eq!(ledger().reserved.get("operations"), 0);
    }
}

#[tokio::test]
async fn inflight_quarantine_and_invalid_tombstone_fields_fail_closed() {
    let f = plain(8).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let (p, t, id, b) = (principal(1010), tenant(), task(8), rt.boot_session_epoch());
    let s = rt.open_session(&p, &t, &id, b).await.unwrap();
    let large = "é".repeat(129);
    for (reason, actor) in [
        ("", "host"),
        ("stop", ""),
        (&large, "host"),
        ("stop", &large),
    ] {
        refused(
            rt.commit_session_tombstone(&t, &id, &s.session_id, reason, actor, b)
                .await,
            ReasonCode::AuthorityDenied,
        );
    }
    assert!(rt.list_session_tombstones().await.unwrap().is_empty());
    rt.close_session_cleanly(&p, &t, &s.session_id, b)
        .await
        .unwrap();
    f.h.quarantiner(&task_id(8))();
    refused(
        rt.open_session(&p, &t, &id, b).await,
        ReasonCode::QuarantinedInflight,
    );
}

#[tokio::test]
async fn observation_fences_execution_revokes_grants_and_releases_only_closed_slots() {
    use neuronedge_os_types::WorkspaceStorageId;
    let f = plain(1).await;
    let _other = started(&f.h, &f.lanes, 2).await;
    let rt = &f.h.runtime;
    let a = f.approved().await;
    let s = observation_session(&f.h, 1).await;
    let second = observation_session(&f.h, 2).await;
    let other = TenantId::parse(OTHER_ORG).unwrap();
    for invalid in [
        task_runtime_runtime::SessionRecord {
            tenant_id: other.clone(),
            ..s.clone()
        },
        task_runtime_runtime::SessionRecord {
            task_id: task(2),
            ..s.clone()
        },
        task_runtime_runtime::SessionRecord {
            boot_session_epoch: boot(99),
            ..s.clone()
        },
    ] {
        refused(
            observe(&f.h, &invalid, OBSERVATION_LIMITS).await,
            ReasonCode::AuthorityDenied,
        );
    }
    let row = observe(&f.h, &s, OBSERVATION_LIMITS).await.unwrap();
    assert_eq!(row.expires_at_ms - row.engaged_at_ms, 120000);
    assert_eq!((row.max_requests, row.max_capture_bytes), (32, 524288));
    assert_eq!(
        rt.list_session_sinkholes(Some(&tenant())).await.unwrap(),
        vec![row]
    );
    assert!(rt
        .list_session_sinkholes(Some(&other))
        .await
        .unwrap()
        .is_empty());
    assert!(!rt.has_session_tombstone(&s.session_id).await.unwrap());
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT reason FROM task_quarantines", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "sinkhole_observe"
    );
    assert_eq!(
        f.h.admin.read(|tx| tx.get_session(&s.session_id)).unwrap(),
        Some(s.clone())
    );
    for g in f.task().grant_ids {
        assert!(f.h.admin.read(|tx| tx.is_tombstoned(&g)).unwrap());
        assert!(f.h.parts.revocation.is_revoked(&g).await.unwrap());
    }
    assert!(f
        .h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
    refused(
        observe(&f.h, &s, OBSERVATION_LIMITS).await,
        ReasonCode::AuthorityDenied,
    );
    refused(f.dispatch(&a).await, ReasonCode::AuthorityDenied);
    refused(
        rt.propose_action(&a.task_id, 1, merge_action(42), "merge_change", "new")
            .await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.attach_workspace(
            &tenant(),
            &task(1),
            &WorkspaceStorageId::parse(&format!("ws_{:032x}", 1)).unwrap(),
            false,
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
    refused(
        rt.open_session(
            &principal(1005),
            &tenant(),
            &task(1),
            rt.boot_session_epoch(),
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(f.h.target.sent(), 0);
    for (per, total) in [(1, 4), (2, 1)] {
        refused(
            observe(
                &f.h,
                &second,
                task_runtime_runtime::SinkholeQuotaLimits {
                    max_per_tenant_sinkholes: per,
                    max_concurrent_sinkholes: total,
                },
            )
            .await,
            ReasonCode::AuthorityDenied,
        );
    }
    assert_eq!(rt.list_session_sinkholes(None).await.unwrap().len(), 1);
    rt.quarantine_task_for_defense(&tenant(), &task(1), "ttl_expired", "host")
        .await
        .unwrap();
    observe(
        &f.h,
        &second,
        task_runtime_runtime::SinkholeQuotaLimits {
            max_per_tenant_sinkholes: 1,
            max_concurrent_sinkholes: 1,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn closed_or_tombstoned_sessions_cannot_engage_and_pending_approval_is_fenced() {
    let f = plain(1).await;
    let rt = &f.h.runtime;
    let old = observation_session(&f.h, 1).await;
    rt.close_session_cleanly(
        &principal(1005),
        &tenant(),
        &old.session_id,
        rt.boot_session_epoch(),
    )
    .await
    .unwrap();
    refused(
        observe(&f.h, &old, OBSERVATION_LIMITS).await,
        ReasonCode::AuthorityDenied,
    );
    let s = observation_session(&f.h, 1).await;
    let a = rt
        .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "new")
        .await
        .unwrap();
    let approval = task_runtime_runtime::actions::approval_id_for(&a.attempt_id);
    let nonce =
        f.h.admin
            .read(|tx| tx.get_approval_request(&approval))
            .unwrap()
            .unwrap()
            .nonce;
    observe(&f.h, &s, OBSERVATION_LIMITS).await.unwrap();
    refused(
        rt.submit_approval(&principal(APPROVER), &approval, &nonce, "submit")
            .await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(
        f.h.attempt(&a.action_id).state,
        ActionState::ApprovalPending
    );
    rt.commit_session_tombstone(
        &tenant(),
        &task(1),
        &s.session_id,
        "test",
        "host",
        rt.boot_session_epoch(),
    )
    .await
    .unwrap();
    refused(
        observe(&f.h, &s, OBSERVATION_LIMITS).await,
        ReasonCode::AuthorityDenied,
    );
}

#[tokio::test]
async fn every_escalation_closes_once_and_only_closed_evidence_is_write_once() {
    use neuronedge_os_types::{Sha256Digest, SinkholeCloseReason::*};
    for (path, expected) in [
        (0, OperatorEscalated),
        (1, OperatorEscalated),
        (2, TtlExpired),
        (3, ByteCapReached),
        (4, DaemonRecovery),
        (5, OperatorEscalated),
    ] {
        let f = plain(1).await;
        let rt = &f.h.runtime;
        let s = observation_session(&f.h, 1).await;
        let id = &s.session_id;
        let t = tenant();
        let digest = Sha256Digest::from_bytes([1; 32]);
        refused(
            rt.record_sinkhole_capture_digest(&t, id, None).await,
            ReasonCode::AuthorityDenied,
        );
        observe(&f.h, &s, OBSERVATION_LIMITS).await.unwrap();
        refused(
            rt.record_sinkhole_capture_digest(&t, id, Some(&digest))
                .await,
            ReasonCode::AuthorityDenied,
        );
        match path {
            0 => {
                rt.commit_session_tombstone(
                    &t,
                    &task(1),
                    id,
                    "incident",
                    "host",
                    rt.boot_session_epoch(),
                )
                .await
                .unwrap();
            }
            1 => {
                rt.contain_task_as_admin(&principal(RUNTIME_ADMIN), &t, &task_id(1))
                    .await
                    .unwrap();
            }
            2 => {
                rt.commit_session_tombstone_with_close_reason(
                    &t,
                    &task(1),
                    id,
                    "limit",
                    "host",
                    rt.boot_session_epoch(),
                    TtlExpired,
                )
                .await
                .unwrap();
            }
            5 => rt
                .quarantine_task_for_defense(&t, &task(1), "ttl_expired", "host")
                .await
                .unwrap(),
            3 => assert!(
                rt.quarantine_task_for_sinkhole_escalation(
                    &t,
                    &task(1),
                    "limit",
                    "host",
                    ByteCapReached,
                )
                .await
                .unwrap()
                .drain_complete
            ),
            _ => {}
        }
        let restarted = f.h.restart();
        let before = restarted.get_session_sinkhole(id).await.unwrap().unwrap();
        assert_eq!(before.close_reason, (path != 4).then_some(expected));
        let fences = restarted
            .quarantine_unresolved_prior_boot_sessions(restarted.boot_session_epoch())
            .await
            .unwrap();
        assert_eq!(fences.len(), 1);
        assert_eq!(fences[0].disposition, ContainmentDisposition::Draining);
        assert!(restarted.has_session_tombstone(id).await.unwrap());
        let row = restarted.get_session_sinkhole(id).await.unwrap().unwrap();
        assert_eq!(row.close_reason, Some(expected));
        assert!(row.escalated_at_ms.is_some());
        if path != 4 {
            assert_eq!(row, before);
        }
        refused(
            restarted
                .record_sinkhole_capture_digest(
                    &TenantId::parse(OTHER_ORG).unwrap(),
                    id,
                    Some(&digest),
                )
                .await,
            ReasonCode::AuthorityDenied,
        );
        for d in [None, Some(&digest), Some(&digest)] {
            restarted
                .record_sinkhole_capture_digest(&t, id, d)
                .await
                .unwrap();
        }
        for d in [None, Some(&Sha256Digest::from_bytes([2; 32]))] {
            refused(
                restarted.record_sinkhole_capture_digest(&t, id, d).await,
                ReasonCode::AuthorityDenied,
            );
        }
        assert_eq!(
            restarted
                .get_session_sinkhole(id)
                .await
                .unwrap()
                .unwrap()
                .capture_manifest_digest,
            Some(digest)
        );
    }
}

#[tokio::test]
async fn startup_revokes_grants_even_when_only_the_store_engaged() {
    let f = plain(1).await;
    let s = observation_session(&f.h, 1).await;
    let grant = &f.task().grant_ids[0];
    f.h.admin
        .immediate(|tx| {
            tx.engage_session_sinkhole(
                &tenant(),
                &task(1),
                &s.session_id,
                "test",
                "host",
                &s.boot_session_epoch,
                &Default::default(),
                OBSERVATION_LIMITS,
                1,
            )
        })
        .unwrap();
    assert!(!f.h.admin.read(|tx| tx.is_tombstoned(grant)).unwrap());
    let rt = f.h.restart();
    rt.quarantine_unresolved_prior_boot_sessions(rt.boot_session_epoch())
        .await
        .unwrap();
    assert!(f.h.admin.read(|tx| tx.is_tombstoned(grant)).unwrap());
    assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
    assert_eq!(
        rt.get_session_sinkhole(&s.session_id)
            .await
            .unwrap()
            .unwrap()
            .close_reason,
        Some(neuronedge_os_types::SinkholeCloseReason::DaemonRecovery)
    );
}

#[tokio::test]
async fn failed_push_stays_pending_and_does_not_block_a_sibling_drain() {
    use task_runtime_store::RevocationWork;
    let f = plain(1).await;
    let _other = started(&f.h, &f.lanes, 2).await;
    let rt = &f.h.runtime;
    let s = observation_session(&f.h, 1).await;
    let sidecar = f.h.dir.path().join("runtime-revocations.json");
    std::fs::create_dir(&sidecar).unwrap();
    refused(
        observe(&f.h, &s, OBSERVATION_LIMITS).await,
        ReasonCode::DependencyUnavailable,
    );
    let pending = || f.h.admin.read(|tx| tx.pending_revocations()).unwrap();
    let push = (f.task().grant_ids[0].clone(), 0, RevocationWork::Push);
    assert_eq!(pending(), vec![push.clone()]);
    f.h.admin
        .immediate(|tx| tx.queue_revocation(&task_id(2), 1, RevocationWork::Run))
        .unwrap();
    rt.drain_task_revocations(&task_id(2)).await.unwrap();
    assert_eq!(pending(), vec![push.clone()]);
    refused(
        rt.contain_task_as_admin(&principal(RUNTIME_ADMIN), &tenant(), &task_id(1))
            .await,
        ReasonCode::DependencyUnavailable,
    );
    assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
    assert_eq!(pending(), vec![push]);
    std::fs::remove_dir(&sidecar).unwrap();
    rt.drain_task_revocations(&task_id(1)).await.unwrap();
    assert!(pending().is_empty());
}

#[tokio::test]
async fn observation_allows_reconciliation_of_a_previously_sent_dispatch_only_once() {
    use task_runtime_adapters::fakes::target::Script;
    let f = plain(1).await;
    let s = observation_session(&f.h, 1).await;
    let a = f.approved().await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    f.dispatch(&a).await.unwrap();
    assert_eq!(
        f.h.attempt(&a.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.h.target.effects(), 1);
    observe(&f.h, &s, OBSERVATION_LIMITS).await.unwrap();
    let rt = &f.h.runtime;
    let resolved = rt
        .query_target(&principal(RECONCILER), &a.action_id)
        .await
        .unwrap();
    assert_eq!(resolved.state, ActionState::Succeeded);
    assert!(rt
        .query_target(&principal(RECONCILER), &a.action_id)
        .await
        .is_err());
    refused(f.dispatch(&a).await, ReasonCode::AuthorityDenied);
    assert_eq!(f.ledger(&a, "operations"), (0, 1));
    assert_eq!((f.h.target.sent(), f.h.target.effects()), (1, 1));
}

#[tokio::test]
async fn defense_commit_survives_failed_delivery() {
    let f = plain(1).await;
    let s = observation_session(&f.h, 1).await;
    std::fs::create_dir(f.h.dir.path().join("runtime-revocations.json")).unwrap();
    let rt = &f.h.runtime;
    rt.quarantine_task_for_defense(&tenant(), &task(1), "incident", "host")
        .await
        .unwrap();
    assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
    let grant = f.task().grant_ids[0].clone();
    assert!(f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
    assert!(!f
        .h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn escalation_reports_pending_delivery_and_rejects_missing_storage_evidence() {
    use neuronedge_os_types::{Sha256Digest, SinkholeCloseReason::StorageUnavailable};
    let f = plain(1).await;
    let rt = &f.h.runtime;
    let s = observation_session(&f.h, 1).await;
    let sidecar = f.h.dir.path().join("runtime-revocations.json");
    std::fs::create_dir(&sidecar).unwrap();
    refused(
        observe(&f.h, &s, OBSERVATION_LIMITS).await,
        ReasonCode::DependencyUnavailable,
    );
    let result = rt
        .quarantine_task_for_sinkhole_escalation(
            &tenant(),
            &task(1),
            "incident",
            "host",
            StorageUnavailable,
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        task_runtime_runtime::SinkholeEscalationOutcome {
            drain_complete: false
        }
    );
    assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
    assert!(!f
        .h
        .admin
        .read(|tx| tx.pending_revocations_for_task(&task_id(1)))
        .unwrap()
        .is_empty());
    rt.record_sinkhole_capture_digest(&tenant(), &s.session_id, None)
        .await
        .unwrap();
    refused(
        rt.record_sinkhole_capture_digest(
            &tenant(),
            &s.session_id,
            Some(&Sha256Digest::from_bytes([1; 32])),
        )
        .await,
        ReasonCode::AuthorityDenied,
    );
    let row = rt
        .get_session_sinkhole(&s.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.close_reason, Some(StorageUnavailable));
    assert_eq!(row.capture_manifest_digest, None);
    std::fs::remove_dir(sidecar).unwrap();
    rt.drain_task_revocations(&task_id(1)).await.unwrap();
}

#[tokio::test]
async fn bounds_are_rejected_before_fencing_and_text_cannot_choose_a_close_reason() {
    use neuronedge_os_types::{SinkholeBoundsV1, SinkholeCloseReason};
    let f = plain(1).await;
    let rt = &f.h.runtime;
    let s = observation_session(&f.h, 1).await;
    let t = tenant();
    let id = task(1);
    for bounds in [
        SinkholeBoundsV1 {
            max_ttl_ms: 4_999,
            ..Default::default()
        },
        SinkholeBoundsV1 {
            max_ttl_ms: 300_001,
            ..Default::default()
        },
        SinkholeBoundsV1 {
            max_requests: 0,
            ..Default::default()
        },
        SinkholeBoundsV1 {
            max_requests: 65,
            ..Default::default()
        },
        SinkholeBoundsV1 {
            max_capture_bytes: 16_383,
            ..Default::default()
        },
        SinkholeBoundsV1 {
            max_capture_bytes: 1_048_577,
            ..Default::default()
        },
    ] {
        refused(
            rt.engage_session_sinkhole(
                &t,
                &id,
                &s.session_id,
                "incident",
                "host",
                rt.boot_session_epoch(),
                &bounds,
                OBSERVATION_LIMITS,
            )
            .await,
            ReasonCode::AuthorityDenied,
        );
    }
    for (per, total) in [(0, 4), (3, 4), (2, 0), (2, 5)] {
        refused(
            observe(
                &f.h,
                &s,
                task_runtime_runtime::SinkholeQuotaLimits {
                    max_per_tenant_sinkholes: per,
                    max_concurrent_sinkholes: total,
                },
            )
            .await,
            ReasonCode::AuthorityDenied,
        );
    }
    assert!(rt.list_session_sinkholes(None).await.unwrap().is_empty());
    observe(&f.h, &s, OBSERVATION_LIMITS).await.unwrap();
    let fence = rt
        .commit_session_tombstone(
            &t,
            &id,
            &s.session_id,
            "ttl_expired",
            "host",
            rt.boot_session_epoch(),
        )
        .await
        .unwrap();
    assert_eq!(fence.reason, "ttl_expired");
    assert_eq!(
        rt.get_session_sinkhole(&s.session_id)
            .await
            .unwrap()
            .unwrap()
            .close_reason,
        Some(SinkholeCloseReason::OperatorEscalated)
    );
}

#[tokio::test]
async fn recovery_skips_damaged_history_and_commits_healthy_tasks_independently() {
    for historical in [true, false] {
        let f = plain(1).await;
        let _other = started(&f.h, &f.lanes, 2).await;
        let first = observation_session(&f.h, 1).await;
        let second = observation_session(&f.h, 2).await;
        let rt = &f.h.runtime;
        if historical {
            rt.commit_session_tombstone(
                &tenant(),
                &task(1),
                &first.session_id,
                "stop",
                "host",
                rt.boot_session_epoch(),
            )
            .await
            .unwrap();
            rt.mark_session_tombstone_contained(&tenant(), &first.session_id)
                .await
                .unwrap();
        }
        let restarted = f.h.restart();
        let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE grants SET record=x'00' WHERE task_id=?",
                [task_id(1).as_str()]
            )
            .unwrap(),
            1
        );
        let result = restarted
            .quarantine_unresolved_prior_boot_sessions(restarted.boot_session_epoch())
            .await;
        assert_eq!(result.is_ok(), historical);
        assert!(restarted
            .has_session_tombstone(&second.session_id)
            .await
            .unwrap());
        let healthy = f.h.task(&task_id(2)).unwrap();
        assert!(f
            .h
            .admin
            .read(|tx| tx.is_tombstoned(&healthy.grant_ids[0]))
            .unwrap());
        assert_eq!(
            restarted
                .has_session_tombstone(&first.session_id)
                .await
                .unwrap(),
            historical
        );
    }
}

#[tokio::test]
async fn revocation_session_fence_allows_replacement_and_preserves_grants() {
    let f = plain(1).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let peer = principal(1010);
    let t = tenant();
    let id = task(1);
    let boot = rt.boot_session_epoch();
    let s = rt.open_session(&peer, &t, &id, boot).await.unwrap();
    rt.record_session_only_tombstone(&t, &id, &s.session_id, "incident", "host")
        .unwrap();
    refused(
        rt.validate_active_session(&peer, &t, &s.session_id, boot)
            .await,
        ReasonCode::AuthorityDenied,
    );
    assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
    assert!(!rt.is_task_quarantined(&task_id(1)).unwrap());
    let next = rt.open_session(&peer, &t, &id, boot).await.unwrap();
    rt.record_session_only_tombstone(&t, &id, &s.session_id, "incident", "host")
        .unwrap();
    assert_eq!(
        rt.validate_active_session(&peer, &t, &next.session_id, boot)
            .await
            .unwrap(),
        next
    );
    let grant = &f.task().grant_ids[0];
    assert!(!f.h.admin.read(|tx| tx.is_tombstoned(grant)).unwrap());
    assert_eq!(
        rt.task_created_at_ms(&task_id(1)).unwrap(),
        Some(f.task().created_at.unix_ms() as i64)
    );
}

#[tokio::test]
async fn revocation_grants_require_both_task_and_tenant_and_are_idempotent() {
    let f = plain(1).await;
    let _second = started(&f.h, &f.lanes, 2).await;
    let rt = &f.h.runtime;
    let revoked = |n| {
        let grant = f.h.task(&task_id(n)).unwrap().grant_ids[0].clone();
        f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap()
    };
    assert_eq!(
        rt.revoke_active_grants_scoped(OTHER_ORG, &[task_id(1)], "incident", "host")
            .await
            .unwrap(),
        0
    );
    assert!(!revoked(1));
    assert_eq!(
        rt.revoke_active_grants_scoped(ORG, &[task_id(1)], "incident", "host")
            .await
            .unwrap(),
        1
    );
    assert!(revoked(1));
    assert!(!revoked(2));
    assert_eq!(
        rt.revoke_active_grants_scoped(ORG, &[task_id(1)], "incident", "host")
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn revocation_continues_after_an_undecodable_task() {
    let f = plain(1).await;
    let _second = started(&f.h, &f.lanes, 2).await;
    let grant = f.h.task(&task_id(2)).unwrap().grant_ids[0].clone();
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE tasks SET record=x'00' WHERE task_id=?",
            [task_id(1).as_str()]
        )
        .unwrap(),
        1
    );
    assert!(f
        .h
        .runtime
        .revoke_active_grants_scoped(ORG, &[task_id(1), task_id(2)], "incident", "host")
        .await
        .is_err());
    let actor: String = db
        .query_row(
            "SELECT revoked_by_subject FROM revoked_grant_ancestors WHERE grant_id=?",
            [grant.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(actor, "host");
    assert!(f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
}

#[tokio::test]
async fn session_only_tombstone_rejects_other_owners_and_spares_replacement_on_restart() {
    let f = plain(1).await;
    bind(&f.h);
    let rt = &f.h.runtime;
    let peer = principal(1010);
    let t = tenant();
    let id = task(1);
    let s = rt
        .open_session(&peer, &t, &id, rt.boot_session_epoch())
        .await
        .unwrap();
    for (owner, target) in [
        (TenantId::parse(OTHER_ORG).unwrap(), id.clone()),
        (t.clone(), task(2)),
    ] {
        assert!(rt
            .record_session_only_tombstone(&owner, &target, &s.session_id, "incident", "host")
            .is_err());
        assert!(!rt.has_session_tombstone(&s.session_id).await.unwrap());
    }
    rt.record_session_only_tombstone(&t, &id, &s.session_id, "incident", "host")
        .unwrap();
    let restarted = f.h.restart();
    let boot = restarted.boot_session_epoch();
    let sibling = restarted.open_session(&peer, &t, &id, boot).await.unwrap();
    assert!(f
        .h
        .admin
        .read(|tx| tx.unresolved_session_tasks(boot))
        .unwrap()
        .is_empty());
    restarted
        .quarantine_unresolved_prior_boot_sessions(boot)
        .await
        .unwrap();
    assert!(!restarted.is_task_quarantined(&task_id(1)).unwrap());
    assert_eq!(
        restarted
            .validate_active_session(&peer, &t, &sibling.session_id, boot)
            .await
            .unwrap(),
        sibling
    );
    let grant = f.task().grant_ids[0].clone();
    assert!(!f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
}

#[tokio::test]
async fn scoped_revocation_commits_every_grant_before_a_stalled_push() {
    use task_runtime_adapters::{capabilities::Capabilities, traits::RevocationSource};
    use task_runtime_core::ids::Id;
    struct Stalled(Arc<dyn RevocationSource>, tokio::sync::Notify);
    #[async_trait::async_trait]
    impl RevocationSource for Stalled {
        fn capabilities(&self) -> Capabilities {
            self.0.capabilities()
        }
        async fn version(&self, id: &Id) -> Result<u64, ReasonCode> {
            self.0.version(id).await
        }
        async fn is_revoked(&self, id: &Id) -> Result<bool, ReasonCode> {
            self.0.is_revoked(id).await
        }
        async fn revoke(&self, _: &Id) -> Result<(), ReasonCode> {
            self.1.notify_one();
            std::future::pending().await
        }
    }
    let f = plain(1).await;
    let _second = started(&f.h, &f.lanes, 2).await;
    let mut parts = f.h.parts.clone();
    let stalled = Arc::new(Stalled(
        parts.revocation.clone(),
        tokio::sync::Notify::new(),
    ));
    parts.revocation = stalled.clone();
    let rt = f.h.restart_on(parts, |_| {});
    let ids = [task_id(1), task_id(2)];
    tokio::select! {
        result=rt.revoke_active_grants_scoped(ORG,&ids,"incident","host")=>panic!("unexpected completion: {result:?}"),
        ()=stalled.1.notified()=>{}
    }
    for id in ids {
        let grant = f.h.task(&id).unwrap().grant_ids[0].clone();
        assert!(f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
    }
}
