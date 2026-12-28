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
