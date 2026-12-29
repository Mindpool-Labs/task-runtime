//! Durable friction and pre-approval inspection.

mod support;
use neuronedge_os_types::{FrictionSignalKind, TaskId, TenantId};

use support::*;
use task_runtime_runtime::*;

#[tokio::test]
async fn friction_survives_slow_pacing_and_restart() {
    let f = plain(1).await;
    let h = &f.h;
    let tenant = TenantId::parse(ORG).unwrap();
    let task = TaskId::parse(task_id(1).as_str()).unwrap();
    let signal = FrictionSignalKind::DeniedTargetProbe;
    let score = || h.runtime.task_friction_score(&tenant, &task).unwrap();
    assert_eq!(score(), 0);
    let first = h
        .runtime
        .record_task_friction(&tenant, &task, signal, None)
        .unwrap();
    assert_eq!(first.cumulative_score, u64::from(signal.default_weight()));
    h.clock.set(at(NOW).plus_seconds(61), 61000, 1);
    assert_eq!(score(), first.cumulative_score);
    let other = TenantId::parse(&format!("org_{:032x}", 99)).unwrap();
    assert!(h
        .runtime
        .record_task_friction(&other, &task, signal, None)
        .is_err());
    assert!(h.runtime.task_friction_score(&other, &task).is_err());
    let stored = h
        .admin
        .immediate(|tx| tx.record_task_friction(&tenant, &task, 0, at(NOW).unix_ms() as i64))
        .unwrap();
    assert_eq!(stored, first.cumulative_score + 1);
    let next = h
        .runtime
        .record_task_friction(&tenant, &task, signal, Some(0))
        .unwrap();
    assert_eq!(
        next.cumulative_score,
        stored + u64::from(signal.default_weight())
    );
    let last = h
        .runtime
        .record_task_friction(&tenant, &task, signal, Some(first.threshold))
        .unwrap();
    assert!(last.threshold_exceeded);
    let Fixture { h, _lane, _run, .. } = f;
    drop((_lane, _run, h.runtime, h.admin));
    let store = task_runtime_store::Store::open(
        &h.dir.path().join("store.db"),
        task_runtime_store::OpenOptions {
            busy_timeout_ms: 2000,
            new_epoch: id("db_00000000000000000000000000000002"),
        },
    )
    .unwrap();
    let restart = runtime::Runtime::new(store, h.parts.adapters(), h.config, h.lock).unwrap();
    assert_eq!(
        restart.task_friction_score(&tenant, &task).unwrap(),
        last.cumulative_score
    );
}

#[path = "support/hardware.rs"]
mod strict_support;
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use strict_support::*;
use task_runtime_core::reason::ReasonCode;

#[tokio::test]
async fn hardware_binds_the_complete_report_and_refuses_a_truncated_action() {
    for shift in [Shift::None, Shift::Warning, Shift::Truncated] {
        let adapter = ShiftingAdapter::new();
        adapter.shift(shift);
        let (h, lanes, _, key) = setup(false, Some(adapter.clone()));
        let rt = &h.runtime;
        issue(&h, rt, 1, 1, None).await;
        let (_run, _lane, a) = propose(rt, &lanes, 1).await;
        let who = principal(APPROVER);
        let id = actions::approval_id_for(&a.attempt_id);
        let v = rt.get_approval_request(&who, &id).await.unwrap();
        let report = neuronedge_os_types::inspect_action(
            &v.core_bytes,
            neuronedge_os_types::INSPECTOR_VERSION_V1,
            |b| FipsHasher.sha256(b),
        )
        .unwrap();
        assert_eq!(v.inspection_digest, Some(report.inspection_digest));
        assert_eq!(v.inspector_version, Some(report.inspector_version));
        assert_eq!(v.entropy_milli_bits, Some(report.entropy_milli_bits));
        assert_eq!(v.payload_truncated, shift == Shift::Truncated);
        assert_eq!(v.inspection_warnings.is_empty(), shift == Shift::None);
        assert!(!v.stale_inspection);
        let (ledger, epoch) = rt.hardware_identity().unwrap();
        let expiry = at(NOW).plus_seconds(60);
        let v4 = approval_hardware_challenge_with_inspection(
            &v.core_digest,
            &id,
            &v.nonce,
            expiry,
            &ledger,
            &epoch,
            &v.taint_set_digest,
            &report.inspection_digest,
            report.inspector_version,
        )
        .unwrap();
        if shift != Shift::None {
            let v2 =
                approval_hardware_challenge(&v.core_digest, &id, &v.nonce, expiry, &ledger, &epoch)
                    .unwrap();
            let v3 = approval_hardware_challenge_with_taint(
                &v.core_digest,
                &id,
                &v.nonce,
                expiry,
                &ledger,
                &epoch,
                &v.taint_set_digest,
            )
            .unwrap();
            for old in [v2, v3] {
                let err = rt
                    .submit_approval_with_hardware_key(
                        &who,
                        &id,
                        &v.nonce,
                        "decision",
                        expiry,
                        &key.assertion("approve", old, 1),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.reason_code,
                    if v.payload_truncated {
                        ReasonCode::StaleInspection
                    } else {
                        ReasonCode::AuthorityDenied
                    }
                );
            }
        }
        let result = rt
            .submit_approval_with_hardware_key(
                &who,
                &id,
                &v.nonce,
                "decision",
                expiry,
                &key.assertion("approve", v4, 1),
            )
            .await;
        if v.payload_truncated {
            assert_eq!(result.unwrap_err().reason_code, ReasonCode::StaleInspection);
            assert!(rt.get_approval_request(&who, &id).await.is_ok());
        } else {
            result.unwrap();
            assert_eq!(
                h.admin
                    .read(|tx| tx.approval_defense_binding(&id))
                    .unwrap()
                    .1,
                4
            );
            if shift == Shift::None {
                rt.dispatch(&a.task_id, &a.action_id).await.unwrap();
                assert_eq!(adapter.sends(), 1);
            }
        }
    }
}

#[tokio::test]
async fn report_drift_at_intent_and_marker_closes_the_attempt() {
    for call in [1, 2] {
        let hook = std::sync::Arc::new(Hook::default());
        let f = world(
            1,
            Setup {
                lifecycle_hook: Some(hook.clone()),
                ..Setup::default()
            },
            None,
            None,
        )
        .await;
        let a = f.approved().await;
        let db = f.h.dir.path().join("store.db");
        hook.arm(call, move || {
            let conn = rusqlite::Connection::open(db).unwrap();
            let sql = if call == 1 {
                "UPDATE action_inspection_bindings SET inspector_version=2"
            } else {
                "UPDATE approval_inspection_bindings SET inspection_digest='bad'"
            };
            assert_eq!(conn.execute(sql, []).unwrap(), 1);
        });
        expect_refusal(f.dispatch(&a).await, ReasonCode::StaleInspection);
        assert_eq!(f.h.target.sent(), 0);
        assert!(f.h.attempt(&a.action_id).dispatch_started_at.is_none());
    }
}

#[tokio::test]
async fn friction_saturates_and_rejects_writes_after_an_epoch_change() {
    let f = plain(1).await;
    let tenant = TenantId::parse(ORG).unwrap();
    let task = TaskId::parse(task_id(1).as_str()).unwrap();
    let record = || {
        f.h.runtime.record_task_friction(
            &tenant,
            &task,
            FrictionSignalKind::PostApprovalMutation,
            Some(u32::MAX),
        )
    };
    record().unwrap();
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    db.execute(
        "UPDATE task_friction_counters SET cumulative_score=?",
        [i64::MAX - 1],
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(record().unwrap().cumulative_score, i64::MAX as u64);
    }
    db.execute("UPDATE tasks SET created_database_epoch='prior'", [])
        .unwrap();
    assert_eq!(
        record().unwrap_err().reason_code,
        ReasonCode::QuarantinedRestore
    );
}

#[tokio::test]
async fn a_retry_needs_fresh_approval_when_the_old_report_is_missing() {
    let f = world(
        1,
        Setup::default(),
        Some(|v| v["rules"][0]["retry_reuses_approval"] = serde_json::json!(true)),
        None,
    )
    .await;
    let a = f.approved().await;
    f.h.secrets.fail_resolves();
    f.dispatch(&a).await.unwrap();
    f.h.secrets.allow_resolves();
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    assert_eq!(
        db.execute("DELETE FROM approval_inspection_bindings", [])
            .unwrap(),
        1
    );
    expect_refusal(
        f.h.runtime.retry(&a.task_id, &a.action_id).await,
        ReasonCode::ApprovalRequired,
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn standard_refuses_warned_approval_and_truncated_unapproved_dispatch() {
    for shift in [Shift::Warning, Shift::Truncated] {
        let adapter = ShiftingAdapter::new();
        adapter.shift(shift);
        let f = world(
            1,
            Setup {
                action_adapter: Some(adapter.clone()),
                ..Setup::default()
            },
            if shift == Shift::Truncated {
                Some(not_required)
            } else {
                None
            },
            None,
        )
        .await;
        let rt = &f.h.runtime;
        let a = rt
            .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "pending")
            .await
            .unwrap();
        if shift == Shift::Warning {
            let who = principal(APPROVER);
            let id = actions::approval_id_for(&a.attempt_id);
            let v = rt.get_approval_request(&who, &id).await.unwrap();
            assert!(!v.inspection_warnings.is_empty());
            assert_eq!(
                rt.submit_approval(&who, &id, &v.nonce, "warned")
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
        } else {
            assert_eq!(
                a.state,
                task_runtime_core::records::action_intent::ActionState::Ready
            );
            expect_refusal(f.dispatch(&a).await, ReasonCode::StaleInspection);
        }
        assert_eq!(adapter.sends(), 0);
    }
}
