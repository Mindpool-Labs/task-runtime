//! Observation fences admit settlement only for work already dispatched.
mod common;
mod support;
use common::*;
use neuronedge_os_types::{
    BootSessionEpoch, DatabaseEpoch, SessionId, SinkholeBoundsV1, SinkholeCloseReason, TaskId,
    TenantId,
};
use support::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::{
    SessionRecord, SessionSinkholeRecord, SinkholeQuotaLimits, Store, StoreError, Tx,
};

fn session(store: &Store, w: &World) -> SessionRecord {
    let s = SessionRecord {
        session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
        tenant_id: TenantId::parse(w.task.org_id.as_str()).unwrap(),
        task_id: TaskId::parse(w.task.task_id.as_str()).unwrap(),
        peer_uid: 42,
        database_epoch: DatabaseEpoch::parse(&store.read(|tx| tx.database_epoch()).unwrap())
            .unwrap(),
        boot_session_epoch: BootSessionEpoch::parse(&format!("boot_{:032x}", 1)).unwrap(),
        opened_at_ms: 1,
        closed_cleanly_at_ms: None,
        contained_at_ms: None,
    };
    store.immediate(|tx| tx.insert_session(&s)).unwrap();
    s
}
const LIMITS: SinkholeQuotaLimits = SinkholeQuotaLimits {
    max_per_tenant_sinkholes: 2,
    max_concurrent_sinkholes: 4,
};
fn engage(tx: &mut Tx<'_>, s: &SessionRecord) -> Result<SessionSinkholeRecord, StoreError> {
    tx.engage_session_sinkhole(
        &s.tenant_id,
        &s.task_id,
        &s.session_id,
        "test",
        "host",
        &s.boot_session_epoch,
        &SinkholeBoundsV1::default(),
        LIMITS,
        10,
    )
}
#[test]
fn observation_blocks_intent_and_marker_but_preserves_one_settlement() {
    for stage in 0..=2 {
        let (_dir, store) = fresh();
        let mut w = World::ready(&store);
        let s = session(&store, &w);
        if stage >= 1 {
            store.record_intent(&intent_request(&w)).unwrap();
            refresh(&store, &mut w);
        }
        if stage == 2 {
            store.commit_marker(&marker_request(&w)).unwrap();
            refresh(&store, &mut w);
        }
        store.immediate(|tx| engage(tx, &s)).unwrap();
        match stage {
            0 => assert_eq!(
                reason(store.record_intent(&intent_request(&w))),
                ReasonCode::AuthorityDenied
            ),
            1 => assert_eq!(
                reason(store.commit_marker(&marker_request(&w))),
                ReasonCode::AuthorityDenied
            ),
            _ => {
                store.record_receipt(&ack_request(&w)).unwrap();
                refresh(&store, &mut w);
                let success = success_request(&w);
                store.record_receipt(&success).unwrap();
                assert!(store.record_receipt(&success).is_err());
                let ledger = store
                    .read(|tx| tx.get_ledger_versioned(&w.grant.org_id, &w.grant.grant_id))
                    .unwrap()
                    .unwrap()
                    .ledger;
                assert_eq!(ledger.reserved.get("operations"), 0);
                assert_eq!(ledger.settled.get("operations"), 1);
            }
        }
    }
}

#[test]
fn validation_and_rollback_leave_no_slot_or_fence() {
    let (_dir, store) = fresh();
    let w = World::running(&store);
    let s = session(&store, &w);
    let large = "é".repeat(129);
    for (reason, actor, now) in [
        ("  ", "host", 1),
        ("ok", " ", 1),
        (&large, "host", 1),
        ("ok", &large, 1),
        ("ok", "host", i64::MAX),
    ] {
        assert!(store
            .immediate(|tx| tx.engage_session_sinkhole(
                &s.tenant_id,
                &s.task_id,
                &s.session_id,
                reason,
                actor,
                &s.boot_session_epoch,
                &SinkholeBoundsV1::default(),
                LIMITS,
                now
            ))
            .is_err());
    }
    for (per, total) in [(0, 1), (3, 1), (1, 0), (1, 5)] {
        assert!(SinkholeQuotaLimits {
            max_per_tenant_sinkholes: per,
            max_concurrent_sinkholes: total
        }
        .validate()
        .is_err());
    }
    let bad = SinkholeBoundsV1 {
        max_ttl_ms: 4999,
        ..Default::default()
    };
    assert!(store
        .immediate(|tx| tx.engage_session_sinkhole(
            &s.tenant_id,
            &s.task_id,
            &s.session_id,
            "test",
            "host",
            &s.boot_session_epoch,
            &bad,
            LIMITS,
            1
        ))
        .is_err());
    assert!(store
        .immediate::<()>(|tx| {
            engage(tx, &s)?;
            Err(ReasonCode::AuthorityDenied.into())
        })
        .is_err());
    store
        .read(|tx| {
            tx.require_task_execution(&w.task.task_id)?;
            assert!(tx.list_session_sinkholes(None)?.is_empty());
            Ok(())
        })
        .unwrap();
    store.immediate(|tx| engage(tx, &s)).unwrap();
    assert!(store
        .immediate(|tx| tx.close_session_cleanly(&s.session_id, 11))
        .is_err());
    assert!(store
        .immediate::<()>(|tx| {
            tx.quarantine_task(
                &s.task_id,
                &s.tenant_id,
                "ttl_expired",
                "host",
                &s.boot_session_epoch,
                12,
            )?;
            Err(ReasonCode::AuthorityDenied.into())
        })
        .is_err());
    store
        .read(|tx| {
            assert!(!tx.has_session_tombstone(&s.session_id)?);
            assert_eq!(
                tx.get_session_sinkhole(&s.session_id)?
                    .unwrap()
                    .escalated_at_ms,
                None
            );
            Ok(())
        })
        .unwrap();
}
#[test]
fn recovery_includes_closed_and_missing_session_rows() {
    for sql in [
        "UPDATE sessions SET closed_cleanly_at_ms=11",
        "DELETE FROM sessions",
    ] {
        let (dir, store) = fresh();
        let w = World::running(&store);
        let s = session(&store, &w);
        store.immediate(|tx| engage(tx, &s)).unwrap();
        let db = rusqlite::Connection::open(dir.path().join("store.db")).unwrap();
        db.execute_batch(sql).unwrap();
        let fences = store
            .immediate(|tx| tx.quarantine_unresolved_prior_boot_sessions(&s.boot_session_epoch, 12))
            .unwrap();
        assert_eq!(fences.len(), 1);
        assert_eq!(fences[0].session_id, s.session_id);
        assert_eq!(fences[0].disposition.wire(), "draining");
        store
            .read(|tx| {
                let row = tx.get_session_sinkhole(&s.session_id)?.unwrap();
                assert_eq!(row.close_reason, Some(SinkholeCloseReason::DaemonRecovery));
                assert_eq!(row.escalated_at_ms, Some(12));
                if let Some(record) = tx.get_session(&s.session_id)? {
                    assert_eq!(record.contained_at_ms, Some(12));
                }
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn tenant_slots_are_independent_until_the_global_limit_is_reached() {
    let (_dir, store) = fresh();
    let w = World::running(&store);
    let first = session(&store, &w);
    store.immediate(|tx| engage(tx, &first)).unwrap();
    for (number, org, allowed) in [
        (2, 1, true),
        (3, 1, false),
        (4, 2, true),
        (5, 2, true),
        (6, 3, false),
    ] {
        let mut other = task();
        other.task_id = id(&format!("task_{number:032x}"));
        other.org_id = id(&format!("org_{org:032x}"));
        other.context_refs.clear();
        other.grant_ids = vec![id(&format!("grant_{number:032x}"))];
        let s = SessionRecord {
            session_id: SessionId::parse(&format!("sess_{number:032x}")).unwrap(),
            task_id: TaskId::parse(other.task_id.as_str()).unwrap(),
            tenant_id: TenantId::parse(other.org_id.as_str()).unwrap(),
            ..first.clone()
        };
        store
            .immediate(|tx| {
                tx.insert_task(&other)?;
                tx.insert_session(&s)
            })
            .unwrap();
        let result = store.immediate(|tx| engage(tx, &s));
        if allowed {
            result.unwrap();
        } else {
            assert_eq!(reason(result), ReasonCode::AuthorityDenied);
            store
                .read(|tx| tx.require_task_execution(&other.task_id))
                .unwrap();
        }
    }
    assert_eq!(
        store
            .read(|tx| tx.list_session_sinkholes(None))
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        store
            .read(|tx| tx.list_session_sinkholes(Some(&first.tenant_id)))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn task_work_ignores_unrelated_grant_payloads_but_detects_missing_owners() {
    use task_runtime_store::RevocationWork::{Push, Run, Subtree};
    let (dir, store) = fresh();
    let w = World::running(&store);
    let other = id("task_00000000000000000000000000000099");
    let grant = &w.grant.grant_id;
    store
        .immediate(|tx| {
            tx.queue_revocation(&other, 2, Run)?;
            tx.queue_revocation(&w.task.task_id, 1, Run)?;
            tx.queue_revocation(grant, 0, Push)?;
            tx.queue_revocation(grant, 1, Subtree)
        })
        .unwrap();
    let pending = || store.read(|tx| tx.pending_revocations_for_task(&other));
    assert_eq!(pending().unwrap(), vec![(other.clone(), 2, Run)]);
    let db = rusqlite::Connection::open(dir.path().join("store.db")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE grants SET record=x'00' WHERE grant_id=?",
            [grant.as_str()]
        )
        .unwrap(),
        1
    );
    assert_eq!(pending().unwrap(), vec![(other.clone(), 2, Run)]);
    let mine = store
        .read(|tx| tx.pending_revocations_for_task(&w.task.task_id))
        .unwrap();
    assert_eq!(mine.len(), 3);
    assert!(mine.contains(&(grant.clone(), 0, Push)));
    assert!(mine.contains(&(grant.clone(), 1, Subtree)));
    let orphan = id("grt_00000000000000000000000000000099");
    for work in [Push, Subtree] {
        store
            .immediate(|tx| tx.queue_revocation(&orphan, 0, work))
            .unwrap();
        assert!(pending().is_err());
        store
            .immediate(|tx| tx.finish_revocation(&orphan, 0, work))
            .unwrap();
    }
}
