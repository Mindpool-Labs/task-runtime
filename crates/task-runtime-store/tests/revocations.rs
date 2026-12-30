//! Revocation claim, migration and isolation tests.
mod common;
use common::*;
use neuronedge_os_types::DefenseEventKind::{FleetRevocationApplied, RevocationEquivocation};
use sha2::{Digest, Sha256};
fn payload_digest(d: &RevocationDirectiveV1) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(d.signing_payload().unwrap()).into())
}
use neuronedge_os_types::{
    BootSessionEpoch, RevocationDirectiveV1, RevocationReasonCode, RevocationScopeV1 as Scope,
    SessionId, Sha256Digest, TaskId, TenantId,
};
use rusqlite::Connection;
use task_runtime_core::ids::Id;
use task_runtime_store::{
    BeginRevocationDirective, RevocationBeginOutcome as Outcome, Store, StoreError,
};

fn tid(n: u8) -> TaskId {
    TaskId::parse(&format!("task_{n:032x}")).unwrap()
}
fn local(n: u8) -> Id {
    id(tid(n).as_str())
}
fn tenant(n: u8) -> TenantId {
    TenantId::parse(&format!("org_{n:032x}")).unwrap()
}
fn boot() -> BootSessionEpoch {
    BootSessionEpoch::parse(&format!("boot_{:032x}", 1)).unwrap()
}
fn directive(epoch: u64, n: u8, scope: Scope) -> RevocationDirectiveV1 {
    RevocationDirectiveV1 {
        schema_version: 1,
        directive_id: format!("rdir_{n:032x}"),
        tenant_id: tenant(1),
        revocation_epoch: epoch,
        scope,
        target_installation_id: None,
        issued_at_ms: 1700000000000,
        expires_at_ms: 1700003600000,
        reason_code: RevocationReasonCode::IncidentContainment,
        authority_key_id: "ops".into(),
        signature_hex: "00".repeat(64),
    }
}
fn begin(
    store: &Store,
    d: &RevocationDirectiveV1,
    key: u8,
    cutoff: i64,
) -> Result<Outcome, StoreError> {
    store.begin_revocation_directive_and_quarantine(BeginRevocationDirective {
        directive: d,
        directive_digest: payload_digest(d),
        source: "local_offline_import",
        cutoff_at_ms: cutoff,
        applied_at_ms: i64::from(key),
        boot_session_epoch: &boot(),
    })
}
fn seed(db: &Connection, n: u8, org: u8, record: &[u8]) {
    db.execute("INSERT INTO tasks(task_id,org_id,state,fixed_digest,state_version,record,created_database_epoch) VALUES(?,?,'Created','digest',0,?,(SELECT value FROM meta WHERE key='database_epoch'))",(tid(n).as_str(),tenant(org).as_str(),record)).unwrap();
}
fn fenced(store: &Store, n: u8) -> bool {
    store
        .read(|tx| tx.is_task_contained_or_quarantined(&local(n)))
        .unwrap()
}

#[test]
fn upgrade_backfills_rfc3339_and_keeps_unknown_times_in_scope() {
    let (dir, store) = fresh();
    let mut world = World::new();
    store.immediate(|tx| world.seed(tx)).unwrap();
    let original = store.task_created_at_ms(&local(1)).unwrap();
    assert_eq!(original, Some(task().created_at.unix_ms() as i64));
    drop(store);
    let path = dir.path().join("store.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch("DROP TABLE applied_revocation_directives; DROP INDEX idx_tasks_org_created_at_ms; ALTER TABLE tasks DROP COLUMN created_at_ms; PRAGMA user_version=16;").unwrap();
    seed(&db, 2, 1, br#"{"created_at":"1970-01-01T00:00:01.000Z"}"#);
    seed(&db, 3, 1, br#"{"created_at":"1970-01-01T00:00:01.001Z"}"#);
    seed(&db, 4, 1, br#"{"created_at":null}"#);
    seed(&db, 5, 1, b"bad json");
    seed(&db, 6, 1, br#"{"created_at":"corrupt"}"#);
    seed(&db, 7, 2, b"{}");
    seed(&db, 8, 1, b"{}");
    db.execute(
        "UPDATE tasks SET state='Succeeded' WHERE task_id=?",
        [tid(8).as_str()],
    )
    .unwrap();
    let store = open_at(&path);
    assert_eq!(store.schema_version().unwrap(), 18);
    assert_eq!(store.task_created_at_ms(&local(1)).unwrap(), original);
    assert_eq!(store.task_created_at_ms(&local(2)).unwrap(), Some(1000));
    for n in 4..=6 {
        assert_eq!(store.task_created_at_ms(&local(n)).unwrap(), None);
    }
    let d = directive(42, 1, Scope::TenantAllActiveSessions {});
    let expected = vec![local(2), local(4), local(5), local(6)];
    assert_eq!(
        begin(&store, &d, 1, 1000).unwrap(),
        Outcome::Started {
            affected_task_ids: expected.clone(),
            equivocation_detected: false
        }
    );
    for n in 1..=8 {
        assert_eq!(fenced(&store, n), expected.contains(&local(n)));
    }
    drop(store);
    let store = open_at(&path);
    let Outcome::ResumeApplying {
        record,
        affected_task_ids,
    } = begin(&store, &d, 1, 2000).unwrap()
    else {
        panic!()
    };
    assert_eq!(record.cutoff_at_ms, 1000);
    assert_eq!(affected_task_ids, expected);
    assert_eq!(
        store.list_incomplete_revocation_directives().unwrap(),
        vec![*record]
    );
    let digest = payload_digest(&d);
    assert!(store
        .complete_revocation_directive(&tenant(1), &digest, 7)
        .is_err());
    assert!(store
        .immediate(|tx| tx.link_revocation_receipt(&tenant(1), &digest, RevocationEquivocation, 1))
        .is_err());
    store
        .immediate(|tx| tx.link_revocation_receipt(&tenant(1), &digest, FleetRevocationApplied, 1))
        .unwrap();
    store
        .complete_revocation_directive(&tenant(1), &digest, 8)
        .unwrap();
    assert!(store
        .complete_revocation_directive(&tenant(1), &digest, 9)
        .is_err());
    let mut changed = d.clone();
    changed.revocation_epoch += 1;
    assert!(store
        .begin_revocation_directive_and_quarantine(BeginRevocationDirective {
            directive: &changed,
            directive_digest: digest,
            source: "local_offline_import",
            cutoff_at_ms: 0,
            applied_at_ms: 9,
            boot_session_epoch: &boot()
        })
        .is_err());
    assert_eq!(
        store
            .get_applied_revocation_directive(&tenant(1), &digest)
            .unwrap()
            .unwrap()
            .completed_at_ms,
        Some(8)
    );
    assert_eq!(
        begin(&store, &d, 1, 2000).unwrap(),
        Outcome::AlreadyApplied {
            receipt_seq: Some(1),
            equivocation_detected: false
        }
    );
    assert!(store
        .list_incomplete_revocation_directives()
        .unwrap()
        .is_empty());
}

#[test]
fn reordering_and_both_collision_types_still_fence_new_targets() {
    let (dir, store) = fresh();
    let db = Connection::open(dir.path().join("store.db")).unwrap();
    for (n, epoch, command, collision) in [
        (1, 42, 1, false),
        (2, 41, 2, false),
        (3, 42, 3, true),
        (4, 43, 2, true),
    ] {
        seed(&db, n, 1, b"{}");
        let d = directive(epoch, command, Scope::Task { task_id: tid(n) });
        assert_eq!(
            begin(&store, &d, n, 0).unwrap(),
            Outcome::Started {
                affected_task_ids: vec![local(n)],
                equivocation_detected: collision
            }
        );
        assert!(fenced(&store, n));
    }
    let rows = store.list_incomplete_revocation_directives().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r.equivocation_detected)
            .collect::<Vec<_>>(),
        [false, false, true, true]
    );
    let digest = rows[2].directive_digest;
    store
        .immediate(|tx| tx.link_revocation_receipt(&tenant(1), &digest, FleetRevocationApplied, 2))
        .unwrap();
    assert!(store
        .complete_revocation_directive(&tenant(1), &digest, 10)
        .is_err());
    store
        .immediate(|tx| tx.link_revocation_receipt(&tenant(1), &digest, RevocationEquivocation, 3))
        .unwrap();
    store
        .complete_revocation_directive(&tenant(1), &digest, 11)
        .unwrap();
    seed(&db, 5, 1, b"{}");
    db.execute_batch("CREATE TRIGGER fail_claim BEFORE INSERT ON applied_revocation_directives BEGIN SELECT RAISE(ABORT,'claim failed'); END;").unwrap();
    assert!(begin(
        &store,
        &directive(44, 5, Scope::Task { task_id: tid(5) }),
        5,
        0
    )
    .is_err());
    assert!(!fenced(&store, 5));
}

#[test]
fn ownership_is_checked_before_writes_and_session_scope_is_local() {
    let (dir, store) = fresh();
    let db = Connection::open(dir.path().join("store.db")).unwrap();
    for n in 1..=3 {
        seed(&db, n, if n == 3 { 2 } else { 1 }, b"{}");
    }
    let session_id = SessionId::parse(&format!("sess_{:032x}", 1)).unwrap();
    db.execute("INSERT INTO sessions SELECT ?,org_id,task_id,1,created_database_epoch,?,1,NULL,NULL FROM tasks WHERE task_id=?",(session_id.as_str(),boot().as_str(),tid(1).as_str())).unwrap();
    let session = |n| Scope::Session {
        task_id: tid(n),
        session_id: session_id.clone(),
    };
    for scope in [
        Scope::Task { task_id: tid(3) },
        session(2),
        session(3),
        session(9),
    ] {
        assert!(matches!(
            begin(&store, &directive(1, 1, scope), 1, 0),
            Err(StoreError::OwnershipMismatch)
        ));
    }
    assert!(store
        .list_incomplete_revocation_directives()
        .unwrap()
        .is_empty());
    for n in 1..=3 {
        assert!(!fenced(&store, n));
    }
    for (key, scope) in [
        (1, Scope::Task { task_id: tid(9) }),
        (
            2,
            Scope::Session {
                task_id: tid(1),
                session_id: SessionId::parse(&format!("sess_{:032x}", 2)).unwrap(),
            },
        ),
    ] {
        assert_eq!(
            begin(&store, &directive(key.into(), key, scope), key, 0).unwrap(),
            Outcome::Started {
                affected_task_ids: vec![],
                equivocation_detected: false
            }
        );
    }
    assert_eq!(
        begin(&store, &directive(3, 3, session(1)), 3, 0).unwrap(),
        Outcome::Started {
            affected_task_ids: vec![local(1)],
            equivocation_detected: false
        }
    );
    assert!(!fenced(&store, 1));
    store
        .immediate(|tx| {
            tx.record_session_only_tombstone(
                &tenant(1),
                &tid(1),
                &session_id,
                "incident",
                "host",
                42,
            )
        })
        .unwrap();
    assert!(store
        .read(|tx| tx.has_session_tombstone(&session_id))
        .unwrap());
    assert!(!fenced(&store, 1));
}

#[test]
fn resume_keeps_cancelled_targets_and_fences_late_discoveries() {
    let (dir, store) = fresh();
    let db = Connection::open(dir.path().join("store.db")).unwrap();
    seed(&db, 1, 1, b"{}");
    let d = directive(1, 1, Scope::TenantAllActiveSessions {});
    begin(&store, &d, 1, 10).unwrap();
    db.execute(
        "UPDATE tasks SET state='Cancelled' WHERE task_id=?",
        [tid(1).as_str()],
    )
    .unwrap();
    seed(&db, 2, 1, b"{}");
    seed(&db, 3, 2, b"{}");
    let Outcome::ResumeApplying {
        affected_task_ids, ..
    } = begin(&store, &d, 1, 20).unwrap()
    else {
        panic!()
    };
    assert_eq!(affected_task_ids, vec![local(1), local(2)]);
    assert!(fenced(&store, 2));
    assert!(!fenced(&store, 3));
}
