//! The evidence chain: entries, the hash that links them, the checks against the rows they
//! name, and the schema rule that keeps the rows append-only.

mod common;

use common::*;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::Path;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::task_run::record_reference_digest;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::state::TaskState;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{
    entry_hash, evidence_verify, evidence_verify_from, ChainBreak, EntryHash, EvidenceEntry,
    KeyPart, ObjectKind, ObjectRef, ObjectState, Store, StoreError, Tx,
};

const STORE_FILE: &str = "store.db";

fn raw(dir: &tempfile::TempDir) -> Connection {
    let connection = Connection::open(dir.path().join(STORE_FILE)).unwrap();
    connection
        .busy_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    connection
        .pragma_update(None, "foreign_keys", "OFF")
        .unwrap();
    connection
}

fn text(value: &str) -> KeyPart {
    KeyPart::Text(value.to_owned())
}

fn meta_ref() -> ObjectRef {
    ObjectRef::new(ObjectKind::Meta, vec![text("database_epoch")]).unwrap()
}

fn task_ref(world: &World) -> ObjectRef {
    ObjectRef::new(ObjectKind::Tasks, vec![text(world.task.task_id.as_str())]).unwrap()
}

/// Builds an entry that names the row's current version and digest.
fn entry_for(tx: &Tx<'_>, object: ObjectRef, kind: &str, actor: &str) -> EvidenceEntry {
    let state = tx.object_state(&object).unwrap().unwrap();
    EvidenceEntry {
        kind: kind.to_owned(),
        object,
        object_version: state.version,
        object_digest: state.digest,
        actor: actor.to_owned(),
        reason: None,
        at: instant("2026-09-16T12:00:00.000+00:00"),
        details: None,
    }
}

fn loose_entry() -> EvidenceEntry {
    EvidenceEntry {
        kind: "note.made".to_owned(),
        object: meta_ref(),
        object_version: 0,
        object_digest: Digest::sha256(b"x"),
        actor: "runtime".to_owned(),
        reason: None,
        at: instant("2026-09-16T12:00:00.000+00:00"),
        details: None,
    }
}

/// Appends `count` entries about the epoch row in one transaction.
fn append_meta(store: &Store, count: usize) -> Vec<EntryHash> {
    store
        .immediate(|tx| {
            let mut hashes = Vec::new();
            for _ in 0..count {
                let entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
                hashes.push(tx.evidence_append(&entry)?);
            }
            Ok(hashes)
        })
        .unwrap()
}

fn drop_triggers(connection: &Connection) {
    connection
        .execute_batch(
            "DROP TRIGGER evidence_append_only_update; DROP TRIGGER evidence_append_only_delete;",
        )
        .unwrap();
}

fn chain_break(result: Result<EntryHash, ChainBreak>) -> u64 {
    result.expect_err("the chain must not verify").seq
}

fn decode(value: &Value) -> Result<EvidenceEntry, ReasonCode> {
    strict_json::from_slice(&serde_json::to_vec(value).unwrap(), StrictMode::NoFloats)
}

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/canonical/evidence-chain-v1.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// The golden vector.

#[test]
fn the_chain_matches_the_golden_vector() {
    let fixture = fixture();
    assert_eq!(
        EntryHash::genesis().to_string(),
        fixture["genesis_prev_hash"].as_str().unwrap()
    );
    let mut previous = EntryHash::genesis();
    for case in fixture["chain"].as_array().unwrap() {
        let entry = decode(&case["entry"]).unwrap();
        assert_eq!(
            canonical::bytes(&entry).unwrap(),
            case["entry_canonical"].as_str().unwrap().as_bytes()
        );
        assert_eq!(previous.to_string(), case["prev_hash"].as_str().unwrap());
        let hash = entry_hash(&previous, &entry).unwrap();
        assert_eq!(hash.to_string(), case["hash"].as_str().unwrap());
        previous = hash;
    }
    assert_eq!(previous.to_string(), fixture["head"].as_str().unwrap());
}

#[test]
fn row_digests_match_the_golden_vector() {
    let fixture = fixture();
    let (dir, store) = fresh();
    let connection = raw(&dir);
    for case in fixture["rows"].as_array().unwrap() {
        let table = case["table"].as_str().unwrap();
        let columns = case["columns"].as_object().unwrap();
        let expected = case["digest"].as_str().unwrap();
        let object = match table {
            "claims" => {
                connection
                    .execute(
                        "INSERT INTO claims (claim_id, org_id, task_id, operation_id, action_id) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        rusqlite::params![
                            columns["claim_id"].as_str().unwrap(),
                            columns["org_id"].as_str().unwrap(),
                            columns["task_id"].as_str().unwrap(),
                            columns["operation_id"].as_str().unwrap(),
                            columns["action_id"].as_str().unwrap(),
                        ],
                    )
                    .unwrap();
                ObjectRef::new(
                    ObjectKind::Claims,
                    vec![text(columns["claim_id"].as_str().unwrap())],
                )
                .unwrap()
            }
            "meta" => meta_ref(),
            other => panic!("unexpected table {other}"),
        };
        let state = store.read(|tx| tx.object_state(&object)).unwrap().unwrap();
        assert_eq!(state.version, 0);
        assert_eq!(state.digest.to_string(), expected, "{table}");
    }
}

// ---------------------------------------------------------------------------------------------
// The chain.

#[test]
fn appended_entries_verify_and_return_the_head() {
    let (_dir, store) = fresh();
    append_meta(&store, 2);
    let last = append_meta(&store, 1).remove(0);
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].prev_hash, EntryHash::genesis());
    assert_eq!(rows[1].prev_hash, rows[0].hash);
    assert_eq!(rows[2].prev_hash, rows[1].hash);
    assert_eq!(evidence_verify(&rows).unwrap(), last);
    assert_eq!(rows[2].hash, last);
}

#[test]
fn an_identical_entry_appended_twice_gets_a_different_hash() {
    let (_dir, store) = fresh();
    let hashes = store
        .immediate(|tx| {
            let object = entry_for(tx, meta_ref(), "note.made", "runtime");
            Ok(vec![
                tx.evidence_append(&object)?,
                tx.evidence_append(&object)?,
            ])
        })
        .unwrap();
    assert_ne!(hashes[0], hashes[1]);
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows[0].entry, rows[1].entry);
    assert_eq!(evidence_verify(&rows).unwrap(), hashes[1]);
}

#[test]
fn deleting_a_middle_row_breaks_the_chain_at_the_next_seq() {
    let (dir, store) = fresh();
    append_meta(&store, 5);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute("DELETE FROM evidence WHERE seq = 3", [])
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(chain_break(evidence_verify(&rows)), 4);
}

#[test]
fn swapping_two_rows_breaks_the_chain_at_the_first_swapped_seq() {
    let (dir, store) = fresh();
    append_meta(&store, 4);
    let mut connection = raw(&dir);
    drop_triggers(&connection);
    let read = |seq: i64| -> (Vec<u8>, String, String) {
        connection
            .query_row(
                "SELECT entry, prev_hash, hash FROM evidence WHERE seq = ?1",
                [seq],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    };
    let (second, third) = (read(2), read(3));
    let transaction = connection.transaction().unwrap();
    transaction
        .execute("UPDATE evidence SET hash = 'parked' WHERE seq = 2", [])
        .unwrap();
    for (seq, row) in [(3, &second), (2, &third)] {
        transaction
            .execute(
                "UPDATE evidence SET entry = ?1, prev_hash = ?2, hash = ?3 WHERE seq = ?4",
                rusqlite::params![row.0, row.1, row.2, seq],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(chain_break(evidence_verify(&rows)), 2);
}

#[test]
fn changing_one_entry_byte_breaks_the_chain_at_that_seq() {
    let (dir, store) = fresh();
    append_meta(&store, 4);
    let connection = raw(&dir);
    drop_triggers(&connection);
    let entry: Vec<u8> = connection
        .query_row("SELECT entry FROM evidence WHERE seq = 2", [], |row| {
            row.get(0)
        })
        .unwrap();
    let position = entry
        .windows(7)
        .position(|window| window == b"runtime")
        .unwrap();
    let mut changed = entry.clone();
    changed[position + 6] = b'f';
    connection
        .execute("UPDATE evidence SET entry = ?1 WHERE seq = 2", [changed])
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows[1].entry.actor, "runtimf");
    assert_eq!(chain_break(evidence_verify(&rows)), 2);
}

#[test]
fn changing_one_hash_byte_breaks_the_chain_at_that_seq() {
    let (dir, store) = fresh();
    append_meta(&store, 4);
    let connection = raw(&dir);
    drop_triggers(&connection);
    let mut changed: String = connection
        .query_row("SELECT hash FROM evidence WHERE seq = 2", [], |row| {
            row.get(0)
        })
        .unwrap();
    let last = changed.pop().unwrap();
    changed.push(if last == '0' { '1' } else { '0' });
    connection
        .execute("UPDATE evidence SET hash = ?1 WHERE seq = 2", [changed])
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(chain_break(evidence_verify(&rows)), 2);
}

#[test]
fn changing_one_previous_hash_breaks_the_chain_at_that_seq() {
    let (dir, store) = fresh();
    append_meta(&store, 4);
    let connection = raw(&dir);
    drop_triggers(&connection);
    let mut changed: String = connection
        .query_row("SELECT prev_hash FROM evidence WHERE seq = 3", [], |row| {
            row.get(0)
        })
        .unwrap();
    let last = changed.pop().unwrap();
    changed.push(if last == '0' { '1' } else { '0' });
    connection
        .execute(
            "UPDATE evidence SET prev_hash = ?1 WHERE seq = 3",
            [changed],
        )
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(chain_break(evidence_verify(&rows)), 3);
}

#[test]
fn non_canonical_entry_bytes_fail_the_walk() {
    let (dir, store) = fresh();
    append_meta(&store, 3);
    let connection = raw(&dir);
    drop_triggers(&connection);
    let entry: Vec<u8> = connection
        .query_row("SELECT entry FROM evidence WHERE seq = 2", [], |row| {
            row.get(0)
        })
        .unwrap();
    let mut spaced = vec![b'{', b' '];
    spaced.extend_from_slice(&entry[1..]);
    connection
        .execute("UPDATE evidence SET entry = ?1 WHERE seq = 2", [spaced])
        .unwrap();
    match store.evidence_walk(1) {
        Err(StoreError::Chain(ChainBreak { seq })) => assert_eq!(seq, 2),
        other => panic!("expected a chain break, got {other:?}"),
    }
}

#[test]
fn a_hash_that_is_not_a_digest_fails_the_walk() {
    let (dir, store) = fresh();
    append_meta(&store, 2);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute(
            "UPDATE evidence SET prev_hash = 'nothing' WHERE seq = 2",
            [],
        )
        .unwrap();
    match store.evidence_walk(1) {
        Err(StoreError::Chain(ChainBreak { seq })) => assert_eq!(seq, 2),
        other => panic!("expected a chain break, got {other:?}"),
    }
}

#[test]
fn deleting_the_first_row_breaks_the_chain() {
    let (dir, store) = fresh();
    append_meta(&store, 3);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute("DELETE FROM evidence WHERE seq = 1", [])
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(chain_break(evidence_verify(&rows)), 2);
}

#[test]
fn a_partial_walk_verifies_from_its_anchor() {
    let (_dir, store) = fresh();
    let hashes = append_meta(&store, 5);
    let tail = store.evidence_walk(3).unwrap();
    assert_eq!(tail.len(), 3);
    assert_eq!(tail[0].seq, 3);
    assert_eq!(evidence_verify_from(&hashes[1], &tail).unwrap(), hashes[4]);
    assert_eq!(chain_break(evidence_verify_from(&hashes[0], &tail)), 3);
    assert_eq!(chain_break(evidence_verify(&tail)), 3);
}

#[test]
fn an_empty_chain_verifies_to_genesis() {
    let (_dir, store) = fresh();
    let rows = store.evidence_walk(1).unwrap();
    assert!(rows.is_empty());
    assert_eq!(evidence_verify(&rows).unwrap(), EntryHash::genesis());
    let anchor = entry_hash(&EntryHash::genesis(), &loose_entry()).unwrap();
    assert_eq!(evidence_verify_from(&anchor, &[]).unwrap(), anchor);
}

#[test]
fn seq_must_increase() {
    let (_dir, store) = fresh();
    append_meta(&store, 3);
    let mut rows = store.evidence_walk(1).unwrap();
    rows.swap(1, 2);
    assert!(evidence_verify(&rows).is_err());
    let mut repeated = store.evidence_walk(1).unwrap();
    repeated[1].seq = repeated[0].seq;
    assert_eq!(chain_break(evidence_verify(&repeated)), 1);
    // Rows in order, with their own links, still verify.
    let rows = store.evidence_walk(1).unwrap();
    assert!(evidence_verify(&rows).is_ok());
}

#[test]
fn evidence_rows_refuse_update_and_delete() {
    let (dir, store) = fresh();
    append_meta(&store, 1);
    let connection = raw(&dir);
    for sql in [
        "UPDATE evidence SET hash = 'other' WHERE seq = 1",
        "DELETE FROM evidence WHERE seq = 1",
        "DELETE FROM evidence",
    ] {
        let error = connection.execute(sql, []).unwrap_err().to_string();
        assert!(error.contains("append-only"), "{sql}: {error}");
    }
    assert_eq!(store.evidence_walk(1).unwrap().len(), 1);
}

#[test]
fn a_failed_transaction_appends_nothing() {
    let (_dir, store) = fresh();
    let result: Result<(), StoreError> = store.immediate(|tx| {
        let entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
        tx.evidence_append(&entry)?;
        Err(StoreError::Reason(ReasonCode::PolicyChanged))
    });
    assert_eq!(reason(result), ReasonCode::PolicyChanged);
    assert!(store.evidence_walk(1).unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// The check against the row.

fn seeded_world(store: &Store) -> World {
    let mut world = World::new();
    world.run(store, |w, tx| w.seed(tx)).unwrap();
    world
}

#[test]
fn an_entry_must_name_the_rows_current_version() {
    let (_dir, store) = fresh();
    let world = seeded_world(&store);
    let result = store.immediate(|tx| {
        let mut entry = entry_for(tx, task_ref(&world), "task.noted", "runtime");
        entry.object_version += 1;
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    assert!(store.evidence_walk(1).unwrap().is_empty());
}

#[test]
fn an_entry_must_carry_the_rows_digest() {
    let (_dir, store) = fresh();
    let world = seeded_world(&store);
    let result = store.immediate(|tx| {
        let mut entry = entry_for(tx, task_ref(&world), "task.noted", "runtime");
        entry.object_digest = Digest::sha256(b"another state");
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn an_entry_for_a_missing_row_is_refused() {
    let (_dir, store) = fresh();
    let missing = ObjectRef::new(
        ObjectKind::Tasks,
        vec![text("task_00000000000000000000000000000fff")],
    )
    .unwrap();
    assert_eq!(store.read(|tx| tx.object_state(&missing)).unwrap(), None);
    let result = store.immediate(|tx| {
        let mut entry = loose_entry();
        entry.object = missing.clone();
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

fn raw_record(connection: &Connection, table: &str, key: &str, value: &str) -> Value {
    let bytes: Vec<u8> = connection
        .query_row(
            &format!("SELECT record FROM {table} WHERE {key} = ?1"),
            [value],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn row_digest(mut object: Value, table: &str) -> Digest {
    object.as_object_mut().unwrap().insert(
        "domain".to_owned(),
        Value::String(format!("task-runtime.row.{table}")),
    );
    Digest::sha256(&canonical::bytes(&object).unwrap())
}

#[test]
fn object_state_matches_each_table_family() {
    let (dir, store) = fresh();
    let world = World::running(&store);
    let row = quarantine_row(&world);
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
    let connection = raw(&dir);
    let state = |object: ObjectRef| -> ObjectState {
        store.read(|tx| tx.object_state(&object)).unwrap().unwrap()
    };

    // A record table with a row version and a two-part key that holds an integer.
    let grant = state(
        ObjectRef::new(
            ObjectKind::Grants,
            vec![
                text(world.grant.grant_id.as_str()),
                KeyPart::Integer(world.grant.grant_version),
            ],
        )
        .unwrap(),
    );
    assert_eq!(grant.version, 0);
    assert_eq!(
        grant.digest,
        row_digest(
            raw_record(
                &connection,
                "grants",
                "grant_id",
                world.grant.grant_id.as_str()
            ),
            "grants"
        )
    );

    // A record table whose token is a field of the record.
    let task = state(task_ref(&world));
    assert_eq!(task.version, world.task.state_version);
    assert!(task.version > 0);
    assert_eq!(
        task.digest,
        row_digest(
            raw_record(&connection, "tasks", "task_id", world.task.task_id.as_str()),
            "tasks"
        )
    );

    // A record table whose digest is the record reference digest.
    let acceptance = state(
        ObjectRef::new(
            ObjectKind::Acceptances,
            vec![text(world.acceptance.acceptance_id.as_str())],
        )
        .unwrap(),
    );
    assert_eq!(acceptance.version, world.acceptance.acceptance_version);
    assert_eq!(
        acceptance.digest,
        record_reference_digest(&world.acceptance).unwrap()
    );

    // A column table with budget columns, which hold JSON.
    let ledger = state(
        ObjectRef::new(
            ObjectKind::Ledgers,
            vec![
                text(world.grant.org_id.as_str()),
                text(world.grant.grant_id.as_str()),
            ],
        )
        .unwrap(),
    );
    let (grant_version, limits, reserved, settled, version): (i64, String, String, String, i64) =
        connection
            .query_row(
                "SELECT grant_version, limits, reserved, settled, row_version FROM ledgers",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
    assert_eq!(ledger.version, u64::try_from(version).unwrap());
    let parse = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
    assert!(parse(&limits).is_array());
    assert_eq!(
        ledger.digest,
        row_digest(
            json!({
                "org_id": world.grant.org_id.as_str(),
                "grant_id": world.grant.grant_id.as_str(),
                "grant_version": grant_version,
                "limits": parse(&limits),
                "reserved": parse(&reserved),
                "settled": parse(&settled),
            }),
            "ledgers"
        )
    );

    // A column table with nullable columns.
    let quarantine = state(
        ObjectRef::new(
            ObjectKind::Quarantines,
            vec![text(row.quarantine_id.as_str())],
        )
        .unwrap(),
    );
    assert_eq!(quarantine.version, 0);
    assert_eq!(
        quarantine.digest,
        row_digest(
            json!({
                "quarantine_id": row.quarantine_id.as_str(),
                "org_id": row.org_id.as_str(),
                "task_id": row.task_id.as_str(),
                "reason": "QUARANTINED_INFLIGHT",
                "restore_epoch": null,
                "run_epoch": row.run_epoch,
                "created_at": "2026-09-16T12:00:30.000+00:00",
                "cleared_at": null,
                "cleared_by": null,
            }),
            "quarantines"
        )
    );
}

fn quarantine_row(world: &World) -> task_runtime_store::QuarantineRow {
    task_runtime_store::QuarantineRow {
        quarantine_id: id("quar_00000000000000000000000000000001"),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason: ReasonCode::QuarantinedInflight,
        restore_epoch: None,
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    }
}

#[test]
fn an_update_moves_object_state() {
    let (_dir, store) = fresh();
    let mut world = seeded_world(&store);
    let before = store
        .read(|tx| tx.object_state(&task_ref(&world)))
        .unwrap()
        .unwrap();
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Ready)
        })
        .unwrap();
    let after = store
        .read(|tx| tx.object_state(&task_ref(&world)))
        .unwrap()
        .unwrap();
    assert_eq!(after.version, before.version + 1);
    assert_ne!(after.digest, before.digest);
    // The entry that named the old state is now refused.
    let result = store.immediate(|tx| {
        let mut entry = loose_entry();
        entry.object = task_ref(&world);
        entry.object_version = before.version;
        entry.object_digest = before.digest.clone();
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn a_rejected_acceptance_needs_no_row_and_a_fresh_id() {
    let (_dir, store) = fresh();
    let world = seeded_world(&store);
    let rejected = |identifier: &str, version: u64| {
        let mut entry = loose_entry();
        entry.kind = "acceptance.rejected".to_owned();
        entry.object =
            ObjectRef::new(ObjectKind::RejectedAcceptance, vec![text(identifier)]).unwrap();
        entry.object_version = version;
        entry
    };
    let fresh_id = "acc_00000000000000000000000000000fff";
    assert_eq!(
        store
            .read(|tx| tx.object_state(&rejected(fresh_id, 1).object))
            .unwrap(),
        None
    );
    store
        .immediate(|tx| tx.evidence_append(&rejected(fresh_id, 1)))
        .unwrap();
    let stored = world.acceptance.acceptance_id.as_str();
    assert_eq!(
        reason(store.immediate(|tx| tx.evidence_append(&rejected(stored, 1)))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(store.immediate(|tx| tx.evidence_append(&rejected(fresh_id, 0)))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(store.evidence_walk(1).unwrap().len(), 1);
}

#[test]
fn a_denied_request_needs_no_row_takes_version_zero_and_may_repeat() {
    let (_dir, store) = fresh();
    let denied = |version: u64, parts: Vec<KeyPart>| {
        let mut entry = loose_entry();
        entry.kind = "profile.request-denied".to_owned();
        entry.object = ObjectRef::new(ObjectKind::DeniedRequest, parts).unwrap();
        entry.object_version = version;
        entry
    };
    let parts = || {
        vec![
            text("AcceptExecutionProfile"),
            text("uid:1001"),
            text("idk_00000000000000000000000000000001"),
        ]
    };
    assert_eq!(ObjectKind::DeniedRequest.as_str(), "denied_request");
    assert_eq!(
        store
            .read(|tx| tx.object_state(&denied(0, parts()).object))
            .unwrap(),
        None
    );
    // The key is the method, the principal, and the idempotency key.
    assert_eq!(
        reason(ObjectRef::new(ObjectKind::DeniedRequest, vec![text("only one")]).map(|_| ())),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(store.immediate(|tx| tx.evidence_append(&denied(1, parts())))),
        ReasonCode::InputAmbiguous
    );
    store
        .immediate(|tx| tx.evidence_append(&denied(0, parts())))
        .unwrap();
    store
        .immediate(|tx| tx.evidence_append(&denied(0, parts())))
        .unwrap();
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows.len(), 2);
    evidence_verify(&rows).unwrap();
}

#[test]
fn a_refused_append_of_a_rejected_acceptance_keeps_its_id_free() {
    let (_dir, store) = fresh();
    let rejected = |details: Option<BoundedValue>| {
        let mut entry = loose_entry();
        entry.kind = "acceptance.rejected".to_owned();
        entry.object = ObjectRef::new(
            ObjectKind::RejectedAcceptance,
            vec![text("acc_00000000000000000000000000000ffe")],
        )
        .unwrap();
        entry.object_version = 1;
        entry.details = details;
        entry
    };
    store
        .immediate(|tx| {
            let deep = rejected(Some(BoundedValue::new(nested(200)).unwrap()));
            assert_eq!(
                reason(tx.evidence_append(&deep)),
                ReasonCode::InputAmbiguous
            );
            tx.evidence_append(&rejected(None))
        })
        .unwrap();
    assert_eq!(store.evidence_walk(1).unwrap().len(), 1);
}

#[test]
fn a_row_moved_to_seq_zero_fails_the_walk() {
    let (dir, store) = fresh();
    append_meta(&store, 3);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute("UPDATE evidence SET seq = 0 WHERE seq = 3", [])
        .unwrap();
    let result = store.evidence_walk(1);
    assert!(
        matches!(result, Err(StoreError::Chain(ChainBreak { seq: 0 }))),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// The bounds.

#[test]
fn object_keys_have_the_arity_and_types_of_their_table() {
    let refused = |kind: ObjectKind, key: Vec<KeyPart>| {
        assert!(ObjectRef::new(kind, key).is_err());
    };
    refused(ObjectKind::Tasks, vec![]);
    refused(ObjectKind::Tasks, vec![text("a"), text("b")]);
    refused(ObjectKind::Tasks, vec![KeyPart::Integer(5)]);
    refused(ObjectKind::Grants, vec![text("a")]);
    refused(ObjectKind::Grants, vec![text("a"), text("1")]);
    refused(
        ObjectKind::Grants,
        vec![KeyPart::Integer(1), KeyPart::Integer(1)],
    );
    refused(ObjectKind::Meta, vec![text("a"), text("b")]);
    refused(ObjectKind::Profiles, vec![text("a"), KeyPart::Integer(1)]);
    assert!(ObjectRef::new(ObjectKind::Grants, vec![text("a"), KeyPart::Integer(1)]).is_ok());
    assert!(ObjectRef::new(ObjectKind::Profiles, vec![text("a"), text("1.0.0")]).is_ok());

    let decode_ref = |value: Value| -> Result<ObjectRef, ReasonCode> {
        strict_json::from_slice(&serde_json::to_vec(&value).unwrap(), StrictMode::NoFloats)
    };
    assert!(decode_ref(json!({"kind": "tasks", "key": ["a"]})).is_ok());
    assert!(decode_ref(json!({"kind": "grants", "key": ["a", 1]})).is_ok());
    assert!(decode_ref(json!({"kind": "tasks", "key": ["a", "b"]})).is_err());
    assert!(decode_ref(json!({"kind": "tasks", "key": [5]})).is_err());
    assert!(decode_ref(json!({"kind": "grants", "key": ["a", "1"]})).is_err());
    assert!(decode_ref(json!({"kind": "grants", "key": [1, 1]})).is_err());
    assert!(decode_ref(json!({"kind": "grants", "key": ["a", -1]})).is_err());
    assert!(decode_ref(json!({"kind": "grants", "key": ["a", null]})).is_err());
    assert!(decode_ref(json!({"kind": "nothing", "key": ["a"]})).is_err());
}

#[test]
fn entry_members_are_bounded() {
    let (_dir, store) = fresh();
    let append = |change: &dyn Fn(&mut EvidenceEntry)| {
        store.immediate(|tx| {
            let mut entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
            change(&mut entry);
            tx.evidence_append(&entry)
        })
    };
    assert!(append(&|_| {}).is_ok());
    for kind in ["", "Bad", "1a", "a b", "a_b", &"a".repeat(65)] {
        assert_eq!(
            reason(append(&|entry| entry.kind = kind.to_owned())),
            ReasonCode::InputAmbiguous,
            "{kind:?}"
        );
    }
    assert!(append(&|entry| entry.kind = "a.b-c9".to_owned()).is_ok());
    assert!(append(&|entry| entry.kind = "a".repeat(64)).is_ok());
    assert!(append(&|entry| entry.actor = "a".repeat(256)).is_ok());
    assert!(append(&|entry| entry.reason = Some("r".repeat(256))).is_ok());
    assert!(append(&|entry| {
        entry.details = Some(BoundedValue::new(json!({"a": [1, 2]})).unwrap());
    })
    .is_ok());
    assert_eq!(
        reason(append(&|entry| entry.actor = String::new())),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(append(&|entry| entry.actor = "a".repeat(257))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(append(&|entry| entry.reason = Some("r".repeat(257)))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(append(&|entry| entry.reason = Some(String::new()))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(append(&|entry| entry.object_version = 9_007_199_254_740_992)),
        ReasonCode::InputAmbiguous
    );

    let exact = json!({
        "kind": "a.b", "object": {"kind": "meta", "key": ["k"]}, "object_version": 0,
        "object_digest": Digest::sha256(b"x").to_string(), "actor": "runtime",
        "reason": null, "at": "2026-09-16T12:00:00.000+00:00", "details": null
    });
    assert!(decode(&exact).is_ok());
    for (member, value) in [
        ("kind", json!("Bad")),
        ("actor", json!("")),
        ("reason", json!("r".repeat(257))),
        ("reason", json!("")),
        ("at", json!("2026-09-16 12:00:00")),
    ] {
        let mut changed = exact.clone();
        changed[member] = value;
        assert!(decode(&changed).is_err(), "{member}");
    }
}

#[test]
fn an_entry_decodes_only_from_its_exact_members() {
    let exact = json!({
        "kind": "a.b", "object": {"kind": "meta", "key": ["k"]}, "object_version": 0,
        "object_digest": Digest::sha256(b"x").to_string(), "actor": "runtime",
        "reason": null, "at": "2026-09-16T12:00:00.000+00:00", "details": null
    });
    assert!(decode(&exact).is_ok());

    let mut unknown = exact.clone();
    unknown["extra"] = json!(1);
    assert!(decode(&unknown).is_err());

    for member in ["reason", "details", "kind", "object", "at", "actor"] {
        let mut missing = exact.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert!(decode(&missing).is_err(), "missing {member}");
    }

    let mut array = exact.clone();
    array["object"] = json!(["meta", ["k"]]);
    assert!(decode(&array).is_err());

    let mut nested = exact.clone();
    nested["object"]["extra"] = json!(1);
    assert!(decode(&nested).is_err());

    assert!(decode(&json!([])).is_err());
}

// ---------------------------------------------------------------------------------------------
// Entries that the strict reader must be able to read back.

fn nested(depth: usize) -> Value {
    let mut value = json!("leaf");
    for _ in 0..depth {
        value = Value::Array(vec![value]);
    }
    value
}

#[test]
fn an_entry_that_the_strict_reader_cannot_read_back_is_refused() {
    let (_dir, store) = fresh();
    append_meta(&store, 1);
    let result = store.immediate(|tx| {
        let mut entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
        entry.details = Some(BoundedValue::new(nested(200)).unwrap());
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    append_meta(&store, 1);
    let rows = store.evidence_walk(1).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(evidence_verify(&rows).is_ok());
}

#[test]
fn details_that_are_json_null_are_refused() {
    let (_dir, store) = fresh();
    let result = store.immediate(|tx| {
        let mut entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
        entry.details = Some(BoundedValue::new(Value::Null).unwrap());
        tx.evidence_append(&entry)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    assert!(store.evidence_walk(1).unwrap().is_empty());
}

#[test]
fn verification_refuses_an_entry_that_breaks_its_bounds_even_with_a_matching_hash() {
    let make = |change: &dyn Fn(&mut EvidenceEntry)| {
        let mut entry = loose_entry();
        change(&mut entry);
        let hash = entry_hash(&EntryHash::genesis(), &entry).unwrap();
        vec![task_runtime_store::EvidenceRow {
            seq: 7,
            entry,
            prev_hash: EntryHash::genesis(),
            hash,
        }]
    };
    assert!(evidence_verify(&make(&|_| {})).is_ok());
    type Change = Box<dyn Fn(&mut EvidenceEntry)>;
    let cases: Vec<(&str, Change)> = vec![
        ("kind", Box::new(|e| e.kind = "Bad Kind".to_owned())),
        ("actor", Box::new(|e| e.actor.clear())),
        ("key arity", Box::new(|e| e.object.key.clear())),
        (
            "null details",
            Box::new(|e| e.details = Some(BoundedValue::new(Value::Null).unwrap())),
        ),
    ];
    for (what, change) in cases {
        assert_eq!(chain_break(evidence_verify(&make(&*change))), 7, "{what}");
    }
}

// ---------------------------------------------------------------------------------------------
// Rows that were changed outside the store.

/// Rewrites the evidence table without the `STRICT` type rules, as a writer with file access can.
fn loosen_evidence(connection: &Connection) {
    connection
        .execute_batch(
            "DROP TRIGGER evidence_append_only_update; DROP TRIGGER evidence_append_only_delete;
             CREATE TABLE evidence_loose (seq INTEGER PRIMARY KEY AUTOINCREMENT, entry, prev_hash, hash);
             INSERT INTO evidence_loose SELECT seq, entry, prev_hash, hash FROM evidence;
             DROP TABLE evidence;
             ALTER TABLE evidence_loose RENAME TO evidence;",
        )
        .unwrap();
}

fn assert_chain_break_at(
    result: Result<Vec<task_runtime_store::EvidenceRow>, StoreError>,
    at: u64,
) {
    match result {
        Err(StoreError::Chain(ChainBreak { seq })) => assert_eq!(seq, at),
        other => panic!("expected a chain break at {at}, got {other:?}"),
    }
}

#[test]
fn an_entry_stored_as_text_fails_the_walk_as_a_chain_break() {
    let (dir, store) = fresh();
    append_meta(&store, 3);
    let connection = raw(&dir);
    loosen_evidence(&connection);
    connection
        .execute(
            "UPDATE evidence SET entry = CAST(entry AS TEXT) WHERE seq = 2",
            [],
        )
        .unwrap();
    assert_chain_break_at(store.evidence_walk(1), 2);
}

#[test]
fn a_hash_that_is_not_utf8_fails_the_walk_as_a_chain_break() {
    let (dir, store) = fresh();
    append_meta(&store, 3);
    let connection = raw(&dir);
    loosen_evidence(&connection);
    connection
        .execute("UPDATE evidence SET hash = x'ff80' WHERE seq = 3", [])
        .unwrap();
    assert_chain_break_at(store.evidence_walk(1), 3);
}

#[test]
fn a_negative_seq_fails_the_walk_as_a_chain_break_at_zero() {
    let (dir, store) = fresh();
    append_meta(&store, 2);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute("UPDATE evidence SET seq = -5 WHERE seq = 1", [])
        .unwrap();
    assert_chain_break_at(store.evidence_walk(1), 0);
}

#[test]
fn an_unreadable_head_hash_fails_an_append_as_a_chain_break_at_the_head() {
    let (dir, store) = fresh();
    append_meta(&store, 2);
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute("UPDATE evidence SET hash = 'nothing' WHERE seq = 2", [])
        .unwrap();
    let result = store.immediate(|tx| {
        let entry = entry_for(tx, meta_ref(), "epoch.noted", "runtime");
        tx.evidence_append(&entry)
    });
    match result {
        Err(StoreError::Chain(ChainBreak { seq })) => assert_eq!(seq, 2),
        other => panic!("expected a chain break at 2, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// A refused acceptance id is used once.

#[test]
fn a_refused_acceptance_id_is_recorded_once() {
    let (dir, store) = fresh();
    let entry = |version: u64| {
        let mut entry = loose_entry();
        entry.kind = "acceptance.rejected".to_owned();
        entry.object = ObjectRef::new(
            ObjectKind::RejectedAcceptance,
            vec![text("acc_00000000000000000000000000000fff")],
        )
        .unwrap();
        entry.object_version = version;
        entry
    };
    store.immediate(|tx| tx.evidence_append(&entry(1))).unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.evidence_append(&entry(2)))),
        ReasonCode::IdempotencyConflict
    );
    assert_eq!(store.evidence_walk(1).unwrap().len(), 1);
    let connection = raw(&dir);
    for sql in [
        "UPDATE rejected_acceptances SET acceptance_id = 'other'",
        "DELETE FROM rejected_acceptances",
    ] {
        let error = connection.execute(sql, []).unwrap_err().to_string();
        assert!(error.contains("kept"), "{sql}: {error}");
    }
}

#[test]
fn an_acceptance_cannot_reuse_a_refused_acceptance_id() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    store
        .immediate(|tx| tx.insert_profile(&world.profile))
        .unwrap();
    let mut entry = loose_entry();
    entry.kind = "acceptance.rejected".to_owned();
    entry.object = ObjectRef::new(
        ObjectKind::RejectedAcceptance,
        vec![text(world.acceptance.acceptance_id.as_str())],
    )
    .unwrap();
    entry.object_version = 1;
    store.immediate(|tx| tx.evidence_append(&entry)).unwrap();
    let result = world.run(&store, |w, tx| tx.insert_acceptance(&w.acceptance));
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

// ---------------------------------------------------------------------------------------------
// The reads that find rows without a scan: the rows under a kind and first key part, the rows of
// one kind in a range, the last row about an exact object, and one row by its seq.

fn denied_object(parts: [&str; 3]) -> ObjectRef {
    ObjectRef::new(
        ObjectKind::DeniedRequest,
        parts.iter().map(|part| text(part)).collect(),
    )
    .unwrap()
}

fn append_denied(store: &Store, parts: [&str; 3]) {
    store
        .immediate(|tx| {
            let mut entry = loose_entry();
            entry.kind = "profile.request-denied".to_owned();
            entry.object = denied_object(parts);
            entry.object_version = 0;
            tx.evidence_append(&entry)?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_last_row_about_an_object_matches_its_kind_and_every_key_part_exactly() {
    let (_dir, store) = fresh();
    append_meta(&store, 1); // seq 1
    append_denied(&store, ["a", "b", "cd"]); // seq 2
    append_denied(&store, ["a%", "b", "c"]); // seq 3
    append_denied(&store, ["a", "b", "c"]); // seq 4
    append_denied(&store, ["a", "b", "c"]); // seq 5
    let last = |object: ObjectRef| store.read(|tx| tx.evidence_last_seq(&object)).unwrap();
    assert_eq!(last(denied_object(["a", "b", "c"])), Some(5));
    assert_eq!(last(denied_object(["a", "b", "cd"])), Some(2));
    assert_eq!(last(denied_object(["a%", "b", "c"])), Some(3));
    // A key part that only looks like a stored part, by prefix, pattern, or case, is not a match.
    for near in [
        ["a", "b", "c%"],
        ["a", "b", ""],
        ["A", "b", "c"],
        ["a", "c", "b"],
    ] {
        assert_eq!(last(denied_object(near)), None, "{near:?}");
    }
    assert_eq!(last(meta_ref()), Some(1));
    // The kind must match too: a task with the key of the meta row is another object.
    let other_kind = ObjectRef::new(ObjectKind::Tasks, vec![text("database_epoch")]).unwrap();
    assert_eq!(last(other_kind), None);
}

#[test]
fn the_last_row_about_an_object_with_an_integer_key_part_matches_the_integer() {
    let (_dir, store) = fresh();
    let world = seeded_world(&store);
    let grant = |version: u64| {
        ObjectRef::new(
            ObjectKind::Grants,
            vec![
                text(world.grant.grant_id.as_str()),
                KeyPart::Integer(version),
            ],
        )
        .unwrap()
    };
    store
        .immediate(|tx| {
            let entry = entry_for(
                tx,
                grant(world.grant.grant_version),
                "grant.issued",
                "uid:1",
            );
            tx.evidence_append(&entry)?;
            Ok(())
        })
        .unwrap();
    let last = |object: ObjectRef| store.read(|tx| tx.evidence_last_seq(&object)).unwrap();
    assert_eq!(last(grant(world.grant.grant_version)), Some(1));
    assert_eq!(last(grant(world.grant.grant_version + 1)), None);
}

#[test]
fn an_object_with_no_row_has_no_last_seq() {
    let (_dir, store) = fresh();
    let nothing = denied_object(["x", "y", "z"]);
    assert_eq!(
        store.read(|tx| tx.evidence_last_seq(&nothing)).unwrap(),
        None
    );
}

#[test]
fn the_last_row_about_an_object_with_many_rows_is_found() {
    let (_dir, store) = fresh();
    for _ in 0..30 {
        append_denied(&store, ["a", "b", "c"]);
        append_denied(&store, ["a", "b", "other"]);
    }
    let object = denied_object(["a", "b", "c"]);
    assert_eq!(
        store.read(|tx| tx.evidence_last_seq(&object)).unwrap(),
        Some(59)
    );
}

#[test]
fn one_row_reads_by_its_seq_and_a_missing_seq_gives_none() {
    let (_dir, store) = fresh();
    append_meta(&store, 3);
    let all = store.evidence_walk(1).unwrap();
    let row = |seq: u64| store.read(|tx| tx.evidence_row(seq)).unwrap();
    assert_eq!(row(2), Some(all[1].clone()));
    assert_eq!(row(4), None);
    assert_eq!(row(0), None);
}

#[test]
fn the_seqs_under_a_kind_and_first_key_part_ignore_the_other_parts_and_obey_the_limit() {
    let (_dir, store) = fresh();
    append_denied(&store, ["a", "b", "c"]); // 1
    append_denied(&store, ["x", "b", "c"]); // 2
    append_denied(&store, ["a", "z", "q"]); // 3
    append_meta(&store, 1); // 4
    append_denied(&store, ["a", "b", "c"]); // 5
    let part = KeyPart::Text("a".to_owned());
    let under = |kind, limit| {
        store
            .read(|tx| tx.evidence_seqs_under(kind, &part, limit))
            .unwrap()
    };
    assert_eq!(under(ObjectKind::DeniedRequest, 100), vec![1, 3, 5]);
    assert_eq!(under(ObjectKind::DeniedRequest, 2), vec![1, 3]);
    assert_eq!(under(ObjectKind::DeniedRequest, 0), Vec::<u64>::new());
    assert_eq!(under(ObjectKind::Tasks, 100), Vec::<u64>::new());
    let none = KeyPart::Text("nothing".to_owned());
    assert!(store
        .read(|tx| tx.evidence_seqs_under(ObjectKind::DeniedRequest, &none, 10))
        .unwrap()
        .is_empty());
}

#[test]
fn the_seqs_of_one_kind_in_a_range_hold_only_that_kind_inside_the_range() {
    let (_dir, store) = fresh();
    append_denied(&store, ["a", "b", "c"]); // 1
    append_meta(&store, 1); // 2
    append_denied(&store, ["x", "b", "c"]); // 3
    append_meta(&store, 1); // 4
    append_denied(&store, ["y", "b", "c"]); // 5
    append_meta(&store, 1); // 6
    let between = |from, to, limit| {
        store
            .read(|tx| tx.evidence_seqs_of_kind_between(ObjectKind::Meta, from, to, limit))
            .unwrap()
    };
    assert_eq!(between(1, 6, 10), vec![2, 4, 6]);
    assert_eq!(between(3, 5, 10), vec![4]);
    assert_eq!(between(4, 4, 10), vec![4]);
    assert_eq!(between(5, 3, 10), Vec::<u64>::new());
    assert_eq!(between(1, 6, 2), vec![2, 4]);
}

#[test]
fn the_lookups_skip_a_damaged_entry_and_still_find_the_rows_before_it() {
    let (dir, store) = fresh();
    append_denied(&store, ["a", "b", "c"]); // 1
    append_denied(&store, ["a", "b", "c"]); // 2
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (x'6e6f74206a736f6e', 'p', 'h')",
            [],
        )
        .unwrap(); // 3, not JSON
    drop(connection);
    let part = KeyPart::Text("a".to_owned());
    assert_eq!(
        store
            .read(|tx| tx.evidence_seqs_under(ObjectKind::DeniedRequest, &part, 10))
            .unwrap(),
        vec![1, 2]
    );
    assert_eq!(
        store
            .read(|tx| tx.evidence_last_seq(&denied_object(["a", "b", "c"])))
            .unwrap(),
        Some(2)
    );
}

#[test]
fn a_stored_entry_that_is_not_json_is_reported_and_a_healthy_chain_reports_none() {
    let (dir, store) = fresh();
    append_denied(&store, ["a", "b", "c"]);
    let damaged = || store.read(|tx| tx.evidence_has_damaged_entry()).unwrap();
    assert!(!damaged());
    let connection = raw(&dir);
    drop_triggers(&connection);
    connection
        .execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (x'6e6f74206a736f6e', 'p', 'h')",
            [],
        )
        .unwrap();
    assert!(damaged());
}
