//! Opening a store, the schema, and the database epoch.

mod common;

use common::*;
use rusqlite::Connection;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::{OpenOptions, Store, StoreError};

#[test]
fn a_new_database_records_the_supplied_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        &dir.path().join("store.db"),
        options("db_00000000000000000000000000000007"),
    )
    .unwrap();
    assert_eq!(
        store.database_epoch().unwrap(),
        id("db_00000000000000000000000000000007")
    );
}

#[test]
fn a_second_open_keeps_the_stored_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(Store::open(&path, options("db_00000000000000000000000000000001")).unwrap());
    let store = Store::open(&path, options("db_00000000000000000000000000000002")).unwrap();
    assert_eq!(
        store.database_epoch().unwrap(),
        id("db_00000000000000000000000000000001")
    );
    drop(store);
    let connection = Connection::open(&path).unwrap();
    let epochs: i64 = connection
        .query_row(
            "SELECT count(*) FROM meta WHERE key = 'database_epoch'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(epochs, 1);
}

#[test]
fn the_schema_holds_every_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open_at(&path));
    drop(open_at(&path));
    let connection = Connection::open(&path).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let tables: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for table in [
        "applied_revocation_directives",
        "acceptances",
        "actions",
        "actuator_locks",
        "edge_observations",
        "admission_evidence",
        "approval_requests",
        "approvals",
        "claims",
        "context_refs",
        "evidence",
        "grants",
        "hardware_key_counters",
        "hardware_authorizations",
        "neuronedge_os_receipts",
        "neuron_live_state",
        "idempotency",
        "inference_requests",
        "leases",
        "ledgers",
        "meta",
        "org_units",
        "org_role_bindings",
        "org_restore_fence",
        "org_policy_revisions",
        "org_budget_ledgers",
        "org_threshold_rules",
        "org_action_approvals",
        "placements",
        "policies",
        "profiles",
        "quarantines",
        "coordinator_credentials",
        "coordinator_cursors",
        "coordinator_imported_items",
        "coordinator_projection_outbox",
        "receipts",
        "reservations",
        "restore_epochs",
        "revocation_work",
        "root_rotations",
        "tasks",
        "sessions",
        "session_sinkholes",
        "session_tombstones",
        "task_quarantines",
        "task_taint_marks",
        "workspace_provenance",
        "workspace_taint_marks",
        "workspace_attachments",
        "action_defense_bindings",
        "approval_defense_bindings",
        "task_friction_counters",
        "approval_inspection_bindings",
        "action_inspection_bindings",
        "defense_policy_state",
        "pending_defense_policy_changes",
        "defense_relaxation_challenges",
    ] {
        assert!(tables.iter().any(|name| name == table), "missing {table}");
    }
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 18);
}

#[test]
fn a_newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open_at(&path));
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 19)
        .unwrap();
    assert!(matches!(
        Store::open(&path, options("db_00000000000000000000000000000001")),
        Err(StoreError::Reason(ReasonCode::SchemaUnsupported))
    ));
}

#[test]
fn a_busy_timeout_sqlite_cannot_hold_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let result = Store::open(
        &dir.path().join("store.db"),
        OpenOptions {
            busy_timeout_ms: u64::from(u32::MAX),
            new_epoch: id("db_00000000000000000000000000000001"),
        },
    );
    assert!(matches!(
        result,
        Err(StoreError::Reason(ReasonCode::InputAmbiguous))
    ));
}

/// Puts a new database back at the schema before the second migration. The later coordinator
/// objects go too, so the rewind leaves the first schema.
const DROP_THE_SECOND_MIGRATION: &str =
    "DROP TABLE mcp_ephemeral_args; DROP TABLE freeze_reservations; DROP TABLE projection_dead_letters; DROP TABLE revocation_work; DROP TABLE root_rotations; DROP TABLE rotated_root_channels; DROP TABLE coordinator_grant_origins; DROP TABLE subtree_command_results; DROP TRIGGER fence_restored_grants; DROP TABLE child_issuance; DROP TABLE budget_reclamations;
     DROP TABLE revoked_grant_ancestors; DROP TABLE lineage_counters;
     DROP INDEX grants_by_root; DROP INDEX grants_by_parent;
     ALTER TABLE grants DROP COLUMN root_grant_id; ALTER TABLE grants DROP COLUMN parent_grant_id;
     ALTER TABLE grants DROP COLUMN frozen; ALTER TABLE grants DROP COLUMN restore_fenced;
     DROP TABLE reservations;
     DROP TABLE governed_runs; DROP TABLE operation_bindings; DROP INDEX evidence_object; \
     DROP INDEX approvals_by_task; DROP INDEX grants_by_task; DROP INDEX placements_by_task; \
     DROP INDEX coordinator_items_by_credential; \
     DROP TABLE coordinator_projection_outbox; DROP TABLE coordinator_pending_cancellations; \
     DROP TABLE coordinator_consumed_decisions; DROP TABLE coordinator_imported_items; \
     DROP TABLE coordinator_cursors; DROP TABLE coordinator_credentials;";

/// The names of the indexes of a table.
fn indexes_of(path: &std::path::Path, table: &str) -> Vec<String> {
    let connection = Connection::open(path).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?1")
        .unwrap();
    let names: Vec<String> = statement
        .query_map([table], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    names
}

/// The names of the indexes of the evidence table.
fn evidence_indexes(path: &std::path::Path) -> Vec<String> {
    let connection = Connection::open(path).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'evidence'")
        .unwrap();
    let names: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    names
}

#[test]
fn a_new_database_has_the_evidence_object_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open_at(&path));
    assert!(evidence_indexes(&path).contains(&"evidence_object".to_owned()));
}

#[test]
fn a_database_at_the_older_schema_opens_and_gets_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open_at(&path));
    let connection = Connection::open(&path).unwrap();
    rewind(&connection);
    connection.pragma_update(None, "user_version", 1).unwrap();
    drop(connection);
    assert!(!evidence_indexes(&path).contains(&"evidence_object".to_owned()));

    let store = open_at(&path);
    assert_eq!(store.schema_version().unwrap(), 18);
    drop(store);

    assert!(evidence_indexes(&path).contains(&"evidence_object".to_owned()));
    for (table, index) in [
        ("approvals", "approvals_by_task"),
        ("grants", "grants_by_task"),
        ("placements", "placements_by_task"),
    ] {
        assert!(
            indexes_of(&path, table).contains(&index.to_owned()),
            "{index}"
        );
    }
    let version: i64 = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 18);
}

#[test]
fn a_database_at_the_older_schema_with_a_damaged_entry_opens_gets_the_index_and_reports_the_break()
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    {
        let store = open_at(&path);
        store
            .immediate(|tx| {
                let state = tx
                    .object_state(
                        &task_runtime_store::ObjectRef::new(
                            task_runtime_store::ObjectKind::Meta,
                            vec![task_runtime_store::KeyPart::Text(
                                "database_epoch".to_owned(),
                            )],
                        )
                        .unwrap(),
                    )?
                    .unwrap();
                let entry = task_runtime_store::EvidenceEntry {
                    kind: "epoch.noted".to_owned(),
                    object: task_runtime_store::ObjectRef::new(
                        task_runtime_store::ObjectKind::Meta,
                        vec![task_runtime_store::KeyPart::Text(
                            "database_epoch".to_owned(),
                        )],
                    )
                    .unwrap(),
                    object_version: state.version,
                    object_digest: state.digest,
                    actor: "runtime".to_owned(),
                    reason: None,
                    at: instant("2026-09-16T12:00:00.000+00:00"),
                    details: None,
                };
                tx.evidence_append(&entry)?;
                Ok(())
            })
            .unwrap();
    }
    let connection = Connection::open(&path).unwrap();
    rewind(&connection);
    connection
        .execute_batch(
            "DROP TRIGGER evidence_append_only_update; DROP TRIGGER evidence_append_only_delete;",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (x'6e6f74206a736f6e', 'a', 'b')",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (x'fffefd', 'c', 'd')",
            [],
        )
        .unwrap();
    connection.pragma_update(None, "user_version", 1).unwrap();
    drop(connection);

    let store = open_at(&path);
    assert_eq!(store.schema_version().unwrap(), 18);
    assert!(evidence_indexes(&path).contains(&"evidence_object".to_owned()));
    let broken = store
        .evidence_walk(1)
        .expect_err("the damaged entry is reported");
    assert!(matches!(
        broken,
        StoreError::Chain(task_runtime_store::ChainBreak { seq: 2 })
    ));
}

fn undo_org_schema(db: &Connection) {
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch(UNDO_SESSIONS).unwrap();
    db.execute_batch(
        "DROP TABLE actuator_locks; DROP TABLE edge_observations; DROP TABLE hardware_no_send_closures; DROP TABLE action_hardware_provenance;
DROP TABLE neuron_epoch_base; DROP TABLE neuron_receipt_archive;
DROP TABLE hardware_authorizations; DROP TABLE hardware_key_counters;
DROP TABLE neuronedge_os_receipts; DROP TABLE neuron_live_state;
DROP TABLE org_policy_revisions; DROP TABLE org_units;
DROP TABLE org_role_bindings; DROP TABLE org_budget_ledgers;
DROP TABLE org_threshold_rules; DROP TABLE org_action_approvals; DROP TABLE org_restore_fence;
ALTER TABLE actions DROP COLUMN org_binding_core_digest;
ALTER TABLE reservations DROP COLUMN org_unit_id;
ALTER TABLE reservations DROP COLUMN org_period_id;
ALTER TABLE reservations DROP COLUMN org_charged_path_json;",
    )
    .unwrap();
}
fn rewind(connection: &Connection) {
    undo_org_schema(connection);
    connection.execute_batch(DROP_THE_SECOND_MIGRATION).unwrap();
    let initial = include_str!("../migrations/0001_initial.sql");
    connection
        .execute_batch(
            &initial[initial.find("CREATE TABLE reservations").unwrap()
                ..initial.find("CREATE TABLE quarantines").unwrap()],
        )
        .unwrap();
}

#[test]
fn upgrade_normalizes_queued_action_events_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let opts = || options("db_00000000000000000000000000000001");
    drop(Store::open(&path, opts()).unwrap());
    let db = Connection::open(&path).unwrap();
    undo_org_schema(&db);
    db.pragma_update(None, "user_version", 7).unwrap();
    for (id, body) in [
        (
            "a",
            r#"{"event_type":"action.uncertain","reconciliation_state":"reconcile_needed"}"#,
        ),
        (
            "b",
            r#"{"event_type":"action.completed","summary":"action.uncertain"}"#,
        ),
    ] {
        db.execute("INSERT INTO coordinator_projection_outbox(coordinator_id,event_id,unit_id,event_json,enqueued_at) VALUES ('local',?1,'unit',?2,'now')",rusqlite::params![id,body.as_bytes()]).unwrap();
    }
    drop(db);
    let store = Store::open(&path, opts()).unwrap();
    let rows = store
        .read(|tx| tx.queued_projection_events("local", 20))
        .unwrap();
    assert!(rows[0].freeze);
    assert_eq!(
        rows[0].event_json,
        br#"{"event_type":"action_uncertain","reconciliation_state":"ReconcileNeeded"}"#
    );
    assert_eq!(
        rows[1].event_json,
        br#"{"event_type":"action_dispatched","summary":"action.uncertain"}"#
    );
}

#[test]
fn migration_stamps_existing_and_new_tasks_and_limits_active_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let mut world = World::new();
    store.immediate(|tx| world.seed(tx)).unwrap();
    let db = Connection::open(&path).unwrap();
    let epoch = store.database_epoch().unwrap().as_str().to_owned();
    let stamp = || {
        db.query_row("SELECT created_database_epoch FROM tasks", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap()
    };
    assert_eq!(stamp(), epoch);
    drop(store);
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch(UNDO_SESSIONS).unwrap();
    db.pragma_update(None, "user_version", 12).unwrap();
    let upgraded = open_at(&path);
    assert_eq!(upgraded.schema_version().unwrap(), 18);
    assert_eq!(stamp(), epoch);
    let insert = |id: &str| {
        db.execute("INSERT INTO sessions SELECT ?,org_id,task_id,1,created_database_epoch,'boot_00000000000000000000000000000001',1,NULL,NULL FROM tasks",[id])
    };
    insert("first").unwrap();
    assert_eq!(
        insert("second")
            .unwrap_err()
            .sqlite_error()
            .unwrap()
            .extended_code,
        rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    );
    db.execute("UPDATE sessions SET closed_cleanly_at_ms=2", [])
        .unwrap();
    insert("second").unwrap();
}

const UNDO_SESSIONS:&str="DROP TABLE applied_revocation_directives; DROP INDEX idx_tasks_org_created_at_ms; ALTER TABLE tasks DROP COLUMN created_at_ms; DROP TABLE session_sinkholes; DROP TABLE coordinator_approval_submissions; DROP TABLE task_friction_counters; DROP TABLE approval_inspection_bindings; DROP TABLE action_inspection_bindings;
DROP TABLE task_taint_marks; DROP TABLE workspace_provenance;
DROP TABLE workspace_taint_marks; DROP TABLE workspace_attachments;
DROP TABLE action_defense_bindings; DROP TABLE approval_defense_bindings;
DROP TABLE pending_defense_policy_changes; DROP TABLE defense_policy_state; DROP TABLE defense_relaxation_challenges;
DROP TABLE sessions; DROP TABLE session_tombstones; DROP TABLE task_quarantines; ALTER TABLE tasks DROP COLUMN created_database_epoch;";

#[test]
fn migration_preserves_uncertainty_for_nonterminal_tasks_after_restore() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let mut world = World::new();
    store.immediate(|tx| world.seed(tx)).unwrap();
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch(UNDO_SESSIONS).unwrap();
    db.execute(
        "INSERT INTO restore_epochs(restore_epoch,created_at) VALUES('prior','now')",
        [],
    )
    .unwrap();
    db.pragma_update(None, "user_version", 12).unwrap();
    let _store = open_at(&path);
    let stamp: Option<String> = db
        .query_row("SELECT created_database_epoch FROM tasks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stamp, None);
}

#[test]
fn inspection_upgrade_preserves_legacy_challenges_and_accepts_version_four() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
        CREATE TABLE approval_requests(approval_id TEXT PRIMARY KEY) STRICT;
        INSERT INTO approval_requests VALUES ('first'),('second'),('third');",
    )
    .unwrap();
    db.execute_batch(include_str!(
        "../migrations/0014_causal_taint_and_policy.sql"
    ))
    .unwrap();
    db.execute_batch(
        "INSERT INTO approval_defense_bindings VALUES ('first','a','b',2),('second','c','d',3);",
    )
    .unwrap();
    db.execute_batch(include_str!(
        "../migrations/0015_friction_and_inspection.sql"
    ))
    .unwrap();
    db.execute_batch("INSERT INTO approval_defense_bindings VALUES ('third','e','f',4);")
        .unwrap();
    let rows=db.prepare("SELECT approval_id,taint_set_digest,defense_policy_digest,challenge_version FROM approval_defense_bindings ORDER BY approval_id").unwrap()
        .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u8>(3)?))).unwrap()
        .collect::<Result<Vec<_>,_>>().unwrap();
    assert_eq!(
        rows,
        vec![
            ("first".into(), "a".into(), "b".into(), 2),
            ("second".into(), "c".into(), "d".into(), 3),
            ("third".into(), "e".into(), "f".into(), 4)
        ]
    );
    assert!(db
        .execute(
            "UPDATE approval_defense_bindings SET challenge_version=5",
            []
        )
        .is_err());
}

#[test]
fn populated_v14_upgrades_through_store_open_with_intact_foreign_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let world = World::ready(&store);
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch(
        "DROP TABLE applied_revocation_directives; DROP INDEX idx_tasks_org_created_at_ms; ALTER TABLE tasks DROP COLUMN created_at_ms; DROP TABLE session_sinkholes; DROP TABLE coordinator_approval_submissions;
        DROP TABLE task_friction_counters; DROP TABLE approval_inspection_bindings;
        DROP TABLE action_inspection_bindings; DROP TABLE approval_defense_bindings;",
    )
    .unwrap();
    let schema = include_str!("../migrations/0014_causal_taint_and_policy.sql");
    let start = schema
        .find("CREATE TABLE approval_defense_bindings")
        .unwrap();
    let end = schema.find("CREATE TABLE defense_policy_state").unwrap();
    db.execute_batch(&schema[start..end]).unwrap();
    let id = world.approval.approval_id.as_str();
    db.execute(
        "INSERT INTO approval_defense_bindings VALUES (?,'taint','policy',3)",
        [id],
    )
    .unwrap();
    db.pragma_update(None, "user_version", 14).unwrap();
    drop(db);
    let _store = Store::open(&path, options("db_00000000000000000000000000000002")).unwrap();
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        18
    );
    assert_eq!(db.query_row("SELECT count(*) FROM approval_defense_bindings WHERE approval_id=? AND taint_set_digest='taint' AND defense_policy_digest='policy' AND challenge_version=3",[id],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(
        db.execute(
            "UPDATE approval_defense_bindings SET challenge_version=4 WHERE approval_id=?",
            [id]
        )
        .unwrap(),
        1
    );
    assert!(db
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query([])
        .unwrap()
        .next()
        .unwrap()
        .is_none());
}

#[test]
fn populated_v15_adds_sinkhole_indexes_and_enforces_capture_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    World::running(&store);
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(common::UNDO_RECONNECT).unwrap();
    db.execute_batch("DROP TABLE applied_revocation_directives; DROP INDEX idx_tasks_org_created_at_ms; ALTER TABLE tasks DROP COLUMN created_at_ms; DROP TABLE session_sinkholes; PRAGMA user_version=15;")
        .unwrap();
    let upgraded = open_at(&path);
    assert_eq!(upgraded.schema_version().unwrap(), 18);
    let indexes = indexes_of(&path, "session_sinkholes");
    for name in ["session_sinkholes_active", "session_sinkholes_by_task"] {
        assert!(indexes.iter().any(|i| i == name));
    }
    let insert = |requests, bytes| {
        db.execute("INSERT INTO session_sinkholes SELECT ?1 || '-' || ?2,org_id,task_id,'test','host',1,2,?1,?2,'boot',NULL,NULL,NULL FROM tasks LIMIT 1",rusqlite::params![requests,bytes])
    };
    for (requests, bytes) in [(0, 16384), (65, 16384), (1, 16383), (1, 1048577)] {
        assert_eq!(
            insert(requests, bytes)
                .unwrap_err()
                .sqlite_error()
                .unwrap()
                .extended_code,
            rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
        );
    }
    assert_eq!(insert(1, 16384).unwrap(), 1);
    assert_eq!(insert(64, 1048576).unwrap(), 1);
}
