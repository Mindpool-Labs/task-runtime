//! A consistent copy of the database, its schema number, and the head of the evidence chain.

mod common;

use common::*;
use rusqlite::Connection;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::{
    latest_schema, stored_schema, EvidenceEntry, KeyPart, ObjectKind, ObjectRef, Store,
};

fn meta_ref() -> ObjectRef {
    ObjectRef::new(
        ObjectKind::Meta,
        vec![KeyPart::Text("database_epoch".to_owned())],
    )
    .unwrap()
}

/// Appends `count` entries about the epoch row in one transaction.
fn append(store: &Store, count: usize) {
    store
        .immediate(|tx| {
            for _ in 0..count {
                let state = tx.object_state(&meta_ref())?.unwrap();
                tx.evidence_append(&EvidenceEntry {
                    kind: "epoch.noted".to_owned(),
                    object: meta_ref(),
                    object_version: state.version,
                    object_digest: state.digest,
                    actor: "runtime".to_owned(),
                    reason: None,
                    at: instant("2026-09-16T12:00:00.000+00:00"),
                    details: None,
                })?;
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_copy_opens_and_holds_the_same_rows_and_the_same_evidence_head() {
    let (dir, store) = fresh();
    append(&store, 3);
    let copy = dir.path().join("copy.db");

    store.backup_into(&copy).unwrap();

    let opened = open_at(&copy);
    assert_eq!(
        opened.database_epoch().unwrap(),
        store.database_epoch().unwrap()
    );
    assert_eq!(
        opened.evidence_walk(0).unwrap(),
        store.evidence_walk(0).unwrap()
    );
    assert_eq!(
        opened.evidence_head().unwrap(),
        store.evidence_head().unwrap()
    );
    assert_eq!(opened.evidence_head().unwrap().unwrap().0, 3);
}

#[test]
fn a_copy_changes_nothing_in_the_source() {
    let (dir, store) = fresh();
    append(&store, 2);
    let before = store.evidence_walk(0).unwrap();

    store.backup_into(&dir.path().join("copy.db")).unwrap();

    assert_eq!(store.evidence_walk(0).unwrap(), before);
}

#[test]
fn a_copy_to_an_existing_file_is_refused_and_the_file_is_kept() {
    let (dir, store) = fresh();
    let target = dir.path().join("copy.db");
    std::fs::write(&target, b"existing").unwrap();

    assert_eq!(
        reason(store.backup_into(&target)),
        ReasonCode::InputAmbiguous
    );

    assert_eq!(std::fs::read(&target).unwrap(), b"existing");
}

#[test]
fn the_schema_of_a_missing_current_and_newer_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    assert_eq!(stored_schema(&path).unwrap(), None);
    assert!(!path.exists(), "reading a missing file creates nothing");

    drop(open_at(&path));
    assert_eq!(stored_schema(&path).unwrap(), Some(latest_schema()));

    let connection = Connection::open(&path).unwrap();
    connection
        .pragma_update(None, "user_version", latest_schema() + 1)
        .unwrap();
    drop(connection);
    assert_eq!(stored_schema(&path).unwrap(), Some(latest_schema() + 1));
}

#[test]
fn reading_the_schema_of_a_file_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open_at(&path));
    let before = std::fs::read(&path).unwrap();

    stored_schema(&path).unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn an_open_store_reports_the_latest_schema() {
    let (_dir, store) = fresh();
    assert_eq!(store.schema_version().unwrap(), latest_schema());
}

#[test]
fn the_evidence_head_of_an_empty_and_a_filled_log() {
    let (_dir, store) = fresh();
    assert_eq!(store.evidence_head().unwrap(), None);

    append(&store, 2);

    let rows = store.evidence_walk(0).unwrap();
    let last = rows.last().unwrap();
    let (seq, hash) = store.evidence_head().unwrap().unwrap();
    assert_eq!(seq, last.seq);
    assert_eq!(hash, last.hash);
    assert_ne!(hash.as_digest(), &Digest::sha256(b""));
}

#[test]
fn a_copy_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, store) = fresh();
    let target = dir.path().join("copy.db");

    store.backup_into(&target).unwrap();

    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_copy_that_cannot_be_created_leaves_no_file() {
    let (dir, store) = fresh();
    let target = dir.path().join("missing").join("copy.db");

    assert!(store.backup_into(&target).is_err());

    assert!(!target.exists());
    assert!(!dir.path().join("missing").exists());
}

#[test]
fn a_relative_or_uri_like_destination_is_refused_and_creates_nothing() {
    let (_dir, store) = fresh();
    // The names are relative to the current directory of the process, and the check must refuse
    // them before anything is made.
    for name in [
        "copy.db",
        "file:copy.db",
        "./copy.db",
        "file:/tmp/uri-target.db?mode=rwc",
    ] {
        let target = std::path::Path::new(name);
        assert_eq!(
            reason(store.backup_into(target)),
            ReasonCode::InputAmbiguous,
            "{name}"
        );
        assert!(!target.exists(), "{name} was created");
    }
    assert!(!std::path::Path::new("/tmp/uri-target.db").exists());
}

#[test]
fn a_destination_with_a_nul_byte_is_refused() {
    let (dir, store) = fresh();
    let target = dir.path().join("copy\0.db");
    assert_eq!(
        reason(store.backup_into(&target)),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_destination_with_query_characters_produces_exactly_that_file() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, store) = fresh();
    for name in ["a?b.db", "a#b.db", "a%20b.db", "a?mode=ro.db"] {
        let target = dir.path().join(name);

        store.backup_into(&target).unwrap();

        assert!(target.is_file(), "{name}");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let copy = open_at(&target);
        assert_eq!(
            copy.database_epoch().unwrap(),
            store.database_epoch().unwrap()
        );
    }
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("a?mode=ro.db-")));
}

#[test]
fn a_relative_path_is_refused_when_the_schema_is_read() {
    assert_eq!(
        reason(stored_schema(std::path::Path::new("store.db"))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(stored_schema(std::path::Path::new("file:store.db"))),
        ReasonCode::InputAmbiguous
    );
}

// The identity of a database file, read without opening it for writing.

fn listing(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

#[test]
fn the_identity_of_a_file_is_its_epoch_its_schema_and_its_evidence_head() {
    let (dir, store) = fresh();
    append(&store, 3);
    let copy = dir.path().join("copy.db");
    store.backup_into(&copy).unwrap();

    let identity = task_runtime_store::database_identity(&copy).unwrap();

    assert_eq!(identity.database_epoch, store.database_epoch().unwrap());
    assert_eq!(identity.schema, latest_schema());
    assert_eq!(identity.evidence_head, store.evidence_head().unwrap());
}

#[test]
fn the_identity_of_an_empty_log_has_no_head() {
    let (dir, store) = fresh();
    let copy = dir.path().join("copy.db");
    store.backup_into(&copy).unwrap();

    let identity = task_runtime_store::database_identity(&copy).unwrap();

    assert_eq!(identity.evidence_head, None);
}

#[test]
fn reading_an_identity_writes_nothing_and_applies_no_migration() {
    let (dir, store) = fresh();
    append(&store, 2);
    let target = tempfile::tempdir().unwrap();
    let copy = target.path().join("copy.db");
    store.backup_into(&copy).unwrap();
    let mut bytes = std::fs::read(&copy).unwrap();
    bytes[60..64].copy_from_slice(&0u32.to_be_bytes());
    std::fs::write(&copy, bytes).unwrap();
    let before = listing(target.path());

    let identity = task_runtime_store::database_identity(&copy).unwrap();

    assert_eq!(
        identity.schema, 0,
        "an older schema is reported, not migrated"
    );
    assert_eq!(
        listing(target.path()),
        before,
        "no file changed or appeared"
    );
    drop(dir);
}

#[test]
fn the_identity_of_a_relative_missing_or_foreign_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for path in [
        std::path::PathBuf::from("store.db"),
        std::path::PathBuf::from("file:store.db"),
        dir.path().join("missing.db"),
    ] {
        assert_eq!(
            reason(task_runtime_store::database_identity(&path)),
            ReasonCode::InputAmbiguous,
            "{path:?}"
        );
    }
    let foreign = dir.path().join("foreign.db");
    std::fs::write(
        &foreign,
        b"this is not a database file at all, only some text",
    )
    .unwrap();
    assert!(task_runtime_store::database_identity(&foreign).is_err());
    assert!(!dir.path().join("missing.db").exists());
}

#[test]
fn the_identity_of_a_relative_path_to_a_real_database_is_refused() {
    // The directory lies below the working directory, so a relative name reaches a real file.
    let dir = tempfile::tempdir_in(".").unwrap();
    let absolute = dir.path().canonicalize().unwrap().join("store.db");
    drop(open_at(&absolute));
    let relative = std::path::Path::new(dir.path().file_name().unwrap()).join("store.db");
    assert!(relative.is_relative());
    assert!(relative.exists());
    assert!(task_runtime_store::database_identity(&absolute).is_ok());

    assert_eq!(
        reason(task_runtime_store::database_identity(&relative)),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_database_without_an_epoch_has_no_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bare.db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT) ; CREATE TABLE evidence (seq INTEGER PRIMARY KEY, entry BLOB, prev_hash TEXT, hash TEXT);")
        .unwrap();
    drop(connection);

    assert_eq!(
        reason(task_runtime_store::database_identity(&path)),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_copy_that_fails_during_the_vacuum_leaves_no_file() {
    let (dir, store) = fresh();
    append(&store, 2);
    // The file name is long, but the file system takes it. SQLite derives the names of its own
    // working files from it and cannot open them, so the vacuum fails after the file was made.
    let target = dir.path().join("a".repeat(250));

    let outcome = store.backup_into(&target);

    assert!(
        matches!(outcome, Err(task_runtime_store::StoreError::Sqlite(_))),
        "{outcome:?}"
    );
    assert!(!target.exists(), "a failed copy left its file");
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("aaaa")));
}
