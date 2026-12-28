//! Restore of a state directory from a backup, the start of a restored runtime, and the schema
//! check of a state directory.

mod support;

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, Message, MessageRole, Secret, TargetStatus, WorkspaceAdapter,
};
use task_runtime_core::budget::Settlement;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::{ActionOutcome, TaskState};
use task_runtime_runtime::actions::approval_id_for;
use task_runtime_runtime::backup::verify_backup;
use task_runtime_runtime::inference::BridgeInferenceRequest;
use task_runtime_runtime::restore::{check_schema, restore_state, SchemaStatus};
use task_runtime_runtime::runtime::{Principal, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_store::Store;

const MARKER: &str = "restore-pending.json";

/// A test that drops a state-directory lock and takes it again runs alone, as in the lock tests.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().await
}

fn admin() -> Principal {
    principal(RUNTIME_ADMIN)
}

fn reconciler() -> Principal {
    principal(RECONCILER)
}

/// Sends one request line and returns the answer line, parsed.
async fn ask(lane: &mut Lane, request: &Value) -> Value {
    lane.lines
        .send(serde_json::to_vec(request).expect("the request serializes"))
        .expect("the runtime reads the line");
    let answer = lane.answers.recv().await.expect("the runtime answers");
    serde_json::from_slice(&answer).expect("the answer is JSON")
}

/// A harness whose task 1 runs.
async fn lanes_world(mut setup: Setup) -> (Harness, Arc<LaneWorkspace>, Lane, Run) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    setup.workspace = Some(Arc::clone(&lanes) as Arc<dyn WorkspaceAdapter>);
    let h = Harness::build(setup);
    let (lane, run) = started(&h, &lanes, 1).await;
    (h, lanes, lane, run)
}

async fn take_backup(h: &Harness, name: &str) -> PathBuf {
    let parent = h.dir.path().join("backups");
    std::fs::create_dir_all(&parent).expect("the backups directory");
    let dest = parent.join(name);
    h.runtime
        .backup(&admin(), &dest)
        .await
        .expect("the backup is taken");
    dest
}

fn manifest_bytes(backup: &Path) -> Vec<u8> {
    std::fs::read(backup.join("manifest.json")).expect("the manifest reads")
}

/// Every file below `dir` with its bytes, by path, leaving out the lock file and the directories
/// that a restore sets aside.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).expect("the directory reads") {
            let path = entry.expect("an entry").path();
            let relative = path
                .strip_prefix(dir)
                .expect("inside")
                .display()
                .to_string();
            if relative == "lock" || relative.starts_with("replaced-") {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else {
                found.insert(relative, std::fs::read(&path).expect("the file reads"));
            }
        }
    }
    found
}

fn replaced_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the directory reads")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("replaced-"))
        })
        .collect();
    found.sort();
    found
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("the path exists")
        .permissions()
        .mode()
        & 0o777
}

/// A running task with one approved attempt, and a backup of that state.
struct Pending {
    h: Harness,
    _lanes: Arc<LaneWorkspace>,
    _lane: Lane,
    _run: Run,
    attempt: task_runtime_core::records::action_intent::ActionIntent,
    backup: PathBuf,
}

async fn pending() -> Pending {
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    let attempt = approved_attempt(&h, 1, 42).await;
    let backup = take_backup(&h, "pending").await;
    Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt,
        backup,
    }
}

// restore_state

#[tokio::test]
async fn a_restore_into_a_new_directory_puts_the_backup_in_place_and_marks_it_pending() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");

    let manifest = restore_state(&p.backup, &dir).expect("the restore runs");

    assert_eq!(manifest, verify_backup(&p.backup).expect("verifies"));
    assert_eq!(
        std::fs::read(dir.join(MARKER)).expect("marker"),
        manifest_bytes(&p.backup)
    );
    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for file in std::iter::once(&manifest.database).chain(&manifest.files) {
        expected.insert(
            file.path.clone(),
            std::fs::read(p.backup.join(&file.path)).expect("the backup file reads"),
        );
    }
    expected.insert(MARKER.to_owned(), manifest_bytes(&p.backup));
    assert_eq!(tree(&dir), expected);
    for path in expected.keys() {
        assert_eq!(mode_of(&dir.join(path)), 0o600, "{path}");
    }
    assert!(
        replaced_dirs(&dir).is_empty(),
        "nothing was there to set aside"
    );
    StateDirLock::acquire(&dir).expect("the restore released the lock");
}

#[tokio::test]
async fn what_a_restore_replaces_is_set_aside_and_not_deleted() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    std::fs::create_dir_all(dir.join("inputs")).expect("inputs");
    std::fs::create_dir_all(dir.join("outputs")).expect("outputs");
    std::fs::create_dir_all(dir.join("leases")).expect("leases");
    std::fs::create_dir_all(dir.join("workspaces").join("w1")).expect("workspaces");
    std::fs::write(dir.join("store.db"), b"old database").expect("db");
    std::fs::write(dir.join("store.db-wal"), b"old wal").expect("wal");
    std::fs::write(dir.join("store.db-shm"), b"old shm").expect("shm");
    std::fs::write(dir.join("inputs").join("old.json"), b"old input").expect("input");
    std::fs::write(dir.join("outputs").join("old.json"), b"old output").expect("output");
    std::fs::write(dir.join("leases").join("l1"), b"lease").expect("lease");
    std::fs::write(dir.join("workspaces").join("w1").join("f"), b"work").expect("work");
    std::fs::write(dir.join("unrelated.txt"), b"mine").expect("unrelated");

    restore_state(&p.backup, &dir).expect("the restore runs");

    let aside = replaced_dirs(&dir);
    assert_eq!(aside.len(), 1);
    let mut kept: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut stack = vec![aside[0].clone()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).expect("reads") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                kept.insert(
                    path.strip_prefix(&aside[0])
                        .expect("inside")
                        .display()
                        .to_string(),
                    std::fs::read(&path).expect("reads"),
                );
            }
        }
    }
    let expected: BTreeMap<String, Vec<u8>> = [
        ("store.db", &b"old database"[..]),
        ("store.db-wal", b"old wal"),
        ("store.db-shm", b"old shm"),
        ("inputs/old.json", b"old input"),
        ("outputs/old.json", b"old output"),
        ("leases/l1", b"lease"),
        ("workspaces/w1/f", b"work"),
    ]
    .into_iter()
    .map(|(path, bytes)| (path.to_owned(), bytes.to_vec()))
    .collect();
    assert_eq!(kept, expected);
    let now = tree(&dir);
    assert_eq!(
        now.get("unrelated.txt").map(Vec::as_slice),
        Some(&b"mine"[..])
    );
    assert!(!now.contains_key("inputs/old.json"));
    assert!(!dir.join("leases").exists() && !dir.join("workspaces").exists());
    assert!(!dir.join("store.db-wal").exists());
    verify_database(&dir, &p.backup);
}

/// The restored database is the one of the backup.
fn verify_database(dir: &Path, backup: &Path) {
    assert_eq!(
        std::fs::read(dir.join("store.db")).expect("the database reads"),
        std::fs::read(backup.join("store.db")).expect("the backup database reads")
    );
}

#[tokio::test]
async fn a_held_lock_refuses_a_restore_and_changes_nothing() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    std::fs::create_dir_all(&dir).expect("the directory");
    std::fs::write(dir.join("store.db"), b"in use").expect("db");
    let _held = StateDirLock::acquire(&dir).expect("a runtime holds the directory");

    let refusal = restore_state(&p.backup, &dir).expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert!(!dir.join(MARKER).exists());
    assert_eq!(
        std::fs::read(dir.join("store.db")).expect("reads"),
        b"in use"
    );
    assert!(replaced_dirs(&dir).is_empty());
}

#[tokio::test]
async fn a_restore_needs_absolute_directories() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    for (backup, state) in [
        (Path::new("relative-backup"), dir.as_path()),
        (p.backup.as_path(), Path::new("relative-state")),
        (p.backup.as_path(), Path::new("file:relative-state")),
    ] {
        let refusal = restore_state(backup, state).expect_err("refused");
        assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    }
    assert!(!Path::new("relative-state").exists());
    assert!(!Path::new("file:relative-state").exists());
    assert!(!dir.exists());
}

#[tokio::test]
async fn a_backup_that_fails_its_check_is_not_restored() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    let mut bytes = std::fs::read(p.backup.join("store.db")).expect("reads");
    bytes.push(1);
    std::fs::write(p.backup.join("store.db"), bytes).expect("writes");

    let refusal = restore_state(&p.backup, &dir).expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(tree(&dir).is_empty(), "{:?}", tree(&dir).keys());
}

#[tokio::test]
async fn a_restore_that_stopped_at_any_step_is_finished_by_a_second_call() {
    let _serial = serial().await;
    let p = pending().await;
    let clean = p.h.dir.path().join("clean");
    restore_state(&p.backup, &clean).expect("a clean restore");
    let expected = tree(&clean);
    let marker = manifest_bytes(&p.backup);

    // Stopped after the marker, before anything moved.
    let after_marker = p.h.dir.path().join("after-marker");
    std::fs::create_dir_all(after_marker.join("inputs")).expect("inputs");
    std::fs::write(after_marker.join("store.db"), b"old").expect("db");
    std::fs::write(after_marker.join(MARKER), &marker).expect("marker");
    restore_state(&p.backup, &after_marker).expect("finished");
    assert_eq!(tree(&after_marker), expected, "after the marker");
    assert_eq!(replaced_dirs(&after_marker).len(), 1);

    // Stopped after the old state moved, before anything was copied in.
    let after_move = p.h.dir.path().join("after-move");
    std::fs::create_dir_all(after_move.join("replaced-0001")).expect("set aside");
    std::fs::write(after_move.join("replaced-0001").join("store.db"), b"old").expect("db");
    std::fs::write(after_move.join(MARKER), &marker).expect("marker");
    restore_state(&p.backup, &after_move).expect("finished");
    assert_eq!(tree(&after_move), expected, "after the move");

    // Stopped while the files were copied in: some files are there and the database is not.
    let mid_copy = p.h.dir.path().join("mid-copy");
    std::fs::create_dir_all(mid_copy.join("inputs")).expect("inputs");
    std::fs::create_dir_all(mid_copy.join("outputs")).expect("outputs");
    for (path, bytes) in &expected {
        if path.starts_with("inputs/") {
            std::fs::write(mid_copy.join(path), bytes).expect("a copied input");
        }
    }
    std::fs::write(mid_copy.join(MARKER), &marker).expect("marker");
    restore_state(&p.backup, &mid_copy).expect("finished");
    assert_eq!(tree(&mid_copy), expected, "while copying");

    // Stopped after the database was copied in: only the marker call is left.
    let done = p.h.dir.path().join("done");
    restore_state(&p.backup, &done).expect("the first call");
    restore_state(&p.backup, &done).expect("the repeat");
    assert_eq!(tree(&done), expected, "after the database");
}

#[tokio::test]
async fn a_restore_of_another_backup_is_refused_while_a_marker_names_the_first() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the first restore");
    p.h.runtime
        .create_task(&principal(ISSUER), create_request(5))
        .await
        .expect("another task is created");
    let other = take_backup(&p.h, "other").await;
    assert_ne!(manifest_bytes(&other), manifest_bytes(&p.backup));
    let before = tree(&dir);

    let refusal = restore_state(&other, &dir).expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(tree(&dir), before);
    assert!(replaced_dirs(&dir).is_empty());
    restore_state(&p.backup, &dir).expect("the first backup restores again");
    assert_eq!(tree(&dir), before);
}

// The refusal of every call that writes or starts work, while the marker exists.

#[tokio::test]
async fn a_runtime_over_a_restored_directory_refuses_every_writing_call_until_it_begins_the_restore(
) {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the restore runs");
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain_before = reader.evidence_walk(0).expect("the chain walks");
    let task_before = reader.read(|tx| tx.get_task(&task_id(1))).expect("reads");
    let issuer = principal(ISSUER);
    let task = task_id(1);
    let action = p.attempt.action_id.clone();
    let approval = approval_id_for(&p.attempt.attempt_id);
    let grant = grant_request(1, 1).grant_id;
    let backup_target = p.h.dir.path().join("backups").join("during");
    let inference = BridgeInferenceRequest {
        messages: vec![Message {
            role: MessageRole::User,
            content: "hello".to_owned(),
        }],
        max_units: 100,
        max_prompt_units: 50,
    };

    let results: Vec<(&str, ReasonCode)> = vec![
        (
            "create_task",
            code(rt.create_task(&issuer, create_request(9)).await.map(drop)),
        ),
        (
            "issue_grant",
            code(
                rt.issue_grant(&issuer, &task, grant_request(1, 2))
                    .await
                    .map(drop),
            ),
        ),
        (
            "revoke_grant",
            code(rt.revoke_grant(&issuer, &task, &grant).await.map(drop)),
        ),
        (
            "start_task",
            code(rt.start_task(&issuer, &task).await.map(drop)),
        ),
        (
            "resume_task",
            code(rt.resume_task(&issuer, &task).await.map(drop)),
        ),
        (
            "cancel_task",
            code(rt.cancel_task(&issuer, &task).await.map(drop)),
        ),
        (
            "propose_action",
            code(
                rt.propose_action(&task, 1, merge_action(42), "merge_change", "k1")
                    .await
                    .map(drop),
            ),
        ),
        (
            "submit_approval",
            code(
                rt.submit_approval(&principal(APPROVER), &approval, "n", "k2")
                    .await
                    .map(drop),
            ),
        ),
        (
            "deny_approval",
            code(
                rt.deny_approval(&principal(APPROVER), &approval, "n")
                    .await
                    .map(drop),
            ),
        ),
        (
            "dispatch",
            code(rt.dispatch(&task, &action).await.map(drop)),
        ),
        ("retry", code(rt.retry(&task, &action).await.map(drop))),
        (
            "request_inference",
            code(rt.request_inference(&task, 1, inference).await.map(drop)),
        ),
        (
            "settle_unknown_inference",
            code(
                rt.settle_unknown_inference(
                    &reconciler(),
                    &id("inf_00000000000000000000000000000001"),
                    Settlement::Unknown,
                )
                .await,
            ),
        ),
        ("recover", code(rt.recover().await.map(drop))),
        ("lease_tick", code(rt.lease_tick().map(drop))),
        ("lifecycle_poll", code(rt.lifecycle_poll().await.map(drop))),
        (
            "query_target",
            code(rt.query_target(&reconciler(), &action).await.map(drop)),
        ),
        (
            "record_reconciliation",
            code(
                rt.record_reconciliation(&reconciler(), &action, ActionOutcome::Succeeded, "ev")
                    .await
                    .map(drop),
            ),
        ),
        (
            "release_known_no_effect",
            code(
                rt.release_known_no_effect(&reconciler(), &action, Settlement::Unknown)
                    .await
                    .map(drop),
            ),
        ),
        (
            "backup",
            code(rt.backup(&admin(), &backup_target).await.map(drop)),
        ),
        (
            "clear_restore_quarantine",
            code(rt.clear_restore_quarantine(&reconciler(), &task).await),
        ),
    ];

    for (call, reason) in results {
        assert_eq!(reason, ReasonCode::QuarantinedRestore, "{call}");
    }
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain_before);
    assert_eq!(
        reader.read(|tx| tx.get_task(&task_id(1))).expect("reads"),
        task_before
    );
    assert!(!backup_target.exists());
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
    // Reading goes on.
    verify_backup(&p.backup).expect("a backup still verifies");
    reader
        .read(|tx| tx.list_open_quarantines())
        .expect("the store reads");
}

fn code(result: Result<(), task_runtime_core::error::RuntimeError>) -> ReasonCode {
    result.expect_err("the call is refused").reason_code
}

// begin_restore

/// Restores the backup of a pending world into a new directory and builds a runtime over it.
fn restored(p: &Pending, name: &str) -> (PathBuf, Runtime, Arc<Store>) {
    restored_from(&p.h, &p.backup, name)
}

fn restored_from(h: &Harness, backup: &Path, name: &str) -> (PathBuf, Runtime, Arc<Store>) {
    let dir = h.dir.path().join(name);
    restore_state(backup, &dir).expect("the restore runs");
    let (rt, reader) = h.runtime_over(&dir);
    (dir, rt, reader)
}

#[tokio::test]
async fn reconciliation_after_a_restore_records_the_target_outcome_without_a_second_send() {
    let _serial = serial().await;
    let counter = Arc::new(CountInference::default());
    let p = lost_answer_world(Setup {
        inference: Some(counter.clone()),
        ..Setup::default()
    })
    .await;
    assert_eq!(p.h.target.sent(), 1);
    let (_dir, rt, reader) = restored(&p, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert_eq!(
        report.recovery.resolved,
        vec![(p.attempt.action_id.clone(), ActionOutcome::Succeeded)]
    );
    assert_eq!(p.h.target.sent(), 1, "the status query is not a send");
    let attempt = reader
        .read(|tx| tx.get_action(&p.attempt.action_id))
        .expect("reads")
        .expect("stored");
    assert_eq!(attempt.state, ActionState::Succeeded);
    assert_eq!(report.quarantined, vec![task_id(1)]);

    // Reconciliation closes the attempt. The old task cannot run again.
    let before = reader
        .read(|tx| tx.get_task(&task_id(1)))
        .expect("reads")
        .expect("task");
    assert_eq!(before.state, TaskState::PausedDependency);
    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("the quarantine clears");
    assert!(reader
        .read(|tx| tx.open_quarantines(&task_id(1)))
        .expect("reads")
        .is_empty());
    let cleared = reader.read(|tx| tx.list_open_quarantines()).expect("reads");
    assert!(cleared.is_empty());
    assert_eq!(
        code(
            rt.request_inference(&task_id(1), before.run_epoch, inference_probe())
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore
    );
    assert_no_inference(&reader, &counter);
    assert_eq!(
        code(
            rt.issue_grant(&principal(ISSUER), &task_id(1), grant_request(1, 77))
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore
    );
    assert_eq!(
        code(
            rt.resume_task(&principal(ISSUER), &task_id(1))
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore
    );
    let err = rt
        .dispatch(&task_id(1), &p.attempt.action_id)
        .await
        .unwrap_err();
    assert_eq!(err.reason_code, ReasonCode::QuarantinedRestore);
    assert_eq!(p.h.target.sent(), 1);
}

#[tokio::test]
async fn a_restore_quarantine_stays_while_an_attempt_is_in_reconciliation() {
    let _serial = serial().await;
    let setup = Setup {
        status: Some(Arc::new(FailingStatus::default()) as Arc<dyn TargetStatus>),
        ..Setup::default()
    };
    let p = lost_answer_world(setup).await;
    let (_dir, rt, reader) = restored(&p, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert!(report.recovery.resolved.is_empty());
    assert_eq!(report.recovery.manual, vec![task_id(1)]);
    let refusal = rt
        .clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::ReconciliationRequired);
    assert_eq!(
        reader
            .read(|tx| tx.open_quarantines(&task_id(1)))
            .expect("reads")
            .iter()
            .filter(|row| row.reason == ReasonCode::QuarantinedRestore)
            .count(),
        1
    );

    rt.record_reconciliation(
        &reconciler(),
        &p.attempt.action_id,
        ActionOutcome::Succeeded,
        "operator-evidence",
    )
    .await
    .expect("the operator records the outcome");
    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("the quarantine clears");
    let rows = reader.read(|tx| tx.list_open_quarantines()).expect("reads");
    assert!(rows.is_empty(), "{rows:?}");
    let cleared = reader
        .evidence_walk(0)
        .expect("walks")
        .into_iter()
        .filter(|row| row.entry.kind == "quarantine.cleared")
        .count();
    assert!(cleared >= 1);
    assert_latest_entries_match(&reader);
}

#[tokio::test]
async fn the_clearing_of_a_restore_quarantine_names_its_reconciler() {
    let _serial = serial().await;
    let p = pending().await;
    let (_dir, rt, reader) = restored(&p, "restored");
    rt.begin_restore(&admin())
        .await
        .expect("the restore begins");
    rt.release_known_no_effect(&reconciler(), &p.attempt.action_id, Settlement::Unknown)
        .await
        .expect("the attempt is released");

    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("the quarantine clears");

    let marks = reader
        .evidence_walk(0)
        .expect("walks")
        .into_iter()
        .filter(|row| row.entry.kind == "quarantine.cleared")
        .count();
    assert_eq!(marks, 1);
    assert_eq!(
        cleared_by(&reader),
        vec![Some("reconciler:local:operator-6".to_owned())]
    );
}

/// The `cleared_by` of every restore quarantine, read through the evidence object states.
fn cleared_by(reader: &Store) -> Vec<Option<String>> {
    let rows = reader.evidence_walk(0).expect("walks");
    let mut found = Vec::new();
    for row in rows
        .iter()
        .filter(|row| row.entry.kind == "quarantine.cleared")
    {
        let task_runtime_store::KeyPart::Text(key) = &row.entry.object.key[0] else {
            panic!("a quarantine key is text");
        };
        let (stored, _) = reader
            .read(|tx| tx.get_quarantine(&id(key)))
            .expect("reads")
            .expect("stored");
        found.push(stored.cleared_by);
    }
    found
}

#[tokio::test]
async fn a_task_that_had_ended_in_the_backup_gets_no_quarantine() {
    let _serial = serial().await;
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    let _keep = (&lane, &run);
    let (mut finishing, finished) = started(&h, &lanes, 2).await;
    let result = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 0,
        "host_time_units_used": 0,
    });
    ask(
        &mut finishing,
        &json!({"op": "finish", "id": "f", "result": result}),
    )
    .await;
    finished.await.expect("ends").expect("returned");
    let backup = take_backup(&h, "mixed").await;
    let (_dir, rt, reader) = restored_from(&h, &backup, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert_eq!(report.quarantined, vec![task_id(1)]);
    assert!(reader
        .read(|tx| tx.open_quarantines(&task_id(2)))
        .expect("reads")
        .is_empty());
    let ended = reader
        .read(|tx| tx.get_task(&task_id(2)))
        .expect("reads")
        .expect("task");
    assert_eq!(ended.state, TaskState::Succeeded);
}

#[tokio::test]
async fn a_restore_without_a_marker_is_refused() {
    let _serial = serial().await;
    let p = pending().await;

    let refusal =
        p.h.runtime
            .begin_restore(&admin())
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_database_that_is_not_the_one_of_the_marker_is_refused_and_nothing_changes() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the restore runs");
    // Another state, with other evidence, takes the place of the restored database.
    let (other, other_lanes, _lane, _run) = lanes_world(Setup::default()).await;
    other
        .runtime
        .create_task(&principal(ISSUER), create_request(7))
        .await
        .expect("a task");
    let foreign = take_backup(&other, "foreign").await;
    let _ = other_lanes;
    std::fs::remove_file(dir.join("store.db")).expect("removed");
    std::fs::copy(foreign.join("store.db"), dir.join("store.db")).expect("copied");
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir.join(MARKER).exists());
}

/// A status query that can be made to wait without end. A begin that waits in it has committed
/// its first transaction, and dropping the call stands in for a stop at that point.
struct SwitchedStatus {
    hang: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl TargetStatus for SwitchedStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        task_runtime_adapters::capabilities::Capabilities::of(&[
            task_runtime_adapters::capabilities::Capability::TargetStatusQuery,
        ])
    }

    async fn query(
        &self,
        _resolved: &task_runtime_adapters::traits::ResolvedAction,
        _operation_id: &task_runtime_core::ids::Id,
        _attempt_id: &task_runtime_core::ids::Id,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::StatusResult, ReasonCode> {
        if self.hang.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Err(ReasonCode::DependencyUnavailable)
    }
}

/// A pending world whose target status query can be held, and the switch of that query.
async fn pending_with_switch() -> (Pending, Arc<SwitchedStatus>) {
    let switch = Arc::new(SwitchedStatus {
        hang: std::sync::atomic::AtomicBool::new(false),
    });
    let setup = Setup {
        status: Some(Arc::clone(&switch) as Arc<dyn TargetStatus>),
        ..Setup::default()
    };
    let (h, lanes, lane, run) = lanes_world(setup).await;
    let attempt = approved_attempt(&h, 1, 42).await;
    let backup = take_backup(&h, "pending").await;
    let p = Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt,
        backup,
    };
    (p, switch)
}

/// Runs `begin_restore` until it commits its first transaction and waits in the recovery, then
/// drops the call. The marker stays, and no finish entry exists.
async fn begin_that_stops(rt: &Runtime, switch: &SwitchedStatus) {
    switch.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let stopped = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        rt.begin_restore(&admin()),
    )
    .await;
    switch
        .hang
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(stopped.is_err(), "the begin waits in the recovery");
}

/// The entries of one kind that the chain holds for a restore epoch, by position.
fn restore_entries(reader: &Store, kind: &str) -> Vec<(u64, String)> {
    reader
        .evidence_walk(0)
        .expect("walks")
        .into_iter()
        .filter(|row| row.entry.kind == kind)
        .map(|row| match row.entry.object.key.first() {
            Some(task_runtime_store::KeyPart::Text(epoch)) => (row.seq, epoch.clone()),
            other => panic!("a restore entry names its epoch, got {other:?}"),
        })
        .collect()
}

#[tokio::test]
async fn a_begin_that_stopped_after_its_finish_entry_only_renames_the_marker() {
    let _serial = serial().await;
    let p = pending().await;
    let (dir, rt, reader) = restored(&p, "restored");
    let first = rt.begin_restore(&admin()).await.expect("the first begin");
    // A stop between the finish entry and the rename leaves the marker, and no work ran.
    std::fs::rename(
        dir.join(format!("restored-{}.json", first.restore_epoch)),
        dir.join(MARKER),
    )
    .expect("the marker is back");
    let chain = reader.evidence_walk(0).expect("walks");

    let second = rt.begin_restore(&admin()).await.expect("the repeat");

    assert_eq!(second.restore_epoch, first.restore_epoch);
    assert!(second.quarantined.is_empty());
    assert!(second.expired_approvals.is_empty());
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(!dir.join(MARKER).exists());
    assert!(dir
        .join(format!("restored-{}.json", first.restore_epoch))
        .exists());
}

#[tokio::test]
async fn the_repeat_of_a_begin_that_stopped_before_its_finish_entry_is_accepted() {
    let _serial = serial().await;
    let (p, switch) = pending_with_switch().await;
    let (dir, rt, reader) = restored(&p, "restored");
    begin_that_stops(&rt, &switch).await;
    assert!(dir.join(MARKER).exists());
    assert!(restore_entries(&reader, "restore.finished").is_empty());
    let begun = restore_entries(&reader, "restore.begun");
    assert_eq!(begun.len(), 1);

    let second = rt.begin_restore(&admin()).await.expect("the repeat");

    assert_ne!(second.restore_epoch.as_str(), begun[0].1);
    assert_eq!(second.quarantined, vec![task_id(1)]);
    assert!(
        second.expired_approvals.is_empty(),
        "the approval already expired"
    );
    let open = reader
        .read(|tx| tx.open_quarantines(&task_id(1)))
        .expect("reads");
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].restore_epoch.as_ref(), Some(&second.restore_epoch));
    assert_eq!(
        cleared_by(&reader),
        vec![Some(format!(
            "superseded-by-restore:{}",
            second.restore_epoch
        ))]
    );
    let finished = restore_entries(&reader, "restore.finished");
    assert_eq!(finished.len(), 1);
    assert_eq!(finished[0].1, second.restore_epoch.as_str());
    assert!(!dir.join(MARKER).exists());
    assert_latest_entries_match(&reader);
    let rows = reader.evidence_walk(0).expect("walks");
    task_runtime_store::evidence_verify(&rows).expect("the chain verifies");
}

#[tokio::test]
async fn an_interrupted_begin_and_a_finished_repeat_do_not_let_a_later_state_pass() {
    let _serial = serial().await;
    let (p, switch) = pending_with_switch().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the restore runs");
    {
        let (rt, _reader) = p.h.runtime_over(&dir);
        begin_that_stops(&rt, &switch).await;
        rt.begin_restore(&admin()).await.expect("the repeat ends");
        rt.create_task(&principal(ISSUER), create_request(9))
            .await
            .expect("new work");
    }
    // A second restore of the same backup stopped before it set anything aside.
    std::fs::write(dir.join(MARKER), manifest_bytes(&p.backup)).expect("the marker");
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir.join(MARKER).exists(), "the marker stays");
}

#[tokio::test]
async fn every_finished_begin_leaves_one_finish_entry_after_the_last_entry_of_its_recovery() {
    let _serial = serial().await;
    let (p, switch) = pending_with_switch().await;
    let (_dir, rt, reader) = restored(&p, "restored");
    begin_that_stops(&rt, &switch).await;

    let report = rt.begin_restore(&admin()).await.expect("the begin ends");

    let rows = reader.evidence_walk(0).expect("walks");
    let last = rows.last().expect("the chain is not empty");
    assert_eq!(last.entry.kind, "restore.finished");
    assert_eq!(
        last.entry.object.kind,
        task_runtime_store::ObjectKind::RestoreEpochs
    );
    assert_eq!(
        last.entry.object.key,
        vec![task_runtime_store::KeyPart::Text(
            report.restore_epoch.as_str().to_owned()
        )]
    );
    let finished = restore_entries(&reader, "restore.finished");
    assert_eq!(finished.len(), 1, "one finish entry for one finished begin");
    let begun = restore_entries(&reader, "restore.begun");
    assert_eq!(begun.len(), 2);
    assert!(rows
        .iter()
        .filter(|row| row.entry.kind == "restore.begun")
        .all(|row| row.seq < last.seq));
}

#[tokio::test]
async fn the_restore_calls_follow_the_roles() {
    let _serial = serial().await;
    let p = pending().await;
    let (_dir, rt, reader) = restored(&p, "restored");
    for (uid, expected) in [
        (ISSUER, ReasonCode::AuthRoleDenied),
        (APPROVER, ReasonCode::AuthRoleDenied),
        (RECONCILER, ReasonCode::AuthRoleDenied),
        (UNMAPPED, ReasonCode::AuthPeerUnmapped),
    ] {
        let refusal = rt
            .begin_restore(&principal(uid))
            .await
            .expect_err("refused");
        assert_eq!(refusal.reason_code, expected, "uid {uid}");
    }
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
    rt.begin_restore(&admin())
        .await
        .expect("the administrator begins");

    for (uid, expected) in [
        (ISSUER, ReasonCode::AuthRoleDenied),
        (APPROVER, ReasonCode::AuthRoleDenied),
        (RUNTIME_ADMIN, ReasonCode::AuthRoleDenied),
        (UNMAPPED, ReasonCode::AuthPeerUnmapped),
    ] {
        let refusal = rt
            .clear_restore_quarantine(&principal(uid), &task_id(1))
            .await
            .expect_err("refused");
        assert_eq!(refusal.reason_code, expected, "uid {uid}");
    }
    p.h.write_role_map(&role_map_with_other_org_reconciler());
    let refusal = rt
        .clear_restore_quarantine(&principal(OTHER_ORG_RECONCILER), &task_id(1))
        .await
        .expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::AuthRoleDenied);
    assert_eq!(
        reader
            .read(|tx| tx.open_quarantines(&task_id(1)))
            .expect("reads")
            .len(),
        1,
        "no refused call cleared it"
    );
}

// check_schema

/// Writes a database file with the given `user_version`, by patching the header of a backup copy.
fn database_with_version(dir: &Path, backup: &Path, version: u32) {
    let mut bytes = std::fs::read(backup.join("store.db")).expect("the database reads");
    bytes[60..64].copy_from_slice(&version.to_be_bytes());
    std::fs::write(dir.join("store.db"), bytes).expect("the database is written");
}

#[tokio::test]
async fn the_schema_of_an_empty_a_current_an_older_and_a_newer_directory() {
    let _serial = serial().await;
    let p = pending().await;
    let latest = task_runtime_store::latest_schema();
    let empty = p.h.dir.path().join("empty");
    std::fs::create_dir(&empty).expect("a directory");
    assert_eq!(check_schema(&empty), Ok(SchemaStatus::Empty));

    let current = p.h.dir.path().join("current");
    std::fs::create_dir(&current).expect("a directory");
    database_with_version(&current, &p.backup, latest);
    assert_eq!(check_schema(&current), Ok(SchemaStatus::Current));

    let older = p.h.dir.path().join("older");
    std::fs::create_dir(&older).expect("a directory");
    database_with_version(&older, &p.backup, 0);
    assert_eq!(
        check_schema(&older),
        Ok(SchemaStatus::Older { stored: 0, latest })
    );

    let newer = p.h.dir.path().join("newer");
    std::fs::create_dir(&newer).expect("a directory");
    database_with_version(&newer, &p.backup, latest + 1);
    let refusal = check_schema(&newer).expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::SchemaUnsupported);
}

#[tokio::test]
async fn the_schema_check_changes_nothing_and_needs_an_absolute_directory() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("current");
    std::fs::create_dir(&dir).expect("a directory");
    database_with_version(&dir, &p.backup, task_runtime_store::latest_schema());
    let before = tree(&dir);

    check_schema(&dir).expect("the check runs");

    assert_eq!(tree(&dir), before);
    for name in ["relative-state", "file:relative-state"] {
        let refusal = check_schema(Path::new(name)).expect_err("refused");
        assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous, "{name}");
    }
}

/// A running task whose dispatch lost its answer: the target merged the change, and the attempt is
/// in reconciliation. The backup is taken in that state.
async fn lost_answer_world(setup: Setup) -> Pending {
    let (h, lanes, lane, run) = lanes_world(setup).await;
    h.target
        .set_script(task_runtime_adapters::fakes::target::Script::LostResponseAfterAccept);
    let attempt = approved_attempt(&h, 1, 42).await;
    h.runtime
        .dispatch(&task_id(1), &attempt.action_id)
        .await
        .expect("the dispatch records the unknown outcome");
    assert_eq!(
        h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    let backup = take_backup(&h, "lost-answer").await;
    Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt,
        backup,
    }
}

// Open attempts after a restore: nothing proves that the target did not act on them.

/// What a restored attempt that reserved nothing records: no claim, no consumed approval, no
/// reservation, and no usage.
fn assert_reserved_nothing(receipt: &task_runtime_core::records::action_receipt::ActionReceipt) {
    use task_runtime_core::records::action_receipt::{
        AuthorityDisposition, ReservationDisposition,
    };
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Released);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Released);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    let usage = serde_json::to_value(&receipt.usage_settlement).expect("serializes");
    assert_eq!(usage, json!([]), "no usage is recorded");
}

fn kinds_of(reader: &Store) -> Vec<String> {
    reader
        .evidence_walk(0)
        .expect("walks")
        .into_iter()
        .map(|row| row.entry.kind)
        .collect()
}

fn receipt_in(
    reader: &Store,
    attempt: &task_runtime_core::records::action_intent::ActionIntent,
) -> task_runtime_core::records::action_receipt::ActionReceipt {
    reader
        .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))
        .expect("reads")
        .expect("the attempt has a receipt")
        .0
}

fn attempt_in(
    reader: &Store,
    attempt: &task_runtime_core::records::action_intent::ActionIntent,
) -> task_runtime_core::records::action_intent::ActionIntent {
    reader
        .read(|tx| tx.get_action(&attempt.action_id))
        .expect("reads")
        .expect("stored")
}

#[tokio::test]
async fn an_attempt_that_the_target_ran_after_the_backup_is_reconciled_and_never_closed_as_no_effect(
) {
    let p = pending().await;
    // The target merges the change after the backup was taken.
    p.h.runtime
        .dispatch(&task_id(1), &p.attempt.action_id)
        .await
        .expect("the dispatch answers");
    assert_eq!(p.h.target.sent(), 1);
    let (_dir, rt, reader) = restored(&p, "restored");
    let approval = approval_id_for(&p.attempt.attempt_id);
    assert_eq!(
        code(
            rt.dispatch(&task_id(1), &p.attempt.action_id)
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore,
        "before the restore begins"
    );

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert_eq!(report.quarantined, vec![task_id(1)]);
    assert_eq!(report.expired_approvals, vec![approval.clone()]);
    assert!(report.recovery.closed.is_empty(), "{:?}", report.recovery);
    assert_eq!(
        report.recovery.resolved,
        vec![(p.attempt.action_id.clone(), ActionOutcome::Succeeded)]
    );
    assert_eq!(p.h.target.sent(), 1, "the status query is not a send");
    let attempt = attempt_in(&reader, &p.attempt);
    assert_eq!(attempt.state, ActionState::Succeeded);
    let receipt = receipt_in(&reader, &attempt);
    assert_eq!(
        receipt.outcome_state,
        task_runtime_core::records::action_receipt::OutcomeState::Succeeded
    );
    assert_reserved_nothing(&receipt);
    let kinds = kinds_of(&reader);
    assert!(kinds.iter().any(|kind| kind == "action.reconcile-needed"));
    assert!(
        !kinds.iter().any(|kind| kind == "action.known-no-effect"),
        "nothing was closed as no effect: {kinds:?}"
    );
    let stored = reader
        .read(|tx| tx.get_approval(&approval))
        .expect("reads")
        .expect("stored");
    assert_eq!(stored.state, ApprovalState::Expired);
    let task = reader
        .read(|tx| tx.get_task(&task_id(1)))
        .expect("reads")
        .expect("task");
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_latest_entries_match(&reader);

    // Clearing the quarantine does not change the task creation epoch.
    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("clears");
    assert_eq!(
        code(
            rt.resume_task(&principal(ISSUER), &task_id(1))
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore
    );
}

#[tokio::test]
async fn a_quarantine_stays_until_the_restored_attempt_is_reconciled_by_an_operator() {
    let setup = Setup {
        status: Some(Arc::new(FailingStatus::default()) as Arc<dyn TargetStatus>),
        ..Setup::default()
    };
    let (h, lanes, lane, run) = lanes_world(setup).await;
    let attempt = approved_attempt(&h, 1, 42).await;
    let backup = take_backup(&h, "ready").await;
    h.runtime
        .dispatch(&task_id(1), &attempt.action_id)
        .await
        .expect("dispatch");
    let p = Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt,
        backup,
    };
    let (_dir, rt, reader) = restored(&p, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert_eq!(report.recovery.manual, vec![task_id(1)]);
    assert_eq!(
        attempt_in(&reader, &p.attempt).state,
        ActionState::ReconcileNeeded
    );
    let receipt = receipt_in(&reader, &p.attempt);
    assert_eq!(
        receipt.outcome_state,
        task_runtime_core::records::action_receipt::OutcomeState::Unknown
    );
    assert_eq!(
        reader
            .read(|tx| tx.get_task(&task_id(1)))
            .expect("reads")
            .expect("task")
            .state,
        TaskState::ReconcileNeeded
    );
    let refusal = rt
        .clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::ReconciliationRequired);
    let still = rt
        .query_target(&reconciler(), &p.attempt.action_id)
        .await
        .expect("the query answers");
    assert_eq!(still.state, ActionState::ReconcileNeeded);

    rt.record_reconciliation(
        &reconciler(),
        &p.attempt.action_id,
        ActionOutcome::Succeeded,
        "operator-evidence",
    )
    .await
    .expect("an attempt that reserved nothing reconciles");

    let closed = attempt_in(&reader, &p.attempt);
    assert_eq!(closed.state, ActionState::Succeeded);
    assert_reserved_nothing(&receipt_in(&reader, &closed));
    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("clears");
    assert_latest_entries_match(&reader);
    assert_eq!(
        code(
            rt.resume_task(&principal(ISSUER), &task_id(1))
                .await
                .map(drop)
        ),
        ReasonCode::QuarantinedRestore
    );
}

#[tokio::test]
async fn a_target_without_a_status_query_leaves_the_attempt_to_an_operator_in_both_directions() {
    for outcome_is_effect in [true, false] {
        let setup = Setup {
            status: Some(Arc::new(StatusWithoutCapability) as Arc<dyn TargetStatus>),
            ..Setup::default()
        };
        let (h, lanes, lane, run) = lanes_world(setup).await;
        let attempt = approved_attempt(&h, 1, 42).await;
        let backup = take_backup(&h, "ready").await;
        let p = Pending {
            h,
            _lanes: lanes,
            _lane: lane,
            _run: run,
            attempt,
            backup,
        };
        let (_dir, rt, reader) = restored(&p, "restored");

        let report = rt
            .begin_restore(&admin())
            .await
            .expect("the restore begins");

        assert_eq!(
            report.recovery.manual,
            vec![task_id(1)],
            "{outcome_is_effect}"
        );
        assert_eq!(
            attempt_in(&reader, &p.attempt).state,
            ActionState::ReconcileNeeded
        );
        if outcome_is_effect {
            rt.record_reconciliation(
                &reconciler(),
                &p.attempt.action_id,
                ActionOutcome::Failed,
                "operator-evidence",
            )
            .await
            .expect("an outcome is recorded");
            assert_eq!(attempt_in(&reader, &p.attempt).state, ActionState::Failed);
            assert_reserved_nothing(&receipt_in(&reader, &p.attempt));
        } else {
            rt.release_known_no_effect(&reconciler(), &p.attempt.action_id, Settlement::Unknown)
                .await
                .expect("the attempt is released");
            assert_eq!(
                attempt_in(&reader, &p.attempt).state,
                ActionState::KnownNoEffect
            );
        }
        rt.clear_restore_quarantine(&reconciler(), &task_id(1))
            .await
            .expect("clears");
        assert_latest_entries_match(&reader);
    }
}

#[tokio::test]
async fn a_never_ran_answer_leaves_a_restored_attempt_to_a_reconciler() {
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    let proposed = h
        .runtime
        .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "p-1")
        .await
        .expect("proposed");
    assert_eq!(proposed.state, ActionState::ApprovalPending);
    let backup = take_backup(&h, "waiting").await;
    let p = Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt: proposed.clone(),
        backup,
    };
    let (_dir, rt, reader) = restored(&p, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    // The target answered that the attempt never ran. The answer does not close the attempt: a
    // later attempt of the same operation, which the restored database never saw, could have run.
    assert!(report.expired_approvals.is_empty());
    assert!(report.recovery.resolved.is_empty(), "{:?}", report.recovery);
    assert_eq!(report.recovery.manual, vec![task_id(1)]);
    assert_eq!(
        attempt_in(&reader, &proposed).state,
        ActionState::ReconcileNeeded
    );
    let unresolved = receipt_in(&reader, &proposed);
    assert_eq!(
        unresolved.outcome_state,
        task_runtime_core::records::action_receipt::OutcomeState::Unknown
    );
    assert!(
        unresolved.status_query_ref.is_none(),
        "the answer left no mark on the receipt"
    );
    let task = reader
        .read(|tx| tx.get_task(&task_id(1)))
        .expect("reads")
        .expect("task");
    assert_eq!(task.state, TaskState::ReconcileNeeded);
    let again = rt
        .query_target(&reconciler(), &proposed.action_id)
        .await
        .expect("answers");
    assert_eq!(
        again.state,
        ActionState::ReconcileNeeded,
        "a query does not close it either"
    );
    let refusal = rt
        .clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::ReconciliationRequired);

    rt.release_known_no_effect(&reconciler(), &proposed.action_id, Settlement::Unknown)
        .await
        .expect("a reconciler closes it after checking the target");

    let closed = attempt_in(&reader, &proposed);
    assert_eq!(closed.state, ActionState::KnownNoEffect);
    assert_reserved_nothing(&receipt_in(&reader, &closed));
    rt.clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect("clears");
    let resolved = ActionAdapter::resolve(&*p.h.target, closed.canonical_parameters.as_value())
        .expect("the action resolves");
    let late = ActionAdapter::dispatch(
        &*p.h.target,
        &resolved,
        &closed.operation_id,
        &closed.attempt_id,
        &Secret::new(b"test-credential-value".to_vec()),
    )
    .await;
    assert!(
        matches!(late, Err(DispatchError::Rejected { reason, .. }) if reason == ReasonCode::TargetDenied),
        "{late:?}"
    );
    assert_eq!(p.h.target.effects(), 0);
    assert_latest_entries_match(&reader);
}

#[tokio::test]
async fn an_attempt_with_an_intent_keeps_its_reservation_until_a_reconciler_releases_it() {
    let f = world(1, Setup::default(), Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 1, 42).await;
    let recorded = record_intent_only(&f.h, &attempt);
    assert_eq!(recorded.state, ActionState::IntentRecorded);
    let backup = take_backup(&f.h, "intent").await;
    let dir = f.h.dir.path().join("restored");
    restore_state(&backup, &dir).expect("restore");
    let (rt, reader) = f.h.runtime_over(&dir);

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert!(report.recovery.closed.is_empty());
    assert!(report.recovery.resolved.is_empty());
    assert_eq!(report.recovery.manual, vec![task_id(1)]);
    assert_eq!(
        attempt_in(&reader, &attempt).state,
        ActionState::ReconcileNeeded
    );
    let reservation_id = attempt_in(&reader, &attempt).budget_reservation_id;
    let reservation = reader
        .read(|tx| tx.get_reservation(&reservation_id))
        .expect("reads")
        .expect("the reservation is stored");
    assert_eq!(
        reservation.held, reservation.reservation.values,
        "the cost stays held"
    );

    rt.release_known_no_effect(
        &reconciler(),
        &attempt.action_id,
        Settlement::Known(units(&[("operations", 0), ("tokens", 0)])),
    )
    .await
    .expect("a reconciler releases it");

    let closed = attempt_in(&reader, &attempt);
    assert_eq!(closed.state, ActionState::KnownNoEffect);
    let reservation = reader
        .read(|tx| tx.get_reservation(&closed.budget_reservation_id))
        .expect("reads")
        .expect("the reservation is stored");
    let held = serde_json::to_value(&reservation.held).expect("serializes");
    assert!(
        held.as_array()
            .expect("a list")
            .iter()
            .all(|entry| entry["amount"] == json!(0)),
        "the cost is released: {held}"
    );
    assert_eq!(f.h.target.sent(), 0);
    assert_latest_entries_match(&reader);
}

#[tokio::test]
async fn an_attempt_that_was_only_proposed_waits_for_a_reconciler_too() {
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    let first = h
        .runtime
        .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "p-1")
        .await
        .expect("proposed");
    let approval = approval_id_for(&first.attempt_id);
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("reads")
        .expect("stored")
        .nonce;
    h.runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("denied");
    let second = proposed_copy(&first);
    store_open_attempt(&h.admin, &second);
    let backup = take_backup(&h, "proposed").await;
    let p = Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt: second.clone(),
        backup,
    };
    let (_dir, rt, reader) = restored(&p, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert!(report.recovery.closed.is_empty());
    assert!(report.recovery.resolved.is_empty());
    assert_eq!(report.recovery.manual, vec![task_id(1)]);
    assert_eq!(
        attempt_in(&reader, &second).state,
        ActionState::ReconcileNeeded
    );

    rt.release_known_no_effect(&reconciler(), &second.action_id, Settlement::Unknown)
        .await
        .expect("released");

    assert_eq!(
        attempt_in(&reader, &second).state,
        ActionState::KnownNoEffect
    );
    assert_reserved_nothing(&receipt_in(&reader, &second));
    assert_latest_entries_match(&reader);
}

#[tokio::test]
async fn a_known_settlement_for_an_attempt_without_a_stored_reservation_is_refused() {
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    let first = h
        .runtime
        .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "p-1")
        .await
        .expect("proposed");
    let approval = approval_id_for(&first.attempt_id);
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("reads")
        .expect("stored")
        .nonce;
    h.runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("denied");
    let second = proposed_copy(&first);
    store_open_attempt(&h.admin, &second);
    let backup = take_backup(&h, "proposed").await;
    let p = Pending {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
        attempt: second.clone(),
        backup,
    };
    let (_dir, rt, reader) = restored(&p, "restored");
    rt.begin_restore(&admin())
        .await
        .expect("the restore begins");
    assert_eq!(
        attempt_in(&reader, &second).state,
        ActionState::ReconcileNeeded
    );
    assert!(reader
        .read(|tx| tx.get_reservation(&second.budget_reservation_id))
        .expect("reads")
        .is_none());
    let chain = reader.evidence_walk(0).expect("walks");
    let receipt = receipt_in(&reader, &second);

    let refusal = rt
        .release_known_no_effect(
            &reconciler(),
            &second.action_id,
            Settlement::Known(units(&[("operations", 0), ("tokens", 0)])),
        )
        .await
        .expect_err("a known settlement needs a stored reservation");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(
        attempt_in(&reader, &second).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(receipt_in(&reader, &second), receipt);
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
}

#[tokio::test]
async fn a_database_file_of_another_epoch_with_the_same_empty_chain_is_refused() {
    let _serial = serial().await;
    let h = Harness::build(Setup::default());
    let backup = take_backup(&h, "empty").await;
    let dir = h.dir.path().join("restored");
    std::fs::create_dir_all(&dir).expect("a directory");
    // The directory holds a fresh database with an empty chain, and the marker of a backup.
    drop(
        Store::open(
            &dir.join("store.db"),
            task_runtime_store::OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: id("db_00000000000000000000000000000001"),
            },
        )
        .expect("the fresh database opens"),
    );
    std::fs::write(dir.join(MARKER), manifest_bytes(&backup)).expect("the marker");
    let (rt, reader) = h.runtime_over(&dir);
    assert!(
        reader.evidence_head().expect("reads").is_none(),
        "the chain is empty"
    );
    // A fresh database of another epoch, with an empty chain too, takes the place of the file.
    let aside = dir.join("aside");
    std::fs::create_dir(&aside).expect("a directory");
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        if dir.join(name).exists() {
            std::fs::rename(dir.join(name), aside.join(name)).expect("moved");
        }
    }
    let other = Store::open(
        &dir.join("store.db"),
        task_runtime_store::OpenOptions {
            busy_timeout_ms: 2_000,
            new_epoch: id("db_00000000000000000000000000000077"),
        },
    )
    .expect("the other database opens");
    assert_ne!(
        other.database_epoch().unwrap(),
        reader.database_epoch().unwrap()
    );
    assert!(other.evidence_head().expect("reads").is_none());
    drop(other);
    let on_disk = std::fs::read(dir.join("store.db")).expect("reads");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        refusal.message.contains("open database"),
        "{}",
        refusal.message
    );
    assert_eq!(std::fs::read(dir.join("store.db")).expect("reads"), on_disk);
    assert!(dir.join(MARKER).exists(), "the marker stays");
    assert!(reader.evidence_head().expect("reads").is_none());
}

// The head rule, and the entry that begins a restore.

fn kinds(reader: &Store) -> Vec<String> {
    kinds_of(reader)
}

fn write_marker_with(
    dir: &Path,
    change: impl FnOnce(&mut task_runtime_runtime::backup::BackupManifest),
    backup: &Path,
) {
    let mut manifest = verify_backup(backup).expect("the backup verifies");
    change(&mut manifest);
    let manifest = manifest.sealed().expect("seals");
    std::fs::write(dir.join(MARKER), manifest.to_bytes().expect("serializes")).expect("marker");
}

#[tokio::test]
async fn a_later_state_of_the_same_database_is_refused_and_nothing_changes() {
    let _serial = serial().await;
    let p = pending().await;
    // The live database moves on after the backup, under the same epoch.
    p.h.runtime
        .dispatch(&task_id(1), &p.attempt.action_id)
        .await
        .expect("the dispatch answers");
    let later = take_backup(&p.h, "later").await;
    let dir = p.h.dir.path().join("restored");
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::copy(later.join("store.db"), dir.join("store.db")).expect("the later database");
    std::fs::write(dir.join(MARKER), manifest_bytes(&p.backup)).expect("the older marker");
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        refusal.message.contains("after the head"),
        "{}",
        refusal.message
    );
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir.join(MARKER).exists());
}

#[tokio::test]
async fn a_null_head_needs_an_empty_chain() {
    let _serial = serial().await;
    let p = pending().await;
    let nonempty = p.h.dir.path().join("nonempty");
    std::fs::create_dir_all(&nonempty).expect("a directory");
    std::fs::copy(p.backup.join("store.db"), nonempty.join("store.db")).expect("database");
    write_marker_with(
        &nonempty,
        |manifest| manifest.evidence_head = None,
        &p.backup,
    );
    let (rt, _reader) = p.h.runtime_over(&nonempty);
    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    drop(rt);

    // A database with an empty chain and the epoch of the marker is accepted.
    let empty = p.h.dir.path().join("empty");
    std::fs::create_dir_all(&empty).expect("a directory");
    drop(
        Store::open(
            &empty.join("store.db"),
            task_runtime_store::OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: id("db_00000000000000000000000000000001"),
            },
        )
        .expect("an empty store"),
    );
    write_marker_with(&empty, |manifest| manifest.evidence_head = None, &p.backup);
    let (rt, reader) = p.h.runtime_over(&empty);
    let report = rt.begin_restore(&admin()).await.expect("accepted");
    assert!(report.quarantined.is_empty());
    assert!(kinds(&reader).contains(&"restore.begun".to_owned()));
}

#[tokio::test]
async fn the_restore_epoch_is_the_first_entry_the_restore_writes_even_without_a_task_to_quarantine()
{
    let _serial = serial().await;
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    // The only task ends before the backup.
    let _keep = (&lanes, &lane);
    run.abort();
    let ended = h
        .runtime
        .cancel_task(&principal(ISSUER), &task_id(1))
        .await
        .expect("the task is cancelled");
    assert_eq!(ended.state, TaskState::Cancelled);
    let backup = take_backup(&h, "ended").await;
    let before = verify_backup(&backup)
        .expect("verifies")
        .evidence_head
        .expect("a head")
        .seq;
    let (_dir, rt, reader) = restored_from(&h, &backup, "restored");

    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");

    assert!(report.quarantined.is_empty());
    let rows = reader.evidence_walk(0).expect("walks");
    let first_after = rows
        .iter()
        .find(|row| row.seq > before)
        .expect("an entry follows the head");
    assert_eq!(first_after.entry.kind, "restore.begun");
    assert_eq!(
        first_after.entry.object.kind,
        task_runtime_store::ObjectKind::RestoreEpochs
    );
    assert_latest_entries_match(&reader);
}

// Start, and the release of a restored task.

#[tokio::test]
async fn a_restored_ready_task_stays_fenced_after_clear_and_fresh_work_can_start() {
    let _serial = serial().await;
    let (h, lanes, lane, run) = lanes_world(Setup::default()).await;
    h.runtime
        .create_task(&principal(ISSUER), create_request(3))
        .await
        .expect("a ready task");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(3), grant_request(3, 3))
        .await
        .expect("its grant");
    let backup = take_backup(&h, "ready").await;
    let _keep = (&lane, &run);
    let (_dir, rt, reader) = restored_from(&h, &backup, "restored");
    let report = rt
        .begin_restore(&admin())
        .await
        .expect("the restore begins");
    assert!(report.quarantined.contains(&task_id(3)));

    let refusal = rt
        .start_task(&principal(ISSUER), &task_id(3))
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal.reason_code, ReasonCode::QuarantinedRestore);
    assert_eq!(
        reader
            .read(|tx| tx.get_task(&task_id(3)))
            .expect("reads")
            .expect("task")
            .state,
        TaskState::Ready
    );

    rt.clear_restore_quarantine(&reconciler(), &task_id(3))
        .await
        .expect("clears");
    let refusal = rt
        .start_task(&principal(ISSUER), &task_id(3))
        .await
        .err()
        .expect("creation epoch is immutable");
    assert_eq!(refusal.reason_code, ReasonCode::QuarantinedRestore);
    let roles = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    h.write_role_map(&roles.replace("local:operator-5", "local:operator-1"));
    let tenant = neuronedge_os_types::TenantId::parse(ORG).unwrap();
    let boot = rt.boot_session_epoch().clone();
    let open = |n| neuronedge_os_types::TaskId::parse(task_id(n).as_str()).unwrap();
    assert_eq!(
        rt.open_session(&principal(1005), &tenant, &open(3), &boot)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::QuarantinedRestore
    );
    rt.create_task(&principal(ISSUER), create_request(4))
        .await
        .unwrap();
    rt.issue_grant(&principal(ISSUER), &task_id(4), grant_request(4, 4))
        .await
        .unwrap();
    rt.open_session(&principal(1005), &tenant, &open(4), &boot)
        .await
        .unwrap();
    let started = rt
        .start_task(&principal(ISSUER), &task_id(4))
        .await
        .expect("starts");
    assert_eq!(started.task.state, TaskState::Running);
    let _lane = lanes.take_lane();
    let _run = started.run;
}

#[tokio::test]
async fn a_quarantine_that_opens_before_the_commit_of_a_start_refuses_the_start_with_its_reason() {
    let _serial = serial().await;
    let hook = Arc::new(Hook::default());
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let setup = Setup {
        workspace: Some(Arc::clone(&lanes) as Arc<dyn WorkspaceAdapter>),
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let h = Harness::build(setup);
    h.runtime
        .create_task(&principal(ISSUER), create_request(4))
        .await
        .expect("a ready task");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(4), grant_request(4, 4))
        .await
        .expect("its grant");
    hook.arm(1, h.quarantiner(&task_id(4)));

    let refusal = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(4))
        .await
        .err()
        .expect("refused");

    assert_eq!(refusal.reason_code, ReasonCode::QuarantinedInflight);
    assert_eq!(h.task(&task_id(4)).expect("task").state, TaskState::Ready);
}

/// A second attempt in `Proposed`, copied from `first` under new identifiers.
fn proposed_copy(
    first: &task_runtime_core::records::action_intent::ActionIntent,
) -> task_runtime_core::records::action_intent::ActionIntent {
    let number = |prefix: &str| id(&format!("{prefix}_{:032x}", 0xb));
    let mut second = first.clone();
    second.action_id = number(first.action_id.prefix());
    second.attempt_id = number(first.attempt_id.prefix());
    second.operation_id = number(first.operation_id.prefix());
    second.claim_id = number(first.claim_id.prefix());
    second.claim_scope.operation_id = second.operation_id.clone();
    second.budget_reservation_id = number(first.budget_reservation_id.prefix());
    second.approval_ref = None;
    second.request_idempotency_key = "p-2".to_owned();
    second.request_digest = task_runtime_core::digest::Digest::sha256(b"second");
    second.state = ActionState::Proposed;
    second
}

fn store_open_attempt(
    store: &Store,
    attempt: &task_runtime_core::records::action_intent::ActionIntent,
) {
    store
        .immediate(|tx| {
            let task = tx.get_task(&attempt.task_id)?.expect("the task");
            let mut running = task.clone();
            if running.state == TaskState::PausedDependency {
                running.state = TaskState::Running;
                running.state_version += 1;
                tx.update_task(&running, task.state_version)?;
            }
            tx.insert_action(attempt)?;
            let mut next = running.clone();
            next.active_action_id = Some(attempt.action_id.clone());
            next.state_version += 1;
            tx.update_task(&next, running.state_version)
        })
        .expect("the attempt is stored");
}

#[tokio::test]
async fn a_restore_quarantine_is_refused_while_the_task_holds_any_attempt_that_is_not_closed() {
    let _serial = serial().await;
    let p = pending().await;
    let (_dir, rt, reader) = restored(&p, "restored");
    rt.begin_restore(&admin())
        .await
        .expect("the restore begins");
    rt.release_known_no_effect(&reconciler(), &p.attempt.action_id, Settlement::Unknown)
        .await
        .expect("the attempt is released");
    assert_eq!(
        attempt_in(&reader, &p.attempt).state,
        ActionState::KnownNoEffect
    );
    store_open_attempt(&reader, &proposed_copy(&p.attempt));

    let refusal = rt
        .clear_restore_quarantine(&reconciler(), &task_id(1))
        .await
        .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::ReconciliationRequired);
    assert_eq!(
        reader
            .read(|tx| tx.open_quarantines(&task_id(1)))
            .expect("reads")
            .len(),
        1
    );
}

/// Makes a copy of a backup whose database and first task file are large, so that each step of a
/// restore takes long enough to be seen. The manifest is sealed again.
fn padded_backup(source: &Path, target: &Path) {
    std::fs::create_dir_all(target.join("inputs")).expect("inputs");
    std::fs::create_dir_all(target.join("outputs")).expect("outputs");
    for entry in ["store.db", "manifest.json"] {
        std::fs::copy(source.join(entry), target.join(entry)).expect("copies");
    }
    let manifest = verify_backup(source).expect("the source verifies");
    for file in &manifest.files {
        std::fs::copy(source.join(&file.path), target.join(&file.path)).expect("copies");
    }
    let pad = |path: &Path, filler: u8| {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("opens");
        let block = vec![filler; 1 << 20];
        for _ in 0..48 {
            file.write_all(&block).expect("pads");
        }
    };
    pad(&target.join("store.db"), 0);
    pad(&target.join(&manifest.files[0].path), b' ');
    let hash = |path: &Path| {
        let bytes = std::fs::read(path).expect("reads");
        (
            task_runtime_core::digest::Digest::sha256(&bytes),
            bytes.len() as u64,
        )
    };
    let mut changed = manifest.clone();
    (changed.database.sha256, changed.database.bytes) = hash(&target.join("store.db"));
    (changed.files[0].sha256, changed.files[0].bytes) = hash(&target.join(&changed.files[0].path));
    let changed = changed.sealed().expect("seals");
    std::fs::write(
        target.join("manifest.json"),
        changed.to_bytes().expect("serializes"),
    )
    .expect("writes");
    verify_backup(target).expect("the padded backup verifies");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_writes_the_marker_first_sets_aside_next_and_copies_the_database_last() {
    let _serial = serial().await;
    let p = pending().await;
    let padded = p.h.dir.path().join("padded");
    padded_backup(&p.backup, &padded);
    let manifest = verify_backup(&padded).expect("verifies");
    let dir = p.h.dir.path().join("restored");
    std::fs::create_dir_all(dir.join("inputs")).expect("inputs");
    std::fs::write(dir.join("inputs").join("old.json"), b"old").expect("an old file");
    std::fs::write(dir.join("store.db"), b"old database").expect("an old database");
    let task_files: Vec<PathBuf> = manifest
        .files
        .iter()
        .map(|file| dir.join(&file.path))
        .collect();

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (dir, done, task_files) = (dir.clone(), Arc::clone(&done), task_files.clone());
        std::thread::spawn(move || {
            let mut seen = std::collections::BTreeSet::new();
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                // The stages come in this order during a restore and none goes back, so a stage
                // is read before the stages that must come before it.
                let database = std::fs::metadata(dir.join("store.db"))
                    .map(|found| found.len() > 100_000)
                    .unwrap_or(false);
                let all_files = task_files.iter().all(|path| path.exists());
                let some_files = task_files.iter().any(|path| path.exists());
                let aside = std::fs::read_dir(&dir)
                    .map(|entries| {
                        entries.flatten().any(|entry| {
                            entry.file_name().to_string_lossy().starts_with("replaced-")
                        })
                    })
                    .unwrap_or(false);
                let marker = dir.join(MARKER).exists();
                seen.insert((marker, aside, some_files, all_files, database));
            }
            seen
        })
    };
    let restoring = {
        let (padded, dir) = (padded.clone(), dir.clone());
        tokio::task::spawn_blocking(move || restore_state(&padded, &dir))
    };
    restoring
        .await
        .expect("the restore ends")
        .expect("the restore runs");
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let seen = watcher.join().expect("the watcher ends");

    for (marker, aside, some_files, all_files, database) in &seen {
        let state = format!("{seen:?}");
        assert!(
            !aside || *marker,
            "the old state moved before the marker: {state}"
        );
        assert!(
            !some_files || (*marker && *aside),
            "a task file came before the marker or the set-aside: {state}"
        );
        assert!(
            !database || (*marker && *aside && *all_files),
            "the database came before the task files: {state}"
        );
    }
    assert!(
        seen.iter()
            .any(|(marker, aside, files, _, db)| *marker && *aside && !files && !db),
        "the watcher saw no state between the set-aside and the first copy: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|(_, _, files, all, db)| *files && *all && !db),
        "the watcher saw no state between the task files and the database: {seen:?}"
    );
}

#[tokio::test]
async fn a_database_with_another_epoch_than_the_marker_is_refused_when_the_head_is_equal() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::copy(p.backup.join("store.db"), dir.join("store.db")).expect("the database");
    write_marker_with(
        &dir,
        |manifest| manifest.database_epoch = id("db_00000000000000000000000000000077"),
        &p.backup,
    );
    let (rt, reader) = p.h.runtime_over(&dir);

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(refusal.message.contains("epoch"), "{}", refusal.message);
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
}

// A restore of a backup that was restored before.

#[tokio::test]
async fn the_restore_epoch_of_a_finished_begin_does_not_let_a_later_state_pass() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the first restore");
    {
        let (rt, _reader) = p.h.runtime_over(&dir);
        rt.begin_restore(&admin()).await.expect("the first begin");
        // The restored runtime does new work, so its chain grows past the restore entry.
        rt.create_task(&principal(ISSUER), create_request(9))
            .await
            .expect("new work");
    }
    let finished: Vec<String> = std::fs::read_dir(&dir)
        .expect("reads")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("restored-"))
        .collect();
    assert_eq!(finished.len(), 1);

    // A second restore of the same backup that stopped before it set anything aside: the marker
    // is back, and the database is still the later state.
    std::fs::write(dir.join(MARKER), manifest_bytes(&p.backup)).expect("the marker");
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(refusal.message.contains("finished"), "{}", refusal.message);
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir.join(MARKER).exists(), "the marker stays");
    assert!(
        dir.join(&finished[0]).exists(),
        "a finished marker is never moved"
    );
}

#[tokio::test]
async fn a_full_second_restore_of_the_same_backup_begins_again() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the first restore");
    {
        let (rt, _reader) = p.h.runtime_over(&dir);
        rt.begin_restore(&admin()).await.expect("the first begin");
        rt.create_task(&principal(ISSUER), create_request(9))
            .await
            .expect("new work");
    }

    restore_state(&p.backup, &dir).expect("the second restore replaces the state");
    let (rt, reader) = p.h.runtime_over(&dir);
    let second = rt.begin_restore(&admin()).await.expect("accepted");

    assert_eq!(second.quarantined, vec![task_id(1)]);
    let finished = restore_entries(&reader, "restore.finished");
    assert_eq!(
        finished.len(),
        1,
        "the fresh copy holds the one finish entry"
    );
    assert_eq!(finished[0].1, second.restore_epoch.as_str());
    assert_eq!(
        std::fs::read_dir(&dir)
            .expect("reads")
            .filter(|entry| entry
                .as_ref()
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .starts_with("restored-"))
            .count(),
        2,
        "both finished markers stay"
    );
    assert_latest_entries_match(&reader);
}

#[tokio::test]
async fn a_lineage_that_moved_through_a_backup_does_not_let_an_older_restore_pass() {
    let _serial = serial().await;
    let p = pending().await;
    // The old backup is restored in directory A, and the runtime there does new work.
    let dir_a = p.h.dir.path().join("a");
    restore_state(&p.backup, &dir_a).expect("the restore into a");
    let newer = {
        let (rt, _reader) = p.h.runtime_over(&dir_a);
        rt.begin_restore(&admin()).await.expect("the begin in a");
        rt.create_task(&principal(ISSUER), create_request(9))
            .await
            .expect("work in a");
        let dest = p.h.dir.path().join("backups").join("newer");
        rt.backup(&admin(), &dest).await.expect("the newer backup");
        dest
    };
    // The newer backup is restored in a new directory X, and the runtime there does new work.
    let dir_x = p.h.dir.path().join("x");
    restore_state(&newer, &dir_x).expect("the restore into x");
    {
        let (rt, _reader) = p.h.runtime_over(&dir_x);
        rt.begin_restore(&admin()).await.expect("the begin in x");
        rt.create_task(&principal(ISSUER), create_request(10))
            .await
            .expect("work in x");
    }
    // No file of a finished restore stays in X. The old backup is restored again and stops
    // before it sets anything aside.
    for entry in std::fs::read_dir(&dir_x).expect("reads") {
        let path = entry.expect("entry").path();
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("restored-"))
        {
            std::fs::remove_file(path).expect("removed");
        }
    }
    std::fs::write(dir_x.join(MARKER), manifest_bytes(&p.backup)).expect("the old marker");
    let (rt, reader) = p.h.runtime_over(&dir_x);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(refusal.message.contains("finished"), "{}", refusal.message);
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir_x.join(MARKER).exists(), "the marker stays");
}

#[tokio::test]
async fn a_runtime_over_a_database_that_a_restore_replaced_is_refused_and_nothing_is_written() {
    let _serial = serial().await;
    let p = pending().await;
    p.h.runtime
        .dispatch(&task_id(1), &p.attempt.action_id)
        .await
        .expect("the dispatch answers");
    let later = take_backup(&p.h, "later").await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the restore runs");
    // The runtime opens the file that the restore put in place.
    let (rt, reader) = p.h.runtime_over(&dir);
    let chain = reader.evidence_walk(0).expect("walks");
    // The file on disk is replaced by another database, as a restore does with a new file.
    let aside = dir.join("aside");
    std::fs::create_dir(&aside).expect("a directory");
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        if dir.join(name).exists() {
            std::fs::rename(dir.join(name), aside.join(name)).expect("moved");
        }
    }
    std::fs::copy(later.join("store.db"), dir.join("store.db")).expect("the other database");
    let on_disk = std::fs::read(dir.join("store.db")).expect("reads");
    let identity = task_runtime_store::database_identity(&dir.join("store.db")).expect("reads");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        refusal.message.contains("open database"),
        "{}",
        refusal.message
    );
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(reader
        .read(|tx| tx.restore_epoch())
        .expect("reads")
        .is_none());
    assert_eq!(std::fs::read(dir.join("store.db")).expect("reads"), on_disk);
    assert_eq!(
        task_runtime_store::database_identity(&dir.join("store.db"))
            .expect("reads")
            .evidence_head,
        identity.evidence_head
    );
    assert!(dir.join(MARKER).exists());
}

#[tokio::test]
async fn the_first_finished_restore_after_the_head_must_be_the_last_entry() {
    let _serial = serial().await;
    let p = pending().await;
    let dir_a = p.h.dir.path().join("a");
    restore_state(&p.backup, &dir_a).expect("the restore into a");
    let newer = {
        let (rt, _reader) = p.h.runtime_over(&dir_a);
        rt.begin_restore(&admin()).await.expect("the begin in a");
        rt.create_task(&principal(ISSUER), create_request(9))
            .await
            .expect("work in a");
        let dest = p.h.dir.path().join("backups").join("newer");
        rt.backup(&admin(), &dest).await.expect("the newer backup");
        dest
    };
    // The newer backup is restored in X and finished, and no work follows.
    let dir_x = p.h.dir.path().join("x");
    restore_state(&newer, &dir_x).expect("the restore into x");
    {
        let (rt, _reader) = p.h.runtime_over(&dir_x);
        rt.begin_restore(&admin()).await.expect("the begin in x");
    }
    let records: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(&dir_x)
        .expect("reads")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("restored-"))
        })
        .map(|path| {
            let bytes = std::fs::read(&path).expect("reads");
            (path, bytes)
        })
        .collect();
    assert_eq!(records.len(), 1);
    std::fs::write(dir_x.join(MARKER), manifest_bytes(&p.backup)).expect("the old marker");
    let (rt, reader) = p.h.runtime_over(&dir_x);
    let chain = reader.evidence_walk(0).expect("walks");

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(reader.evidence_walk(0).expect("walks"), chain);
    assert!(dir_x.join(MARKER).exists(), "the marker stays");
    for (path, bytes) in &records {
        assert_eq!(&std::fs::read(path).expect("reads"), bytes);
    }
}

#[tokio::test]
async fn a_file_replaced_by_another_copy_of_the_backup_is_refused_and_restored_on_the_next_start() {
    let _serial = serial().await;
    let p = pending().await;
    let dir = p.h.dir.path().join("restored");
    restore_state(&p.backup, &dir).expect("the restore runs");
    let (rt, reader) = p.h.runtime_over(&dir);
    // A second copy of the same backup takes the place of the file, with the same identity.
    let aside = dir.join("aside");
    std::fs::create_dir(&aside).expect("a directory");
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        if dir.join(name).exists() {
            std::fs::rename(dir.join(name), aside.join(name)).expect("moved");
        }
    }
    std::fs::copy(p.backup.join("store.db"), dir.join("store.db")).expect("the second copy");
    let on_disk = std::fs::read(dir.join("store.db")).expect("reads");
    let head = verify_backup(&p.backup).expect("verifies").evidence_head;
    drop(reader);

    let refusal = rt.begin_restore(&admin()).await.expect_err("refused");

    assert!(dir.join(MARKER).exists(), "the marker stays");
    assert_eq!(std::fs::read(dir.join("store.db")).expect("reads"), on_disk);
    let identity = task_runtime_store::database_identity(&dir.join("store.db")).expect("reads");
    assert_eq!(
        identity.evidence_head.map(|(seq, _)| seq),
        head.map(|head| head.seq),
        "nothing follows the head"
    );
    let _ = refusal;
    drop(rt);

    let (rt, reader) = p.h.runtime_over(&dir);
    let report = rt.begin_restore(&admin()).await.expect("the next start");
    assert_eq!(report.quarantined, vec![task_id(1)]);
    assert!(!dir.join(MARKER).exists());
    assert_latest_entries_match(&reader);
}
