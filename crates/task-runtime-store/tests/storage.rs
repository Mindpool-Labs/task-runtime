//! Record storage, optimistic versions, list order, and the writer's transactions.

mod common;

use common::*;
use rusqlite::Connection;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Barrier};
use std::time::Duration;
use task_runtime_core::canonical;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_store::{Store, StoreError};

/// Checks that inserting `record` again is refused and leaves the stored copy.
fn duplicate_refused<T: PartialEq + std::fmt::Debug>(
    store: &Store,
    record: &T,
    insert: impl Fn(&mut task_runtime_store::Tx<'_>, &T) -> Result<(), StoreError>,
    get: impl Fn(&task_runtime_store::Tx<'_>) -> Result<Option<T>, StoreError>,
) {
    assert_eq!(store.read(|tx| get(tx)).unwrap().as_ref(), Some(record));
    assert_eq!(
        reason(store.immediate(|tx| insert(tx, record))),
        ReasonCode::IdempotencyConflict
    );
    assert_eq!(store.read(|tx| get(tx)).unwrap().as_ref(), Some(record));
}

#[test]
fn every_record_round_trips_and_refuses_a_duplicate_key() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    let placement = placement();
    store
        .immediate(|tx| tx.insert_placement(&placement))
        .unwrap();
    let w = world;
    duplicate_refused(
        &store,
        &w.task,
        |tx, r| tx.insert_task(r),
        |tx| tx.get_task(&w.task.task_id),
    );
    duplicate_refused(
        &store,
        &w.grant,
        |tx, r| tx.insert_grant(r),
        |tx| tx.get_grant(&w.grant.grant_id, 1),
    );
    duplicate_refused(
        &store,
        &w.approval,
        |tx, r| tx.insert_approval(r),
        |tx| tx.get_approval(&w.approval.approval_id),
    );
    duplicate_refused(
        &store,
        &w.attempt,
        |tx, r| tx.insert_action(r),
        |tx| tx.get_action(&w.attempt.action_id),
    );
    duplicate_refused(
        &store,
        &w.receipt,
        |tx, r| tx.insert_receipt(r),
        |tx| tx.get_receipt(&w.receipt.receipt_id),
    );
    duplicate_refused(
        &store,
        &w.context,
        |tx, r| tx.insert_context_ref(r),
        |tx| tx.get_context_ref(&w.context.context_ref_id, 1),
    );
    duplicate_refused(
        &store,
        &placement,
        |tx, r| tx.insert_placement(r),
        |tx| tx.get_placement(&placement.placement_ref_id),
    );
    duplicate_refused(
        &store,
        &w.acceptance,
        |tx, r| tx.insert_acceptance(r),
        |tx| tx.get_acceptance(&w.acceptance.acceptance_id),
    );
    duplicate_refused(
        &store,
        &w.admission,
        |tx, r| tx.insert_admission_evidence(r),
        |tx| tx.get_admission_evidence(&w.admission.admission_id),
    );
    duplicate_refused(
        &store,
        &w.lease,
        |tx, r| tx.insert_lease(r),
        |tx| tx.get_lease(&w.lease.lease_id),
    );
    duplicate_refused(
        &store,
        &w.policy,
        |tx, r| tx.insert_policy(r),
        |tx| tx.get_policy(&w.policy.policy_id, 1),
    );
    // The profile fixture lists object members out of canonical order, and `BoundedValue`
    // equality compares member order, so the stored form is compared by its canonical bytes.
    let stored = store
        .read(|tx| tx.get_profile(&w.profile.profile_id, &w.profile.profile_version))
        .unwrap()
        .unwrap();
    assert_eq!(
        canonical::bytes(&stored).unwrap(),
        canonical::bytes(&w.profile).unwrap()
    );
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_profile(&w.profile))),
        ReasonCode::IdempotencyConflict
    );
}

#[test]
fn a_missing_record_reads_as_none() {
    let (_dir, store) = fresh();
    let missing = id("task_000000000000000000000000000000ff");
    assert_eq!(store.read(|tx| tx.get_task(&missing)).unwrap(), None);
    assert_eq!(store.read(|tx| tx.get_action(&missing)).unwrap(), None);
}

fn later(task: &TaskRun, at: &str) -> TaskRun {
    let mut next = task.clone();
    next.state_version = task.state_version + 1;
    next.updated_at = instant(at);
    next
}

#[test]
fn a_stale_task_update_fails_and_leaves_the_row_unchanged() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let original = world.task.clone();
    let next = later(&original, "2026-09-16T12:00:05.000+00:00");
    store
        .immediate(|tx| tx.update_task(&next, original.state_version))
        .unwrap();
    let late = later(&original, "2026-09-16T12:00:06.000+00:00");
    assert_eq!(
        reason(store.immediate(|tx| tx.update_task(&late, original.state_version))),
        ReasonCode::StaleStateVersion
    );
    assert_eq!(
        store.read(|tx| tx.get_task(&original.task_id)).unwrap(),
        Some(next)
    );
}

#[test]
fn two_writers_racing_one_task_version_produce_one_success() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let store = Arc::new(store);
    let original = world.task.clone();
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [
        "2026-09-16T12:00:05.000+00:00",
        "2026-09-16T12:00:06.000+00:00",
    ]
    .into_iter()
    .map(|at| {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let next = later(&original, at);
        let expected = original.state_version;
        std::thread::spawn(move || {
            barrier.wait();
            store
                .immediate(|tx| tx.update_task(&next, expected))
                .map(|()| next)
        })
    })
    .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(winners.len(), 1);
    let losers: Vec<_> = results
        .iter()
        .filter_map(|r| match r {
            Err(StoreError::Reason(code)) => Some(*code),
            _ => None,
        })
        .collect();
    assert_eq!(losers, vec![ReasonCode::StaleStateVersion]);
    assert_eq!(
        store
            .read(|tx| tx.get_task(&original.task_id))
            .unwrap()
            .as_ref(),
        Some(winners[0])
    );
}

#[test]
fn a_task_update_must_advance_the_held_version_by_one() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let original = world.task.clone();
    for held in [
        original.state_version,
        original.state_version + 2,
        original.state_version - 1,
    ] {
        let mut next = original.clone();
        next.state_version = held;
        assert_eq!(
            reason(store.immediate(|tx| tx.update_task(&next, original.state_version))),
            ReasonCode::InputAmbiguous
        );
    }
    assert_eq!(
        store.read(|tx| tx.get_task(&original.task_id)).unwrap(),
        Some(original)
    );
}

#[test]
fn a_record_the_strict_reader_refuses_is_not_stored() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    world.run(&store, |w, tx| w.seed(tx)).unwrap();
    let mut stale_digest = world.grant.clone();
    stale_digest.grant_version = 2;
    stale_digest.subject = "actor-2".into();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&stale_digest))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        store
            .read(|tx| tx.get_grant(&stale_digest.grant_id, 2))
            .unwrap(),
        None
    );
}

fn with_evidence(lease: &ExecutionLease, reference: &str) -> ExecutionLease {
    let mut next = lease.clone();
    next.evidence_refs = vec![reference.into()];
    next
}

#[test]
fn a_stale_row_version_update_fails_and_leaves_the_row_unchanged() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let first = with_evidence(&world.lease, "evidence/1");
    store.immediate(|tx| tx.update_lease(&first, 0)).unwrap();
    let second = with_evidence(&world.lease, "evidence/2");
    assert_eq!(
        reason(store.immediate(|tx| tx.update_lease(&second, 0))),
        ReasonCode::StaleStateVersion
    );
    assert_eq!(
        store
            .read(|tx| tx.get_lease_versioned(&world.lease.lease_id))
            .unwrap(),
        Some((first, 1))
    );
}

#[test]
fn two_writers_racing_one_row_version_produce_one_success() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = ["evidence/1", "evidence/2"]
        .into_iter()
        .map(|reference| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let next = with_evidence(&world.lease, reference);
            std::thread::spawn(move || {
                barrier.wait();
                store.immediate(|tx| tx.update_lease(&next, 0))
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results
        .iter()
        .any(|r| matches!(r, Err(StoreError::Reason(ReasonCode::StaleStateVersion)))));
}

#[test]
fn an_update_of_a_missing_row_is_stale() {
    let (_dir, store) = fresh();
    assert_eq!(
        reason(store.immediate(|tx| tx.update_grant(&grant(), 0))),
        ReasonCode::StaleStateVersion
    );
    let mut next = task();
    next.state_version += 1;
    assert_eq!(
        reason(store.immediate(|tx| tx.update_task(&next, 0))),
        ReasonCode::StaleStateVersion
    );
}

#[test]
fn a_failed_transaction_leaves_no_partial_write() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let result = store.immediate(|tx| {
        tx.insert_placement(&placement())?;
        let mut next = world.task.clone();
        next.state_version += 6;
        tx.update_task(&next, world.task.state_version + 5)
    });
    assert_eq!(reason(result), ReasonCode::StaleStateVersion);
    store
        .read(|tx| {
            assert_eq!(tx.get_placement(&placement().placement_ref_id)?, None);
            assert_eq!(tx.get_task(&world.task.task_id)?, Some(world.task.clone()));
            Ok(())
        })
        .unwrap();
}

#[test]
fn versioned_gets_return_the_stored_token() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    store
        .read(|tx| {
            let attempt = tx.get_action_versioned(&world.attempt.action_id)?.unwrap();
            assert_eq!(attempt, (world.attempt.clone(), world.attempt_version));
            let approval = tx.get_approval_versioned(&world.approval.approval_id)?;
            assert_eq!(approval, Some((world.approval.clone(), 1)));
            let receipt = tx.get_receipt_versioned(&world.receipt.receipt_id)?;
            assert_eq!(receipt, Some((world.receipt.clone(), 0)));
            let lease = tx.get_lease_versioned(&world.lease.lease_id)?;
            assert_eq!(lease, Some((world.lease.clone(), 0)));
            let admission = tx.get_admission_evidence_versioned(&world.admission.admission_id)?;
            assert_eq!(admission, Some((world.admission.clone(), 0)));
            let grant = tx.get_grant_versioned(&world.grant.grant_id, 1)?;
            assert_eq!(grant, Some((world.grant.clone(), 0)));
            let receipt_for =
                tx.get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?;
            assert_eq!(receipt_for, Some((world.receipt.clone(), 0)));
            Ok(())
        })
        .unwrap();
}

#[test]
fn tasks_list_by_organization_in_insertion_order() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut second = task();
    second.task_id = id("task_00000000000000000000000000000002");
    second.context_refs = vec![];
    store.immediate(|tx| tx.insert_task(&second)).unwrap();
    let listed = store.read(|tx| tx.list_tasks(&world.task.org_id)).unwrap();
    assert_eq!(listed, vec![world.task.clone(), second]);
    let other = store
        .read(|tx| tx.list_tasks(&id("org_000000000000000000000000000000ff")))
        .unwrap();
    assert!(other.is_empty());
}

fn overwrite_task_record(path: &Path, bytes: &[u8]) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute("UPDATE tasks SET record = ?1", [bytes])
        .unwrap();
}

#[test]
fn an_altered_stored_record_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let original = {
        let store = open_at(&path);
        World::running(&store).task
    };
    let stored = canonical::bytes(&original).unwrap();
    let key_byte = stored
        .windows(b"\"org_id\"".len())
        .position(|w| w == b"\"org_id\"")
        .unwrap()
        + 1;
    let mut altered_key = stored.clone();
    altered_key[key_byte] = b'p';
    let mut array_open = stored.clone();
    array_open[0] = b'[';
    let mut pretty = b" ".to_vec();
    pretty.extend_from_slice(&stored);
    let mut other_task = original.clone();
    other_task.task_id = id("task_00000000000000000000000000000002");
    let mut other_version = original.clone();
    other_version.state_version += 1;
    let mut other_state = original.clone();
    other_state.state = task_runtime_core::state::TaskState::Failed;
    for bytes in [
        altered_key,
        array_open,
        pretty,
        canonical::bytes(&other_task).unwrap(),
        canonical::bytes(&other_version).unwrap(),
        canonical::bytes(&other_state).unwrap(),
    ] {
        overwrite_task_record(&path, &bytes);
        let store = open_at(&path);
        assert_eq!(
            reason(store.read(|tx| tx.get_task(&original.task_id))),
            ReasonCode::InputAmbiguous
        );
        assert_eq!(
            reason(store.read(|tx| tx.list_tasks(&original.org_id))),
            ReasonCode::InputAmbiguous
        );
    }
    overwrite_task_record(&path, &stored);
    let store = open_at(&path);
    assert_eq!(
        store.read(|tx| tx.get_task(&original.task_id)).unwrap(),
        Some(original)
    );
}

#[test]
fn a_child_row_without_its_parent_is_refused_at_commit() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    world.run(&store, |w, tx| w.seed(tx)).unwrap();
    let mut orphan = context_ref();
    orphan.context_ref_id = id("ctx_00000000000000000000000000000002");
    orphan.task_id = id("task_000000000000000000000000000000ff");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_context_ref(&orphan))),
        ReasonCode::InputAmbiguous
    );
}

fn within(limit: Duration, body: impl FnOnce() + Send + 'static) {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        body();
        let _ = sender.send(());
    });
    match receiver.recv_timeout(limit) {
        Ok(()) => {}
        Err(RecvTimeoutError::Timeout) => {
            panic!("the body did not finish; a lock waited on itself")
        }
        Err(RecvTimeoutError::Disconnected) => panic!("the body panicked; its message is above"),
    }
}

#[test]
fn a_nested_transaction_on_one_thread_is_refused() {
    within(Duration::from_secs(30), || {
        let (_dir, store) = fresh();
        let (_other_dir, other) = fresh();
        let outcome = store
            .immediate(|tx| {
                tx.insert_policy(&policy())?;
                let nested_read = store.read(|tx| tx.get_policy(&policy().policy_id, 1));
                let nested_write = store.immediate(|tx| tx.insert_profile(&profile()));
                // Another store is a different writer and stays available.
                other.immediate(|tx| tx.insert_profile(&profile()))?;
                Ok((reason(nested_read), reason(nested_write)))
            })
            .unwrap();
        assert_eq!(
            outcome,
            (ReasonCode::InputAmbiguous, ReasonCode::InputAmbiguous)
        );
        store
            .read(|tx| {
                assert_eq!(tx.get_policy(&policy().policy_id, 1)?, Some(policy()));
                Ok(())
            })
            .unwrap();
    });
}

#[test]
fn a_panic_inside_a_transaction_releases_the_thread_mark() {
    let (_dir, store) = fresh();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = store.immediate(|tx| -> Result<(), StoreError> {
            tx.insert_policy(&policy())?;
            panic!("closure failure");
        });
    }));
    assert!(result.is_err());
    store
        .read(|tx| {
            assert_eq!(tx.get_policy(&policy().policy_id, 1)?, None);
            Ok(())
        })
        .unwrap();
}
