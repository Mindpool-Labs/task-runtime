//! Versioned records: acceptances, grants, context references, and profiles.

mod common;

use common::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::AcceptanceDecision;

fn withdrawn(
    world: &World,
    acceptance_id: &str,
) -> task_runtime_core::records::acceptance::ExecutionProfileAcceptance {
    task_runtime_core::profile::withdraw(
        &world.acceptance,
        ReasonCode::ProfileWithdrawn,
        "operator",
        instant("2026-09-16T12:05:00.000+00:00"),
        id(acceptance_id),
    )
    .unwrap()
}

#[test]
fn an_acceptance_takes_the_next_version_of_its_profile_version() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let profile = world.acceptance.execution_profile_ref.clone();
    // The first acceptance of another profile version starts at 1.
    let other_profile = profile_with("prof_00000000000000000000000000000001", "2.0.0");
    let mut at_two = acceptance_for(&other_profile);
    at_two.acceptance_id = id("acc_00000000000000000000000000000003");
    at_two.acceptance_version = 2;
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.insert_profile(&other_profile)?;
            tx.insert_acceptance(&at_two)
        })),
        ReasonCode::InputAmbiguous
    );
    // A skipped version is refused; the next one is accepted.
    let mut skipped = withdrawn(&world, "acc_00000000000000000000000000000002");
    skipped.acceptance_version = 3;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_acceptance(&skipped))),
        ReasonCode::InputAmbiguous
    );
    let next = withdrawn(&world, "acc_00000000000000000000000000000002");
    store.immediate(|tx| tx.insert_acceptance(&next)).unwrap();
    store
        .read(|tx| {
            assert_eq!(
                tx.get_acceptance(&world.acceptance.acceptance_id)?,
                Some(world.acceptance.clone())
            );
            assert_eq!(
                tx.current_acceptance(&profile.id, &profile.version)?,
                Some(next.clone())
            );
            assert_eq!(
                tx.list_acceptances(&profile.id, &profile.version)?,
                vec![world.acceptance.clone(), next.clone()]
            );
            Ok(())
        })
        .unwrap();
    // A second decision at a stored version is stale.
    let mut racing = next.clone();
    racing.acceptance_id = id("acc_00000000000000000000000000000004");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_acceptance(&racing))),
        ReasonCode::StaleStateVersion
    );
}

#[test]
fn a_rejected_decision_is_never_stored_and_a_withdrawal_needs_a_prior_decision() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    store
        .immediate(|tx| tx.insert_profile(&world.profile))
        .unwrap();
    let mut rejected = world.acceptance.clone();
    rejected.decision = AcceptanceDecision::Rejected;
    rejected.reason_code = ReasonCode::ProfileUntrusted;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_acceptance(&rejected))),
        ReasonCode::InputAmbiguous
    );
    let mut first_withdrawal = world.acceptance.clone();
    first_withdrawal.decision = AcceptanceDecision::Withdrawn;
    first_withdrawal.reason_code = ReasonCode::ProfileWithdrawn;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_acceptance(&first_withdrawal))),
        ReasonCode::InputAmbiguous
    );
    world.acceptance.acceptance_version = 1;
    store
        .immediate(|tx| tx.insert_acceptance(&world.acceptance))
        .unwrap();
}

#[test]
fn an_acceptance_must_name_a_stored_profile_digest() {
    let (_dir, store) = fresh();
    let world = World::new();
    store
        .immediate(|tx| tx.insert_profile(&world.profile))
        .unwrap();
    let mut wrong = world.acceptance.clone();
    wrong.execution_profile_ref.digest = task_runtime_core::digest::Digest::sha256(b"other");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_acceptance(&wrong))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn grant_versions_share_their_scope_and_only_grow() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut other_org = world.grant.clone();
    other_org.grant_version = 2;
    other_org.org_id = id("org_00000000000000000000000000000002");
    other_org.grant_digest = other_org.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&other_org))),
        ReasonCode::InputAmbiguous
    );
    let mut second_task = task();
    second_task.task_id = id("task_00000000000000000000000000000002");
    second_task.context_refs = vec![];
    store.immediate(|tx| tx.insert_task(&second_task)).unwrap();
    let mut other_task = world.grant.clone();
    other_task.grant_version = 2;
    other_task.task_id = second_task.task_id.clone();
    other_task.grant_digest = other_task.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&other_task))),
        ReasonCode::InputAmbiguous
    );
    let mut third = world.grant.clone();
    third.grant_version = 3;
    third.grant_digest = third.digest().unwrap();
    store.immediate(|tx| tx.insert_grant(&third)).unwrap();
    let mut second = world.grant.clone();
    second.grant_version = 2;
    second.grant_digest = second.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&second))),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert_eq!(
                tx.current_grant(&world.grant.grant_id)?,
                Some(third.clone())
            );
            assert_eq!(
                tx.get_grant(&world.grant.grant_id, 1)?,
                Some(world.grant.clone())
            );
            Ok(())
        })
        .unwrap();
    // A grant for a task that is not stored is refused at commit.
    let mut orphan = world.grant.clone();
    orphan.grant_id = id("grant_00000000000000000000000000000009");
    orphan.task_id = id("task_000000000000000000000000000000ff");
    orphan.grant_digest = orphan.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&orphan))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn context_reference_versions_belong_to_one_task_and_only_grow() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    let mut second_task = task();
    second_task.task_id = id("task_00000000000000000000000000000002");
    second_task.context_refs = vec![];
    store.immediate(|tx| tx.insert_task(&second_task)).unwrap();
    let mut moved = world.context.clone();
    moved.version = 2;
    moved.task_id = second_task.task_id.clone();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_context_ref(&moved))),
        ReasonCode::InputAmbiguous
    );
    let mut newer = world.context.clone();
    newer.version = 3;
    store.immediate(|tx| tx.insert_context_ref(&newer)).unwrap();
    let mut older = world.context.clone();
    older.version = 2;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_context_ref(&older))),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert_eq!(
                tx.current_context_ref(&world.context.context_ref_id)?,
                Some(newer.clone())
            );
            assert_eq!(
                tx.list_context_refs(&world.task.task_id)?,
                vec![world.context.clone(), newer.clone()]
            );
            Ok(())
        })
        .unwrap();
    // A task lists only context references of its own, and only by appending.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| {
                t.context_refs
                    .push(id("ctx_000000000000000000000000000000ff"))
            })
        })),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.context_refs.clear())
        })),
        ReasonCode::InputAmbiguous
    );
    let mut added = world.context.clone();
    added.context_ref_id = id("ctx_00000000000000000000000000000002");
    world
        .run(&store, |w, tx| {
            tx.insert_context_ref(&added)?;
            let added_id = added.context_ref_id.clone();
            w.update_task(tx, |t| t.context_refs.push(added_id))
        })
        .unwrap();
}

#[test]
fn profiles_are_keyed_by_identifier_and_version() {
    let (_dir, store) = fresh();
    let world = World::new();
    let second = profile_with("prof_00000000000000000000000000000001", "2.0.0");
    store
        .immediate(|tx| {
            tx.insert_profile(&world.profile)?;
            tx.insert_profile(&second)
        })
        .unwrap();
    store
        .read(|tx| {
            let first = tx
                .get_profile(&world.profile.profile_id, &world.profile.profile_version)?
                .unwrap();
            assert_eq!(first.profile_digest, world.profile.profile_digest);
            let later = tx.get_profile(&second.profile_id, "2.0.0")?.unwrap();
            assert_eq!(later.profile_digest, second.profile_digest);
            Ok(())
        })
        .unwrap();
}

#[test]
fn two_decisions_racing_one_version_produce_one_success() {
    use std::sync::{Arc, Barrier};
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [
        "acc_00000000000000000000000000000002",
        "acc_00000000000000000000000000000003",
    ]
    .into_iter()
    .map(|acceptance_id| {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let decision = withdrawn(&world, acceptance_id);
        std::thread::spawn(move || {
            barrier.wait();
            store.immediate(|tx| tx.insert_acceptance(&decision))
        })
    })
    .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(task_runtime_store::StoreError::Reason(
            ReasonCode::StaleStateVersion
        ))
    )));
}
