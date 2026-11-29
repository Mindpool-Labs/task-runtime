//! An attempt that a restore brings back without proof moves to reconciliation only while its
//! task holds an open restore quarantine.

mod common;

use common::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::state::TaskState;
use task_runtime_store::{QuarantineRow, Store, StoreError};

const AT: &str = "2026-09-16T12:00:05.000+00:00";

fn proposed(store: &Store) -> World {
    let mut world = World::running(store);
    world.run(store, |w, tx| w.propose(tx)).unwrap();
    world
}

fn pending_approval(store: &Store) -> World {
    let mut world = proposed(store);
    world.run(store, |w, tx| w.request_approval(tx)).unwrap();
    world
}

/// The four open states that the step applies to, each with the world that holds it.
fn open_worlds(
    store_for: impl Fn() -> (tempfile::TempDir, Store),
) -> Vec<(ActionState, tempfile::TempDir, Store, World)> {
    let mut found = Vec::new();
    for state in [
        ActionState::Proposed,
        ActionState::ApprovalPending,
        ActionState::Ready,
        ActionState::IntentRecorded,
    ] {
        let (dir, store) = store_for();
        let world = match state {
            ActionState::Proposed => proposed(&store),
            ActionState::ApprovalPending => pending_approval(&store),
            ActionState::Ready => World::ready(&store),
            _ => World::intended(&store),
        };
        assert_eq!(world.attempt.state, state);
        found.push((state, dir, store, world));
    }
    found
}

fn quarantine_row(
    world: &World,
    reason: ReasonCode,
    epoch: Option<&str>,
    number: u32,
) -> QuarantineRow {
    QuarantineRow {
        quarantine_id: id(&format!("quar_{number:032x}")),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason,
        restore_epoch: epoch.map(id),
        run_epoch: world.task.run_epoch,
        created_at: instant(AT),
        cleared_at: None,
        cleared_by: None,
    }
}

const EPOCH: &str = "rst_00000000000000000000000000000001";

fn open_restore_quarantine(store: &Store, world: &World) {
    store
        .immediate(|tx| {
            tx.begin_restore_epoch(&id(EPOCH), instant(AT))?;
            tx.quarantine(&quarantine_row(
                world,
                ReasonCode::QuarantinedRestore,
                Some(EPOCH),
                1,
            ))
            .map(|_| ())
        })
        .unwrap();
}

/// Writes the unknown receipt, moves the attempt to reconciliation, and moves the task with it.
fn restore_step(world: &mut World, store: &Store) -> Result<(), StoreError> {
    world.run(store, |w, tx| {
        tx.insert_receipt(&w.receipt)?;
        w.receipt_version = 0;
        w.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
        w.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)
    })
}

#[test]
fn the_step_is_refused_for_each_open_state_when_the_task_holds_no_quarantine() {
    for (state, _dir, store, mut world) in open_worlds(fresh) {
        assert_eq!(
            reason(restore_step(&mut world, &store)),
            ReasonCode::InputAmbiguous,
            "{state:?}"
        );
        let stored = store
            .read(|tx| tx.get_action(&world.attempt.action_id))
            .unwrap()
            .unwrap();
        assert_eq!(stored.state, state, "nothing changed");
    }
}

#[test]
fn the_step_is_allowed_for_each_open_state_while_the_restore_quarantine_is_open() {
    for (state, _dir, store, mut world) in open_worlds(fresh) {
        open_restore_quarantine(&store, &world);

        restore_step(&mut world, &store).unwrap_or_else(|failure| panic!("{state:?}: {failure:?}"));

        let stored = store
            .read(|tx| tx.get_action(&world.attempt.action_id))
            .unwrap()
            .unwrap();
        assert_eq!(stored.state, ActionState::ReconcileNeeded, "{state:?}");
        let task = store
            .read(|tx| tx.get_task(&world.task.task_id))
            .unwrap()
            .unwrap();
        assert_eq!(task.state, TaskState::ReconcileNeeded);
    }
}

#[test]
fn the_step_is_refused_after_the_restore_quarantine_is_cleared() {
    for (state, _dir, store, mut world) in open_worlds(fresh) {
        open_restore_quarantine(&store, &world);
        store
            .immediate(|tx| {
                let (_, version) = tx
                    .get_quarantine(&id(&format!("quar_{:032x}", 1)))?
                    .unwrap();
                tx.clear_quarantine(
                    &id(&format!("quar_{:032x}", 1)),
                    instant(AT),
                    "reconciler:test",
                    version,
                )
            })
            .unwrap();

        assert_eq!(
            reason(restore_step(&mut world, &store)),
            ReasonCode::InputAmbiguous,
            "{state:?}"
        );
    }
}

#[test]
fn an_in_flight_quarantine_does_not_allow_the_step() {
    for (state, _dir, store, mut world) in open_worlds(fresh) {
        store
            .immediate(|tx| {
                tx.quarantine(&quarantine_row(
                    &world,
                    ReasonCode::QuarantinedInflight,
                    None,
                    2,
                ))
                .map(|_| ())
            })
            .unwrap();

        assert_eq!(
            reason(restore_step(&mut world, &store)),
            ReasonCode::InputAmbiguous,
            "{state:?}"
        );
    }
}

#[test]
fn the_step_needs_the_unknown_receipt_in_the_same_transaction() {
    for (state, _dir, store, mut world) in open_worlds(fresh) {
        open_restore_quarantine(&store, &world);
        let without_receipt = world.run(&store, |w, tx| {
            w.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)
        });
        assert_eq!(
            reason(without_receipt),
            ReasonCode::InputAmbiguous,
            "{state:?} without a receipt"
        );

        let known = world.run(&store, |w, tx| {
            let mut receipt = w.receipt.clone();
            receipt.outcome_state = OutcomeState::Succeeded;
            tx.insert_receipt(&receipt)?;
            w.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)
        });
        assert!(known.is_err(), "{state:?} with a known outcome");

        let acknowledged = world.run(&store, |w, tx| {
            let mut receipt = w.receipt.clone();
            receipt.acknowledgement_state = AckState::Accepted;
            tx.insert_receipt(&receipt)?;
            w.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)
        });
        assert!(
            acknowledged.is_err(),
            "{state:?} with an accepted acknowledgement"
        );
    }
}

#[test]
fn the_step_is_not_allowed_for_an_attempt_that_may_have_been_sent() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    open_restore_quarantine(&store, &world);
    // Dispatching keeps the unknown-outcome edge, which needs no quarantine; the new event does
    // not apply to it.
    let moved = restore_step(&mut world, &store);
    assert!(moved.is_ok(), "{moved:?}");
    assert_eq!(
        task_runtime_core::state::action_transition(
            ActionState::Dispatching,
            &task_runtime_core::state::ActionEvent::RestoredUnverified
        ),
        Err(ReasonCode::InputAmbiguous)
    );
}
