//! Requests and readers shared by the transaction tests and the crash-cut tests.
#![allow(dead_code)]

use crate::common::*;
use task_runtime_core::budget::Settlement;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::action_receipt::{AckState, ReservationDisposition};
use task_runtime_core::records::action_receipt::{ActionReceipt, OutcomeState};
use task_runtime_core::state::TaskState;
use task_runtime_store::{
    ApprovalUse, IntentRequest, MarkerRequest, NoEffectRequest, ReceiptRequest, Store, TaskUpdate,
};

/// The time every request carries.
pub fn now() -> task_runtime_core::instant::Instant {
    instant("2026-09-16T12:00:10.000+00:00")
}

/// The intent request for the world's attempt, as its stored versions stand.
pub fn intent_request(world: &World) -> IntentRequest {
    IntentRequest {
        action_id: world.attempt.action_id.clone(),
        attempt_id: world.attempt.attempt_id.clone(),
        expected_attempt_version: world.attempt_version,
        expected_task_version: world.task.state_version,
        approval: world
            .attempt
            .approval_ref
            .as_ref()
            .map(|reference| ApprovalUse {
                approval_id: reference.id.clone(),
                nonce: "nonce-1".to_owned(),
            }),
        reservation: hard_cap("operations", 1),
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// The marker request for the world's attempt with the snapshot its rows support.
pub fn marker_request(world: &World) -> MarkerRequest {
    MarkerRequest {
        action_id: world.attempt.action_id.clone(),
        attempt_id: world.attempt.attempt_id.clone(),
        expected_attempt_version: world.attempt_version,
        snapshot: world.snapshot(),
        expected_acceptance_version: world.acceptance.acceptance_version,
        denial_receipt_id: id("rcpt_00000000000000000000000000000003"),
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// The request that records an accepted acknowledgement and moves the attempt to `Acknowledged`.
pub fn ack_request(world: &World) -> ReceiptRequest {
    let mut receipt = world.receipt.clone();
    receipt.acknowledgement_state = AckState::Accepted;
    ReceiptRequest {
        receipt,
        next_state: task_runtime_core::records::action_intent::ActionState::Acknowledged,
        settlement: Settlement::Unknown,
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// The task as it stands after the action closes: no active action, one version later.
pub fn closed_task(world: &World) -> TaskUpdate {
    let mut next = world.task.clone();
    next.active_action_id = None;
    next.state_version = world.task.state_version + 1;
    TaskUpdate {
        next,
        expected_version: world.task.state_version,
    }
}

/// The request that records success with one operation of usage, from `Acknowledged`.
pub fn success_request(world: &World) -> ReceiptRequest {
    let mut receipt: ActionReceipt = world.receipt.clone();
    receipt.acknowledgement_state = AckState::Accepted;
    receipt.outcome_state = OutcomeState::Succeeded;
    receipt.usage_settlement = values("operations", 1);
    receipt.reservation_disposition = ReservationDisposition::Partial;
    ReceiptRequest {
        receipt,
        next_state: task_runtime_core::records::action_intent::ActionState::Succeeded,
        settlement: Settlement::Known(values("operations", 1)),
        task: Some(closed_task(world)),
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// The request that records an unknown outcome and moves the task to `ReconcileNeeded`.
pub fn unknown_outcome_request(world: &World, with_task: bool) -> ReceiptRequest {
    let task = with_task.then(|| {
        let mut next = world.task.clone();
        next.state = TaskState::ReconcileNeeded;
        next.state_version = world.task.state_version + 1;
        TaskUpdate {
            next,
            expected_version: world.task.state_version,
        }
    });
    ReceiptRequest {
        receipt: world.receipt.clone(),
        next_state: task_runtime_core::records::action_intent::ActionState::ReconcileNeeded,
        settlement: Settlement::Unknown,
        task,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// The request that closes an attempt that never reached the target.
pub fn no_effect_request(world: &World, reason: ReasonCode) -> NoEffectRequest {
    NoEffectRequest {
        action_id: world.attempt.action_id.clone(),
        attempt_id: world.attempt.attempt_id.clone(),
        expected_attempt_version: world.attempt_version,
        reason,
        receipt_id: id("rcpt_00000000000000000000000000000004"),
        settlement: Settlement::Unknown,
        task: None,
        actor: "runtime".to_owned(),
        now: now(),
    }
}

/// Copies the stored attempt, task, approval, and receipt into the world.
pub fn refresh(store: &Store, world: &mut World) {
    store
        .read(|tx| {
            let (attempt, version) = tx
                .get_action_versioned(&world.attempt.action_id)?
                .expect("the attempt is stored");
            world.attempt = attempt;
            world.attempt_version = version;
            world.task = tx
                .get_task(&world.task.task_id)?
                .expect("the task is stored");
            if let Some((approval, version)) =
                tx.get_approval_versioned(&world.approval.approval_id)?
            {
                world.approval = approval;
                world.approval_version = version;
            }
            if let Some((receipt, version)) =
                tx.get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
            {
                world.receipt = receipt;
                world.receipt_version = version;
            }
            Ok(())
        })
        .unwrap();
}

/// The withdrawal of the world's acceptance, as the next acceptance of its profile version.
pub fn withdrawal(world: &World) -> ExecutionProfileAcceptance {
    task_runtime_core::profile::withdraw(
        &world.acceptance,
        ReasonCode::ProfileWithdrawn,
        "operator",
        instant("2026-09-16T12:00:50.000+00:00"),
        id("acc_00000000000000000000000000000002"),
    )
    .unwrap()
}

/// The `kind` of every evidence row, in chain order.
pub fn kinds(store: &Store) -> Vec<String> {
    store
        .evidence_walk(1)
        .unwrap()
        .into_iter()
        .map(|row| row.entry.kind)
        .collect()
}

/// The number of evidence rows of one kind.
pub fn count_of(store: &Store, kind: &str) -> usize {
    kinds(store).iter().filter(|found| *found == kind).count()
}

/// Seeds and starts `world`, then moves its attempt to `Ready` with its approval, as
/// `World::ready` does for a fresh world.
pub fn ready_from(store: &Store, mut world: World) -> World {
    world.run(store, |w, tx| w.seed(tx)).unwrap();
    world.run(store, |w, tx| w.start(tx)).unwrap();
    world
        .run(store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    world.run(store, |w, tx| w.approve(tx)).unwrap();
    world
}

/// A fresh world whose acceptance carries `withdrawal_version`, with every reference to the
/// acceptance renamed to its new digest.
pub fn world_with_withdrawal_version(version: u64) -> World {
    let mut world = World::new();
    world.acceptance.withdrawal_version = version;
    let acceptance_ref = world.acceptance_ref();
    world.attempt.execution_profile_acceptance_ref = acceptance_ref.clone();
    world.admission.execution_profile_acceptance_ref = acceptance_ref;
    world.lease.execution_admission_ref = world.admission_ref();
    world
}
