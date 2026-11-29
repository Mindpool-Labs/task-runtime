//! A fault at each named point of a transaction leaves the rows a restart can recover from.
#![cfg(feature = "fault-injection")]

mod common;
mod support;

use common::*;
use support::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{AckState, AuthorityDisposition, OutcomeState};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_store::{FaultPoint, MarkerOutcome, RecoveryDisposition, Store, StoreError};

fn injected<T: std::fmt::Debug>(result: Result<T, StoreError>) -> FaultPoint {
    match result {
        Err(StoreError::InjectedFault(point)) => point,
        other => panic!("expected an injected fault, got {other:?}"),
    }
}

fn reserved(store: &Store, world: &World) -> u64 {
    store
        .read(|tx| {
            Ok(tx
                .get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id)?
                .unwrap()
                .ledger
                .reserved
                .get("operations"))
        })
        .unwrap()
}

/// Asserts that the attempt's claim and full reservation are still held.
fn assert_held(store: &Store, world: &World) {
    store
        .read(|tx| {
            assert_eq!(
                tx.get_claim(&world.attempt.claim_scope)?,
                Some(world.attempt.claim_id.clone())
            );
            let held = tx
                .get_reservation(&world.attempt.budget_reservation_id)?
                .unwrap();
            assert_eq!(held.held, held.reservation.values);
            Ok(())
        })
        .unwrap();
    assert_eq!(reserved(store, world), 1);
}

#[test]
fn a_fault_before_intent_commit_leaves_no_claim_consumption_or_reservation() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.set_fault(Some(FaultPoint::BeforeIntentCommit));
    assert_eq!(
        injected(store.record_intent(&intent_request(&world))),
        FaultPoint::BeforeIntentCommit
    );
    let before = world.attempt_version;
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Ready);
    assert_eq!(world.attempt_version, before);
    assert_eq!(world.approval.state, ApprovalState::Approved);
    assert_eq!(reserved(&store, &world), 0);
    store
        .read(|tx| {
            assert_eq!(tx.get_claim(&world.attempt.claim_scope)?, None);
            assert!(tx
                .get_reservation(&world.attempt.budget_reservation_id)?
                .is_none());
            Ok(())
        })
        .unwrap();
    assert!(kinds(&store).is_empty());

    // With the fault cleared, the same request commits.
    store.set_fault(None);
    store.record_intent(&intent_request(&world)).unwrap();
}

#[test]
fn after_intent_commit_recovery_reports_intent_without_marker_and_closes_it_known_no_effect() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    store.set_fault(Some(FaultPoint::AfterIntentCommit));
    assert_eq!(
        injected(store.fault(FaultPoint::AfterIntentCommit)),
        FaultPoint::AfterIntentCommit
    );
    refresh(&store, &mut world);
    let open = store.recover_open_work().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::IntentWithoutMarker
    );

    let receipt = store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert!(store.recover_open_work().unwrap().is_empty());
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::KnownNoEffect);
    assert_held(&store, &world);
}

#[test]
fn a_fault_before_marker_commit_leaves_the_intent_without_a_snapshot() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let before = kinds(&store);
    store.set_fault(Some(FaultPoint::BeforeMarkerCommit));
    assert_eq!(
        injected(store.commit_marker(&marker_request(&world))),
        FaultPoint::BeforeMarkerCommit
    );
    let intent = world.attempt.clone();
    refresh(&store, &mut world);
    assert_eq!(world.attempt, intent);
    assert_eq!(world.attempt.state, ActionState::IntentRecorded);
    assert_eq!(world.attempt.dispatch_authority_snapshot, None);
    assert_eq!(world.attempt.dispatch_started_at, None);
    assert_eq!(kinds(&store), before);
    assert_eq!(
        store.recover_open_work().unwrap()[0].disposition,
        RecoveryDisposition::IntentWithoutMarker
    );
}

#[test]
fn faults_after_the_marker_leave_dispatching_or_acknowledged_with_claim_and_reservation_held() {
    // After the marker.
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let outcome = store.commit_marker(&marker_request(&world)).unwrap();
    assert!(matches!(outcome, MarkerOutcome::Dispatching(_)));
    store.set_fault(Some(FaultPoint::AfterMarkerCommit));
    assert_eq!(
        injected(store.fault(FaultPoint::AfterMarkerCommit)),
        FaultPoint::AfterMarkerCommit
    );
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Dispatching);
    assert_held(&store, &world);
    assert_eq!(
        store.recover_open_work().unwrap()[0].disposition,
        RecoveryDisposition::MarkerWithoutReceipt
    );

    // After the acknowledgement.
    store.set_fault(None);
    store.record_receipt(&ack_request(&world)).unwrap();
    store.set_fault(Some(FaultPoint::AfterAcknowledgement));
    assert_eq!(
        injected(store.fault(FaultPoint::AfterAcknowledgement)),
        FaultPoint::AfterAcknowledgement
    );
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Acknowledged);
    assert_held(&store, &world);
    assert_eq!(
        store.recover_open_work().unwrap()[0].disposition,
        RecoveryDisposition::AcknowledgedWithoutOutcome
    );

    // Before the receipt that closes the attempt commits.
    let kinds_before = kinds(&store);
    store.set_fault(Some(FaultPoint::BeforeReceiptCommit));
    assert_eq!(
        injected(store.record_receipt(&success_request(&world))),
        FaultPoint::BeforeReceiptCommit
    );
    let acknowledged = world.attempt.clone();
    let receipt = world.receipt.clone();
    refresh(&store, &mut world);
    assert_eq!(world.attempt, acknowledged);
    assert_eq!(world.receipt, receipt);
    assert_eq!(world.receipt.acknowledgement_state, AckState::Accepted);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        world.task.active_action_id,
        Some(world.attempt.action_id.clone())
    );
    assert_held(&store, &world);
    assert_eq!(kinds(&store), kinds_before);
}

#[test]
fn a_withdrawal_after_the_marker_does_not_change_a_durable_success() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.commit_marker(&marker_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.record_receipt(&success_request(&world)).unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Succeeded);

    store
        .immediate(|tx| tx.insert_acceptance(&withdrawal(&world)))
        .unwrap();
    let durable = (world.attempt.clone(), world.receipt.clone());
    refresh(&store, &mut world);
    assert_eq!((world.attempt.clone(), world.receipt.clone()), durable);
    assert_eq!(world.attempt.state, ActionState::Succeeded);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Succeeded);
    let current = store
        .read(|tx| {
            tx.current_acceptance(
                &world.acceptance.execution_profile_ref.id,
                &world.acceptance.execution_profile_ref.version,
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        current.decision,
        task_runtime_core::records::acceptance::AcceptanceDecision::Withdrawn
    );
}

#[test]
fn the_fault_point_fires_only_when_set() {
    let (_dir, store) = fresh();
    let all = [
        FaultPoint::BeforeIntentCommit,
        FaultPoint::AfterIntentCommit,
        FaultPoint::BeforeMarkerCommit,
        FaultPoint::AfterMarkerCommit,
        FaultPoint::AfterAcknowledgement,
        FaultPoint::BeforeReceiptCommit,
        FaultPoint::AfterReceiptCommit,
    ];
    for point in all {
        store.fault(point).unwrap();
    }
    for set in all {
        store.set_fault(Some(set));
        for point in all {
            if point == set {
                assert_eq!(injected(store.fault(point)), set);
            } else {
                store.fault(point).unwrap();
            }
        }
    }
    store.set_fault(None);
    for point in all {
        store.fault(point).unwrap();
    }
    // A transaction closure reaches the same check.
    store.set_fault(Some(FaultPoint::BeforeReceiptCommit));
    assert_eq!(
        injected(store.immediate(|tx| tx.fault(FaultPoint::BeforeReceiptCommit))),
        FaultPoint::BeforeReceiptCommit
    );
    store
        .immediate(|tx| tx.fault(FaultPoint::BeforeIntentCommit))
        .unwrap();
}
