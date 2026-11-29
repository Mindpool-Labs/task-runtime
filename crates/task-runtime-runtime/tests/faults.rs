//! A fault at each cut of a dispatch leaves the rows that recovery can read, and nothing is sent
//! before the marker.
#![cfg(feature = "fault-injection")]

mod support;

use support::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{
    AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::TaskState;
use task_runtime_store::{FaultPoint, RecoveryDisposition};

#[tokio::test]
async fn a_fault_before_the_intent_commit_closes_the_ready_attempt_with_no_claim_or_reservation() {
    let f = plain(1).await;
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::BeforeIntentCommit));

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::PreDispatchInterrupted,
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Released);
    assert!(!f.claim_held(&stored));
    assert!(f.reservation(&attempt).is_none());
    assert_eq!(f.approval_state(&stored), ApprovalState::Approved);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    f.h.dispatch_log().assert_sound();
}

#[tokio::test]
async fn a_fault_before_the_marker_keeps_the_claim_and_the_cost_and_sends_nothing() {
    for (n, point) in [
        (2, FaultPoint::AfterIntentCommit),
        (3, FaultPoint::BeforeMarkerCommit),
    ] {
        let f = plain(n).await;
        let attempt = f.approved().await;
        f.h.runtime.set_fault(Some(point));

        expect_refusal(
            f.dispatch(&attempt).await,
            ReasonCode::PreDispatchInterrupted,
        );

        let stored = f.h.attempt(&attempt.action_id);
        assert_eq!(stored.state, ActionState::KnownNoEffect, "{point:?}");
        assert_eq!(stored.dispatch_started_at, None, "{point:?}");
        let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
        assert_eq!(
            receipt.outcome_reason_code,
            Some(ReasonCode::PreDispatchInterrupted),
            "{point:?}"
        );
        assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
        assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
        assert_eq!(
            receipt.reservation_disposition,
            ReservationDisposition::Unknown
        );
        assert!(f.claim_held(&stored), "{point:?}");
        assert_eq!(f.approval_state(&stored), ApprovalState::Consumed);
        let held = f.reservation(&attempt).expect("the reservation is stored");
        assert_eq!(held.held, held.reservation.values, "{point:?}");
        assert_eq!(f.ledger(&attempt, "operations"), (1, 0), "{point:?}");
        assert_eq!(f.h.target.sent(), 0, "{point:?}");
        assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty(), "{point:?}");
        let task = f.task();
        assert_eq!(task.state, TaskState::Running);
        assert_eq!(task.active_action_id, None);
        f.h.dispatch_log().assert_sound();
    }
}

#[tokio::test]
async fn a_fault_after_the_marker_leaves_the_attempt_dispatching_for_recovery() {
    let f = plain(4).await;
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::AfterMarkerCommit));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::OutcomeUnknown);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Dispatching);
    assert!(stored.dispatch_started_at.is_some());
    assert!(f.h.receipt_of(&stored).is_none());
    let open = f.h.admin.recover_open_work().expect("recovery reads");
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::MarkerWithoutReceipt
    );
    assert!(f.claim_held(&stored));
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values);
    // The marker commits and nothing is sent, so the sends stay below the markers.
    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(count_markers(&f.h.admin), 1);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn a_fault_before_the_receipt_commit_leaves_a_sent_attempt_dispatching() {
    let f = plain(5).await;
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::BeforeReceiptCommit));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::OutcomeUnknown);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Dispatching);
    assert!(f.h.receipt_of(&stored).is_none());
    let open = f.h.admin.recover_open_work().expect("recovery reads");
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::MarkerWithoutReceipt
    );
    assert!(f.claim_held(&stored));
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values);
    assert_eq!(f.ledger(&attempt, "operations"), (1, 0));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, Some(attempt.action_id.clone()));
    // The request reached the target once, and the target recorded its effect.
    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.h.target.effects(), 1);
    f.h.dispatch_log().assert_sound();
}
