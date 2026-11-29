//! Recovery at start: the rows that a stopped process leaves, and what the runtime does with them
//! before it serves.

mod support;

use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
#[cfg(feature = "fault-injection")]
use task_runtime_adapters::traits::DispatchError;
use task_runtime_adapters::traits::{ActionAdapter, Message, MessageRole, Secret, TargetStatus};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::state::{ActionOutcome, TaskState};
use task_runtime_runtime::inference::BridgeInferenceRequest;
#[cfg(feature = "fault-injection")]
use task_runtime_store::FaultPoint;
use task_runtime_store::InferenceState;

/// The lease must be stopped, and it must carry the reason of the stop.
fn assert_stopped(lease: &ExecutionLease, reason: ReasonCode) {
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert!(lease.stopped_at.is_some(), "the lease has a stop time");
    assert_eq!(lease.reason_code, reason);
}

/// A running task whose rule needs no approval, with one ready attempt.
async fn with_ready_attempt(n: u32) -> (Fixture, ActionIntent) {
    let f = world(n, Setup::default(), Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, n, 42).await;
    (f, attempt)
}

#[cfg(feature = "fault-injection")]
/// Dispatches the approved attempt of a task, with a fault that stops the runtime after the target
/// acted and before the receipt commits. The attempt stays `Dispatching`.
async fn sent_without_a_receipt(f: &Fixture) -> ActionIntent {
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::BeforeReceiptCommit));
    expect_refusal(f.dispatch(&attempt).await, ReasonCode::OutcomeUnknown);
    f.h.runtime.set_fault(None);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Dispatching);
    stored
}

#[tokio::test]
async fn an_intent_without_a_marker_closes_as_known_no_effect_and_sends_nothing() {
    let (f, attempt) = with_ready_attempt(1).await;
    let recorded = record_intent_only(&f.h, &attempt);
    assert_eq!(recorded.state, ActionState::IntentRecorded);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.closed, vec![attempt.action_id.clone()]);
    assert!(report.quarantined.is_empty());
    assert!(report.resolved.is_empty());
    assert!(report.manual.is_empty());
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert!(f.claim_held(&stored), "the claim stays held");
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values, "the cost stays held");
    assert_eq!(f.ledger(&attempt, "operations"), (1, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    assert!(f.h.quarantine_rows().is_empty());
    f.h.dispatch_log().assert_sound();
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_marker_without_a_receipt_is_quarantined_and_recorded_as_an_unknown_outcome() {
    let f = plain(2).await;
    let attempt = sent_without_a_receipt(&f).await;
    // A status query that fails keeps the attempt in reconciliation.
    let failing = Arc::new(FailingStatus::default());
    let mut parts = f.h.parts.clone();
    parts
        .target_status
        .insert("merge_change".to_owned(), failing);

    let report =
        f.h.restart_on(parts, |_| {})
            .recover()
            .await
            .expect("recovery runs");

    assert_eq!(report.quarantined, vec![task_id(2)]);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::ReconcileNeeded);
    let receipt = f.h.receipt_of(&stored).expect("the attempt has a receipt");
    assert_eq!(receipt.acknowledgement_state, AckState::Unknown);
    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(receipt.outcome_reason_code, None);
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values, "nothing is released");
    assert_eq!(f.ledger(&attempt, "operations"), (1, 0));
    let task = f.task();
    assert_eq!(task.state, TaskState::ReconcileNeeded);
    assert_eq!(task.active_action_id, Some(attempt.action_id.clone()));
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
    let rows = f.h.quarantine_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reason, ReasonCode::QuarantinedInflight);
    assert_eq!(rows[0].task_id, task_id(2));
    assert_eq!(rows[0].run_epoch, task.run_epoch);
    assert!(rows[0].cleared_at.is_none(), "the quarantine stays open");
    // The recovery sends nothing.
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn an_acknowledged_attempt_without_an_outcome_is_quarantined_and_kept_as_acknowledged() {
    let acknowledged =
        ScriptedAdapter::new(Ok(answer(AckState::Accepted, OutcomeState::Unknown, None)));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&acknowledged) as Arc<dyn ActionAdapter>),
        status: Some(Arc::new(FailingStatus::default())),
        ..Setup::default()
    };
    let f = world(3, setup, None, None).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt)
        .await
        .expect("the dispatch is recorded");
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Acknowledged);
    let before =
        f.h.receipt_of(&stored)
            .expect("the acknowledgement has a receipt");

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.quarantined, vec![task_id(3)]);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::ReconcileNeeded);
    let receipt = f.h.receipt_of(&stored).expect("the attempt has a receipt");
    assert_eq!(
        receipt.receipt_id, before.receipt_id,
        "the receipt is updated"
    );
    assert_eq!(receipt.acknowledgement_state, AckState::Accepted);
    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    assert_eq!(f.h.quarantine_rows().len(), 1);
    assert_eq!(acknowledged.sends(), 1, "recovery sends nothing");
}

#[tokio::test]
async fn a_reserved_inference_request_becomes_unknown_and_keeps_its_reservation() {
    let setup = Setup {
        inference: Some(Arc::new(HangingInference)),
        ..Setup::default()
    };
    let f = world(4, setup, None, None).await;
    f.h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(4),
            inference_grant_request(4, 4, 1000),
        )
        .await
        .expect("the inference grant is issued");
    let runtime = f.h.runtime.clone();
    let asking = tokio::spawn(async move {
        runtime
            .request_inference(
                &task_id(4),
                1,
                BridgeInferenceRequest {
                    messages: vec![Message {
                        role: MessageRole::User,
                        content: "hello".to_owned(),
                    }],
                    max_units: 100,
                    max_prompt_units: 50,
                },
            )
            .await
    });
    let reserved = loop {
        let rows =
            f.h.admin
                .read(|tx| tx.list_inference_in_state(InferenceState::Reserved))
                .expect("the rows read");
        if let Some(row) = rows.into_iter().next() {
            break row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    let before =
        f.h.admin
            .read(|tx| tx.get_reservation(&reserved.reservation_id))
            .expect("the reservation reads")
            .expect("the reservation is stored");

    f.h.restart().recover().await.expect("recovery runs");

    let state = |state| {
        f.h.admin
            .read(|tx| tx.list_inference_in_state(state))
            .expect("the rows read")
    };
    assert!(state(InferenceState::Reserved).is_empty());
    let unknown = state(InferenceState::Unknown);
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].inference_id, reserved.inference_id);
    let after =
        f.h.admin
            .read(|tx| tx.get_reservation(&reserved.reservation_id))
            .expect("the reservation reads")
            .expect("the reservation is stored");
    assert_eq!(after.held, before.held, "nothing is released");
    assert!(state(InferenceState::Settled).is_empty());
    asking.abort();
}

#[tokio::test]
async fn a_running_task_with_no_open_action_pauses_and_stops_its_lease() {
    let f = plain(5).await;
    let lease_before = f.h.lease_of(&f.task());
    assert_eq!(lease_before.drain_state, DrainState::None);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.paused, vec![task_id(5)]);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_eq!(task.run_epoch, 1, "the epoch does not change");
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
}

#[tokio::test]
async fn a_task_waiting_for_approval_has_its_attempt_cancelled_and_pauses() {
    let f = plain(6).await;
    let proposed =
        f.h.runtime
            .propose_action(&task_id(6), 1, merge_action(42), "merge_change", "p-6")
            .await
            .expect("the action is proposed");
    assert_eq!(proposed.state, ActionState::ApprovalPending);
    assert_eq!(f.task().state, TaskState::PausedApproval);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.closed, vec![proposed.action_id.clone()]);
    assert_eq!(report.paused, vec![task_id(6)]);
    assert_eq!(
        f.h.attempt(&proposed.action_id).state,
        ActionState::Cancelled
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_ready_attempt_closes_as_known_no_effect_and_the_task_pauses() {
    let (f, attempt) = with_ready_attempt(7).await;

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.closed, vec![attempt.action_id.clone()]);
    assert_eq!(report.paused, vec![task_id(7)]);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_task_with_a_run_in_this_process_is_left_alone() {
    let f = plain(8).await;

    let report = f.h.runtime.recover().await.expect("recovery runs");

    assert!(report.paused.is_empty());
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(f.h.lease_of(&task).drain_state, DrainState::None);
}

#[tokio::test]
async fn a_second_recovery_changes_nothing_and_reports_nothing() {
    let (f, attempt) = with_ready_attempt(9).await;
    record_intent_only(&f.h, &attempt);
    let restarted = f.h.restart();
    let first = restarted.recover().await.expect("recovery runs");
    assert_eq!(first.closed, vec![attempt.action_id.clone()]);
    let chain_after_first = evidence_kinds(&f.h.admin);
    let task_after_first = f.task();

    let second = restarted.recover().await.expect("recovery runs again");

    assert_eq!(
        second,
        task_runtime_runtime::recovery::RecoveryReport::default()
    );
    assert_eq!(f.task(), task_after_first);
    assert_eq!(evidence_kinds(&f.h.admin), chain_after_first);
}

#[cfg(feature = "fault-injection")]
/// The reference that a status query leaves on a receipt: the adapter and the digest of the answer.
fn query_reference(receipt: &task_runtime_core::records::action_receipt::ActionReceipt) -> String {
    format!(
        "status-query:merge_change:{}",
        receipt
            .response_digest
            .as_ref()
            .expect("the receipt keeps the digest of the answer")
    )
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_marker_without_a_receipt_after_the_target_merged_resolves_to_succeeded() {
    let f = plain(11).await;
    let attempt = sent_without_a_receipt(&f).await;
    assert_eq!(f.h.target.effects(), 1);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::Succeeded)]
    );
    assert_eq!(report.quarantined, vec![task_id(11)]);
    assert!(report.manual.is_empty());
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Succeeded);
    let receipt = f.h.receipt_of(&stored).expect("the attempt has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::OutcomeUnknown),
        "a resolved outcome with no reason of its own carries the unknown-outcome reason"
    );
    assert_eq!(receipt.provider_action_id.as_deref(), Some(HEAD));
    assert_eq!(receipt.status_query_ref, Some(query_reference(&receipt)));
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Consumed);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
    assert_eq!(f.h.target.sent(), 1, "the recovery sends nothing");
    assert_eq!(f.h.target.effects(), 1);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
    let rows = f.h.quarantine_rows();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].cleared_at.is_some(), "the quarantine is cleared");
    assert_eq!(rows[0].cleared_by, receipt.status_query_ref);
    assert!(f.h.open_quarantines(&task_id(11)).is_empty());
    assert_eq!(f.h.secrets.calls_for(CREDENTIAL).len(), 2);
    f.h.dispatch_log().assert_sound();
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_marker_without_a_receipt_after_the_head_moved_resolves_to_failed() {
    let f = plain(12).await;
    f.h.target.set_script(Script::HeadMoved);
    let attempt = sent_without_a_receipt(&f).await;

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::Failed)]
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Failed);
    let receipt = f.h.receipt_of(&stored).expect("the attempt has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::Failed);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::TargetConflict)
    );
    assert_eq!(receipt.status_query_ref, Some(query_reference(&receipt)));
    assert_eq!(f.h.target.effects(), 0);
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert!(f.h.open_quarantines(&task_id(12)).is_empty());
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_marker_without_a_receipt_for_an_unmerged_change_resolves_to_known_no_effect() {
    let f = plain(13).await;
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::AfterMarkerCommit));
    expect_refusal(f.dispatch(&attempt).await, ReasonCode::OutcomeUnknown);
    f.h.runtime.set_fault(None);
    assert_eq!(f.h.target.sent(), 0, "the request never left");

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::KnownNoEffect)]
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the attempt has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(receipt.status_query_ref, Some(query_reference(&receipt)));
    assert_eq!(
        f.ledger(&attempt, "operations"),
        (0, 0),
        "the cost is released"
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert!(f.h.open_quarantines(&task_id(13)).is_empty());
    // The status query closed the attempt, so the target refuses it if the request arrives late.
    let resolved = ActionAdapter::resolve(&*f.h.target, stored.canonical_parameters.as_value())
        .expect("the action resolves");
    let late = ActionAdapter::dispatch(
        &*f.h.target,
        &resolved,
        &stored.operation_id,
        &stored.attempt_id,
        &Secret::new(b"test-credential-value".to_vec()),
    )
    .await;
    assert!(
        matches!(late, Err(DispatchError::Rejected { reason, .. }) if reason == ReasonCode::TargetDenied),
        "{late:?}"
    );
    assert_eq!(f.h.target.effects(), 0);
}

/// Checks what every attempt that recovery cannot resolve has in common: it stays in
/// reconciliation, its task stays in reconciliation and is listed for an operator, and its
/// quarantine stays open.
fn assert_left_for_an_operator(
    f: &Fixture,
    attempt: &ActionIntent,
    report: &task_runtime_runtime::recovery::RecoveryReport,
) {
    assert_eq!(report.manual, vec![task_id(f.n)]);
    assert!(report.resolved.is_empty());
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    assert_eq!(f.h.open_quarantines(&task_id(f.n)).len(), 1);
    let held = f.reservation(attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values, "the cost stays held");
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_status_query_without_its_capability_is_not_called_and_leaves_the_attempt_for_an_operator(
) {
    let setup = Setup {
        status: Some(Arc::new(StatusWithoutCapability)),
        ..Setup::default()
    };
    let f = world(14, setup, None, None).await;
    let attempt = sent_without_a_receipt(&f).await;

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_left_for_an_operator(&f, &attempt, &report);
    assert_eq!(
        f.h.secrets.calls_for(CREDENTIAL).len(),
        1,
        "no credential is read"
    );
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_failing_status_query_leaves_the_attempt_for_an_operator() {
    let failing = Arc::new(FailingStatus::default());
    let setup = Setup {
        status: Some(Arc::clone(&failing) as Arc<dyn TargetStatus>),
        ..Setup::default()
    };
    let f = world(15, setup, None, None).await;
    let attempt = sent_without_a_receipt(&f).await;

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_left_for_an_operator(&f, &attempt, &report);
    assert_eq!(failing.calls(), 1);
    assert_eq!(
        f.h.secrets.calls_for(CREDENTIAL).len(),
        2,
        "the credential is read once"
    );
    assert_eq!(f.h.target.sent(), 1);
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_missing_credential_entry_leaves_the_attempt_for_an_operator_and_reads_no_credential() {
    let f = plain(16).await;
    let attempt = sent_without_a_receipt(&f).await;

    let report =
        f.h.restart_with(|config| config.action_credential_refs.clear())
            .recover()
            .await
            .expect("recovery runs");

    assert_left_for_an_operator(&f, &attempt, &report);
    assert_eq!(
        f.h.secrets.calls_for(CREDENTIAL).len(),
        1,
        "no credential is read"
    );
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_changed_action_adapter_leaves_the_attempt_for_an_operator_and_reads_no_credential() {
    let adapter = ShiftingAdapter::new();
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(17, setup, None, None).await;
    let attempt = sent_without_a_receipt(&f).await;
    adapter.shift(Shift::Version);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_left_for_an_operator(&f, &attempt, &report);
    assert_eq!(
        f.h.secrets.calls_for(CREDENTIAL).len(),
        1,
        "no credential is read"
    );
}

#[tokio::test]
async fn an_acknowledged_request_that_the_target_never_saw_stays_for_an_operator() {
    // The target accepted the request, so a status of no effect cannot close the attempt.
    let acknowledged =
        ScriptedAdapter::new(Ok(answer(AckState::Accepted, OutcomeState::Unknown, None)));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&acknowledged) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(18, setup, None, None).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt)
        .await
        .expect("the dispatch is recorded");

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_left_for_an_operator(&f, &attempt, &report);
    let receipt =
        f.h.receipt_of(&f.h.attempt(&attempt.action_id))
            .expect("a receipt");
    assert_eq!(receipt.acknowledgement_state, AckState::Accepted);
    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        f.ledger(&attempt, "operations"),
        (1, 0),
        "nothing is released"
    );
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_crash_between_the_outcome_and_the_quarantine_clear_is_finished_by_the_sweep() {
    let f = plain(19).await;
    let attempt = sent_without_a_receipt(&f).await;
    let restarted = f.h.restart();
    // The fault stands for a stop after the outcome committed and before the clear.
    restarted.set_fault(Some(FaultPoint::AfterReceiptCommit));

    let report = restarted
        .recover()
        .await
        .expect("a failure of one attempt does not end the recovery");

    assert_eq!(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::Succeeded)],
        "the closed attempt is reported with its stored outcome"
    );
    assert!(report.manual.is_empty());
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
    assert!(f.h.open_quarantines(&task_id(19)).is_empty());
    let rows = f.h.quarantine_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].cleared_by.as_deref(),
        Some("runtime:resolved"),
        "the sweep cleared the quarantine, not the interrupted reconciliation"
    );
    restarted.set_fault(None);
    let again = restarted.recover().await.expect("recovery runs again");
    assert_eq!(
        again,
        task_runtime_runtime::recovery::RecoveryReport::default()
    );
}

#[tokio::test]
async fn a_dispatch_on_a_quarantined_task_is_refused_with_the_quarantine_reason_and_sends_nothing()
{
    let f = plain(20).await;
    let attempt = f.approved().await;
    f.h.quarantine_task(&task_id(20));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::QuarantinedInflight);

    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(count_markers(&f.h.admin), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    assert_eq!(f.h.open_quarantines(&task_id(20)).len(), 1);
    f.h.dispatch_log().assert_sound();
}

#[tokio::test]
async fn a_quarantine_opened_before_the_marker_denies_the_marker_with_its_reason_and_sends_nothing()
{
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(21, setup, None, None).await;
    let attempt = f.approved().await;
    // The second read of the lifecycle status is the final check, after the intent committed.
    hook.arm(2, f.h.quarantiner(&task_id(21)));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::QuarantinedInflight);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(count_markers(&f.h.admin), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

/// A status query on the harness target that breaks the trusted clock during its first call, so the
/// reconciliation of that attempt fails when it records its answer, and mends the clock during the
/// second call.
struct FlakyStatus {
    inner: Arc<task_runtime_adapters::fakes::target::FakeTarget>,
    clock: Arc<task_runtime_adapters::fakes::clock::TestClock>,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl TargetStatus for FlakyStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        TargetStatus::capabilities(&*self.inner)
    }

    async fn query(
        &self,
        resolved: &task_runtime_adapters::traits::ResolvedAction,
        operation_id: &task_runtime_core::ids::Id,
        attempt_id: &task_runtime_core::ids::Id,
        credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::StatusResult, ReasonCode> {
        match self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => self.clock.set(at("2026-10-31T11:00:00.000+00:00"), 0, 1),
            1 => self
                .clock
                .set(at("2026-10-31T13:00:00.000+00:00"), 3_600_000, 1),
            _ => {}
        }
        self.inner
            .query(resolved, operation_id, attempt_id, credential)
            .await
    }
}

#[tokio::test]
async fn an_attempt_whose_reconciliation_fails_is_listed_and_the_next_one_is_still_resolved() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane_a, _run_a) = started(&h, &lanes, 30).await;
    let (_lane_b, _run_b) = started(&h, &lanes, 31).await;
    h.target.set_script(Script::LostResponseAfterAccept);
    let mut attempts = Vec::new();
    for n in [30, 31] {
        let attempt = approved_attempt(&h, n, 42).await;
        h.runtime
            .dispatch(&task_id(n), &attempt.action_id)
            .await
            .expect("the dispatch records the unknown outcome");
        attempts.push(attempt);
    }
    let mut parts = h.parts.clone();
    parts.target_status.insert(
        "merge_change".to_owned(),
        Arc::new(FlakyStatus {
            inner: Arc::clone(&h.target),
            clock: Arc::clone(&h.clock),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }),
    );

    let report = h
        .restart_on(parts, |_| {})
        .recover()
        .await
        .expect("one failed attempt does not end the recovery");

    assert_eq!(report.manual, vec![task_id(30)]);
    assert_eq!(
        report.resolved,
        vec![(attempts[1].action_id.clone(), ActionOutcome::Succeeded)]
    );
    assert_eq!(
        h.attempt(&attempts[0].action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(
        h.attempt(&attempts[1].action_id).state,
        ActionState::Succeeded
    );
    assert_eq!(
        h.task(&task_id(30)).expect("stored").state,
        TaskState::ReconcileNeeded
    );
    assert_eq!(
        h.task(&task_id(31)).expect("stored").state,
        TaskState::PausedDependency
    );
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_cancelled_task_whose_lease_stop_did_not_run_is_finished_by_the_next_recovery() {
    let f = plain(40).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    f.h.runtime
        .cancel_task(&principal(ISSUER), &task_id(40))
        .await
        .expect("the cancel request is recorded");
    let restarted = f.h.restart();
    restarted.set_fault(Some(FaultPoint::AfterReceiptCommit));
    assert!(restarted
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .is_err());
    let task = f.task();
    assert_eq!(task.state, TaskState::Cancelled);
    assert_eq!(f.h.lease_of(&task).drain_state, DrainState::None);
    restarted.set_fault(None);

    restarted.recover().await.expect("recovery runs");

    let lease = f.h.lease_of(&f.task());
    assert_stopped(&lease, ReasonCode::NormalStop);
}

/// Moves a running task to `PausedDependency` and leaves its lease live.
fn pause_in_the_store(f: &Fixture) {
    f.h.admin
        .immediate(|tx| {
            let task = tx.get_task(&task_id(f.n))?.expect("the task is stored");
            let mut paused = task.clone();
            paused.state = TaskState::PausedDependency;
            paused.state_version += 1;
            tx.update_task(&paused, task.state_version)
        })
        .expect("the task is paused");
}

#[tokio::test]
async fn a_paused_task_with_a_live_lease_and_no_run_gets_its_lease_stopped() {
    let f = plain(41).await;
    pause_in_the_store(&f);
    assert_eq!(f.h.lease_of(&f.task()).drain_state, DrainState::None);

    f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_stopped(&f.h.lease_of(&f.task()), ReasonCode::DependencyUnavailable);
}

#[tokio::test]
async fn a_paused_task_with_a_run_in_this_process_keeps_its_lease() {
    let f = plain(42).await;
    pause_in_the_store(&f);

    f.h.runtime.recover().await.expect("recovery runs");

    assert_eq!(f.h.lease_of(&f.task()).drain_state, DrainState::None);
}

#[tokio::test]
async fn a_cancel_request_that_arrived_during_a_dispatch_ends_the_task_cancelled_at_restart() {
    let hook = Arc::new(Hook::default());
    let hooked = Arc::clone(&hook);
    let setup = Setup {
        wrap_action: Some(Box::new(move |target| {
            Arc::new(HookedAdapter {
                inner: target,
                hook: hooked,
            }) as Arc<dyn ActionAdapter>
        })),
        ..Setup::default()
    };
    let f = world(50, setup, None, None).await;
    let attempt = f.approved().await;
    let admin = Arc::clone(&f.h.admin);
    // The request arrives after the marker and before the answer.
    hook.arm(1, move || {
        admin
            .immediate(|tx| {
                let task = tx.get_task(&task_id(50))?.expect("the task is stored");
                let mut next = task.clone();
                next.cancel_requested_at = Some(at(NOW));
                next.cancel_requested_by = Some("local:operator-1".to_owned());
                next.state_version += 1;
                tx.update_task(&next, task.state_version)
            })
            .expect("the cancel request is stored");
    });
    f.dispatch(&attempt)
        .await
        .expect("the answer closes the attempt");
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
    let waiting = f.task();
    assert_eq!(waiting.state, TaskState::Running);
    assert!(waiting.cancel_requested_at.is_some());

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert!(report.paused.is_empty(), "a cancelled task is not paused");
    assert_eq!(report.cancelled, vec![task_id(50)]);
    let task = f.task();
    assert_eq!(task.state, TaskState::Cancelled);
    assert!(task.terminal_at.is_some());
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::NormalStop);
}

#[tokio::test]
async fn a_paused_task_with_a_cancel_request_ends_the_task_cancelled_at_restart() {
    let f = plain(51).await;
    f.h.request_cancel_in_the_store(&task_id(51), true);
    assert_eq!(f.task().state, TaskState::PausedDependency);

    let report = f.h.restart().recover().await.expect("recovery runs");

    assert_eq!(report.cancelled, vec![task_id(51)]);
    let task = f.task();
    assert_eq!(task.state, TaskState::Cancelled);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::NormalStop);
}

#[tokio::test]
async fn a_status_answer_after_an_acknowledgement_keeps_the_digest_of_the_send_answer() {
    let acknowledged =
        ScriptedAdapter::new(Ok(answer(AckState::Accepted, OutcomeState::Unknown, None)));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&acknowledged) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(52, setup, None, None).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt)
        .await
        .expect("the dispatch is recorded");
    let send_digest =
        f.h.receipt_of(&f.h.attempt(&attempt.action_id))
            .expect("a receipt")
            .response_digest
            .expect("the acknowledgement has a digest");
    let mut parts = f.h.parts.clone();
    parts
        .target_status
        .insert("merge_change".to_owned(), Arc::new(FixedStatus));

    let report =
        f.h.restart_on(parts, |_| {})
            .recover()
            .await
            .expect("recovery runs");

    assert_eq!(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::Succeeded)]
    );
    let receipt =
        f.h.receipt_of(&f.h.attempt(&attempt.action_id))
            .expect("a receipt");
    assert_ne!(send_digest, fixed_status_digest());
    assert_eq!(receipt.response_digest, Some(send_digest));
    assert_eq!(
        receipt.status_query_ref,
        Some(format!(
            "status-query:merge_change:{}",
            fixed_status_digest()
        ))
    );
    assert_eq!(receipt.acknowledgement_state, AckState::Accepted);
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_failure_in_the_first_step_leaves_the_recovery_running_for_the_other_tasks() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane_a, _run_a) = started(&h, &lanes, 60).await;
    let (_lane_b, _run_b) = started(&h, &lanes, 61).await;
    let mut attempts = Vec::new();
    for n in [60, 61] {
        let attempt = approved_attempt(&h, n, 42).await;
        h.runtime
            .set_fault(Some(task_runtime_store::FaultPoint::BeforeReceiptCommit));
        let _ = h.runtime.dispatch(&task_id(n), &attempt.action_id).await;
        h.runtime.set_fault(None);
        assert_eq!(
            h.attempt(&attempt.action_id).state,
            ActionState::Dispatching
        );
        attempts.push(attempt);
    }
    let clock = FailOnceClock::new(Arc::clone(&h.clock));
    clock.arm();
    let mut parts = h.parts.clone();
    parts.time = Arc::clone(&clock) as Arc<dyn task_runtime_adapters::traits::TrustedTime>;

    let report = h
        .restart_on(parts, |_| {})
        .recover()
        .await
        .expect("a failure of one attempt does not end the recovery");

    assert_eq!(report.manual, vec![task_id(60)]);
    assert_eq!(
        report.resolved,
        vec![(attempts[1].action_id.clone(), ActionOutcome::Succeeded)]
    );
    assert_eq!(
        h.attempt(&attempts[0].action_id).state,
        ActionState::Dispatching
    );
    let first = h.task(&task_id(60)).expect("stored");
    assert_eq!(
        first.state,
        TaskState::Running,
        "the failed task is left as it is"
    );
    let second = h.task(&task_id(61)).expect("stored");
    assert_eq!(second.state, TaskState::PausedDependency);
    assert_stopped(&h.lease_of(&second), ReasonCode::DependencyUnavailable);
}

#[tokio::test]
async fn a_lease_stop_that_fails_in_the_last_step_lists_the_task_and_does_not_end_the_recovery() {
    let f = plain(62).await;
    pause_in_the_store(&f);
    let clock = FailOnceClock::new(Arc::clone(&f.h.clock));
    let mut parts = f.h.parts.clone();
    parts.time = Arc::clone(&clock) as Arc<dyn task_runtime_adapters::traits::TrustedTime>;
    let runtime = f.h.restart_on(parts, |_| {});
    // Three readings come before the sweep of the last step: the inference step, the task step,
    // and the quarantine step. The fourth is the lease stop of the paused task.
    clock.arm_after(3);

    let report = runtime
        .recover()
        .await
        .expect("one failed task does not end the recovery");

    assert_eq!(report.manual, vec![task_id(62)]);
    assert_eq!(f.h.lease_of(&f.task()).drain_state, DrainState::None);
}

#[tokio::test]
async fn a_task_whose_lease_is_stopped_is_not_listed_when_the_clock_fails_in_the_last_step() {
    let f = plain(63).await;
    pause_in_the_store(&f);
    f.h.restart()
        .recover()
        .await
        .expect("the first recovery stops the lease");
    assert_stopped(&f.h.lease_of(&f.task()), ReasonCode::DependencyUnavailable);
    let clock = FailOnceClock::new(Arc::clone(&f.h.clock));
    let mut parts = f.h.parts.clone();
    parts.time = Arc::clone(&clock) as Arc<dyn task_runtime_adapters::traits::TrustedTime>;
    let runtime = f.h.restart_on(parts, |_| {});
    clock.arm_after(3);

    let report = runtime
        .recover()
        .await
        .expect("a stopped lease needs no clock reading");

    assert_eq!(
        report,
        task_runtime_runtime::recovery::RecoveryReport::default()
    );
}
