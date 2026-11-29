//! The reconciler calls: asking the target about an attempt in reconciliation, recording an outcome
//! that an operator established, and releasing an attempt as known to have had no effect.

mod support;

use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::{ActionAdapter, TargetStatus};
use task_runtime_core::budget::Settlement;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::state::{ActionOutcome, TaskState};
use task_runtime_runtime::runtime::Principal;

/// The quarantine that `Harness::quarantine_task` opens.
const QUARANTINE: &str = "quar_00000000000000000000000000000fff";

/// A running task whose dispatch lost its answer: the target merged the change, and the attempt is
/// in reconciliation with its run still live.
async fn lost_answer(n: u32, setup: Setup) -> (Fixture, ActionIntent) {
    let f = world(n, setup, None, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt)
        .await
        .expect("the dispatch records the unknown outcome");
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    (f, attempt)
}

/// Setup with a status query that fails, so only an operator can resolve the attempt.
fn failing_status() -> Setup {
    Setup {
        status: Some(Arc::new(FailingStatus::default()) as Arc<dyn TargetStatus>),
        ..Setup::default()
    }
}

fn reconciler() -> Principal {
    principal(RECONCILER)
}

fn zero_units() -> Settlement {
    Settlement::Known(units(&[("operations", 0), ("tokens", 0)]))
}

fn quarantine_cleared_by(h: &Harness) -> Option<String> {
    h.admin
        .read(|tx| tx.get_quarantine(&id(QUARANTINE)))
        .expect("the quarantine reads")
        .expect("the quarantine is stored")
        .0
        .cleared_by
}

#[tokio::test]
async fn a_query_resolves_a_lost_answer_while_the_run_is_live_and_the_task_returns_to_running() {
    let (f, attempt) = lost_answer(1, Setup::default()).await;
    assert_eq!(f.h.target.effects(), 1);

    let resolved =
        f.h.runtime
            .query_target(&reconciler(), &attempt.action_id)
            .await
            .expect("the query runs");

    assert_eq!(resolved.state, ActionState::Succeeded);
    let receipt =
        f.h.receipt_of(&resolved)
            .expect("the attempt has a receipt");
    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(
        receipt.status_query_ref,
        Some(format!(
            "status-query:merge_change:{}",
            receipt.response_digest.as_ref().expect("a digest")
        ))
    );
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.h.lease_of(&task).drain_state, DrainState::None);
    assert_eq!(f.h.target.sent(), 1, "the query sends no request");
    assert_eq!(f.h.target.effects(), 1);
}

#[tokio::test]
async fn a_query_with_a_failing_status_leaves_the_attempt_and_the_task_as_they_are() {
    let (f, attempt) = lost_answer(2, failing_status()).await;
    let before = evidence_kinds(&f.h.admin);

    let stored =
        f.h.runtime
            .query_target(&reconciler(), &attempt.action_id)
            .await
            .expect("the query runs");

    assert_eq!(stored.state, ActionState::ReconcileNeeded);
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    assert_eq!(evidence_kinds(&f.h.admin), before, "nothing is written");
}

#[tokio::test]
async fn a_query_on_an_attempt_that_is_not_in_reconciliation_is_refused() {
    let f = plain(3).await;
    let attempt = f.approved().await;

    let refused =
        f.h.runtime
            .query_target(&reconciler(), &attempt.action_id)
            .await
            .expect_err("a ready attempt is not in reconciliation");

    assert_eq!(refused.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(f.h.attempt(&attempt.action_id).state, ActionState::Ready);
}

#[tokio::test]
async fn a_recorded_reconciliation_closes_a_manual_attempt_and_keeps_the_evidence_reference_in_the_chain(
) {
    let (f, attempt) = lost_answer(4, failing_status()).await;
    f.h.quarantine_task(&task_id(4));

    let receipt =
        f.h.runtime
            .record_reconciliation(
                &reconciler(),
                &attempt.action_id,
                ActionOutcome::Succeeded,
                "ticket:42",
            )
            .await
            .expect("the reconciliation is recorded");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert!(
        receipt.evidence_refs.is_empty(),
        "the receipt keeps its references"
    );
    let entries: Vec<_> =
        f.h.admin
            .evidence_walk(0)
            .expect("the chain walks")
            .into_iter()
            .filter(|row| row.entry.kind == "action.reconciled")
            .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry.actor, "uid:1006");
    assert_eq!(
        entries[0]
            .entry
            .details
            .as_ref()
            .expect("the entry has details")
            .as_value()["evidence_ref"],
        serde_json::json!("ticket:42")
    );
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::OutcomeUnknown)
    );
    assert_eq!(receipt.status_query_ref, None);
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Consumed);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Succeeded);
    assert_eq!(f.h.receipt_of(&stored), Some(receipt));
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
    assert_eq!(f.task().state, TaskState::Running);
    assert!(f.h.open_quarantines(&task_id(4)).is_empty());
    assert_eq!(
        quarantine_cleared_by(&f.h).as_deref(),
        Some("reconciler:local:operator-6")
    );
}

#[tokio::test]
async fn a_recorded_reconciliation_can_close_the_attempt_as_failed() {
    let (f, attempt) = lost_answer(5, failing_status()).await;

    f.h.runtime
        .record_reconciliation(
            &reconciler(),
            &attempt.action_id,
            ActionOutcome::Failed,
            "ticket:43",
        )
        .await
        .expect("the reconciliation is recorded");

    assert_eq!(f.h.attempt(&attempt.action_id).state, ActionState::Failed);
    assert_eq!(f.task().state, TaskState::Running);
    assert!(f
        .h
        .admin
        .evidence_walk(0)
        .expect("the chain walks")
        .iter()
        .any(|row| row.entry.kind == "action.reconciled"
            && row.entry.actor == "uid:1006"
            && row
                .entry
                .details
                .as_ref()
                .is_some_and(
                    |details| details.as_value()["evidence_ref"] == serde_json::json!("ticket:43")
                )));
}

#[tokio::test]
async fn a_recorded_reconciliation_refuses_no_effect_and_a_bad_evidence_reference() {
    let (f, attempt) = lost_answer(6, failing_status()).await;
    let too_long = "e".repeat(257);
    let cases: [(ActionOutcome, &str); 3] = [
        (ActionOutcome::KnownNoEffect, "ticket:44"),
        (ActionOutcome::Succeeded, ""),
        (ActionOutcome::Succeeded, too_long.as_str()),
    ];
    for (outcome, evidence) in cases {
        let refused =
            f.h.runtime
                .record_reconciliation(&reconciler(), &attempt.action_id, outcome, evidence)
                .await
                .expect_err("the call is refused");
        assert_eq!(
            refused.reason_code,
            ReasonCode::InputAmbiguous,
            "{outcome:?}"
        );
    }
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
}

#[tokio::test]
async fn a_release_settles_the_cost_with_a_known_settlement_and_returns_the_task_to_running() {
    let (f, attempt) = lost_answer(7, failing_status()).await;

    let receipt =
        f.h.runtime
            .release_known_no_effect(&reconciler(), &attempt.action_id, zero_units())
            .await
            .expect("the attempt is released");

    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::OutcomeUnknown)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::KnownNoEffect
    );
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
}

#[tokio::test]
async fn a_release_that_misses_a_reserved_unit_is_refused_and_changes_nothing() {
    let (f, attempt) = lost_answer(8, failing_status()).await;
    let before = evidence_kinds(&f.h.admin);

    let refused =
        f.h.runtime
            .release_known_no_effect(
                &reconciler(),
                &attempt.action_id,
                Settlement::Known(units(&[("operations", 0)])),
            )
            .await;

    assert_eq!(
        refused
            .expect_err("a settlement must name every reserved unit")
            .reason_code,
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(evidence_kinds(&f.h.admin), before);
}

#[tokio::test]
async fn a_release_after_an_accepted_acknowledgement_is_refused_by_the_store() {
    let acknowledged =
        ScriptedAdapter::new(Ok(answer(AckState::Accepted, OutcomeState::Unknown, None)));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&acknowledged) as Arc<dyn ActionAdapter>),
        status: Some(Arc::new(FailingStatus::default()) as Arc<dyn TargetStatus>),
        ..Setup::default()
    };
    let f = world(9, setup, None, None).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt)
        .await
        .expect("the dispatch is recorded");
    let restarted = f.h.restart();
    restarted.recover().await.expect("recovery runs");
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );

    let refused = restarted
        .release_known_no_effect(&reconciler(), &attempt.action_id, zero_units())
        .await
        .expect_err("an accepted request is not known to have had no effect");

    assert_eq!(refused.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.h.open_quarantines(&task_id(9)).len(), 1);
}

#[tokio::test]
async fn a_cancel_request_ends_the_task_cancelled_once_the_outcome_is_known_and_dispatches_nothing()
{
    let (f, attempt) = lost_answer(10, Setup::default()).await;
    let sent = f.h.target.sent();
    f.h.runtime
        .cancel_task(&principal(ISSUER), &task_id(10))
        .await
        .expect("the cancel request is recorded");
    let waiting = f.task();
    assert_eq!(
        waiting.state,
        TaskState::ReconcileNeeded,
        "without a reconciliation the task stays"
    );
    assert!(waiting.cancel_requested_at.is_some());

    f.h.runtime
        .query_target(&reconciler(), &attempt.action_id)
        .await
        .expect("the query runs");

    let task = f.task();
    assert_eq!(task.state, TaskState::Cancelled);
    assert!(task.terminal_at.is_some());
    assert_eq!(task.active_action_id, None);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
    let lease = f.h.lease_of(&task);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(f.h.target.sent(), sent, "nothing is dispatched");
}

#[tokio::test]
async fn a_task_without_a_run_in_this_process_pauses_after_reconciliation() {
    let (f, attempt) = lost_answer(11, Setup::default()).await;
    // The lease is live, and no run of the new process serves the task.
    let restarted = f.h.restart();

    restarted
        .query_target(&reconciler(), &attempt.action_id)
        .await
        .expect("the query runs");

    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
}

#[tokio::test]
async fn a_task_whose_lease_is_draining_pauses_after_reconciliation_even_with_a_run() {
    let (f, attempt) = lost_answer(12, Setup::default()).await;
    let task = f.task();
    let reference = task.execution_lease_ref.clone().expect("a lease");
    f.h.admin
        .immediate(|tx| {
            let (mut lease, version) = tx
                .get_lease_versioned(&reference.id)?
                .expect("the lease is stored");
            lease.drain_state = DrainState::Requested;
            lease.drain_requested_at = Some(at(NOW));
            tx.update_lease(&lease, version)
        })
        .expect("the drain is requested");

    f.h.runtime
        .query_target(&reconciler(), &attempt.action_id)
        .await
        .expect("the query runs");

    assert_eq!(f.task().state, TaskState::PausedDependency);
}

#[tokio::test]
async fn only_a_reconciler_of_the_organization_may_call() {
    let (f, attempt) = lost_answer(13, failing_status()).await;
    f.h.write_role_map(&role_map_with_other_org_reconciler());
    let before = evidence_kinds(&f.h.admin);
    let cases = [
        (ISSUER, ReasonCode::AuthRoleDenied),
        (APPROVER, ReasonCode::AuthRoleDenied),
        (RUNTIME_ADMIN, ReasonCode::AuthRoleDenied),
        (UNMAPPED, ReasonCode::AuthPeerUnmapped),
        (OTHER_ORG_RECONCILER, ReasonCode::AuthRoleDenied),
    ];
    for (uid, code) in cases {
        let who = principal(uid);
        let queried = f.h.runtime.query_target(&who, &attempt.action_id).await;
        assert_eq!(
            queried.expect_err("refused").reason_code,
            code,
            "query {uid}"
        );
        let recorded =
            f.h.runtime
                .record_reconciliation(
                    &who,
                    &attempt.action_id,
                    ActionOutcome::Succeeded,
                    "ticket:45",
                )
                .await;
        assert_eq!(
            recorded.expect_err("refused").reason_code,
            code,
            "record {uid}"
        );
        let released =
            f.h.runtime
                .release_known_no_effect(&who, &attempt.action_id, zero_units())
                .await;
        assert_eq!(
            released.expect_err("refused").reason_code,
            code,
            "release {uid}"
        );
    }
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(evidence_kinds(&f.h.admin), before, "nothing is written");
    // The reconciler of the organization still works.
    f.h.runtime
        .release_known_no_effect(&reconciler(), &attempt.action_id, zero_units())
        .await
        .expect("the reconciler of the organization may release");
}

#[cfg(feature = "fault-injection")]
fn reconciliation_entries(h: &Harness) -> Vec<task_runtime_store::EvidenceRow> {
    h.admin
        .evidence_walk(0)
        .expect("the chain walks")
        .into_iter()
        .filter(|row| row.entry.kind == "action.reconciled")
        .collect()
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_recorded_reconciliation_that_stopped_after_its_receipt_is_finished_by_a_repeat() {
    let (f, attempt) = lost_answer(21, failing_status()).await;
    f.h.quarantine_task(&task_id(21));
    let who = reconciler();
    f.h.runtime
        .set_fault(Some(task_runtime_store::FaultPoint::AfterReceiptCommit));
    assert!(f
        .h
        .runtime
        .record_reconciliation(
            &who,
            &attempt.action_id,
            ActionOutcome::Succeeded,
            "ticket:47"
        )
        .await
        .is_err());
    f.h.runtime.set_fault(None);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
    assert!(reconciliation_entries(&f.h).is_empty());
    assert_eq!(f.h.open_quarantines(&task_id(21)).len(), 1);

    let receipt =
        f.h.runtime
            .record_reconciliation(
                &who,
                &attempt.action_id,
                ActionOutcome::Succeeded,
                "ticket:47",
            )
            .await
            .expect("the repeat finishes the call");

    assert_eq!(
        f.h.receipt_of(&f.h.attempt(&attempt.action_id)),
        Some(receipt)
    );
    let entries = reconciliation_entries(&f.h);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry.actor, "uid:1006");
    assert_eq!(
        entries[0]
            .entry
            .details
            .as_ref()
            .expect("details")
            .as_value()["evidence_ref"],
        serde_json::json!("ticket:47")
    );
    assert!(f.h.open_quarantines(&task_id(21)).is_empty());
    assert_eq!(
        quarantine_cleared_by(&f.h).as_deref(),
        Some("reconciler:local:operator-6")
    );
    let before = evidence_kinds(&f.h.admin);

    f.h.runtime
        .record_reconciliation(
            &who,
            &attempt.action_id,
            ActionOutcome::Succeeded,
            "ticket:47",
        )
        .await
        .expect("a third call returns the receipt");

    assert_eq!(
        evidence_kinds(&f.h.admin),
        before,
        "the third call writes nothing"
    );
    let other =
        f.h.runtime
            .record_reconciliation(&who, &attempt.action_id, ActionOutcome::Failed, "ticket:47")
            .await
            .expect_err("another outcome is refused");
    assert_eq!(other.reason_code, ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_run_at_an_older_epoch_does_not_make_the_authority_current() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(not_required);
    // The first runtime serves the task at epoch 1.
    let (_first_lane, _first_run) = started(&h, &lanes, 70).await;
    // A second runtime recovers and resumes the task at epoch 2, and its answer is lost.
    let second = h.restart();
    second.recover().await.expect("recovery runs");
    second
        .resume_task(&principal(ISSUER), &task_id(70))
        .await
        .expect("the task resumes");
    let _second_lane = lanes.take_lane();
    h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = second
        .propose_action(&task_id(70), 2, merge_action(42), "merge_change", "p-70")
        .await
        .expect("the action is proposed");
    second
        .dispatch(&task_id(70), &attempt.action_id)
        .await
        .expect("the dispatch records the unknown outcome");
    let waiting = h.task(&task_id(70)).expect("stored");
    assert_eq!(waiting.state, TaskState::ReconcileNeeded);
    assert_eq!(waiting.run_epoch, 2);

    // The first runtime still has its run registered, but that run is at epoch 1.
    h.runtime
        .query_target(&reconciler(), &attempt.action_id)
        .await
        .expect("the query runs");

    assert_eq!(
        h.task(&task_id(70)).expect("stored").state,
        TaskState::PausedDependency
    );
}

#[tokio::test]
async fn a_recorded_reconciliation_of_an_attempt_that_a_dispatch_closed_is_refused() {
    let f = plain(71).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the dispatch succeeds");
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
    let before = evidence_kinds(&f.h.admin);

    let refused =
        f.h.runtime
            .record_reconciliation(
                &reconciler(),
                &attempt.action_id,
                ActionOutcome::Succeeded,
                "ticket:48",
            )
            .await
            .expect_err("a dispatch closed this attempt");

    assert_eq!(refused.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(evidence_kinds(&f.h.admin), before, "nothing is written");
    assert!(f
        .h
        .admin
        .evidence_walk(0)
        .expect("the chain walks")
        .iter()
        .all(|row| row.entry.kind != "action.reconciled"));
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_repeat_that_finishes_a_cancelled_task_stops_its_lease_and_its_run() {
    let (mut f, attempt) = lost_answer(72, failing_status()).await;
    f.h.runtime
        .cancel_task(&principal(ISSUER), &task_id(72))
        .await
        .expect("the cancel request is recorded");
    let who = reconciler();
    f.h.runtime
        .set_fault(Some(task_runtime_store::FaultPoint::AfterReceiptCommit));
    assert!(f
        .h
        .runtime
        .record_reconciliation(
            &who,
            &attempt.action_id,
            ActionOutcome::Succeeded,
            "ticket:49"
        )
        .await
        .is_err());
    f.h.runtime.set_fault(None);
    let task = f.task();
    assert_eq!(task.state, TaskState::Cancelled);
    assert_eq!(f.h.lease_of(&task).drain_state, DrainState::None);
    assert!(!f._run.is_finished(), "the run still serves the task");

    f.h.runtime
        .record_reconciliation(
            &who,
            &attempt.action_id,
            ActionOutcome::Succeeded,
            "ticket:49",
        )
        .await
        .expect("the repeat finishes the call");

    let lease = f.h.lease_of(&f.task());
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), &mut f._run)
        .await
        .expect("the run ends")
        .expect("the run joins")
        .expect("the task is returned");
    assert_eq!(ended.state, TaskState::Cancelled);
}

#[tokio::test]
async fn a_status_resolved_attempt_is_not_repeated_by_a_manual_reconciliation() {
    let (f, attempt) = lost_answer(73, Setup::default()).await;
    let resolved =
        f.h.runtime
            .query_target(&reconciler(), &attempt.action_id)
            .await
            .expect("the query runs");
    let receipt = f.h.receipt_of(&resolved).expect("a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::OutcomeUnknown)
    );
    assert!(receipt.status_query_ref.is_some());
    let before = evidence_kinds(&f.h.admin);

    let refused =
        f.h.runtime
            .record_reconciliation(
                &reconciler(),
                &attempt.action_id,
                ActionOutcome::Succeeded,
                "ticket:50",
            )
            .await
            .expect_err("the status query closed this attempt");

    assert_eq!(refused.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(evidence_kinds(&f.h.admin), before);
    assert!(f
        .h
        .admin
        .evidence_walk(0)
        .expect("the chain walks")
        .iter()
        .all(|row| row.entry.kind != "action.reconciled"));
}
