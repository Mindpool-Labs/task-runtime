//! Retry: a second attempt of an action whose first attempt is known to have had no effect.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::ActionAdapter;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{ActionReceipt, OutcomeState};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::TaskState;
use task_runtime_runtime::actions::approval_id_for;

fn reuses(value: &mut Value) {
    value["rules"][0]["retry_reuses_approval"] = json!(true);
}

fn reusing_and_not_required(value: &mut Value) {
    not_required(value);
    reuses(value);
}

/// Issues version 2 of the grant of the test with the same content.
fn issue_grant_version_two(h: &Harness, n: u32) {
    let grant_id = id(&format!("grt_{:032x}", 0x100 + n));
    let current = h
        .admin
        .read(|tx| tx.current_grant(&grant_id))
        .expect("the grant reads")
        .expect("the grant is stored");
    let mut next = current.clone();
    next.grant_version = 2;
    next.grant_digest = next.digest().expect("the digest computes");
    h.admin
        .immediate(|tx| {
            tx.insert_grant(&next)?;
            let ledger = tx
                .get_ledger_versioned(&next.org_id, &next.grant_id)?
                .expect("the ledger is stored");
            tx.reissue_ledger(&next, ledger.row_version)?;
            Ok(())
        })
        .expect("the grant version is stored");
}

fn attempts(f: &Fixture, action: &Id) -> Vec<ActionIntent> {
    f.h.admin
        .read(|tx| tx.list_attempts(action))
        .expect("the attempts read")
}

async fn retry(f: &Fixture, attempt: &ActionIntent) -> Result<ActionReceipt, RuntimeError> {
    f.h.runtime
        .retry(&attempt.task_id, &attempt.action_id)
        .await
}

/// Approves the action and closes its first attempt as known to have had no effect after the
/// marker, because the credential could not be loaded. The credential loads again afterwards.
async fn closed_after_the_marker(f: &Fixture) -> ActionIntent {
    let attempt = f.approved().await;
    close_after_the_marker(f, &attempt).await;
    attempt
}

async fn close_after_the_marker(f: &Fixture, attempt: &ActionIntent) {
    f.h.secrets.fail_resolves();
    let receipt = f.dispatch(attempt).await.expect("the close is recorded");
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    f.h.secrets.allow_resolves();
}

fn claim_entries(f: &Fixture) -> usize {
    evidence_kinds(&f.h.admin)
        .iter()
        .filter(|(kind, _)| kind == "claim.inserted")
        .count()
}

#[tokio::test]
async fn a_retry_keeps_the_action_claim_and_operation_and_reuses_a_permitted_approval() {
    let f = world(1, Setup::default(), Some(reuses), None).await;
    let first = closed_after_the_marker(&f).await;
    assert_eq!(
        f.h.attempt(&first.action_id).state,
        ActionState::KnownNoEffect
    );

    let receipt = retry(&f, &first).await.expect("the retry dispatches");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    let second = &all[1];
    assert_ne!(second.attempt_id, first.attempt_id);
    assert_ne!(second.budget_reservation_id, first.budget_reservation_id);
    assert_eq!(second.action_id, first.action_id);
    assert_eq!(second.operation_id, first.operation_id);
    assert_eq!(second.claim_id, first.claim_id);
    assert_eq!(second.claim_scope, first.claim_scope);
    assert_eq!(second.approval_ref, first.approval_ref);
    assert_eq!(second.state, ActionState::Succeeded);
    assert_eq!(receipt.attempt_id, second.attempt_id);
    assert_eq!(f.approval_state(second), ApprovalState::Consumed);
    assert_eq!(claim_entries(&f), 1);
    let kinds = evidence_kinds(&f.h.admin);
    assert_eq!(
        kinds
            .iter()
            .filter(|(kind, _)| kind == "action.retry-proposed")
            .count(),
        1
    );
    assert_eq!(f.h.target.sent(), 1);
    let calls = f.h.secrets.calls_for(CREDENTIAL);
    assert_eq!(calls.len(), 2);
    assert!(calls[1].markers > calls[0].markers);
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
}

#[tokio::test]
async fn a_rule_that_does_not_reuse_the_approval_asks_for_a_new_one() {
    let f = plain(2).await;
    let first = closed_after_the_marker(&f).await;

    let refusal = retry(&f, &first)
        .await
        .expect_err("a new approval is needed");

    assert_eq!(refusal.reason_code, ReasonCode::ApprovalRequired);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    let second = all[1].clone();
    assert_eq!(second.state, ActionState::ApprovalPending);
    assert_eq!(second.approval_ref, None);
    assert_eq!(second.claim_id, first.claim_id);
    assert_eq!(second.operation_id, first.operation_id);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedApproval);
    assert_eq!(task.active_action_id, Some(first.action_id.clone()));
    assert_eq!(f.h.target.sent(), 0);

    let approval = approval_id_for(&second.attempt_id);
    let nonce =
        f.h.admin
            .read(|tx| tx.get_approval_request(&approval))
            .expect("the request reads")
            .expect("the request is stored")
            .nonce;
    f.h.runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-retry-2")
        .await
        .expect("the new approval is submitted");
    assert_eq!(f.h.attempt(&first.action_id).state, ActionState::Ready);

    let receipt =
        f.h.runtime
            .dispatch(&second.task_id, &second.action_id)
            .await
            .expect("the retry dispatches");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    let sent = f.h.attempt(&first.action_id);
    assert_eq!(sent.attempt_id, second.attempt_id);
    assert_eq!(f.approval_state(&sent), ApprovalState::Consumed);
    assert_eq!(claim_entries(&f), 1);
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn an_approval_that_expired_is_not_reused() {
    let f = world(3, Setup::default(), Some(reuses), None).await;
    let first = closed_after_the_marker(&f).await;
    f.h.clock
        .set(at("2026-10-31T12:20:00.000+00:00"), 1_200_000, 1);

    let refusal = retry(&f, &first)
        .await
        .expect_err("a new approval is needed");

    assert_eq!(refusal.reason_code, ReasonCode::ApprovalRequired);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].state, ActionState::ApprovalPending);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_binding_that_changed_is_not_reused() {
    let f = world(4, Setup::default(), Some(reuses), None).await;
    let first = closed_after_the_marker(&f).await;
    issue_grant_version_two(&f.h, 4);

    let refusal = retry(&f, &first)
        .await
        .expect_err("a new approval is needed");

    assert_eq!(refusal.reason_code, ReasonCode::ApprovalRequired);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].state, ActionState::ApprovalPending);
    assert_ne!(all[1].grant_ref, first.grant_ref);
}

#[tokio::test]
async fn an_approval_that_no_intent_consumed_is_not_reused() {
    let f = world(5, Setup::default(), Some(reuses), None).await;
    let first = f.approved().await;
    let file = f.h.dir.path().join("secrets");
    std::fs::remove_file(file.join(CREDENTIAL)).expect("the credential file is removed");
    expect_refusal(f.dispatch(&first).await, ReasonCode::DependencyUnavailable);
    write_secret(&file, CREDENTIAL, "test-credential-value");
    assert_eq!(f.approval_state(&first), ApprovalState::Approved);

    let refusal = retry(&f, &first)
        .await
        .expect_err("a new approval is needed");

    assert_eq!(refusal.reason_code, ReasonCode::ApprovalRequired);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].state, ActionState::ApprovalPending);
    assert_eq!(all[1].approval_ref, None);
}

#[tokio::test]
async fn a_rule_that_needs_no_approval_retries_and_sends() {
    let f = world(6, Setup::default(), Some(reusing_and_not_required), None).await;
    let first = ready_attempt(&f.h, 6, 42).await;
    close_after_the_marker(&f, &first).await;

    let receipt = retry(&f, &first).await.expect("the retry dispatches");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    let all = attempts(&f, &first.action_id);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].approval_ref, None);
    assert_eq!(all[1].claim_id, first.claim_id);
    assert_eq!(claim_entries(&f), 1);
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn a_retry_runs_the_authority_checks_again() {
    // An expired grant.
    let f = plain(7).await;
    let first = closed_after_the_marker(&f).await;
    f.h.clock
        .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1);
    let refusal = retry(&f, &first).await.expect_err("the grant expired");
    assert_eq!(refusal.reason_code, ReasonCode::GrantExpired);
    assert_eq!(attempts(&f, &first.action_id).len(), 1);

    // A withdrawn profile.
    let f = plain(8).await;
    let first = closed_after_the_marker(&f).await;
    f.h.withdraw_profile();
    let refusal = retry(&f, &first)
        .await
        .expect_err("the profile is withdrawn");
    assert_eq!(refusal.reason_code, ReasonCode::ProfileWithdrawn);
    assert_eq!(attempts(&f, &first.action_id).len(), 1);
}

#[tokio::test]
async fn an_action_that_resolves_differently_is_a_new_action_not_a_retry() {
    let adapter = ShiftingAdapter::new();
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(9, setup, None, None).await;
    let first = closed_after_the_marker(&f).await;
    adapter.shift(Shift::Schema);

    let refusal = retry(&f, &first).await.expect_err("the action changed");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(attempts(&f, &first.action_id).len(), 1);
}

#[tokio::test]
async fn a_failed_action_cannot_retry() {
    let f = plain(10).await;
    f.h.target.set_script(Script::Deny);
    let first = f.approved().await;
    let receipt = f.dispatch(&first).await.expect("the target answers");
    assert_eq!(receipt.outcome_state, OutcomeState::Failed);

    let refusal = retry(&f, &first)
        .await
        .expect_err("a failed action does not retry");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(attempts(&f, &first.action_id).len(), 1);
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn an_action_in_reconciliation_is_refused_by_every_retry() {
    let f = world(11, Setup::default(), Some(reuses), None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let first = f.approved().await;
    f.dispatch(&first).await.expect("the target answers");
    assert_eq!(
        f.h.attempt(&first.action_id).state,
        ActionState::ReconcileNeeded
    );

    for _ in 0..2 {
        let refusal = retry(&f, &first)
            .await
            .expect_err("reconciliation comes first");
        assert_eq!(refusal.reason_code, ReasonCode::ReconciliationRequired);
    }

    assert_eq!(attempts(&f, &first.action_id).len(), 1);
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn an_attempt_that_is_not_closed_cannot_retry() {
    let f = plain(12).await;
    let ready = f.approved().await;
    let before = evidence_kinds(&f.h.admin).len();

    let refusal = retry(&f, &ready).await.expect_err("the attempt is open");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(f.kinds_since(before), Vec::new());
}

#[tokio::test]
async fn an_adapter_that_changes_only_the_parameters_makes_a_new_action_not_a_retry() {
    let adapter = ShiftingAdapter::new();
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(13, setup, None, None).await;
    let first = closed_after_the_marker(&f).await;
    adapter.shift(Shift::Parameters);

    let refusal = retry(&f, &first).await.expect_err("the parameters changed");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(
        refusal.message,
        "the action resolves differently now, so it is a new action"
    );
    assert_eq!(attempts(&f, &first.action_id).len(), 1);
}
