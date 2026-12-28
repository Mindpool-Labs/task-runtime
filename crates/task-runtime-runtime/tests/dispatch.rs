//! Brokered dispatch: the authority checks, the marker, the send, and the receipt that records the
//! answer of the target.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::{ActionAdapter, DispatchError};
use task_runtime_core::canonical;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{
    AckState, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::TaskState;
use task_runtime_runtime::tasks::GrantRequest;

// ---------------------------------------------------------------------------------------------
// The happy path and the answers of the target.

#[tokio::test]
async fn an_accepted_merge_succeeds_and_settles_the_reserved_operation() {
    let f = plain(1).await;
    let attempt = f.approved().await;
    let before = evidence_kinds(&f.h.admin).len();

    let receipt = f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(receipt.acknowledgement_state, AckState::Accepted);
    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(receipt.provider_action_id.as_deref(), Some(HEAD));
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Consumed);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
    assert_eq!(
        usage_json(&receipt.usage_settlement),
        usage_json(&units(&[("operations", 1), ("tokens", 0)]))
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Partial
    );
    let stored_receipt =
        f.h.receipt_of(&f.h.attempt(&attempt.action_id))
            .expect("the receipt is stored");
    assert_eq!(
        canonical::bytes(&stored_receipt).expect("canonical bytes"),
        canonical::bytes(&receipt).expect("canonical bytes"),
        "the returned receipt is the stored one"
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Succeeded);
    assert_eq!(stored.attempt_id, attempt.attempt_id);
    assert!(stored.dispatch_started_at.is_some());
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.h.target.effects(), 1);
    assert_eq!(f.approval_state(&stored), ApprovalState::Consumed);
    f.h.dispatch_log().assert_sound();
    assert_latest_entries_match(&f.h.admin);
    assert_in_order(
        &f.kinds_since(before),
        &[
            "claim.inserted",
            "approval.consumed",
            "reservation.reserved",
            "action.intent-recorded",
            "action.dispatch-marked",
            "receipt.recorded",
            "action.succeeded",
            "reservation.settled",
            "task.updated",
        ],
    );
}

#[tokio::test]
async fn a_rule_without_approval_dispatches_with_no_approval_entry() {
    let f = world(2, Setup::default(), Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 2, 42).await;
    assert_eq!(attempt.state, ActionState::Ready);
    assert!(attempt.approval_ref.is_none());
    let before = evidence_kinds(&f.h.admin).len();

    let receipt = f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Released);
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Consumed);
    let kinds = f.kinds_since(before);
    assert!(
        kinds.iter().all(|(kind, _)| kind != "approval.consumed"),
        "{kinds:?}"
    );
    f.h.dispatch_log().assert_sound();
}

#[tokio::test]
async fn a_change_that_was_merged_before_succeeds() {
    let f = plain(3).await;
    f.h.target.set_script(Script::AlreadyMerged);
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(receipt.provider_action_id.as_deref(), Some(HEAD));
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
}

#[tokio::test]
async fn a_moved_head_fails_the_action_with_target_conflict() {
    let f = plain(4).await;
    f.h.target.set_script(Script::HeadMoved);
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.acknowledgement_state, AckState::Rejected);
    assert_eq!(receipt.outcome_state, OutcomeState::Failed);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::TargetConflict)
    );
    assert_eq!(receipt.provider_action_id, None);
    assert_eq!(f.h.attempt(&attempt.action_id).state, ActionState::Failed);
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
    assert_eq!(f.h.target.effects(), 0);
}

#[tokio::test]
async fn a_denied_request_fails_the_action_with_target_denied() {
    let f = plain(5).await;
    f.h.target.set_script(Script::Deny);
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.acknowledgement_state, AckState::Rejected);
    assert_eq!(receipt.outcome_state, OutcomeState::Failed);
    assert_eq!(receipt.outcome_reason_code, Some(ReasonCode::TargetDenied));
    assert_eq!(f.h.attempt(&attempt.action_id).state, ActionState::Failed);
    assert_eq!(f.task().active_action_id, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 1));
}

#[tokio::test]
async fn an_acknowledgement_without_an_outcome_keeps_the_action_open() {
    let adapter = ScriptedAdapter::new(Ok(answer(AckState::Accepted, OutcomeState::Unknown, None)));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(6, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.acknowledgement_state, AckState::Accepted);
    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Held
    );
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Acknowledged
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, Some(attempt.action_id.clone()));
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.held, held.reservation.values);
    assert_eq!(adapter.sends(), 1);
}

#[tokio::test]
async fn a_combination_the_adapter_contract_does_not_give_is_an_unknown_outcome() {
    let adapter = ScriptedAdapter::new(Ok(answer(
        AckState::Accepted,
        OutcomeState::KnownNoEffect,
        None,
    )));
    let setup = Setup {
        action_adapter: Some(adapter as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(7, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
}

#[tokio::test]
async fn an_adapter_that_sent_nothing_closes_the_attempt_known_no_effect_and_releases_the_cost() {
    let adapter = ScriptedAdapter::new(Err(DispatchError::NotSent(
        ReasonCode::DependencyUnavailable,
    )));
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(8, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(receipt.acknowledgement_state, AckState::Unknown);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
    assert_eq!(
        usage_json(&receipt.usage_settlement),
        usage_json(&units(&[("operations", 0), ("tokens", 0)]))
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(f.claim_held(&stored));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
}

#[tokio::test]
async fn a_lost_answer_marks_the_action_and_the_task_for_reconciliation() {
    for (n, script) in [(9, Script::LostResponseAfterAccept), (10, Script::Timeout)] {
        let f = plain(n).await;
        f.h.target.set_script(script);
        let attempt = f.approved().await;

        let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

        assert_eq!(receipt.outcome_state, OutcomeState::Unknown, "{script:?}");
        assert_eq!(receipt.acknowledgement_state, AckState::Unknown);
        assert_eq!(receipt.outcome_reason_code, None);
        let stored = f.h.attempt(&attempt.action_id);
        assert_eq!(stored.state, ActionState::ReconcileNeeded, "{script:?}");
        let task = f.task();
        assert_eq!(task.state, TaskState::ReconcileNeeded);
        assert_eq!(task.active_action_id, Some(attempt.action_id.clone()));
        assert!(f.claim_held(&stored));
        let held = f.reservation(&attempt).expect("the reservation is stored");
        assert_eq!(held.held, held.reservation.values);
        assert_eq!(f.ledger(&attempt, "operations"), (1, 0));
        assert_eq!(f.h.target.sent(), 1);
        f.h.dispatch_log().assert_sound();
    }
}

#[tokio::test]
async fn a_transport_failure_marks_the_action_for_reconciliation() {
    let adapter = ScriptedAdapter::new(Err(DispatchError::Transport));
    let setup = Setup {
        action_adapter: Some(adapter as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(11, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
}

#[tokio::test]
async fn a_withdrawal_after_the_marker_does_not_change_a_lost_answer() {
    let hook = Arc::new(Hook::default());
    let wrapped = Arc::clone(&hook);
    let setup = Setup {
        wrap_action: Some(Box::new(move |target| {
            Arc::new(HookedAdapter {
                inner: target,
                hook: wrapped,
            }) as Arc<dyn ActionAdapter>
        })),
        ..Setup::default()
    };
    let f = world(12, setup, None, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    hook.arm(1, f.h.withdrawer());
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    assert_eq!(f.h.target.effects(), 1);
    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.ledger(&attempt, "operations"), (1, 0));
}

// ---------------------------------------------------------------------------------------------
// The budget.

fn estimate(value: &mut Value) {
    value["rules"][0]["budget_mode"] = json!("estimate");
}

fn tokens_only(grant: &mut GrantRequest) {
    grant.budget_limits = units(&[("tokens", 1000)]);
}

#[tokio::test]
async fn a_hard_cap_over_a_grant_without_operations_never_records_an_intent() {
    let f = world(13, Setup::default(), None, Some(tokens_only)).await;
    let attempt = f.approved().await;
    let before = evidence_kinds(&f.h.admin).len();

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::UsageBoundUnenforceable,
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    assert!(f.reservation(&attempt).is_none());
    assert!(!f.claim_held(&attempt));
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::UsageBoundUnenforceable)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Released);
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    let kinds = f.kinds_since(before);
    assert!(
        kinds
            .iter()
            .all(|(kind, _)| kind != "action.intent-recorded" && kind != "claim.inserted"),
        "{kinds:?}"
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
}

#[tokio::test]
async fn an_estimate_rule_labels_its_reservation_provisional() {
    let f = world(14, Setup::default(), Some(estimate), None).await;
    let attempt = f.approved().await;

    f.dispatch(&attempt).await.expect("the dispatch succeeds");

    let stored = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(stored.reservation.label, "provisional");
}

#[tokio::test]
async fn a_hard_cap_rule_labels_its_reservation_maximum() {
    let f = plain(15).await;
    let attempt = f.approved().await;

    f.dispatch(&attempt).await.expect("the dispatch succeeds");

    let stored = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(stored.reservation.label, "maximum");
}

#[tokio::test]
async fn a_reported_usage_above_the_reservation_records_an_overage() {
    let usage = units(&[("operations", 3)]);
    let setup = Setup {
        wrap_action: Some(Box::new(move |target| {
            Arc::new(UsageAdapter {
                inner: target,
                usage,
            }) as Arc<dyn ActionAdapter>
        })),
        ..Setup::default()
    };
    let f = world(16, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Overage
    );
    assert_eq!(
        usage_json(&receipt.usage_settlement),
        usage_json(&units(&[("operations", 3), ("tokens", 0)]))
    );
    assert_eq!(f.ledger(&attempt, "operations"), (0, 3));
}

#[tokio::test]
async fn a_reported_usage_that_omits_a_reserved_unit_settles_that_unit_at_zero() {
    let usage = units(&[("operations", 1), ("words", 9)]);
    let setup = Setup {
        wrap_action: Some(Box::new(move |target| {
            Arc::new(UsageAdapter {
                inner: target,
                usage,
            }) as Arc<dyn ActionAdapter>
        })),
        ..Setup::default()
    };
    let f = world(17, setup, None, None).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(
        usage_json(&receipt.usage_settlement),
        usage_json(&units(&[("operations", 1), ("tokens", 0), ("words", 9)]))
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Overage
    );
}

// ---------------------------------------------------------------------------------------------
// Refusals before anything is sent.

#[tokio::test]
async fn a_withdrawal_before_the_dispatch_closes_the_attempt_and_sends_nothing() {
    let f = plain(20).await;
    let attempt = f.approved().await;
    f.h.withdraw_profile();
    let before = evidence_kinds(&f.h.admin).len();

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileWithdrawn);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::ProfileWithdrawn)
    );
    let closes: Vec<_> = f
        .kinds_since(before)
        .into_iter()
        .filter(|(kind, _)| kind == "action.known-no-effect")
        .collect();
    assert_eq!(
        closes,
        vec![(
            "action.known-no-effect".to_owned(),
            Some("PROFILE_WITHDRAWN".to_owned())
        )]
    );
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    assert_eq!(f.task().active_action_id, None);
}

#[tokio::test]
async fn a_withdrawal_committed_before_the_marker_denies_the_marker_and_sends_nothing() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(21, setup, None, None).await;
    let attempt = f.approved().await;
    // The first read of the lifecycle status is the preflight, and the second one is the final
    // check. The withdrawal commits after the final check read the stored acceptance.
    hook.arm(2, f.h.withdrawer());
    let before = evidence_kinds(&f.h.admin).len();

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileWithdrawn);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchCheckDenied)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
    let closes: Vec<_> = f
        .kinds_since(before)
        .into_iter()
        .filter(|(kind, _)| kind == "action.known-no-effect")
        .collect();
    assert_eq!(
        closes,
        vec![(
            "action.known-no-effect".to_owned(),
            Some("PROFILE_WITHDRAWN".to_owned())
        )]
    );
    assert!(f.claim_held(&stored));
    // The denial is definite, so the cost is released and the task no longer names the action.
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    f.h.dispatch_log().assert_sound();
}

#[tokio::test]
async fn an_expired_grant_closes_the_ready_attempt_with_grant_expired() {
    let f = plain(22).await;
    let attempt = f.approved().await;
    f.h.clock
        .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1);

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::GrantExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(receipt.outcome_reason_code, Some(ReasonCode::GrantExpired));
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_credential_that_is_not_available_closes_the_ready_attempt() {
    let f = plain(23).await;
    let attempt = f.approved().await;
    std::fs::remove_file(f.h.dir.path().join("secrets").join(CREDENTIAL))
        .expect("the credential file is removed");

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::DependencyUnavailable,
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(f.reservation(&attempt).is_none());
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn an_adapter_without_a_credential_reference_closes_the_ready_attempt() {
    let setup = Setup {
        without_action_credential_refs: true,
        ..Setup::default()
    };
    let f = world(24, setup, None, None).await;
    let attempt = f.approved().await;

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::DependencyUnavailable,
    );

    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::KnownNoEffect
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_changed_policy_closes_the_ready_attempt_and_sends_nothing() {
    let f = plain(25).await;
    let attempt = f.approved().await;
    f.h.write_policy(|value| {
        value["rules"][0]["targets"] = json!(["https://changes.example.com/group/project/43"]);
    });

    let refusal = f
        .dispatch(&attempt)
        .await
        .expect_err("the dispatch is refused");

    assert_eq!(refusal.reason_code, ReasonCode::PolicyChanged);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_grant_revoked_after_the_intent_closes_the_attempt_before_the_marker() {
    let hook = Arc::new(Hook::default());
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        revoke_flag: Some(Arc::clone(&flag)),
        ..Setup::default()
    };
    let f = world(40, setup, None, None).await;
    let attempt = f.approved().await;
    // The second read of the lifecycle status is the final check, after the intent committed.
    hook.arm(2, move || {
        flag.store(true, std::sync::atomic::Ordering::SeqCst)
    });

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::GrantRevoked);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(receipt.outcome_reason_code, Some(ReasonCode::GrantRevoked));
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    assert_eq!(f.task().active_action_id, None);
}

#[tokio::test]
async fn a_grant_that_expires_after_the_intent_closes_the_attempt_before_the_marker() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(41, setup, None, None).await;
    let attempt = f.approved().await;
    let clock = Arc::clone(&f.h.clock);
    hook.arm(2, move || {
        clock.set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1)
    });

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::GrantExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(receipt.outcome_reason_code, Some(ReasonCode::GrantExpired));
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

/// Moves the clock twenty minutes on: past the lifetime of an attempt and of an approval, and
/// inside the lifetime of the grant.
fn twenty_minutes_on(clock: &task_runtime_adapters::fakes::clock::TestClock) {
    clock.set(at("2026-10-31T12:20:00.000+00:00"), 1_200_000, 1);
}

#[tokio::test]
async fn an_approval_that_expired_before_the_dispatch_closes_the_ready_attempt() {
    let f = plain(50).await;
    let attempt = f.approved().await;
    twenty_minutes_on(&f.h.clock);

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::ApprovalExpired)
    );
    assert_eq!(f.approval_state(&stored), ApprovalState::Approved);
    assert!(!f.claim_held(&stored));
    assert!(f.reservation(&attempt).is_none());
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn an_attempt_past_its_lifetime_closes_the_ready_attempt() {
    let f = world(51, Setup::default(), Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 51, 42).await;
    twenty_minutes_on(&f.h.clock);

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(!f.claim_held(&stored));
    assert!(f.reservation(&attempt).is_none());
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn an_approval_that_expires_after_the_intent_closes_the_attempt_before_the_marker() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(52, setup, None, None).await;
    let attempt = f.approved().await;
    let clock = Arc::clone(&f.h.clock);
    hook.arm(2, move || twenty_minutes_on(&clock));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::ApprovalExpired)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(f.approval_state(&stored), ApprovalState::Consumed);
    assert!(f.claim_held(&stored));
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn an_attempt_that_outlives_its_lifetime_after_the_intent_closes_before_the_marker() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(53, setup, Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 53, 42).await;
    let clock = Arc::clone(&f.h.clock);
    hook.arm(2, move || twenty_minutes_on(&clock));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

// ---------------------------------------------------------------------------------------------
// An adapter that changed after the approval.

#[tokio::test]
async fn an_adapter_that_changed_after_the_approval_stops_the_dispatch_before_the_marker() {
    let shifts = [
        (60, Shift::Target),
        (61, Shift::Version),
        (62, Shift::Schema),
        (63, Shift::Parameters),
    ];
    for (n, shift) in shifts {
        let adapter = ShiftingAdapter::new();
        let setup = Setup {
            action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
            ..Setup::default()
        };
        let f = world(n, setup, None, None).await;
        let attempt = f.approved().await;
        adapter.shift(shift);

        expect_refusal(f.dispatch(&attempt).await, ReasonCode::InputAmbiguous);

        let stored = f.h.attempt(&attempt.action_id);
        assert_eq!(stored.state, ActionState::KnownNoEffect, "{shift:?}");
        assert_eq!(stored.dispatch_started_at, None, "{shift:?}");
        let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
        assert_eq!(
            receipt.outcome_reason_code,
            Some(ReasonCode::InputAmbiguous),
            "{shift:?}"
        );
        assert_eq!(adapter.sends(), 0, "{shift:?}");
        assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty(), "{shift:?}");
        assert_eq!(f.ledger(&attempt, "operations"), (0, 0), "{shift:?}");
        assert_eq!(f.task().active_action_id, None, "{shift:?}");
    }
}

#[tokio::test]
async fn an_adapter_that_changes_between_the_marker_and_the_send_sends_nothing() {
    let adapter = ShiftingAdapter::new();
    let setup = Setup {
        action_adapter: Some(Arc::clone(&adapter) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(64, setup, None, None).await;
    let attempt = f.approved().await;
    // The final check resolves once, and the send resolves a second time after the marker.
    let shifting = Arc::clone(&adapter);
    adapter
        .resolve_hook
        .arm(2, move || shifting.shift(Shift::Target));

    let receipt = f.dispatch(&attempt).await.expect("the close is recorded");

    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(stored.dispatch_started_at.is_some());
    assert_eq!(adapter.sends(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    assert_eq!(f.task().active_action_id, None);
}

// ---------------------------------------------------------------------------------------------
// An approval that expires while its attempt is still alive.

/// Moves the clock ten minutes on: past a three hundred second approval, inside the nine hundred
/// second lifetime of the attempt.
fn ten_minutes_on(clock: &task_runtime_adapters::fakes::clock::TestClock) {
    clock.set(at("2026-10-31T12:10:00.000+00:00"), 600_000, 1);
}

fn short_approval() -> Setup {
    Setup {
        approval_lifetime_seconds: Some(300),
        ..Setup::default()
    }
}

#[tokio::test]
async fn an_approval_that_expires_while_its_attempt_lives_closes_the_ready_attempt() {
    let f = world(90, short_approval(), None, None).await;
    let attempt = f.approved().await;
    ten_minutes_on(&f.h.clock);

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(f.approval_state(&stored), ApprovalState::Approved);
    assert!(!f.claim_held(&stored));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn an_approval_that_expires_while_its_attempt_lives_stops_the_dispatch_after_the_intent() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..short_approval()
    };
    let f = world(91, setup, None, None).await;
    let attempt = f.approved().await;
    let clock = Arc::clone(&f.h.clock);
    hook.arm(2, move || ten_minutes_on(&clock));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    assert_eq!(f.approval_state(&stored), ApprovalState::Consumed);
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

// ---------------------------------------------------------------------------------------------
// A binding that changes after the intent.

fn reuse_on_retry(value: &mut Value) {
    value["rules"][0]["retry_reuses_approval"] = json!(true);
}

#[tokio::test]
async fn a_policy_that_changes_after_the_intent_stops_the_dispatch_before_the_marker() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        policy_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = world(92, setup, None, None).await;
    let attempt = f.approved().await;
    // The policy is read twice before the intent, so the third read is the final check, which
    // rebuilds the binding.
    hook.arm(3, f.h.policy_writer(reuse_on_retry));

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::ApprovalDigestMismatch,
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    assert_eq!(f.ledger(&attempt, "operations"), (0, 0));
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

// ---------------------------------------------------------------------------------------------
// The trust source of the acceptance.

#[tokio::test]
async fn an_acceptance_with_no_trust_source_never_dispatches() {
    let setup = Setup {
        accept_without_trust: true,
        trust_text: Some(trust_text_with("reference-trust", 0)),
        ..Setup::default()
    };
    let f = world(70, setup, None, None).await;
    let attempt = f.approved().await;

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileUntrusted);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}

#[tokio::test]
async fn a_trust_source_that_differs_from_the_accepted_one_stops_the_dispatch() {
    let variants = [
        (71, trust_text_with("other-trust", 1)),
        (72, trust_text_with_other_bytes()),
    ];
    for (n, text) in variants {
        let setup = Setup {
            trust_text: Some(text),
            ..Setup::default()
        };
        let f = world(n, setup, None, None).await;
        let attempt = f.approved().await;

        expect_refusal(
            f.dispatch(&attempt).await,
            ReasonCode::ProfileTrustSourceChanged,
        );

        let stored = f.h.attempt(&attempt.action_id);
        assert_eq!(stored.state, ActionState::KnownNoEffect, "{n}");
        assert!(!f.claim_held(&stored), "{n}");
        assert_eq!(f.h.target.sent(), 0, "{n}");
        assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty(), "{n}");
    }
}

#[tokio::test]
async fn a_trust_source_that_changes_after_the_intent_stops_the_dispatch_before_the_marker() {
    let variants = [
        (73, trust_text_with("reference-trust", 2)),
        (74, trust_text_with("other-trust", 1)),
        (75, trust_text_with_other_bytes()),
    ];
    for (n, text) in variants {
        let hook = Arc::new(Hook::default());
        let setup = Setup {
            lifecycle_hook: Some(Arc::clone(&hook)),
            ..Setup::default()
        };
        let f = world(n, setup, None, None).await;
        let attempt = f.approved().await;
        hook.arm(2, f.h.trust_writer(text));

        expect_refusal(
            f.dispatch(&attempt).await,
            ReasonCode::ProfileTrustSourceChanged,
        );

        let stored = f.h.attempt(&attempt.action_id);
        assert_eq!(stored.state, ActionState::KnownNoEffect, "{n}");
        assert_eq!(stored.dispatch_started_at, None, "{n}");
        assert_eq!(f.ledger(&attempt, "operations"), (0, 0), "{n}");
        assert_eq!(f.h.target.sent(), 0, "{n}");
        assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty(), "{n}");
    }
}

// ---------------------------------------------------------------------------------------------
// A reservation that names no unit.

fn empty_budget(grant: &mut GrantRequest) {
    grant.budget_limits = units(&[]);
}

/// A fixture whose estimate rule reserves nothing, because the grant limits no unit.
async fn nothing_reserved(n: u32, setup: Setup) -> Fixture {
    world(n, setup, Some(estimate), Some(empty_budget)).await
}

#[tokio::test]
async fn a_refusal_after_the_intent_closes_a_reservation_with_no_unit_and_frees_the_task() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = nothing_reserved(80, setup).await;
    let attempt = f.approved().await;
    let clock = Arc::clone(&f.h.clock);
    hook.arm(2, move || twenty_minutes_on(&clock));

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ApprovalExpired);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let held = f.reservation(&attempt).expect("the reservation is stored");
    assert_eq!(held.reservation.values, units(&[]));
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn an_adapter_that_sent_nothing_closes_a_reservation_with_no_unit_known_no_effect() {
    let adapter = ScriptedAdapter::new(Err(DispatchError::NotSent(
        ReasonCode::DependencyUnavailable,
    )));
    let setup = Setup {
        action_adapter: Some(adapter as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = nothing_reserved(81, setup).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::KnownNoEffect
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
}

#[tokio::test]
async fn a_denied_marker_frees_the_task_when_the_reservation_names_no_unit() {
    let hook = Arc::new(Hook::default());
    let setup = Setup {
        lifecycle_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    };
    let f = nothing_reserved(82, setup).await;
    let attempt = f.approved().await;
    hook.arm(2, f.h.withdrawer());

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileWithdrawn);

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(stored.dispatch_started_at, None);
    let task = f.task();
    assert_eq!(task.state, TaskState::Running);
    assert_eq!(task.active_action_id, None);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_known_outcome_with_no_reserved_unit_records_the_operation_as_an_overage() {
    let f = nothing_reserved(83, Setup::default()).await;
    let attempt = f.approved().await;

    let receipt = f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Overage
    );
    assert_eq!(
        usage_json(&receipt.usage_settlement),
        usage_json(&units(&[("operations", 1)]))
    );
}

// ---------------------------------------------------------------------------------------------
// The order of the credential, and the calls that write nothing.

#[tokio::test]
async fn the_credential_is_resolved_once_after_the_marker_entry() {
    let f = plain(30).await;
    let attempt = f.approved().await;

    f.dispatch(&attempt).await.expect("the dispatch succeeds");

    assert_eq!(
        f.h.secrets.calls_for(CREDENTIAL),
        vec![ResolveCall {
            credential_ref: CREDENTIAL.to_owned(),
            markers: 1,
        }]
    );
}

#[tokio::test]
async fn a_credential_that_cannot_be_resolved_closes_the_marked_attempt_known_no_effect() {
    let f = plain(31).await;
    let attempt = f.approved().await;
    f.h.secrets.fail_resolves();

    let receipt = f.dispatch(&attempt).await.expect("the dispatch answers");

    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(stored.dispatch_started_at.is_some());
    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(f.h.secrets.calls_for(CREDENTIAL).len(), 1);
    assert_eq!(f.task().active_action_id, None);
}

#[tokio::test]
async fn a_second_dispatch_of_a_sent_action_is_refused_and_writes_nothing() {
    let f = plain(32).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the dispatch succeeds");
    let before = evidence_kinds(&f.h.admin).len();

    expect_refusal(f.dispatch(&attempt).await, ReasonCode::InputAmbiguous);

    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.kinds_since(before), Vec::new());
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Succeeded
    );
}

#[tokio::test]
async fn an_action_that_is_not_stored_is_refused() {
    let f = plain(33).await;
    let unknown = id("act_00000000000000000000000000000fff");

    let refusal =
        f.h.runtime
            .dispatch(&task_id(33), &unknown)
            .await
            .expect_err("the dispatch is refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn an_action_that_waits_for_approval_is_refused_and_not_closed() {
    let f = plain(34).await;
    let proposed =
        f.h.runtime
            .propose_action(&task_id(34), 1, merge_action(42), "merge_change", "p-34")
            .await
            .expect("the action is proposed");
    assert_eq!(proposed.state, ActionState::ApprovalPending);
    let before = evidence_kinds(&f.h.admin).len();

    expect_refusal(f.dispatch(&proposed).await, ReasonCode::StaleStateVersion);

    assert_eq!(
        f.h.attempt(&proposed.action_id).state,
        ActionState::ApprovalPending
    );
    assert_eq!(f.kinds_since(before), Vec::new());
}

#[tokio::test]
async fn missing_organization_votes_keep_the_exact_attempt_open() {
    use task_runtime_core::ed25519::{Signer, SigningKey};
    use task_runtime_core::{local_api::OrgVote, org_policy::*};
    use task_runtime_store::{OpenOptions, Store};
    const UNIT: &str = "ou_00000000000000000000000000000001";
    let f = world(
        42,
        Setup::default(),
        Some(not_required),
        Some(|g| g.org_unit_id = Some(UNIT.into())),
    )
    .await;
    let key = SigningKey::from_bytes(&[42; 32]);
    let config = OrgConfig {
        org_id: id(ORG),
        min_policy_revision: 1,
        trust_roots: vec![OrgTrustRoot {
            key_id: "local".into(),
            purpose: "org_policy".into(),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
        }],
    };
    let writer = Store::open(
        &f.h.dir.path().join("store.db"),
        OpenOptions {
            busy_timeout_ms: 2000,
            new_epoch: f.h.admin.database_epoch().unwrap(),
        },
    )
    .unwrap()
    .with_org_config(vec![config])
    .unwrap();
    let raw=json!({
    "org_id":ORG,"schema_version":"1.0","policy_revision":1,
    "effective_at_unix":1,"expires_at_unix":2000000000,
    "org_units":[{"org_unit_id":UNIT,"status":"active","parent_unit_id":null}],
    "role_bindings":[
      {"org_unit_id":UNIT,"person_subject":"local:operator-1","org_role":"unit_owner"},
      {"org_unit_id":UNIT,"person_subject":"local:operator-4","org_role":"risk_officer"}
    ],
    "budget_envelopes":[{"org_unit_id":UNIT,"period_id":"2026-10","unit":"operations","hard_cap":2}],
    "threshold_rules":[{"org_unit_id":UNIT,"threshold_id":"tr_00000000000000000000000000000001",
      "action_class":"merge","unit":"operations","min_amount":1,"required_approvals":1,
      "required_roles":["risk_officer"],"allow_ancestor_approval":false}]
 }).to_string();
    let (_, digest) = OrgPolicyBundle::parse(raw.as_bytes()).unwrap();
    let sig = OrgSignature {
        key_id: "local".into(),
        signature_hex: hex::encode(
            key.sign(format!("{DOMAIN}\n{digest}").as_bytes())
                .to_bytes(),
        ),
    };
    writer
        .immediate(|tx| tx.apply_org_policy(&id(ORG), raw.as_bytes(), &sig, at(NOW)))
        .unwrap();
    let a = ready_attempt(&f.h, 42, 42).await;
    assert_eq!(
        f.dispatch(&a).await.unwrap_err().reason_code,
        ReasonCode::OrgThresholdUnsatisfied
    );
    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(f.h.attempt(&a.action_id).state, ActionState::Ready);
    assert!(f.reservation(&a).is_none());
    let binding =
        f.h.runtime
            .rebuild_binding(&a.task_id, &a.action_id)
            .await
            .unwrap();
    f.h.runtime
        .org_approve(
            &principal(APPROVER),
            OrgVote {
                action_id: a.action_id.clone(),
                attempt_id: a.attempt_id.clone(),
                binding_core_digest: binding.core().digest().unwrap(),
            },
        )
        .await
        .unwrap();
    f.dispatch(&a).await.unwrap();
    assert_eq!(f.h.target.sent(), 1);
}

#[tokio::test]
async fn imported_authority_needs_a_live_coordinator_even_with_a_valid_approval() {
    let f = coordinated(3901, "offline").await;
    let attempt = f.approved().await;
    let error = f.dispatch(&attempt).await.unwrap_err();
    assert_eq!(error.reason_code, ReasonCode::DependencyUnavailable);
    assert_eq!(f.h.target.sent(), 0);
}
