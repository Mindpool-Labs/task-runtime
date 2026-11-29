//! The in-memory fakes that later crates use in their tests.

mod support;

use std::path::PathBuf;
use support::{
    at, id, instance, lease, merge_config, raw, secret, standard_raw, ATTEMPT, HEAD, OPERATION,
    OTHER_HEAD,
};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::target::{FakeTarget, Script};
use task_runtime_adapters::fakes::workspace::ScriptedWorkspace;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, InferenceAdapter, InferenceRequest, Message, MessageRole,
    ResolvedAction, Secret, TargetStatus, TrustedTime, WorkspaceAdapter, WorkspaceSpec,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};

fn target(script: Script) -> FakeTarget {
    FakeTarget::new(merge_config(), script).expect("fixture configuration is valid")
}

async fn status_of(
    target: &FakeTarget,
    action: &ResolvedAction,
    operation: &str,
) -> Result<OutcomeState, ReasonCode> {
    target
        .query(action, &id(operation), &id(ATTEMPT), &secret())
        .await
        .map(|status| status.outcome)
}

fn resolved_at(target: &FakeTarget, head: &str, change: u64) -> ResolvedAction {
    target
        .resolve(&raw("group/project", change, head, "merge"))
        .expect("resolves")
}

#[tokio::test]
async fn the_fake_target_scripts_produce_the_mapped_states() {
    let accept = target(Script::Accept);
    let resolved = accept.resolve(&standard_raw()).expect("resolves");
    let out = accept
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("accepted");
    assert_eq!(
        (out.acknowledgement, out.outcome, out.reason),
        (AckState::Accepted, OutcomeState::Succeeded, None)
    );
    let status = accept
        .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("a status");
    assert_eq!(status.outcome, OutcomeState::Succeeded);
    assert_eq!(status.provider_action_id.as_deref(), Some(HEAD));
    assert_eq!(accept.sent(), 1);

    let moved = target(Script::HeadMoved);
    let resolved = moved.resolve(&standard_raw()).expect("resolves");
    let out = moved
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("a conflict is a result");
    assert_eq!(
        (out.acknowledgement, out.outcome, out.reason),
        (
            AckState::Rejected,
            OutcomeState::Failed,
            Some(ReasonCode::TargetConflict)
        )
    );
    let status = moved
        .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("a status");
    assert_eq!(
        (status.outcome, status.reason),
        (OutcomeState::Failed, Some(ReasonCode::TargetConflict))
    );

    let already = target(Script::AlreadyMerged);
    let resolved = already.resolve(&standard_raw()).expect("resolves");
    let out = already
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("already merged is a success");
    assert_eq!(
        (out.acknowledgement, out.outcome, out.reason),
        (AckState::Accepted, OutcomeState::Succeeded, None)
    );
    assert_eq!(
        already
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::Succeeded)
    );

    let elsewhere = target(Script::AlreadyMergedAtAnotherHead);
    let resolved = elsewhere.resolve(&standard_raw()).expect("resolves");
    let out = elsewhere
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("a conflict is a result");
    assert_eq!(
        (out.acknowledgement, out.outcome, out.reason),
        (
            AckState::Rejected,
            OutcomeState::Failed,
            Some(ReasonCode::TargetConflict)
        )
    );
    assert_eq!(
        out.bounded_result.as_value(),
        &serde_json::json!({
            "merged": true,
            "reason": "already_merged",
            "head_revision": "abababababababababababababababababababab"
        })
    );
    assert_eq!(
        elsewhere
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::Failed)
    );

    let timeout = target(Script::Timeout);
    let resolved = timeout.resolve(&standard_raw()).expect("resolves");
    assert_eq!(
        timeout
            .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(DispatchError::Timeout)
    );
    assert_eq!(
        timeout
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::KnownNoEffect)
    );
    assert_eq!(timeout.sent(), 1);

    let deny = target(Script::Deny);
    let resolved = deny.resolve(&standard_raw()).expect("resolves");
    assert_eq!(
        deny.dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(br#"{"reason": "denied"}"#),
        })
    );
    assert_eq!(
        deny.query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::KnownNoEffect),
        "a refused request never became an operation"
    );
    assert_eq!(deny.sent(), 1);
}

#[tokio::test]
async fn a_lost_response_counts_one_send_and_reads_back_succeeded() {
    let target = target(Script::LostResponseAfterAccept);
    let resolved = target.resolve(&standard_raw()).expect("resolves");
    assert_eq!(
        target
            .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(DispatchError::Timeout)
    );
    assert_eq!(target.sent(), 1);
    assert_eq!(
        target
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::Succeeded)
    );
    assert_eq!(target.sent(), 1, "a status query is not a send");
}

#[tokio::test]
async fn a_status_is_read_per_operation_and_per_change() {
    let target = target(Script::Accept);
    let at_head = resolved_at(&target, HEAD, 42);
    target
        .dispatch(&at_head, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("accepted");
    let other_operation = "op_fedcba9876543210fedcba9876543210";
    let other_change = resolved_at(&target, HEAD, 43);
    assert_eq!(
        status_of(&target, &at_head, OPERATION).await,
        Ok(OutcomeState::Succeeded)
    );
    assert_eq!(
        status_of(&target, &at_head, other_operation).await,
        Ok(OutcomeState::KnownNoEffect),
        "an operation that was never recorded"
    );
    assert_eq!(
        status_of(&target, &other_change, OPERATION).await,
        Ok(OutcomeState::KnownNoEffect),
        "the same operation on another change"
    );
}

#[tokio::test]
async fn a_merge_at_one_head_is_not_reported_for_another() {
    let target = target(Script::Accept);
    let at_head = resolved_at(&target, HEAD, 42);
    target
        .dispatch(&at_head, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
        .expect("accepted");
    let at_other = resolved_at(&target, OTHER_HEAD, 42);
    assert_eq!(
        target
            .query(&at_other, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|status| status.outcome),
        Err(ReasonCode::DependencyUnavailable),
        "a merged answer for another head is not an answer for this one"
    );
}

#[tokio::test]
async fn a_late_dispatch_of_a_closed_attempt_is_refused() {
    let target = target(Script::Timeout);
    let resolved = resolved_at(&target, HEAD, 42);
    let first = id("att_00000000000000000000000000000001");
    assert_eq!(
        target
            .dispatch(&resolved, &id(OPERATION), &first, &secret())
            .await,
        Err(DispatchError::Timeout)
    );
    let status = target
        .query(&resolved, &id(OPERATION), &first, &secret())
        .await
        .expect("a status");
    assert_eq!(status.outcome, OutcomeState::KnownNoEffect);
    assert_eq!(
        status.response_digest,
        Digest::sha256(br#"{"operation": "unknown", "closed": true}"#),
        "the status names the attempt as closed"
    );

    target.set_script(Script::Accept);
    assert_eq!(
        target
            .dispatch(&resolved, &id(OPERATION), &first, &secret())
            .await,
        Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(br#"{"reason": "attempt_closed"}"#),
        }),
        "a request that arrives after its attempt closed is refused"
    );
    assert_eq!(target.sent(), 2, "the late arrival counts as a send");
}

#[tokio::test]
async fn the_next_attempt_of_the_same_operation_is_accepted() {
    let target = target(Script::Timeout);
    let resolved = resolved_at(&target, HEAD, 42);
    let first = id("att_00000000000000000000000000000001");
    let second = id("att_00000000000000000000000000000002");
    target
        .dispatch(&resolved, &id(OPERATION), &first, &secret())
        .await
        .ok();
    target
        .query(&resolved, &id(OPERATION), &first, &secret())
        .await
        .expect("the first attempt is closed");

    target.set_script(Script::Accept);
    let out = target
        .dispatch(&resolved, &id(OPERATION), &second, &secret())
        .await
        .expect("a new attempt of the same operation is accepted");
    assert_eq!(out.outcome, OutcomeState::Succeeded);
    assert_eq!(
        target
            .query(&resolved, &id(OPERATION), &second, &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::Succeeded)
    );
}

#[tokio::test]
async fn a_new_attempt_of_a_merged_operation_returns_the_first_answer_and_no_second_effect() {
    let target = target(Script::Accept);
    let resolved = resolved_at(&target, HEAD, 42);
    let attempt_a = id("att_00000000000000000000000000000001");
    let attempt_b = id("att_00000000000000000000000000000002");
    let first = target
        .dispatch(&resolved, &id(OPERATION), &attempt_a, &secret())
        .await;
    assert_eq!(target.effects(), 1);

    target.set_script(Script::Deny);
    let second = target
        .dispatch(&resolved, &id(OPERATION), &attempt_b, &secret())
        .await;
    assert_eq!(
        second, first,
        "the operation already took effect, so its first answer returns"
    );
    assert_eq!(
        target.effects(),
        1,
        "no second effect is counted for the operation"
    );
    assert_eq!(target.sent(), 2, "the new attempt is still a send");
    assert_eq!(
        target
            .query(&resolved, &id(OPERATION), &attempt_b, &secret())
            .await
            .map(|status| status.outcome),
        Ok(OutcomeState::Succeeded),
        "the new attempt reads back the operation's merge"
    );
}

#[tokio::test]
async fn a_later_attempt_with_another_head_is_refused_by_the_fake() {
    let target = target(Script::Accept);
    let first_head = resolved_at(&target, HEAD, 42);
    let other_head = resolved_at(&target, OTHER_HEAD, 42);
    let attempt_a = id("att_00000000000000000000000000000001");
    let attempt_b = id("att_00000000000000000000000000000002");
    target
        .dispatch(&first_head, &id(OPERATION), &attempt_a, &secret())
        .await
        .expect("the first attempt merges at its head");
    assert_eq!(
        target
            .dispatch(&other_head, &id(OPERATION), &attempt_b, &secret())
            .await,
        Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(br#"{"reason": "request_mismatch"}"#),
        }),
        "a later attempt that names another head is refused, not answered with the first merge"
    );
    assert_eq!(target.effects(), 1, "the refused attempt has no effect");
}

#[tokio::test]
async fn a_reused_attempt_id_with_another_head_is_refused_by_the_fake() {
    let target = target(Script::Accept);
    let first_head = resolved_at(&target, HEAD, 42);
    let other_head = resolved_at(&target, OTHER_HEAD, 42);
    let attempt = id("att_00000000000000000000000000000001");
    target
        .dispatch(&first_head, &id(OPERATION), &attempt, &secret())
        .await
        .expect("the first attempt merges at its head");
    assert_eq!(
        target
            .dispatch(&other_head, &id(OPERATION), &attempt, &secret())
            .await,
        Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(br#"{"reason": "request_mismatch"}"#),
        }),
        "a repeat of an attempt that names another head is refused, not replayed"
    );
    assert_eq!(target.effects(), 1, "the refused attempt has no effect");
}

#[tokio::test]
async fn a_repeat_of_an_operation_returns_its_first_answer() {
    let target = target(Script::Accept);
    let resolved = resolved_at(&target, HEAD, 42);
    let first = target
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;
    target.set_script(Script::Deny);
    let second = target
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;
    assert_eq!(first, second, "the first answer is returned again");
    assert_eq!(target.sent(), 2, "each call counts as a send");
}

#[tokio::test]
async fn set_script_changes_the_answer_of_the_next_call() {
    let target = target(Script::Deny);
    let resolved = resolved_at(&target, HEAD, 42);
    assert!(target
        .dispatch(
            &resolved,
            &id("op_00000000000000000000000000000001"),
            &id(ATTEMPT),
            &secret()
        )
        .await
        .is_err());
    target.set_script(Script::Accept);
    let out = target
        .dispatch(
            &resolved,
            &id("op_00000000000000000000000000000002"),
            &id(ATTEMPT),
            &secret(),
        )
        .await
        .expect("the new script accepts");
    assert_eq!(out.outcome, OutcomeState::Succeeded);
}

#[test]
fn the_test_clock_reports_uncertain_time_when_the_wall_clock_goes_back() {
    let clock = TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:05.000+00:00"), 11_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));

    clock.set(at("2026-10-12T12:00:12.000+00:00"), 12_000, 1);
    assert!(
        clock.now().is_ok(),
        "the refused reading is not the previous reading"
    );
}

#[test]
fn the_test_clock_refuses_a_backward_monotonic_clock_and_a_new_boot() {
    let clock = TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:20.000+00:00"), 9_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));

    clock.set(at("2026-10-12T12:00:30.000+00:00"), 30_000, 2);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
}

#[test]
fn the_test_clock_refuses_a_wall_clock_that_goes_back_within_the_bound() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:09.000+00:00"), 10_000, 1);
    assert_eq!(
        clock.now(),
        Err(ReasonCode::TrustedTimeUncertain),
        "a wall clock behind the previous reading is refused, even within the bound"
    );
}

#[test]
fn a_backward_monotonic_step_inside_the_skew_is_refused() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:10.500+00:00"), 9_900, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
}

#[test]
fn reanchor_clears_a_drift_refusal_and_not_a_boot_change() {
    let clock = TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:00.000+00:00"), 0, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:30.000+00:00"), 1_000, 1);
    assert_eq!(
        clock.now(),
        Err(ReasonCode::TrustedTimeUncertain),
        "drift is refused"
    );
    let fresh = clock
        .reanchor()
        .expect("a re-anchor on the same boot is taken");
    assert_eq!(fresh.instant, at("2026-10-12T12:00:30.000+00:00"));
    assert!(clock.now().is_ok(), "the new anchor reads clean");

    clock.set(at("2026-10-12T12:00:31.000+00:00"), 2_000, 2);
    assert_eq!(
        clock.now(),
        Err(ReasonCode::TrustedTimeUncertain),
        "a boot change is refused"
    );
    assert_eq!(
        clock.reanchor().err(),
        Some(ReasonCode::TrustedTimeUncertain),
        "a re-anchor does not clear a boot change"
    );
}

#[test]
fn reanchor_after_a_forward_jump_passes() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:40.000+00:00"), 11_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
    assert!(
        clock.reanchor().is_ok(),
        "a forward step is drift that a re-anchor may clear"
    );
    assert!(clock.now().is_ok());
}

#[test]
fn reanchor_after_a_backward_wall_step_is_refused_and_changes_nothing() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:09.000+00:00"), 10_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
    assert_eq!(
        clock.reanchor().err(),
        Some(ReasonCode::TrustedTimeUncertain),
        "time that rolled back is not cleared"
    );

    clock.set(at("2026-10-12T12:00:11.000+00:00"), 11_000, 1);
    assert!(
        clock.now().is_ok(),
        "the refused re-anchor left the old anchor and the high-water mark in place"
    );
}

#[test]
fn reanchor_after_a_backward_monotonic_step_is_refused_and_changes_nothing() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:10.500+00:00"), 9_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
    assert_eq!(
        clock.reanchor().err(),
        Some(ReasonCode::TrustedTimeUncertain),
        "a monotonic count that went down is not cleared"
    );

    clock.set(at("2026-10-12T12:00:11.000+00:00"), 11_000, 1);
    assert!(clock.now().is_ok());
}

#[test]
fn reanchor_after_a_long_gap_refuses_a_wall_clock_set_back_above_the_high_water_mark() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 0, 1);
    assert!(clock.now().is_ok());

    // No reading for 100 seconds of monotonic time. The wall clock was set back, but it stays
    // above the greatest accepted instant, so only the signed drift shows the step.
    clock.set(at("2026-10-12T12:00:10.500+00:00"), 100_000, 1);
    assert_eq!(
        clock.reanchor().err(),
        Some(ReasonCode::TrustedTimeUncertain),
        "the wall clock fell behind the elapsed monotonic time by more than the bound"
    );
    assert_eq!(
        clock.now(),
        Err(ReasonCode::TrustedTimeUncertain),
        "the refused re-anchor left the old anchor in place"
    );
}

#[test]
fn reanchor_is_callable_through_the_runtime_trait_object() {
    let clock: std::sync::Arc<dyn TrustedTime> =
        std::sync::Arc::new(TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000));
    assert!(clock.now().is_ok());
    assert!(
        clock.reanchor().is_ok(),
        "the runtime holds the clock as a trait object, so re-anchor is a trait method"
    );
}

#[test]
fn the_test_clock_refuses_a_forward_wall_jump() {
    let clock = TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    clock.set(at("2026-10-12T12:00:20.000+00:00"), 11_000, 1);
    assert_eq!(clock.now(), Err(ReasonCode::TrustedTimeUncertain));
}

#[test]
fn small_steps_cannot_add_up_past_the_skew_bound() {
    let clock = TestClock::new(at("2026-10-12T12:00:10.000+00:00"), 1_000);
    clock.set(at("2026-10-12T12:00:10.000+00:00"), 10_000, 1);
    assert!(clock.now().is_ok());

    // Each step advances the wall clock 100 ms less than the monotonic clock. That is under the
    // bound for one step, and the eleventh step is 1100 ms short of the anchor.
    for step in 1..=11_u64 {
        let wall_ms = 10_000 + step * 900;
        let text = format!(
            "2026-10-12T12:{:02}:{:02}.{:03}+00:00",
            wall_ms / 60_000,
            (wall_ms / 1_000) % 60,
            wall_ms % 1_000
        );
        clock.set(at(&text), 10_000 + step * 1_000, 1);
        let outcome = clock.now();
        if step < 11 {
            assert!(
                outcome.is_ok(),
                "step {step} is within the cumulative bound"
            );
        } else {
            assert_eq!(
                outcome,
                Err(ReasonCode::TrustedTimeUncertain),
                "step {step}"
            );
        }
    }
}

#[tokio::test]
async fn the_scripted_workspace_plays_and_records_lines() {
    let workspace = ScriptedWorkspace::new(instance(), vec![b"ready".to_vec(), b"done".to_vec()]);
    let spec = WorkspaceSpec {
        task_id: id("task_0123456789abcdef0123456789abcdef"),
        run_epoch: 1,
        lease: lease(),
        workspace_dir: PathBuf::from("workspace"),
        harness_command: vec!["harness".to_owned()],
    };
    let mut handle = workspace.start(spec).await.expect("the workspace starts");
    assert_eq!(handle.instance(), &instance());

    let channel = handle.channel();
    assert_eq!(channel.recv().await, Ok(Some(b"ready".to_vec())));
    channel.send(b"go").await.expect("a line is sent");
    assert_eq!(
        channel.send(b"two\nlines").await,
        Err(ReasonCode::InputAmbiguous)
    );
    assert_eq!(channel.recv().await, Ok(Some(b"done".to_vec())));
    assert_eq!(channel.recv().await, Ok(None));
    assert_eq!(workspace.sent_lines(), vec![b"go".to_vec()]);
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn the_fake_inference_returns_its_script() {
    let fake = FakeInference::new("inference/local-1", "scripted text", 3, 4, true);
    let req = InferenceRequest {
        endpoint_ref: "inference/local-1".to_owned(),
        model_ref: "model/local-1".to_owned(),
        messages: vec![Message {
            role: MessageRole::System,
            content: "answer concisely".to_owned(),
        }],
        max_units: 8,
        max_prompt_units: 4,
        context_digest: Digest::sha256(b"context"),
    };
    let result = fake
        .complete(&req, &secret())
        .await
        .expect("the fake answers");
    assert_eq!(result.text, "scripted text");
    assert_eq!((result.prompt_units, result.completion_units), (3, 4));
    assert!(result.truncated);
    assert_eq!(result.units_used(), 7);
    assert!(fake.capabilities().has(Capability::InferenceComplete));
}

#[tokio::test]
async fn a_fake_inference_refuses_what_the_real_adapter_refuses() {
    let fake = FakeInference::new("inference/local-1", "scripted text", 3, 4, true);
    let base = InferenceRequest {
        endpoint_ref: "inference/local-1".to_owned(),
        model_ref: "model/local-1".to_owned(),
        messages: vec![Message {
            role: MessageRole::User,
            content: "hello".to_owned(),
        }],
        max_units: 16,
        max_prompt_units: 4,
        context_digest: Digest::sha256(b"context"),
    };
    let mut other_endpoint = base.clone();
    other_endpoint.endpoint_ref = "inference/other".to_owned();
    let mut no_budget = base.clone();
    no_budget.max_prompt_units = 0;
    let mut no_message = base.clone();
    no_message.messages.clear();
    for req in [other_endpoint, no_budget, no_message] {
        assert_eq!(
            fake.complete(&req, &secret()).await.err(),
            Some(DispatchError::NotSent(ReasonCode::InputAmbiguous))
        );
    }
    assert!(fake.complete(&base, &secret()).await.is_ok());
}

#[tokio::test]
async fn a_fake_target_refuses_an_unusable_credential() {
    let target = target(Script::Accept);
    let resolved = resolved_at(&target, HEAD, 42);
    for token in [Vec::new(), b"has a space".to_vec()] {
        assert_eq!(
            target
                .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &Secret::new(token))
                .await,
            Err(DispatchError::NotSent(
                ReasonCode::TargetAuthorizationUnavailable
            ))
        );
    }
    assert_eq!(
        target.sent(),
        2,
        "the refused call still counts as a dispatch call"
    );
}
