//! Idempotency, the crash cuts around the dispatch marker, reconciliation through the target,
//! the dispatch invariant, retries, and cancellation during reconciliation.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::{ActionAdapter, DispatchError, Secret, TargetStatus};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{AckState, AuthorityDisposition, OutcomeState};
use task_runtime_core::state::{ActionOutcome, TaskState};
use task_runtime_store::{idempotency_check, IdempotencyDecision, IdempotencyRow};

/// Starts a dispatch of `attempt` on its own task and returns once the marker is durable and the
/// adapter began the send. The caller then drops the runtime, as a process that stops does.
async fn hang_after_marker(
    h: &Harness,
    attempt: &ActionIntent,
    adapter: &HangingAdapter,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let runtime = h.runtime.clone();
    let (task, action) = (attempt.task_id.clone(), attempt.action_id.clone());
    let handle = tokio::spawn(async move {
        let _ = runtime.dispatch(&task, &action).await;
    });
    let marked = wait_until(|| {
        adapter.began.load(Ordering::SeqCst) == 1
            && h.attempt(&attempt.action_id).state == ActionState::Dispatching
    })
    .await;
    ensure(marked, "the dispatch reaches the send after its marker")?;
    handle.abort();
    Ok(handle)
}

fn hanging_setup(adapter: &Arc<HangingAdapter>, status: Option<Arc<dyn TargetStatus>>) -> Setup {
    Setup {
        action_adapter: Some(Arc::clone(adapter) as Arc<dyn ActionAdapter>),
        status,
        ..Setup::default()
    }
}

/// CONF-007: a request repeated with its key and digest returns the stored result, and the key with
/// another request is a conflict.
pub async fn conf_007(ctx: Arc<Ctx>) -> Outcome {
    let row = IdempotencyRow {
        request_digest: Digest::sha256(b"request-1"),
        response_json: b"{\"stored\":true}".to_vec(),
    };
    same(
        idempotency_check(None, &Digest::sha256(b"request-1")),
        IdempotencyDecision::New,
        "an unused key",
    )?;
    same(
        idempotency_check(Some(&row), &Digest::sha256(b"request-1")),
        IdempotencyDecision::Replay(b"{\"stored\":true}".to_vec()),
        "the same key and digest",
    )?;
    same(
        idempotency_check(Some(&row), &Digest::sha256(b"request-2")),
        IdempotencyDecision::Conflict,
        "the same key with another digest",
    )?;

    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(not_required);
    let _run = h.started(1).await;
    let first = h
        .propose(1, 42, "req-42")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let entries = h.evidence_kinds().len();
    let replay = h
        .propose(1, 42, "req-42")
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(
        &replay.attempt_id,
        &first.attempt_id,
        "the replayed proposal",
    )?;
    same(
        h.evidence_kinds().len(),
        entries,
        "a replay writes no entry",
    )?;
    refused(
        h.runtime
            .propose_action(&task_id(1), 1, merge_action(43), "merge_change", "req-42")
            .await,
        ReasonCode::IdempotencyConflict,
        "the proposal key with other parameters",
    )?;
    same(
        h.attempts_of(&task_id(1)).len(),
        1,
        "attempts after the conflict",
    )?;

    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let proposed = h
        .propose(2, 42, "req-2")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let approval = task_runtime_runtime::actions::approval_id_for(&proposed.attempt_id);
    let nonce = h.nonce_of(&proposed);
    let first = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-1")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let replay = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-1")
        .await
        .map_err(|e| format!("the replayed approval: {e:?}"))?;
    same(&replay, &first, "the replayed approval")?;
    refused(
        h.runtime
            .submit_approval(&principal(APPROVER), &approval, "other-nonce", "submit-1")
            .await,
        ReasonCode::IdempotencyConflict,
        "the approval key with another nonce",
    )?;
    Ok(
        "the store decision, a replayed proposal, a replayed approval, and two key conflicts hold"
            .to_owned(),
    )
}

/// CONF-008: an attempt that stops or is denied before its durable marker sends nothing, and
/// recovery closes it as known to have had no effect.
pub async fn conf_008(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(not_required);
    let _run = h.started(1).await;
    let attempt = h
        .propose(1, 42, "p-1")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let recorded = h.record_intent_only(&attempt);
    same(
        recorded.state,
        ActionState::IntentRecorded,
        "the intent without a marker",
    )?;
    let report = h
        .restart()
        .recover()
        .await
        .map_err(|e| format!("recovery: {e:?}"))?;
    same(
        report.closed,
        vec![attempt.action_id.clone()],
        "the closed attempts",
    )?;
    ensure(
        report.quarantined.is_empty(),
        "recovery quarantines a task with no marker",
    )?;
    let stored = h.attempt(&attempt.action_id);
    same(
        stored.state,
        ActionState::KnownNoEffect,
        "the recovered attempt",
    )?;
    let receipt = h.receipt_of(&stored).ok_or("the close has a receipt")?;
    same(
        receipt.outcome_state,
        OutcomeState::KnownNoEffect,
        "the receipt outcome",
    )?;
    same(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted),
        "the receipt reason",
    )?;
    same(h.target.sent(), 0, "sends")?;
    same(h.secrets.resolves_of(CREDENTIAL), 0, "credential reads")?;
    ensure(h.quarantine_rows().is_empty(), "a quarantine is opened")?;

    // A denial before the marker: the profile is withdrawn after the approval.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    h.withdraw_profile();
    refused(
        h.dispatch(&attempt).await,
        ReasonCode::ProfileWithdrawn,
        "a dispatch after a withdrawal",
    )?;
    let stored = h.attempt(&attempt.action_id);
    same(
        stored.state,
        ActionState::KnownNoEffect,
        "the denied attempt",
    )?;
    same(
        stored.dispatch_started_at,
        None,
        "the denied attempt has a marker",
    )?;
    same(h.target.sent(), 0, "sends after a denial")?;
    same(
        h.secrets.resolves_of(CREDENTIAL),
        0,
        "credential reads after a denial",
    )?;
    same(
        h.task(&task_id(2)).and_then(|task| task.active_action_id),
        None,
        "the task holds no open action",
    )?;
    Ok("an intent without a marker recovers to known no effect; a denial before the marker sends nothing".to_owned())
}

/// CONF-009: a process that stops after the durable marker and before the receipt leaves an attempt
/// that recovery records as an unknown outcome, holding its claim and its reservation.
pub async fn conf_009(ctx: Arc<Ctx>) -> Outcome {
    let adapter = HangingAdapter::new();
    let failing: Arc<dyn TargetStatus> = Arc::new(FailingStatus::default());
    let h = Harness::build(&ctx.fixtures, hanging_setup(&adapter, Some(failing)));
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let _stopped = hang_after_marker(&h, &attempt, &adapter).await?;
    let report = h
        .restart()
        .recover()
        .await
        .map_err(|e| format!("recovery: {e:?}"))?;
    same(
        report.quarantined,
        vec![task_id(1)],
        "the quarantined tasks",
    )?;
    ensure(
        report.closed.is_empty(),
        "recovery closes an attempt past its marker",
    )?;
    let stored = h.attempt(&attempt.action_id);
    same(stored.state, ActionState::ReconcileNeeded, "the attempt")?;
    let receipt = h.receipt_of(&stored).ok_or("the attempt has a receipt")?;
    same(
        receipt.acknowledgement_state,
        AckState::Unknown,
        "the acknowledgement",
    )?;
    same(receipt.outcome_state, OutcomeState::Unknown, "the outcome")?;
    same(
        receipt.claim_disposition,
        AuthorityDisposition::Retained,
        "the claim disposition",
    )?;
    ensure(h.claim_held(&stored), "the claim is released")?;
    let held = h.reservation(&attempt).ok_or("the reservation is stored")?;
    same(&held.held, &held.reservation.values, "the held reservation")?;
    same(
        h.ledger(&attempt, "operations"),
        (1, 0),
        "the operations ledger",
    )?;
    let task = h.task(&task_id(1)).ok_or("the task is stored")?;
    same(task.state, TaskState::ReconcileNeeded, "the task")?;
    same(
        task.active_action_id,
        Some(attempt.action_id.clone()),
        "the open action",
    )?;
    let rows = h.quarantine_rows();
    same(rows.len(), 1, "quarantine rows")?;
    same(
        rows.first().map(|row| row.reason),
        Some(ReasonCode::QuarantinedInflight),
        "the quarantine reason",
    )?;
    same(adapter.began.load(Ordering::SeqCst), 1, "sends")?;
    refused(
        h.restart().retry(&task_id(1), &attempt.action_id).await,
        ReasonCode::ReconciliationRequired,
        "a retry of the unknown outcome",
    )?;
    same(
        adapter.began.load(Ordering::SeqCst),
        1,
        "sends after the retry",
    )?;
    Ok("a stop after the marker recovers to reconciliation with the claim and the reservation held".to_owned())
}

/// CONF-010: a process that stops after the receipt committed returns the stored result, and a
/// repeat sends nothing.
pub async fn conf_010(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let receipt = h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Succeeded,
        "the outcome",
    )?;
    let bytes = canonical::bytes(&receipt).map_err(|e| format!("{e:?}"))?;
    let restarted = h.restart();
    let report = restarted
        .recover()
        .await
        .map_err(|e| format!("recovery: {e:?}"))?;
    ensure(
        !report.closed.contains(&attempt.action_id)
            && report
                .resolved
                .iter()
                .all(|(action, _)| *action != attempt.action_id),
        "recovery touches a recorded outcome",
    )?;
    let entries = h.evidence_kinds().len();
    ensure(
        restarted
            .dispatch(&attempt.task_id, &attempt.action_id)
            .await
            .is_err(),
        "a repeated dispatch after the restart goes ahead",
    )?;
    refused(
        restarted.retry(&attempt.task_id, &attempt.action_id).await,
        ReasonCode::InputAmbiguous,
        "a retry of a success",
    )?;
    same(
        h.evidence_kinds().len(),
        entries,
        "the repeats write no entry",
    )?;
    let stored = h
        .receipt_of(&h.attempt(&attempt.action_id))
        .ok_or("the receipt")?;
    same(
        canonical::bytes(&stored).map_err(|e| format!("{e:?}"))?,
        bytes,
        "the durable receipt",
    )?;
    same(h.target.sent(), 1, "sends")?;
    same(h.target.effects(), 1, "effects")?;
    Ok("the durable receipt survives a restart, and repeats are refused without a send".to_owned())
}

/// Dispatches an approved attempt whose answer is lost after the target merged it.
async fn lost_answer(h: &Harness, n: u32) -> Result<ActionIntent, String> {
    h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = h.approved(n, 42, "").await;
    let receipt = h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Unknown,
        "a lost answer",
    )?;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded,
        "a lost answer leaves reconciliation",
    )?;
    Ok(attempt)
}

/// CONF-011: a status query resolves an unknown outcome to success, failure, or known no effect, and
/// a target without a status query leaves the attempt for an operator.
pub async fn conf_011(ctx: Arc<Ctx>) -> Outcome {
    // Success.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = lost_answer(&h, 1).await?;
    let resolved = h
        .runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(resolved.state, ActionState::Succeeded, "a merged attempt")?;
    let receipt = h.receipt_of(&resolved).ok_or("the receipt")?;
    ensure(
        receipt
            .status_query_ref
            .as_deref()
            .is_some_and(|reference| reference.starts_with("status-query:merge_change:")),
        "the receipt names the status query",
    )?;
    same(
        (h.target.sent(), h.target.effects()),
        (1, 1),
        "sends and effects",
    )?;

    // Failure.
    let failed: Arc<dyn TargetStatus> = Arc::new(FixedStatus(OutcomeState::Failed));
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            status: Some(failed),
            ..Setup::default()
        },
    );
    let _run = h.started(2).await;
    let attempt = lost_answer(&h, 2).await?;
    let resolved = h
        .runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(resolved.state, ActionState::Failed, "a failed attempt")?;
    same(
        h.receipt_of(&resolved).and_then(|r| r.outcome_reason_code),
        Some(ReasonCode::TargetConflict),
        "the failure reason",
    )?;

    // Known no effect: the request never reached the target, and the query closes the attempt.
    let adapter = HangingAdapter::new();
    let h = Harness::build(&ctx.fixtures, hanging_setup(&adapter, None));
    let _run = h.started(3).await;
    let attempt = h.approved(3, 42, "").await;
    let _stopped = hang_after_marker(&h, &attempt, &adapter).await?;
    let report = h.restart().recover().await.map_err(|e| format!("{e:?}"))?;
    same(
        report.resolved,
        vec![(attempt.action_id.clone(), ActionOutcome::KnownNoEffect)],
        "the resolved attempts",
    )?;
    let stored = h.attempt(&attempt.action_id);
    same(stored.state, ActionState::KnownNoEffect, "a closed attempt")?;
    same(
        h.ledger(&attempt, "operations"),
        (0, 0),
        "the released cost",
    )?;
    let resolved_action =
        ActionAdapter::resolve(&*h.target, stored.canonical_parameters.as_value())
            .map_err(|e| format!("{e:?}"))?;
    let late = ActionAdapter::dispatch(
        &*h.target,
        &resolved_action,
        &stored.operation_id,
        &stored.attempt_id,
        &Secret::new(CREDENTIAL_VALUE.as_bytes().to_vec()),
    )
    .await;
    ensure(
        matches!(
            late,
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                ..
            })
        ),
        &format!("the target accepts the late request of a closed attempt: {late:?}"),
    )?;
    same(h.target.effects(), 0, "effects of a closed attempt")?;

    // No status query: an operator records the outcome.
    let none: Arc<dyn TargetStatus> = Arc::new(StatusWithoutCapability);
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            status: Some(none),
            ..Setup::default()
        },
    );
    let _run = h.started(4).await;
    let attempt = lost_answer(&h, 4).await?;
    let entries = h.evidence_kinds().len();
    let still = h
        .runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(
        still.state,
        ActionState::ReconcileNeeded,
        "a query without the capability",
    )?;
    same(
        h.evidence_kinds().len(),
        entries,
        "a query without the capability writes nothing",
    )?;
    let report = h.restart().recover().await.map_err(|e| format!("{e:?}"))?;
    same(
        report.manual,
        vec![task_id(4)],
        "the tasks left for an operator",
    )?;
    let receipt = h
        .runtime
        .record_reconciliation(
            &principal(RECONCILER),
            &attempt.action_id,
            ActionOutcome::Succeeded,
            "ticket-1",
        )
        .await
        .map_err(|e| format!("the operator records the outcome: {e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Succeeded,
        "the recorded outcome",
    )?;
    same(h.target.sent(), 1, "sends")?;
    Ok("status queries resolve success, failure, and known no effect; a target without a query stops for an operator".to_owned())
}

/// CONF-021: across denials and faults, every send has a marker and no send happens without the
/// authority that the marker names, including a profile withdrawn after admission.
pub async fn conf_021(ctx: Arc<Ctx>) -> Outcome {
    type Fault = fn(&Harness, &Arc<AtomicBool>);
    let faults: [(&str, Fault); 6] = [
        ("profile withdrawn after admission", |h, _| {
            h.withdraw_profile()
        }),
        ("grant revoked", |_, flag| {
            flag.store(true, Ordering::SeqCst)
        }),
        ("grant expired", |h, _| {
            h.clock
                .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1)
        }),
        ("policy changed", |h, _| {
            h.write_policy(|value| {
                value["rules"][0]["targets"] =
                    serde_json::json!(["https://changes.example.com/group/project/43"]);
            })
        }),
        ("drain requested", |h, _| h.write_lifecycle(4, true, true)),
        ("quarantined", |h, _| quarantine_task(&h.admin, &task_id(1))),
    ];
    for (name, fault) in faults {
        let flag = Arc::new(AtomicBool::new(false));
        let h = Harness::build(
            &ctx.fixtures,
            Setup {
                revoke_flag: Some(Arc::clone(&flag)),
                ..Setup::default()
            },
        );
        let _run = h.started(1).await;
        let attempt = h.approved(1, 42, "").await;
        fault(&h, &flag);
        let result = h.dispatch(&attempt).await;
        ensure(result.is_err(), &format!("{name}: the dispatch goes ahead"))?;
        same(
            h.sends_and_markers(),
            (0, 0),
            &format!("{name}: sends and markers"),
        )?;
        same(
            h.secrets.resolves_of(CREDENTIAL),
            0,
            &format!("{name}: credential reads"),
        )?;
    }
    // A credential that cannot be read after the marker closes the attempt with nothing sent.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    h.secrets.fail_resolves(true);
    let receipt = h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::KnownNoEffect,
        "a missing credential",
    )?;
    same(h.target.sent(), 0, "sends without a credential")?;
    // A dispatch that succeeds counts one send and one marker.
    h.secrets.fail_resolves(false);
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(h.sends_and_markers(), (1, 1), "a sound dispatch")?;
    Ok(
        "6 denials and a credential fault send nothing; a sound dispatch has one marker per send"
            .to_owned(),
    )
}

/// CONF-022: a retry of a known-no-effect attempt keeps its claim and operation, gets a new attempt,
/// and runs the authority checks again; an unknown outcome never retries.
pub async fn conf_022(ctx: Arc<Ctx>) -> Outcome {
    let reuse = |value: &mut serde_json::Value| {
        value["rules"][0]["retry_reuses_approval"] = serde_json::json!(true);
    };
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(reuse);
    let _run = h.started(1).await;
    let first = h.approved(1, 42, "").await;
    h.secrets.fail_resolves(true);
    let closed = h.dispatch(&first).await.map_err(|e| format!("{e:?}"))?;
    same(
        closed.outcome_state,
        OutcomeState::KnownNoEffect,
        "the first attempt",
    )?;
    h.secrets.fail_resolves(false);
    let receipt = h
        .runtime
        .retry(&first.task_id, &first.action_id)
        .await
        .map_err(|e| format!("the retry: {e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Succeeded,
        "the retry outcome",
    )?;
    let all = h
        .admin
        .read(|tx| tx.list_attempts(&first.action_id))
        .map_err(|e| e.to_string())?;
    same(all.len(), 2, "attempts of the action")?;
    let second = all.get(1).ok_or("the second attempt")?;
    ensure(
        second.attempt_id != first.attempt_id,
        "the retry keeps the attempt identifier",
    )?;
    same(
        &second.operation_id,
        &first.operation_id,
        "the operation identifier",
    )?;
    same(&second.claim_id, &first.claim_id, "the claim")?;
    same(
        &receipt.attempt_id,
        &second.attempt_id,
        "the receipt names the new attempt",
    )?;
    same(
        h.evidence_kinds()
            .iter()
            .filter(|(kind, _)| kind == "claim.inserted")
            .count(),
        1,
        "claim entries",
    )?;
    same(h.target.sent(), 1, "sends")?;

    // The retry checks the authority again.
    for (name, fault, code) in [
        ("an expired grant", 0, ReasonCode::GrantExpired),
        ("a withdrawn profile", 1, ReasonCode::ProfileWithdrawn),
    ] {
        let h = Harness::build(&ctx.fixtures, Setup::default());
        let _run = h.started(2).await;
        let first = h.approved(2, 42, "").await;
        h.secrets.fail_resolves(true);
        h.dispatch(&first).await.map_err(|e| format!("{e:?}"))?;
        h.secrets.fail_resolves(false);
        if fault == 0 {
            h.clock
                .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1);
        } else {
            h.withdraw_profile();
        }
        refused(
            h.runtime.retry(&first.task_id, &first.action_id).await,
            code,
            name,
        )?;
        same(
            h.admin
                .read(|tx| tx.list_attempts(&first.action_id))
                .map_err(|e| e.to_string())?
                .len(),
            1,
            &format!("{name}: attempts"),
        )?;
        same(h.target.sent(), 0, &format!("{name}: sends"))?;
    }

    // An unknown outcome never retries, not even after a new approval request.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(reuse);
    let _run = h.started(3).await;
    let first = lost_answer(&h, 3).await?;
    for _ in 0..2 {
        refused(
            h.runtime.retry(&first.task_id, &first.action_id).await,
            ReasonCode::ReconciliationRequired,
            "a retry of an unknown outcome",
        )?;
    }
    ensure(
        h.propose(3, 42, "p-again").await.is_err(),
        "a new proposal opens beside an unknown outcome",
    )?;
    same(h.target.sent(), 1, "sends of an unknown outcome")?;
    same(
        h.task(&task_id(3)).map(|task| task.state),
        Some(TaskState::ReconcileNeeded),
        "the task stays in reconciliation",
    )?;
    Ok("a retry keeps the claim and operation with a new attempt, checks authority again, and never follows an unknown outcome".to_owned())
}

/// CONF-031: a task in reconciliation with a cancel request and lapsed authority ends cancelled
/// once the outcome is recorded, and nothing is dispatched.
pub async fn conf_031(ctx: Arc<Ctx>) -> Outcome {
    // Through the status query, with the grant revoked.
    let flag = Arc::new(AtomicBool::new(false));
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            revoke_flag: Some(Arc::clone(&flag)),
            ..Setup::default()
        },
    );
    let _run = h.started(1).await;
    let attempt = lost_answer(&h, 1).await?;
    h.runtime
        .cancel_task(&principal(ISSUER), &task_id(1))
        .await
        .map_err(|e| format!("the cancel request: {e:?}"))?;
    let waiting = h.task(&task_id(1)).ok_or("the task")?;
    same(
        waiting.state,
        TaskState::ReconcileNeeded,
        "the task waits for reconciliation",
    )?;
    ensure(
        waiting.cancel_requested_at.is_some(),
        "the cancel request is recorded",
    )?;
    flag.store(true, Ordering::SeqCst);
    h.runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .map_err(|e| format!("the query: {e:?}"))?;
    let task = h.task(&task_id(1)).ok_or("the task")?;
    same(task.state, TaskState::Cancelled, "the task after the query")?;
    ensure(
        task.terminal_at.is_some(),
        "the cancelled task has an end time",
    )?;
    same(task.active_action_id, None, "the open action")?;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::Succeeded,
        "the attempt",
    )?;
    same(h.target.sent(), 1, "sends")?;

    // Through an operator, with the grant expired.
    let failing: Arc<dyn TargetStatus> = Arc::new(FailingStatus::default());
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            status: Some(failing),
            ..Setup::default()
        },
    );
    let _run = h.started(2).await;
    let attempt = lost_answer(&h, 2).await?;
    h.request_cancel_in_the_store(&task_id(2));
    h.clock
        .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1);
    let receipt = h
        .runtime
        .record_reconciliation(
            &principal(RECONCILER),
            &attempt.action_id,
            ActionOutcome::Failed,
            "ticket-2",
        )
        .await
        .map_err(|e| format!("the operator records the outcome: {e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Failed,
        "the recorded outcome",
    )?;
    same(
        h.task(&task_id(2)).map(|task| task.state),
        Some(TaskState::Cancelled),
        "the task after the operator",
    )?;
    same(h.target.sent(), 1, "sends after the operator")?;
    ensure(
        h.dispatch(&h.attempt(&attempt.action_id)).await.is_err(),
        "a dispatch of the closed attempt of a cancelled task goes ahead",
    )?;
    same(h.target.sent(), 1, "sends after a refused dispatch")?;
    Ok("a cancel request during reconciliation ends cancelled after a query or an operator, with no dispatch".to_owned())
}
