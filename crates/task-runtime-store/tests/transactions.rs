//! The store transactions: intent, marker, receipt, no-effect close, retry, and recovery.

mod common;
mod support;

use common::*;
use support::*;
use task_runtime_core::budget::Settlement;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::TaskState;
use task_runtime_store::{
    evidence_verify, idempotency_check, ApprovalUse, IdempotencyDecision, IdempotencyScope,
    IntentOutcome, MarkerOutcome, ReceiptRequest, RecoveryDisposition, Reply, StoreError,
};

/// The next attempt of the world's action, ready for a retry.
fn retry_of(world: &World) -> ActionIntent {
    let mut next = world.attempt.clone();
    next.attempt_id = id("att_00000000000000000000000000000002");
    next.budget_reservation_id = id("res_00000000000000000000000000000002");
    next.state = ActionState::Ready;
    next.dispatch_authority_snapshot = None;
    next.dispatch_started_at = None;
    next
}

/// Reads the reserved amount of operations on the world's ledger.
fn reserved(store: &task_runtime_store::Store, world: &World) -> u64 {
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

#[test]
fn record_intent_writes_claim_consumption_reservation_and_intent_together() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let before = world.attempt_version;
    assert!(kinds(&store).is_empty());
    let outcome = store.record_intent(&intent_request(&world)).unwrap();
    assert_eq!(outcome.attempt.state, ActionState::IntentRecorded);
    assert_eq!(outcome.attempt.intent_recorded_at, now());
    assert!(outcome.claim_inserted);
    assert_eq!(
        outcome.reservation.held,
        outcome.reservation.reservation.values
    );

    refresh(&store, &mut world);
    assert_eq!(world.attempt_version, before + 1);
    assert_eq!(world.approval.state, ApprovalState::Consumed);
    assert_eq!(
        world.approval.consumed_by_claim,
        Some(world.attempt.claim_id.clone())
    );
    store
        .read(|tx| {
            assert_eq!(
                tx.get_claim(&world.attempt.claim_scope)?,
                Some(world.attempt.claim_id.clone())
            );
            assert!(tx
                .get_reservation(&world.attempt.budget_reservation_id)?
                .is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(reserved(&store, &world), 1);
    assert_eq!(
        kinds(&store),
        [
            "claim.inserted",
            "approval.consumed",
            "reservation.reserved",
            "ledger.reserved",
            "action.intent-recorded",
        ]
    );
}

#[test]
fn sixteen_racing_intents_on_one_approval_make_one_claim() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let request = intent_request(&world);
    let results: Vec<Result<IntentOutcome, StoreError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|_| scope.spawn(|| store.record_intent(&request)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    let wins = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(wins, 1);
    let consumed = results
        .iter()
        .filter(|result| {
            matches!(
                result,
                Err(StoreError::Reason(ReasonCode::ApprovalConsumed))
            )
        })
        .count();
    assert_eq!(consumed, 15, "{results:?}");
    assert_eq!(reserved(&store, &world), 1);
    assert_eq!(count_of(&store, "claim.inserted"), 1);
    assert_eq!(count_of(&store, "approval.consumed"), 1);
    assert_eq!(count_of(&store, "reservation.reserved"), 1);
}

#[test]
fn an_intent_needs_the_approval_nonce_it_names() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let approval_id = world.approval.approval_id.clone();
    let before = world.attempt_version;
    let mut wrong_nonce = intent_request(&world);
    wrong_nonce.approval = Some(ApprovalUse {
        approval_id: approval_id.clone(),
        nonce: "nonce-2".to_owned(),
    });
    let mut wrong_approval = intent_request(&world);
    wrong_approval.approval = Some(ApprovalUse {
        approval_id: id("apr_00000000000000000000000000000002"),
        nonce: "nonce-1".to_owned(),
    });
    let mut none = intent_request(&world);
    none.approval = None;
    for request in [wrong_nonce, wrong_approval, none] {
        assert_eq!(
            reason(store.record_intent(&request)),
            ReasonCode::InputAmbiguous
        );
    }
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Ready);
    assert_eq!(world.attempt_version, before);
    assert_eq!(world.approval.state, ApprovalState::Approved);
    assert_eq!(reserved(&store, &world), 0);
    assert!(kinds(&store).is_empty());
    store.record_intent(&intent_request(&world)).unwrap();
}

#[test]
fn a_stale_attempt_or_task_version_refuses_the_intent() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let mut stale_attempt = intent_request(&world);
    stale_attempt.expected_attempt_version += 1;
    let mut stale_task = intent_request(&world);
    stale_task.expected_task_version += 1;
    for request in [stale_attempt, stale_task] {
        assert_eq!(
            reason(store.record_intent(&request)),
            ReasonCode::StaleStateVersion
        );
    }
    assert_eq!(reserved(&store, &world), 0);
    assert!(kinds(&store).is_empty());
}

#[test]
fn an_expired_or_unanswered_approval_refuses_the_intent() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    world
        .run(&store, |w, tx| {
            let mut expired = w.approval.clone();
            expired.state = ApprovalState::Expired;
            tx.update_approval(&expired, w.approval_version)?;
            w.approval = expired;
            w.approval_version += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        reason(store.record_intent(&intent_request(&world))),
        ReasonCode::ApprovalExpired
    );
    assert_eq!(reserved(&store, &world), 0);
    assert!(kinds(&store).is_empty());

    // An attempt that still waits for its approval holds no approval reference, so the intent
    // names nothing it may use.
    let (_dir, store) = fresh();
    let mut waiting = World::running(&store);
    waiting
        .run(&store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    let mut request = intent_request(&waiting);
    request.approval = None;
    assert_eq!(
        reason(store.record_intent(&request)),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_retry_reuses_the_claim_and_the_bound_approval() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let first = store.record_intent(&intent_request(&world)).unwrap();
    assert!(first.claim_inserted);
    refresh(&store, &mut world);
    store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::KnownNoEffect);

    let next = retry_of(&world);
    let stored = store.retry_attempt(&next, "runtime", now()).unwrap();
    assert_eq!(stored.state, ActionState::Ready);
    refresh(&store, &mut world);
    assert_eq!(world.attempt.attempt_id, next.attempt_id);
    assert_eq!(world.attempt_version, 0);

    let second = store.record_intent(&intent_request(&world)).unwrap();
    assert!(!second.claim_inserted);
    assert_eq!(second.attempt.state, ActionState::IntentRecorded);
    assert_eq!(second.attempt.claim_id, first.attempt.claim_id);
    assert_eq!(second.attempt.operation_id, first.attempt.operation_id);
    assert_eq!(second.attempt.action_id, first.attempt.action_id);
    assert_ne!(second.attempt.attempt_id, first.attempt.attempt_id);

    assert_eq!(count_of(&store, "claim.inserted"), 1);
    assert_eq!(count_of(&store, "approval.consumed"), 1);
    assert_eq!(count_of(&store, "action.retry-proposed"), 1);
    store
        .read(|tx| {
            assert_eq!(tx.list_attempts(&world.attempt.action_id)?.len(), 2);
            let approval = tx.get_approval(&world.approval.approval_id)?.unwrap();
            assert_eq!(approval.state, ApprovalState::Consumed);
            assert_eq!(
                approval.consumed_by_claim,
                Some(world.attempt.claim_id.clone())
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_retry_from_reconcile_needed_is_refused() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::ReconcileNeeded);
    assert_eq!(
        reason(store.retry_attempt(&retry_of(&world), "runtime", now())),
        ReasonCode::ReconciliationRequired
    );
    // An attempt that is still open is not retried either.
    let (_dir, store) = fresh();
    let open = World::intended(&store);
    assert_eq!(
        reason(store.retry_attempt(&retry_of(&open), "runtime", now())),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_withdrawal_committed_first_denies_the_marker_into_known_no_effect() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    store
        .immediate(|tx| tx.insert_acceptance(&withdrawal(&world)))
        .unwrap();

    let outcome = store.commit_marker(&marker_request(&world)).unwrap();
    let MarkerOutcome::Denied {
        reason,
        attempt,
        receipt,
    } = outcome
    else {
        panic!("the marker was not denied: {outcome:?}");
    };
    assert_eq!(reason, ReasonCode::ProfileWithdrawn);
    assert_eq!(attempt.state, ActionState::KnownNoEffect);
    assert_eq!(attempt.dispatch_started_at, None);
    assert_eq!(attempt.dispatch_authority_snapshot, None);
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchCheckDenied)
    );
    assert_eq!(receipt.acknowledgement_state, AckState::Unknown);
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert_eq!(
        receipt.receipt_id,
        id("rcpt_00000000000000000000000000000003")
    );
    store
        .read(|tx| {
            assert!(tx.get_claim(&world.attempt.claim_scope)?.is_some());
            let held = tx
                .get_reservation(&world.attempt.budget_reservation_id)?
                .unwrap();
            assert_eq!(held.held, held.reservation.values);
            Ok(())
        })
        .unwrap();
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 2..],
        ["receipt.recorded", "action.known-no-effect"]
    );
}

#[test]
fn a_marker_committed_first_is_unchanged_by_a_later_withdrawal() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let outcome = store.commit_marker(&marker_request(&world)).unwrap();
    let MarkerOutcome::Dispatching(marked) = outcome else {
        panic!("the marker was denied: {outcome:?}");
    };
    assert_eq!(marked.state, ActionState::Dispatching);
    assert_eq!(marked.dispatch_started_at, Some(now()));
    assert_eq!(marked.dispatch_authority_snapshot, Some(world.snapshot()));

    store
        .immediate(|tx| tx.insert_acceptance(&withdrawal(&world)))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Dispatching);
    assert_eq!(world.attempt, marked);
    assert!(kinds(&store).contains(&"action.dispatch-marked".to_owned()));
}

#[test]
fn a_malformed_snapshot_leaves_the_intent_in_place() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let before = kinds(&store);
    let mut request = marker_request(&world);
    request.snapshot.execution_lease_ref.digest = Digest::sha256(b"another lease");
    assert_eq!(
        reason(store.commit_marker(&request)),
        ReasonCode::InputAmbiguous
    );
    let mut empty = marker_request(&world);
    empty.snapshot.admission_evidence_refs = vec![];
    assert_eq!(
        reason(store.commit_marker(&empty)),
        ReasonCode::InputAmbiguous
    );
    let mut stale = marker_request(&world);
    stale.expected_attempt_version += 1;
    assert_eq!(
        reason(store.commit_marker(&stale)),
        ReasonCode::StaleStateVersion
    );
    let stored = world.attempt.clone();
    refresh(&store, &mut world);
    assert_eq!(world.attempt, stored);
    assert_eq!(world.attempt.state, ActionState::IntentRecorded);
    assert_eq!(world.attempt.dispatch_authority_snapshot, None);
    assert_eq!(kinds(&store), before);
    store.commit_marker(&marker_request(&world)).unwrap();
}

#[test]
fn a_target_rejection_takes_two_steps_in_one_receipt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    let before = world.attempt_version;
    let mut receipt = world.receipt.clone();
    receipt.acknowledgement_state = AckState::Rejected;
    receipt.outcome_state = OutcomeState::Failed;
    receipt.outcome_reason_code = Some(ReasonCode::TargetConflict);
    let request = ReceiptRequest {
        receipt,
        next_state: ActionState::Failed,
        settlement: Settlement::Unknown,
        task: Some(closed_task(&world)),
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    let attempt = store.record_receipt(&request).unwrap();
    assert_eq!(attempt.state, ActionState::Failed);
    refresh(&store, &mut world);
    assert_eq!(world.attempt_version, before + 2);
    assert_eq!(world.task.active_action_id, None);
    assert_eq!(
        world.receipt.outcome_reason_code,
        Some(ReasonCode::TargetConflict)
    );
    assert_eq!(
        kinds(&store),
        ["receipt.recorded", "action.failed", "task.updated"]
    );
}

#[test]
fn an_unknown_outcome_moves_task_and_attempt_to_reconcile_needed_together() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    // The audit refuses an attempt that needs reconciliation under a task that does not.
    assert_eq!(
        reason(store.record_receipt(&unknown_outcome_request(&world, false))),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert!(tx
                .get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
                .is_none());
            Ok(())
        })
        .unwrap();
    assert!(kinds(&store).is_empty());

    let attempt = store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    assert_eq!(attempt.state, ActionState::ReconcileNeeded);
    refresh(&store, &mut world);
    assert_eq!(world.task.state, TaskState::ReconcileNeeded);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(
        kinds(&store),
        [
            "receipt.recorded",
            "action.reconcile-needed",
            "task.updated"
        ]
    );
}

#[test]
fn reconciliation_closes_the_attempt_and_releases_the_task() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    refresh(&store, &mut world);

    let mut receipt = world.receipt.clone();
    receipt.acknowledgement_state = AckState::Accepted;
    receipt.outcome_state = OutcomeState::Succeeded;
    receipt.outcome_reason_code = Some(ReasonCode::OutcomeUnknown);
    receipt.usage_settlement = values("operations", 1);
    receipt.reservation_disposition = ReservationDisposition::Partial;
    let mut task = world.task.clone();
    task.state = TaskState::Running;
    task.active_action_id = None;
    task.state_version += 1;
    let request = ReceiptRequest {
        receipt,
        next_state: ActionState::Succeeded,
        settlement: Settlement::Known(values("operations", 1)),
        task: Some(task_runtime_store::TaskUpdate {
            next: task,
            expected_version: world.task.state_version,
        }),
        reply: None,
        actor: "reconciler".to_owned(),
        now: now(),
    };
    let attempt = store.record_receipt(&request).unwrap();
    assert_eq!(attempt.state, ActionState::Succeeded);
    refresh(&store, &mut world);
    assert_eq!(world.task.state, TaskState::Running);
    assert_eq!(world.task.active_action_id, None);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Succeeded);
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 5..],
        [
            "receipt.updated",
            "action.succeeded",
            "reservation.settled",
            "ledger.settled",
            "task.updated"
        ]
    );
    store
        .read(|tx| {
            let ledger = tx
                .get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id)?
                .unwrap();
            assert_eq!(ledger.ledger.reserved.get("operations"), 0);
            assert_eq!(ledger.ledger.settled.get("operations"), 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_receipt_reply_replays_without_a_new_attempt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);

    let scope = IdempotencyScope {
        org_id: world.task.org_id.clone(),
        method: "record_receipt".to_owned(),
        principal: "adapter-1".to_owned(),
    };
    let digest = Digest::sha256(b"the request");
    let reply = Reply {
        scope: scope.clone(),
        key: "key-1".to_owned(),
        request_digest: digest.clone(),
        response_json: b"{\"ok\":true}".to_vec(),
    };
    // A receipt step that fails takes its reply with it.
    let mut failing = success_request(&world);
    failing.next_state = ActionState::Failed;
    failing.reply = Some(reply.clone());
    assert_eq!(
        reason(store.record_receipt(&failing)),
        ReasonCode::InputAmbiguous
    );
    assert!(store
        .read(|tx| tx.idempotency_lookup(&scope, "key-1"))
        .unwrap()
        .is_none());

    let mut request = success_request(&world);
    request.reply = Some(reply);
    store.record_receipt(&request).unwrap();
    let row = store
        .read(|tx| tx.idempotency_lookup(&scope, "key-1"))
        .unwrap();
    assert_eq!(
        idempotency_check(row.as_ref(), &digest),
        IdempotencyDecision::Replay(b"{\"ok\":true}".to_vec())
    );
    assert_eq!(
        idempotency_check(row.as_ref(), &Digest::sha256(b"another request")),
        IdempotencyDecision::Conflict
    );
    store
        .read(|tx| {
            assert_eq!(tx.list_attempts(&world.attempt.action_id)?.len(), 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn known_no_effect_keeps_claim_and_approval_and_holds_unknown_cost() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let request = no_effect_request(&world, ReasonCode::PreDispatchInterrupted);
    let receipt = store.known_no_effect(&request).unwrap();
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(receipt.acknowledgement_state, AckState::Unknown);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Retained);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Consumed);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert_eq!(budget_len(&receipt), 0);
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::KnownNoEffect);
    assert_eq!(world.approval.state, ApprovalState::Consumed);
    assert_eq!(reserved(&store, &world), 1);
    store
        .read(|tx| {
            assert!(tx.get_claim(&world.attempt.claim_scope)?.is_some());
            let held = tx
                .get_reservation(&world.attempt.budget_reservation_id)?
                .unwrap();
            assert_eq!(held.held, held.reservation.values);
            Ok(())
        })
        .unwrap();
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 2..],
        ["receipt.recorded", "action.known-no-effect"]
    );

    // From `Ready` no claim exists and no budget is held.
    let (_dir, store) = fresh();
    let ready = World::ready(&store);
    let receipt = store
        .known_no_effect(&no_effect_request(
            &ready,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    assert_eq!(receipt.claim_disposition, AuthorityDisposition::Released);
    assert_eq!(receipt.approval_disposition, AuthorityDisposition::Released);
    assert_eq!(reserved(&store, &ready), 0);
    store
        .read(|tx| {
            let attempt = tx.get_action(&ready.attempt.action_id)?.unwrap();
            assert_eq!(attempt.state, ActionState::KnownNoEffect);
            Ok(())
        })
        .unwrap();

    // Only an attempt that has not been sent closes this way, at its stored version.
    let (_dir, store) = fresh();
    let sent = World::dispatching(&store);
    assert_eq!(
        reason(store.known_no_effect(&no_effect_request(
            &sent,
            ReasonCode::PreDispatchInterrupted
        ))),
        ReasonCode::InputAmbiguous
    );
    let (_dir, store) = fresh();
    let stale = World::ready(&store);
    let mut request = no_effect_request(&stale, ReasonCode::PreDispatchInterrupted);
    request.expected_attempt_version += 1;
    assert_eq!(
        reason(store.known_no_effect(&request)),
        ReasonCode::StaleStateVersion
    );
}

fn budget_len(receipt: &task_runtime_core::records::action_receipt::ActionReceipt) -> usize {
    serde_json::to_value(&receipt.usage_settlement)
        .unwrap()
        .as_array()
        .unwrap()
        .len()
}

#[test]
fn recover_open_work_reports_each_open_attempt() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    assert!(store.recover_open_work().unwrap().is_empty());

    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let open = store.recover_open_work().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::IntentWithoutMarker
    );
    assert_eq!(open[0].attempt, world.attempt);

    store.commit_marker(&marker_request(&world)).unwrap();
    let open = store.recover_open_work().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::MarkerWithoutReceipt
    );
    refresh(&store, &mut world);

    store.record_receipt(&ack_request(&world)).unwrap();
    let open = store.recover_open_work().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].disposition,
        RecoveryDisposition::AcknowledgedWithoutOutcome
    );
    refresh(&store, &mut world);

    store.record_receipt(&success_request(&world)).unwrap();
    assert!(store.recover_open_work().unwrap().is_empty());
}

#[test]
fn every_transaction_appends_a_verifying_chain() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.commit_marker(&marker_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    store.record_receipt(&success_request(&world)).unwrap();

    let rows = store.evidence_walk(1).unwrap();
    let tail = evidence_verify(&rows).unwrap();
    assert_eq!(&tail, &rows.last().unwrap().hash);
    assert_eq!(
        kinds(&store),
        [
            "claim.inserted",
            "approval.consumed",
            "reservation.reserved",
            "ledger.reserved",
            "action.intent-recorded",
            "action.dispatch-marked",
            "receipt.recorded",
            "action.acknowledged",
            "receipt.updated",
            "action.succeeded",
            "reservation.settled",
            "ledger.settled",
            "task.updated",
        ]
    );
    for row in &rows {
        assert_eq!(row.entry.actor, "runtime");
        assert_eq!(row.entry.at, now());
    }
}

/// Returns the marker outcome's denial reason, or fails when the marker committed.
fn denial_of(outcome: MarkerOutcome) -> ReasonCode {
    match outcome {
        MarkerOutcome::Denied { reason, .. } => reason,
        other => panic!("the marker was not denied: {other:?}"),
    }
}

/// A world whose attempt holds a committed intent, through the store call.
fn intended_by_store(store: &task_runtime_store::Store) -> World {
    let mut world = World::ready(store);
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(store, &mut world);
    world
}

#[test]
fn a_quarantine_denies_the_marker_with_its_own_reason() {
    let (_dir, store) = fresh();
    let world = intended_by_store(&store);
    let row = task_runtime_store::QuarantineRow {
        quarantine_id: id("quar_00000000000000000000000000000001"),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason: ReasonCode::QuarantinedInflight,
        restore_epoch: None,
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    };
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
    let outcome = store.commit_marker(&marker_request(&world)).unwrap();
    assert_eq!(denial_of(outcome), ReasonCode::QuarantinedInflight);
}

#[test]
fn a_marker_expecting_another_acceptance_version_is_a_stale_error() {
    let (_dir, store) = fresh();
    let mut world = intended_by_store(&store);
    let mut request = marker_request(&world);
    request.expected_acceptance_version += 1;
    assert_eq!(
        reason(store.commit_marker(&request)),
        ReasonCode::StaleStateVersion
    );
    // The attempt is not burned: the same marker with the right version commits.
    let intent = world.attempt.clone();
    refresh(&store, &mut world);
    assert_eq!(world.attempt, intent);
    assert_eq!(world.attempt.state, ActionState::IntentRecorded);
    let outcome = store.commit_marker(&marker_request(&world)).unwrap();
    assert!(matches!(outcome, MarkerOutcome::Dispatching(_)));
}

/// The denial of a marker whose snapshot is changed by `change`.
fn snapshot_denial(
    world: impl FnOnce(&task_runtime_store::Store) -> World,
    change: impl FnOnce(&mut task_runtime_store::MarkerRequest),
) -> MarkerOutcome {
    let (_dir, store) = fresh();
    let world = world(&store);
    let mut request = marker_request(&world);
    change(&mut request);
    store.commit_marker(&request).unwrap()
}

#[test]
fn the_marker_snapshot_must_match_the_trust_and_withdrawal_state_of_the_acceptance() {
    let by_store = |store: &task_runtime_store::Store| intended_by_store(store);
    let outcome = snapshot_denial(by_store, |request| {
        request.snapshot.trust_source_version += 1;
    });
    assert_eq!(denial_of(outcome), ReasonCode::ProfileTrustSourceChanged);

    let outcome = snapshot_denial(by_store, |request| {
        request.snapshot.withdrawal_status = "withdrawn".to_owned();
    });
    assert_eq!(denial_of(outcome), ReasonCode::ProfileWithdrawn);

    // An acceptance that has seen a withdrawal version refuses a snapshot that saw an older one.
    let with_version = |store: &task_runtime_store::Store| {
        let mut world = ready_from(store, world_with_withdrawal_version(1));
        store.record_intent(&intent_request(&world)).unwrap();
        refresh(store, &mut world);
        world
    };
    let outcome = snapshot_denial(with_version, |_| {});
    assert_eq!(denial_of(outcome), ReasonCode::ProfileWithdrawn);
    let outcome = snapshot_denial(with_version, |request| {
        request.snapshot.withdrawal_version = 1;
    });
    assert!(
        matches!(outcome, MarkerOutcome::Dispatching(_)),
        "{outcome:?}"
    );
}

#[test]
fn a_receipt_settles_the_reservation_of_a_closed_attempt() {
    use task_runtime_store::ReceiptRequest;
    let (_dir, store) = fresh();
    let mut world = ready_from(&store, World::with_limits(values("operations", 1)));
    store.record_intent(&intent_request(&world)).unwrap();
    refresh(&store, &mut world);
    let row = task_runtime_store::QuarantineRow {
        quarantine_id: id("quar_00000000000000000000000000000001"),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason: ReasonCode::QuarantinedInflight,
        restore_epoch: None,
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    };
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
    let MarkerOutcome::Denied { receipt, .. } =
        store.commit_marker(&marker_request(&world)).unwrap()
    else {
        panic!("the marker was not denied");
    };
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    store
        .immediate(|tx| {
            tx.clear_quarantine(
                &row.quarantine_id,
                instant("2026-09-16T12:01:00.000+00:00"),
                "reconciler",
                0,
            )
        })
        .unwrap();
    refresh(&store, &mut world);

    // The denied attempt still holds its cost, so a retry cannot reserve the one unit.
    let retry = retry_of(&world);
    store.retry_attempt(&retry, "runtime", now()).unwrap();
    let mut retried = world.clone();
    refresh(&store, &mut retried);
    assert_eq!(
        reason(store.record_intent(&intent_request(&retried))),
        ReasonCode::BudgetUnavailable
    );

    // A known zero-usage settlement on the closed attempt releases it.
    let mut settled = receipt.clone();
    settled.usage_settlement = values("operations", 0);
    settled.reservation_disposition = ReservationDisposition::Released;
    let request = ReceiptRequest {
        receipt: settled,
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Known(values("operations", 0)),
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    let attempt = store.record_receipt(&request).unwrap();
    assert_eq!(attempt.state, ActionState::KnownNoEffect);
    assert_eq!(attempt.attempt_id, world.attempt.attempt_id);
    assert_eq!(reserved(&store, &world), 0);
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 3..],
        ["receipt.updated", "reservation.settled", "ledger.settled"]
    );
    store.record_intent(&intent_request(&retried)).unwrap();
}
#[test]
fn a_second_action_of_a_claimed_operation_is_a_conflict_at_intent() {
    let (_dir, store) = fresh();
    let mut world = intended_by_store(&store);
    store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    refresh(&store, &mut world);

    let mut second = world.attempt.clone();
    second.action_id = id("act_00000000000000000000000000000002");
    second.attempt_id = id("att_00000000000000000000000000000003");
    second.claim_id = id("claim_00000000000000000000000000000002");
    second.budget_reservation_id = id("res_00000000000000000000000000000003");
    second.state = ActionState::Proposed;
    second.approval_ref = None;
    second.dispatch_authority_snapshot = None;
    second.dispatch_started_at = None;
    let next_task = {
        let mut next = world.task.clone();
        next.active_action_id = Some(second.action_id.clone());
        next.state_version += 1;
        next
    };
    let mut ready = second.clone();
    ready.state = ActionState::Ready;
    store
        .immediate(|tx| {
            tx.insert_action(&second)?;
            tx.update_task(&next_task, world.task.state_version)?;
            tx.update_action(&ready, 0)
        })
        .unwrap();

    let request = task_runtime_store::IntentRequest {
        action_id: ready.action_id.clone(),
        attempt_id: ready.attempt_id.clone(),
        expected_attempt_version: 1,
        expected_task_version: next_task.state_version,
        approval: None,
        reservation: hard_cap("operations", 1),
        actor: "runtime".to_owned(),
        now: now(),
    };
    assert_eq!(
        reason(store.record_intent(&request)),
        ReasonCode::IdempotencyConflict
    );
}

#[test]
fn a_no_effect_close_writes_the_task_row_in_the_same_transaction() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let mut request = no_effect_request(&world, ReasonCode::PreDispatchInterrupted);
    request.task = Some(closed_task(&world));
    store.known_no_effect(&request).unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::KnownNoEffect);
    assert_eq!(world.task.active_action_id, None);
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 3..],
        ["receipt.recorded", "action.known-no-effect", "task.updated"]
    );
    // A stale task version rolls the whole close back.
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let mut stale = no_effect_request(&world, ReasonCode::PreDispatchInterrupted);
    let mut update = closed_task(&world);
    update.expected_version += 1;
    update.next.state_version += 1;
    stale.task = Some(update);
    assert_eq!(
        reason(store.known_no_effect(&stale)),
        ReasonCode::StaleStateVersion
    );
    assert!(kinds(&store).is_empty());
}

#[test]
fn a_receipt_on_a_closed_attempt_changes_only_its_settlement_and_times() {
    use task_runtime_store::ReceiptRequest;
    let (_dir, store) = fresh();
    let mut world = intended_by_store(&store);
    store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    refresh(&store, &mut world);
    let stored = world.receipt.clone();
    let again = |receipt| ReceiptRequest {
        receipt,
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Unknown,
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };

    let mut accepted = stored.clone();
    accepted.acknowledgement_state = AckState::Accepted;
    let mut provider = stored.clone();
    provider.provider_action_id = Some("provider-action".to_owned());
    let mut released = stored.clone();
    released.claim_disposition = AuthorityDisposition::Released;
    let mut other_receipt = stored.clone();
    other_receipt.receipt_id = id("rcpt_00000000000000000000000000000009");
    for bad in [accepted, provider, released, other_receipt] {
        assert_eq!(
            reason(store.record_receipt(&again(bad))),
            ReasonCode::InputAmbiguous
        );
    }
    let before = kinds(&store);
    refresh(&store, &mut world);
    assert_eq!(world.receipt, stored);
    assert_eq!(kinds(&store), before);

    // The settlement and the times may change.
    let mut later = stored.clone();
    later.observed_at = instant("2026-09-16T12:00:20.000+00:00");
    later.durable_at = instant("2026-09-16T12:00:21.000+00:00");
    store.record_receipt(&again(later)).unwrap();
}

/// Stores a denied attempt: its receipt says nothing was sent and the attempt is closed.
fn denied_by_store(store: &task_runtime_store::Store) -> World {
    let mut world = intended_by_store(store);
    store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    refresh(store, &mut world);
    world
}

/// Stores a failed attempt: the target rejected the request and the task is released.
fn failed_by_store(store: &task_runtime_store::Store) -> World {
    let mut world = World::dispatching(store);
    let mut receipt = world.receipt.clone();
    receipt.acknowledgement_state = AckState::Rejected;
    receipt.outcome_state = OutcomeState::Failed;
    receipt.outcome_reason_code = Some(ReasonCode::TargetConflict);
    store
        .record_receipt(&ReceiptRequest {
            receipt,
            next_state: ActionState::Failed,
            settlement: Settlement::Unknown,
            task: Some(closed_task(&world)),
            reply: None,
            actor: "runtime".to_owned(),
            now: now(),
        })
        .unwrap();
    refresh(store, &mut world);
    world
}

/// Writes `change` to the stored receipt of the world's attempt through the row method.
fn raw_receipt_update(
    store: &task_runtime_store::Store,
    world: &World,
    change: impl FnOnce(&mut ActionReceipt),
) -> Result<(), StoreError> {
    let mut receipt = world.receipt.clone();
    change(&mut receipt);
    store.immediate(|tx| tx.update_receipt(&receipt, world.receipt_version))
}

#[test]
fn a_raw_receipt_update_cannot_accept_the_target_of_a_denied_attempt() {
    let (_dir, store) = fresh();
    let mut world = denied_by_store(&store);
    let before = kinds(&store);
    let result = raw_receipt_update(&store, &world, |receipt| {
        receipt.acknowledgement_state = AckState::Accepted;
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    refresh(&store, &mut world);
    assert_eq!(world.receipt.acknowledgement_state, AckState::Unknown);
    assert_eq!(kinds(&store), before);
}

#[test]
fn a_raw_receipt_update_cannot_release_the_claim_of_a_succeeded_attempt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&success_request(&world)).unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Succeeded);
    let result = raw_receipt_update(&store, &world, |receipt| {
        receipt.claim_disposition = AuthorityDisposition::Released;
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn a_raw_receipt_update_cannot_release_the_claim_of_a_failed_attempt() {
    let (_dir, store) = fresh();
    let world = failed_by_store(&store);
    assert_eq!(world.attempt.state, ActionState::Failed);
    let result = raw_receipt_update(&store, &world, |receipt| {
        receipt.claim_disposition = AuthorityDisposition::Released;
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn a_raw_receipt_update_cannot_move_the_times_of_a_closed_attempt_back() {
    let (_dir, store) = fresh();
    let world = denied_by_store(&store);
    let result = raw_receipt_update(&store, &world, |receipt| {
        receipt.observed_at = instant("2026-09-16T12:00:05.000+00:00");
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn a_move_into_reconcile_needed_needs_an_unknown_outcome_on_the_receipt() {
    let (_dir, store) = fresh();
    let world = World::dispatching(&store);
    let mut request = unknown_outcome_request(&world, true);
    request.receipt.outcome_state = OutcomeState::Succeeded;
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert!(tx
                .get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
                .is_none());
            Ok(())
        })
        .unwrap();
    assert!(kinds(&store).is_empty());
}

#[test]
fn an_acknowledged_attempt_keeps_an_unknown_outcome_on_its_receipt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    let mut request = ack_request(&world);
    request.receipt.outcome_state = OutcomeState::Succeeded;
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert!(tx
                .get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
                .is_none());
            Ok(())
        })
        .unwrap();
    assert!(kinds(&store).is_empty());

    // The same acknowledgement with an unknown outcome is accepted.
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Acknowledged);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Unknown);
}

#[test]
fn an_unknown_settlement_keeps_the_usage_and_the_hold_of_a_new_receipt() {
    let (_dir, store) = fresh();
    let world = World::dispatching(&store);
    let mut used = ack_request(&world);
    used.receipt.usage_settlement = values("operations", 1);
    assert_eq!(
        reason(store.record_receipt(&used)),
        ReasonCode::InputAmbiguous
    );
    let mut released = ack_request(&world);
    released.receipt.reservation_disposition = ReservationDisposition::Released;
    assert_eq!(
        reason(store.record_receipt(&released)),
        ReasonCode::InputAmbiguous
    );
    store
        .read(|tx| {
            assert!(tx
                .get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
                .is_none());
            Ok(())
        })
        .unwrap();
    assert!(kinds(&store).is_empty());
}

#[test]
fn an_unknown_settlement_keeps_the_usage_and_the_hold_of_a_stored_receipt() {
    let (_dir, store) = fresh();
    let mut world = denied_by_store(&store);
    let before = kinds(&store);
    let mut receipt = world.receipt.clone();
    receipt.usage_settlement = values("operations", 0);
    receipt.reservation_disposition = ReservationDisposition::Released;
    let request = ReceiptRequest {
        receipt,
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Unknown,
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert_eq!(kinds(&store), before);
}

#[test]
fn a_repeated_receipt_with_an_unknown_settlement_changes_nothing_and_is_refused() {
    let (_dir, store) = fresh();
    let world = denied_by_store(&store);
    let version = |store: &task_runtime_store::Store| {
        store
            .read(|tx| {
                Ok(tx
                    .get_receipt_for(&world.attempt.action_id, &world.attempt.attempt_id)?
                    .map(|(_, version)| version))
            })
            .unwrap()
    };
    let before = (version(&store), kinds(&store));
    let request = ReceiptRequest {
        receipt: world.receipt.clone(),
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Unknown,
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    assert_eq!((version(&store), kinds(&store)), before);
}

#[test]
fn a_receipt_alone_cannot_set_a_known_outcome_on_a_reconcile_needed_attempt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::ReconcileNeeded);
    let before = kinds(&store);
    let result = raw_receipt_update(&store, &world, |receipt| {
        receipt.outcome_state = OutcomeState::Succeeded;
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    refresh(&store, &mut world);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Unknown);
    assert_eq!(kinds(&store), before);
}

#[test]
fn a_known_outcome_written_after_a_move_into_reconcile_needed_is_refused() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    let mut draft = world.clone();
    let result = store.immediate(|tx| {
        draft.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
        draft.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)?;
        let mut receipt = draft.receipt.clone();
        receipt.outcome_state = OutcomeState::Succeeded;
        tx.insert_receipt(&receipt)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Dispatching);
    assert_eq!(world.task.state, TaskState::Running);
    assert!(kinds(&store).is_empty());
}

#[test]
fn a_task_update_commits_while_an_acknowledged_attempt_holds_a_known_outcome() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    raw_receipt_update(&store, &world, |receipt| {
        receipt.outcome_state = OutcomeState::Succeeded;
    })
    .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Acknowledged);
    assert_eq!(world.receipt.outcome_state, OutcomeState::Succeeded);
    let before = world.task.state_version;
    world
        .run(&store, |w, tx| w.update_task(tx, |_| {}))
        .unwrap();
    assert_eq!(world.task.state_version, before + 1);
}

/// The receipt that closes an open attempt as known to have had no effect, with the given claim
/// disposition.
fn closing_receipt(world: &World, claim: AuthorityDisposition) -> ActionReceipt {
    let mut receipt = world.receipt.clone();
    receipt.outcome_state = OutcomeState::KnownNoEffect;
    receipt.outcome_reason_code = Some(ReasonCode::PreDispatchInterrupted);
    receipt.claim_disposition = claim;
    receipt.approval_disposition = world.receipt.approval_disposition;
    receipt.usage_settlement =
        task_runtime_core::records::grant::BudgetValues::new(Vec::new()).unwrap();
    receipt.reservation_disposition = world.receipt.reservation_disposition;
    receipt
}

#[test]
fn a_dispatching_attempt_closes_as_no_effect_only_with_its_claim_retained() {
    let (_dir, store) = fresh();
    let world = World::dispatching(&store);
    let request = ReceiptRequest {
        receipt: closing_receipt(&world, AuthorityDisposition::Released),
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Unknown,
        task: Some(closed_task(&world)),
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    assert!(kinds(&store).is_empty());

    let (_dir, store) = fresh();
    let world = World::dispatching(&store);
    let mut request = request;
    request.receipt = closing_receipt(&world, AuthorityDisposition::Retained);
    assert_eq!(
        store.record_receipt(&request).unwrap().state,
        ActionState::KnownNoEffect
    );
}

#[test]
fn a_reconciling_attempt_closes_as_no_effect_only_with_its_claim_retained() {
    let closing_task = |world: &World| {
        let mut next = world.task.clone();
        next.state = TaskState::Running;
        next.active_action_id = None;
        next.state_version = world.task.state_version + 1;
        task_runtime_store::TaskUpdate {
            next,
            expected_version: world.task.state_version,
        }
    };
    let request = |world: &World, claim| ReceiptRequest {
        receipt: closing_receipt(world, claim),
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Unknown,
        task: Some(closing_task(world)),
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };

    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(
        reason(store.record_receipt(&request(&world, AuthorityDisposition::Released))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(world.attempt.state, ActionState::ReconcileNeeded);

    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store
        .record_receipt(&unknown_outcome_request(&world, true))
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(
        store
            .record_receipt(&request(&world, AuthorityDisposition::Retained))
            .unwrap()
            .state,
        ActionState::KnownNoEffect
    );
}

#[test]
fn a_marker_snapshot_must_name_the_trusted_time_of_the_lease() {
    let (_dir, store) = fresh();
    let mut world = intended_by_store(&store);
    let before = kinds(&store);
    let mut request = marker_request(&world);
    request.snapshot.trusted_time_ref = "trusted-time/2".to_owned();
    assert_eq!(
        reason(store.commit_marker(&request)),
        ReasonCode::InputAmbiguous
    );
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::IntentRecorded);
    assert_eq!(kinds(&store), before);

    // A snapshot that names another trusted time is a plain error even when a quarantine would
    // deny the marker anyway.
    let (_dir, store) = fresh();
    let world = intended_by_store(&store);
    let row = task_runtime_store::QuarantineRow {
        quarantine_id: id("quar_00000000000000000000000000000002"),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason: ReasonCode::QuarantinedInflight,
        restore_epoch: None,
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    };
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
    let mut request = marker_request(&world);
    request.snapshot.trusted_time_ref = "trusted-time/2".to_owned();
    assert_eq!(
        reason(store.commit_marker(&request)),
        ReasonCode::InputAmbiguous
    );
}

/// Two units, each of the given amount, as one budget value list.
fn two_units(operations: u64, tokens: u64) -> task_runtime_core::records::grant::BudgetValues {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
    BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".into(),
            amount: operations,
        },
        BudgetValue {
            unit: "tokens".into(),
            amount: tokens,
        },
    ])
    .unwrap()
}

/// A world whose attempt holds `reserved`, closed as known to have had no effect with its whole
/// reservation still held.
fn held_and_closed(
    store: &task_runtime_store::Store,
    reserved: task_runtime_core::records::grant::BudgetValues,
    limits: task_runtime_core::records::grant::BudgetValues,
) -> World {
    let mut world = ready_from(store, World::with_limits(limits));
    let mut request = intent_request(&world);
    request.reservation = hard_cap("operations", 1);
    request.reservation.values = reserved;
    store.record_intent(&request).unwrap();
    refresh(store, &mut world);
    store
        .known_no_effect(&no_effect_request(
            &world,
            ReasonCode::PreDispatchInterrupted,
        ))
        .unwrap();
    refresh(store, &mut world);
    world
}

/// Reads the reserved amount of one unit on the world's ledger.
fn reserved_of(store: &task_runtime_store::Store, world: &World, unit: &str) -> u64 {
    store
        .read(|tx| {
            Ok(tx
                .get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id)?
                .unwrap()
                .ledger
                .reserved
                .get(unit))
        })
        .unwrap()
}

#[test]
fn a_partial_settlement_of_a_closed_attempt_finishes_through_record_receipt() {
    use task_runtime_store::ReceiptRequest;
    let (_dir, store) = fresh();
    let mut world = held_and_closed(&store, two_units(1, 1), two_units(4, 4));
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );

    // The first settlement names operations only, so the token stays held.
    let mut receipt = world.receipt.clone();
    receipt.usage_settlement = values("operations", 0);
    receipt.reservation_disposition = ReservationDisposition::Partial;
    let first = ReceiptRequest {
        receipt,
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Known(values("operations", 0)),
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    store.record_receipt(&first).unwrap();
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Partial
    );
    assert_eq!(reserved_of(&store, &world, "operations"), 0);
    assert_eq!(reserved_of(&store, &world, "tokens"), 1);

    // The second settlement names the token and finishes the reservation.
    let mut receipt = world.receipt.clone();
    receipt.usage_settlement = two_units(0, 0);
    receipt.reservation_disposition = ReservationDisposition::Released;
    let second = ReceiptRequest {
        receipt,
        next_state: ActionState::KnownNoEffect,
        settlement: Settlement::Known(values("tokens", 0)),
        task: None,
        reply: None,
        actor: "runtime".to_owned(),
        now: now(),
    };
    let attempt = store.record_receipt(&second).unwrap();
    assert_eq!(attempt.state, ActionState::KnownNoEffect);
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(reserved_of(&store, &world, "tokens"), 0);
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 3..],
        ["receipt.updated", "reservation.settled", "ledger.settled"]
    );
}

#[test]
fn late_usage_on_a_closed_attempt_is_recorded_through_record_receipt() {
    use task_runtime_store::ReceiptRequest;
    let (_dir, store) = fresh();
    let mut world = held_and_closed(&store, values("operations", 1), values("operations", 4));
    let mut receipt = world.receipt.clone();
    receipt.usage_settlement = values("operations", 0);
    receipt.reservation_disposition = ReservationDisposition::Released;
    store
        .record_receipt(&ReceiptRequest {
            receipt,
            next_state: ActionState::KnownNoEffect,
            settlement: Settlement::Known(values("operations", 0)),
            task: None,
            reply: None,
            actor: "runtime".to_owned(),
            now: now(),
        })
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(reserved_of(&store, &world, "operations"), 0);
    let stored = world.receipt.clone();

    // A token used after settlement is recorded on the closed attempt: the receipt gains the
    // unit, keeps the earlier one, and becomes an overage.
    let mut late = stored.clone();
    late.usage_settlement = {
        use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
        BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".into(),
                amount: 0,
            },
            BudgetValue {
                unit: "tokens".into(),
                amount: 2,
            },
        ])
        .unwrap()
    };
    late.reservation_disposition = ReservationDisposition::Overage;
    let attempt = store
        .record_receipt(&ReceiptRequest {
            receipt: late,
            next_state: ActionState::KnownNoEffect,
            settlement: Settlement::Known(values("tokens", 2)),
            task: None,
            reply: None,
            actor: "runtime".to_owned(),
            now: now(),
        })
        .unwrap();
    assert_eq!(attempt.state, ActionState::KnownNoEffect);
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Overage
    );
    assert_eq!(budget_len(&world.receipt), 2);
    let all = kinds(&store);
    assert_eq!(
        all[all.len() - 3..],
        ["receipt.updated", "reservation.settled", "ledger.settled"]
    );
}

#[test]
fn a_lost_outcome_moves_the_hold_between_held_and_unknown_and_releases_nothing() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Held
    );
    let mut request = unknown_outcome_request(&world, true);
    request.receipt.reservation_disposition = ReservationDisposition::Unknown;
    let attempt = store.record_receipt(&request).unwrap();
    assert_eq!(attempt.state, ActionState::ReconcileNeeded);
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Unknown
    );
    assert_eq!(reserved(&store, &world), 1);

    // Releasing the hold still needs a known settlement.
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    let mut request = unknown_outcome_request(&world, true);
    request.receipt.reservation_disposition = ReservationDisposition::Released;
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    refresh(&store, &mut world);
    assert_eq!(
        world.receipt.reservation_disposition,
        ReservationDisposition::Held
    );
    assert_eq!(reserved(&store, &world), 1);
}

#[test]
fn an_unknown_settlement_cannot_add_usage_to_a_stored_receipt_with_the_same_disposition() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    store.record_receipt(&ack_request(&world)).unwrap();
    refresh(&store, &mut world);
    let stored = world.receipt.clone();
    let before = kinds(&store);

    let mut request = unknown_outcome_request(&world, true);
    request.receipt.usage_settlement = values("operations", 1);
    assert_eq!(
        request.receipt.reservation_disposition,
        stored.reservation_disposition
    );
    assert_eq!(
        reason(store.record_receipt(&request)),
        ReasonCode::InputAmbiguous
    );
    refresh(&store, &mut world);
    assert_eq!(world.receipt, stored);
    assert_eq!(world.attempt.state, ActionState::Acknowledged);
    assert_eq!(kinds(&store), before);
}

#[test]
fn a_known_outcome_on_an_acknowledged_attempt_still_leaves_through_reconcile_needed() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    // The raw rows say the target rejected the request, and then a success was written.
    world
        .run(&store, |w, tx| {
            let mut receipt = w.receipt.clone();
            receipt.acknowledgement_state = AckState::Rejected;
            receipt.outcome_state = OutcomeState::Succeeded;
            receipt.outcome_reason_code = Some(ReasonCode::TargetConflict);
            tx.insert_receipt(&receipt)?;
            w.receipt = receipt;
            w.receipt_version = 0;
            w.update_attempt(tx, |attempt| attempt.state = ActionState::Acknowledged)
        })
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Acknowledged);

    // The attempt moves to reconcile-needed, then closes, with no receipt write in either step.
    world
        .run(&store, |w, tx| {
            w.update_attempt(tx, |attempt| attempt.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |task| task.state = TaskState::ReconcileNeeded)
        })
        .unwrap();
    world
        .run(&store, |w, tx| {
            w.update_attempt(tx, |attempt| attempt.state = ActionState::Succeeded)?;
            w.update_task(tx, |task| {
                task.state = TaskState::Running;
                task.active_action_id = None;
            })
        })
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::Succeeded);
    assert_eq!(world.task.state, TaskState::Running);
}

#[test]
fn a_no_effect_close_of_an_intent_keeps_its_claim_retained() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    let mut next = world.attempt.clone();
    next.state = ActionState::KnownNoEffect;
    let refused = store.immediate(|tx| {
        tx.insert_receipt(&closing_receipt(&world, AuthorityDisposition::Released))?;
        tx.update_action(&next, world.attempt_version)
    });
    assert_eq!(reason(refused), ReasonCode::InputAmbiguous);
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::IntentRecorded);

    store
        .immediate(|tx| {
            tx.insert_receipt(&closing_receipt(&world, AuthorityDisposition::Retained))?;
            tx.update_action(&next, world.attempt_version)
        })
        .unwrap();
    refresh(&store, &mut world);
    assert_eq!(world.attempt.state, ActionState::KnownNoEffect);
}
