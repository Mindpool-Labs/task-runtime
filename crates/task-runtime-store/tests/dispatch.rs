//! The execution authority chain of a task, the dispatch gate, and the rows that intent and the
//! dispatch marker need.

mod common;

use common::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::AcceptanceDecision;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::admission::AdmissionResult;
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::task_run::VersionedDigestRef;
use task_runtime_core::state::TaskState;
use task_runtime_store::{QuarantineRow, ReservationOwner, Store, Tx};

// ---------------------------------------------------------------------------------------------
// The chain.

/// A world seeded and validated, ready to start: the task is `Ready`.
fn ready_to_start(store: &Store) -> World {
    let mut world = World::new();
    world.run(store, |w, tx| w.seed(tx)).unwrap();
    world
        .run(store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Ready)
        })
        .unwrap();
    world
}

/// Starts the task with `change` applied to the admission, the lease, or the references.
fn start_with(
    store: &Store,
    world: &mut World,
    change: impl FnOnce(&mut World),
) -> Result<(), task_runtime_store::StoreError> {
    world.run(store, |w, tx| {
        change(w);
        tx.insert_admission_evidence(&w.admission)?;
        tx.insert_lease(&w.lease)?;
        let (profile, acceptance, admission, lease) = (
            w.profile_ref(),
            w.acceptance_ref(),
            w.admission_ref(),
            w.lease_ref(),
        );
        w.update_task(tx, |t| {
            t.state = TaskState::Running;
            t.run_epoch = 1;
            t.execution_profile_ref = Some(profile);
            t.execution_profile_acceptance_ref = Some(acceptance);
            t.execution_admission_ref = Some(admission);
            t.execution_lease_ref = Some(lease);
        })
    })
}

#[test]
fn a_task_starts_only_on_a_joined_chain_of_its_own_rows() {
    let cases: Vec<(&str, Change<World>)> = vec![
        (
            "denied admission",
            Box::new(|w| w.admission.admission_result = AdmissionResult::Denied),
        ),
        (
            "admission for another profile acceptance",
            Box::new(|w| {
                w.admission.execution_profile_acceptance_ref.version = 2;
                w.lease.execution_admission_ref = w.admission_ref();
            }),
        ),
        (
            "admission at another epoch",
            Box::new(|w| {
                w.admission.run_epoch = 2;
                w.lease.run_epoch = 2;
                w.lease.execution_admission_ref = w.admission_ref();
            }),
        ),
        (
            "withdrawn acceptance",
            Box::new(|w| {
                w.acceptance.decision = AcceptanceDecision::Withdrawn;
            }),
        ),
    ];
    for (what, change) in cases {
        let (_dir, store) = fresh();
        let mut world = ready_to_start(&store);
        assert_eq!(
            reason(start_with(&store, &mut world, change)),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
    // A lease bound to another admission is refused at its own insert.
    let (_dir, store) = fresh();
    let mut world = ready_to_start(&store);
    assert_eq!(
        reason(start_with(&store, &mut world, |w| {
            w.lease.execution_admission_ref.version = 1;
        })),
        ReasonCode::InputAmbiguous
    );
    // The references must name the rows' true digests.
    let (_dir, store) = fresh();
    let mut world = ready_to_start(&store);
    let result = world.run(&store, |w, tx| {
        tx.insert_admission_evidence(&w.admission)?;
        tx.insert_lease(&w.lease)?;
        let (profile, acceptance, admission) =
            (w.profile_ref(), w.acceptance_ref(), w.admission_ref());
        let mut lease = w.lease_ref();
        lease.digest = task_runtime_core::digest::Digest::sha256(b"other");
        w.update_task(tx, |t| {
            t.state = TaskState::Running;
            t.run_epoch = 1;
            t.execution_profile_ref = Some(profile);
            t.execution_profile_acceptance_ref = Some(acceptance);
            t.execution_admission_ref = Some(admission);
            t.execution_lease_ref = Some(lease);
        })
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

#[test]
fn a_lease_is_inserted_live_for_the_admitted_admission_of_its_epoch() {
    let (_dir, store) = fresh();
    let mut world = ready_to_start(&store);
    world
        .run(&store, |w, tx| tx.insert_admission_evidence(&w.admission))
        .unwrap();
    let mut drained = world.lease.clone();
    drained.drain_state = DrainState::Requested;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_lease(&drained))),
        ReasonCode::InputAmbiguous
    );
    let mut other_epoch = world.lease.clone();
    other_epoch.run_epoch = 2;
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_lease(&other_epoch))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_admission_takes_a_new_run_epoch() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut again = world.admission.clone();
    again.admission_id = id("adm_00000000000000000000000000000002");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_admission_evidence(&again))),
        ReasonCode::InputAmbiguous
    );
    again.run_epoch = 2;
    store
        .immediate(|tx| tx.insert_admission_evidence(&again))
        .unwrap();
}

#[test]
fn execution_references_change_only_with_a_new_run_epoch_on_a_new_chain() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    // Another admission reference at the same epoch.
    let mut other = world.admission_ref();
    other.version = 3;
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.execution_admission_ref = Some(other.clone()))
        })),
        ReasonCode::InputAmbiguous
    );
    // A raised epoch whose references still name the old epoch's rows.
    assert_eq!(
        reason(world.run(&store, |w, tx| w.update_task(tx, |t| t.run_epoch = 2))),
        ReasonCode::InputAmbiguous
    );
    // A resume: a new admission and lease at epoch 2, and the references that name them.
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedDependency)?;
            w.admission.admission_id = id("adm_00000000000000000000000000000002");
            w.admission.run_epoch = 2;
            tx.insert_admission_evidence(&w.admission)?;
            w.lease.lease_id = id("lease_00000000000000000000000000000002");
            w.lease.run_epoch = 2;
            w.lease.execution_admission_ref = w.admission_ref();
            w.lease_version = 0;
            tx.insert_lease(&w.lease)?;
            let (admission, lease) = (w.admission_ref(), w.lease_ref());
            w.update_task(tx, |t| {
                t.state = TaskState::Running;
                t.run_epoch = 2;
                t.execution_admission_ref = Some(admission);
                t.execution_lease_ref = Some(lease);
            })
        })
        .unwrap();
}

#[test]
fn the_epoch_does_not_change_while_an_intent_is_open() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    let result = world.run(&store, |w, tx| {
        w.admission.admission_id = id("adm_00000000000000000000000000000002");
        w.admission.run_epoch = 2;
        tx.insert_admission_evidence(&w.admission)?;
        w.lease.lease_id = id("lease_00000000000000000000000000000002");
        w.lease.run_epoch = 2;
        w.lease.execution_admission_ref = w.admission_ref();
        w.lease_version = 0;
        tx.insert_lease(&w.lease)?;
        let (admission, lease) = (w.admission_ref(), w.lease_ref());
        w.update_task(tx, |t| {
            t.run_epoch = 2;
            t.execution_admission_ref = Some(admission);
            t.execution_lease_ref = Some(lease);
        })
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

// ---------------------------------------------------------------------------------------------
// Approval and intent.

#[test]
fn an_attempt_waits_for_approval_only_with_a_stored_request() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world.run(&store, |w, tx| w.propose(tx)).unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::ApprovalPending)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_approval_answers_a_stored_request_for_its_waiting_attempt() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world.run(&store, |w, tx| w.propose(tx)).unwrap();
    // No request yet.
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_approval(&world.approval))),
        ReasonCode::InputAmbiguous
    );
    world.run(&store, |w, tx| w.request_approval(tx)).unwrap();
    let mut other_nonce = world.approval.clone();
    other_nonce.nonce = "nonce-2".into();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_approval(&other_nonce))),
        ReasonCode::InputAmbiguous
    );
    let other_scope = approval_for("op_00000000000000000000000000000002");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_approval(&other_scope))),
        ReasonCode::InputAmbiguous
    );
    let mut consumed = world.approval.clone();
    consumed.state = ApprovalState::Consumed;
    consumed.consumed_by_claim = Some(world.attempt.claim_id.clone());
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_approval(&consumed))),
        ReasonCode::InputAmbiguous
    );
    world.run(&store, |w, tx| w.approve(tx)).unwrap();
}

#[test]
fn an_attempt_takes_only_an_approved_approval_of_its_own_binding() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world
        .run(&store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    // A reference to an approval that is not stored.
    let result = world.run(&store, |w, tx| {
        let digest = w.approval.binding_digest.clone();
        w.update_attempt(tx, |a| {
            a.state = ActionState::Ready;
            a.approval_ref = Some(task_runtime_core::records::approval::ApprovalRecordRef {
                id: id("apr_000000000000000000000000000000ff"),
                version: 1,
                digest: digest.clone(),
            });
            a.approval_binding_digest = digest;
        })
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
    // The stored approval with another binding digest on the attempt.
    let result = world.run(&store, |w, tx| {
        tx.insert_approval(&w.approval)?;
        let reference = task_runtime_core::records::approval::ApprovalRecordRef {
            id: w.approval.approval_id.clone(),
            version: 1,
            digest: w.approval.binding_digest.clone(),
        };
        w.update_attempt(tx, |a| {
            a.state = ActionState::Ready;
            a.approval_ref = Some(reference);
        })
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

/// Runs the intent step with one piece left out or changed.
fn intent_without(store: &Store, part: &str) -> task_runtime_core::reason::ReasonCode {
    let mut world = World::ready(store);
    reason(world.run(store, |w, tx: &mut Tx<'_>| {
        let owner = ReservationOwner::Attempt {
            action_id: w.attempt.action_id.clone(),
            attempt_id: w.attempt.attempt_id.clone(),
        };
        if part != "reservation" {
            tx.reserve(
                &owner,
                &w.attempt.budget_reservation_id,
                &hard_cap("operations", 1),
            )?;
        }
        if part != "claim" {
            tx.insert_claim_for(&w.attempt)?;
        }
        if part != "consumption" {
            let mut consumed = w.approval.clone();
            consumed.state = ApprovalState::Consumed;
            consumed.consumed_by_claim = Some(w.attempt.claim_id.clone());
            tx.update_approval(&consumed, 0)?;
        }
        w.update_attempt(tx, |a| a.state = ActionState::IntentRecorded)
    }))
}

#[test]
fn intent_needs_its_claim_reservation_and_consumed_approval() {
    for part in ["reservation", "claim", "consumption"] {
        let (_dir, store) = fresh();
        assert_eq!(
            intent_without(&store, part),
            ReasonCode::InputAmbiguous,
            "{part}"
        );
    }
}

#[test]
fn a_claim_or_a_consumption_commits_only_with_an_intent() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    assert_eq!(
        reason(world.run(&store, |w, tx| tx.insert_claim_for(&w.attempt))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            tx.insert_claim_for(&w.attempt)?;
            let mut consumed = w.approval.clone();
            consumed.state = ApprovalState::Consumed;
            consumed.consumed_by_claim = Some(w.attempt.claim_id.clone());
            tx.update_approval(&consumed, 0)
        })),
        ReasonCode::InputAmbiguous
    );
    // A claim for one scope is recorded once.
    world.run(&store, |w, tx| w.intent(tx)).unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| tx.insert_claim_for(&w.attempt))),
        ReasonCode::IdempotencyConflict
    );
    let mut scope = world.attempt.clone();
    scope.claim_scope.task_id = id("task_00000000000000000000000000000002");
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_claim_for(&scope))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_approval_is_consumed_only_by_the_claim_of_its_scope() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let result = world.run(&store, |w, tx| {
        let owner = ReservationOwner::Attempt {
            action_id: w.attempt.action_id.clone(),
            attempt_id: w.attempt.attempt_id.clone(),
        };
        tx.reserve(
            &owner,
            &w.attempt.budget_reservation_id,
            &hard_cap("operations", 1),
        )?;
        tx.insert_claim_for(&w.attempt)?;
        let mut consumed = w.approval.clone();
        consumed.state = ApprovalState::Consumed;
        consumed.consumed_by_claim = Some(id("claim_000000000000000000000000000000ff"));
        tx.update_approval(&consumed, 0)
    });
    assert_eq!(reason(result), ReasonCode::InputAmbiguous);
}

// ---------------------------------------------------------------------------------------------
// The gate and the marker.

fn quarantine(world: &World, reason: ReasonCode, restore_epoch: Option<&str>) -> QuarantineRow {
    QuarantineRow {
        quarantine_id: id("quar_00000000000000000000000000000001"),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason,
        restore_epoch: restore_epoch.map(id),
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    }
}

#[test]
fn the_marker_needs_the_gate_and_a_snapshot_of_the_current_rows() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    // A snapshot naming another lease version.
    let mut stale = world.snapshot();
    stale.execution_lease_ref.version = 4;
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| {
                a.state = ActionState::Dispatching;
                a.dispatch_authority_snapshot = Some(stale.clone());
                a.dispatch_started_at = Some(instant("2026-09-16T12:00:01.000+00:00"));
            })
        })),
        ReasonCode::InputAmbiguous
    );
    // A drained lease.
    let mut drained = world.clone();
    drained
        .run(&store, |w, tx| {
            w.update_lease(tx, |l| {
                l.drain_state = DrainState::Requested;
                l.drain_requested_at = Some(instant("2026-09-16T12:00:40.000+00:00"));
            })
        })
        .unwrap();
    assert_eq!(
        reason(drained.run(&store, |w, tx| w.mark(tx))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_withdrawal_committed_first_denies_the_marker() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    let withdrawn = task_runtime_core::profile::withdraw(
        &world.acceptance,
        ReasonCode::ProfileWithdrawn,
        "operator",
        instant("2026-09-16T12:00:50.000+00:00"),
        id("acc_00000000000000000000000000000002"),
    )
    .unwrap();
    store
        .immediate(|tx| tx.insert_acceptance(&withdrawn))
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| w.mark(tx))),
        ReasonCode::ProfileWithdrawn
    );
}

#[test]
fn a_quarantine_denies_intent_and_marker_with_its_reason() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let row = quarantine(&world, ReasonCode::QuarantinedInflight, None);
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| w.intent(tx))),
        ReasonCode::QuarantinedInflight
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
    world.run(&store, |w, tx| w.intent(tx)).unwrap();
}

#[test]
fn after_a_restore_only_a_new_epoch_reopens_dispatch() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    store
        .immediate(|tx| {
            tx.begin_restore_epoch(
                &id("restore_00000000000000000000000000000001"),
                instant("2026-09-16T12:00:20.000+00:00"),
            )
        })
        .unwrap();
    let row = quarantine(
        &world,
        ReasonCode::QuarantinedRestore,
        Some("restore_00000000000000000000000000000001"),
    );
    store
        .immediate(|tx| tx.quarantine(&row).map(|_| ()))
        .unwrap();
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
    // Cleared, but the task is still at the epoch the restore quarantined.
    assert_eq!(
        reason(world.run(&store, |w, tx| w.mark(tx))),
        ReasonCode::QuarantinedRestore
    );
}

#[test]
fn a_marker_is_refused_for_an_attempt_on_another_acceptance() {
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    let mut snapshot = world.snapshot();
    snapshot.execution_profile_acceptance_ref = VersionedDigestRef {
        version: 9,
        ..world.acceptance_ref()
    };
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| {
                a.state = ActionState::Dispatching;
                a.dispatch_authority_snapshot = Some(snapshot.clone());
                a.dispatch_started_at = Some(instant("2026-09-16T12:00:01.000+00:00"));
            })
        })),
        ReasonCode::InputAmbiguous
    );
}

// ---------------------------------------------------------------------------------------------
// Receipts and outcomes.

#[test]
fn outcomes_need_a_matching_receipt() {
    use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::Acknowledged)
        })),
        ReasonCode::InputAmbiguous,
        "acknowledged without a receipt"
    );
    drop(world);
    // A rejected acknowledgement reaches Failed through Acknowledged.
    let (_dir, store) = fresh();
    let mut rejected = World::dispatching(&store);
    rejected
        .run(&store, |w, tx| {
            w.receipt.acknowledgement_state = AckState::Rejected;
            w.receipt.outcome_state = OutcomeState::Failed;
            w.receipt.outcome_reason_code = Some(ReasonCode::TargetConflict);
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::Acknowledged)?;
            w.update_attempt(tx, |a| a.state = ActionState::Failed)?;
            w.update_task(tx, |t| t.active_action_id = None)
        })
        .unwrap();
    // A rejection is never a success, and an acceptance never known no-effect.
    let (_dir, store) = fresh();
    let mut wrong = World::dispatching(&store);
    assert_eq!(
        reason(wrong.run(&store, |w, tx| {
            w.receipt.acknowledgement_state = AckState::Rejected;
            w.receipt.outcome_state = OutcomeState::Succeeded;
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::Acknowledged)?;
            w.update_attempt(tx, |a| a.state = ActionState::Succeeded)
        })),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(wrong.run(&store, |w, tx| {
            w.receipt.acknowledgement_state = AckState::Accepted;
            w.receipt.outcome_state = OutcomeState::KnownNoEffect;
            w.receipt.outcome_reason_code = Some(ReasonCode::PreDispatchCheckDenied);
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::KnownNoEffect)?;
            w.update_task(tx, |t| t.active_action_id = None)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_attempt_has_one_receipt() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    let mut second = world.receipt.clone();
    second.receipt_id = id("rcpt_00000000000000000000000000000009");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_receipt(&second))),
        ReasonCode::IdempotencyConflict
    );
}

#[test]
fn an_approval_answers_only_a_request_with_its_nonce() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world.request.nonce = "nonce-2".into();
    world
        .run(&store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_approval(&world.approval))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_consumed_approval_does_not_carry_into_a_new_run_epoch() {
    use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
    let (_dir, store) = fresh();
    let mut world = World::intended(&store);
    // The final check before the marker denies the attempt.
    world
        .run(&store, |w, tx| {
            w.receipt.acknowledgement_state = AckState::Unknown;
            w.receipt.outcome_state = OutcomeState::KnownNoEffect;
            w.receipt.outcome_reason_code = Some(ReasonCode::PreDispatchCheckDenied);
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::KnownNoEffect)
        })
        .unwrap();
    // The task resumes into run epoch 2.
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedDependency)?;
            w.admission.admission_id = id("adm_00000000000000000000000000000002");
            w.admission.run_epoch = 2;
            tx.insert_admission_evidence(&w.admission)?;
            w.lease.lease_id = id("lease_00000000000000000000000000000002");
            w.lease.run_epoch = 2;
            w.lease.execution_admission_ref = w.admission_ref();
            w.lease_version = 0;
            tx.insert_lease(&w.lease)?;
            let (admission, lease) = (w.admission_ref(), w.lease_ref());
            w.update_task(tx, |t| {
                t.state = TaskState::Running;
                t.run_epoch = 2;
                t.execution_admission_ref = Some(admission);
                t.execution_lease_ref = Some(lease);
            })
        })
        .unwrap();
    // A retry in Ready that reuses the epoch 1 approval is refused.
    let mut retry = world.attempt.clone();
    retry.attempt_id = id("att_00000000000000000000000000000002");
    retry.budget_reservation_id = id("res_00000000000000000000000000000002");
    retry.run_epoch = 2;
    retry.state = ActionState::Ready;
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&retry))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn intent_needs_the_claim_of_its_own_scope() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world.run(&store, |w, tx| w.succeed(tx)).unwrap();
    // A second action of the task with the same operation finds the first action's claim.
    let mut second = World::new();
    second.task = world.task.clone();
    second.attempt.action_id = id("act_00000000000000000000000000000002");
    second.attempt.attempt_id = id("att_00000000000000000000000000000002");
    second.attempt.claim_id = id("claim_00000000000000000000000000000002");
    second.attempt.budget_reservation_id = id("res_00000000000000000000000000000002");
    second.attempt.execution_profile_acceptance_ref = world.acceptance_ref();
    second.attempt.grant_ref = world.attempt.grant_ref.clone();
    second.attempt.policy_ref = world.attempt.policy_ref.clone();
    second.request.approval_id = id("apr_00000000000000000000000000000002");
    second.request.action_id = second.attempt.action_id.clone();
    second.request.attempt_id = second.attempt.attempt_id.clone();
    second
        .run(&store, |w, tx| {
            w.propose(tx)?;
            w.update_attempt(tx, |a| a.state = ActionState::Ready)
        })
        .unwrap();
    assert_eq!(
        reason(second.run(&store, |w, tx| w.intent(tx))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_run_epoch_holds_one_lease() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut second = world.lease.clone();
    second.lease_id = id("lease_00000000000000000000000000000009");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_lease(&second))),
        ReasonCode::InputAmbiguous
    );
}
