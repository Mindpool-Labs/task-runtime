//! Task and attempt state changes: the machine's edges, the data the store derives for each
//! event, cancellation, terminal states, and the checks on a transaction's final rows.

mod common;

use common::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{AckState, AuthorityDisposition, OutcomeState};
use task_runtime_core::state::TaskState;
use task_runtime_store::Store;

fn cancel_request(
    world: &mut World,
) -> impl FnOnce(&mut task_runtime_core::records::task_run::TaskRun) {
    let _ = world;
    |task| {
        task.cancel_requested_at = Some(instant("2026-09-16T12:10:00.000+00:00"));
        task.cancel_requested_by = Some("operator".into());
    }
}

#[test]
fn a_task_is_inserted_only_in_created() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    world.run(&store, |w, tx| w.seed(tx)).unwrap();
    for (what, change) in [
        (
            "ready",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| {
                t.state = TaskState::Ready
            }) as Box<dyn Fn(&mut _)>,
        ),
        (
            "version",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| t.state_version = 1),
        ),
        (
            "epoch",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| t.run_epoch = 1),
        ),
        (
            "active action",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| {
                t.active_action_id = Some(id("act_00000000000000000000000000000001"))
            }),
        ),
        (
            "unknown context",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| {
                t.context_refs = vec![id("ctx_000000000000000000000000000000ff")]
            }),
        ),
    ] {
        let mut other = task();
        other.task_id = id("task_00000000000000000000000000000002");
        other.context_refs = vec![];
        change(&mut other);
        assert_eq!(
            reason(store.immediate(|tx| tx.insert_task(&other))),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
}

#[test]
fn a_task_state_follows_one_machine_edge_per_update() {
    let (_dir, store) = fresh();
    let mut world = World::new();
    world.run(&store, |w, tx| w.seed(tx)).unwrap();
    // Created cannot skip to Running, even with the whole chain.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Running)
        })),
        ReasonCode::InputAmbiguous
    );
    // A non-state update in a state with no self edge is allowed.
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| {
                t.updated_at = instant("2026-09-16T12:00:30.000+00:00")
            })
        })
        .unwrap();
    world.run(&store, |w, tx| w.start(tx)).unwrap();
    for (what, state) in [
        ("back to ready", TaskState::Ready),
        (
            "to reconcile without an ambiguous attempt",
            TaskState::ReconcileNeeded,
        ),
        ("to created", TaskState::Created),
    ] {
        assert_eq!(
            reason(world.run(&store, |w, tx| w.update_task(tx, |t| t.state = state))),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedDependency)
        })
        .unwrap();
}

#[test]
fn a_terminal_task_never_changes() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Failed)
        })
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| {
                t.updated_at = instant("2026-09-16T13:00:00.000+00:00")
            })
        })),
        ReasonCode::InputAmbiguous
    );
    let request = {
        let mut w = world.clone();
        cancel_request(&mut w)
    };
    assert_eq!(
        reason(world.run(&store, |w, tx| w.update_task(tx, request))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_cancellation_is_recorded_once_with_its_subject() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| {
                t.cancel_requested_at = Some(instant("2026-09-16T12:10:00.000+00:00"))
            })
        })),
        ReasonCode::InputAmbiguous
    );
    // Cancelled needs a recorded request.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Cancelled)
        })),
        ReasonCode::InputAmbiguous
    );
    let request = cancel_request(&mut world.clone());
    world
        .run(&store, |w, tx| w.update_task(tx, request))
        .unwrap();
    for (what, change) in [
        (
            "cleared",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| {
                t.cancel_requested_at = None;
                t.cancel_requested_by = None;
            }) as Box<dyn Fn(&mut _)>,
        ),
        (
            "restated",
            Box::new(|t: &mut task_runtime_core::records::task_run::TaskRun| {
                t.cancel_requested_by = Some("someone-else".into());
            }),
        ),
    ] {
        assert_eq!(
            reason(world.run(&store, |w, tx| w.update_task(tx, |t| change(t)))),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Cancelled)
        })
        .unwrap();
}

/// Moves a dispatched attempt and its task to `ReconcileNeeded`.
fn reconciling(store: &Store) -> World {
    let mut world = World::dispatching(store);
    world
        .run(store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |t| t.state = TaskState::ReconcileNeeded)
        })
        .unwrap();
    world
}

#[test]
fn a_task_with_an_ambiguous_attempt_cannot_be_cancelled() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    let request = cancel_request(&mut world.clone());
    world
        .run(&store, |w, tx| w.update_task(tx, request))
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Cancelled)
        })),
        ReasonCode::InputAmbiguous
    );
    // Paused while the attempt is in flight, the task still cannot be cancelled.
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedDependency)
        })
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Cancelled)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_paused_task_whose_attempt_turns_ambiguous_needs_reconciliation() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedDependency)
        })
        .unwrap();
    world
        .run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::ReconcileNeeded)?;
            w.update_task(tx, |t| t.state = TaskState::ReconcileNeeded)
        })
        .unwrap();
    // Reconciled without fresh authority: back to paused.
    world
        .run(&store, |w, tx| {
            w.receipt.outcome_state = OutcomeState::Succeeded;
            w.receipt.outcome_reason_code = Some(ReasonCode::OutcomeUnknown);
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::Succeeded)?;
            w.update_task(tx, |t| {
                t.state = TaskState::PausedDependency;
                t.active_action_id = None;
            })
        })
        .unwrap();
}

#[test]
fn a_reconciled_task_closes_as_cancelled_only_with_a_recorded_request() {
    let (_dir, store) = fresh();
    let mut world = reconciling(&store);
    let close = |w: &mut World, tx: &mut task_runtime_store::Tx<'_>, to: TaskState| {
        w.receipt.outcome_state = OutcomeState::Failed;
        w.receipt.outcome_reason_code = Some(ReasonCode::TargetDenied);
        tx.insert_receipt(&w.receipt)?;
        w.update_attempt(tx, |a| a.state = ActionState::Failed)?;
        w.update_task(tx, |t| {
            t.state = to;
            t.active_action_id = None;
        })
    };
    assert_eq!(
        reason(world.run(&store, |w, tx| close(w, tx, TaskState::Cancelled))),
        ReasonCode::InputAmbiguous
    );
    let request = cancel_request(&mut world.clone());
    world
        .run(&store, |w, tx| w.update_task(tx, request))
        .unwrap();
    assert_eq!(
        reason(world.run(&store, |w, tx| close(w, tx, TaskState::Running))),
        ReasonCode::InputAmbiguous
    );
    world
        .run(&store, |w, tx| close(w, tx, TaskState::Cancelled))
        .unwrap();
}

#[test]
fn a_task_and_its_attempts_agree_at_commit() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    // An attempt in ReconcileNeeded with its task still Running.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::ReconcileNeeded)
        })),
        ReasonCode::InputAmbiguous
    );
    // A sent attempt under a task that is not running, paused, or reconciling.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::PausedApproval)
        })),
        ReasonCode::InputAmbiguous
    );
    // A terminal task with an open attempt.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Failed)
        })),
        ReasonCode::InputAmbiguous
    );
    // The active action must name the open attempt.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.active_action_id = None)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_task_holds_at_most_one_open_action() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let mut second = world.attempt.clone();
    second.action_id = id("act_00000000000000000000000000000002");
    second.attempt_id = id("att_00000000000000000000000000000002");
    second.operation_id = id("op_00000000000000000000000000000002");
    second.claim_scope.operation_id = second.operation_id.clone();
    second.claim_id = id("claim_00000000000000000000000000000002");
    second.budget_reservation_id = id("res_00000000000000000000000000000002");
    second.approval_ref = None;
    second.state = ActionState::Proposed;
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&second))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_attempt_is_inserted_only_as_a_first_proposal_or_a_retry() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    let base = world.attempt.clone();
    for (what, change) in [
        (
            "ready",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.state = ActionState::Ready
                },
            ) as Box<dyn Fn(&mut _)>,
        ),
        (
            "dispatching",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.state = ActionState::Dispatching
                },
            ),
        ),
        (
            "another epoch",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| a.run_epoch = 2,
            ),
        ),
        (
            "another acceptance",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.execution_profile_acceptance_ref.version = 2
                },
            ),
        ),
        (
            "another task's grant",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.grant_ref.id = id("grant_000000000000000000000000000000ff")
                },
            ),
        ),
        (
            "a grant digest the grant does not carry",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.grant_ref.digest = task_runtime_core::digest::Digest::sha256(b"other")
                },
            ),
        ),
        (
            "a policy digest the policy does not carry",
            Box::new(
                |a: &mut task_runtime_core::records::action_intent::ActionIntent| {
                    a.policy_ref.digest = task_runtime_core::digest::Digest::sha256(b"other")
                },
            ),
        ),
    ] {
        let mut next = base.clone();
        change(&mut next);
        assert_eq!(
            reason(world.run(&store, |w, tx| {
                tx.insert_action(&next)?;
                let action = next.action_id.clone();
                w.update_task(tx, |t| t.active_action_id = Some(action))
            })),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
}

/// Closes the attempt before intent, with its receipt, and clears the active action.
fn denied_before_intent(store: &Store, world: &mut World) {
    world
        .run(store, |w, tx| {
            w.receipt.acknowledgement_state = AckState::Unknown;
            w.receipt.outcome_state = OutcomeState::KnownNoEffect;
            w.receipt.outcome_reason_code = Some(ReasonCode::PreDispatchInterrupted);
            w.receipt.claim_disposition = AuthorityDisposition::Released;
            w.receipt.approval_disposition = AuthorityDisposition::Released;
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::KnownNoEffect)
        })
        .unwrap();
}

#[test]
fn an_attempt_denied_before_intent_closes_with_its_receipt() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    // Without a receipt the move is refused.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.state = ActionState::KnownNoEffect)
        })),
        ReasonCode::InputAmbiguous
    );
    // A receipt that claims a retained claim, when no claim exists, is refused.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.receipt.outcome_state = OutcomeState::KnownNoEffect;
            w.receipt.outcome_reason_code = Some(ReasonCode::PreDispatchCheckDenied);
            w.receipt.claim_disposition = AuthorityDisposition::Retained;
            w.receipt.approval_disposition = AuthorityDisposition::Released;
            tx.insert_receipt(&w.receipt)?;
            w.update_attempt(tx, |a| a.state = ActionState::KnownNoEffect)
        })),
        ReasonCode::InputAmbiguous
    );
    denied_before_intent(&store, &mut world);
    // A closed attempt never changes.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_attempt(tx, |a| {
                a.intent_recorded_at = instant("2026-09-16T12:30:00.000+00:00")
            })
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_retry_keeps_the_logical_action_and_starts_after_known_no_effect() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    // A retry that needs a new approval: no approval reference, waiting for approval.
    let mut retry = world.attempt.clone();
    retry.attempt_id = id("att_00000000000000000000000000000000");
    retry.budget_reservation_id = id("res_00000000000000000000000000000002");
    retry.state = ActionState::ApprovalPending;
    retry.approval_ref = None;
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&retry))),
        ReasonCode::InputAmbiguous,
        "not before the prior attempt is known no-effect"
    );
    denied_before_intent(&store, &mut world);
    let mut changed = retry.clone();
    changed.canonical_parameters =
        serde_json::from_value(serde_json::json!({"change_number": 18})).unwrap();
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&changed))),
        ReasonCode::InputAmbiguous,
        "a changed payload is a new action"
    );
    let mut same_reservation = retry.clone();
    same_reservation.budget_reservation_id = world.attempt.budget_reservation_id.clone();
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&same_reservation))),
        ReasonCode::InputAmbiguous,
        "a retry takes a new reservation"
    );
    // The first approval was never consumed, so a retry in Ready that names it is refused.
    let mut reusing = retry.clone();
    reusing.state = ActionState::Ready;
    reusing.approval_ref = world.attempt.approval_ref.clone();
    assert_eq!(
        reason(world.run(&store, |_, tx| tx.insert_action(&reusing))),
        ReasonCode::InputAmbiguous,
        "an unconsumed approval"
    );
    world.run(&store, |_, tx| tx.insert_action(&retry)).unwrap();
    store
        .read(|tx| {
            // The retry sorts before the first attempt by identifier and still is the current one.
            assert_eq!(tx.get_action(&retry.action_id)?, Some(retry.clone()));
            assert_eq!(tx.list_attempts(&retry.action_id)?.len(), 2);
            Ok(())
        })
        .unwrap();
}

#[test]
fn every_attempt_of_a_task_is_listed_in_insertion_order() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    denied_before_intent(&store, &mut world);
    // A second action opens and is cancelled before the first action is retried.
    let mut other = world.attempt.clone();
    other.action_id = id("act_00000000000000000000000000000002");
    other.attempt_id = id("att_00000000000000000000000000000003");
    other.operation_id = id("op_00000000000000000000000000000002");
    other.claim_id = id("claim_00000000000000000000000000000002");
    other.claim_scope.operation_id = other.operation_id.clone();
    other.budget_reservation_id = id("res_00000000000000000000000000000003");
    other.state = ActionState::Proposed;
    other.approval_ref = None;
    other.request_idempotency_key = "request-2".into();
    world
        .run(&store, |w, tx| {
            tx.insert_action(&other)?;
            let action = other.action_id.clone();
            w.update_task(tx, |t| t.active_action_id = Some(action))
        })
        .unwrap();
    world
        .run(&store, |w, tx| {
            let mut cancelled = other.clone();
            cancelled.state = ActionState::Cancelled;
            tx.update_action(&cancelled, 0)?;
            w.update_task(tx, |t| t.active_action_id = None)
        })
        .unwrap();
    let mut retry = world.attempt.clone();
    retry.attempt_id = id("att_00000000000000000000000000000002");
    retry.budget_reservation_id = id("res_00000000000000000000000000000002");
    retry.state = ActionState::ApprovalPending;
    retry.approval_ref = None;
    world
        .run(&store, |w, tx| {
            tx.insert_action(&retry)?;
            let action = retry.action_id.clone();
            w.update_task(tx, |t| t.active_action_id = Some(action))
        })
        .unwrap();
    store
        .read(|tx| {
            let listed: Vec<_> = tx
                .list_task_attempts(&world.task.task_id)?
                .into_iter()
                .map(|attempt| attempt.attempt_id)
                .collect();
            assert_eq!(
                listed,
                vec![
                    world.attempt.attempt_id.clone(),
                    other.attempt_id.clone(),
                    retry.attempt_id.clone()
                ]
            );
            // The current-attempt listing shows one row for each action.
            assert_eq!(tx.list_actions(&world.task.task_id)?.len(), 2);
            Ok(())
        })
        .unwrap();
}

#[test]
fn an_attempt_spends_only_a_grant_its_task_lists() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    let mut unlisted = world.grant.clone();
    unlisted.grant_id = id("grant_00000000000000000000000000000002");
    unlisted.grant_digest = unlisted.digest().unwrap();
    store.immediate(|tx| tx.insert_grant(&unlisted)).unwrap();
    let mut attempt = world.attempt.clone();
    attempt.grant_ref.id = unlisted.grant_id.clone();
    attempt.grant_ref.digest = unlisted.grant_digest.clone();
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            tx.insert_action(&attempt)?;
            let action = attempt.action_id.clone();
            w.update_task(tx, |t| t.active_action_id = Some(action))
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_task_ends_only_after_its_open_attempt_closes() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_task(tx, |t| t.state = TaskState::Failed)
        })),
        ReasonCode::InputAmbiguous
    );
    denied_before_intent(&store, &mut world);
    world
        .run(&store, |w, tx| {
            w.update_task(tx, |t| {
                t.state = TaskState::Failed;
                t.active_action_id = None;
            })
        })
        .unwrap();
}
