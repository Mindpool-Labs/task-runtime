//! Quarantines, restore epochs, the recovery listings, and inference requests.

mod common;

use common::*;
use task_runtime_core::budget::Settlement;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::state::TaskState;
use task_runtime_store::{
    InferenceRequestRow, InferenceState, QuarantineRow, ReservationOwner, Store,
};

const RESTORE_1: &str = "restore_00000000000000000000000000000001";
const RESTORE_2: &str = "restore_00000000000000000000000000000002";

fn row(
    world: &World,
    quarantine_id: &str,
    reason: ReasonCode,
    epoch: Option<&str>,
) -> QuarantineRow {
    QuarantineRow {
        quarantine_id: id(quarantine_id),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        reason,
        restore_epoch: epoch.map(id),
        run_epoch: world.task.run_epoch,
        created_at: instant("2026-09-16T12:00:30.000+00:00"),
        cleared_at: None,
        cleared_by: None,
    }
}

fn begin_restore(store: &Store, epoch: &str) {
    store
        .immediate(|tx| {
            tx.begin_restore_epoch(&id(epoch), instant("2026-09-16T12:00:20.000+00:00"))
        })
        .unwrap();
}

#[test]
fn a_restore_epoch_is_recorded_once_and_the_newest_is_current() {
    let (_dir, store) = fresh();
    assert_eq!(store.read(|tx| tx.restore_epoch()).unwrap(), None);
    begin_restore(&store, RESTORE_1);
    begin_restore(&store, RESTORE_2);
    assert_eq!(
        store.read(|tx| tx.restore_epoch()).unwrap(),
        Some(id(RESTORE_2))
    );
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.begin_restore_epoch(&id(RESTORE_1), instant("2026-09-16T12:01:00.000+00:00"))
        })),
        ReasonCode::IdempotencyConflict
    );
    let database = store.database_epoch().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.begin_restore_epoch(&database, instant("2026-09-16T12:01:00.000+00:00"))
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_quarantine_names_its_task_epoch_and_restore() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut wrong_epoch = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedInflight,
        None,
    );
    wrong_epoch.run_epoch = 2;
    let with_restore = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedInflight,
        Some(RESTORE_1),
    );
    let restore_without_epoch = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_1),
    );
    let other_reason = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::PolicyChanged,
        None,
    );
    for (what, candidate) in [
        ("another epoch", wrong_epoch),
        ("an in-flight quarantine with a restore epoch", with_restore),
        (
            "a restore quarantine before any restore",
            restore_without_epoch,
        ),
        ("another reason", other_reason),
    ] {
        assert_eq!(
            reason(store.immediate(|tx| tx.quarantine(&candidate))),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
}

#[test]
fn a_repeated_quarantine_returns_the_open_one() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let first = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedInflight,
        None,
    );
    let again = row(
        &world,
        "quar_00000000000000000000000000000002",
        ReasonCode::QuarantinedInflight,
        None,
    );
    assert_eq!(
        store.immediate(|tx| tx.quarantine(&first)).unwrap(),
        (first.clone(), 0)
    );
    assert_eq!(
        store.immediate(|tx| tx.quarantine(&again)).unwrap(),
        (first.clone(), 0)
    );
    assert_eq!(
        store
            .read(|tx| tx.open_quarantines(&world.task.task_id))
            .unwrap(),
        vec![first.clone()]
    );
    // Cleared once, by a named principal.
    let at = instant("2026-09-16T12:02:00.000+00:00");
    assert_eq!(
        reason(store.immediate(|tx| tx.clear_quarantine(&first.quarantine_id, at, "", 0))),
        ReasonCode::InputAmbiguous
    );
    store
        .immediate(|tx| tx.clear_quarantine(&first.quarantine_id, at, "reconciler", 0))
        .unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.clear_quarantine(
            &first.quarantine_id,
            at,
            "reconciler",
            1
        ))),
        ReasonCode::StaleStateVersion
    );
    assert!(store
        .read(|tx| tx.list_open_quarantines())
        .unwrap()
        .is_empty());
    // After the clear, a new quarantine is a new row.
    assert_eq!(
        store.immediate(|tx| tx.quarantine(&again)).unwrap(),
        (again, 0)
    );
}

#[test]
fn a_new_restore_supersedes_the_open_restore_quarantine() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    begin_restore(&store, RESTORE_1);
    let first = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_1),
    );
    store.immediate(|tx| tx.quarantine(&first)).unwrap();
    let repeat = row(
        &world,
        "quar_00000000000000000000000000000002",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_1),
    );
    assert_eq!(
        store.immediate(|tx| tx.quarantine(&repeat)).unwrap().0,
        first
    );
    begin_restore(&store, RESTORE_2);
    let second = row(
        &world,
        "quar_00000000000000000000000000000003",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_2),
    );
    store.immediate(|tx| tx.quarantine(&second)).unwrap();
    let (superseded, _) = store
        .read(|tx| tx.get_quarantine(&first.quarantine_id))
        .unwrap()
        .unwrap();
    assert_eq!(
        superseded.cleared_by.as_deref(),
        Some(format!("superseded-by-restore:{RESTORE_2}").as_str())
    );
    assert_eq!(
        store
            .read(|tx| tx.open_quarantines(&world.task.task_id))
            .unwrap(),
        vec![second]
    );
}

#[test]
fn recovery_lists_rows_by_state() {
    let (_dir, store) = fresh();
    let world = World::dispatching(&store);
    store
        .read(|tx| {
            assert_eq!(
                tx.list_attempts_in_states(&[ActionState::Dispatching, ActionState::Acknowledged])?,
                vec![world.attempt.clone()]
            );
            assert!(tx
                .list_attempts_in_states(&[ActionState::Ready])?
                .is_empty());
            assert!(tx.list_attempts_in_states(&[])?.is_empty());
            assert_eq!(
                tx.list_tasks_in_states(&[TaskState::Running])?,
                vec![world.task.clone()]
            );
            assert_eq!(
                tx.list_approvals_in_state(ApprovalState::Consumed)?,
                vec![world.approval.clone()]
            );
            assert!(tx
                .list_approvals_in_state(ApprovalState::Approved)?
                .is_empty());
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Inference requests.

const INFERENCE: &str = "inf_00000000000000000000000000000001";

fn inference_placement(world: &World) -> PlacementDecisionRef {
    let mut placement = placement();
    placement.placement_ref_id = id("place_00000000000000000000000000000002");
    placement.task_id = world.task.task_id.clone();
    placement.action_or_inference_id = id(INFERENCE);
    placement.model_ref = Some("model/1".into());
    placement
}

fn request(world: &World) -> InferenceRequestRow {
    InferenceRequestRow {
        inference_id: id(INFERENCE),
        org_id: world.task.org_id.clone(),
        task_id: world.task.task_id.clone(),
        run_epoch: world.task.run_epoch,
        subject: "actor".into(),
        placement_ref_id: id("place_00000000000000000000000000000002"),
        model_ref: "model/1".into(),
        endpoint_ref: "endpoint/1".into(),
        context_digest: task_runtime_core::digest::Digest::sha256(b"prompt"),
        max_units: 2,
        grant_id: world.grant.grant_id.clone(),
        grant_version: world.grant.grant_version,
        reservation_id: id("res_00000000000000000000000000000009"),
        state: InferenceState::Reserved,
        created_at: instant("2026-09-16T12:00:10.000+00:00"),
        settled_at: None,
    }
}

fn reserve_inference(
    store: &Store,
    world: &World,
    request: &InferenceRequestRow,
) -> Result<(), task_runtime_store::StoreError> {
    let placement = inference_placement(world);
    store.immediate(|tx| {
        if tx.get_placement(&placement.placement_ref_id)?.is_none() {
            tx.insert_placement(&placement)?;
        }
        tx.insert_inference(request)?;
        tx.reserve(
            &ReservationOwner::Inference {
                inference_id: request.inference_id.clone(),
            },
            &request.reservation_id,
            &hard_cap("operations", request.max_units),
        )
        .map(|_| ())
    })
}

#[test]
fn an_inference_request_passes_the_gate_and_names_its_own_placement_and_grant() {
    let cases: Vec<(&str, Change<InferenceRequestRow>)> = vec![
        ("another epoch", Box::new(|r| r.run_epoch = 2)),
        (
            "another endpoint",
            Box::new(|r| r.endpoint_ref = "endpoint/2".into()),
        ),
        (
            "another model",
            Box::new(|r| r.model_ref = "model/2".into()),
        ),
        (
            "another grant",
            Box::new(|r| r.grant_id = id("grant_000000000000000000000000000000ff")),
        ),
        (
            "already settled",
            Box::new(|r| r.state = InferenceState::Settled),
        ),
        ("empty subject", Box::new(|r| r.subject.clear())),
    ];
    for (what, change) in cases {
        let (_dir, store) = fresh();
        let world = World::running(&store);
        let mut candidate = request(&world);
        change(&mut candidate);
        assert_eq!(
            reason(reserve_inference(&store, &world, &candidate)),
            ReasonCode::InputAmbiguous,
            "{what}"
        );
    }
    // A placement without a model admits no inference.
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut modelless = inference_placement(&world);
    modelless.model_ref = None;
    store
        .immediate(|tx| tx.insert_placement(&modelless))
        .unwrap();
    assert_eq!(
        reason(reserve_inference(&store, &world, &request(&world))),
        ReasonCode::InputAmbiguous
    );
    // A stopped lease closes the gate.
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world
        .run(&store, |w, tx| {
            w.update_lease(tx, |l| {
                l.stopped_at = Some(instant("2026-09-16T12:00:05.000+00:00"))
            })
        })
        .unwrap();
    assert_eq!(
        reason(reserve_inference(&store, &world, &request(&world))),
        ReasonCode::InputAmbiguous
    );
    // A quarantine closes it with its reason.
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let quarantine = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedInflight,
        None,
    );
    store
        .immediate(|tx| tx.quarantine(&quarantine).map(|_| ()))
        .unwrap();
    assert_eq!(
        reason(reserve_inference(&store, &world, &request(&world))),
        ReasonCode::QuarantinedInflight
    );
}

#[test]
fn an_unsettled_inference_keeps_its_hold_until_an_authoritative_settlement() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let request = request(&world);
    reserve_inference(&store, &world, &request).unwrap();
    assert_eq!(
        reason(reserve_inference(&store, &world, &request)),
        ReasonCode::IdempotencyConflict
    );
    store
        .immediate(|tx| tx.mark_inference_unknown(&request.inference_id, 0))
        .unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.mark_inference_unknown(&request.inference_id, 1))),
        ReasonCode::InputAmbiguous
    );
    let ledger = |store: &Store| {
        store
            .read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
            .unwrap()
            .unwrap()
            .ledger
    };
    assert_eq!(ledger(&store).reserved.get("operations"), 2);
    assert_eq!(
        store
            .read(|tx| tx.list_inference_in_state(InferenceState::Unknown))
            .unwrap()
            .len(),
        1
    );
    let at = instant("2026-09-16T12:00:40.000+00:00");
    store
        .immediate(|tx| {
            tx.settle(
                &request.reservation_id,
                &Settlement::Known(values("operations", 1)),
                at,
            )
        })
        .unwrap();
    assert_eq!(ledger(&store).reserved.get("operations"), 0);
    assert_eq!(ledger(&store).settled.get("operations"), 1);
    let (settled, _) = store
        .read(|tx| tx.get_inference(&request.inference_id))
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, InferenceState::Settled);
    assert_eq!(settled.settled_at, Some(at));
}

#[test]
fn an_inference_request_commits_only_with_its_reservation() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let placement = inference_placement(&world);
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.insert_placement(&placement)?;
            tx.insert_inference(&request(&world))
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_superseding_restore_quarantine_needs_a_free_identifier() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    begin_restore(&store, RESTORE_1);
    let first = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_1),
    );
    store.immediate(|tx| tx.quarantine(&first)).unwrap();
    begin_restore(&store, RESTORE_2);
    let reused = row(
        &world,
        "quar_00000000000000000000000000000001",
        ReasonCode::QuarantinedRestore,
        Some(RESTORE_2),
    );
    // A caller that treats the conflict as done still leaves the first quarantine open.
    let result = store.immediate(|tx| match tx.quarantine(&reused) {
        Err(task_runtime_store::StoreError::Reason(ReasonCode::IdempotencyConflict)) => Ok(true),
        other => other.map(|_| false),
    });
    assert!(result.unwrap());
    assert_eq!(
        store
            .read(|tx| tx.open_quarantines(&world.task.task_id))
            .unwrap(),
        vec![first]
    );
}

#[test]
fn a_zero_amount_on_an_unreserved_unit_does_not_block_its_later_charge() {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let request = request(&world);
    reserve_inference(&store, &world, &request).unwrap();
    let at = instant("2026-09-16T12:00:40.000+00:00");
    let first = BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".into(),
            amount: 1,
        },
        BudgetValue {
            unit: "tokens".into(),
            amount: 0,
        },
    ])
    .unwrap();
    store
        .immediate(|tx| tx.settle(&request.reservation_id, &Settlement::Known(first), at))
        .unwrap();
    store
        .immediate(|tx| {
            tx.settle(
                &request.reservation_id,
                &Settlement::Known(values("tokens", 50)),
                at,
            )
        })
        .unwrap();
    let settled = store
        .read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
        .unwrap()
        .unwrap()
        .ledger
        .settled;
    assert_eq!(settled.get("tokens"), 50);
    // A charged unit is still settled only once.
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.settle(
                &request.reservation_id,
                &Settlement::Known(values("tokens", 50)),
                at,
            )
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_inference_request_cannot_hold_more_units_than_the_canonical_integer_limit() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let placement = inference_placement(&world);
    for units in [9_007_199_254_740_992_u64, i64::MAX as u64] {
        let mut candidate = request(&world);
        candidate.max_units = units;
        let result: Result<(), _> = store.immediate(|tx| {
            tx.insert_placement(&placement)?;
            tx.insert_inference(&candidate)?;
            // The insert was accepted: report it, so the test sees the difference.
            Err(task_runtime_store::StoreError::Reason(
                ReasonCode::PolicyChanged,
            ))
        });
        assert_eq!(reason(result), ReasonCode::InputAmbiguous, "{units}");
    }
}
