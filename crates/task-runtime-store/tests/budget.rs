//! Budget ledgers and reservations: created from grants, changed only by the core arithmetic,
//! and settled against the attempt's receipt.

mod common;

use common::*;
use rusqlite::Connection;
use task_runtime_core::budget::{BudgetMode, ReservationRequest, Settlement};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{OutcomeState, ReservationDisposition};
use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
use task_runtime_store::{ReservationOwner, Store};

fn two_units(operations: u64, requests: u64) -> BudgetValues {
    BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".into(),
            amount: operations,
        },
        BudgetValue {
            unit: "requests".into(),
            amount: requests,
        },
    ])
    .unwrap()
}

fn owner(world: &World) -> ReservationOwner {
    ReservationOwner::Attempt {
        action_id: world.attempt.action_id.clone(),
        attempt_id: world.attempt.attempt_id.clone(),
    }
}

#[test]
fn a_ledger_is_created_from_its_stored_grant() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let stored = store
        .read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.ledger.limits, world.grant.budget_limits);
    assert_eq!(stored.grant_version, 1);
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_ledger_for(&world.grant))),
        ReasonCode::IdempotencyConflict
    );
    let mut unstored = world.grant.clone();
    unstored.grant_id = id("grant_00000000000000000000000000000002");
    unstored.grant_digest = unstored.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_ledger_for(&unstored))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_reissue_moves_the_ledger_to_a_greater_stored_version_of_the_grant() {
    let (_dir, store) = fresh();
    let world = World::intended(&store);
    let mut reissued = world.grant.clone();
    reissued.grant_version = 2;
    reissued.budget_limits = values("operations", 9);
    reissued.grant_digest = reissued.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.reissue_ledger(&reissued, 1))),
        ReasonCode::InputAmbiguous,
        "not stored"
    );
    let mut other_task = reissued.clone();
    other_task.task_id = id("task_00000000000000000000000000000002");
    other_task.grant_digest = other_task.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_grant(&other_task))),
        ReasonCode::InputAmbiguous,
        "a new version keeps the task"
    );
    store.immediate(|tx| tx.insert_grant(&reissued)).unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.reissue_ledger(&reissued, 0))),
        ReasonCode::StaleStateVersion
    );
    store
        .immediate(|tx| tx.reissue_ledger(&reissued, 1))
        .unwrap();
    let stored = store
        .read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.grant_version, 2);
    assert_eq!(stored.ledger.limits, values("operations", 9));
    assert_eq!(stored.ledger.reserved.get("operations"), 1);
    assert_eq!(
        reason(store.immediate(|tx| tx.reissue_ledger(&world.grant, 2))),
        ReasonCode::InputAmbiguous,
        "never back to an earlier version"
    );
}

#[test]
fn a_reservation_needs_its_ready_attempt_and_the_ledger_at_its_grant_version() {
    let (_dir, store) = fresh();
    let mut world = World::ready(&store);
    let owner = owner(&world);
    let reservation = world.attempt.budget_reservation_id.clone();
    for (what, id_, request, code) in [
        (
            "another identifier",
            id("res_000000000000000000000000000000ff"),
            hard_cap("operations", 1),
            ReasonCode::InputAmbiguous,
        ),
        (
            "another mode",
            reservation.clone(),
            ReservationRequest {
                mode: BudgetMode::Estimate,
                estimate_opted_in: true,
                ..hard_cap("operations", 1)
            },
            ReasonCode::InputAmbiguous,
        ),
        (
            "above the limit",
            reservation.clone(),
            hard_cap("operations", 5),
            ReasonCode::BudgetUnavailable,
        ),
        (
            "an unenforceable bound",
            reservation.clone(),
            ReservationRequest {
                enforceable_bound: false,
                ..hard_cap("operations", 1)
            },
            ReasonCode::UsageBoundUnenforceable,
        ),
    ] {
        assert_eq!(
            reason(store.immediate(|tx| tx.reserve(&owner, &id_, &request))),
            code,
            "{what}"
        );
    }
    let mut reissued = world.grant.clone();
    reissued.grant_version = 2;
    reissued.grant_digest = reissued.digest().unwrap();
    store
        .immediate(|tx| {
            tx.insert_grant(&reissued)?;
            tx.reissue_ledger(&reissued, 0)
        })
        .unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.reserve(&owner, &reservation, &hard_cap("operations", 1)))),
        ReasonCode::InputAmbiguous,
        "the attempt names grant version 1"
    );
    world.grant = reissued;
}

#[test]
fn a_reservation_is_recorded_once() {
    let (_dir, store) = fresh();
    let world = World::intended(&store);
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.reserve(
                &owner(&world),
                &world.attempt.budget_reservation_id,
                &hard_cap("operations", 1),
            )
        })),
        ReasonCode::IdempotencyConflict
    );
}

fn settled_world(store: &Store) -> World {
    let mut world = World::with_limits(two_units(4, 10));
    world.run(store, |w, tx| w.seed(tx)).unwrap();
    world.run(store, |w, tx| w.start(tx)).unwrap();
    world
        .run(store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    world.run(store, |w, tx| w.approve(tx)).unwrap();
    world
        .run(store, |w, tx| {
            tx.reserve(
                &owner(w),
                &w.attempt.budget_reservation_id,
                &ReservationRequest {
                    values: two_units(1, 3),
                    ..hard_cap("operations", 1)
                },
            )?;
            tx.insert_claim_for(&w.attempt)?;
            let mut consumed = w.approval.clone();
            consumed.state = task_runtime_core::records::approval::ApprovalState::Consumed;
            consumed.consumed_by_claim = Some(w.attempt.claim_id.clone());
            tx.update_approval(&consumed, 0)?;
            w.approval = consumed;
            w.approval_version = 1;
            w.update_attempt(tx, |a| {
                a.state = task_runtime_core::records::action_intent::ActionState::IntentRecorded
            })
        })
        .unwrap();
    world.run(store, |w, tx| w.mark(tx)).unwrap();
    world.run(store, |w, tx| w.acknowledge(tx)).unwrap();
    world
}

fn ledger(store: &Store, world: &World) -> task_runtime_core::budget::Ledger {
    store
        .read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
        .unwrap()
        .unwrap()
        .ledger
}

#[test]
fn a_settlement_releases_only_what_it_names_and_matches_the_receipt() {
    let (_dir, store) = fresh();
    let mut world = settled_world(&store);
    let reservation = world.attempt.budget_reservation_id.clone();
    let now = instant("2026-09-16T12:00:05.000+00:00");
    // An unknown settlement changes nothing.
    assert_eq!(
        store
            .immediate(|tx| tx.settle(&reservation, &Settlement::Unknown, now))
            .unwrap(),
        ReservationDisposition::Unknown
    );
    // A known settlement the receipt does not record is refused.
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
        })),
        ReasonCode::InputAmbiguous
    );
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Released;
            })?;
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
            .map(|_| ())
        })
        .map_err(|error| error.to_string())
        .expect_err("the receipt records another disposition");
    let partial = world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Partial;
            })?;
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
        })
        .unwrap();
    assert_eq!(partial, ReservationDisposition::Partial);
    let after = ledger(&store, &world);
    assert_eq!(after.reserved.get("operations"), 0);
    assert_eq!(after.reserved.get("requests"), 3);
    assert_eq!(after.settled.get("operations"), 1);
    let held = store
        .read(|tx| tx.get_reservation(&reservation))
        .unwrap()
        .unwrap();
    assert_eq!(held.held, values("requests", 3));
    assert_eq!(held.reservation.values, two_units(1, 3));
    // The omitted unit settles later, against the same receipt.
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| r.usage_settlement = two_units(1, 2))?;
            tx.settle(&reservation, &Settlement::Known(values("requests", 2)), now)
        })
        .unwrap();
    let after = ledger(&store, &world);
    assert_eq!(after.reserved.get("requests"), 0);
    assert_eq!(after.settled.get("requests"), 2);
    // Nothing is held any more.
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.settle(&reservation, &Settlement::Known(values("requests", 2)), now)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_ledger_out_of_balance_with_its_reservations_is_refused_at_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let world = World::intended(&store);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE reservations SET held = ?1",
            [r#"[{"amount":0,"unit":"operations"}]"#],
        )
        .unwrap();
    let mut reissued = world.grant.clone();
    reissued.grant_version = 2;
    reissued.grant_digest = reissued.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.insert_grant(&reissued)?;
            tx.reissue_ledger(&reissued, 1)
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn an_altered_budget_column_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let world = World::intended(&store);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute("UPDATE ledgers SET settled = ' []'", [])
        .unwrap();
    connection
        .execute("UPDATE reservations SET amounts = '{}'", [])
        .unwrap();
    assert_eq!(
        reason(
            store.read(|tx| tx.get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id))
        ),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(store.read(|tx| tx.get_reservation(&world.attempt.budget_reservation_id))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_reservation_row_names_exactly_one_owner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = open_at(&path);
    let world = World::intended(&store);
    drop(store);
    let connection = Connection::open(&path).unwrap();
    for sql in [
        "UPDATE reservations SET action_id = NULL",
        "UPDATE reservations SET inference_id = 'inf_00000000000000000000000000000001'",
        "UPDATE reservations SET mode = 'estimate'",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    let _ = world;
}

#[test]
fn a_ledger_takes_the_limits_of_the_grant_as_stored() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut second = world.grant.clone();
    second.grant_id = id("grant_00000000000000000000000000000002");
    second.grant_digest = second.digest().unwrap();
    store.immediate(|tx| tx.insert_grant(&second)).unwrap();
    let mut inflated = second.clone();
    inflated.budget_limits = values("operations", 1000);
    inflated.grant_digest = inflated.digest().unwrap();
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_ledger_for(&inflated))),
        ReasonCode::InputAmbiguous
    );
    store.immediate(|tx| tx.insert_ledger_for(&second)).unwrap();
}

#[test]
fn an_attempt_reserves_only_in_its_intent_transaction() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.reserve(
                &owner(&world),
                &world.attempt.budget_reservation_id,
                &hard_cap("operations", 1),
            )
            .map(|_| ())
        })),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        store
            .read(|tx| tx.get_reservation(&world.attempt.budget_reservation_id))
            .unwrap(),
        None
    );
}

#[test]
fn a_settlement_needs_a_receipt_written_with_it_and_a_known_outcome() {
    let (_dir, store) = fresh();
    let mut world = settled_world(&store);
    let reservation = world.attempt.budget_reservation_id.clone();
    let now = instant("2026-09-16T12:00:05.000+00:00");
    // A receipt with the usage but no outcome yet.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Partial;
            })?;
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
        })),
        ReasonCode::InputAmbiguous
    );
    // A receipt that records the settlement, written in an earlier transaction.
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Partial;
            })
        })
        .unwrap();
    assert_eq!(
        reason(store.immediate(|tx| {
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
        })),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_released_unit_is_never_settled_again() {
    let (_dir, store) = fresh();
    let mut world = settled_world(&store);
    let reservation = world.attempt.budget_reservation_id.clone();
    let now = instant("2026-09-16T12:00:05.000+00:00");
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Partial;
            })?;
            tx.settle(
                &reservation,
                &Settlement::Known(values("operations", 1)),
                now,
            )
        })
        .unwrap();
    // The cumulative usage names the released unit again.
    assert_eq!(
        reason(world.run(&store, |w, tx| {
            // The receipt records what core would return, so only the released unit refuses.
            w.update_receipt(tx, |r| {
                r.usage_settlement = two_units(1, 2);
                r.reservation_disposition = ReservationDisposition::Overage;
            })?;
            tx.settle(&reservation, &Settlement::Known(two_units(1, 2)), now)
        })),
        ReasonCode::InputAmbiguous
    );
    // Usage that arrives later, on a unit never reserved, is still recorded, once.
    let disposition = world
        .run(&store, |w, tx| {
            let extra = BudgetValues::new(vec![
                BudgetValue {
                    unit: "requests".into(),
                    amount: 2,
                },
                BudgetValue {
                    unit: "tokens".into(),
                    amount: 5,
                },
            ])
            .unwrap();
            w.update_receipt(tx, |r| {
                r.usage_settlement = BudgetValues::new(vec![
                    BudgetValue {
                        unit: "operations".into(),
                        amount: 1,
                    },
                    BudgetValue {
                        unit: "requests".into(),
                        amount: 2,
                    },
                    BudgetValue {
                        unit: "tokens".into(),
                        amount: 5,
                    },
                ])
                .unwrap();
                r.reservation_disposition = ReservationDisposition::Overage;
            })?;
            tx.settle(&reservation, &Settlement::Known(extra), now)
        })
        .unwrap();
    assert_eq!(disposition, ReservationDisposition::Overage);
    assert_eq!(ledger(&store, &world).settled.get("tokens"), 5);
    assert_eq!(ledger(&store, &world).reserved.get("requests"), 0);
    assert_eq!(ledger(&store, &world).settled.get("operations"), 1);
}

#[test]
fn usage_on_an_unreserved_unit_is_settled_once() {
    let (_dir, store) = fresh();
    let mut world = settled_world(&store);
    let reservation = world.attempt.budget_reservation_id.clone();
    let now = instant("2026-09-16T12:00:05.000+00:00");
    let extra = values("tokens", 1);
    let settle_extra = |w: &mut World, tx: &mut task_runtime_store::Tx<'_>| {
        w.update_receipt(tx, |r| {
            r.outcome_state = OutcomeState::Succeeded;
            r.usage_settlement = values("tokens", 1);
            r.reservation_disposition = ReservationDisposition::Overage;
        })?;
        tx.settle(&reservation, &Settlement::Known(extra.clone()), now)
    };
    assert_eq!(
        world.run(&store, settle_extra).unwrap(),
        ReservationDisposition::Overage
    );
    // The same usage again, against the unchanged receipt, is refused.
    assert_eq!(
        reason(world.run(&store, settle_extra)),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(ledger(&store, &world).settled.get("tokens"), 1);
}

fn with_unit(base: &BudgetValues, unit: &str, amount: u64) -> BudgetValues {
    let mut entries: Vec<BudgetValue> =
        serde_json::from_value(serde_json::to_value(base).unwrap()).unwrap();
    entries.push(BudgetValue {
        unit: unit.into(),
        amount,
    });
    BudgetValues::new(entries).unwrap()
}

#[test]
fn late_usage_on_a_settled_attempt_is_recorded_once_as_overage() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world.run(&store, |w, tx| w.succeed(tx)).unwrap();
    let reservation = world.attempt.budget_reservation_id.clone();
    let now = instant("2026-09-16T12:10:00.000+00:00");
    let late = |w: &mut World, tx: &mut task_runtime_store::Tx<'_>| {
        let usage = with_unit(&w.receipt.usage_settlement, "tokens", 50);
        w.update_receipt(tx, |r| {
            r.usage_settlement = usage;
            r.reservation_disposition = ReservationDisposition::Overage;
        })?;
        tx.settle(&reservation, &Settlement::Known(values("tokens", 50)), now)
    };
    assert_eq!(
        world.run(&store, late).unwrap(),
        ReservationDisposition::Overage
    );
    assert_eq!(ledger(&store, &world).settled.get("tokens"), 50);
    // The final receipt takes no other change, and the same unit is not settled again.
    let mut other = world.receipt.clone();
    other.status_query_ref = Some("status/7".into());
    assert_eq!(
        reason(store.immediate(|tx| tx.update_receipt(&other, world.receipt_version))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(world.run(&store, |_, tx| {
            tx.settle(&reservation, &Settlement::Known(values("tokens", 50)), now)
        })),
        ReasonCode::InputAmbiguous
    );
}
