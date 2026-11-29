//! One task through every step of a dispatch, and the rows each step leaves.

mod common;

use common::*;
use task_runtime_core::budget::ReservationDisposition;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::state::TaskState;

#[test]
fn a_task_runs_one_approved_action_to_success() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    let disposition = world.run(&store, |w, tx| w.succeed(tx)).unwrap();
    assert_eq!(disposition, ReservationDisposition::Partial);

    store
        .read(|tx| {
            let task = tx.get_task(&world.task.task_id)?.unwrap();
            assert_eq!(task.state, TaskState::Running);
            assert_eq!(task.active_action_id, None);
            let attempt = tx.get_action(&world.attempt.action_id)?.unwrap();
            assert_eq!(attempt.state, ActionState::Succeeded);
            let ledger = tx
                .get_ledger_versioned(&world.grant.org_id, &world.grant.grant_id)?
                .unwrap();
            assert_eq!(ledger.ledger.reserved.get("operations"), 0);
            assert_eq!(ledger.ledger.settled.get("operations"), 1);
            Ok(())
        })
        .unwrap();
}
