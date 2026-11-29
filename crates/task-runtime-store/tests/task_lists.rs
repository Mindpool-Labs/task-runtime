//! The per-task read methods that list every row of one task, and no row of another task.

mod common;

use common::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_store::{QuarantineRow, Store};

const SECOND: &str = "task_00000000000000000000000000000002";

fn second_task(store: &Store) -> task_runtime_core::records::task_run::TaskRun {
    let mut task = task();
    task.task_id = id(SECOND);
    task.context_refs = vec![];
    task.grant_ids = vec![id("grant_00000000000000000000000000000002")];
    store.immediate(|tx| tx.insert_task(&task)).unwrap();
    task
}

fn grant_of(world: &World, task: &str, grant_id: &str, version: u64) -> AuthorityGrant {
    let mut grant = world.grant.clone();
    grant.task_id = id(task);
    grant.grant_id = id(grant_id);
    grant.grant_version = version;
    grant.grant_digest = grant.digest().unwrap();
    grant
}

fn placement_of(task: &str, placement: &str) -> PlacementDecisionRef {
    let mut record = placement_template();
    record.task_id = id(task);
    record.placement_ref_id = id(placement);
    record
}

fn placement_template() -> PlacementDecisionRef {
    common::placement()
}

fn quarantine_of(world: &World, task: &str, number: u32, at: &str) -> QuarantineRow {
    QuarantineRow {
        quarantine_id: id(&format!("quar_{number:032x}")),
        org_id: world.task.org_id.clone(),
        task_id: id(task),
        reason: ReasonCode::QuarantinedInflight,
        restore_epoch: None,
        run_epoch: if task == SECOND {
            0
        } else {
            world.task.run_epoch
        },
        created_at: instant(at),
        cleared_at: None,
        cleared_by: None,
    }
}

#[test]
fn each_list_returns_every_row_of_the_task_in_insertion_order_and_no_other_row() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let first = world.task.task_id.clone();
    let other = second_task(&store);

    // Grants: three versions of one grant, and a grant of the other task between them.
    let g1 = world.grant.clone();
    let g2 = grant_of(&world, SECOND, "grant_00000000000000000000000000000002", 1);
    let g3 = grant_of(
        &world,
        "task_00000000000000000000000000000001",
        &g1.grant_id.to_string(),
        2,
    );
    let g4 = grant_of(
        &world,
        "task_00000000000000000000000000000001",
        &g1.grant_id.to_string(),
        3,
    );
    // Placements: the first task, the other task, the first task again.
    let p1 = placement_of(first.as_str(), "place_00000000000000000000000000000001");
    let p2 = placement_of(SECOND, "place_00000000000000000000000000000002");
    let p3 = placement_of(first.as_str(), "place_00000000000000000000000000000003");
    store
        .immediate(|tx| {
            tx.insert_grant(&g2)?;
            tx.insert_grant(&g3)?;
            tx.insert_grant(&g4)?;
            tx.insert_placement(&p1)?;
            tx.insert_placement(&p2)?;
            tx.insert_placement(&p3)
        })
        .unwrap();
    // Quarantines: one cleared, one open, and one of the other task between them.
    let q1 = quarantine_of(&world, first.as_str(), 1, "2026-09-16T12:00:10.000+00:00");
    let q2 = quarantine_of(&world, SECOND, 2, "2026-09-16T12:00:11.000+00:00");
    let q3 = quarantine_of(&world, first.as_str(), 3, "2026-09-16T12:00:12.000+00:00");
    store
        .immediate(|tx| tx.quarantine(&q1).map(|_| ()))
        .unwrap();
    store
        .immediate(|tx| {
            tx.clear_quarantine(
                &q1.quarantine_id,
                instant("2026-09-16T12:00:11.500+00:00"),
                "operator",
                0,
            )
        })
        .unwrap();
    store
        .immediate(|tx| tx.quarantine(&q2).map(|_| ()))
        .unwrap();
    store
        .immediate(|tx| tx.quarantine(&q3).map(|_| ()))
        .unwrap();

    store
        .read(|tx| {
            assert_eq!(tx.list_task_grants(&first)?, vec![g1.clone(), g3, g4]);
            assert_eq!(tx.list_task_grants(&other.task_id)?, vec![g2]);
            assert_eq!(tx.list_task_placements(&first)?, vec![p1, p3]);
            assert_eq!(tx.list_task_placements(&other.task_id)?, vec![p2]);
            let quarantines = tx.list_task_quarantines(&first)?;
            assert_eq!(
                quarantines
                    .iter()
                    .map(|row| row.quarantine_id.clone())
                    .collect::<Vec<_>>(),
                vec![q1.quarantine_id.clone(), q3.quarantine_id.clone()]
            );
            assert!(quarantines[0].cleared_at.is_some());
            assert!(quarantines[1].cleared_at.is_none());
            assert_eq!(tx.list_task_quarantines(&other.task_id)?.len(), 1);

            assert_eq!(
                tx.list_task_approvals(&first)?,
                vec![world.approval.clone()]
            );
            assert_eq!(
                tx.list_task_admission_evidence(&first)?,
                vec![world.admission.clone()]
            );
            assert_eq!(tx.list_task_leases(&first)?, vec![world.lease.clone()]);
            assert!(tx.list_task_approvals(&other.task_id)?.is_empty());
            assert!(tx.list_task_admission_evidence(&other.task_id)?.is_empty());
            assert!(tx.list_task_leases(&other.task_id)?.is_empty());
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_task_without_rows_lists_nothing() {
    let (_dir, store) = fresh();
    let unknown = id("task_000000000000000000000000000000ff");
    store
        .read(|tx| {
            assert!(tx.list_task_approvals(&unknown)?.is_empty());
            assert!(tx.list_task_grants(&unknown)?.is_empty());
            assert!(tx.list_task_placements(&unknown)?.is_empty());
            assert!(tx.list_task_admission_evidence(&unknown)?.is_empty());
            assert!(tx.list_task_leases(&unknown)?.is_empty());
            assert!(tx.list_task_quarantines(&unknown)?.is_empty());
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_rows_and_the_chain_come_from_one_read_transaction() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let (rows, grants) = store
        .read(|tx| {
            Ok((
                tx.evidence_rows(1)?,
                tx.list_task_grants(&world.task.task_id)?,
            ))
        })
        .unwrap();
    assert_eq!(rows, store.evidence_walk(1).unwrap());
    assert_eq!(grants, vec![world.grant.clone()]);
    assert_eq!(
        store.read(|tx| tx.evidence_rows(3)).unwrap(),
        store.evidence_walk(3).unwrap()
    );
}

#[test]
fn the_count_of_the_records_of_a_task_counts_every_own_row_and_no_row_of_another_task() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let first = world.task.task_id.clone();
    let other = second_task(&store);
    let g2 = grant_of(&world, SECOND, "grant_00000000000000000000000000000002", 1);
    let p1 = placement_of(first.as_str(), "place_00000000000000000000000000000001");
    let p2 = placement_of(SECOND, "place_00000000000000000000000000000002");
    store
        .immediate(|tx| {
            tx.insert_grant(&g2)?;
            tx.insert_placement(&p1)?;
            tx.insert_placement(&p2)
        })
        .unwrap();
    store
        .read(|tx| {
            let expected = |task: &task_runtime_core::ids::Id| -> Result<u64, _> {
                let attempts = tx.list_task_attempts(task)?;
                let mut receipts = 0;
                for attempt in &attempts {
                    if tx
                        .get_receipt_for(&attempt.action_id, &attempt.attempt_id)?
                        .is_some()
                    {
                        receipts += 1;
                    }
                }
                Ok::<u64, task_runtime_store::StoreError>(
                    1 + attempts.len() as u64
                        + receipts
                        + tx.list_task_approvals(task)?.len() as u64
                        + tx.list_task_grants(task)?.len() as u64
                        + tx.list_context_refs(task)?.len() as u64
                        + tx.list_task_placements(task)?.len() as u64
                        + tx.list_task_admission_evidence(task)?.len() as u64
                        + tx.list_task_leases(task)?.len() as u64,
                )
            };
            assert_eq!(tx.count_task_records(&first)?, expected(&first)?);
            assert_eq!(
                tx.count_task_records(&other.task_id)?,
                expected(&other.task_id)?
            );
            assert!(tx.count_task_records(&first)? > 5);
            assert_eq!(
                tx.count_task_records(&id("task_000000000000000000000000000000ff"))?,
                0
            );
            Ok(())
        })
        .unwrap();
}
