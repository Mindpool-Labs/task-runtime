//! Which members of each record an update may change, and in which direction.

mod common;

use common::*;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::action_receipt::{OutcomeState, ReservationDisposition};
use task_runtime_core::records::admission::AdmissionResult;
use task_runtime_core::records::approval::{Approval, ApprovalState};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_store::{Store, StoreError, Tx};

fn refused(store: &Store, update: impl Fn(&mut Tx<'_>) -> Result<(), StoreError>, what: &str) {
    assert_eq!(
        reason(store.immediate(|tx| update(tx))),
        ReasonCode::InputAmbiguous,
        "{what}"
    );
}

#[test]
fn a_task_changes_only_its_run_state() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let base = world.task.clone();
    let mut changed = base.clone();
    changed.state_version += 1;
    changed.initiator_subject = "someone-else".into();
    refused(
        &store,
        |tx| tx.update_task(&changed, base.state_version),
        "subject",
    );
    let mut workflow = base.clone();
    workflow.state_version += 1;
    workflow.workflow_version += 1;
    refused(
        &store,
        |tx| tx.update_task(&workflow, base.state_version),
        "workflow",
    );
    let mut allowed = base.clone();
    allowed.state_version += 1;
    allowed.updated_at = instant("2026-09-16T12:05:00.000+00:00");
    allowed.external_refs.clear();
    store
        .immediate(|tx| tx.update_task(&allowed, base.state_version))
        .unwrap();
}

#[test]
fn a_grant_never_changes() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let base = world.grant.clone();
    let mut widened = base.clone();
    widened.actions.push("merge_change.close".into());
    widened.grant_digest = widened.digest().unwrap();
    refused(&store, |tx| tx.update_grant(&widened, 0), "actions");
    let mut extended = base.clone();
    extended.expires_at = instant("2026-09-17T13:00:00.000+00:00");
    extended.grant_digest = extended.digest().unwrap();
    refused(&store, |tx| tx.update_grant(&extended, 0), "expiry");
    // A grant has no mutable member, so only an update with unchanged content succeeds.
    store.immediate(|tx| tx.update_grant(&base, 0)).unwrap();
}

#[test]
fn an_attempt_changes_only_its_dispatch_state() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let base = world.attempt.clone();
    let token = world.attempt_version;
    let cases: Vec<(&str, Change<ActionIntent>)> = vec![
        ("method", Box::new(|a| a.method = "close".into())),
        (
            "target",
            Box::new(|a| a.normalized_target = "repository/2".into()),
        ),
        (
            "request key",
            Box::new(|a| a.request_idempotency_key = "request-2".into()),
        ),
    ];
    for (what, change) in cases {
        let mut next = base.clone();
        change(&mut next);
        refused(&store, |tx| tx.update_action(&next, token), what);
    }
    // The intent time and the marker members change only with their own step.
    let mut early = base.clone();
    early.intent_recorded_at = instant("2026-09-16T12:00:08.000+00:00");
    refused(&store, |tx| tx.update_action(&early, token), "intent time");
    let mut marked = base.clone();
    marked.dispatch_started_at = Some(instant("2026-09-16T12:00:09.000+00:00"));
    refused(&store, |tx| tx.update_action(&marked, token), "marker time");
    let mut snapshot = base.clone();
    snapshot.dispatch_authority_snapshot = Some(world.snapshot());
    refused(&store, |tx| tx.update_action(&snapshot, token), "snapshot");
}

#[test]
fn an_attempt_takes_its_approval_reference_while_it_waits() {
    let (_dir, store) = fresh();
    let mut world = World::running(&store);
    world
        .run(&store, |w, tx| {
            w.propose(tx)?;
            w.request_approval(tx)
        })
        .unwrap();
    // A same-state update that the waiting state allows.
    let reference = task_runtime_core::records::approval::ApprovalRecordRef {
        id: world.approval.approval_id.clone(),
        version: 1,
        digest: world.approval.binding_digest.clone(),
    };
    world
        .run(&store, |w, tx| {
            w.update_attempt(tx, |a| a.approval_ref = Some(reference.clone()))
        })
        .unwrap();
}

#[test]
fn a_fully_settled_partial_receipt_still_takes_other_members() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world.run(&store, |w, tx| w.succeed(tx)).unwrap();
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| r.status_query_ref = Some("status/9".into()))
        })
        .unwrap();
}

#[test]
fn an_approval_changes_only_its_consumption() {
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let base = world.approval.clone();
    refused(
        &store,
        |tx| tx.update_approval(&approval_for("op_00000000000000000000000000000002"), 0),
        "binding",
    );
    let mut suite = base.clone();
    suite.digest_suite = "sha-512".into();
    refused(&store, |tx| tx.update_approval(&suite, 0), "suite");
}

fn moved(record: &Approval, state: ApprovalState, claim: Option<&str>) -> Approval {
    let mut next = record.clone();
    next.state = state;
    next.consumed_by_claim = claim.map(id);
    next
}

const CLAIM: &str = "claim_00000000000000000000000000000001";

#[test]
fn an_approval_steps_forward_and_stops_at_a_terminal_state() {
    use ApprovalState::*;
    let refusals = [
        (Pending, None, "approved back to pending"),
        (Denied, None, "approved to denied"),
        (Consumed, None, "consumed without a claim"),
        (Expired, Some(CLAIM), "expired with a claim"),
        (Approved, Some(CLAIM), "claim without a move"),
    ];
    for (to, claim, what) in refusals {
        let (_dir, store) = fresh();
        let world = World::ready(&store);
        let next = moved(&world.approval, to, claim);
        refused(&store, |tx| tx.update_approval(&next, 0), what);
    }
    // Approved to expired is allowed, and expired is terminal.
    let (_dir, store) = fresh();
    let world = World::ready(&store);
    let expired = moved(&world.approval, Expired, None);
    store
        .immediate(|tx| tx.update_approval(&expired, 0))
        .unwrap();
    for (to, claim) in [(Approved, None), (Consumed, Some(CLAIM))] {
        let next = moved(&world.approval, to, claim);
        refused(
            &store,
            |tx| tx.update_approval(&next, 1),
            "expired is terminal",
        );
    }
    // A consumed approval keeps its claim and its state.
    let (_dir, store) = fresh();
    let world = World::intended(&store);
    let other = moved(
        &world.approval,
        Consumed,
        Some("claim_00000000000000000000000000000002"),
    );
    refused(&store, |tx| tx.update_approval(&other, 1), "second claim");
    let expired = moved(&world.approval, Expired, Some(CLAIM));
    refused(
        &store,
        |tx| tx.update_approval(&expired, 1),
        "consumed is terminal",
    );
    store
        .immediate(|tx| tx.update_approval(&world.approval, 1))
        .unwrap();
}

#[test]
fn a_receipt_resolves_its_unknown_members_once() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    let base = world.receipt.clone();
    let mut provider = base.clone();
    provider.provider_id = Some("provider-2".into());
    refused(&store, |tx| tx.update_receipt(&provider, 0), "provider");
    let mut earlier = base.clone();
    earlier.durable_at = instant("2026-09-16T12:00:00.000+00:00");
    refused(
        &store,
        |tx| tx.update_receipt(&earlier, 0),
        "durable time back",
    );
    // Members may be set one at a time; each is then fixed.
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| r.status_query_ref = Some("status/1".into()))
        })
        .unwrap();
    let mut requeried = world.receipt.clone();
    requeried.status_query_ref = Some("status/2".into());
    refused(
        &store,
        |tx| tx.update_receipt(&requeried, 1),
        "status query twice",
    );
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Failed;
                r.outcome_reason_code = Some(ReasonCode::TargetDenied);
            })
        })
        .unwrap();
    for (what, change) in [
        ("outcome twice", OutcomeState::Succeeded),
        ("outcome back to unknown", OutcomeState::Unknown),
    ] {
        let mut next = world.receipt.clone();
        next.outcome_state = change;
        refused(&store, |tx| tx.update_receipt(&next, 2), what);
    }
    let mut reasoned = world.receipt.clone();
    reasoned.outcome_reason_code = Some(ReasonCode::TargetConflict);
    refused(&store, |tx| tx.update_receipt(&reasoned, 2), "reason twice");
}

#[test]
fn a_receipt_with_a_final_settlement_never_changes() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.reservation_disposition = ReservationDisposition::Released;
            })
        })
        .unwrap();
    let mut observed = world.receipt.clone();
    observed.observed_at = instant("2026-09-16T12:30:00.000+00:00");
    refused(
        &store,
        |tx| tx.update_receipt(&observed, 1),
        "after settlement",
    );
}

#[test]
fn a_receipt_settlement_only_gains_units_and_leaves_partial_only_while_held() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world.run(&store, |w, tx| w.succeed(tx)).unwrap();
    // The reservation is now fully settled, so the partial disposition is final.
    let mut released = world.receipt.clone();
    released.reservation_disposition = ReservationDisposition::Released;
    refused(&store, |tx| tx.update_receipt(&released, 1), "nothing held");
    let mut changed = world.receipt.clone();
    changed.usage_settlement = values("operations", 2);
    refused(
        &store,
        |tx| tx.update_receipt(&changed, 1),
        "amount changed",
    );
}

#[test]
fn a_lease_changes_only_its_drain_and_stop() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let base = world.lease.clone();
    let mut longer = base.clone();
    longer.not_after = instant("2026-09-16T13:15:00.000+00:00");
    refused(&store, |tx| tx.update_lease(&longer, 0), "not_after");
    let mut wider = base.clone();
    wider.grant_refs.push(wider.grant_refs[0].clone());
    wider.grant_refs[1].id = id("grant_00000000000000000000000000000002");
    refused(&store, |tx| tx.update_lease(&wider, 0), "grants");
}

fn lease_step(store: &Store, next: &ExecutionLease, token: u64) -> u64 {
    store.immediate(|tx| tx.update_lease(next, token)).unwrap();
    token + 1
}

#[test]
fn a_lease_drain_moves_forward_through_every_step() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut current = world.lease.clone();
    let lower = {
        let mut lower = current.clone();
        lower.lifecycle_generation -= 1;
        lower
    };
    refused(
        &store,
        |tx| tx.update_lease(&lower, 0),
        "generation lowered",
    );
    current.drain_state = DrainState::Requested;
    current.drain_requested_at = Some(instant("2026-09-16T12:05:00.000+00:00"));
    current.lifecycle_generation += 1;
    let mut token = lease_step(&store, &current, 0);
    for (what, change) in [
        (
            "back to none",
            Box::new(|l: &mut ExecutionLease| l.drain_state = DrainState::None)
                as Change<ExecutionLease>,
        ),
        (
            "generation while not live",
            Box::new(|l: &mut ExecutionLease| l.lifecycle_generation += 1),
        ),
        (
            "evidence while not live",
            Box::new(|l: &mut ExecutionLease| l.evidence_refs.push("evidence/2".into())),
        ),
        (
            "requested twice",
            Box::new(|l: &mut ExecutionLease| {
                l.drain_requested_at = Some(instant("2026-09-16T12:06:00.000+00:00"))
            }),
        ),
    ] {
        let mut next = current.clone();
        change(&mut next);
        refused(&store, |tx| tx.update_lease(&next, token), what);
    }
    for state in [DrainState::Acknowledged, DrainState::Draining] {
        current.drain_state = state;
        token = lease_step(&store, &current, token);
    }
    current.drain_state = DrainState::Stopped;
    current.stopped_at = Some(instant("2026-09-16T12:07:00.000+00:00"));
    current.reason_code = ReasonCode::LifecycleDrainRequired;
    token = lease_step(&store, &current, token);
    for (what, change) in [
        (
            "revived",
            Box::new(|l: &mut ExecutionLease| {
                l.drain_state = DrainState::None;
                l.stopped_at = None;
                l.reason_code = ReasonCode::LeaseActive;
            }) as Change<ExecutionLease>,
        ),
        (
            "stop time cleared",
            Box::new(|l: &mut ExecutionLease| l.stopped_at = None),
        ),
        (
            "stop reason twice",
            Box::new(|l: &mut ExecutionLease| l.reason_code = ReasonCode::NormalStop),
        ),
    ] {
        let mut next = current.clone();
        change(&mut next);
        refused(&store, |tx| tx.update_lease(&next, token), what);
    }
}

#[test]
fn a_stop_time_or_a_reason_alone_ends_the_lease() {
    for change in [
        Box::new(|l: &mut ExecutionLease| {
            l.stopped_at = Some(instant("2026-09-16T12:15:00.000+00:00"));
            l.reason_code = ReasonCode::ExecutionLeaseExpired;
        }) as Change<ExecutionLease>,
        Box::new(|l: &mut ExecutionLease| l.reason_code = ReasonCode::NormalStop),
        Box::new(|l: &mut ExecutionLease| {
            l.stopped_at = Some(instant("2026-09-16T12:10:00.000+00:00"))
        }),
    ] {
        let (_dir, store) = fresh();
        let world = World::running(&store);
        let mut ended = world.lease.clone();
        change(&mut ended);
        store.immediate(|tx| tx.update_lease(&ended, 0)).unwrap();
        let mut generation = ended.clone();
        generation.lifecycle_generation += 1;
        refused(&store, |tx| tx.update_lease(&generation, 1), "generation");
        let mut evidence = ended.clone();
        evidence.evidence_refs.push("evidence/9".into());
        refused(&store, |tx| tx.update_lease(&evidence, 1), "evidence");
    }
}

#[test]
fn admission_evidence_and_profiles_never_change() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut flipped = world.admission.clone();
    flipped.admission_result = AdmissionResult::Denied;
    refused(
        &store,
        |tx| tx.update_admission_evidence(&flipped, 0),
        "result",
    );
    store
        .immediate(|tx| tx.update_admission_evidence(&world.admission, 0))
        .unwrap();
    let base = world.profile.clone();
    let mut widened = base.clone();
    widened.status = "deprecated".into();
    widened.profile_digest = task_runtime_core::profile::profile_digest(&widened).unwrap();
    refused(&store, |tx| tx.update_profile(&widened, 0), "status");
    let mut retrusted = base.clone();
    retrusted.trust_source_version = 7;
    refused(
        &store,
        |tx| tx.update_profile(&retrusted, 0),
        "trust source",
    );
    let mut false_digest = profile_with("prof_00000000000000000000000000000002", "1.0.0");
    false_digest.profile_digest = Digest::sha256(b"other");
    assert_eq!(
        reason(store.immediate(|tx| tx.insert_profile(&false_digest))),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn policies_context_references_and_placements_never_change() {
    let (_dir, store) = fresh();
    let world = World::running(&store);
    let mut rules = world.policy.clone();
    rules.rules[0].retry_reuses_approval = true;
    rules.policy_digest = rules.digest().unwrap();
    refused(&store, |tx| tx.update_policy(&rules, 0), "policy");
    let mut uri = world.context.clone();
    uri.customer_uri = "file:contexts/other.diff".into();
    refused(&store, |tx| tx.update_context_ref(&uri, 0), "context");
    store
        .immediate(|tx| tx.insert_placement(&placement()))
        .unwrap();
    let mut endpoint = placement();
    endpoint.endpoint_ref = "endpoint/2".into();
    refused(&store, |tx| tx.update_placement(&endpoint, 0), "placement");
}

#[test]
fn a_receipt_disposition_moves_on_from_unknown() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.reservation_disposition = ReservationDisposition::Unknown
            })
        })
        .unwrap();
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.reservation_disposition = ReservationDisposition::Released;
            })
        })
        .unwrap();
}

#[test]
fn a_final_receipt_takes_only_late_usage() {
    let (_dir, store) = fresh();
    let mut world = World::dispatching(&store);
    world.run(&store, |w, tx| w.acknowledge(tx)).unwrap();
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.outcome_state = OutcomeState::Succeeded;
                r.usage_settlement = values("operations", 1);
                r.reservation_disposition = ReservationDisposition::Released;
            })
        })
        .unwrap();
    let late: task_runtime_core::records::grant::BudgetValues = serde_json::from_value(
        serde_json::json!([{"unit": "operations", "amount": 1}, {"unit": "tokens", "amount": 9}]),
    )
    .unwrap();
    let mut with_query = world.receipt.clone();
    with_query.usage_settlement = late.clone();
    with_query.reservation_disposition = ReservationDisposition::Overage;
    with_query.status_query_ref = Some("status/3".into());
    refused(
        &store,
        |tx| tx.update_receipt(&with_query, 1),
        "late usage with another change",
    );
    let mut released = world.receipt.clone();
    released.usage_settlement = late.clone();
    refused(
        &store,
        |tx| tx.update_receipt(&released, 1),
        "late usage without overage",
    );
    world
        .run(&store, |w, tx| {
            w.update_receipt(tx, |r| {
                r.usage_settlement = late;
                r.reservation_disposition = ReservationDisposition::Overage;
            })
        })
        .unwrap();
}
