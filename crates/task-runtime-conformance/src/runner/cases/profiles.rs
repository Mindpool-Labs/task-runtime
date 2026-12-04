//! Execution profiles, admission, leases, lifecycle drain, and the stops that preserve
//! reconciliation state.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::ActionAdapter;
use task_runtime_core::digest::Digest;
use task_runtime_core::profile::{
    decide_acceptance, evaluate_admission, parse_profile, InstanceIdentity, LifecycleInput,
    LifecycleStatusRead, ProvenanceDecision, TaskRequirements,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::admission::{ComponentIdentity, Observation};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::workflow::workflow_digest;
use task_runtime_core::state::TaskState;
use task_runtime_runtime::profiles::ProvenanceChoice;
use task_runtime_store::{DecisionRequest, Role, StoreError};

fn lease_of(h: &Harness, task: &TaskRun) -> Result<ExecutionLease, String> {
    let reference = task
        .execution_lease_ref
        .as_ref()
        .ok_or("the task has a lease")?;
    h.admin
        .read(|tx| tx.get_lease(&reference.id))
        .map_err(|e| format!("{e:?}"))?
        .ok_or_else(|| "the lease is stored".to_owned())
}

fn short_freshness(profile: &mut Value) {
    profile["admission_evidence_requirements"][0]["freshness_seconds"] = serde_json::json!(600);
}

fn task_of(h: &Harness, n: u32) -> Result<TaskRun, String> {
    h.task(&task_id(n))
        .ok_or_else(|| format!("the task {n} is stored"))
}

/// Moves the clock to the start time plus `seconds`, with the monotonic count in step.
fn move_clock(h: &Harness, seconds: u64) {
    h.clock
        .set(at(NOW).plus_seconds(seconds), seconds * 1_000, 1);
}

fn store_code<T>(result: Result<T, StoreError>) -> Option<ReasonCode> {
    match result {
        Err(StoreError::Reason(code)) => Some(code),
        _ => None,
    }
}

fn component(value: &Value) -> Result<ComponentIdentity, String> {
    serde_json::from_value(value.clone()).map_err(|e| format!("a component identity: {e}"))
}

fn text(value: &Value, member: &str) -> Result<String, String> {
    value[member]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("the member {member}"))
}

/// CONF-023: each admission fixture is denied with its named reason, and the same evaluation
/// admits the instance that the observations describe.
pub async fn conf_023(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(1))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let created = task_of(&h, 1)?;
    let names = [
        "boot-changed",
        "configuration-generation-changed",
        "host-substituted",
        "model-replaced",
        "runtime-replaced",
        "stale-observation",
        "workspace-substituted",
    ];
    let mut seen = Vec::new();
    for name in names {
        let case = ctx.fixtures.json(&format!("admission/{name}.json"));
        let profile_bytes = serde_json::to_vec(&case["profile"]).map_err(|e| e.to_string())?;
        let now = at(case["evaluation"]["now"]
            .as_str()
            .ok_or("the evaluation time")?);
        let profile = parse_profile(&profile_bytes, now).map_err(|e| format!("{name}: {e:?}"))?;
        let acceptance = decide_acceptance(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "local:operator-3".to_owned(),
            },
            None,
            None,
            now,
            id(ACCEPTANCE_ID),
        )
        .map_err(|e| format!("{name}: {e:?}"))?;
        let wanted = &case["requirements"];
        let runtime: BTreeMap<String, String> =
            serde_json::from_value(wanted["runtime"].clone()).map_err(|e| e.to_string())?;
        let strings = |member: &str| -> Result<Vec<String>, String> {
            serde_json::from_value(wanted[member].clone()).map_err(|e| e.to_string())
        };
        let mut workflow = ctx.fixtures.workflow();
        workflow.task_requirements = TaskRequirements {
            task_class: text(wanted, "task_class")?,
            consequence_class: text(wanted, "consequence_class")?,
            data_class: text(wanted, "data_class")?,
            tools: strings("tools")?,
            action_classes: strings("action_classes")?,
            needs_human_approval: wanted["needs_human_approval"].as_bool().unwrap_or(true),
            runtime,
        };
        let mut task = created.clone();
        task.workflow_digest = workflow_digest(&workflow).map_err(|e| format!("{e:?}"))?;
        task.run_epoch = 1;
        let observations: Vec<Observation> =
            serde_json::from_value(case["observations"].clone()).map_err(|e| e.to_string())?;
        let given = &case["instance"];
        let instance = InstanceIdentity {
            host_subject: text(given, "host_subject")?,
            workspace_subject: text(given, "workspace_subject")?,
            boot_generation: given["boot_generation"]
                .as_u64()
                .ok_or("a boot generation")?,
            configuration_generation: given["configuration_generation"]
                .as_u64()
                .ok_or("a configuration generation")?,
            runtime_identity: component(&given["runtime_identity"])?,
            model_identity: if given["model_identity"].is_null() {
                None
            } else {
                Some(component(&given["model_identity"])?)
            },
            adapter_identities: serde_json::from_value(given["adapter_identities"].clone())
                .map_err(|e| e.to_string())?,
        };
        let evidence = evaluate_admission(
            &profile,
            &acceptance,
            &task,
            &workflow,
            &observations,
            &instance,
            &LifecycleInput {
                status_ref: "lifecycle/status/7".to_owned(),
                generation: 7,
                status: LifecycleStatusRead::Compatible,
            },
            "trusted-time/1",
            now,
            id("adm_00000000000000000000000000000001"),
            &id(ORG),
            &task_id(1),
            1,
        )
        .map_err(|e| format!("{name}: {e:?}"))?;
        same(
            serde_json::to_value(evidence.admission_result).map_err(|e| e.to_string())?,
            case["expect"]["result"].clone(),
            &format!("the result of {name}"),
        )?;
        same(
            evidence.reason_code.to_string(),
            text(&case["expect"], "reason_code")?,
            &format!("the reason of {name}"),
        )?;
        seen.push(format!("{name} {}", evidence.reason_code));
    }

    // The runtime admits the boot instance, and a changed boot generation is denied at dispatch.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let task = task_of(&h, 2)?;
    ensure(
        task.execution_admission_ref.is_some(),
        "the run holds its admission",
    )?;
    let attempt = h.approved(2, 42, "").await;
    let mut changed = boot_instance();
    changed.boot_generation += 1;
    h.lanes.set_instance(changed);
    let denied = h.dispatch(&attempt).await;
    ensure(
        denied.is_err(),
        "a changed boot generation denies the dispatch",
    )?;
    same(h.target.sent(), 0, "sends after the instance changed")?;
    Ok(format!(
        "{}; a changed instance denies the dispatch",
        seen.join(", ")
    ))
}

/// CONF-024: a withdrawal, stale evidence, or an expired lease after admission denies the dispatch,
/// and a resume opens a new run epoch with a fresh admission and lease.
pub async fn conf_024(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    h.withdraw_profile();
    let withdrawn = h.dispatch(&attempt).await;
    let withdrawn_code = withdrawn.as_ref().err().map(|e| e.reason_code);
    same(
        withdrawn_code,
        Some(ReasonCode::ProfileWithdrawn),
        "a withdrawn profile denies the dispatch",
    )?;
    same(h.target.sent(), 0, "sends after the withdrawal")?;

    // The boot evidence was observed at 11:55 and stays fresh for 600 seconds, so it is stale
    // at 12:06:40 while the lease of 900 seconds still holds.
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            profile_mutation: Some(short_freshness),
            ..Setup::default()
        },
    );
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    move_clock(&h, 400);
    let stale = h.dispatch(&attempt).await;
    let stale_code = stale.as_ref().err().map(|e| e.reason_code);
    same(
        stale_code,
        Some(ReasonCode::ProfileEvidenceStale),
        "stale evidence denies the dispatch",
    )?;
    same(h.target.sent(), 0, "sends with stale evidence")?;

    let h = Harness::build(&ctx.fixtures, Setup::default());
    let mut running = h.started(3).await;
    move_clock(&h, 400);
    let attempt = h.approved(3, 42, "").await;
    move_clock(&h, 901);
    refused(
        h.dispatch(&attempt).await,
        ReasonCode::ExecutionLeaseExpired,
        "a dispatch past the lease",
    )?;
    same(h.target.sent(), 0, "sends past the lease")?;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::KnownNoEffect,
        "the attempt past the lease",
    )?;

    let first = task_of(&h, 3)?;
    let first_lease = lease_of(&h, &first)?;
    let report = h.runtime.lease_tick().map_err(|e| format!("{e:?}"))?;
    same(
        report.paused,
        vec![(task_id(3), ReasonCode::ExecutionLeaseExpired)],
        "the tick",
    )?;
    tokio::time::timeout(Duration::from_secs(5), &mut running.run)
        .await
        .map_err(|_| "the run loop ends")?
        .map_err(|e| format!("{e:?}"))?
        .map_err(|e| format!("{e:?}"))?;
    let started = h
        .runtime
        .resume_task(&principal(ISSUER), &task_id(3))
        .await
        .map_err(|e| format!("the resume: {e:?}"))?;
    let _lane = h.lanes.take_lane();
    let _second_run = started.run;
    same(started.task.state, TaskState::Running, "the resumed task")?;
    same(started.task.run_epoch, first.run_epoch + 1, "the run epoch")?;
    ensure(
        started.task.execution_admission_ref.as_ref().map(|r| &r.id)
            != first.execution_admission_ref.as_ref().map(|r| &r.id),
        "the resume takes a fresh admission",
    )?;
    let second_lease = lease_of(&h, &started.task)?;
    ensure(
        second_lease.lease_id != first_lease.lease_id,
        "the resume takes a new lease",
    )?;
    same(second_lease.drain_state, DrainState::None, "the new lease")?;
    Ok(format!(
        "withdrawal {:?}, stale evidence {:?}, and lease expiry deny the dispatch; the resume opened epoch {} with a fresh admission and lease",
        withdrawn_code.unwrap_or(ReasonCode::InputAmbiguous),
        stale_code.unwrap_or(ReasonCode::InputAmbiguous),
        started.task.run_epoch
    ))
}

/// CONF-025: a lifecycle generation that asks for a drain stops the work, walks the lease to
/// stopped, and acknowledges the generation; an unreadable status changes nothing.
pub async fn conf_025(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let mut running = h.started(1).await;
    let quiet = h
        .runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    ensure(
        !quiet.drain && quiet.drained.is_empty(),
        "a status without a drain changes nothing",
    )?;
    same(
        task_of(&h, 1)?.state,
        TaskState::Running,
        "the task before the drain",
    )?;

    std::fs::write(h.root().join("lifecycle.json"), "{").map_err(|e| e.to_string())?;
    let unreadable = h
        .runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    ensure(
        unreadable.drained.is_empty(),
        "an unreadable status drains nothing",
    )?;
    same(
        task_of(&h, 1)?.state,
        TaskState::Running,
        "the task after an unreadable status",
    )?;

    h.write_lifecycle(5, true, true);
    let report = h
        .runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(report.generation, 5, "the generation")?;
    ensure(report.drain, "the poll reports the drain")?;
    same(&report.drained, &vec![task_id(1)], "the drained tasks")?;
    ensure(report.failed.is_empty(), "no task failed to drain")?;
    same(
        report.acknowledged,
        Some(DrainState::Acknowledged),
        "the acknowledgement",
    )?;
    let task = task_of(&h, 1)?;
    same(task.state, TaskState::PausedDependency, "the drained task")?;
    let lease = lease_of(&h, &task)?;
    same(lease.drain_state, DrainState::Stopped, "the lease")?;
    same(
        lease.reason_code,
        ReasonCode::LifecycleDrainRequired,
        "the lease reason",
    )?;
    same(lease.lifecycle_generation, 5, "the lease generation")?;
    ensure(
        lease.drain_requested_at.is_some(),
        "the lease records the drain request",
    )?;
    let ack: Value = serde_json::from_slice(
        &std::fs::read(h.root().join("lifecycle.json.ack.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    same(
        ack["generation"].as_u64(),
        Some(5),
        "the acknowledged generation",
    )?;
    let kinds: Vec<String> = h
        .evidence_kinds()
        .into_iter()
        .map(|(kind, _)| kind)
        .filter(|kind| kind.starts_with("lease.drain") || kind == "lease.stopped")
        .collect();
    same(
        kinds,
        vec![
            "lease.drain-requested".to_owned(),
            "lease.drain-acknowledged".to_owned(),
            "lease.draining".to_owned(),
            "lease.stopped".to_owned(),
        ],
        "the drain entries",
    )?;
    tokio::time::timeout(Duration::from_secs(5), &mut running.run)
        .await
        .map_err(|_| "the run loop ends after the drain")?
        .map_err(|e| format!("{e:?}"))?
        .map_err(|e| format!("{e:?}"))?;
    let again = h
        .runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    ensure(
        again.drained.is_empty(),
        "a second poll drains nothing more",
    )?;
    Ok("generation 5 drained the task, stopped its lease, acknowledged the drain, and ended the run".to_owned())
}

fn decision_request(
    h: &Harness,
    uid: u32,
    role: Option<Role>,
    method: &str,
    key: &str,
    expected_version: Option<u64>,
    withdraw: bool,
) -> DecisionRequest {
    let decision = if withdraw {
        task_runtime_core::profile::withdraw(
            &h.acceptance,
            ReasonCode::ProfileWithdrawn,
            "local:operator-3",
            at(NOW),
            id(WITHDRAWAL_ID),
        )
        .expect("the withdrawal decision")
    } else {
        h.acceptance.clone()
    };
    DecisionRequest {
        profile: h.profile.clone(),
        decision,
        expected_version,
        scope: scope(uid, method),
        key: key.to_owned(),
        request_digest: Digest::sha256(key.as_bytes()),
        peer: peer(uid, role, method),
        actor: format!("uid:{uid}"),
        now: at(NOW),
    }
}

fn current_version(h: &Harness) -> Result<Option<u64>, String> {
    h.admin
        .read(|tx| tx.current_acceptance(&id(PROFILE_ID), "1.0.0"))
        .map(|current| current.map(|acceptance| acceptance.acceptance_version))
        .map_err(|e| format!("{e:?}"))
}

fn denials(h: &Harness) -> usize {
    h.evidence_kinds()
        .iter()
        .filter(|(kind, _)| kind == "profile.request-denied")
        .count()
}

/// CONF-027: a caller without the profile administrator role cannot accept or withdraw a profile;
/// the refusal is stable, nothing changes, and the store chains an audit entry.
pub async fn conf_027(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let before = current_version(&h)?;
    same(before, Some(1), "the accepted version")?;
    for uid in [ISSUER, RUNTIME_ADMIN, APPROVER, 1005, RECONCILER, AUDITOR] {
        refused(
            h.runtime
                .accept_profile_as(
                    &principal(uid),
                    &id(PROFILE_ID),
                    "1.0.0",
                    ProvenanceChoice::Administrator,
                    &format!("accept-{uid}"),
                )
                .await,
            ReasonCode::AuthRoleDenied,
            &format!("an accept by uid {uid}"),
        )?;
        refused(
            h.runtime
                .withdraw_profile_as(
                    &principal(uid),
                    &id(PROFILE_ID),
                    "1.0.0",
                    &format!("withdraw-{uid}"),
                )
                .await,
            ReasonCode::AuthRoleDenied,
            &format!("a withdrawal by uid {uid}"),
        )?;
    }
    let unmapped = h
        .runtime
        .withdraw_profile_as(
            &principal(UNMAPPED),
            &id(PROFILE_ID),
            "1.0.0",
            "withdraw-unmapped",
        )
        .await;
    ensure(unmapped.is_err(), "an unmapped caller is refused")?;
    same(
        current_version(&h)?,
        before,
        "the version after the runtime refusals",
    )?;

    let roles = [
        (None, ReasonCode::AuthPeerUnmapped),
        (Some(Role::RuntimeAdministrator), ReasonCode::AuthRoleDenied),
        (Some(Role::Issuer), ReasonCode::AuthRoleDenied),
        (Some(Role::Approver), ReasonCode::AuthRoleDenied),
        (Some(Role::HarnessBridge), ReasonCode::AuthRoleDenied),
        (Some(Role::Reconciler), ReasonCode::AuthRoleDenied),
        (Some(Role::AuditConsumer), ReasonCode::AuthRoleDenied),
    ];
    let mut audited = 0;
    for (index, (role, expected)) in roles.into_iter().enumerate() {
        for (method, withdraw) in [
            ("AcceptExecutionProfile", false),
            ("WithdrawExecutionProfile", true),
        ] {
            let entries = denials(&h);
            let request = decision_request(
                &h,
                UNMAPPED,
                role,
                method,
                &format!("denied-{index}-{method}"),
                withdraw.then_some(1),
                withdraw,
            );
            let result = if withdraw {
                h.admin.withdraw_profile(&request)
            } else {
                h.admin.accept_profile(&request)
            };
            same(
                store_code(result),
                Some(expected),
                &format!("{method} as {role:?}"),
            )?;
            same(denials(&h), entries + 1, "one audit entry per refusal")?;
            audited += 1;
        }
    }
    same(
        current_version(&h)?,
        before,
        "the version after the store refusals",
    )?;
    Ok(format!(
        "6 roles are refused by the runtime and {audited} store refusals each chained one audit entry with no change"
    ))
}

/// CONF-028: profile decisions replay by key, refuse a reused key and a stale version, and a
/// withdrawal stops a dispatch whose marker it precedes but never one already marked.
pub async fn conf_028(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let original = decision_request(
        &h,
        PROFILE_ADMIN,
        Some(Role::ProfileAdministrator),
        "AcceptExecutionProfile",
        "accept-profile-1",
        None,
        false,
    );
    let entries = h.evidence_kinds().len();
    let replay = h
        .admin
        .accept_profile(&original)
        .map_err(|e| format!("the replay: {e:?}"))?;
    ensure(replay.replayed, "the same key and digest replay")?;
    same(&replay.acceptance, &h.acceptance, "the replayed acceptance")?;
    same(h.evidence_kinds().len(), entries, "a replay chains nothing")?;

    let mut reused = original.clone();
    reused.request_digest = Digest::sha256(b"another request");
    same(
        store_code(h.admin.accept_profile(&reused)),
        Some(ReasonCode::IdempotencyConflict),
        "the key with another request",
    )?;
    same(
        current_version(&h)?,
        Some(1),
        "the version after the conflict",
    )?;

    let stale = decision_request(
        &h,
        PROFILE_ADMIN,
        Some(Role::ProfileAdministrator),
        "WithdrawExecutionProfile",
        "withdraw-stale",
        Some(7),
        true,
    );
    same(
        store_code(h.admin.withdraw_profile(&stale)),
        Some(ReasonCode::StaleStateVersion),
        "a withdrawal with a stale version",
    )?;
    same(
        current_version(&h)?,
        Some(1),
        "the version after the stale withdrawal",
    )?;

    // The runtime path: a second withdrawal of a withdrawn version is refused, and an
    // acceptance repeated with its key replays.
    h.runtime
        .withdraw_profile_as(
            &principal(PROFILE_ADMIN),
            &id(PROFILE_ID),
            "1.0.0",
            "withdraw-a",
        )
        .await
        .map_err(|e| format!("the withdrawal: {e:?}"))?;
    same(
        current_version(&h)?,
        Some(2),
        "the version after the withdrawal",
    )?;
    refused(
        h.runtime
            .withdraw_profile_as(
                &principal(PROFILE_ADMIN),
                &id(PROFILE_ID),
                "1.0.0",
                "withdraw-b",
            )
            .await,
        ReasonCode::ProfileWithdrawn,
        "a second withdrawal of the same version",
    )?;
    let accepted = h
        .runtime
        .accept_profile_as(
            &principal(PROFILE_ADMIN),
            &id(PROFILE_ID),
            "1.0.0",
            ProvenanceChoice::Administrator,
            "accept-again",
        )
        .await
        .map_err(|e| format!("the new acceptance: {e:?}"))?;
    same(accepted.acceptance_version, 3, "the new acceptance version")?;
    let entries = h.evidence_kinds().len();
    let repeated = h
        .runtime
        .accept_profile_as(
            &principal(PROFILE_ADMIN),
            &id(PROFILE_ID),
            "1.0.0",
            ProvenanceChoice::Administrator,
            "accept-again",
        )
        .await
        .map_err(|e| format!("the repeated acceptance: {e:?}"))?;
    same(&repeated, &accepted, "the repeated acceptance")?;
    same(
        h.evidence_kinds().len(),
        entries,
        "a repeated acceptance chains nothing",
    )?;
    same(
        current_version(&h)?,
        Some(3),
        "the version after the repeat",
    )?;

    // A withdrawal committed after the marker leaves the marked attempt as it is.
    let hanging = HangingAdapter::new();
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            action_adapter: Some(Arc::clone(&hanging) as Arc<dyn ActionAdapter>),
            ..Setup::default()
        },
    );
    let _run = h.started(1).await;
    let marked = h.approved(1, 42, "").await;
    let runtime = h.runtime.clone();
    let (task, action) = (marked.task_id.clone(), marked.action_id.clone());
    let send = tokio::spawn(async move {
        let _ = runtime.dispatch(&task, &action).await;
    });
    let reached = wait_until(|| {
        hanging.began.load(std::sync::atomic::Ordering::SeqCst) == 1
            && h.attempt(&marked.action_id).state == ActionState::Dispatching
    })
    .await;
    ensure(reached, "the dispatch reaches its send after the marker")?;
    h.withdraw_profile();
    let stored = h.attempt(&marked.action_id);
    same(
        stored.state,
        ActionState::Dispatching,
        "the marked attempt after the withdrawal",
    )?;
    ensure(stored.dispatch_started_at.is_some(), "the marker stays")?;
    let kinds: Vec<String> = h
        .evidence_kinds()
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    let marker = kinds
        .iter()
        .position(|kind| kind == "action.dispatch-marked");
    let withdrawal = kinds
        .iter()
        .rposition(|kind| kind == "acceptance.withdrawn");
    ensure(
        matches!((marker, withdrawal), (Some(m), Some(w)) if m < w),
        &format!("the marker precedes the withdrawal in the chain: {kinds:?}"),
    )?;
    send.abort();

    // A withdrawal committed before the marker denies it, and nothing is sent.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    h.withdraw_profile();
    ensure(
        h.dispatch(&attempt).await.is_err(),
        "the withdrawal denies the marker",
    )?;
    same(
        h.attempt(&attempt.action_id).dispatch_started_at,
        None,
        "no marker",
    )?;
    same(h.target.sent(), 0, "sends after the withdrawal")?;
    Ok(
        "replay, key conflict, stale version, runtime replay, and both marker orders hold"
            .to_owned(),
    )
}

/// CONF-029: lease expiry, a clock rollback, a monotonic jump, a boot change, and a drain each stop
/// new work, and a task in reconciliation keeps its attempt, claim, and reservation.
pub async fn conf_029(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    move_clock(&h, 901);
    let report = h.runtime.lease_tick().map_err(|e| format!("{e:?}"))?;
    same(
        report.paused,
        vec![(task_id(1), ReasonCode::ExecutionLeaseExpired)],
        "the tick past the lease",
    )?;
    same(
        task_of(&h, 1)?.state,
        TaskState::PausedDependency,
        "the expired task",
    )?;

    for (n, wall, monotonic_ms, boot) in [
        (2_u32, "2026-10-31T11:59:50.000+00:00", 0_u64, 1_u64),
        (3, NOW, 10_000, 1),
        (4, NOW, 0, 2),
    ] {
        let h = Harness::build(&ctx.fixtures, Setup::default());
        let _run = h.started(n).await;
        h.clock.set(at(wall), monotonic_ms, boot);
        let report = h.runtime.lease_tick().map_err(|e| format!("{e:?}"))?;
        same(
            report.paused,
            vec![(task_id(n), ReasonCode::TrustedTimeUncertain)],
            &format!("the tick of case {n}"),
        )?;
        let task = task_of(&h, n)?;
        same(
            task.state,
            TaskState::PausedDependency,
            &format!("the task of case {n}"),
        )?;
        let lease = lease_of(&h, &task)?;
        same(lease.drain_state, DrainState::Stopped, "the stopped lease")?;
        same(
            lease.stopped_at,
            Some(at(NOW)),
            "the stop takes the last accepted time",
        )?;
    }

    // A drain stops new work: a new run does not start while the drain is requested.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(5).await;
    h.write_lifecycle(5, true, true);
    h.runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    h.runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(6))
        .await
        .map_err(|e| format!("{e:?}"))?;
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(6), grant_request(6, 6))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let blocked = h.runtime.start_task(&principal(ISSUER), &task_id(6)).await;
    ensure(blocked.is_err(), "a run does not start during a drain")?;

    // The stops keep the reconciliation state of an unknown outcome.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(7).await;
    let attempt = h.approved(7, 42, "").await;
    h.target.set_script(Script::LostResponseAfterAccept);
    let _ = h.dispatch(&attempt).await;
    same(
        task_of(&h, 7)?.state,
        TaskState::ReconcileNeeded,
        "the task after a lost answer",
    )?;
    move_clock(&h, 901);
    h.runtime.lease_tick().map_err(|e| format!("{e:?}"))?;
    h.write_lifecycle(5, true, true);
    h.runtime
        .lifecycle_poll()
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(
        task_of(&h, 7)?.state,
        TaskState::ReconcileNeeded,
        "the task after the stops",
    )?;
    let stored = h.attempt(&attempt.action_id);
    same(
        stored.state,
        ActionState::ReconcileNeeded,
        "the attempt after the stops",
    )?;
    ensure(h.claim_held(&stored), "the claim is kept")?;
    ensure(h.reservation(&stored).is_some(), "the reservation is kept")?;
    same(h.target.sent(), 1, "no send after the stops")?;
    Ok("lease expiry, a rollback, a monotonic jump, a boot change, and a drain stop new work; reconciliation state is kept".to_owned())
}
