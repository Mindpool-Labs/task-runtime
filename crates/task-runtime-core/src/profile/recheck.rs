//! Immediate pre-dispatch execution authority checks.

use super::acceptance::check_withdrawal_read;
use super::admission::evaluate_requirements;
use super::lease::{lease_terms, profile_ref};
use super::parse::withdrawal_behavior;
use super::{
    check_compatibility, lease_check, task_requirements_digest, InstanceIdentity, LifecycleInput,
    LifecycleStatusRead, TaskRequirements, WithdrawalCheck,
};
use crate::canonical;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use crate::records::action_intent::{ActionIntent, DispatchAuthoritySnapshot};
use crate::records::admission::{AdmissionResult, ExecutionAdmissionEvidence};
use crate::records::approval::ApprovalRecordRef;
use crate::records::lease::ExecutionLease;
use crate::records::profile::ExecutionAssuranceProfile;
use crate::records::task_run::VersionedDigestRef;

/// Repeats all execution authority checks immediately before a dispatch marker is committed.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_recheck(
    intent: &ActionIntent,
    profile: &ExecutionAssuranceProfile,
    acceptance: &ExecutionProfileAcceptance,
    admission: &ExecutionAdmissionEvidence,
    lease: &ExecutionLease,
    lifecycle: &LifecycleInput,
    req: &TaskRequirements,
    instance: &InstanceIdentity,
    withdrawal: Option<&WithdrawalCheck>,
    current_trust_source_version: u64,
    admission_version: u64,
    lease_version: u64,
    now: Instant,
    boot_generation: u64,
    monotonic_ok: bool,
    monotonic_elapsed_seconds: u64,
) -> Result<DispatchAuthoritySnapshot, ReasonCode> {
    let profile_ref = profile_ref(profile)?;
    if acceptance.execution_profile_ref != profile_ref {
        return Err(ReasonCode::InputAmbiguous);
    }
    let acceptance_ref = VersionedDigestRef::for_record(
        &acceptance.acceptance_id,
        acceptance.acceptance_version,
        acceptance,
    )?;
    check_acceptance(acceptance, current_trust_source_version, now)?;
    if admission.execution_profile_acceptance_ref != acceptance_ref
        || admission.execution_profile_ref != profile_ref
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let admission_ref =
        VersionedDigestRef::for_record(&admission.admission_id, admission_version, admission)?;
    if lease.execution_admission_ref != admission_ref
        || lease.org_id != admission.org_id
        || lease.task_id != admission.task_id
        || lease.run_epoch != admission.run_epoch
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    // The chain must belong to the run and authority of the intent it authorizes.
    if intent.org_id != admission.org_id
        || intent.task_id != admission.task_id
        || intent.run_epoch != admission.run_epoch
        || intent.execution_profile_ref != profile_ref
        || intent.execution_profile_acceptance_ref != acceptance_ref
        || !same_record(&intent.policy_ref, &lease.policy_ref)
        || !lease
            .grant_refs
            .iter()
            .any(|grant| same_record(&intent.grant_ref, grant))
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    // The requirements must be the ones compared with the profile at admission.
    if task_requirements_digest(req)? != admission.task_requirements_digest {
        return Err(ReasonCode::InputAmbiguous);
    }
    // Time is checked before the profile window, so a rollback reports uncertain time.
    lease_check(
        lease,
        now,
        boot_generation,
        monotonic_ok,
        monotonic_elapsed_seconds,
    )?;
    check_lease_terms(profile, lease)?;
    if boot_generation != instance.boot_generation {
        return Err(ReasonCode::ProfileInstanceChanged);
    }
    // A wall clock that steps back inside the lease window must not extend the other windows.
    let trusted_now = trusted_now(lease, now, monotonic_elapsed_seconds)?;
    if trusted_now >= acceptance.expires_at {
        return Err(ReasonCode::ProfileExpired);
    }
    check_support_and_withdrawal(profile, withdrawal, trusted_now)?;
    check_evidence_freshness(profile, acceptance, req, admission, trusted_now)?;
    check_instance(admission, instance)?;
    check_lifecycle(lifecycle)?;
    check_compatibility(profile, req)?;

    let lease_ref = VersionedDigestRef::for_record(&lease.lease_id, lease_version, lease)?;
    let snapshot = DispatchAuthoritySnapshot {
        execution_profile_acceptance_ref: acceptance_ref,
        trust_source_version: current_trust_source_version,
        withdrawal_version: withdrawal.map_or(0, |check| check.version),
        withdrawal_status: withdrawal
            .map_or("not_withdrawn", |check| {
                if check.withdrawn {
                    "withdrawn"
                } else {
                    "not_withdrawn"
                }
            })
            .to_owned(),
        admission_evidence_refs: vec![admission_ref],
        execution_lease_ref: lease_ref,
        lifecycle_generation: lifecycle.generation,
        trusted_time_ref: lease.trusted_time_ref.clone(),
    };
    // `lease_version`, `withdrawal.version`, and `lifecycle.generation` reach the canonical
    // 2^53-1 integer bound only through this call.
    // The bytes are not needed, the refusal is. Delete this call and
    // `versions_over_the_canonical_bound_are_refused` fails.
    canonical::bytes(&snapshot)?;
    Ok(snapshot)
}

fn check_acceptance(
    acceptance: &ExecutionProfileAcceptance,
    current_trust_source_version: u64,
    now: Instant,
) -> Result<(), ReasonCode> {
    match acceptance.decision {
        AcceptanceDecision::Accepted => {}
        AcceptanceDecision::Withdrawn => return Err(ReasonCode::ProfileWithdrawn),
        AcceptanceDecision::Rejected => return Err(ReasonCode::ProfileUntrusted),
    }
    if current_trust_source_version != acceptance.trust_source_version {
        return Err(ReasonCode::ProfileTrustSourceChanged);
    }
    if now >= acceptance.expires_at {
        return Err(ReasonCode::ProfileExpired);
    }
    Ok(())
}

fn trusted_now(
    lease: &ExecutionLease,
    now: Instant,
    monotonic_elapsed_seconds: u64,
) -> Result<Instant, ReasonCode> {
    let monotonic_now = lease.issued_at.plus_seconds(monotonic_elapsed_seconds);
    if lease.issued_at.seconds_until(monotonic_now) != Some(monotonic_elapsed_seconds) {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    Ok(now.max(monotonic_now))
}

fn check_lease_terms(
    profile: &ExecutionAssuranceProfile,
    lease: &ExecutionLease,
) -> Result<(), ReasonCode> {
    let terms = lease_terms(profile)?;
    let within_maximum = matches!(
        lease.issued_at.seconds_until(lease.not_after),
        Some(duration) if duration <= terms.max_lease_seconds
    );
    if lease.running_work_mode != terms.running_work_mode
        || lease.stop_condition != terms.stop_condition
        || lease.local_enforcement_subject != terms.local_enforcement_subject
        || !within_maximum
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(())
}

fn check_support_and_withdrawal(
    profile: &ExecutionAssuranceProfile,
    withdrawal: Option<&WithdrawalCheck>,
    now: Instant,
) -> Result<(), ReasonCode> {
    match (&profile.withdrawal_ref, withdrawal) {
        (None, None) => {}
        (Some(reference), Some(check)) if reference == &check.withdrawal_ref => {
            let behavior = withdrawal_behavior(profile)?.ok_or(ReasonCode::InputAmbiguous)?;
            check_withdrawal_read(&behavior, check, now)?;
        }
        _ => return Err(ReasonCode::InputAmbiguous),
    }
    if profile.status != "supported" {
        return Err(ReasonCode::ProfileUnsupported);
    }
    if now < profile.valid_from || now >= profile.expires_at {
        return Err(ReasonCode::ProfileExpired);
    }
    Ok(())
}

fn check_evidence_freshness(
    profile: &ExecutionAssuranceProfile,
    acceptance: &ExecutionProfileAcceptance,
    req: &TaskRequirements,
    admission: &ExecutionAdmissionEvidence,
    now: Instant,
) -> Result<(), ReasonCode> {
    if admission.admission_result != AdmissionResult::Admitted
        || admission.reason_code != ReasonCode::Admitted
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let admitted_instance = InstanceIdentity {
        host_subject: admission.host_subject.clone(),
        workspace_subject: admission.workspace_subject.clone(),
        boot_generation: admission.boot_generation,
        configuration_generation: admission.configuration_generation,
        runtime_identity: admission.runtime_identity.clone(),
        model_identity: admission.model_identity.clone(),
        adapter_identities: admission.adapter_identities.clone(),
    };
    let evidence = evaluate_requirements(
        profile,
        acceptance,
        req,
        &admission.observations,
        &admitted_instance,
        &LifecycleInput {
            status_ref: admission.lifecycle_status_ref.clone(),
            generation: admission.lifecycle_generation,
            status: LifecycleStatusRead::Compatible,
        },
        &admission.trusted_time_ref,
        now,
        admission.admission_id.clone(),
        &admission.org_id,
        &admission.task_id,
        admission.run_epoch,
    )?;
    match evidence.reason_code {
        ReasonCode::Admitted => Ok(()),
        ReasonCode::ProfileEvidenceStale => Err(ReasonCode::ProfileEvidenceStale),
        ReasonCode::ProfileInstanceChanged => Err(ReasonCode::ProfileInstanceChanged),
        ReasonCode::SchemaUnsupported => Err(ReasonCode::SchemaUnsupported),
        ReasonCode::ProfileIncompatible => Err(ReasonCode::ProfileIncompatible),
        _ => Err(ReasonCode::InputAmbiguous),
    }
}

fn check_instance(
    admission: &ExecutionAdmissionEvidence,
    instance: &InstanceIdentity,
) -> Result<(), ReasonCode> {
    let unchanged = admission.host_subject == instance.host_subject
        && admission.workspace_subject == instance.workspace_subject
        && admission.boot_generation == instance.boot_generation
        && admission.configuration_generation == instance.configuration_generation
        && admission.runtime_identity == instance.runtime_identity
        && admission.model_identity == instance.model_identity
        && admission.adapter_identities == instance.adapter_identities;
    if unchanged {
        Ok(())
    } else {
        Err(ReasonCode::ProfileInstanceChanged)
    }
}

fn check_lifecycle(lifecycle: &LifecycleInput) -> Result<(), ReasonCode> {
    match lifecycle.status {
        LifecycleStatusRead::Compatible => Ok(()),
        LifecycleStatusRead::Incompatible => Err(ReasonCode::LifecycleDrainRequired),
        LifecycleStatusRead::Unreadable => Err(ReasonCode::LifecycleStatusUnavailable),
    }
}

fn same_record(reference: &ApprovalRecordRef, other: &VersionedDigestRef) -> bool {
    reference.id == other.id
        && reference.version == other.version
        && reference.digest == other.digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::Digest;
    use crate::ids::Id;
    use crate::instant::Instant;
    use crate::profile::{
        issue_lease, parse_profile, InstanceIdentity, LifecycleInput, LifecycleStatusRead,
        TaskRequirements, WithdrawalCheck,
    };
    use crate::reason::ReasonCode;
    use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
    use crate::records::action_intent::{ActionIntent, ActionState, ClaimScope};
    use crate::records::admission::{ComponentIdentity, ExecutionAdmissionEvidence, Observation};
    use crate::records::approval::ApprovalRecordRef;
    use crate::records::policy::BudgetMode;
    use crate::records::task_run::{
        record_reference_digest, ExecutionProfileRef, VersionedDigestRef,
    };
    use crate::records::BoundedValue;
    use crate::schema::SchemaVersion;
    use std::collections::BTreeMap;

    const PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/conformance-process-1.json");

    struct Inputs {
        profile: crate::records::profile::ExecutionAssuranceProfile,
        acceptance: ExecutionProfileAcceptance,
        admission: ExecutionAdmissionEvidence,
        lease: crate::records::lease::ExecutionLease,
        lifecycle: LifecycleInput,
        requirements: TaskRequirements,
        instance: InstanceIdentity,
        withdrawal: WithdrawalCheck,
        now: Instant,
    }

    fn instant(value: &str) -> Instant {
        Instant::parse(value).unwrap()
    }
    fn id(value: &str) -> Id {
        Id::parse(value).unwrap()
    }

    fn component(name: &str) -> ComponentIdentity {
        ComponentIdentity {
            id: name.to_owned(),
            version: "1.0.0".to_owned(),
            digest: Digest::sha256(name.as_bytes()),
        }
    }

    fn matching_requirements() -> TaskRequirements {
        TaskRequirements {
            task_class: "change-review".to_owned(),
            consequence_class: "reversible-low".to_owned(),
            data_class: "internal-code".to_owned(),
            tools: vec!["merge_change".to_owned()],
            action_classes: vec!["repository-write".to_owned()],
            needs_human_approval: true,
            runtime: BTreeMap::from([
                ("operating_system".to_owned(), "linux".to_owned()),
                ("architecture".to_owned(), "x86_64".to_owned()),
                ("accelerator".to_owned(), "none".to_owned()),
                ("runtime".to_owned(), "process".to_owned()),
                ("model".to_owned(), "none".to_owned()),
                ("memory".to_owned(), "2GiB".to_owned()),
                ("storage".to_owned(), "8GiB".to_owned()),
                ("network".to_owned(), "none".to_owned()),
                ("adapter".to_owned(), "merge-change-1".to_owned()),
            ]),
        }
    }

    fn inputs() -> Inputs {
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let mut profile = parse_profile(PROFILE, now).unwrap();
        profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([])).unwrap();
        profile.withdrawal_ref = Some("withdrawal/source".to_owned());
        profile.withdrawal_behavior = withdrawal_behavior(3600);
        profile.profile_digest = crate::profile::profile_digest(&profile).unwrap();
        inputs_for_profile(profile, now)
    }

    fn withdrawal_behavior(max_age_seconds: u64) -> BoundedValue {
        BoundedValue::new(serde_json::json!({
            "on_withdrawn": "deny",
            "on_unavailable": "deny",
            "on_stale": "deny",
            "max_age_seconds": max_age_seconds
        }))
        .unwrap()
    }

    fn inputs_for_profile(
        profile: crate::records::profile::ExecutionAssuranceProfile,
        now: Instant,
    ) -> Inputs {
        let acceptance = ExecutionProfileAcceptance {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            acceptance_id: id("acc_00000000000000000000000000000001"),
            acceptance_version: 3,
            execution_profile_ref: ExecutionProfileRef {
                id: profile.profile_id.clone(),
                version: profile.profile_version.clone(),
                schema_version: profile.schema_version,
                digest: profile.profile_digest.clone(),
            },
            decision: AcceptanceDecision::Accepted,
            reason_code: ReasonCode::Accepted,
            decided_at: now,
            expires_at: profile.expires_at,
            decided_by: "administrator".to_owned(),
            decision_method: "explicit-administrator".to_owned(),
            trust_source_ref: "local-trust".to_owned(),
            trust_source_version: 4,
            trust_source_digest: Digest::sha256(b"local-trust"),
            publisher_provenance_result: "administrator-acceptance".to_owned(),
            withdrawal_ref: None,
            withdrawal_version: 0,
            withdrawal_effective_at: None,
            withdrawal_checked_at: now,
            evidence_refs: Vec::new(),
        };
        let instance = InstanceIdentity {
            host_subject: "host-a".to_owned(),
            workspace_subject: "workspace-a".to_owned(),
            boot_generation: 5,
            configuration_generation: 6,
            runtime_identity: component("runtime-a"),
            model_identity: Some(component("model-a")),
            adapter_identities: vec![component("adapter-a")],
        };
        let lifecycle = LifecycleInput {
            status_ref: "lifecycle/status/7".to_owned(),
            generation: 7,
            status: LifecycleStatusRead::Compatible,
        };
        let (task, workflow) = super::super::admission::pinned_task(&matching_requirements());
        let admission = crate::profile::evaluate_admission(
            &profile,
            &acceptance,
            &task,
            &workflow,
            &[] as &[Observation],
            &instance,
            &lifecycle,
            "trusted-time/1",
            now,
            id("adm_00000000000000000000000000000001"),
            &id("org_00000000000000000000000000000001"),
            &id("task_00000000000000000000000000000001"),
            8,
        )
        .unwrap();
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        let lease = issue_lease(
            &admission,
            &profile,
            &[grant_ref("1")],
            &policy,
            11,
            5,
            7,
            now,
            "trusted-time/1",
            id("lease_00000000000000000000000000000001"),
        )
        .unwrap();
        Inputs {
            profile,
            acceptance,
            admission,
            lease,
            lifecycle,
            requirements: matching_requirements(),
            instance,
            withdrawal: WithdrawalCheck {
                withdrawal_ref: "withdrawal/source".to_owned(),
                version: 12,
                effective_at: None,
                checked_at: now,
                withdrawn: false,
            },
            now,
        }
    }

    fn grant_ref(name: &str) -> VersionedDigestRef {
        VersionedDigestRef {
            id: id(&format!("grant_0000000000000000000000000000000{name}")),
            version: 2,
            digest: Digest::sha256(name.as_bytes()),
        }
    }

    fn record_ref(reference: &VersionedDigestRef) -> ApprovalRecordRef {
        ApprovalRecordRef {
            id: reference.id.clone(),
            version: reference.version,
            digest: reference.digest.clone(),
        }
    }

    /// Builds the action intent whose run and authority match the test inputs.
    fn matching_intent(input: &Inputs) -> ActionIntent {
        let operation_id = id("op_00000000000000000000000000000001");
        ActionIntent {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            action_id: id("act_00000000000000000000000000000001"),
            attempt_id: id("att_00000000000000000000000000000001"),
            operation_id: operation_id.clone(),
            org_id: input.admission.org_id.clone(),
            task_id: input.admission.task_id.clone(),
            run_epoch: input.admission.run_epoch,
            execution_profile_ref: profile_ref(&input.profile).unwrap(),
            execution_profile_acceptance_ref: VersionedDigestRef::for_record(
                &input.acceptance.acceptance_id,
                input.acceptance.acceptance_version,
                &input.acceptance,
            )
            .unwrap(),
            adapter_id: "merge-change".to_owned(),
            adapter_version: "1.0.0".to_owned(),
            action_schema_version: SchemaVersion { major: 1, minor: 0 },
            method: "POST".to_owned(),
            normalized_target: "https://example.test/merge".to_owned(),
            canonical_parameters: BoundedValue::new(serde_json::json!({})).unwrap(),
            approval_binding_digest: Digest::sha256(b"approval-binding"),
            context_digest: Digest::sha256(b"context"),
            subject: "agent".to_owned(),
            audience: "merge-change".to_owned(),
            grant_ref: record_ref(&input.lease.grant_refs[0]),
            policy_ref: record_ref(&input.lease.policy_ref),
            approval_ref: None,
            claim_id: id("claim_00000000000000000000000000000001"),
            claim_scope: ClaimScope {
                org_id: input.admission.org_id.clone(),
                task_id: input.admission.task_id.clone(),
                operation_id,
            },
            budget_reservation_id: id("resv_00000000000000000000000000000001"),
            budget_mode: BudgetMode::HardCap,
            dispatch_authority_snapshot: None,
            state: ActionState::IntentRecorded,
            intent_recorded_at: input.now,
            dispatch_started_at: None,
            expires_at: input.now.plus_seconds(600),
            request_idempotency_key: "request-1".to_owned(),
            request_digest: Digest::sha256(b"request"),
        }
    }

    fn run(
        input: &Inputs,
    ) -> Result<crate::records::action_intent::DispatchAuthoritySnapshot, ReasonCode> {
        run_with(input, Some(&input.withdrawal), 5, 0)
    }

    fn run_intent(
        input: &Inputs,
        intent: &ActionIntent,
    ) -> Result<crate::records::action_intent::DispatchAuthoritySnapshot, ReasonCode> {
        dispatch_recheck(
            intent,
            &input.profile,
            &input.acceptance,
            &input.admission,
            &input.lease,
            &input.lifecycle,
            &input.requirements,
            &input.instance,
            Some(&input.withdrawal),
            4,
            11,
            13,
            input.now,
            5,
            true,
            0,
        )
    }

    fn run_with(
        input: &Inputs,
        withdrawal: Option<&WithdrawalCheck>,
        boot_generation: u64,
        monotonic_elapsed_seconds: u64,
    ) -> Result<crate::records::action_intent::DispatchAuthoritySnapshot, ReasonCode> {
        dispatch_recheck(
            &matching_intent(input),
            &input.profile,
            &input.acceptance,
            &input.admission,
            &input.lease,
            &input.lifecycle,
            &input.requirements,
            &input.instance,
            withdrawal,
            4,
            11,
            13,
            input.now,
            boot_generation,
            true,
            monotonic_elapsed_seconds,
        )
    }

    fn rebind_profile(input: &mut Inputs) {
        input.profile.profile_digest = crate::profile::profile_digest(&input.profile).unwrap();
        let profile_ref = ExecutionProfileRef {
            id: input.profile.profile_id.clone(),
            version: input.profile.profile_version.clone(),
            schema_version: input.profile.schema_version,
            digest: input.profile.profile_digest.clone(),
        };
        input.acceptance.execution_profile_ref = profile_ref.clone();
        input.admission.execution_profile_ref = profile_ref;
        rebind_acceptance(input);
    }

    fn rebind_acceptance(input: &mut Inputs) {
        input.admission.execution_profile_acceptance_ref = VersionedDigestRef::for_record(
            &input.acceptance.acceptance_id,
            input.acceptance.acceptance_version,
            &input.acceptance,
        )
        .unwrap();
        input.lease.execution_admission_ref.digest =
            record_reference_digest(&input.admission).unwrap();
    }

    #[test]
    fn valid_inputs_create_exact_snapshot_references() {
        let mut input = inputs();
        input.acceptance.trust_source_version = 14;
        rebind_acceptance(&mut input);
        input.lease.lifecycle_generation = 18;
        input.lease.trusted_time_ref = "trusted-time/lease".to_owned();
        input.lifecycle.generation = 17;
        let snapshot = dispatch_recheck(
            &matching_intent(&input),
            &input.profile,
            &input.acceptance,
            &input.admission,
            &input.lease,
            &input.lifecycle,
            &input.requirements,
            &input.instance,
            Some(&input.withdrawal),
            14,
            11,
            13,
            input.now,
            5,
            true,
            0,
        )
        .unwrap();
        assert_eq!(
            snapshot.execution_profile_acceptance_ref.id,
            input.acceptance.acceptance_id
        );
        assert_eq!(
            snapshot.execution_profile_acceptance_ref.version,
            input.acceptance.acceptance_version
        );
        assert_eq!(
            snapshot.execution_profile_acceptance_ref.digest,
            record_reference_digest(&input.acceptance).unwrap()
        );
        assert_eq!(snapshot.trust_source_version, 14);
        assert_eq!(snapshot.withdrawal_version, 12);
        assert_eq!(snapshot.withdrawal_status, "not_withdrawn");
        assert_eq!(snapshot.admission_evidence_refs.len(), 1);
        assert_eq!(
            snapshot.admission_evidence_refs[0].id,
            input.admission.admission_id
        );
        assert_eq!(snapshot.admission_evidence_refs[0].version, 11);
        assert_eq!(
            snapshot.admission_evidence_refs[0].digest,
            record_reference_digest(&input.admission).unwrap()
        );
        assert_eq!(snapshot.execution_lease_ref.id, input.lease.lease_id);
        assert_eq!(snapshot.execution_lease_ref.version, 13);
        assert_eq!(
            snapshot.execution_lease_ref.digest,
            record_reference_digest(&input.lease).unwrap()
        );
        assert_eq!(input.admission.lifecycle_generation, 7);
        assert_eq!(input.lease.lifecycle_generation, 18);
        assert_eq!(snapshot.lifecycle_generation, 17);
        assert_eq!(input.admission.trusted_time_ref, "trusted-time/1");
        assert_eq!(snapshot.trusted_time_ref, "trusted-time/lease");
    }

    #[test]
    fn execution_lease_is_bound_to_its_admission() {
        for change in 0..4 {
            let mut input = inputs();
            match change {
                0 => {
                    input.lease.execution_admission_ref.digest = Digest::sha256(b"other-admission")
                }
                1 => input.lease.org_id = id("org_00000000000000000000000000000002"),
                2 => input.lease.task_id = id("task_00000000000000000000000000000002"),
                3 => input.lease.run_epoch += 1,
                _ => unreachable!(),
            }

            assert_eq!(
                run(&input),
                Err(ReasonCode::InputAmbiguous),
                "binding member {change}"
            );
        }
    }

    #[test]
    fn acceptance_profile_id_is_bound_to_the_profile() {
        let mut input = inputs();
        input.acceptance.execution_profile_ref.id = id("profile_00000000000000000000000000000002");
        rebind_acceptance(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn acceptance_profile_version_is_bound_to_the_profile() {
        let mut input = inputs();
        input.acceptance.execution_profile_ref.version = "2.0.0".to_owned();
        rebind_acceptance(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn acceptance_profile_schema_is_bound_to_the_profile() {
        let mut input = inputs();
        input.acceptance.execution_profile_ref.schema_version.minor += 1;
        rebind_acceptance(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn acceptance_profile_digest_is_bound_to_the_profile() {
        let mut input = inputs();
        input.acceptance.execution_profile_ref.digest = Digest::sha256(b"other-profile");
        rebind_acceptance(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn withdrawn_acceptance_of_another_profile_is_ambiguous() {
        let mut input = inputs();
        input.acceptance.execution_profile_ref.digest = Digest::sha256(b"other-profile");
        input.acceptance.decision = AcceptanceDecision::Withdrawn;
        rebind_acceptance(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn admission_is_bound_to_the_acceptance() {
        let mut input = inputs();
        input.admission.execution_profile_acceptance_ref.digest =
            Digest::sha256(b"other-acceptance");
        input.lease.execution_admission_ref.digest =
            record_reference_digest(&input.admission).unwrap();
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn versions_over_the_canonical_bound_are_refused() {
        let input = inputs();
        assert_eq!(
            dispatch_recheck(
                &matching_intent(&input),
                &input.profile,
                &input.acceptance,
                &input.admission,
                &input.lease,
                &input.lifecycle,
                &input.requirements,
                &input.instance,
                Some(&input.withdrawal),
                4,
                11,
                crate::canonical::MAX_INTEGER + 1,
                input.now,
                5,
                true,
                0,
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn current_acceptance_and_trust_source_are_rechecked() {
        let mut input = inputs();
        input.acceptance.decision = AcceptanceDecision::Rejected;
        assert_eq!(run(&input), Err(ReasonCode::ProfileUntrusted));
        let input = inputs();
        assert_eq!(
            dispatch_recheck(
                &matching_intent(&input),
                &input.profile,
                &input.acceptance,
                &input.admission,
                &input.lease,
                &input.lifecycle,
                &input.requirements,
                &input.instance,
                Some(&input.withdrawal),
                5,
                11,
                13,
                input.now,
                5,
                true,
                0,
            ),
            Err(ReasonCode::ProfileTrustSourceChanged)
        );
    }

    #[test]
    fn withdrawn_acceptance_reports_withdrawn() {
        let mut input = inputs();
        input.acceptance.decision = AcceptanceDecision::Withdrawn;
        assert_eq!(run(&input), Err(ReasonCode::ProfileWithdrawn));
    }

    #[test]
    fn an_uncanonicalizable_acceptance_is_ambiguous_before_its_decision_is_read() {
        let mut input = inputs();
        let intent = matching_intent(&input);
        input.acceptance.decision = AcceptanceDecision::Withdrawn;
        input.acceptance.acceptance_version = crate::canonical::MAX_INTEGER + 1;
        assert_eq!(run_intent(&input, &intent), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn withdrawal_support_and_profile_window_are_rechecked() {
        let mut input = inputs();
        input.withdrawal.withdrawn = true;
        assert_eq!(run(&input), Err(ReasonCode::ProfileWithdrawn));
        let mut input = inputs();
        input.profile.status = "retired".to_owned();
        rebind_profile(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::ProfileUnsupported));
        let mut input = inputs();
        input.profile.expires_at = input.now;
        rebind_profile(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::ProfileExpired));
    }

    #[test]
    fn a_passed_withdrawal_effective_time_is_refused() {
        let mut input = inputs();
        input.withdrawal.effective_at = Some(input.now.plus_seconds(1));
        assert!(run(&input).is_ok());
        input.withdrawal.effective_at = Some(input.now);
        assert_eq!(run(&input), Err(ReasonCode::ProfileWithdrawn));
    }

    #[test]
    fn a_withdrawal_read_older_than_the_maximum_age_is_refused() {
        let mut input = inputs();
        input.profile.withdrawal_behavior = withdrawal_behavior(300);
        rebind_profile(&mut input);
        input.withdrawal.checked_at = instant("2026-09-20T11:55:00.000+00:00");
        assert!(run(&input).is_ok());
        input.withdrawal.checked_at = instant("2026-09-20T11:54:59.000+00:00");
        assert_eq!(run(&input), Err(ReasonCode::ProfileEvidenceStale));
    }

    #[test]
    fn a_withdrawal_read_from_the_future_is_refused() {
        let mut input = inputs();
        input.withdrawal.checked_at = input.now.plus_seconds(1);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
        input.withdrawal.withdrawn = true;
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn rollback_within_the_lease_does_not_refresh_the_withdrawal_read() {
        let mut input = inputs();
        input.profile.withdrawal_behavior = withdrawal_behavior(300);
        rebind_profile(&mut input);
        roll_back_within_the_lease(&mut input);
        assert!(run_with(&input, Some(&input.withdrawal), 5, 0).is_ok());
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 301),
            Err(ReasonCode::ProfileEvidenceStale)
        );
    }

    #[test]
    fn rollback_within_the_lease_does_not_postpone_the_withdrawal() {
        let mut input = inputs();
        input.withdrawal.effective_at = Some(input.lease.issued_at.plus_seconds(100));
        roll_back_within_the_lease(&mut input);
        assert!(run_with(&input, Some(&input.withdrawal), 5, 0).is_ok());
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 100),
            Err(ReasonCode::ProfileWithdrawn)
        );
    }

    #[test]
    fn withdrawal_read_is_bound_to_the_profile() {
        let mut input = inputs();
        input.withdrawal.withdrawal_ref = "withdrawal/other".to_owned();
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));

        let mut input = inputs();
        input.profile.withdrawal_ref = None;
        rebind_profile(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn profile_without_withdrawal_source_dispatches() {
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let mut profile = parse_profile(PROFILE, now).unwrap();
        profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([])).unwrap();
        profile.profile_digest = crate::profile::profile_digest(&profile).unwrap();
        let input = inputs_for_profile(profile, now);

        let snapshot = dispatch_recheck(
            &matching_intent(&input),
            &input.profile,
            &input.acceptance,
            &input.admission,
            &input.lease,
            &input.lifecycle,
            &input.requirements,
            &input.instance,
            None,
            4,
            11,
            13,
            input.now,
            5,
            true,
            0,
        )
        .unwrap();

        assert_eq!(snapshot.withdrawal_version, 0);
        assert_eq!(snapshot.withdrawal_status, "not_withdrawn");
    }

    #[test]
    fn profile_with_withdrawal_source_requires_a_read() {
        let input = inputs();
        assert_eq!(
            dispatch_recheck(
                &matching_intent(&input),
                &input.profile,
                &input.acceptance,
                &input.admission,
                &input.lease,
                &input.lifecycle,
                &input.requirements,
                &input.instance,
                None,
                4,
                11,
                13,
                input.now,
                5,
                true,
                0,
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn stale_required_evidence_is_rechecked() {
        let mut input = inputs();
        input.profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([{
            "evidence_kind":"host", "accepted_source":"operator-file", "verifier_profile":"trusted-operator-reported",
            "expected":{"constraint":"equals", "value":"host-a"}, "freshness_seconds":10, "on_missing_or_invalid":"deny"
        }])).unwrap();
        input.admission.observations = vec![Observation {
            evidence_type: "host".to_owned(),
            source: "operator-file".to_owned(),
            subject: "host-a".to_owned(),
            observed_at: instant("2026-09-20T11:00:00.000+00:00"),
            valid_from: instant("2026-09-20T11:00:00.000+00:00"),
            valid_until: instant("2026-09-20T13:00:00.000+00:00"),
            value: Some(BoundedValue::new(serde_json::json!("host-a")).unwrap()),
            digest: None,
            verifier_result: "pass".to_owned(),
            evidence_ref: "evidence/host".to_owned(),
            assurance_origin: crate::records::admission::AssuranceOrigin::TrustedOperatorReport,
        }];
        rebind_profile(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::ProfileEvidenceStale));
    }

    #[test]
    fn unsupported_evidence_schema_keeps_its_reason() {
        let mut input = inputs();
        input.profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([{
            "evidence_kind":"host", "accepted_source":"operator-file", "verifier_profile":"trusted-operator-reported",
            "expected":{"constraint":"unknown"}, "freshness_seconds":10, "on_missing_or_invalid":"deny"
        }])).unwrap();
        input.admission.observations = vec![Observation {
            evidence_type: "host".to_owned(),
            source: "operator-file".to_owned(),
            subject: "host-a".to_owned(),
            observed_at: input.now,
            valid_from: input.now,
            valid_until: input.now.plus_seconds(10),
            value: Some(BoundedValue::new(serde_json::json!("host-a")).unwrap()),
            digest: None,
            verifier_result: "pass".to_owned(),
            evidence_ref: "evidence/host".to_owned(),
            assurance_origin: crate::records::admission::AssuranceOrigin::TrustedOperatorReport,
        }];
        rebind_profile(&mut input);

        assert_eq!(run(&input), Err(ReasonCode::SchemaUnsupported));
    }

    #[test]
    fn instance_evidence_change_keeps_its_reason() {
        let mut input = inputs();
        input.profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([{
            "evidence_kind":"host", "accepted_source":"operator-file", "verifier_profile":"trusted-operator-reported",
            "expected":{"constraint":"equals", "value":"host-a"}, "freshness_seconds":10, "on_missing_or_invalid":"deny"
        }])).unwrap();
        input.admission.observations = vec![Observation {
            evidence_type: "host".to_owned(),
            source: "operator-file".to_owned(),
            subject: "host-b".to_owned(),
            observed_at: input.now,
            valid_from: input.now,
            valid_until: input.now.plus_seconds(10),
            value: Some(BoundedValue::new(serde_json::json!("host-b")).unwrap()),
            digest: None,
            verifier_result: "pass".to_owned(),
            evidence_ref: "evidence/host".to_owned(),
            assurance_origin: crate::records::admission::AssuranceOrigin::TrustedOperatorReport,
        }];
        rebind_profile(&mut input);

        assert_eq!(run(&input), Err(ReasonCode::ProfileInstanceChanged));
    }

    #[test]
    fn each_actual_instance_member_is_rechecked() {
        for change in 0..7 {
            let mut input = inputs();
            match change {
                0 => input.instance.host_subject = "host-b".to_owned(),
                1 => input.instance.workspace_subject = "workspace-b".to_owned(),
                2 => input.instance.runtime_identity = component("runtime-b"),
                3 => input.instance.model_identity = Some(component("model-b")),
                4 => {
                    input.instance.boot_generation = 6;
                    input.lease.boot_generation = 6;
                }
                5 => input.instance.configuration_generation += 1,
                6 => input.instance.adapter_identities = vec![component("adapter-b")],
                _ => unreachable!(),
            }
            let boot_generation = input.instance.boot_generation;
            assert_eq!(
                run_with(&input, Some(&input.withdrawal), boot_generation, 0),
                Err(ReasonCode::ProfileInstanceChanged),
                "member {change}"
            );
        }
    }

    #[test]
    fn execution_lease_is_rechecked() {
        let mut input = inputs();
        input.now = input.lease.not_after;
        assert_eq!(run(&input), Err(ReasonCode::ExecutionLeaseExpired));
        let input = inputs();
        assert_eq!(
            dispatch_recheck(
                &matching_intent(&input),
                &input.profile,
                &input.acceptance,
                &input.admission,
                &input.lease,
                &input.lifecycle,
                &input.requirements,
                &input.instance,
                Some(&input.withdrawal),
                4,
                11,
                13,
                input.now,
                6,
                true,
                0,
            ),
            Err(ReasonCode::TrustedTimeUncertain)
        );
    }

    #[test]
    fn lifecycle_status_is_rechecked() {
        let mut input = inputs();
        input.lifecycle.status = LifecycleStatusRead::Incompatible;
        assert_eq!(run(&input), Err(ReasonCode::LifecycleDrainRequired));
        let mut input = inputs();
        input.lifecycle.status = LifecycleStatusRead::Unreadable;
        assert_eq!(run(&input), Err(ReasonCode::LifecycleStatusUnavailable));
    }

    #[test]
    fn task_compatibility_is_rechecked() {
        let mut input = inputs();
        input.profile.eligible_task_classes = BoundedValue::new(serde_json::json!({
            "task_classes": ["change-review"],
            "consequence_classes": ["reversible-low"],
            "data_classes": ["internal-code"],
            "tools": [],
            "external_action_classes": ["repository-write"],
            "human_approval_classes": ["required"]
        }))
        .unwrap();
        rebind_profile(&mut input);
        assert_eq!(run(&input), Err(ReasonCode::ProfileIncompatible));
    }

    #[test]
    fn admitted_requirements_dispatch() {
        let input = inputs();
        assert_eq!(
            input.admission.task_requirements_digest,
            task_requirements_digest(&input.requirements).unwrap()
        );
        assert!(run(&input).is_ok());
    }

    #[test]
    fn requirements_other_than_the_admitted_ones_are_refused() {
        for change in 0..3 {
            let mut input = inputs();
            match change {
                0 => input.requirements.needs_human_approval = false,
                1 => input.requirements.action_classes.clear(),
                2 => {
                    input
                        .requirements
                        .runtime
                        .insert("region".to_owned(), "local".to_owned());
                }
                _ => unreachable!(),
            }
            assert_eq!(
                run(&input),
                Err(ReasonCode::InputAmbiguous),
                "requirements member {change}"
            );
        }
    }

    #[test]
    fn compatible_substitute_requirements_are_refused() {
        let mut input = inputs();
        input
            .requirements
            .runtime
            .insert("region".to_owned(), "local".to_owned());
        assert_eq!(
            check_compatibility(&input.profile, &input.requirements),
            Ok(())
        );
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn admission_naming_another_profile_is_refused() {
        let mut input = inputs();
        input.admission.execution_profile_ref.digest = Digest::sha256(b"other-profile");
        input.lease.execution_admission_ref.digest =
            record_reference_digest(&input.admission).unwrap();
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn each_lease_term_is_bound_to_the_profile() {
        for change in 0..3 {
            let mut input = inputs();
            match change {
                0 => {
                    input.lease.running_work_mode =
                        crate::records::lease::RunningWorkMode::BoundedDrain
                }
                1 => input.lease.stop_condition = "stop-other".to_owned(),
                2 => input.lease.local_enforcement_subject = "other-guard".to_owned(),
                _ => unreachable!(),
            }
            assert_eq!(
                run(&input),
                Err(ReasonCode::InputAmbiguous),
                "term {change}"
            );
        }
    }

    #[test]
    fn lease_window_over_the_profile_maximum_is_refused() {
        let mut input = inputs();
        input.lease.not_after = input.lease.issued_at.plus_seconds(901);
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn profile_with_withdrawal_source_cleared_after_parsing_is_refused() {
        let mut input = inputs();
        input.profile.withdrawal_ref = None;
        assert_eq!(
            run_with(&input, None, 5, 0),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn profile_with_evidence_requirements_emptied_after_parsing_is_refused() {
        let mut input = inputs();
        input.profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([{
            "evidence_kind":"host", "accepted_source":"operator-file", "verifier_profile":"trusted-operator-reported",
            "expected":{"constraint":"equals", "value":"host-a"}, "freshness_seconds":10, "on_missing_or_invalid":"deny"
        }])).unwrap();
        input.admission.observations = vec![Observation {
            evidence_type: "host".to_owned(),
            source: "operator-file".to_owned(),
            subject: "host-a".to_owned(),
            observed_at: input.now,
            valid_from: input.now,
            valid_until: input.now.plus_seconds(10),
            value: Some(BoundedValue::new(serde_json::json!("host-a")).unwrap()),
            digest: None,
            verifier_result: "pass".to_owned(),
            evidence_ref: "evidence/host".to_owned(),
            assurance_origin: crate::records::admission::AssuranceOrigin::TrustedOperatorReport,
        }];
        rebind_profile(&mut input);
        assert!(run(&input).is_ok());

        input.profile.admission_evidence_requirements =
            BoundedValue::new(serde_json::json!([])).unwrap();
        assert_eq!(run(&input), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn stale_instance_after_a_reboot_is_refused() {
        let mut input = inputs();
        input.lease.boot_generation = 6;
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 6, 0),
            Err(ReasonCode::ProfileInstanceChanged)
        );
    }

    #[test]
    fn monotonic_time_past_the_lease_is_rechecked() {
        let mut input = inputs();
        input.now = input.lease.issued_at.plus_seconds(300);
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 900),
            Err(ReasonCode::ExecutionLeaseExpired)
        );
    }

    #[test]
    fn rollback_before_the_profile_window_reports_uncertain_time() {
        let mut input = inputs();
        input.now = instant("2026-09-15T00:00:00.000+00:00");
        assert!(input.now < input.profile.valid_from);
        assert_eq!(run(&input), Err(ReasonCode::TrustedTimeUncertain));
    }

    fn roll_back_within_the_lease(input: &mut Inputs) {
        input.now = input.lease.issued_at.plus_seconds(5);
    }

    #[test]
    fn rollback_within_the_lease_does_not_refresh_evidence() {
        let mut input = inputs();
        input.profile.admission_evidence_requirements = BoundedValue::new(serde_json::json!([{
            "evidence_kind":"host", "accepted_source":"operator-file", "verifier_profile":"trusted-operator-reported",
            "expected":{"constraint":"equals", "value":"host-a"}, "freshness_seconds":10, "on_missing_or_invalid":"deny"
        }])).unwrap();
        input.admission.observations = vec![Observation {
            evidence_type: "host".to_owned(),
            source: "operator-file".to_owned(),
            subject: "host-a".to_owned(),
            observed_at: input.now,
            valid_from: input.now,
            valid_until: input.now.plus_seconds(3600),
            value: Some(BoundedValue::new(serde_json::json!("host-a")).unwrap()),
            digest: None,
            verifier_result: "pass".to_owned(),
            evidence_ref: "evidence/host".to_owned(),
            assurance_origin: crate::records::admission::AssuranceOrigin::TrustedOperatorReport,
        }];
        rebind_profile(&mut input);
        roll_back_within_the_lease(&mut input);
        assert!(run_with(&input, Some(&input.withdrawal), 5, 0).is_ok());
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 840),
            Err(ReasonCode::ProfileEvidenceStale)
        );
        input.now = input.lease.issued_at.plus_seconds(840);
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 0),
            Err(ReasonCode::ProfileEvidenceStale)
        );
    }

    #[test]
    fn rollback_within_the_lease_does_not_extend_the_acceptance() {
        let mut input = inputs();
        input.acceptance.expires_at = input.lease.issued_at.plus_seconds(600);
        rebind_acceptance(&mut input);
        roll_back_within_the_lease(&mut input);
        assert!(run_with(&input, Some(&input.withdrawal), 5, 0).is_ok());
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 840),
            Err(ReasonCode::ProfileExpired)
        );
    }

    #[test]
    fn rollback_within_the_lease_does_not_extend_the_profile() {
        let mut input = inputs();
        input.profile.expires_at = input.lease.issued_at.plus_seconds(600);
        rebind_profile(&mut input);
        roll_back_within_the_lease(&mut input);
        assert!(run_with(&input, Some(&input.withdrawal), 5, 0).is_ok());
        assert_eq!(
            run_with(&input, Some(&input.withdrawal), 5, 840),
            Err(ReasonCode::ProfileExpired)
        );
    }

    fn assert_refused(input: &Inputs, change: impl Fn(&mut ActionIntent)) {
        let mut intent = matching_intent(input);
        assert!(run_intent(input, &intent).is_ok());
        change(&mut intent);
        assert_eq!(run_intent(input, &intent), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn intent_for_another_org_is_refused() {
        assert_refused(&inputs(), |intent| {
            intent.org_id = id("org_00000000000000000000000000000002")
        });
    }

    #[test]
    fn intent_for_another_task_is_refused() {
        assert_refused(&inputs(), |intent| {
            intent.task_id = id("task_00000000000000000000000000000002")
        });
    }

    #[test]
    fn intent_for_another_epoch_is_refused() {
        assert_refused(&inputs(), |intent| intent.run_epoch += 1);
    }

    #[test]
    fn intent_naming_another_profile_is_refused() {
        assert_refused(&inputs(), |intent| {
            intent.execution_profile_ref.digest = Digest::sha256(b"other-profile")
        });
    }

    #[test]
    fn intent_naming_another_acceptance_is_refused() {
        assert_refused(&inputs(), |intent| {
            intent.execution_profile_acceptance_ref.version += 1
        });
    }

    #[test]
    fn intent_with_another_policy_is_refused() {
        let input = inputs();
        assert_refused(&input, |intent| {
            intent.policy_ref.id = id("policy_00000000000000000000000000000002")
        });
        assert_refused(&input, |intent| intent.policy_ref.version += 1);
        assert_refused(&input, |intent| {
            intent.policy_ref.digest = Digest::sha256(b"other-policy")
        });
    }

    #[test]
    fn intent_with_a_grant_not_in_the_lease_is_refused() {
        let input = inputs();
        assert_refused(&input, |intent| {
            intent.grant_ref.id = id("grant_00000000000000000000000000000009")
        });
        assert_refused(&input, |intent| intent.grant_ref.version += 1);
        assert_refused(&input, |intent| {
            intent.grant_ref.digest = Digest::sha256(b"other-grant")
        });
    }

    #[test]
    fn intent_grant_matching_any_lease_grant_dispatches() {
        let mut input = inputs();
        input.lease.grant_refs = vec![grant_ref("1"), grant_ref("2")];
        let mut intent = matching_intent(&input);
        intent.grant_ref = record_ref(&grant_ref("1"));
        assert!(run_intent(&input, &intent).is_ok());
        intent.grant_ref = record_ref(&grant_ref("2"));
        assert!(run_intent(&input, &intent).is_ok());
    }

    #[test]
    fn lease_without_grants_is_refused() {
        let mut input = inputs();
        let intent = matching_intent(&input);
        input.lease.grant_refs = Vec::new();
        assert_eq!(run_intent(&input, &intent), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn intent_mismatch_is_refused_before_the_lease_window() {
        let mut input = inputs();
        input.now = input.lease.not_after;
        let mut intent = matching_intent(&input);
        assert_eq!(
            run_intent(&input, &intent),
            Err(ReasonCode::ExecutionLeaseExpired)
        );
        intent.org_id = id("org_00000000000000000000000000000002");
        assert_eq!(run_intent(&input, &intent), Err(ReasonCode::InputAmbiguous));
    }
}
