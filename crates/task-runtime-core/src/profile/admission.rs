//! Instance-bound execution admission decisions.
//!
//! Run `cargo test -p task-runtime-core profile::admission::tests` to verify matching, freshness,
//! instance binding, lifecycle decisions, and the admission case files.

use super::lease::profile_ref;
use super::{
    check_compatibility, task_requirements_digest, AdmissionEvidenceRequirement,
    AdmissionEvidenceRequirements, TaskRequirements,
};
use crate::canonical;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use crate::records::admission::{
    AdmissionResult, AssuranceOrigin, ComponentIdentity, ExecutionAdmissionEvidence, Observation,
};
use crate::records::profile::ExecutionAssuranceProfile;
use crate::records::task_run::{ExecutionProfileRef, TaskRun, VersionedDigestRef};
use crate::records::workflow::{workflow_digest, WorkflowContract};
use crate::schema::SchemaVersion;

/// The concrete host, workspace, and resolved component identities used by a run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceIdentity {
    /// The customer-local host subject.
    pub host_subject: String,
    /// The customer-local workspace subject.
    pub workspace_subject: String,
    /// The current host boot generation.
    pub boot_generation: u64,
    /// The current runtime configuration generation.
    pub configuration_generation: u64,
    /// The resolved runtime identity.
    pub runtime_identity: ComponentIdentity,
    /// The resolved model identity, when the run uses a model.
    pub model_identity: Option<ComponentIdentity>,
    /// The resolved adapter identities.
    pub adapter_identities: Vec<ComponentIdentity>,
}

/// One read of the external lifecycle status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LifecycleInput {
    /// The exact lifecycle status reference.
    pub status_ref: String,
    /// The lifecycle status generation.
    pub generation: u64,
    /// The result of reading the lifecycle status.
    pub status: LifecycleStatusRead,
}

/// The lifecycle status result used by admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleStatusRead {
    /// The lifecycle status permits new work.
    Compatible,
    /// The lifecycle status requires running work to drain.
    Incompatible,
    /// The lifecycle status could not be read.
    Unreadable,
}

/// Evaluates one concrete instance and records the complete admission decision.
///
/// The task must pin `workflow` by its identifier, version, and recomputed [`workflow_digest`],
/// and must carry `task_id` and `org_id`; otherwise no record is created. The task requirements
/// are the ones the pinned workflow declares, never a caller's own. Denials are selected in
/// acceptance, lifecycle, and profile-requirement order. The acceptance must name this profile by
/// its recomputed digest before its decision or expiry is read. The profile requirements open
/// with task compatibility and continue with the evidence requirements. Every record carries the
/// digest of the workflow's task requirements, admitted or denied. On denial, `valid_until` is
/// folded only over requirements reached before the denial. The `observations` list also stops
/// there, so an invalid later requirement leaves no trace in the record. Run
/// `cargo test -p task-runtime-core profile::admission::tests` to verify this order.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_admission(
    profile: &ExecutionAssuranceProfile,
    acceptance: &ExecutionProfileAcceptance,
    task: &TaskRun,
    workflow: &WorkflowContract,
    observations: &[Observation],
    instance: &InstanceIdentity,
    lifecycle: &LifecycleInput,
    trusted_time_ref: &str,
    now: Instant,
    admission_id: Id,
    org_id: &Id,
    task_id: &Id,
    run_epoch: u64,
) -> Result<ExecutionAdmissionEvidence, ReasonCode> {
    if task.workflow_id != workflow.workflow_id
        || task.workflow_version != workflow.workflow_version
        || task.workflow_digest != workflow_digest(workflow)?
        || task.task_id != *task_id
        || task.org_id != *org_id
        || task.run_epoch != run_epoch
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    evaluate_requirements(
        profile,
        acceptance,
        &workflow.task_requirements,
        observations,
        instance,
        lifecycle,
        trusted_time_ref,
        now,
        admission_id,
        org_id,
        task_id,
        run_epoch,
    )
}

/// Evaluates admission for requirements already bound to the run, as a dispatch recheck does.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_requirements(
    profile: &ExecutionAssuranceProfile,
    acceptance: &ExecutionProfileAcceptance,
    requirements: &TaskRequirements,
    observations: &[Observation],
    instance: &InstanceIdentity,
    lifecycle: &LifecycleInput,
    trusted_time_ref: &str,
    now: Instant,
    admission_id: Id,
    org_id: &Id,
    task_id: &Id,
    run_epoch: u64,
) -> Result<ExecutionAdmissionEvidence, ReasonCode> {
    if run_epoch > canonical::MAX_INTEGER {
        return Err(ReasonCode::InputAmbiguous);
    }
    let acceptance_ref = VersionedDigestRef::for_record(
        &acceptance.acceptance_id,
        acceptance.acceptance_version,
        acceptance,
    )?;
    let profile_ref = profile_ref(profile)?;
    let requirements_digest = task_requirements_digest(requirements)?;

    let mut matched = Vec::new();
    let mut valid_until = profile.expires_at;
    let reason = admission_reason(
        profile,
        &profile_ref,
        acceptance,
        requirements,
        observations,
        instance,
        lifecycle.status,
        now,
        &mut matched,
        &mut valid_until,
    );
    let admission_result = if reason == ReasonCode::Admitted {
        AdmissionResult::Admitted
    } else {
        AdmissionResult::Denied
    };

    Ok(ExecutionAdmissionEvidence {
        schema_version: SchemaVersion { major: 1, minor: 0 },
        admission_id,
        org_id: org_id.clone(),
        task_id: task_id.clone(),
        run_epoch,
        execution_profile_ref: profile_ref,
        execution_profile_acceptance_ref: acceptance_ref,
        task_requirements_digest: requirements_digest,
        host_subject: instance.host_subject.clone(),
        workspace_subject: instance.workspace_subject.clone(),
        boot_generation: instance.boot_generation,
        configuration_generation: instance.configuration_generation,
        runtime_identity: instance.runtime_identity.clone(),
        model_identity: instance.model_identity.clone(),
        adapter_identities: instance.adapter_identities.clone(),
        observations: matched,
        lifecycle_status_ref: lifecycle.status_ref.clone(),
        lifecycle_generation: lifecycle.generation,
        trusted_time_ref: trusted_time_ref.to_owned(),
        admitted_at: now,
        valid_until,
        admission_result,
        reason_code: reason,
    })
}

#[allow(clippy::too_many_arguments)]
fn admission_reason(
    profile: &ExecutionAssuranceProfile,
    profile_ref: &ExecutionProfileRef,
    acceptance: &ExecutionProfileAcceptance,
    task: &TaskRequirements,
    observations: &[Observation],
    instance: &InstanceIdentity,
    lifecycle: LifecycleStatusRead,
    now: Instant,
    matched: &mut Vec<Observation>,
    valid_until: &mut Instant,
) -> ReasonCode {
    // An acceptance of another profile says nothing about this one, not even its own state.
    if acceptance.execution_profile_ref != *profile_ref {
        return ReasonCode::InputAmbiguous;
    }
    match acceptance.decision {
        AcceptanceDecision::Accepted => {}
        AcceptanceDecision::Rejected => return ReasonCode::ProfileUntrusted,
        AcceptanceDecision::Withdrawn => return ReasonCode::ProfileWithdrawn,
    }
    if now < profile.valid_from || now > profile.expires_at || now >= acceptance.expires_at {
        return ReasonCode::ProfileExpired;
    }
    match lifecycle {
        LifecycleStatusRead::Incompatible => return ReasonCode::LifecycleDrainRequired,
        LifecycleStatusRead::Unreadable => return ReasonCode::LifecycleStatusUnavailable,
        LifecycleStatusRead::Compatible => {}
    }
    if let Err(reason) = check_compatibility(profile, task) {
        return reason;
    }

    let requirements =
        match AdmissionEvidenceRequirements::try_from(&profile.admission_evidence_requirements) {
            Ok(requirements) => requirements,
            Err(ReasonCode::SchemaUnsupported) => return ReasonCode::SchemaUnsupported,
            Err(_) => return ReasonCode::InputAmbiguous,
        };

    for requirement in requirements.0 {
        let candidates: Vec<_> = observations
            .iter()
            .filter(|observation| {
                observation.evidence_type == requirement.evidence_kind
                    && observation.source == requirement.accepted_source
            })
            .collect();
        let observation = match candidates.as_slice() {
            [] => return ReasonCode::ProfileEvidenceStale,
            [observation] => *observation,
            _ => return ReasonCode::InputAmbiguous,
        };
        matched.push(observation.clone());
        if observation.valid_until < *valid_until {
            *valid_until = observation.valid_until;
        }

        match check_observation(&requirement, observation, now) {
            Ok(()) => {}
            Err(ObservationFault::Stale) => return ReasonCode::ProfileEvidenceStale,
            Err(ObservationFault::Rejected) => return mismatch_reason(&requirement.evidence_kind),
        }

        match requirement.expected.constraint.as_str() {
            "equals" => {
                let Some(expected) = requirement.expected.value.as_deref() else {
                    return ReasonCode::InputAmbiguous;
                };
                if observation.subject != expected {
                    return mismatch_reason(&requirement.evidence_kind);
                }
                if let Some(actual) = instance_member(&requirement.evidence_kind, instance) {
                    if actual.is_none_or(|actual| observation.subject != actual) {
                        return ReasonCode::ProfileInstanceChanged;
                    }
                }
            }
            "matches-instance" if requirement.expected.value.is_some() => {
                return ReasonCode::InputAmbiguous
            }
            "matches-instance" => match instance_member(&requirement.evidence_kind, instance) {
                Some(Some(actual)) if observation.subject == actual => {}
                Some(_) => return ReasonCode::ProfileInstanceChanged,
                None => return ReasonCode::InputAmbiguous,
            },
            "present" if requirement.expected.value.is_none() => {}
            "present" => return ReasonCode::InputAmbiguous,
            _ => return ReasonCode::SchemaUnsupported,
        }
    }

    ReasonCode::Admitted
}

/// Why an observation does not satisfy its requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationFault {
    /// The time is outside the window of the observation, or the observation is older than the
    /// freshness that the requirement allows.
    Stale,
    /// The verifier did not pass the observation, or its assurance origin is not one that the
    /// requirement allows.
    Rejected,
}

/// Checks one observation against the requirement that it answers, at time `now`.
///
/// The window is `valid_from <= now <= valid_until`. The age is the time from `observed_at` to
/// `now`, and it may not pass `freshness_seconds`. The verifier result must be `pass`. Unless the
/// requirement accepts reports of a trusted operator, the origin must be a verified measurement.
pub fn check_observation(
    requirement: &AdmissionEvidenceRequirement,
    observation: &Observation,
    now: Instant,
) -> Result<(), ObservationFault> {
    let age = observation.observed_at.seconds_until(now);
    if now < observation.valid_from
        || now > observation.valid_until
        || age.is_none_or(|seconds| seconds > requirement.freshness_seconds)
    {
        return Err(ObservationFault::Stale);
    }
    if observation.verifier_result != "pass"
        || (requirement.verifier_profile != "trusted-operator-reported"
            && observation.assurance_origin != AssuranceOrigin::VerifiedMeasurement)
    {
        return Err(ObservationFault::Rejected);
    }
    Ok(())
}

fn mismatch_reason(evidence_kind: &str) -> ReasonCode {
    if instance_member_kind(evidence_kind) {
        ReasonCode::ProfileInstanceChanged
    } else {
        ReasonCode::ProfileEvidenceStale
    }
}

fn instance_member(evidence_kind: &str, instance: &InstanceIdentity) -> Option<Option<String>> {
    match evidence_kind {
        "host" => Some(Some(instance.host_subject.clone())),
        "workspace" => Some(Some(instance.workspace_subject.clone())),
        "boot" => Some(Some(instance.boot_generation.to_string())),
        "configuration-generation" => Some(Some(instance.configuration_generation.to_string())),
        "runtime" => Some(Some(instance.runtime_identity.id.clone())),
        "model" => Some(
            instance
                .model_identity
                .as_ref()
                .map(|model| model.id.clone()),
        ),
        _ => None,
    }
}

fn instance_member_kind(evidence_kind: &str) -> bool {
    matches!(
        evidence_kind,
        "host" | "workspace" | "boot" | "configuration-generation" | "runtime" | "model"
    )
}

/// Builds a workflow contract that declares `requirements` and the test task that pins it.
#[cfg(test)]
pub(super) fn pinned_task(requirements: &TaskRequirements) -> (TaskRun, WorkflowContract) {
    let mut workflow: WorkflowContract = crate::strict_json::from_slice(
        include_bytes!("../../../../fixtures/workflows/change-review-1.json"),
        crate::strict_json::StrictMode::NoFloats,
    )
    .unwrap();
    workflow.eligible_task_class = requirements.task_class.clone();
    workflow.task_requirements = requirements.clone();
    let created_at = Instant::parse("2026-09-19T10:00:00.000+00:00").unwrap();
    let task = TaskRun {
        schema_version: SchemaVersion { major: 1, minor: 0 },
        task_id: Id::parse("task_00000000000000000000000000000001").unwrap(),
        org_id: Id::parse("org_00000000000000000000000000000001").unwrap(),
        workflow_id: workflow.workflow_id.clone(),
        workflow_version: workflow.workflow_version,
        workflow_digest: workflow_digest(&workflow).unwrap(),
        initiator_subject: "operator".to_owned(),
        trigger_kind: crate::records::task_run::TriggerKind::Person,
        trigger_ref: "local".to_owned(),
        input_digest: crate::digest::Digest::sha256(b"input"),
        context_refs: Vec::new(),
        state: crate::records::task_run::TaskState::Ready,
        state_version: 1,
        run_epoch: 8,
        execution_profile_ref: None,
        execution_profile_acceptance_ref: None,
        execution_admission_ref: None,
        execution_lease_ref: None,
        grant_ids: Vec::new(),
        active_action_id: None,
        retention_class: "default".to_owned(),
        created_at,
        updated_at: created_at,
        terminal_at: None,
        cancel_requested_at: None,
        cancel_requested_by: None,
        external_refs: Vec::new(),
    };
    (task, workflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::Digest;
    use crate::ids::Id;
    use crate::instant::Instant;
    use crate::reason::ReasonCode;
    use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
    use crate::records::admission::{AdmissionResult, ComponentIdentity, Observation};
    use crate::records::profile::ExecutionAssuranceProfile;
    use crate::records::task_run::{record_reference_digest, ExecutionProfileRef, TaskRun};
    use crate::records::workflow::{workflow_digest, WorkflowContract};
    use crate::records::BoundedValue;
    use crate::schema::SchemaVersion;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        profile: ExecutionAssuranceProfile,
        #[serde(deserialize_with = "task_requirements")]
        requirements: TaskRequirements,
        evaluation: Evaluation,
        instance: CaseInstance,
        observations: Vec<Observation>,
        expect: Expect,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseRequirements {
        task_class: String,
        consequence_class: String,
        data_class: String,
        tools: Vec<String>,
        action_classes: Vec<String>,
        needs_human_approval: bool,
        runtime: BTreeMap<String, String>,
    }

    /// The inputs a case is evaluated with, apart from the profile and the task.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Evaluation {
        now: Instant,
        #[serde(deserialize_with = "lifecycle_status")]
        lifecycle_status: LifecycleStatusRead,
        acceptance_decision: AcceptanceDecision,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseInstance {
        host_subject: String,
        workspace_subject: String,
        boot_generation: u64,
        configuration_generation: u64,
        runtime_identity: ComponentIdentity,
        model_identity: Option<ComponentIdentity>,
        adapter_identities: Vec<ComponentIdentity>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Expect {
        result: AdmissionResult,
        reason_code: String,
    }

    fn task_requirements<'de, D>(deserializer: D) -> Result<TaskRequirements, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = CaseRequirements::deserialize(deserializer)?;
        Ok(TaskRequirements {
            task_class: value.task_class,
            consequence_class: value.consequence_class,
            data_class: value.data_class,
            tools: value.tools,
            action_classes: value.action_classes,
            needs_human_approval: value.needs_human_approval,
            runtime: value.runtime,
        })
    }

    fn lifecycle_status<'de, D>(deserializer: D) -> Result<LifecycleStatusRead, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "compatible" => Ok(LifecycleStatusRead::Compatible),
            "incompatible" => Ok(LifecycleStatusRead::Incompatible),
            "unreadable" => Ok(LifecycleStatusRead::Unreadable),
            other => Err(serde::de::Error::custom(format!(
                "unknown lifecycle status {other}"
            ))),
        }
    }

    impl From<CaseInstance> for InstanceIdentity {
        fn from(value: CaseInstance) -> Self {
            Self {
                host_subject: value.host_subject,
                workspace_subject: value.workspace_subject,
                boot_generation: value.boot_generation,
                configuration_generation: value.configuration_generation,
                runtime_identity: value.runtime_identity,
                model_identity: value.model_identity,
                adapter_identities: value.adapter_identities,
            }
        }
    }

    fn instant(value: &str) -> Instant {
        Instant::parse(value).unwrap()
    }

    fn id(value: &str) -> Id {
        Id::parse(value).unwrap()
    }

    /// Builds the acceptance a case names; every other member is derived from the profile.
    ///
    /// The profile reference uses the recomputed digest, so a profile edited by a test stays
    /// bound to its acceptance.
    fn acceptance(
        profile: &ExecutionAssuranceProfile,
        evaluation: &Evaluation,
    ) -> ExecutionProfileAcceptance {
        ExecutionProfileAcceptance {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            acceptance_id: id("acc_00000000000000000000000000000001"),
            acceptance_version: 1,
            execution_profile_ref: super::super::lease::profile_ref(profile).unwrap(),
            decision: evaluation.acceptance_decision,
            reason_code: match evaluation.acceptance_decision {
                AcceptanceDecision::Accepted => ReasonCode::Accepted,
                AcceptanceDecision::Rejected => ReasonCode::ProfileUntrusted,
                AcceptanceDecision::Withdrawn => ReasonCode::ProfileWithdrawn,
            },
            decided_at: instant("2026-09-19T11:00:00.000+00:00"),
            expires_at: profile.expires_at,
            decided_by: "profile-administrator".to_owned(),
            decision_method: "explicit-administrator".to_owned(),
            trust_source_ref: "local-trust".to_owned(),
            trust_source_version: 1,
            trust_source_digest: Digest::sha256(b"local-trust"),
            publisher_provenance_result: "administrator-acceptance".to_owned(),
            withdrawal_ref: None,
            withdrawal_version: 0,
            withdrawal_effective_at: None,
            withdrawal_checked_at: instant("2026-09-19T11:00:00.000+00:00"),
            evidence_refs: Vec::new(),
        }
    }

    fn evaluate(case: Case) -> crate::records::admission::ExecutionAdmissionEvidence {
        let requirements = case.requirements.clone();
        evaluate_task(case, &requirements)
    }

    fn evaluate_task(
        case: Case,
        requirements: &TaskRequirements,
    ) -> crate::records::admission::ExecutionAdmissionEvidence {
        let acceptance = acceptance(&case.profile, &case.evaluation);
        evaluate_under(case, requirements, &acceptance)
    }

    fn evaluate_under(
        case: Case,
        requirements: &TaskRequirements,
        acceptance: &ExecutionProfileAcceptance,
    ) -> crate::records::admission::ExecutionAdmissionEvidence {
        let (task, workflow) = pinned_task(requirements);
        evaluate_pinned(case, &task, &workflow, acceptance).unwrap()
    }

    fn evaluate_pinned(
        case: Case,
        task: &TaskRun,
        workflow: &WorkflowContract,
        acceptance: &ExecutionProfileAcceptance,
    ) -> Result<crate::records::admission::ExecutionAdmissionEvidence, ReasonCode> {
        evaluate_admission(
            &case.profile,
            acceptance,
            task,
            workflow,
            &case.observations,
            &case.instance.into(),
            &LifecycleInput {
                status_ref: "lifecycle/status/7".to_owned(),
                generation: 7,
                status: case.evaluation.lifecycle_status,
            },
            "trusted-time/1",
            case.evaluation.now,
            id("adm_00000000000000000000000000000001"),
            &id("org_00000000000000000000000000000001"),
            &id("task_00000000000000000000000000000001"),
            8,
        )
    }

    fn read(bytes: &[u8]) -> Case {
        serde_json::from_slice(bytes).unwrap()
    }

    fn case_files() -> [(&'static str, &'static [u8]); 7] {
        [
            (
                "stale-observation",
                include_bytes!("../../../../fixtures/admission/stale-observation.json").as_slice(),
            ),
            (
                "host-substituted",
                include_bytes!("../../../../fixtures/admission/host-substituted.json").as_slice(),
            ),
            (
                "workspace-substituted",
                include_bytes!("../../../../fixtures/admission/workspace-substituted.json")
                    .as_slice(),
            ),
            (
                "runtime-replaced",
                include_bytes!("../../../../fixtures/admission/runtime-replaced.json").as_slice(),
            ),
            (
                "model-replaced",
                include_bytes!("../../../../fixtures/admission/model-replaced.json").as_slice(),
            ),
            (
                "boot-changed",
                include_bytes!("../../../../fixtures/admission/boot-changed.json").as_slice(),
            ),
            (
                "configuration-generation-changed",
                include_bytes!(
                    "../../../../fixtures/admission/configuration-generation-changed.json"
                )
                .as_slice(),
            ),
        ]
    }

    fn set_requirements(case: &mut Case, requirements: serde_json::Value) {
        case.profile.admission_evidence_requirements = BoundedValue::new(requirements).unwrap();
    }

    #[test]
    fn case_profiles_have_exact_digests() {
        for (_, bytes) in case_files() {
            let case = read(bytes);
            assert_eq!(
                super::super::profile_digest(&case.profile).unwrap(),
                case.profile.profile_digest
            );
            let profile_bytes = serde_json::to_vec(&case.profile).unwrap();
            assert_eq!(
                super::super::parse_profile(&profile_bytes, case.evaluation.now).unwrap(),
                case.profile
            );
        }
    }

    #[test]
    fn reject_case_files_return_the_named_decisions() {
        for (_, bytes) in case_files() {
            let case = read(bytes);
            let expected_result = case.expect.result;
            let expected_reason = match case.expect.reason_code.as_str() {
                "PROFILE_EVIDENCE_STALE" => ReasonCode::ProfileEvidenceStale,
                "PROFILE_INSTANCE_CHANGED" => ReasonCode::ProfileInstanceChanged,
                other => panic!("unexpected fixture reason {other}"),
            };
            let evidence = evaluate(case);
            assert_eq!(evidence.admission_result, expected_result);
            assert_eq!(evidence.reason_code, expected_reason);
        }
    }

    #[test]
    fn two_matches_for_one_requirement_are_ambiguous() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        case.observations.push(case.observations[0].clone());
        let evidence = evaluate(case);
        assert_eq!(evidence.reason_code, ReasonCode::InputAmbiguous);
    }

    #[test]
    fn interval_and_freshness_each_deny_stale_evidence() {
        let mut freshness_case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        freshness_case.observations[0].valid_from = instant("2026-09-19T10:00:00.000+00:00");
        freshness_case.observations[0].valid_until = instant("2026-09-19T13:00:00.000+00:00");
        assert_eq!(
            evaluate(freshness_case).reason_code,
            ReasonCode::ProfileEvidenceStale
        );

        let mut interval_case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        interval_case.observations[0].observed_at = interval_case.evaluation.now;
        interval_case.observations[0].valid_until = instant("2026-09-19T11:59:59.000+00:00");
        assert_eq!(
            evaluate(interval_case).reason_code,
            ReasonCode::ProfileEvidenceStale
        );
    }

    #[test]
    fn future_observation_time_denies_stale_evidence() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = instant("2026-09-19T12:00:01.000+00:00");
        assert_eq!(evaluate(case).reason_code, ReasonCode::ProfileEvidenceStale);
    }

    #[test]
    fn invalid_verifier_result_and_untrusted_origin_deny_evidence() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");

        let mut invalid_result = read(bytes);
        invalid_result.observations[0].observed_at = invalid_result.evaluation.now;
        invalid_result.observations[0].verifier_result = "signature_invalid".to_owned();
        assert_eq!(
            evaluate(invalid_result).reason_code,
            ReasonCode::ProfileInstanceChanged
        );

        let mut untrusted_origin = read(bytes);
        untrusted_origin.observations[0].observed_at = untrusted_origin.evaluation.now;
        set_requirements(
            &mut untrusted_origin,
            serde_json::json!([{
                "evidence_kind": "host",
                "accepted_source": "operator-file",
                "verifier_profile": "measured-attestation",
                "expected": {"constraint": "equals", "value": "host-a"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(
            evaluate(untrusted_origin).reason_code,
            ReasonCode::ProfileInstanceChanged
        );

        let mut measured_origin = read(bytes);
        measured_origin.observations[0].observed_at = measured_origin.evaluation.now;
        measured_origin.observations[0].assurance_origin = AssuranceOrigin::VerifiedMeasurement;
        set_requirements(
            &mut measured_origin,
            serde_json::json!([{
                "evidence_kind": "host",
                "accepted_source": "operator-file",
                "verifier_profile": "measured-attestation",
                "expected": {"constraint": "equals", "value": "host-a"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(evaluate(measured_origin).reason_code, ReasonCode::Admitted);

        let mut invalid_external = read(bytes);
        invalid_external.observations[0].evidence_type = "external".to_owned();
        invalid_external.observations[0].observed_at = invalid_external.evaluation.now;
        invalid_external.observations[0].verifier_result = "signature_invalid".to_owned();
        set_requirements(
            &mut invalid_external,
            serde_json::json!([{
                "evidence_kind": "external",
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": {"constraint": "equals", "value": "host-a"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(
            evaluate(invalid_external).reason_code,
            ReasonCode::ProfileEvidenceStale
        );
    }

    #[test]
    fn expired_profile_and_acceptance_deny_at_admission_time() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");

        let mut expired_profile = read(bytes);
        expired_profile.profile.expires_at = instant("2026-09-19T11:59:59.000+00:00");
        expired_profile.observations[0].observed_at = expired_profile.evaluation.now;
        assert_eq!(
            evaluate(expired_profile).reason_code,
            ReasonCode::ProfileExpired
        );

        let mut inactive_profile = read(bytes);
        inactive_profile.profile.valid_from = instant("2026-09-19T12:00:01.000+00:00");
        inactive_profile.observations[0].observed_at = inactive_profile.evaluation.now;
        assert_eq!(
            evaluate(inactive_profile).reason_code,
            ReasonCode::ProfileExpired
        );

        let case = read(bytes);
        let instance = InstanceIdentity::from(case.instance);
        let mut expired_acceptance = acceptance(&case.profile, &case.evaluation);
        expired_acceptance.expires_at = case.evaluation.now;
        let (task, workflow) = pinned_task(&case.requirements);
        let evidence = evaluate_admission(
            &case.profile,
            &expired_acceptance,
            &task,
            &workflow,
            &case.observations,
            &instance,
            &LifecycleInput {
                status_ref: "lifecycle/status/7".to_owned(),
                generation: 7,
                status: case.evaluation.lifecycle_status,
            },
            "trusted-time/1",
            case.evaluation.now,
            id("adm_00000000000000000000000000000001"),
            &id("org_00000000000000000000000000000001"),
            &id("task_00000000000000000000000000000001"),
            8,
        )
        .unwrap();
        assert_eq!(evidence.reason_code, ReasonCode::ProfileExpired);
    }

    #[test]
    fn uncanonicalizable_acceptance_and_unsafe_run_epoch_are_input_errors() {
        let case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        let instance = InstanceIdentity::from(case.instance);
        let lifecycle = LifecycleInput {
            status_ref: "lifecycle/status/7".to_owned(),
            generation: 7,
            status: case.evaluation.lifecycle_status,
        };
        let mut invalid_acceptance = acceptance(&case.profile, &case.evaluation);
        invalid_acceptance.acceptance_version = canonical::MAX_INTEGER + 1;
        let (task, workflow) = pinned_task(&case.requirements);
        let mut unsafe_epoch_task = task.clone();
        unsafe_epoch_task.run_epoch = canonical::MAX_INTEGER + 1;

        let evaluate_with = |acceptance: &ExecutionProfileAcceptance, task: &TaskRun| {
            evaluate_admission(
                &case.profile,
                acceptance,
                task,
                &workflow,
                &case.observations,
                &instance,
                &lifecycle,
                "trusted-time/1",
                case.evaluation.now,
                id("adm_00000000000000000000000000000001"),
                &id("org_00000000000000000000000000000001"),
                &id("task_00000000000000000000000000000001"),
                task.run_epoch,
            )
        };

        assert_eq!(
            evaluate_with(&invalid_acceptance, &task),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            evaluate_with(
                &acceptance(&case.profile, &case.evaluation),
                &unsafe_epoch_task
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn lifecycle_states_have_distinct_decisions() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        for (status, expected) in [
            (
                LifecycleStatusRead::Unreadable,
                ReasonCode::LifecycleStatusUnavailable,
            ),
            (
                LifecycleStatusRead::Incompatible,
                ReasonCode::LifecycleDrainRequired,
            ),
        ] {
            let mut case = read(bytes);
            case.evaluation.lifecycle_status = status;
            assert_eq!(evaluate(case).reason_code, expected);
        }
    }

    #[test]
    fn constraint_forms_fail_closed_and_present_does_not_cross_check() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        let mut present = read(bytes);
        present.observations[0].observed_at = present.evaluation.now;
        present.observations[0].subject = "another-host".to_owned();
        set_requirements(
            &mut present,
            serde_json::json!([{
                "evidence_kind": "host",
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": {"constraint": "present", "value": null},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(evaluate(present).reason_code, ReasonCode::Admitted);

        for (constraint, value, expected) in [
            ("equals", None, ReasonCode::InputAmbiguous),
            ("present", Some("host-a"), ReasonCode::InputAmbiguous),
            ("unknown", None, ReasonCode::SchemaUnsupported),
        ] {
            let mut case = read(bytes);
            case.observations[0].observed_at = case.evaluation.now;
            set_requirements(
                &mut case,
                serde_json::json!([{
                    "evidence_kind": "host",
                    "accepted_source": "operator-file",
                    "verifier_profile": "trusted-operator-reported",
                    "expected": {"constraint": constraint, "value": value},
                    "freshness_seconds": 3600,
                    "on_missing_or_invalid": "deny"
                }]),
            );
            assert_eq!(evaluate(case).reason_code, expected);
        }
    }

    fn matches_instance_case(kind: &str, subject: &str) -> Case {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].evidence_type = kind.to_owned();
        case.observations[0].observed_at = case.evaluation.now;
        case.observations[0].subject = subject.to_owned();
        set_requirements(
            &mut case,
            serde_json::json!([{
                "evidence_kind": kind,
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": {"constraint": "matches-instance"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        case
    }

    #[test]
    fn matches_instance_admits_the_actual_instance_value_and_denies_another() {
        for (kind, actual) in [
            ("host", "host-a"),
            ("workspace", "workspace-a"),
            ("boot", "7"),
            ("configuration-generation", "9"),
        ] {
            assert_eq!(
                evaluate(matches_instance_case(kind, actual)).reason_code,
                ReasonCode::Admitted,
                "{kind}"
            );
            assert_eq!(
                evaluate(matches_instance_case(kind, "another")).reason_code,
                ReasonCode::ProfileInstanceChanged,
                "{kind}"
            );
        }
    }

    #[test]
    fn matches_instance_on_boot_follows_the_boot_generation_of_the_instance() {
        let mut case = matches_instance_case("boot", "7");
        case.instance.boot_generation = 8;
        assert_eq!(
            evaluate(case).reason_code,
            ReasonCode::ProfileInstanceChanged
        );
        let mut case = matches_instance_case("boot", "8");
        case.instance.boot_generation = 8;
        assert_eq!(evaluate(case).reason_code, ReasonCode::Admitted);
    }

    #[test]
    fn matches_instance_with_a_value_or_on_another_kind_is_ambiguous() {
        let mut with_value = matches_instance_case("host", "host-a");
        set_requirements(
            &mut with_value,
            serde_json::json!([{
                "evidence_kind": "host",
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": {"constraint": "matches-instance", "value": "host-a"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(evaluate(with_value).reason_code, ReasonCode::InputAmbiguous);

        for kind in ["external", "software", "posture", "runtime", "model"] {
            assert_eq!(
                evaluate(matches_instance_case(kind, "host-a")).reason_code,
                ReasonCode::InputAmbiguous,
                "{kind}"
            );
        }
    }

    #[test]
    fn matched_observations_follow_requirement_order_and_cap_validity() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        let mut workspace = case.observations[0].clone();
        workspace.evidence_type = "workspace".to_owned();
        workspace.subject = "workspace-a".to_owned();
        workspace.evidence_ref = "evidence/workspace".to_owned();
        workspace.valid_until = instant("2026-09-19T12:30:00.000+00:00");
        case.observations.insert(0, workspace);
        let mut unused = case.observations[1].clone();
        unused.evidence_type = "external".to_owned();
        unused.source = "unused-source".to_owned();
        case.observations.push(unused);
        set_requirements(
            &mut case,
            serde_json::json!([
                {
                    "evidence_kind": "host",
                    "accepted_source": "operator-file",
                    "verifier_profile": "trusted-operator-reported",
                    "expected": {"constraint": "equals", "value": "host-a"},
                    "freshness_seconds": 3600,
                    "on_missing_or_invalid": "deny"
                },
                {
                    "evidence_kind": "workspace",
                    "accepted_source": "operator-file",
                    "verifier_profile": "trusted-operator-reported",
                    "expected": {"constraint": "equals", "value": "workspace-a"},
                    "freshness_seconds": 3600,
                    "on_missing_or_invalid": "deny"
                }
            ]),
        );
        let evidence = evaluate(case);
        assert_eq!(evidence.reason_code, ReasonCode::Admitted);
        assert_eq!(evidence.observations.len(), 2);
        assert_eq!(evidence.observations[0].evidence_type, "host");
        assert_eq!(evidence.observations[1].evidence_type, "workspace");
        assert_eq!(
            evidence.valid_until,
            instant("2026-09-19T12:30:00.000+00:00")
        );
    }

    #[test]
    fn withdrawn_acceptance_and_absent_model_deny() {
        let bytes = include_bytes!("../../../../fixtures/admission/model-replaced.json");
        let mut no_model = read(bytes);
        no_model.observations[0].subject = "model-a".to_owned();
        no_model.instance.model_identity = None;
        assert_eq!(
            evaluate(no_model).reason_code,
            ReasonCode::ProfileInstanceChanged
        );

        let mut withdrawn = read(bytes);
        withdrawn.evaluation.acceptance_decision = AcceptanceDecision::Withdrawn;
        assert_eq!(
            evaluate(withdrawn).reason_code,
            ReasonCode::ProfileWithdrawn
        );
    }

    #[test]
    fn acceptance_reference_uses_canonical_acceptance_bytes() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        let expected_acceptance = acceptance(&case.profile, &case.evaluation);
        let expected_digest = record_reference_digest(&expected_acceptance).unwrap();
        let evidence = evaluate(case);
        assert_eq!(
            evidence.execution_profile_acceptance_ref.digest,
            expected_digest
        );
        assert_eq!(evidence.execution_profile_acceptance_ref.version, 1);
        assert_eq!(
            evidence.execution_profile_acceptance_ref.id,
            id("acc_00000000000000000000000000000001")
        );
    }

    #[test]
    fn missing_and_non_instance_mismatches_are_stale() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        let mut missing = read(bytes);
        missing.observations.clear();
        assert_eq!(
            evaluate(missing).reason_code,
            ReasonCode::ProfileEvidenceStale
        );

        let mut external = read(bytes);
        external.observations[0].evidence_type = "external".to_owned();
        external.observations[0].observed_at = external.evaluation.now;
        external.observations[0].subject = "observed-value".to_owned();
        set_requirements(
            &mut external,
            serde_json::json!([{
                "evidence_kind": "external",
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": {"constraint": "equals", "value": "expected-value"},
                "freshness_seconds": 3600,
                "on_missing_or_invalid": "deny"
            }]),
        );
        assert_eq!(
            evaluate(external).reason_code,
            ReasonCode::ProfileEvidenceStale
        );
    }

    #[test]
    fn compatible_task_is_admitted_and_records_its_digest() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        let requirements = case.requirements.clone();
        let evidence = evaluate(case);
        assert_eq!(evidence.admission_result, AdmissionResult::Admitted);
        assert_eq!(evidence.reason_code, ReasonCode::Admitted);
        assert_eq!(
            evidence.task_requirements_digest,
            super::super::task_requirements_digest(&requirements).unwrap()
        );
    }

    #[test]
    fn incompatible_task_is_denied_and_records_its_digest() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        let mut incompatible = case.requirements.clone();
        incompatible.tools.push("delete_branch".to_owned());
        let evidence = evaluate_task(case, &incompatible);
        assert_eq!(evidence.admission_result, AdmissionResult::Denied);
        assert_eq!(evidence.reason_code, ReasonCode::ProfileIncompatible);
        assert!(evidence.observations.is_empty());
        assert_eq!(
            evidence.task_requirements_digest,
            super::super::task_requirements_digest(&incompatible).unwrap()
        );
    }

    /// Evaluates an incompatible task in an edited case, under an optionally edited acceptance.
    fn incompatible_reason(
        edit: impl FnOnce(&mut Case),
        edit_acceptance: Option<fn(&Case, &mut ExecutionProfileAcceptance)>,
    ) -> ReasonCode {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        edit(&mut case);
        let mut incompatible = case.requirements.clone();
        incompatible.tools.push("delete_branch".to_owned());
        let mut acceptance = acceptance(&case.profile, &case.evaluation);
        if let Some(edit_acceptance) = edit_acceptance {
            edit_acceptance(&case, &mut acceptance);
        }
        evaluate_under(case, &incompatible, &acceptance).reason_code
    }

    #[test]
    fn lifecycle_drain_outranks_task_incompatibility() {
        assert_eq!(
            incompatible_reason(|_| {}, None),
            ReasonCode::ProfileIncompatible
        );
        assert_eq!(
            incompatible_reason(
                |case| {
                    case.evaluation.lifecycle_status = LifecycleStatusRead::Incompatible;
                },
                None
            ),
            ReasonCode::LifecycleDrainRequired
        );
    }

    #[test]
    fn withdrawn_acceptance_outranks_task_incompatibility() {
        assert_eq!(
            incompatible_reason(
                |case| {
                    case.evaluation.acceptance_decision = AcceptanceDecision::Withdrawn;
                },
                None
            ),
            ReasonCode::ProfileWithdrawn
        );
    }

    #[test]
    fn expired_acceptance_outranks_task_incompatibility() {
        // The acceptance expires at the profile expiry, which admits the same instant.
        assert_eq!(
            incompatible_reason(|case| case.evaluation.now = case.profile.expires_at, None),
            ReasonCode::ProfileExpired
        );
        // The acceptance expires on its own, while the profile stays valid well past `now`.
        assert_eq!(
            incompatible_reason(
                |case| assert!(case.evaluation.now < case.profile.expires_at),
                Some(|case, acceptance| acceptance.expires_at = case.evaluation.now)
            ),
            ReasonCode::ProfileExpired
        );
    }

    #[test]
    fn an_acceptance_of_another_profile_is_ambiguous() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        let edits: [fn(&mut ExecutionProfileRef); 4] = [
            |reference| reference.id = id("prof_00000000000000000000000000000002"),
            |reference| reference.version = "1.0.1".to_owned(),
            |reference| reference.schema_version.minor += 1,
            |reference| reference.digest = Digest::sha256(b"another profile"),
        ];
        for edit in edits {
            for decision in [AcceptanceDecision::Accepted, AcceptanceDecision::Withdrawn] {
                let mut case = read(bytes);
                case.observations[0].observed_at = case.evaluation.now;
                case.evaluation.acceptance_decision = decision;
                let requirements = case.requirements.clone();
                let mut other = acceptance(&case.profile, &case.evaluation);
                edit(&mut other.execution_profile_ref);
                let evidence = evaluate_under(case, &requirements, &other);
                assert_eq!(evidence.admission_result, AdmissionResult::Denied);
                assert_eq!(evidence.reason_code, ReasonCode::InputAmbiguous);
                assert!(evidence.observations.is_empty());
                assert_eq!(
                    evidence.task_requirements_digest,
                    super::super::task_requirements_digest(&requirements).unwrap()
                );
            }
        }
    }

    #[test]
    fn a_profile_altered_after_its_acceptance_is_ambiguous() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        let stale = acceptance(&case.profile, &case.evaluation);
        set_requirements(&mut case, serde_json::json!([]));
        let requirements = case.requirements.clone();
        let current = acceptance(&case.profile, &case.evaluation);
        assert_ne!(current.execution_profile_ref, stale.execution_profile_ref);

        let mut altered = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        set_requirements(&mut altered, serde_json::json!([]));
        assert_eq!(
            evaluate_under(altered, &requirements, &stale).reason_code,
            ReasonCode::InputAmbiguous
        );
        assert_eq!(
            evaluate_under(case, &requirements, &current).reason_code,
            ReasonCode::Admitted
        );
    }

    #[test]
    fn rejected_and_withdrawn_acceptances_have_distinct_decisions() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        for (decision, expected) in [
            (AcceptanceDecision::Rejected, ReasonCode::ProfileUntrusted),
            (AcceptanceDecision::Withdrawn, ReasonCode::ProfileWithdrawn),
        ] {
            let mut case = read(bytes);
            case.observations[0].observed_at = case.evaluation.now;
            case.evaluation.acceptance_decision = decision;
            assert_eq!(evaluate(case).reason_code, expected);
        }
    }

    #[test]
    fn task_incompatibility_outranks_the_evidence_requirements() {
        assert_eq!(
            incompatible_reason(
                |case| {
                    set_requirements(
                        case,
                        serde_json::json!([{
                            "evidence_kind": "undefined",
                            "accepted_source": "operator-file",
                            "verifier_profile": "trusted-operator-reported",
                            "expected": {"constraint": "equals", "value": "host-a"},
                            "freshness_seconds": 3600,
                            "on_missing_or_invalid": "deny"
                        }]),
                    );
                },
                None
            ),
            ReasonCode::ProfileIncompatible
        );
    }

    #[test]
    fn different_requirements_record_different_digests() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        let mut first = read(bytes);
        first.observations[0].observed_at = first.evaluation.now;
        let mut second = read(bytes);
        second.observations[0].observed_at = second.evaluation.now;
        let mut fewer_tools = first.requirements.clone();
        fewer_tools.tools.clear();

        let first = evaluate(first);
        let second = evaluate_task(second, &fewer_tools);
        assert_eq!(first.reason_code, ReasonCode::Admitted);
        assert_eq!(second.reason_code, ReasonCode::Admitted);
        assert_ne!(
            first.task_requirements_digest,
            second.task_requirements_digest
        );
    }

    #[test]
    fn empty_requirements_use_profile_expiry() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        let expires_at = case.profile.expires_at;
        set_requirements(&mut case, serde_json::json!([]));
        let evidence = evaluate(case);
        assert_eq!(evidence.reason_code, ReasonCode::Admitted);
        assert!(evidence.observations.is_empty());
        assert_eq!(evidence.valid_until, expires_at);
    }

    #[test]
    fn a_task_that_does_not_pin_the_workflow_is_ambiguous() {
        let bytes = include_bytes!("../../../../fixtures/admission/stale-observation.json");
        let edits: [fn(&mut TaskRun, &mut WorkflowContract); 8] = [
            |task, _| task.workflow_id = "incident-triage".to_owned(),
            |task, _| task.workflow_version += 1,
            |task, _| task.workflow_digest = Digest::sha256(b"another workflow"),
            |task, _| task.task_id = id("task_00000000000000000000000000000002"),
            |task, _| task.org_id = id("org_00000000000000000000000000000002"),
            |task, _| task.run_epoch += 1,
            |task, _| task.run_epoch -= 1,
            |_, workflow| workflow.task_requirements.tools.clear(),
        ];
        for edit in edits {
            let mut case = read(bytes);
            case.observations[0].observed_at = case.evaluation.now;
            let acceptance = acceptance(&case.profile, &case.evaluation);
            let (mut task, mut workflow) = pinned_task(&case.requirements);
            edit(&mut task, &mut workflow);
            assert_eq!(
                evaluate_pinned(case, &task, &workflow, &acceptance),
                Err(ReasonCode::InputAmbiguous)
            );
        }

        let mut case = read(bytes);
        case.observations[0].observed_at = case.evaluation.now;
        let acceptance = acceptance(&case.profile, &case.evaluation);
        let (task, workflow) = pinned_task(&case.requirements);
        assert_eq!(
            evaluate_pinned(case, &task, &workflow, &acceptance)
                .unwrap()
                .reason_code,
            ReasonCode::Admitted
        );
    }

    #[test]
    fn requirements_come_from_the_pinned_workflow() {
        let mut case = read(include_bytes!(
            "../../../../fixtures/admission/stale-observation.json"
        ));
        case.observations[0].observed_at = case.evaluation.now;
        let acceptance = acceptance(&case.profile, &case.evaluation);
        let mut incompatible = case.requirements.clone();
        incompatible.needs_human_approval = true;
        let (task, workflow) = pinned_task(&incompatible);
        assert_eq!(task.workflow_digest, workflow_digest(&workflow).unwrap());
        let evidence = evaluate_pinned(case, &task, &workflow, &acceptance).unwrap();
        assert_eq!(evidence.admission_result, AdmissionResult::Denied);
        assert_eq!(evidence.reason_code, ReasonCode::ProfileIncompatible);
        assert_eq!(
            evidence.task_requirements_digest,
            super::super::task_requirements_digest(&workflow.task_requirements).unwrap()
        );
    }
}
