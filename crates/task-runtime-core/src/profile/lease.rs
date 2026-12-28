//! Execution lease issue and remaining-time checks.

use super::{LifecycleIntegration, OfflineBehavior};
use crate::canonical;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::admission::{AdmissionResult, ExecutionAdmissionEvidence};
use crate::records::lease::{DrainState, ExecutionLease, RunningWorkMode};
use crate::records::profile::ExecutionAssuranceProfile;
use crate::records::task_run::{ExecutionProfileRef, VersionedDigestRef};
use crate::schema::SchemaVersion;
use crate::strict_json::{from_slice, StrictMode};

/// Issues the bounded local enforcement lease for one admitted run epoch.
#[allow(clippy::too_many_arguments)]
pub fn issue_lease(
    admission: &ExecutionAdmissionEvidence,
    profile: &ExecutionAssuranceProfile,
    grant_refs: &[VersionedDigestRef],
    policy_ref: &VersionedDigestRef,
    admission_version: u64,
    boot_generation: u64,
    lifecycle_generation: u64,
    now: Instant,
    trusted_time_ref: &str,
    lease_id: Id,
) -> Result<ExecutionLease, ReasonCode> {
    if admission.admission_result != AdmissionResult::Admitted
        || admission.reason_code != ReasonCode::Admitted
    {
        return Err(ReasonCode::PreDispatchCheckDenied);
    }
    if admission.execution_profile_ref != profile_ref(profile)? {
        return Err(ReasonCode::InputAmbiguous);
    }
    if boot_generation != admission.boot_generation {
        return Err(ReasonCode::ProfileInstanceChanged);
    }
    let terms = lease_terms(profile)?;
    // A max_lease_seconds of 0 issues a lease that has already expired, and `lease_check`
    // refuses it on the first call. The lease fails closed, so it needs no guard here.
    let not_after = now.plus_seconds(terms.max_lease_seconds);
    if now.seconds_until(not_after) != Some(terms.max_lease_seconds) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let lease = ExecutionLease {
        schema_version: SchemaVersion { major: 1, minor: 0 },
        lease_id,
        org_id: admission.org_id.clone(),
        task_id: admission.task_id.clone(),
        run_epoch: admission.run_epoch,
        execution_admission_ref: VersionedDigestRef::for_record(
            &admission.admission_id,
            admission_version,
            admission,
        )?,
        grant_refs: grant_refs.to_vec(),
        policy_ref: policy_ref.clone(),
        issued_at: now,
        not_after,
        trusted_time_ref: trusted_time_ref.to_owned(),
        boot_generation,
        running_work_mode: terms.running_work_mode,
        local_enforcement_subject: terms.local_enforcement_subject,
        stop_condition: terms.stop_condition,
        lifecycle_generation,
        drain_state: DrainState::None,
        drain_requested_at: None,
        stopped_at: None,
        reason_code: ReasonCode::LeaseActive,
        evidence_refs: Vec::new(),
    };
    let lease_bytes = canonical::bytes(&lease)?;
    let _: ExecutionLease =
        from_slice(&lease_bytes, StrictMode::NoFloats).map_err(|_| ReasonCode::InputAmbiguous)?;
    Ok(lease)
}

/// The lease terms that a profile fixes.
pub(super) struct LeaseTerms {
    pub(super) running_work_mode: RunningWorkMode,
    pub(super) stop_condition: String,
    pub(super) local_enforcement_subject: String,
    pub(super) max_lease_seconds: u64,
}

/// Derives the lease terms from the profile's offline behavior and lifecycle integration.
pub(super) fn lease_terms(profile: &ExecutionAssuranceProfile) -> Result<LeaseTerms, ReasonCode> {
    let offline = OfflineBehavior::try_from(&profile.offline_behavior)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    let lifecycle = LifecycleIntegration::try_from(&profile.lifecycle_integration)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    let running_work_mode = match offline.running_work_mode.as_str() {
        "terminate" => RunningWorkMode::Terminate,
        "bounded_drain" => RunningWorkMode::BoundedDrain,
        _ => return Err(ReasonCode::InputAmbiguous),
    };
    Ok(LeaseTerms {
        running_work_mode,
        stop_condition: offline.local_stop_condition,
        local_enforcement_subject: lifecycle.local_enforcement_owner,
        max_lease_seconds: offline.max_lease_seconds,
    })
}

/// Builds the profile reference from a recomputed digest, never from the stored one.
pub(super) fn profile_ref(
    profile: &ExecutionAssuranceProfile,
) -> Result<ExecutionProfileRef, ReasonCode> {
    Ok(ExecutionProfileRef {
        id: profile.profile_id.clone(),
        version: profile.profile_version.clone(),
        schema_version: profile.schema_version,
        digest: super::profile_digest(profile)?,
    })
}

/// Returns whole remaining lease seconds after checking trusted time, boot continuity, and
/// lease state.
///
/// `monotonic_elapsed_seconds` is the whole monotonic seconds since the lease was issued, read
/// from the caller's monotonic clock. The lease runs on whichever clock has advanced further:
/// elapsed time is the larger of the wall-clock seconds since `issued_at` and
/// `monotonic_elapsed_seconds`. A wall-clock rollback therefore cannot extend the lease, and
/// small drift between the clocks causes no false refusal. When elapsed time reaches the lease
/// duration the lease has expired. Otherwise the result is the duration less elapsed time,
/// capped at the whole wall-clock seconds left before `not_after`.
///
/// A lease that is draining, stopped, or not active has expired. A wall clock before
/// `issued_at`, a monotonic discontinuity, or another boot generation is uncertain time.
pub fn lease_check(
    lease: &ExecutionLease,
    now: Instant,
    boot_generation: u64,
    monotonic_ok: bool,
    monotonic_elapsed_seconds: u64,
) -> Result<u64, ReasonCode> {
    if !monotonic_ok || boot_generation != lease.boot_generation || now < lease.issued_at {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    if lease.drain_state != DrainState::None
        || lease.drain_requested_at.is_some()
        || lease.stopped_at.is_some()
        || lease.reason_code != ReasonCode::LeaseActive
    {
        return Err(ReasonCode::ExecutionLeaseExpired);
    }
    let wall_elapsed = lease
        .issued_at
        .seconds_until(now)
        .ok_or(ReasonCode::InputAmbiguous)?;
    let duration = lease
        .issued_at
        .seconds_until(lease.not_after)
        .ok_or(ReasonCode::InputAmbiguous)?;
    let elapsed = wall_elapsed.max(monotonic_elapsed_seconds);
    if elapsed >= duration {
        return Err(ReasonCode::ExecutionLeaseExpired);
    }
    let wall_remaining = now
        .seconds_until(lease.not_after)
        .ok_or(ReasonCode::InputAmbiguous)?;
    Ok((duration - elapsed).min(wall_remaining))
}

/// Return the smaller of the wall and monotonic lease balances in milliseconds.
pub fn lease_check_ms(
    lease: &ExecutionLease,
    now: Instant,
    boot_generation: &str,
    monotonic_ok: bool,
    monotonic_elapsed_ms: u64,
) -> Result<u64, ReasonCode> {
    if !monotonic_ok
        || boot_generation != lease.boot_generation.to_string()
        || now < lease.issued_at
    {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    if lease.drain_state != DrainState::None
        || lease.drain_requested_at.is_some()
        || lease.stopped_at.is_some()
        || lease.reason_code != ReasonCode::LeaseActive
    {
        return Err(ReasonCode::ExecutionLeaseExpired);
    }
    let duration = lease
        .issued_at
        .milliseconds_until(lease.not_after)
        .ok_or(ReasonCode::InputAmbiguous)?;
    let wall = now
        .milliseconds_until(lease.not_after)
        .ok_or(ReasonCode::ExecutionLeaseExpired)?;
    duration
        .checked_sub(monotonic_elapsed_ms)
        .map(|m| m.min(wall))
        .filter(|v| *v > 0)
        .ok_or(ReasonCode::ExecutionLeaseExpired)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical;
    use crate::digest::Digest;
    use crate::ids::Id;
    use crate::instant::Instant;
    use crate::profile::{parse_profile, InstanceIdentity, TaskRequirements};
    use crate::reason::ReasonCode;
    use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
    use crate::records::admission::{ComponentIdentity, Observation};
    use crate::records::lease::{DrainState, RunningWorkMode};
    use crate::records::task_run::{
        record_reference_digest, ExecutionProfileRef, VersionedDigestRef,
    };
    use crate::schema::SchemaVersion;
    use std::collections::BTreeMap;

    const PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/conformance-process-1.json");

    fn instant(value: &str) -> Instant {
        Instant::parse(value).unwrap()
    }

    fn id(value: &str) -> Id {
        Id::parse(value).unwrap()
    }

    /// Builds requirements that the conformance profile admits.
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

    fn admission() -> (
        crate::records::profile::ExecutionAssuranceProfile,
        crate::records::admission::ExecutionAdmissionEvidence,
    ) {
        admission_for(|_| {})
    }

    fn admission_for(
        edit: impl FnOnce(&mut crate::records::profile::ExecutionAssuranceProfile),
    ) -> (
        crate::records::profile::ExecutionAssuranceProfile,
        crate::records::admission::ExecutionAdmissionEvidence,
    ) {
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let mut profile = parse_profile(PROFILE, now).unwrap();
        profile.admission_evidence_requirements =
            crate::records::BoundedValue::new(serde_json::json!([])).unwrap();
        edit(&mut profile);
        profile.profile_digest = crate::profile::profile_digest(&profile).unwrap();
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
        let component = ComponentIdentity {
            id: "runtime-a".to_owned(),
            version: "1.0.0".to_owned(),
            digest: Digest::sha256(b"runtime-a"),
        };
        let instance = InstanceIdentity {
            host_subject: "host-a".to_owned(),
            workspace_subject: "workspace-a".to_owned(),
            boot_generation: 5,
            configuration_generation: 6,
            runtime_identity: component,
            model_identity: None,
            adapter_identities: Vec::new(),
        };
        let (task, workflow) = super::super::admission::pinned_task(&matching_requirements());
        let evidence = crate::profile::evaluate_admission(
            &profile,
            &acceptance,
            &task,
            &workflow,
            &[] as &[Observation],
            &instance,
            &crate::profile::LifecycleInput {
                status_ref: "lifecycle/status/7".to_owned(),
                generation: 7,
                status: crate::profile::LifecycleStatusRead::Compatible,
            },
            "trusted-time/1",
            now,
            id("adm_00000000000000000000000000000001"),
            &id("org_00000000000000000000000000000001"),
            &id("task_00000000000000000000000000000001"),
            8,
        )
        .unwrap();
        (profile, evidence)
    }

    #[test]
    fn issue_fills_the_complete_lease_and_hashes_admission() {
        let (profile, admission) = admission();
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let grant = VersionedDigestRef {
            id: id("grant_00000000000000000000000000000001"),
            version: 2,
            digest: Digest::sha256(b"grant"),
        };
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 9,
            digest: Digest::sha256(b"policy"),
        };
        let lease = issue_lease(
            &admission,
            &profile,
            std::slice::from_ref(&grant),
            &policy,
            11,
            5,
            7,
            now,
            "trusted-time/2",
            id("lease_00000000000000000000000000000001"),
        )
        .unwrap();

        assert_eq!(lease.schema_version, SchemaVersion { major: 1, minor: 0 });
        assert_eq!(lease.lease_id, id("lease_00000000000000000000000000000001"));
        assert_eq!(lease.org_id, admission.org_id);
        assert_eq!(lease.task_id, admission.task_id);
        assert_eq!(lease.run_epoch, admission.run_epoch);
        assert_eq!(lease.execution_admission_ref.id, admission.admission_id);
        assert_eq!(lease.execution_admission_ref.version, 11);
        assert_eq!(
            lease.execution_admission_ref.digest,
            record_reference_digest(&admission).unwrap()
        );
        assert_eq!(lease.grant_refs, vec![grant]);
        assert_eq!(lease.policy_ref, policy);
        assert_eq!(lease.issued_at, now);
        assert_eq!(lease.not_after, now.plus_seconds(900));
        assert_eq!(lease.trusted_time_ref, "trusted-time/2");
        assert_eq!(lease.boot_generation, 5);
        assert_eq!(lease.running_work_mode, RunningWorkMode::Terminate);
        assert_eq!(lease.local_enforcement_subject, "local-guard");
        assert_eq!(lease.stop_condition, "stop-workspace");
        assert_eq!(lease.lifecycle_generation, 7);
        assert_eq!(lease.drain_state, DrainState::None);
        assert_eq!(lease.drain_requested_at, None);
        assert_eq!(lease.stopped_at, None);
        assert_eq!(lease.reason_code, ReasonCode::LeaseActive);
        assert!(lease.evidence_refs.is_empty());
    }

    #[test]
    fn issue_refuses_an_unrepresentable_stop_bound() {
        let (profile, admission) = admission_for(|profile| {
            let mut behavior = profile.offline_behavior.as_value().clone();
            behavior["max_lease_seconds"] = serde_json::json!(canonical::MAX_INTEGER);
            profile.offline_behavior = crate::records::BoundedValue::new(behavior).unwrap();
        });
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        assert_eq!(
            issue_lease(
                &admission,
                &profile,
                &[],
                &policy,
                1,
                5,
                7,
                instant("9999-12-31T23:59:59.000+00:00"),
                "trusted-time/1",
                id("lease_00000000000000000000000000000001"),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_an_empty_local_stop_condition() {
        let (profile, admission) = admission_for(|profile| {
            let mut behavior = profile.offline_behavior.as_value().clone();
            behavior["local_stop_condition"] = serde_json::json!("");
            profile.offline_behavior = crate::records::BoundedValue::new(behavior).unwrap();
        });
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };

        assert_eq!(
            issue_lease(
                &admission,
                &profile,
                &[],
                &policy,
                1,
                5,
                7,
                instant("2026-09-20T12:00:00.000+00:00"),
                "trusted-time/1",
                id("lease_00000000000000000000000000000001"),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_an_empty_local_enforcement_owner() {
        let (profile, admission) = admission_for(|profile| {
            let mut integration = profile.lifecycle_integration.as_value().clone();
            integration["local_enforcement_owner"] = serde_json::json!("");
            profile.lifecycle_integration = crate::records::BoundedValue::new(integration).unwrap();
        });
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };

        assert_eq!(
            issue_lease(
                &admission,
                &profile,
                &[],
                &policy,
                1,
                5,
                7,
                instant("2026-09-20T12:00:00.000+00:00"),
                "trusted-time/1",
                id("lease_00000000000000000000000000000001"),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_more_grant_refs_than_a_lease_can_read() {
        let (profile, admission) = admission();
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        let grants = (0..65)
            .map(|index| VersionedDigestRef {
                id: id(&format!("grant_{index:032x}")),
                version: 1,
                digest: Digest::sha256(index.to_string().as_bytes()),
            })
            .collect::<Vec<_>>();

        assert_eq!(
            issue_lease(
                &admission,
                &profile,
                &grants,
                &policy,
                1,
                5,
                7,
                instant("2026-09-20T12:00:00.000+00:00"),
                "trusted-time/1",
                id("lease_00000000000000000000000000000001"),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_a_denied_admission() {
        let (profile, mut admission) = admission();
        admission.admission_result = crate::records::admission::AdmissionResult::Denied;
        admission.reason_code = ReasonCode::ProfileUnsupported;
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };

        assert_eq!(
            issue_lease(
                &admission,
                &profile,
                &[],
                &policy,
                1,
                5,
                7,
                instant("2026-09-20T12:00:00.000+00:00"),
                "trusted-time/1",
                id("lease_00000000000000000000000000000001"),
            ),
            Err(ReasonCode::PreDispatchCheckDenied)
        );
    }

    #[test]
    fn remaining_time_decreases_and_time_uncertainty_fails_closed() {
        let (profile, admission) = admission();
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        let lease = issue_lease(
            &admission,
            &profile,
            &[],
            &policy,
            1,
            5,
            7,
            now,
            "trusted-time/1",
            id("lease_00000000000000000000000000000001"),
        )
        .unwrap();

        assert_eq!(lease_check(&lease, now, 5, true, 0), Ok(900));
        assert_eq!(
            lease_check(&lease, now.plus_seconds(1), 5, true, 1),
            Ok(899)
        );
        assert_eq!(
            lease_check(&lease, now.plus_seconds(1), 6, true, 1),
            Err(ReasonCode::TrustedTimeUncertain)
        );
        assert_eq!(
            lease_check(&lease, now.plus_seconds(1), 5, false, 1),
            Err(ReasonCode::TrustedTimeUncertain)
        );
        assert_eq!(
            lease_check(&lease, lease.not_after, 5, true, 900),
            Err(ReasonCode::ExecutionLeaseExpired)
        );
        assert_eq!(
            lease_check(
                &lease,
                instant("2026-09-20T12:14:59.999+00:00"),
                5,
                true,
                899
            ),
            Ok(0)
        );
    }

    #[test]
    fn wall_clock_rollback_fails_closed() {
        let (profile, admission) = admission();
        let now = instant("2026-09-20T12:00:00.000+00:00");
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        let lease = issue_lease(
            &admission,
            &profile,
            &[],
            &policy,
            1,
            5,
            7,
            now,
            "trusted-time/1",
            id("lease_00000000000000000000000000000001"),
        )
        .unwrap();

        assert_eq!(
            lease_check(&lease, instant("2026-09-20T11:00:00.000+00:00"), 5, true, 0),
            Err(ReasonCode::TrustedTimeUncertain)
        );
    }

    fn issued() -> (
        crate::records::profile::ExecutionAssuranceProfile,
        crate::records::admission::ExecutionAdmissionEvidence,
        crate::records::lease::ExecutionLease,
    ) {
        let (profile, admission) = admission();
        let lease = issue(&admission, &profile, 5).unwrap();
        (profile, admission, lease)
    }

    fn issue(
        admission: &crate::records::admission::ExecutionAdmissionEvidence,
        profile: &crate::records::profile::ExecutionAssuranceProfile,
        boot_generation: u64,
    ) -> Result<crate::records::lease::ExecutionLease, ReasonCode> {
        let policy = VersionedDigestRef {
            id: id("policy_00000000000000000000000000000001"),
            version: 1,
            digest: Digest::sha256(b"policy"),
        };
        issue_lease(
            admission,
            profile,
            &[],
            &policy,
            1,
            boot_generation,
            7,
            instant("2026-09-20T12:00:00.000+00:00"),
            "trusted-time/1",
            id("lease_00000000000000000000000000000001"),
        )
    }

    #[test]
    fn issue_refuses_a_denied_result_alone() {
        let (profile, mut admission) = admission();
        admission.admission_result = crate::records::admission::AdmissionResult::Denied;
        assert_eq!(
            issue(&admission, &profile, 5),
            Err(ReasonCode::PreDispatchCheckDenied)
        );
    }

    #[test]
    fn issue_refuses_a_reason_other_than_admitted_alone() {
        let (profile, mut admission) = admission();
        admission.reason_code = ReasonCode::ProfileUnsupported;
        assert_eq!(
            issue(&admission, &profile, 5),
            Err(ReasonCode::PreDispatchCheckDenied)
        );
    }

    #[test]
    fn issue_refuses_an_admission_for_another_profile() {
        let (profile, mut admission) = admission();
        admission.execution_profile_ref.digest = Digest::sha256(b"other-profile");
        assert_eq!(
            issue(&admission, &profile, 5),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_a_profile_changed_after_admission() {
        let (mut profile, admission) = admission();
        profile.withdrawal_ref = None;
        profile.status = "retired".to_owned();
        assert_eq!(
            issue(&admission, &profile, 5),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn issue_refuses_an_admission_from_another_boot() {
        let (profile, admission) = admission();
        assert_eq!(
            issue(&admission, &profile, 6),
            Err(ReasonCode::ProfileInstanceChanged)
        );
    }

    #[test]
    fn rollback_inside_the_window_does_not_extend_the_lease() {
        let (_, _, lease) = issued();
        assert_eq!(
            lease_check(
                &lease,
                instant("2026-09-20T12:05:00.000+00:00"),
                5,
                true,
                840
            ),
            Ok(60)
        );
    }

    #[test]
    fn monotonic_time_past_the_duration_expires_the_lease() {
        let (_, _, lease) = issued();
        assert_eq!(
            lease_check(
                &lease,
                instant("2026-09-20T12:01:00.000+00:00"),
                5,
                true,
                900
            ),
            Err(ReasonCode::ExecutionLeaseExpired)
        );
    }

    #[test]
    fn a_lease_window_that_ends_before_it_starts_is_refused() {
        let (_, _, mut lease) = issued();
        lease.not_after = instant("2026-09-20T11:00:00.000+00:00");
        assert_eq!(
            lease_check(&lease, lease.issued_at, 5, true, 0),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn millisecond_balance_and_clock_refusals() {
        let (_, _, l) = issued();
        let now = l.issued_at;
        assert_eq!(
            lease_check_ms(&l, instant("2026-09-20T12:14:59.999+00:00"), "5", true, 0),
            Ok(1)
        );
        assert_eq!(lease_check_ms(&l, now, "5", true, 899_998), Ok(2));
        for (time, boot, ok) in [
            (now, "6", true),
            (now, "5", false),
            (instant("2026-09-20T11:59:59.999+00:00"), "5", true),
        ] {
            assert_eq!(
                lease_check_ms(&l, time, boot, ok, 0),
                Err(ReasonCode::TrustedTimeUncertain)
            );
        }
        for (t, m) in [(l.not_after, 0), (now, 900_000), (now, u64::MAX)] {
            assert_eq!(
                lease_check_ms(&l, t, "5", true, m),
                Err(ReasonCode::ExecutionLeaseExpired)
            );
        }
    }
    #[test]
    fn each_stop_or_drain_field_expires_the_lease() {
        for change in 0..4 {
            let (_, _, mut lease) = issued();
            match change {
                0 => lease.drain_state = DrainState::Requested,
                1 => lease.drain_requested_at = Some(lease.issued_at),
                2 => lease.stopped_at = Some(lease.issued_at),
                3 => lease.reason_code = ReasonCode::ExecutionLeaseExpired,
                _ => unreachable!(),
            }
            assert_eq!(
                lease_check_ms(&lease, lease.issued_at, "5", true, 0),
                Err(ReasonCode::ExecutionLeaseExpired)
            );
            assert_eq!(
                lease_check(&lease, lease.issued_at, 5, true, 0),
                Err(ReasonCode::ExecutionLeaseExpired),
                "field {change}"
            );
        }
    }
}
