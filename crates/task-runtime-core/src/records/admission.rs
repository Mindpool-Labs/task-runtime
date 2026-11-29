//! Admission evidence binds a profile to one concrete execution instance.

use super::task_run::{ExecutionProfileRef, ReferencedRecord, VersionedDigestRef};
use super::{bounded_string, bounded_vec, reason_code, required_option, schema_v1, BoundedValue};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Deserializer, Serialize};

/// Whether evidence is measured or supplied by a trusted operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceOrigin {
    /// A configured verifier checked the measurement.
    VerifiedMeasurement,
    /// A trusted operator supplied the evidence.
    TrustedOperatorReport,
}

/// A resolved runtime, model, or adapter identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentIdentity {
    /// The component identifier.
    #[serde(deserialize_with = "bounded_string")]
    pub id: String,
    /// The component version.
    #[serde(deserialize_with = "bounded_string")]
    pub version: String,
    /// The exact component digest.
    pub digest: Digest,
}

/// One bounded observation used for admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// The evidence type.
    #[serde(deserialize_with = "bounded_string")]
    pub evidence_type: String,
    /// The evidence source.
    #[serde(deserialize_with = "bounded_string")]
    pub source: String,
    /// The observed subject.
    #[serde(deserialize_with = "bounded_string")]
    pub subject: String,
    /// The observation time.
    pub observed_at: Instant,
    /// The start of the evidence validity interval.
    pub valid_from: Instant,
    /// The end of the evidence validity interval.
    pub valid_until: Instant,
    /// The bounded observed value, when stored directly.
    pub value: Option<BoundedValue>,
    /// The observed value digest, when stored by reference.
    pub digest: Option<Digest>,
    /// The configured verifier result.
    #[serde(deserialize_with = "bounded_string")]
    pub verifier_result: String,
    /// The customer-controlled evidence reference.
    #[serde(deserialize_with = "bounded_string")]
    pub evidence_ref: String,
    /// The evidence assurance origin.
    pub assurance_origin: AssuranceOrigin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationWire {
    #[serde(deserialize_with = "bounded_string")]
    evidence_type: String,
    #[serde(deserialize_with = "bounded_string")]
    source: String,
    #[serde(deserialize_with = "bounded_string")]
    subject: String,
    observed_at: Instant,
    valid_from: Instant,
    valid_until: Instant,
    #[serde(deserialize_with = "required_option")]
    value: Option<BoundedValue>,
    #[serde(deserialize_with = "required_option")]
    digest: Option<Digest>,
    #[serde(deserialize_with = "bounded_string")]
    verifier_result: String,
    #[serde(deserialize_with = "bounded_string")]
    evidence_ref: String,
    assurance_origin: AssuranceOrigin,
}

impl<'de> Deserialize<'de> for Observation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ObservationWire::deserialize(deserializer)?;
        if wire.value.is_none() && wire.digest.is_none() {
            return Err(serde::de::Error::custom(
                "an observation requires a value or digest",
            ));
        }
        Ok(Self {
            evidence_type: wire.evidence_type,
            source: wire.source,
            subject: wire.subject,
            observed_at: wire.observed_at,
            valid_from: wire.valid_from,
            valid_until: wire.valid_until,
            value: wire.value,
            digest: wire.digest,
            verifier_result: wire.verifier_result,
            evidence_ref: wire.evidence_ref,
            assurance_origin: wire.assurance_origin,
        })
    }
}

/// The result of local execution admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionResult {
    /// The instance is admitted.
    Admitted,
    /// The instance is denied.
    Denied,
}

/// Exact evidence for admitting one execution instance and run epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAdmissionEvidence {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The admission identifier.
    pub admission_id: Id,
    /// The organization identifier.
    pub org_id: Id,
    /// The task identifier.
    pub task_id: Id,
    /// The local run epoch.
    pub run_epoch: u64,
    /// The exact profile evaluated for admission.
    pub execution_profile_ref: ExecutionProfileRef,
    /// The exact local profile acceptance.
    pub execution_profile_acceptance_ref: VersionedDigestRef,
    /// The digest of the canonical task requirements compared with the profile.
    pub task_requirements_digest: Digest,
    /// The actual host subject.
    #[serde(deserialize_with = "bounded_string")]
    pub host_subject: String,
    /// The actual workspace subject.
    #[serde(deserialize_with = "bounded_string")]
    pub workspace_subject: String,
    /// The host boot generation.
    pub boot_generation: u64,
    /// The runtime configuration generation.
    pub configuration_generation: u64,
    /// The resolved runtime identity.
    pub runtime_identity: ComponentIdentity,
    /// The resolved model identity, when required.
    #[serde(deserialize_with = "required_option")]
    pub model_identity: Option<ComponentIdentity>,
    /// The resolved adapter identities.
    #[serde(deserialize_with = "bounded_vec")]
    pub adapter_identities: Vec<ComponentIdentity>,
    /// Bounded admission observations.
    #[serde(deserialize_with = "bounded_vec")]
    pub observations: Vec<Observation>,
    /// The external lifecycle status reference.
    #[serde(deserialize_with = "bounded_string")]
    pub lifecycle_status_ref: String,
    /// The external lifecycle generation.
    pub lifecycle_generation: u64,
    /// The qualified trusted-time reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trusted_time_ref: String,
    /// The local admission decision time.
    pub admitted_at: Instant,
    /// The upper admission validity bound.
    pub valid_until: Instant,
    /// The admission decision.
    pub admission_result: AdmissionResult,
    /// The stable decision reason.
    #[serde(deserialize_with = "reason_code")]
    pub reason_code: ReasonCode,
}

impl ReferencedRecord for ExecutionAdmissionEvidence {
    const DOMAIN: &'static str = "task-runtime.record.execution-admission-evidence";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assurance_origins_use_required_wire_spellings() {
        assert_eq!(
            serde_json::to_string(&AssuranceOrigin::TrustedOperatorReport).unwrap(),
            "\"trusted_operator_report\""
        );
    }

    #[test]
    fn observation_requires_value_or_digest() {
        let value = serde_json::json!({
            "evidence_type": "configuration",
            "source": "local",
            "subject": "workspace",
            "observed_at": "2026-09-16T12:00:00.000+00:00",
            "valid_from": "2026-09-16T12:00:00.000+00:00",
            "valid_until": "2026-09-16T13:00:00.000+00:00",
            "value": null,
            "digest": null,
            "verifier_result": "valid",
            "evidence_ref": "evidence/1",
            "assurance_origin": "verified_measurement"
        });
        assert!(serde_json::from_value::<Observation>(value).is_err());
    }

    #[test]
    fn admission_requires_the_task_requirements_digest() {
        let digest = Digest::sha256(b"record");
        let mut value = serde_json::json!({
            "schema_version": "1.0",
            "admission_id": "adm_00000000000000000000000000000001",
            "org_id": "org_00000000000000000000000000000001",
            "task_id": "task_00000000000000000000000000000001",
            "run_epoch": 1,
            "execution_profile_ref": {
                "id": "prof_00000000000000000000000000000001",
                "version": "1.0.0",
                "schema_version": "1.0",
                "digest": digest
            },
            "execution_profile_acceptance_ref": {
                "id": "acc_00000000000000000000000000000001",
                "version": 1,
                "digest": digest
            },
            "task_requirements_digest": digest,
            "host_subject": "host-a",
            "workspace_subject": "workspace-a",
            "boot_generation": 5,
            "configuration_generation": 6,
            "runtime_identity": {"id": "runtime-a", "version": "1.0.0", "digest": digest},
            "model_identity": null,
            "adapter_identities": [],
            "observations": [],
            "lifecycle_status_ref": "lifecycle/status/7",
            "lifecycle_generation": 7,
            "trusted_time_ref": "trusted-time/1",
            "admitted_at": "2026-09-16T12:00:00.000+00:00",
            "valid_until": "2026-09-16T13:00:00.000+00:00",
            "admission_result": "admitted",
            "reason_code": "ADMITTED"
        });
        let record: ExecutionAdmissionEvidence = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(record.task_requirements_digest, digest);

        value
            .as_object_mut()
            .unwrap()
            .remove("task_requirements_digest");
        assert!(serde_json::from_value::<ExecutionAdmissionEvidence>(value).is_err());
    }
}
