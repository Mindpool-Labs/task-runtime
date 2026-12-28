use crate::canonical;
use crate::digest::Digest;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::profile::ExecutionAssuranceProfile;
use crate::records::BoundedValue;
use crate::schema::SchemaVersion;
use crate::strict_json::{from_slice, StrictMode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const SIGNATURE_PROFILE: &str = "ed25519-execution-profile-provenance-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum PublisherProvenance {
    PublisherSignature {
        signature_profile: String,
        signature: String,
    },
    AdministratorAcceptance,
}

impl PublisherProvenance {
    pub(super) fn method(&self) -> &'static str {
        match self {
            Self::PublisherSignature { .. } => "publisher-signature",
            Self::AdministratorAcceptance => "administrator-acceptance",
        }
    }
}

/// The task properties that an execution profile must admit.
///
/// The canonical form keeps list order; see [`task_requirements_digest`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TaskRequirements {
    /// The workflow task class.
    pub task_class: String,
    /// The consequence class.
    pub consequence_class: String,
    /// The data class.
    pub data_class: String,
    /// The required tools.
    pub tools: Vec<String>,
    /// The required external action classes.
    pub action_classes: Vec<String>,
    /// Whether the task requires human approval.
    pub needs_human_approval: bool,
    /// The resolved runtime properties.
    pub runtime: BTreeMap<String, String>,
}

/// All task classes that a profile admits.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EligibleTaskClasses {
    /// Admitted workflow task classes.
    #[serde(default)]
    pub task_classes: Vec<String>,
    /// Admitted consequence classes.
    #[serde(default)]
    pub consequence_classes: Vec<String>,
    /// Admitted data classes.
    #[serde(default)]
    pub data_classes: Vec<String>,
    /// Admitted tools.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Admitted external action classes.
    #[serde(default)]
    pub external_action_classes: Vec<String>,
    /// Admitted human approval classes.
    #[serde(default)]
    pub human_approval_classes: Vec<String>,
}

/// Runtime properties required by a profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilities {
    /// Required operating system.
    pub operating_system: Option<String>,
    /// Minimum kernel release.
    pub kernel: Option<String>,
    /// Required Landlock ABI.
    pub landlock_abi: Option<String>,
    /// Required processor architecture.
    pub architecture: Option<String>,
    /// Required accelerator.
    pub accelerator: Option<String>,
    /// Required runtime.
    pub runtime: Option<String>,
    /// Required model.
    pub model: Option<String>,
    /// Required memory class.
    pub memory: Option<String>,
    /// Required storage class.
    pub storage: Option<String>,
    /// Required network class.
    pub network: Option<String>,
    /// Required adapter.
    pub adapter: Option<String>,
}

/// The expected evidence value or constraint.
///
/// `value` is absent for a constraint that compares nothing, such as one requiring only that the
/// evidence is present. Which constraints need a value is decided where the requirements are
/// evaluated, not here.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExpectedEvidence {
    /// The comparison constraint.
    pub constraint: String,
    /// The expected bounded value, when the constraint compares one.
    pub value: Option<String>,
}

/// One admission evidence requirement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AdmissionEvidenceRequirement {
    /// The required evidence kind.
    pub evidence_kind: String,
    /// The accepted evidence source.
    pub accepted_source: String,
    /// The required verifier profile.
    pub verifier_profile: String,
    /// The expected evidence value.
    pub expected: ExpectedEvidence,
    /// The maximum evidence age in seconds.
    pub freshness_seconds: u64,
    /// The behavior for missing or invalid evidence.
    pub on_missing_or_invalid: String,
}

/// Admission evidence requirements carried by a profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(transparent)]
pub struct AdmissionEvidenceRequirements(pub Vec<AdmissionEvidenceRequirement>);

/// Offline authority assignments.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OfflineAuthority {
    /// The task authority mode.
    pub task: String,
    /// The budget authority mode.
    pub budget: String,
    /// The approval authority mode.
    pub approval: String,
    /// The evidence authority mode.
    pub evidence: String,
    /// The dependency authority mode.
    pub dependency: String,
    /// The expiry authority mode.
    pub expiry: String,
}

/// Offline execution and stop behavior.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OfflineBehavior {
    /// The maximum execution lease length in seconds.
    pub max_lease_seconds: u64,
    /// The trusted time rule.
    pub trusted_time_rule: String,
    /// The execution lease owner.
    pub execution_lease_owner: String,
    /// The running work mode.
    pub running_work_mode: String,
    /// The local stop condition.
    pub local_stop_condition: String,
    /// The behavior when the daemon is lost.
    pub daemon_loss_behavior: String,
    /// The offline authority assignments.
    pub offline_authority: OfflineAuthority,
}

/// A versioned lifecycle status source.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleStatusSource {
    /// The source reference.
    #[serde(rename = "ref")]
    pub source_ref: String,
    /// The source kind.
    pub kind: String,
}

/// External lifecycle handoff rules.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleIntegration {
    /// The external lifecycle owner.
    pub owner: String,
    /// The versioned status source.
    pub status_source: LifecycleStatusSource,
    /// Whether task drain requests are supported.
    pub drain_request_supported: bool,
    /// Whether task drain acknowledgements are supported.
    pub acknowledgement_supported: bool,
    /// The local enforcement owner.
    pub local_enforcement_owner: String,
    /// The supported install and upgrade handoff.
    pub install_upgrade_handoff: String,
    /// Lifecycle actions that this runtime must not perform.
    pub prohibited_actions: Vec<String>,
}

/// The fail-closed behavior declared for the profile withdrawal source.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct WithdrawalBehavior {
    on_withdrawn: String,
    on_unavailable: String,
    on_stale: String,
    /// The maximum age of a withdrawal read in seconds; required with a withdrawal source.
    pub(super) max_age_seconds: Option<u64>,
}

/// Decodes a profile's withdrawal behavior, which is `{}` only without a withdrawal source.
pub(super) fn withdrawal_behavior(
    profile: &ExecutionAssuranceProfile,
) -> Result<Option<WithdrawalBehavior>, ReasonCode> {
    // A struct also decodes from an array, which bypasses `deny_unknown_fields`.
    let object = profile
        .withdrawal_behavior
        .as_value()
        .as_object()
        .ok_or(ReasonCode::InputAmbiguous)?;
    // An explicit null is not an absent key.
    if object.get("max_age_seconds").is_some_and(Value::is_null) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let behavior = if object.is_empty() {
        None
    } else {
        let behavior: WithdrawalBehavior = deserialize_bounded(&profile.withdrawal_behavior)?;
        if [
            &behavior.on_withdrawn,
            &behavior.on_unavailable,
            &behavior.on_stale,
        ]
        .iter()
        .any(|value| value.as_str() != "deny")
        {
            return Err(ReasonCode::SchemaUnsupported);
        }
        if behavior
            .max_age_seconds
            .is_some_and(|seconds| seconds == 0 || seconds > canonical::MAX_INTEGER)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Some(behavior)
    };
    let bounded = behavior
        .as_ref()
        .is_some_and(|behavior| behavior.max_age_seconds.is_some());
    if profile.withdrawal_ref.is_some() && !bounded {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(behavior)
}

impl TryFrom<&BoundedValue> for EligibleTaskClasses {
    type Error = ReasonCode;

    fn try_from(value: &BoundedValue) -> Result<Self, Self::Error> {
        deserialize_object(value, &[])
    }
}

impl TryFrom<&BoundedValue> for RuntimeCapabilities {
    type Error = ReasonCode;

    fn try_from(value: &BoundedValue) -> Result<Self, Self::Error> {
        deserialize_object(value, &[])
    }
}

impl TryFrom<&BoundedValue> for AdmissionEvidenceRequirements {
    type Error = ReasonCode;

    fn try_from(value: &BoundedValue) -> Result<Self, Self::Error> {
        if let Some(elements) = value.as_value().as_array() {
            for element in elements {
                require_object(element, &["expected"])?;
            }
        }
        let requirements: Self = deserialize_bounded(value)?;
        const KINDS: [&str; 9] = [
            "host",
            "workspace",
            "boot",
            "software",
            "configuration-generation",
            "runtime",
            "model",
            "posture",
            "external",
        ];
        if requirements.0.iter().any(|requirement| {
            !KINDS.contains(&requirement.evidence_kind.as_str())
                || requirement.on_missing_or_invalid != "deny"
        }) {
            return Err(ReasonCode::SchemaUnsupported);
        }
        // `matches-instance` compares the observation with the actual instance, so it takes no
        // value and only a kind the instance identity carries.
        if requirements.0.iter().any(|requirement| {
            requirement.expected.constraint == "matches-instance"
                && (requirement.expected.value.is_some()
                    || !INSTANCE_KINDS.contains(&requirement.evidence_kind.as_str()))
        }) {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(requirements)
    }
}

/// The evidence kinds a `matches-instance` constraint can compare with the instance identity.
const INSTANCE_KINDS: [&str; 4] = ["host", "workspace", "boot", "configuration-generation"];

impl TryFrom<&BoundedValue> for OfflineBehavior {
    type Error = ReasonCode;

    fn try_from(value: &BoundedValue) -> Result<Self, Self::Error> {
        let behavior: Self = deserialize_object(value, &["offline_authority"])?;
        if !matches!(
            behavior.running_work_mode.as_str(),
            "terminate" | "bounded_drain"
        ) {
            return Err(ReasonCode::SchemaUnsupported);
        }
        Ok(behavior)
    }
}

impl TryFrom<&BoundedValue> for LifecycleIntegration {
    type Error = ReasonCode;

    fn try_from(value: &BoundedValue) -> Result<Self, Self::Error> {
        deserialize_object(value, &["status_source"])
    }
}

/// Decodes a profile member that must be a JSON object, as must its nested struct `members`.
fn deserialize_object<T: DeserializeOwned>(
    value: &BoundedValue,
    members: &[&str],
) -> Result<T, ReasonCode> {
    require_object(value.as_value(), members)?;
    deserialize_bounded(value)
}

/// Refuses a struct position, or a nested struct `members` position, that is not a JSON object.
pub(super) fn require_object(value: &Value, members: &[&str]) -> Result<(), ReasonCode> {
    // A struct also decodes from an array, which bypasses `deny_unknown_fields`.
    let object = value.as_object().ok_or(ReasonCode::InputAmbiguous)?;
    if members.iter().any(|member| {
        object
            .get(*member)
            .is_some_and(|nested| !nested.is_object())
    }) {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(())
}

fn deserialize_bounded<T: DeserializeOwned>(value: &BoundedValue) -> Result<T, ReasonCode> {
    serde_json::from_value(value.as_value().clone()).map_err(|error| {
        if error.to_string().starts_with("unknown field") {
            ReasonCode::UnknownSecurityField
        } else {
            ReasonCode::InputAmbiguous
        }
    })
}

/// Strictly parses and validates an execution assurance profile.
///
/// A profile with more than one defect reports the one found first, and the order is fixed here:
/// duplicate keys and other reading defects, then the major version, then the support status, then
/// the digest suite, then the field rules, then the validity window, then digest equality. The
/// major version comes before the field rules because the field rules of this version cannot
/// describe a document of another one, so a later major reports an unsupported version rather than
/// a list of fields this reader does not know.
pub fn parse_profile(bytes: &[u8], now: Instant) -> Result<ExecutionAssuranceProfile, ReasonCode> {
    let value: Value = from_slice(bytes, StrictMode::NoFloats)?;
    let object = value.as_object().ok_or(ReasonCode::InputAmbiguous)?;
    let schema = object
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or(ReasonCode::InputAmbiguous)
        .and_then(SchemaVersion::parse)?;
    if schema.major != 1 {
        return Err(ReasonCode::ProfileUnsupported);
    }
    if object.get("status").and_then(Value::as_str) != Some("supported") {
        return Err(ReasonCode::ProfileUnsupported);
    }
    if let Some(digest) = object.get("profile_digest").and_then(Value::as_str) {
        Digest::parse(digest)?;
    }
    validate_publisher_provenance(
        object
            .get("publisher_provenance")
            .ok_or(ReasonCode::InputAmbiguous)?,
    )?;

    let profile: ExecutionAssuranceProfile = from_slice(bytes, StrictMode::NoFloats)?;
    EligibleTaskClasses::try_from(&profile.eligible_task_classes)?;
    RuntimeCapabilities::try_from(&profile.runtime_capabilities)?;
    AdmissionEvidenceRequirements::try_from(&profile.admission_evidence_requirements)?;
    OfflineBehavior::try_from(&profile.offline_behavior)?;
    LifecycleIntegration::try_from(&profile.lifecycle_integration)?;
    withdrawal_behavior(&profile)?;

    if now < profile.valid_from || now >= profile.expires_at {
        return Err(ReasonCode::ProfileExpired);
    }
    if profile_digest(&profile)? != profile.profile_digest {
        return Err(ReasonCode::ProfileUntrusted);
    }
    Ok(profile)
}

pub(super) fn validate_publisher_provenance(
    value: &Value,
) -> Result<PublisherProvenance, ReasonCode> {
    let object = value.as_object().ok_or(ReasonCode::InputAmbiguous)?;
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or(ReasonCode::InputAmbiguous)?;
    let allowed = match method {
        "publisher-signature" => ["method", "signature_profile", "signature"].as_slice(),
        "administrator-acceptance" => ["method"].as_slice(),
        _ => return Err(ReasonCode::InputAmbiguous),
    };
    if object
        .keys()
        .any(|member| !allowed.contains(&member.as_str()))
    {
        return Err(ReasonCode::UnknownSecurityField);
    }
    match method {
        "administrator-acceptance" => Ok(PublisherProvenance::AdministratorAcceptance),
        "publisher-signature" => {
            let signature_profile = object
                .get("signature_profile")
                .and_then(Value::as_str)
                .ok_or(ReasonCode::InputAmbiguous)?;
            let signature = object
                .get("signature")
                .and_then(Value::as_str)
                .ok_or(ReasonCode::InputAmbiguous)?;
            if signature_profile != SIGNATURE_PROFILE {
                return Err(ReasonCode::SchemaUnsupported);
            }
            if signature.len() != 128
                || !signature
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(ReasonCode::InputAmbiguous);
            }
            Ok(PublisherProvenance::PublisherSignature {
                signature_profile: signature_profile.to_owned(),
                signature: signature.to_owned(),
            })
        }
        _ => unreachable!("the method allowlist returned above"),
    }
}

/// Computes the domain-separated execution profile digest.
pub fn profile_digest(profile: &ExecutionAssuranceProfile) -> Result<Digest, ReasonCode> {
    let mut value = serde_json::to_value(profile).map_err(|_| ReasonCode::InputAmbiguous)?;
    let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
    for member in [
        "profile_digest",
        "publisher_provenance",
        "trust_source_ref",
        "trust_source_version",
    ] {
        object.remove(member);
    }
    object.insert(
        "domain".to_owned(),
        Value::String("task-runtime.execution-profile".to_owned()),
    );
    Ok(Digest::sha256(&canonical::bytes(&value)?))
}

/// Computes the domain-separated digest of the task requirements recorded at admission.
pub fn task_requirements_digest(requirements: &TaskRequirements) -> Result<Digest, ReasonCode> {
    let mut value = serde_json::to_value(requirements).map_err(|_| ReasonCode::InputAmbiguous)?;
    let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
    object.insert(
        "domain".to_owned(),
        Value::String("task-runtime.task-requirements".to_owned()),
    );
    Ok(Digest::sha256(&canonical::bytes(&value)?))
}

/// Checks whether a profile admits all declared task requirements.
pub fn check_compatibility(
    profile: &ExecutionAssuranceProfile,
    requirements: &TaskRequirements,
) -> Result<(), ReasonCode> {
    let eligible = EligibleTaskClasses::try_from(&profile.eligible_task_classes)?;
    let approval_class = if requirements.needs_human_approval {
        "required"
    } else {
        "not-required"
    };
    let allowed = eligible.task_classes.contains(&requirements.task_class)
        && eligible
            .consequence_classes
            .contains(&requirements.consequence_class)
        && eligible.data_classes.contains(&requirements.data_class)
        && requirements
            .tools
            .iter()
            .all(|tool| eligible.tools.contains(tool))
        && requirements
            .action_classes
            .iter()
            .all(|class| eligible.external_action_classes.contains(class))
        && eligible
            .human_approval_classes
            .iter()
            .any(|class| class == approval_class);
    if !allowed {
        return Err(ReasonCode::ProfileIncompatible);
    }

    let runtime = RuntimeCapabilities::try_from(&profile.runtime_capabilities)?;
    for (key, value) in runtime.entries() {
        if requirements.runtime.get(key) != Some(value) {
            return Err(ReasonCode::ProfileIncompatible);
        }
    }
    Ok(())
}

impl RuntimeCapabilities {
    fn entries(&self) -> impl Iterator<Item = (&'static str, &String)> {
        [
            ("operating_system", self.operating_system.as_ref()),
            ("kernel", self.kernel.as_ref()),
            ("landlock_abi", self.landlock_abi.as_ref()),
            ("architecture", self.architecture.as_ref()),
            ("accelerator", self.accelerator.as_ref()),
            ("runtime", self.runtime.as_ref()),
            ("model", self.model.as_ref()),
            ("memory", self.memory.as_ref()),
            ("storage", self.storage.as_ref()),
            ("network", self.network.as_ref()),
            ("adapter", self.adapter.as_ref()),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instant::Instant;
    use crate::reason::ReasonCode;
    use std::collections::BTreeMap;

    const NOW: &str = "2026-09-17T12:00:00.000+00:00";
    const CONFORMANCE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/conformance-process-1.json");
    const LINUX_KVM: &[u8] =
        include_bytes!("../../../../fixtures/profiles/linux-kvm-reference-1.json");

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

    #[test]
    fn accepted_profiles_parse_and_match_the_declared_task() {
        let now = Instant::parse(NOW).unwrap();
        for fixture in [CONFORMANCE, LINUX_KVM] {
            let profile = parse_profile(fixture, now).unwrap();
            assert_eq!(profile_digest(&profile).unwrap(), profile.profile_digest);
            assert_eq!(
                check_compatibility(&profile, &matching_requirements()),
                Ok(())
            );
        }
    }

    #[test]
    fn reject_fixtures_return_the_named_codes() {
        let now = Instant::parse(NOW).unwrap();
        for (fixture, expected) in [
            (
                include_bytes!("../../../../fixtures/profiles/rejects/unknown-major.json")
                    .as_slice(),
                ReasonCode::ProfileUnsupported,
            ),
            (
                include_bytes!("../../../../fixtures/profiles/rejects/missing-isolation.json")
                    .as_slice(),
                ReasonCode::InputAmbiguous,
            ),
            (
                include_bytes!("../../../../fixtures/profiles/rejects/expired.json").as_slice(),
                ReasonCode::ProfileExpired,
            ),
            (
                include_bytes!("../../../../fixtures/profiles/rejects/digest-mismatch.json")
                    .as_slice(),
                ReasonCode::ProfileUntrusted,
            ),
            (
                include_bytes!("../../../../fixtures/profiles/rejects/provenance-absent.json")
                    .as_slice(),
                ReasonCode::InputAmbiguous,
            ),
            (
                include_bytes!(
                    "../../../../fixtures/profiles/rejects/provenance-empty-object.json"
                )
                .as_slice(),
                ReasonCode::InputAmbiguous,
            ),
            (
                include_bytes!(
                    "../../../../fixtures/profiles/rejects/provenance-unknown-member.json"
                )
                .as_slice(),
                ReasonCode::UnknownSecurityField,
            ),
        ] {
            assert_eq!(parse_profile(fixture, now), Err(expected));
        }

        let profile = parse_profile(
            include_bytes!("../../../../fixtures/profiles/rejects/incompatible-class.json"),
            now,
        )
        .unwrap();
        assert_eq!(
            check_compatibility(&profile, &matching_requirements()),
            Err(ReasonCode::ProfileIncompatible)
        );
    }

    #[test]
    fn provenance_carrier_checks_have_the_defined_order() {
        let zeros = "0".repeat(128);
        for (carrier, expected) in [
            (serde_json::json!(null), ReasonCode::InputAmbiguous),
            (serde_json::json!({}), ReasonCode::InputAmbiguous),
            (
                serde_json::json!({"method": "undefined"}),
                ReasonCode::InputAmbiguous,
            ),
            (
                serde_json::json!({
                    "method": "publisher-signature",
                    "signature_profile": "undefined",
                    "signature": zeros,
                    "unknown": true
                }),
                ReasonCode::UnknownSecurityField,
            ),
            (
                serde_json::json!({"method": "publisher-signature"}),
                ReasonCode::InputAmbiguous,
            ),
            (
                serde_json::json!({
                    "method": "publisher-signature",
                    "signature_profile": "undefined",
                    "signature": "0".repeat(128)
                }),
                ReasonCode::SchemaUnsupported,
            ),
            (
                serde_json::json!({
                    "method": "publisher-signature",
                    "signature_profile": SIGNATURE_PROFILE,
                    "signature": "A".repeat(128)
                }),
                ReasonCode::InputAmbiguous,
            ),
        ] {
            assert_eq!(validate_publisher_provenance(&carrier), Err(expected));
        }
    }

    #[test]
    fn a_repeated_runtime_capability_key_is_ambiguous() {
        let text = std::str::from_utf8(CONFORMANCE).unwrap().replace(
            "\"architecture\": \"x86_64\",",
            "\"architecture\": \"x86_64\",\n    \"architecture\": \"aarch64\",",
        );
        assert_ne!(text.as_bytes(), CONFORMANCE);
        assert_eq!(
            parse_profile(text.as_bytes(), Instant::parse(NOW).unwrap()),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn a_profile_before_its_activation_time_is_expired() {
        let before_activation = Instant::parse("2026-09-15T23:59:59.000+00:00").unwrap();
        assert_eq!(
            parse_profile(CONFORMANCE, before_activation),
            Err(ReasonCode::ProfileExpired)
        );
    }

    #[test]
    fn an_unsupported_major_outranks_a_later_defect() {
        let unknown_major =
            include_bytes!("../../../../fixtures/profiles/rejects/unknown-major.json");
        let text = std::str::from_utf8(unknown_major).unwrap().replacen(
            '{',
            "{\n  \"unknown_member\": true,",
            1,
        );
        assert_ne!(text.as_bytes(), unknown_major.as_slice());
        assert_eq!(
            parse_profile(text.as_bytes(), Instant::parse(NOW).unwrap()),
            Err(ReasonCode::ProfileUnsupported)
        );
    }

    #[test]
    fn a_constraint_that_compares_nothing_needs_no_value() {
        let text = std::str::from_utf8(CONFORMANCE).unwrap().replace(
            "\"constraint\": \"matches-instance\"",
            "\"constraint\": \"present\"",
        );
        assert_ne!(text.as_bytes(), CONFORMANCE);
        let value: Value = crate::strict_json::from_slice(text.as_bytes(), StrictMode::NoFloats)
            .expect("the edited profile still reads");
        let requirements =
            crate::records::BoundedValue::new(value["admission_evidence_requirements"].clone())
                .expect("the requirements stay inside the record bounds");
        let parsed = AdmissionEvidenceRequirements::try_from(&requirements)
            .expect("a constraint without a value parses");
        assert_eq!(parsed.0[0].expected.value, None);
    }

    fn requirements_for(
        kind: &str,
        expected: Value,
    ) -> Result<AdmissionEvidenceRequirements, ReasonCode> {
        let requirements = crate::records::BoundedValue::new(serde_json::json!([{
            "evidence_kind": kind,
            "accepted_source": "operator-file",
            "verifier_profile": "trusted-operator-reported",
            "expected": expected,
            "freshness_seconds": 3600,
            "on_missing_or_invalid": "deny"
        }]))
        .unwrap();
        AdmissionEvidenceRequirements::try_from(&requirements)
    }

    #[test]
    fn matches_instance_parses_for_the_instance_kinds_without_a_value() {
        for kind in ["host", "workspace", "boot", "configuration-generation"] {
            let parsed =
                requirements_for(kind, serde_json::json!({"constraint": "matches-instance"}))
                    .unwrap_or_else(|reason| panic!("{kind}: {reason:?}"));
            assert_eq!(parsed.0[0].expected.constraint, "matches-instance");
            assert_eq!(parsed.0[0].expected.value, None);
        }
    }

    #[test]
    fn matches_instance_with_a_value_or_on_another_kind_is_ambiguous() {
        assert_eq!(
            requirements_for(
                "boot",
                serde_json::json!({"constraint": "matches-instance", "value": "current"})
            )
            .map(drop),
            Err(ReasonCode::InputAmbiguous)
        );
        for kind in ["software", "runtime", "model", "posture", "external"] {
            assert_eq!(
                requirements_for(kind, serde_json::json!({"constraint": "matches-instance"}))
                    .map(drop),
                Err(ReasonCode::InputAmbiguous),
                "{kind}"
            );
        }
    }

    /// Returns the conformance profile with one withdrawal source and behavior, digest rebound.
    fn with_withdrawal(reference: Value, behavior: Value) -> Vec<u8> {
        let mut value: Value = serde_json::from_slice(CONFORMANCE).unwrap();
        value["withdrawal_ref"] = reference;
        value["withdrawal_behavior"] = behavior;
        // A value the record reader refuses keeps the old digest; parsing never reaches it.
        if let Ok(profile) = serde_json::from_value::<ExecutionAssuranceProfile>(value.clone()) {
            value["profile_digest"] = Value::String(profile_digest(&profile).unwrap().to_string());
        }
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn withdrawal_behavior_is_decoded_strictly() {
        let now = Instant::parse(NOW).unwrap();
        let source = serde_json::json!("withdrawals/reference");
        for (reference, behavior, expected) in [
            (
                source.clone(),
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "max_age_seconds": 300
                }),
                ReasonCode::InputAmbiguous,
            ),
            (
                source.clone(),
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny",
                    "max_age_seconds": 300, "extra": true
                }),
                ReasonCode::UnknownSecurityField,
            ),
            (
                source.clone(),
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "allow", "on_stale": "deny",
                    "max_age_seconds": 300
                }),
                ReasonCode::SchemaUnsupported,
            ),
            (
                source.clone(),
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny",
                    "max_age_seconds": 0
                }),
                ReasonCode::InputAmbiguous,
            ),
            (
                source.clone(),
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny",
                    "max_age_seconds": crate::canonical::MAX_INTEGER + 1
                }),
                ReasonCode::InputAmbiguous,
            ),
            (
                source.clone(),
                serde_json::json!({}),
                ReasonCode::InputAmbiguous,
            ),
            (
                source,
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny"
                }),
                ReasonCode::InputAmbiguous,
            ),
            (
                Value::Null,
                serde_json::json!({"on_withdrawn": "deny", "on_unavailable": "deny"}),
                ReasonCode::InputAmbiguous,
            ),
            (
                Value::Null,
                serde_json::json!({
                    "on_withdrawn": "allow", "on_unavailable": "deny", "on_stale": "deny"
                }),
                ReasonCode::SchemaUnsupported,
            ),
            (
                serde_json::json!("withdrawals/reference"),
                serde_json::json!(["deny", "deny", "deny", 300]),
                ReasonCode::InputAmbiguous,
            ),
            (
                Value::Null,
                serde_json::json!(["deny", "deny", "deny", 300]),
                ReasonCode::InputAmbiguous,
            ),
            (
                Value::Null,
                serde_json::json!({
                    "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny",
                    "max_age_seconds": null
                }),
                ReasonCode::InputAmbiguous,
            ),
        ] {
            let bytes = with_withdrawal(reference, behavior.clone());
            assert_eq!(parse_profile(&bytes, now), Err(expected), "{behavior}");
        }
    }

    #[test]
    fn withdrawal_behavior_forms_that_parse() {
        let now = Instant::parse(NOW).unwrap();
        let declared = serde_json::json!({
            "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny"
        });
        let bounded = serde_json::json!({
            "on_withdrawn": "deny", "on_unavailable": "deny", "on_stale": "deny",
            "max_age_seconds": crate::canonical::MAX_INTEGER
        });
        for (reference, behavior) in [
            (Value::Null, serde_json::json!({})),
            (Value::Null, declared),
            (Value::Null, bounded.clone()),
            (serde_json::json!("withdrawals/reference"), bounded),
        ] {
            let bytes = with_withdrawal(reference, behavior.clone());
            assert!(parse_profile(&bytes, now).is_ok(), "{behavior}");
        }
        for fixture in [
            include_bytes!("../../../../fixtures/profiles/publisher-signed-1.json").as_slice(),
            include_bytes!("../../../../fixtures/profiles/rejects/withdrawn.json").as_slice(),
        ] {
            assert!(parse_profile(fixture, now).is_ok());
        }
    }

    #[test]
    fn digest_omits_local_trust_source_members() {
        let now = Instant::parse(NOW).unwrap();
        let mut profile = parse_profile(CONFORMANCE, now).unwrap();
        let digest = profile_digest(&profile).unwrap();
        profile.trust_source_version += 1;
        profile.trust_source_ref = "local-trust/changed".to_owned();
        assert_eq!(profile_digest(&profile).unwrap(), digest);
    }

    #[test]
    fn typed_interiors_reject_unknown_members() {
        let value = crate::records::BoundedValue::new(serde_json::json!({"extra": true})).unwrap();
        assert_eq!(
            EligibleTaskClasses::try_from(&value),
            Err(ReasonCode::UnknownSecurityField)
        );
        assert_eq!(
            RuntimeCapabilities::try_from(&value),
            Err(ReasonCode::UnknownSecurityField)
        );
        assert_eq!(
            OfflineBehavior::try_from(&value),
            Err(ReasonCode::UnknownSecurityField)
        );
        assert_eq!(
            LifecycleIntegration::try_from(&value),
            Err(ReasonCode::UnknownSecurityField)
        );
        let evidence =
            crate::records::BoundedValue::new(serde_json::json!([{"extra": true}])).unwrap();
        assert_eq!(
            AdmissionEvidenceRequirements::try_from(&evidence),
            Err(ReasonCode::UnknownSecurityField)
        );
    }

    #[test]
    fn typed_interiors_decode_only_from_objects() {
        let bounded = |value: Value| crate::records::BoundedValue::new(value).unwrap();
        assert_eq!(
            EligibleTaskClasses::try_from(&bounded(serde_json::json!([["change-review"]]))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            RuntimeCapabilities::try_from(&bounded(serde_json::json!([
                "linux", null, null, null, null, null, null, null, null
            ]))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            OfflineBehavior::try_from(&bounded(serde_json::json!([
                900,
                "monotonic-plus-boot-generation",
                "local-guard",
                "terminate",
                "stop-workspace",
                "stop",
                ["local", "local", "local", "local", "fail-closed", "local"]
            ]))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            LifecycleIntegration::try_from(&bounded(serde_json::json!([
                "operator-file",
                ["lifecycle.json", "operator-file"],
                true,
                true,
                "local-guard",
                "operator-managed",
                []
            ]))),
            Err(ReasonCode::InputAmbiguous)
        );

        let requirement = |expected: Value| {
            serde_json::json!({
                "evidence_kind": "host",
                "accepted_source": "operator-file",
                "verifier_profile": "trusted-operator-reported",
                "expected": expected,
                "freshness_seconds": 1,
                "on_missing_or_invalid": "deny"
            })
        };
        assert_eq!(
            AdmissionEvidenceRequirements::try_from(&bounded(serde_json::json!([[
                "host",
                "operator-file",
                "trusted-operator-reported",
                {"constraint": "equals", "value": "current"},
                1,
                "deny"
            ]]))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            AdmissionEvidenceRequirements::try_from(&bounded(serde_json::json!([requirement(
                serde_json::json!(["equals", "current"])
            )]))),
            Err(ReasonCode::InputAmbiguous)
        );

        let authority = serde_json::json!({
            "task": "local", "budget": "local", "approval": "local",
            "evidence": "local", "dependency": "fail-closed", "expiry": "local"
        });
        let behavior = |authority: Value| {
            serde_json::json!({
                "max_lease_seconds": 900,
                "trusted_time_rule": "monotonic-plus-boot-generation",
                "execution_lease_owner": "local-guard",
                "running_work_mode": "terminate",
                "local_stop_condition": "stop-workspace",
                "daemon_loss_behavior": "stop",
                "offline_authority": authority
            })
        };
        assert!(OfflineBehavior::try_from(&bounded(behavior(authority))).is_ok());
        assert_eq!(
            OfflineBehavior::try_from(&bounded(behavior(serde_json::json!([
                "local",
                "local",
                "local",
                "local",
                "fail-closed",
                "local"
            ])))),
            Err(ReasonCode::InputAmbiguous)
        );

        let lifecycle = |source: Value| {
            serde_json::json!({
                "owner": "operator-file",
                "status_source": source,
                "drain_request_supported": true,
                "acknowledgement_supported": true,
                "local_enforcement_owner": "local-guard",
                "install_upgrade_handoff": "operator-managed",
                "prohibited_actions": []
            })
        };
        assert!(LifecycleIntegration::try_from(&bounded(lifecycle(
            serde_json::json!({"ref": "lifecycle.json", "kind": "operator-file"})
        )))
        .is_ok());
        assert_eq!(
            LifecycleIntegration::try_from(&bounded(lifecycle(serde_json::json!([
                "lifecycle.json",
                "operator-file"
            ])))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert!(
            AdmissionEvidenceRequirements::try_from(&bounded(serde_json::json!([requirement(
                serde_json::json!({"constraint": "equals", "value": "current"})
            )])))
            .is_ok()
        );
    }

    /// Returns the pointer of every object in `value`, the root included.
    fn object_pointers(value: &Value, pointer: String, pointers: &mut Vec<String>) {
        match value {
            Value::Object(object) => {
                for (key, member) in object {
                    let key = key.replace('~', "~0").replace('/', "~1");
                    object_pointers(member, format!("{pointer}/{key}"), pointers);
                }
                pointers.push(pointer);
            }
            Value::Array(elements) => {
                for (index, element) in elements.iter().enumerate() {
                    object_pointers(element, format!("{pointer}/{index}"), pointers);
                }
            }
            _ => {}
        }
    }

    /// Returns the struct fields decoded at `pointer` in `member`, in declaration order.
    fn declared_fields(member: &str, pointer: &str) -> &'static [&'static str] {
        match (member, pointer) {
            ("eligible_task_classes", "") => &[
                "task_classes",
                "consequence_classes",
                "data_classes",
                "tools",
                "external_action_classes",
                "human_approval_classes",
            ],
            ("runtime_capabilities", "") => &[
                "operating_system",
                "kernel",
                "landlock_abi",
                "architecture",
                "accelerator",
                "runtime",
                "model",
                "memory",
                "storage",
                "network",
                "adapter",
            ],
            ("admission_evidence_requirements", pointer) if pointer.ends_with("/expected") => {
                &["constraint", "value"]
            }
            ("admission_evidence_requirements", _) => &[
                "evidence_kind",
                "accepted_source",
                "verifier_profile",
                "expected",
                "freshness_seconds",
                "on_missing_or_invalid",
            ],
            ("offline_behavior", "") => &[
                "max_lease_seconds",
                "trusted_time_rule",
                "execution_lease_owner",
                "running_work_mode",
                "local_stop_condition",
                "daemon_loss_behavior",
                "offline_authority",
            ],
            ("offline_behavior", "/offline_authority") => &[
                "task",
                "budget",
                "approval",
                "evidence",
                "dependency",
                "expiry",
            ],
            ("lifecycle_integration", "") => &[
                "owner",
                "status_source",
                "drain_request_supported",
                "acknowledgement_supported",
                "local_enforcement_owner",
                "install_upgrade_handoff",
                "prohibited_actions",
            ],
            ("lifecycle_integration", "/status_source") => &["ref", "kind"],
            ("withdrawal_behavior", "") => &[
                "on_withdrawn",
                "on_unavailable",
                "on_stale",
                "max_age_seconds",
            ],
            _ => panic!("{member}{pointer} has no declared fields"),
        }
    }

    #[test]
    fn every_object_in_a_decoded_member_refuses_an_array() {
        let now = Instant::parse(NOW).unwrap();
        type Decode = fn(&ExecutionAssuranceProfile, &BoundedValue) -> Result<(), ReasonCode>;
        // The same types decoded without the object checks, which accept a positional array.
        type Unchecked = fn(&BoundedValue) -> Result<(), ReasonCode>;
        let decoders: [(&str, Decode, Unchecked); 6] = [
            (
                "eligible_task_classes",
                |_, value| EligibleTaskClasses::try_from(value).map(drop),
                |value| deserialize_bounded::<EligibleTaskClasses>(value).map(drop),
            ),
            (
                "runtime_capabilities",
                |_, value| RuntimeCapabilities::try_from(value).map(drop),
                |value| deserialize_bounded::<RuntimeCapabilities>(value).map(drop),
            ),
            (
                "admission_evidence_requirements",
                |_, value| AdmissionEvidenceRequirements::try_from(value).map(drop),
                |value| deserialize_bounded::<AdmissionEvidenceRequirements>(value).map(drop),
            ),
            (
                "offline_behavior",
                |_, value| OfflineBehavior::try_from(value).map(drop),
                |value| deserialize_bounded::<OfflineBehavior>(value).map(drop),
            ),
            (
                "lifecycle_integration",
                |_, value| LifecycleIntegration::try_from(value).map(drop),
                |value| deserialize_bounded::<LifecycleIntegration>(value).map(drop),
            ),
            (
                "withdrawal_behavior",
                |profile, value| {
                    let mut profile = profile.clone();
                    profile.withdrawal_behavior = value.clone();
                    withdrawal_behavior(&profile).map(drop)
                },
                |value| deserialize_bounded::<WithdrawalBehavior>(value).map(drop),
            ),
        ];
        for fixture in [
            CONFORMANCE,
            LINUX_KVM,
            include_bytes!("../../../../fixtures/profiles/publisher-signed-1.json").as_slice(),
        ] {
            let profile = parse_profile(fixture, now).unwrap();
            let document: Value = serde_json::from_slice(fixture).unwrap();
            for (member, decode, unchecked) in decoders {
                let mut sample = document[member].clone();
                if member == "runtime_capabilities" {
                    sample["kernel"] = Value::from(">= 6.10");
                    sample["landlock_abi"] = Value::from("v5");
                }
                if member == "withdrawal_behavior" {
                    // Every declared field is present, so a positional array has the full length.
                    sample["max_age_seconds"] = Value::from(3600);
                }
                assert_eq!(
                    decode(&profile, &BoundedValue::new(sample.clone()).unwrap()),
                    Ok(()),
                    "{member}"
                );
                let mut pointers = Vec::new();
                object_pointers(&sample, String::new(), &mut pointers);
                for pointer in pointers {
                    let mut edited = sample.clone();
                    let Some(target) = edited.pointer_mut(&pointer) else {
                        panic!("{member}{pointer} is absent");
                    };
                    let Some(object) = target.as_object() else {
                        panic!("{member}{pointer} is not an object");
                    };
                    // The member values in the struct's declaration order, so the array decodes
                    // positionally and only the object check refuses it.
                    let elements = declared_fields(member, &pointer)
                        .iter()
                        .map(|field| match object.get(*field) {
                            Some(value) => value.clone(),
                            // An expected value is absent when the constraint compares nothing.
                            None if *field == "value" && pointer.ends_with("/expected") => {
                                Value::Null
                            }
                            None => panic!("{member}{pointer}/{field} is absent"),
                        })
                        .collect();
                    *target = Value::Array(elements);
                    let edited = BoundedValue::new(edited).unwrap();
                    assert_eq!(unchecked(&edited), Ok(()), "{member}{pointer} unchecked");
                    assert_eq!(
                        decode(&profile, &edited),
                        Err(ReasonCode::InputAmbiguous),
                        "{member}{pointer}"
                    );
                }
            }
        }
    }

    #[test]
    fn compatibility_checks_allowlists_and_profile_runtime_requirements() {
        let now = Instant::parse(NOW).unwrap();
        let profile = parse_profile(CONFORMANCE, now).unwrap();
        let mut requirements = matching_requirements();
        requirements
            .runtime
            .insert("task_only_property".to_owned(), "allowed".to_owned());
        assert_eq!(check_compatibility(&profile, &requirements), Ok(()));

        requirements
            .runtime
            .insert("architecture".to_owned(), "aarch64".to_owned());
        assert_eq!(
            check_compatibility(&profile, &requirements),
            Err(ReasonCode::ProfileIncompatible)
        );
        requirements.runtime.remove("architecture");
        assert_eq!(
            check_compatibility(&profile, &requirements),
            Err(ReasonCode::ProfileIncompatible)
        );
    }

    #[test]
    fn unsupported_interior_names_have_the_schema_code() {
        let evidence = crate::records::BoundedValue::new(serde_json::json!([{
            "evidence_kind": "undefined",
            "accepted_source": "operator-file",
            "verifier_profile": "trusted-operator-reported",
            "expected": {"constraint": "equals", "value": "current"},
            "freshness_seconds": 1,
            "on_missing_or_invalid": "deny"
        }]))
        .unwrap();
        assert_eq!(
            AdmissionEvidenceRequirements::try_from(&evidence),
            Err(ReasonCode::SchemaUnsupported)
        );

        let behavior = crate::records::BoundedValue::new(serde_json::json!({
            "max_lease_seconds": 1,
            "trusted_time_rule": "monotonic-plus-boot-generation",
            "execution_lease_owner": "local-guard",
            "running_work_mode": "undefined",
            "local_stop_condition": "stop-workspace",
            "daemon_loss_behavior": "stop",
            "offline_authority": {
                "task": "local", "budget": "local", "approval": "local",
                "evidence": "local", "dependency": "fail-closed", "expiry": "local"
            }
        }))
        .unwrap();
        assert_eq!(
            OfflineBehavior::try_from(&behavior),
            Err(ReasonCode::SchemaUnsupported)
        );
    }
}
