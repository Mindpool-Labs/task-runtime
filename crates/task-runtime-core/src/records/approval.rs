//! Approval records bind one exact action value to one single-use decision.

use super::task_run::versioned_digest_ref_string;
use super::{adapter_identifier, bounded_string, required_option, schema_v1, BoundedValue};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::grant::{AuthorityGrant, BudgetValues};
use crate::records::policy::{ApprovalClass, BudgetMode, PolicyClassification};
use crate::schema::SchemaVersion;
use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashSet;
use std::fmt;

/// The lifecycle state of a single-use approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// The approval has no decision.
    Pending,
    /// The request was approved.
    Approved,
    /// The request was denied.
    Denied,
    /// The approval expired.
    Expired,
    /// The approval was consumed by one claim.
    Consumed,
}

/// Organization, task, epoch, action, and operation scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalScope {
    /// The organization identifier.
    pub org_id: Id,
    /// The task identifier.
    pub task_id: Id,
    /// The local run epoch.
    pub run_epoch: u64,
    /// The logical action identifier.
    pub action_id: Id,
    /// The operation identifier.
    pub operation_id: Id,
}

/// Exact execution profile fields used by an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalExecutionProfile {
    /// The profile identifier.
    pub id: Id,
    /// The profile release version.
    #[serde(deserialize_with = "bounded_string")]
    pub version: String,
    /// The profile digest.
    pub digest: Digest,
    /// The local profile acceptance reference.
    #[serde(deserialize_with = "versioned_digest_ref_string")]
    pub execution_profile_acceptance_ref: String,
}

/// The effective actor and exact audience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalActor {
    /// The effective acting subject.
    #[serde(deserialize_with = "bounded_string")]
    pub effective_subject: String,
    /// The exact adapter or runtime audience.
    #[serde(deserialize_with = "bounded_string")]
    pub audience: String,
}

/// The context version and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalContext {
    /// The context version.
    #[serde(deserialize_with = "context_version")]
    pub version: u64,
    /// The context digest.
    pub digest: Digest,
}

/// The selected adapter and version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAdapter {
    /// The adapter identifier.
    #[serde(deserialize_with = "adapter_identifier")]
    pub id: String,
    /// The adapter version.
    #[serde(deserialize_with = "bounded_string")]
    pub version: String,
}

/// The resolved typed action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAction {
    /// The typed action schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The resolved method.
    #[serde(deserialize_with = "bounded_string")]
    pub method: String,
    /// The exact normalized target.
    #[serde(deserialize_with = "bounded_string")]
    pub normalized_target: String,
    /// The resolved parameters.
    pub parameters: BoundedValue,
}

/// An exact identifier, numeric version, and digest binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordRef {
    /// The record identifier.
    pub id: Id,
    /// The record version.
    pub version: u64,
    /// The record digest.
    pub digest: Digest,
}

/// The budget mode and bounded integer values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBudget {
    /// The budget enforcement mode.
    pub mode: BudgetMode,
    /// The bounded integer values.
    pub values: BudgetValues,
}

impl ApprovalBudget {
    /// Derives the binding budget from the matched policy rule and covering grant.
    pub fn from_authority(
        classification: &PolicyClassification<'_>,
        grant: &AuthorityGrant,
    ) -> Self {
        Self {
            mode: classification.rule().budget_mode,
            values: grant.budget_limits.clone(),
        }
    }
}

/// Human approval fields for an approval-required action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredApproval {
    /// The approval identifier.
    pub id: Id,
    /// The single-use approval nonce.
    pub nonce: String,
    /// The authenticated approver subject.
    pub approver_subject: String,
    /// The approver identity source.
    pub identity_source: String,
    /// The authenticated assertion reference.
    pub assertion_ref: String,
    /// The approval time.
    pub approved_at: Instant,
    /// The approval expiry.
    pub expires_at: Instant,
}

impl Serialize for RequiredApproval {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut value = serializer.serialize_struct("RequiredApproval", 8)?;
        value.serialize_field("required", &true)?;
        value.serialize_field("id", &self.id)?;
        value.serialize_field("nonce", &self.nonce)?;
        value.serialize_field("approver_subject", &self.approver_subject)?;
        value.serialize_field("identity_source", &self.identity_source)?;
        value.serialize_field("assertion_ref", &self.assertion_ref)?;
        value.serialize_field("approved_at", &self.approved_at)?;
        value.serialize_field("expires_at", &self.expires_at)?;
        value.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiredApprovalWire {
    #[serde(deserialize_with = "required_true")]
    required: bool,
    id: Id,
    #[serde(deserialize_with = "bounded_string")]
    nonce: String,
    #[serde(deserialize_with = "bounded_string")]
    approver_subject: String,
    #[serde(deserialize_with = "bounded_string")]
    identity_source: String,
    #[serde(deserialize_with = "bounded_string")]
    assertion_ref: String,
    approved_at: Instant,
    expires_at: Instant,
}

impl<'de> Deserialize<'de> for RequiredApproval {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RequiredApprovalWire::deserialize(deserializer)?;
        let _ = wire.required;
        Ok(Self {
            id: wire.id,
            nonce: wire.nonce,
            approver_subject: wire.approver_subject,
            identity_source: wire.identity_source,
            assertion_ref: wire.assertion_ref,
            approved_at: wire.approved_at,
            expires_at: wire.expires_at,
        })
    }
}

/// Policy evidence for an action that does not require human approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRequiredApproval {
    /// The exact policy rule reference.
    policy_rule_ref: String,
}

impl NotRequiredApproval {
    /// Creates policy evidence from one exact classification result.
    pub fn from_classification(
        classification: &PolicyClassification<'_>,
    ) -> Result<Self, ReasonCode> {
        if classification.rule().approval != ApprovalClass::NotRequired {
            return Err(ReasonCode::ApprovalRequired);
        }
        Ok(Self {
            policy_rule_ref: classification.policy_rule_ref().to_owned(),
        })
    }

    /// Returns the exact policy rule reference.
    pub fn policy_rule_ref(&self) -> &str {
        &self.policy_rule_ref
    }
}

impl Serialize for NotRequiredApproval {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut value = serializer.serialize_struct("NotRequiredApproval", 2)?;
        value.serialize_field("required", &false)?;
        value.serialize_field("policy_rule_ref", &self.policy_rule_ref)?;
        value.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotRequiredApprovalWire {
    #[serde(deserialize_with = "required_false")]
    required: bool,
    #[serde(deserialize_with = "bounded_string")]
    policy_rule_ref: String,
}

impl<'de> Deserialize<'de> for NotRequiredApproval {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = NotRequiredApprovalWire::deserialize(deserializer)?;
        let _ = wire.required;
        Ok(Self {
            policy_rule_ref: wire.policy_rule_ref,
        })
    }
}

/// One of the two allowed approval member shapes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ApprovalMember {
    /// Human approval fields.
    Required(RequiredApproval),
    /// Exact policy rule evidence.
    NotRequired(NotRequiredApproval),
}

impl<'de> Deserialize<'de> for ApprovalMember {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(ApprovalMemberVisitor)
    }
}

struct ApprovalMemberVisitor;

impl<'de> Visitor<'de> for ApprovalMemberVisitor {
    type Value = ApprovalMember;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an approval member object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
            }
            object.insert(key, map.next_value()?);
        }

        let value = serde_json::Value::Object(object);
        match value.get("required").and_then(serde_json::Value::as_bool) {
            Some(true) => crate::strict_json::from_value::<RequiredApproval>(value)
                .map(ApprovalMember::Required)
                .map_err(serde::de::Error::custom),
            Some(false) => crate::strict_json::from_value::<NotRequiredApproval>(value)
                .map(ApprovalMember::NotRequired)
                .map_err(serde::de::Error::custom),
            None => Err(serde::de::Error::custom(
                "required must be a boolean discriminator",
            )),
        }
    }
}

fn required_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    match bool::deserialize(deserializer)? {
        true => Ok(true),
        false => Err(serde::de::Error::custom("required must be true")),
    }
}

fn required_false<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    match bool::deserialize(deserializer)? {
        false => Ok(false),
        true => Err(serde::de::Error::custom("required must be false")),
    }
}

fn binding_domain<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bounded_string(deserializer)?;
    if value == "task-runtime.approval-binding" {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("unsupported binding domain"))
    }
}

fn binding_version<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match u64::deserialize(deserializer)? {
        1 => Ok(1),
        _ => Err(serde::de::Error::custom("unsupported binding version")),
    }
}

fn context_version<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match u64::deserialize(deserializer)? {
        1 => Ok(1),
        _ => Err(serde::de::Error::custom(
            "unsupported context reduction version",
        )),
    }
}

/// The complete version-one approval binding value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBindingV1 {
    /// The fixed approval-binding domain.
    #[serde(deserialize_with = "binding_domain")]
    domain: String,
    /// The fixed binding version.
    #[serde(deserialize_with = "binding_version")]
    version: u64,
    /// Organization, task, epoch, action, and operation scope.
    pub scope: ApprovalScope,
    /// The pinned execution profile and local acceptance.
    pub execution_profile: ApprovalExecutionProfile,
    /// The effective subject and audience.
    pub actor: ApprovalActor,
    /// The exact context version and digest.
    pub context: ApprovalContext,
    /// The selected adapter.
    pub adapter: ApprovalAdapter,
    /// The resolved typed action.
    pub action: ApprovalAction,
    /// The exact authority grant.
    pub grant: ApprovalRecordRef,
    /// The exact policy.
    pub policy: ApprovalRecordRef,
    /// The budget mode and values.
    pub budget: ApprovalBudget,
    /// Human approval or the policy rule that removed that requirement.
    pub approval: ApprovalMember,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalBindingV1Wire {
    #[serde(deserialize_with = "binding_domain")]
    domain: String,
    #[serde(deserialize_with = "binding_version")]
    version: u64,
    scope: ApprovalScope,
    execution_profile: ApprovalExecutionProfile,
    actor: ApprovalActor,
    context: ApprovalContext,
    adapter: ApprovalAdapter,
    action: ApprovalAction,
    grant: ApprovalRecordRef,
    policy: ApprovalRecordRef,
    budget: ApprovalBudget,
    approval: ApprovalMember,
}

impl<'de> Deserialize<'de> for ApprovalBindingV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ApprovalBindingV1Wire::deserialize(deserializer)?;
        let binding = Self {
            domain: wire.domain,
            version: wire.version,
            scope: wire.scope,
            execution_profile: wire.execution_profile,
            actor: wire.actor,
            context: wire.context,
            adapter: wire.adapter,
            action: wire.action,
            grant: wire.grant,
            policy: wire.policy,
            budget: wire.budget,
            approval: wire.approval,
        };
        binding.validate().map_err(serde::de::Error::custom)?;
        Ok(binding)
    }
}

/// The approval binding fields that are decided before an approval exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBindingCore {
    /// The fixed approval-binding domain.
    #[serde(deserialize_with = "binding_domain")]
    domain: String,
    /// The fixed binding version.
    #[serde(deserialize_with = "binding_version")]
    version: u64,
    /// Organization, task, epoch, action, and operation scope.
    pub scope: ApprovalScope,
    /// The pinned execution profile and local acceptance.
    pub execution_profile: ApprovalExecutionProfile,
    /// The effective subject and audience.
    pub actor: ApprovalActor,
    /// The exact context version and digest.
    pub context: ApprovalContext,
    /// The selected adapter.
    pub adapter: ApprovalAdapter,
    /// The resolved typed action.
    pub action: ApprovalAction,
    /// The exact authority grant.
    pub grant: ApprovalRecordRef,
    /// The exact policy.
    pub policy: ApprovalRecordRef,
    /// The budget mode and values.
    pub budget: ApprovalBudget,
}

impl ApprovalBindingV1 {
    /// Creates a binding from validated core fields and one typed approval member.
    pub fn new(core: ApprovalBindingCore, approval: ApprovalMember) -> Self {
        Self {
            domain: "task-runtime.approval-binding".to_owned(),
            version: 1,
            scope: core.scope,
            execution_profile: core.execution_profile,
            actor: core.actor,
            context: core.context,
            adapter: core.adapter,
            action: core.action,
            grant: core.grant,
            policy: core.policy,
            budget: core.budget,
            approval,
        }
    }

    /// Returns the RFC 8785 bytes of the complete typed binding.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, crate::reason::ReasonCode> {
        self.validate()?;
        crate::canonical::bytes(self)
    }

    /// Computes the SHA-256 digest of the complete canonical binding.
    pub fn digest(&self) -> Result<Digest, crate::reason::ReasonCode> {
        self.canonical_bytes().map(|bytes| Digest::sha256(&bytes))
    }

    /// Returns the binding fields that precede an approval decision.
    pub fn core(&self) -> ApprovalBindingCore {
        ApprovalBindingCore {
            domain: self.domain.clone(),
            version: self.version,
            scope: self.scope.clone(),
            execution_profile: self.execution_profile.clone(),
            actor: self.actor.clone(),
            context: self.context.clone(),
            adapter: self.adapter.clone(),
            action: self.action.clone(),
            grant: self.grant.clone(),
            policy: self.policy.clone(),
            budget: self.budget.clone(),
        }
    }

    fn validate(&self) -> Result<(), ReasonCode> {
        if self.domain != "task-runtime.approval-binding"
            || self.version != 1
            || self.context.version != 1
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        if let ApprovalMember::NotRequired(member) = &self.approval {
            let prefix = format!("{}@{}#", self.policy.id, self.policy.version);
            if !member.policy_rule_ref.starts_with(&prefix)
                || member.policy_rule_ref.len() == prefix.len()
            {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        Ok(())
    }
}

impl ApprovalBindingCore {
    /// Creates the fields used before an approval decision.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scope: ApprovalScope,
        execution_profile: ApprovalExecutionProfile,
        actor: ApprovalActor,
        context: ApprovalContext,
        adapter: ApprovalAdapter,
        action: ApprovalAction,
        grant: ApprovalRecordRef,
        policy: ApprovalRecordRef,
        budget: ApprovalBudget,
    ) -> Self {
        Self {
            domain: "task-runtime.approval-binding".to_owned(),
            version: 1,
            scope,
            execution_profile,
            actor,
            context,
            adapter,
            action,
            grant,
            policy,
            budget,
        }
    }

    /// Computes the SHA-256 digest of the canonical core fields.
    pub fn digest(&self) -> Result<Digest, crate::reason::ReasonCode> {
        if self.context.version != 1 {
            return Err(ReasonCode::InputAmbiguous);
        }
        crate::canonical::bytes(self).map(|bytes| Digest::sha256(&bytes))
    }
}

/// A single-use approval record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The approval identifier.
    pub approval_id: Id,
    /// The single-use nonce.
    #[serde(deserialize_with = "bounded_string")]
    pub nonce: String,
    /// The complete approval binding.
    pub binding: ApprovalBindingV1,
    /// The digest of canonical binding bytes, verified during parsing.
    pub binding_digest: Digest,
    /// The digest suite, which must be `sha-256`.
    #[serde(deserialize_with = "digest_suite")]
    pub digest_suite: String,
    /// The approval lifecycle state.
    pub state: ApprovalState,
    /// The claim that consumed the approval.
    pub consumed_by_claim: Option<Id>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalWire {
    #[serde(deserialize_with = "schema_v1")]
    schema_version: SchemaVersion,
    approval_id: Id,
    #[serde(deserialize_with = "bounded_string")]
    nonce: String,
    binding: ApprovalBindingV1,
    binding_digest: Digest,
    #[serde(deserialize_with = "digest_suite")]
    digest_suite: String,
    state: ApprovalState,
    #[serde(deserialize_with = "required_option")]
    consumed_by_claim: Option<Id>,
}

impl<'de> Deserialize<'de> for Approval {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ApprovalWire::deserialize(deserializer)?;
        let ApprovalMember::Required(required) = &wire.binding.approval else {
            return Err(serde::de::Error::custom(
                "an approval record requires human approval fields",
            ));
        };
        if required.id != wire.approval_id || required.nonce != wire.nonce {
            return Err(serde::de::Error::custom(
                "approval identity does not match its binding",
            ));
        }
        if wire.binding.digest().map_err(serde::de::Error::custom)? != wire.binding_digest {
            return Err(serde::de::Error::custom(ReasonCode::ApprovalDigestMismatch));
        }
        Ok(Self {
            schema_version: wire.schema_version,
            approval_id: wire.approval_id,
            nonce: wire.nonce,
            binding: wire.binding,
            binding_digest: wire.binding_digest,
            digest_suite: wire.digest_suite,
            state: wire.state,
            consumed_by_claim: wire.consumed_by_claim,
        })
    }
}

fn digest_suite<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bounded_string(deserializer)?;
    if value == "sha-256" {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("unsupported digest suite"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::records::task_run::VersionedDigestRef;
    use crate::strict_json::{from_slice, StrictMode};

    fn approval_value() -> serde_json::Value {
        let digest = format!("sha-256:{}", "0".repeat(64));
        let mut value = serde_json::json!({
            "schema_version": "1.0",
            "approval_id": "apr_00000000000000000000000000000001",
            "nonce": "nonce-1",
            "binding": {
                "domain": "task-runtime.approval-binding",
                "version": 1,
                "scope": {
                    "org_id": "org_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "run_epoch": 1,
                    "action_id": "act_00000000000000000000000000000001",
                    "operation_id": "op_00000000000000000000000000000001"
                },
                "execution_profile": {
                    "id": "prof_00000000000000000000000000000001",
                    "version": "1.0.0",
                    "digest": digest,
                    "execution_profile_acceptance_ref": format!("acc_00000000000000000000000000000001@1#{}", "0".repeat(64))
                },
                "actor": {"effective_subject": "actor", "audience": "adapter"},
                "context": {"version": 1, "digest": digest},
                "adapter": {"id": "merge_change", "version": "1.0.0"},
                "action": {
                    "schema_version": "1.0",
                    "method": "merge",
                    "normalized_target": "repository/1",
                    "parameters": {}
                },
                "grant": {"id": "grant_00000000000000000000000000000001", "version": 1, "digest": digest},
                "policy": {"id": "pol_00000000000000000000000000000001", "version": 1, "digest": digest},
                "budget": {"mode": "hard_cap", "values": []},
                "approval": {
                    "required": true,
                    "id": "apr_00000000000000000000000000000001",
                    "nonce": "nonce-1",
                    "approver_subject": "approver",
                    "identity_source": "local",
                    "assertion_ref": "assertion/1",
                    "approved_at": "2026-09-16T12:00:00.000+00:00",
                    "expires_at": "2026-09-16T13:00:00.000+00:00"
                }
            },
            "binding_digest": digest,
            "digest_suite": "sha-256",
            "state": "approved",
            "consumed_by_claim": null
        });
        let binding: ApprovalBindingV1 = serde_json::from_value(value["binding"].clone()).unwrap();
        value["binding_digest"] = serde_json::json!(binding.digest().unwrap().to_string());
        value
    }

    #[test]
    fn approval_variants_reject_mixed_shapes() {
        let mixed = serde_json::json!({
            "required": false,
            "policy_rule_ref": "rule",
            "nonce": "extra"
        });
        assert!(serde_json::from_value::<ApprovalMember>(mixed).is_err());
    }

    #[test]
    fn approval_member_rejects_duplicate_keys() {
        assert!(serde_json::from_slice::<ApprovalMember>(
            br#"{"required":false,"policy_rule_ref":"a","policy_rule_ref":"b"}"#,
        )
        .is_err());
    }

    #[test]
    fn approval_identity_must_match_a_required_binding() {
        let mut mismatched_id = approval_value();
        mismatched_id["binding"]["approval"]["id"] =
            serde_json::json!("apr_00000000000000000000000000000002");
        assert!(serde_json::from_value::<Approval>(mismatched_id).is_err());

        let mut mismatched_nonce = approval_value();
        mismatched_nonce["binding"]["approval"]["nonce"] = serde_json::json!("nonce-2");
        assert!(serde_json::from_value::<Approval>(mismatched_nonce).is_err());

        let mut not_required = approval_value();
        not_required["binding"]["approval"] =
            serde_json::json!({"required": false, "policy_rule_ref": "rule"});
        assert!(serde_json::from_value::<Approval>(not_required).is_err());
    }

    #[test]
    fn approval_digest_must_match_the_binding() {
        let mut value = approval_value();
        value["binding"]["action"]["method"] = serde_json::json!("changed");
        let error = serde_json::from_value::<Approval>(value.clone()).unwrap_err();
        assert!(error.to_string().contains("APPROVAL_DIGEST_MISMATCH"));
        assert_eq!(
            from_slice::<Approval>(&serde_json::to_vec(&value).unwrap(), StrictMode::NoFloats),
            Err(ReasonCode::ApprovalDigestMismatch)
        );
    }

    #[test]
    fn canonical_bytes_recheck_constructed_binding_invariants() {
        let mut binding: ApprovalBindingV1 =
            serde_json::from_value(approval_value()["binding"].clone()).unwrap();
        binding.domain = "wrong".into();
        assert_eq!(binding.digest(), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn constructors_pin_discriminators_and_policy_rule_source() {
        use crate::records::grant::{BudgetValue, Delegation};
        use crate::records::policy::{ApprovalClass, PolicyRecord, PolicyRule};

        let required: RequiredApproval =
            serde_json::from_value(approval_value()["binding"]["approval"].clone()).unwrap();
        assert_eq!(serde_json::to_value(required).unwrap()["required"], true);

        let policy = PolicyRecord {
            allow_bounded_delegation: false,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            policy_id: Id::parse("pol_00000000000000000000000000000001").unwrap(),
            policy_version: 1,
            policy_digest: Digest::sha256(b"policy"),
            rules: vec![PolicyRule {
                rule_id: "merge".into(),
                adapter_id: "merge_change".into(),
                methods: vec!["merge".into()],
                targets: vec!["repository/1".into()],
                approval: ApprovalClass::NotRequired,
                budget_mode: BudgetMode::HardCap,
                retry_reuses_approval: false,
            }],
        };
        let classification = policy
            .classify("merge_change", "merge", "repository/1")
            .unwrap();
        let grant = AuthorityGrant {
            org_unit_id: None,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            grant_id: Id::parse("grant_00000000000000000000000000000001").unwrap(),
            grant_version: 1,
            org_id: Id::parse("org_00000000000000000000000000000001").unwrap(),
            task_id: Id::parse("task_00000000000000000000000000000001").unwrap(),
            issuer_subject: "issuer".into(),
            subject: "actor".into(),
            audience: "adapter".into(),
            actions: vec!["merge_change.merge".into()],
            targets: vec!["repository/1".into()],
            context_limits: vec![],
            budget_limits: BudgetValues::new(vec![
                BudgetValue {
                    unit: "operations".into(),
                    amount: 4,
                },
                BudgetValue {
                    unit: "tokens".into(),
                    amount: 9,
                },
            ])
            .unwrap(),
            required_approval_class: "not_required".into(),
            policy_id: policy.policy_id.clone(),
            policy_version: policy.policy_version,
            policy_digest: policy.policy_digest.clone(),
            not_before: Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap(),
            expires_at: Instant::parse("2026-09-16T13:00:00.000+00:00").unwrap(),
            revocation_source: "local".into(),
            revocation_version: 1,
            delegation: Delegation::None,
            lineage: None,
            grant_digest: Digest::sha256(b"grant"),
            acceptance_ref: format!("acc_00000000000000000000000000000001@1#{}", "0".repeat(64)),
        };
        let budget = ApprovalBudget::from_authority(&classification, &grant);
        assert_eq!(budget.mode, BudgetMode::HardCap);
        assert_eq!(budget.values, grant.budget_limits);
        let member = ApprovalMember::NotRequired(
            NotRequiredApproval::from_classification(&classification).unwrap(),
        );
        let original: ApprovalBindingV1 =
            serde_json::from_value(approval_value()["binding"].clone()).unwrap();
        let binding = ApprovalBindingV1::new(original.core(), member);
        assert_eq!(serde_json::to_value(&binding).unwrap()["version"], 1);
        assert_eq!(
            serde_json::to_value(&binding).unwrap()["approval"]["required"],
            false
        );
        assert!(binding.digest().is_ok());
    }

    #[test]
    fn approval_member_preserves_unknown_field_reason() {
        assert_eq!(
            from_slice::<ApprovalMember>(
                br#"{"required":false,"policy_rule_ref":"rule","extra":1}"#,
                StrictMode::NoFloats,
            ),
            Err(ReasonCode::UnknownSecurityField)
        );
    }

    #[test]
    fn acceptance_reference_round_trips_and_rejects_other_forms() {
        let reference = VersionedDigestRef {
            id: Id::parse("acc_00000000000000000000000000000001").unwrap(),
            version: 7,
            digest: Digest::sha256(b"acceptance"),
        };
        let text = reference.to_ref_string();
        assert_eq!(
            VersionedDigestRef::from_ref_string(&text).unwrap(),
            reference
        );

        let mut profile = approval_value()["binding"]["execution_profile"].clone();
        profile["execution_profile_acceptance_ref"] = serde_json::json!("local-acceptance");
        assert!(serde_json::from_value::<ApprovalExecutionProfile>(profile).is_err());
    }
}
