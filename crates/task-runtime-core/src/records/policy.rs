//! Policy records classify exact adapter, method, and target tuples.

use super::{adapter_identifier, bounded_string, bounded_strings, bounded_vec, schema_v1};
use crate::digest::Digest;
use crate::ids::Id;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashSet;

/// Whether a policy rule requires human approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalClass {
    /// Human approval is required.
    Required,
    /// Human approval is not required.
    NotRequired,
}

/// How a budget bound is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetMode {
    /// The runtime enforces a hard upper bound.
    HardCap,
    /// The runtime records an estimate before dispatch.
    Estimate,
}

/// One ordered policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// The rule identifier within the policy.
    #[serde(deserialize_with = "bounded_string")]
    pub rule_id: String,
    /// The exact adapter identifier.
    #[serde(deserialize_with = "adapter_identifier")]
    pub adapter_id: String,
    /// The exact allowed methods.
    #[serde(deserialize_with = "bounded_strings")]
    pub methods: Vec<String>,
    /// The exact normalized targets.
    #[serde(deserialize_with = "bounded_strings")]
    pub targets: Vec<String>,
    /// The approval classification.
    pub approval: ApprovalClass,
    /// The budget enforcement mode.
    pub budget_mode: BudgetMode,
    /// Whether a retry can reuse the same approval.
    pub retry_reuses_approval: bool,
}

/// An ordered, digest-bound policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecord {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The policy identifier.
    pub policy_id: Id,
    /// The policy version.
    pub policy_version: u64,
    /// The policy content digest.
    pub policy_digest: Digest,
    /// Ordered policy rules.
    #[serde(deserialize_with = "unique_rules")]
    pub rules: Vec<PolicyRule>,
    /// Explicit permission for bounded delegation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_bounded_delegation: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRecordWire {
    #[serde(deserialize_with = "schema_v1")]
    schema_version: SchemaVersion,
    policy_id: Id,
    policy_version: u64,
    policy_digest: Digest,
    #[serde(deserialize_with = "unique_rules")]
    rules: Vec<PolicyRule>,
    #[serde(default)]
    allow_bounded_delegation: bool,
}

impl<'de> Deserialize<'de> for PolicyRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = PolicyRecordWire::deserialize(deserializer)?;
        let record = Self {
            allow_bounded_delegation: wire.allow_bounded_delegation,
            schema_version: wire.schema_version,
            policy_id: wire.policy_id,
            policy_version: wire.policy_version,
            policy_digest: wire.policy_digest,
            rules: wire.rules,
        };
        if record.digest().map_err(serde::de::Error::custom)? != record.policy_digest {
            return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
        }
        Ok(record)
    }
}

/// One rule and its reference from an exact policy classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyClassification<'a> {
    rule: &'a PolicyRule,
    policy_rule_ref: String,
}

impl PolicyClassification<'_> {
    /// Returns the matched policy rule.
    pub fn rule(&self) -> &PolicyRule {
        self.rule
    }

    /// Returns the reference to the matched rule in its policy.
    pub fn policy_rule_ref(&self) -> &str {
        &self.policy_rule_ref
    }
}

fn unique_rules<'de, D>(deserializer: D) -> Result<Vec<PolicyRule>, D::Error>
where
    D: Deserializer<'de>,
{
    let rules: Vec<PolicyRule> = bounded_vec(deserializer)?;
    let mut identifiers = HashSet::with_capacity(rules.len());
    if rules
        .iter()
        .any(|rule| !identifiers.insert(rule.rule_id.as_str()))
    {
        return Err(serde::de::Error::custom("rule identifiers must be unique"));
    }
    Ok(rules)
}

impl PolicyRecord {
    /// Computes the domain-separated policy digest with `policy_digest` omitted from the preimage.
    ///
    /// A binding rebuild uses this computed value and never the stored field.
    pub fn digest(&self) -> Result<Digest, ReasonCode> {
        let mut value = serde_json::to_value(self).map_err(|_| ReasonCode::InputAmbiguous)?;
        let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
        object.remove("policy_digest");
        object.insert(
            "domain".to_owned(),
            Value::String("task-runtime.policy".to_owned()),
        );
        crate::canonical::bytes(&value).map(|bytes| Digest::sha256(&bytes))
    }

    /// Returns the first exact matching rule and its stable rule reference.
    pub fn classify(
        &self,
        adapter_id: &str,
        method: &str,
        normalized_target: &str,
    ) -> Option<PolicyClassification<'_>> {
        self.rules
            .iter()
            .find(|rule| {
                rule.adapter_id == adapter_id
                    && rule.methods.iter().any(|candidate| candidate == method)
                    && rule
                        .targets
                        .iter()
                        .any(|candidate| candidate == normalized_target)
            })
            .map(|rule| PolicyClassification {
                rule,
                policy_rule_ref: format!(
                    "{}@{}#{}",
                    self.policy_id, self.policy_version, rule.rule_id
                ),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict_json::{from_slice, StrictMode};

    #[test]
    fn classification_uses_first_exact_match() {
        let policy = PolicyRecord {
            allow_bounded_delegation: false,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            policy_id: Id::parse("pol_00000000000000000000000000000000").unwrap(),
            policy_version: 7,
            policy_digest: Digest::sha256(b"policy"),
            rules: vec![PolicyRule {
                rule_id: "merge".into(),
                adapter_id: "merge_change".into(),
                methods: vec!["merge".into()],
                targets: vec!["repository/1".into()],
                approval: ApprovalClass::Required,
                budget_mode: BudgetMode::HardCap,
                retry_reuses_approval: false,
            }],
        };
        let classification = policy
            .classify("merge_change", "merge", "repository/1")
            .unwrap();
        assert_eq!(
            classification.policy_rule_ref(),
            "pol_00000000000000000000000000000000@7#merge"
        );
        assert!(policy.classify("merge_change", "merge", "other").is_none());
    }

    #[test]
    fn empty_and_duplicate_rule_identifiers_fail_to_parse() {
        let rule = serde_json::json!({
            "rule_id": "merge",
            "adapter_id": "merge_change",
            "methods": ["merge"],
            "targets": ["repository/1"],
            "approval": "required",
            "budget_mode": "hard_cap",
            "retry_reuses_approval": false
        });
        let mut policy = serde_json::json!({
            "schema_version": "1.0",
            "policy_id": "pol_00000000000000000000000000000000",
            "policy_version": 1,
            "policy_digest": format!("sha-256:{}", "0".repeat(64)),
            "rules": [rule.clone(), rule]
        });
        assert!(serde_json::from_value::<PolicyRecord>(policy.clone()).is_err());

        policy["rules"] = serde_json::json!([{
            "rule_id": "",
            "adapter_id": "merge_change",
            "methods": ["merge"],
            "targets": ["repository/1"],
            "approval": "required",
            "budget_mode": "hard_cap",
            "retry_reuses_approval": false
        }]);
        assert!(serde_json::from_value::<PolicyRecord>(policy).is_err());
    }

    #[test]
    fn stored_policy_digest_must_match_content() {
        let mut policy = PolicyRecord {
            allow_bounded_delegation: false,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            policy_id: Id::parse("pol_00000000000000000000000000000000").unwrap(),
            policy_version: 7,
            policy_digest: Digest::sha256(b"placeholder"),
            rules: vec![],
        };
        policy.policy_digest = policy.digest().unwrap();
        let mut value = serde_json::to_value(policy).unwrap();
        value["policy_version"] = serde_json::json!(8);
        let error = serde_json::from_value::<PolicyRecord>(value.clone()).unwrap_err();
        assert!(error.to_string().contains("INPUT_AMBIGUOUS"));
        assert_eq!(
            from_slice::<PolicyRecord>(&serde_json::to_vec(&value).unwrap(), StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
    }
}
