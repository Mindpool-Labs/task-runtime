//! Authority grant records provide exact allow-list coverage checks.

use super::task_run::versioned_digest_ref_string;
use super::{bounded_string, bounded_strings};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashSet;

/// A bounded integer budget value with an explicit unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetValue {
    /// The budget unit.
    #[serde(deserialize_with = "bounded_string")]
    pub unit: String,
    /// The integer amount.
    pub amount: u64,
}

/// A bounded list of unique budget values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BudgetValues(Vec<BudgetValue>);

impl BudgetValues {
    /// Creates budget values sorted by unit name.
    pub fn new(mut values: Vec<BudgetValue>) -> Result<Self, ReasonCode> {
        if values.len() > 64 {
            return Err(ReasonCode::InputAmbiguous);
        }
        values.sort_by(|left, right| left.unit.cmp(&right.unit));
        if values.windows(2).any(|pair| pair[0].unit == pair[1].unit) {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self(values))
    }

    /// Returns the amount for a unit, or zero when the unit is absent.
    pub fn get(&self, unit: &str) -> u64 {
        self.0
            .iter()
            .find(|value| value.unit == unit)
            .map_or(0, |value| value.amount)
    }

    /// Values in wire order.
    pub fn entries(&self) -> &[BudgetValue] {
        &self.0
    }

    /// Builds values from an existing bounded, unique entry list without sorting it.
    /// The budget arithmetic tests verify that subtraction preserves these invariants.
    pub(crate) fn from_preserved_entries(values: Vec<BudgetValue>) -> Self {
        Self(values)
    }
}

impl<'de> Deserialize<'de> for BudgetValues {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = Vec::<BudgetValue>::deserialize(deserializer)?;
        if values.len() > 64 {
            return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
        }
        let mut units = HashSet::with_capacity(values.len());
        if values
            .iter()
            .any(|value| !units.insert(value.unit.as_str()))
        {
            return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
        }
        Ok(Self(values))
    }
}

pub use super::delegation::*;
/// Inputs needed to check one grant without input or output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCheck {
    /// The requested organization.
    pub org_id: Id,
    /// The requested task.
    pub task_id: Id,
    /// The requested acting subject.
    #[serde(deserialize_with = "bounded_string")]
    pub subject: String,
    /// The requested audience.
    #[serde(deserialize_with = "bounded_string")]
    pub audience: String,
    /// The requested action as `<adapter_id>.<method>`.
    #[serde(deserialize_with = "bounded_string")]
    pub action: String,
    /// The exact normalized target.
    #[serde(deserialize_with = "bounded_string")]
    pub normalized_target: String,
    /// The accepted policy identifier.
    pub policy_id: Id,
    /// The accepted policy version.
    pub policy_version: u64,
    /// The accepted policy digest.
    pub policy_digest: Digest,
    /// The current revocation version.
    pub revocation_version: u64,
}

/// Exact, versioned authority for one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityGrant {
    /// Unit charged for operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_unit_id: Option<String>,
    /// The record schema version.
    pub schema_version: SchemaVersion,
    /// The grant identifier.
    pub grant_id: Id,
    /// The grant version.
    pub grant_version: u64,
    /// The organization scope.
    pub org_id: Id,
    /// The task scope.
    pub task_id: Id,
    /// The accepted issuer.
    #[serde(deserialize_with = "bounded_string")]
    pub issuer_subject: String,
    /// The acting subject.
    #[serde(deserialize_with = "bounded_string")]
    pub subject: String,
    /// The exact runtime or adapter audience.
    #[serde(deserialize_with = "bounded_string")]
    pub audience: String,
    /// Allowed actions as exact `<adapter_id>.<method>` strings.
    #[serde(deserialize_with = "bounded_strings")]
    pub actions: Vec<String>,
    /// Allowed exact targets.
    #[serde(deserialize_with = "bounded_strings")]
    pub targets: Vec<String>,
    /// Allowed context classes.
    #[serde(deserialize_with = "bounded_strings")]
    pub context_limits: Vec<String>,
    /// Integer budget caps.
    pub budget_limits: BudgetValues,
    /// The required approval class.
    #[serde(deserialize_with = "bounded_string")]
    pub required_approval_class: String,
    /// The accepted policy identifier.
    pub policy_id: Id,
    /// The accepted policy version.
    pub policy_version: u64,
    /// The accepted policy digest.
    pub policy_digest: Digest,
    /// The inclusive start of grant validity.
    pub not_before: Instant,
    /// The exclusive end of grant validity.
    pub expires_at: Instant,
    /// The revocation source.
    #[serde(deserialize_with = "bounded_string")]
    pub revocation_source: String,
    /// The grant's revocation version.
    pub revocation_version: u64,
    /// The delegation policy.
    pub delegation: Delegation,
    /// The canonical grant digest.
    pub grant_digest: Digest,
    /// The local acceptance reference.
    #[serde(deserialize_with = "versioned_digest_ref_string")]
    pub acceptance_ref: String,
    /// Runtime-issued path, absent for roots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lineage: Option<DelegationLineage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityGrantWire {
    org_unit_id: Option<String>,
    schema_version: SchemaVersion,
    grant_id: Id,
    grant_version: u64,
    org_id: Id,
    task_id: Id,
    #[serde(deserialize_with = "bounded_string")]
    issuer_subject: String,
    #[serde(deserialize_with = "bounded_string")]
    subject: String,
    #[serde(deserialize_with = "bounded_string")]
    audience: String,
    #[serde(deserialize_with = "bounded_strings")]
    actions: Vec<String>,
    #[serde(deserialize_with = "bounded_strings")]
    targets: Vec<String>,
    #[serde(deserialize_with = "bounded_strings")]
    context_limits: Vec<String>,
    budget_limits: BudgetValues,
    #[serde(deserialize_with = "bounded_string")]
    required_approval_class: String,
    policy_id: Id,
    policy_version: u64,
    policy_digest: Digest,
    not_before: Instant,
    expires_at: Instant,
    #[serde(deserialize_with = "bounded_string")]
    revocation_source: String,
    revocation_version: u64,
    delegation: Delegation,
    grant_digest: Digest,
    #[serde(deserialize_with = "versioned_digest_ref_string")]
    acceptance_ref: String,
    #[serde(default, deserialize_with = "present_lineage")]
    lineage: Option<DelegationLineage>,
}

impl<'de> Deserialize<'de> for AuthorityGrant {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AuthorityGrantWire::deserialize(deserializer)?;
        let record = Self {
            schema_version: wire.schema_version,
            grant_id: wire.grant_id,
            grant_version: wire.grant_version,
            org_unit_id: wire.org_unit_id,
            org_id: wire.org_id,
            task_id: wire.task_id,
            issuer_subject: wire.issuer_subject,
            subject: wire.subject,
            audience: wire.audience,
            actions: wire.actions,
            targets: wire.targets,
            context_limits: wire.context_limits,
            budget_limits: wire.budget_limits,
            required_approval_class: wire.required_approval_class,
            policy_id: wire.policy_id,
            policy_version: wire.policy_version,
            policy_digest: wire.policy_digest,
            not_before: wire.not_before,
            expires_at: wire.expires_at,
            revocation_source: wire.revocation_source,
            revocation_version: wire.revocation_version,
            delegation: wire.delegation,
            lineage: wire.lineage,
            grant_digest: wire.grant_digest,
            acceptance_ref: wire.acceptance_ref,
        };
        if record.digest().map_err(serde::de::Error::custom)? != record.grant_digest {
            return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
        }
        Ok(record)
    }
}

impl AuthorityGrant {
    /// Computes the domain-separated grant digest with `grant_digest` omitted from the preimage.
    ///
    /// A binding rebuild uses this computed value and never the stored field.
    pub fn digest(&self) -> Result<Digest, ReasonCode> {
        let mut value = serde_json::to_value(self).map_err(|_| ReasonCode::InputAmbiguous)?;
        let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
        object.remove("grant_digest");
        self.validate_shape()?;
        if self
            .org_unit_id
            .as_deref()
            .is_some_and(|u| !crate::org_policy::unit_id(u))
        {
            return Err(ReasonCode::OrgUnitUnknown);
        }
        if let Some(Value::Object(path)) = object.get_mut("lineage") {
            path.remove("grant_chain_sha256");
        }
        object.insert(
            "domain".to_owned(),
            Value::String(
                if self.schema_version.major == 2 {
                    "task-runtime.authority-grant.v2"
                } else {
                    "task-runtime.authority-grant"
                }
                .to_owned(),
            ),
        );
        crate::canonical::bytes(&value).map(|bytes| Digest::sha256(&bytes))
    }

    /// Checks scope, validity, revocation, and policy in the required order.
    pub fn covers(&self, req: &GrantCheck, now: Instant) -> Result<(), ReasonCode> {
        if self.org_id != req.org_id
            || self.task_id != req.task_id
            || self.subject != req.subject
            || self.audience != req.audience
            || !self.actions.contains(&req.action)
            || !self.targets.contains(&req.normalized_target)
        {
            return Err(ReasonCode::GrantMissing);
        }
        if now < self.not_before || now >= self.expires_at {
            return Err(ReasonCode::GrantExpired);
        }
        if req.revocation_version > self.revocation_version
            || (self.bounded_tree() && req.revocation_version != self.revocation_version)
        {
            return Err(ReasonCode::GrantRevoked);
        }
        if self.policy_id != req.policy_id
            || self.policy_version != req.policy_version
            || self.policy_digest != req.policy_digest
        {
            return Err(ReasonCode::PolicyChanged);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict_json::{from_slice, StrictMode};

    fn id(prefix: &str, digit: char) -> Id {
        Id::parse(&format!("{prefix}_{}", digit.to_string().repeat(32))).unwrap()
    }

    fn grant() -> AuthorityGrant {
        let mut grant = AuthorityGrant {
            org_unit_id: None,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            grant_id: id("grant", '1'),
            grant_version: 1,
            org_id: id("org", '2'),
            task_id: id("task", '3'),
            issuer_subject: "issuer".into(),
            subject: "actor".into(),
            audience: "adapter".into(),
            actions: vec!["merge_change.merge".into()],
            targets: vec!["repository/1".into()],
            context_limits: vec![],
            budget_limits: BudgetValues::new(Vec::new()).unwrap(),
            required_approval_class: "required".into(),
            policy_id: id("pol", '4'),
            policy_version: 1,
            policy_digest: Digest::sha256(b"policy"),
            not_before: Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap(),
            expires_at: Instant::parse("2026-09-16T13:00:00.000+00:00").unwrap(),
            revocation_source: "local".into(),
            revocation_version: 2,
            delegation: Delegation::None,
            lineage: None,
            grant_digest: Digest::sha256(b"grant"),
            acceptance_ref: format!("{}@1#{}", id("acc", '5'), "5".repeat(64)),
        };
        grant.grant_digest = grant.digest().unwrap();
        grant
    }

    fn check(grant: &AuthorityGrant) -> GrantCheck {
        GrantCheck {
            org_id: grant.org_id.clone(),
            task_id: grant.task_id.clone(),
            subject: grant.subject.clone(),
            audience: grant.audience.clone(),
            action: grant.actions[0].clone(),
            normalized_target: grant.targets[0].clone(),
            policy_id: grant.policy_id.clone(),
            policy_version: grant.policy_version,
            policy_digest: grant.policy_digest.clone(),
            revocation_version: grant.revocation_version,
        }
    }

    #[test]
    fn coverage_returns_stable_codes_in_required_order() {
        let grant = grant();
        let now = Instant::parse("2026-09-16T12:30:00.000+00:00").unwrap();
        let mut req = check(&grant);
        assert_eq!(grant.covers(&req, now), Ok(()));

        req.org_id = id("org", '5');
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        req.task_id = id("task", '5');
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        req.subject = "other".into();
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        req.audience = "other".into();
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        req.action = "other".into();
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        req.normalized_target = "other".into();
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantMissing));
        req = check(&grant);
        assert_eq!(
            grant.covers(
                &req,
                Instant::parse("2026-09-16T13:00:00.000+00:00").unwrap()
            ),
            Err(ReasonCode::GrantExpired)
        );
        req.revocation_version += 1;
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::GrantRevoked));
        req = check(&grant);
        req.policy_digest = Digest::sha256(b"changed");
        assert_eq!(grant.covers(&req, now), Err(ReasonCode::PolicyChanged));
    }

    #[test]
    fn unrecognized_delegation_fails_to_parse() {
        let mut value = serde_json::to_value(grant()).unwrap();
        value["delegation"] = serde_json::json!("delegate");
        assert!(serde_json::from_value::<AuthorityGrant>(value).is_err());
    }

    #[test]
    fn empty_authority_strings_fail_to_parse() {
        for field in ["subject", "targets"] {
            let mut value = serde_json::to_value(grant()).unwrap();
            value[field] = if field == "targets" {
                serde_json::json!([""])
            } else {
                serde_json::json!("")
            };
            assert!(serde_json::from_value::<AuthorityGrant>(value).is_err());
        }

        let mut value = serde_json::to_value(check(&grant())).unwrap();
        value["subject"] = serde_json::json!("");
        assert!(serde_json::from_value::<GrantCheck>(value).is_err());
    }

    #[test]
    fn acceptance_reference_uses_the_versioned_digest_format() {
        let mut value = serde_json::to_value(grant()).unwrap();
        value["acceptance_ref"] = serde_json::json!("local-acceptance");
        assert!(serde_json::from_value::<AuthorityGrant>(value).is_err());
    }

    #[test]
    fn reference_action_names_include_adapter_and_method() {
        let grant = grant();
        assert_eq!(grant.actions, ["merge_change.merge"]);
    }

    #[test]
    fn stored_grant_digest_must_match_content() {
        let mut value = serde_json::to_value(grant()).unwrap();
        value["subject"] = serde_json::json!("changed");
        let error = serde_json::from_value::<AuthorityGrant>(value.clone()).unwrap_err();
        assert!(error.to_string().contains("INPUT_AMBIGUOUS"));
        assert_eq!(
            from_slice::<AuthorityGrant>(
                &serde_json::to_vec(&value).unwrap(),
                StrictMode::NoFloats
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn delegation_wire_versions() {
        let fixture = include_bytes!(
            "../../../../fixtures/bundles/unsigned-dispatch/records/grants/000001.json"
        );
        let existing = from_slice::<AuthorityGrant>(fixture, StrictMode::NoFloats).unwrap();
        assert_eq!(crate::canonical::bytes(&existing).unwrap(), fixture);
        assert_eq!(
            existing.digest().unwrap().to_string(),
            "sha-256:ec5dc6533156f70c9a3fc0473a61d3e4df5848eaf7bf907c7f241c96e528a653"
        );

        let g = grant();
        let bytes = serde_json::to_vec(&g).unwrap();
        assert_eq!(
            serde_json::to_vec(&serde_json::from_slice::<AuthorityGrant>(&bytes).unwrap()).unwrap(),
            bytes
        );
        assert_eq!(
            g.grant_digest.to_string(),
            "sha-256:76d3253baa3188855d5d66774de08540c756e64ab11c2af1284e87fd57fd22f4"
        );
        let mut value = serde_json::to_value(g).unwrap();
        value["lineage"] = Value::Null;
        assert!(serde_json::from_value::<AuthorityGrant>(value).is_err());
        assert!(serde_json::from_str::<Delegation>(r#"{"mode":"none"}"#).is_err());
        assert!(serde_json::from_str::<Delegation>(r#"{"mode":"bounded","max_remaining_depth":4,"max_direct_children":16,"max_tree_grants":256}"#).is_ok());
    }

    #[test]
    fn golden_grant_chain() {
        let mut g = grant();
        g.schema_version.major = 2;
        g.required_approval_class = "none".into();
        g.context_limits = vec!["public".into()];
        let mut grants = vec![];
        let mut digest = None;
        let mut vectors = Vec::new();
        for (depth, digit) in ['1', '6', '7'].into_iter().enumerate() {
            g.grant_id = id("grant", digit);
            g.delegation = if depth == 2 {
                Delegation::None
            } else {
                Delegation::Bounded {
                    max_remaining_depth: 2 - depth as u8,
                    max_direct_children: 4,
                    max_tree_grants: 9,
                }
            };
            if let Some(parent) = grants.last() {
                g.expires_at = g.not_before.plus_seconds(900);
                let parent: &AuthorityGrant = parent;
                let mut path = parent.effective_lineage_path();
                path.push(g.grant_id.clone());
                g.issuer_subject = parent.subject.clone();
                g.subject = format!("agent-{depth}");
                g.lineage = Some(DelegationLineage {
                    root_grant_id: path[0].clone(),
                    parent_grant_id: parent.grant_id.clone(),
                    depth: depth as u8,
                    lineage_path: path,
                    grant_chain_sha256: Digest::sha256(b"placeholder"),
                });
            }
            g.grant_digest = g.digest().unwrap();
            let chain = g.chain_digest(digest.as_ref()).unwrap();
            if let Some(l) = &mut g.lineage {
                l.grant_chain_sha256 = chain.clone();
            }
            g.validate().unwrap();
            vectors.push(format!("{} {}", g.grant_digest, chain));
            digest = Some(chain);
            grants.push(g.clone());
        }
        assert_eq!(verify_grant_chain(&grants).unwrap(), digest.unwrap());
        let expected = [
            "sha-256:2171aec4c1e7571a2081e1deb2a717f9c0c8853d6ff404bf45d839c50625d155 sha-256:225124b204c08810555f8fdb154bad5a4cf294c913bec1f4b8e7937e4328b860",
            "sha-256:a231598e6f9e9fdc548b428a2e1c234d9c8936a13e5399a0446cf9042956fc61 sha-256:869df7acc6354b5b5c4efddcd80f0c17aaa387a35cf3538ffd2a61800b27c5da",
            "sha-256:1c3e6bb549963b9bc95a704a37f7ffdbbaf7d9189e5568ce5055401c47ae2d86 sha-256:ed6e8cd47735c13bcdaccd1d916fd01551ff2c5ea4ceb17501fa0828da0ff498",
        ];
        assert_eq!(vectors, expected);
        let mut invalid = grants[1].clone();
        invalid.expires_at = invalid.not_before.plus_seconds(901);
        assert!(invalid.digest().is_err());
        assert!(
            serde_json::from_value::<AuthorityGrant>(serde_json::to_value(invalid).unwrap())
                .is_err()
        );
        grants[1].lineage.as_mut().unwrap().grant_chain_sha256 = Digest::sha256(b"tamper");
        grants[1].validate().unwrap();
        assert!(verify_grant_chain(&grants).is_err());
    }

    #[test]
    fn bounded_wire_rejects_unknown_fields_and_out_of_range_limits() {
        let valid = serde_json::json!({"mode":"bounded","max_remaining_depth":4,"max_direct_children":16,"max_tree_grants":256});
        for (field, n) in [
            ("max_remaining_depth", 5),
            ("max_direct_children", 17),
            ("max_tree_grants", 257),
            ("unexpected", 1),
        ] {
            for value in [0, n] {
                let mut v = valid.clone();
                v[field] = Value::from(value);
                assert!(serde_json::from_value::<Delegation>(v).is_err());
            }
        }
        let mut g = grant();
        g.delegation = serde_json::from_value(valid).unwrap();
        assert!(g.digest().is_err());
        g.schema_version.major = 2;
        assert!(g.digest().is_err());
    }
}
