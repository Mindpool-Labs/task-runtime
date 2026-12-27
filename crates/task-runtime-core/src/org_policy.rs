//! Signed organization policy and operation limits.
use crate::ed25519::{Signature, VerifyingKey};
use crate::{
    canonical,
    digest::Digest,
    ids::Id,
    reason::ReasonCode,
    strict_json::{self, StrictMode},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ReasonCode::InputAmbiguous as Invalid;

/// Domain for canonicalization and signature verification.
pub const DOMAIN: &str = "task-runtime.org-policy-bundle.v1";
/// Maximum payload length in bytes.
pub const MAX_BYTES: usize = 65536;
/// Largest exactly interoperable integer.
pub const MAX_SAFE_INT: u64 = canonical::MAX_INTEGER;

/// One signed revision for an organization.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgPolicyBundle {
    /// Record format version.
    pub schema_version: String,
    /// Organization identifier.
    pub org_id: Id,
    /// Monotonically increasing revision.
    pub policy_revision: u64,
    /// Inclusive start in Unix seconds.
    pub effective_at_unix: i64,
    /// Exclusive end in Unix seconds.
    pub expires_at_unix: i64,
    /// Root and subordinate units.
    pub org_units: Vec<OrgUnit>,
    /// Local assignments of people to roles.
    pub role_bindings: Vec<OrgRoleBinding>,
    /// Monthly operation limits.
    pub budget_envelopes: Vec<OrgBudgetEnvelope>,
    /// Approval requirements.
    pub threshold_rules: Vec<OrgThresholdRule>,
}
/// A node in the organization tree.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgUnit {
    /// Unit identifier.
    pub org_unit_id: String,
    /// Parent identifier, absent at the root.
    pub parent_unit_id: Option<String>,
    /// Either active or frozen.
    pub status: String,
}
/// A role assigned to a canonical person.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgRoleBinding {
    /// Canonical person from the local identity map.
    pub person_subject: String,
    /// Unit identifier.
    pub org_unit_id: String,
    /// Assigned role.
    pub org_role: OrgRole,
}
/// A monthly operations limit.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgBudgetEnvelope {
    /// Unit identifier.
    pub org_unit_id: String,
    /// UTC month in YYYY-MM form.
    pub period_id: String,
    /// Accounting unit, always operations.
    pub unit: String,
    /// Maximum operations in the month.
    pub hard_cap: u64,
}
/// An independent approval requirement.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgThresholdRule {
    /// Unique rule identifier.
    pub threshold_id: String,
    /// Unit identifier.
    pub org_unit_id: String,
    /// Action selector.
    pub action_class: String,
    /// Accounting unit, always operations.
    pub unit: String,
    /// First amount that requires approval.
    pub min_amount: u64,
    /// Number of distinct eligible people.
    pub required_approvals: u8,
    /// Roles that qualify an approver.
    pub required_roles: Vec<OrgRole>,
    /// Whether roles in parent units also qualify.
    pub allow_ancestor_approval: bool,
}
/// A configured verification key.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgTrustRoot {
    /// Key purpose, always org_policy.
    pub purpose: String,
    /// Local key identifier.
    pub key_id: String,
    /// Hexadecimal Ed25519 public key.
    pub public_key_hex: String,
}
/// Detached Ed25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgSignature {
    /// Local key identifier.
    pub key_id: String,
    /// Hexadecimal Ed25519 signature.
    pub signature_hex: String,
}
/// Static trust configuration for one organization.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgConfig {
    /// Organization identifier.
    pub org_id: Id,
    /// Lowest acceptable revision.
    #[serde(default)]
    pub min_policy_revision: u64,
    /// Pinned signing keys.
    #[serde(default)]
    pub trust_roots: Vec<OrgTrustRoot>,
}
/// Permissions available within a unit.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    /// Can issue grants.
    UnitOwner,
    /// Can approve spending.
    BudgetApprover,
    /// Can approve risk.
    RiskOfficer,
}

fn identifier(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|v| {
        v.len() == 32
            && v.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
/// Checks a unit identifier.
pub fn unit_id(s: &str) -> bool {
    identifier(s, "ou_")
}
/// Checks a UTC month.
pub fn period(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && matches!(&b[5..], [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
}
fn within_depth(v: &serde_json::Value, left: usize) -> bool {
    match v {
        serde_json::Value::Array(items) => {
            left > 0 && items.iter().all(|item| within_depth(item, left - 1))
        }
        serde_json::Value::Object(items) => {
            left > 0 && items.values().all(|item| within_depth(item, left - 1))
        }
        _ => true,
    }
}
impl OrgPolicyBundle {
    /// Checks the raw bounds and closed schema before adding the digest domain.
    pub fn parse(raw: &[u8]) -> Result<(Self, Digest), ReasonCode> {
        if raw.len() > MAX_BYTES {
            return Err(Invalid);
        }
        let mut v: serde_json::Value = strict_json::from_slice(raw, StrictMode::NoFloats)?;
        if !within_depth(&v, 16) {
            return Err(Invalid);
        }
        let p: Self = strict_json::from_value(v.clone()).map_err(|_| Invalid)?;
        p.validate()?;
        v["domain"] = DOMAIN.into();
        Ok((p, Digest::sha256(&canonical::bytes(&v)?)))
    }
    /// Returns the path in ledger update order.
    pub fn path(&self, id: &str) -> Result<Vec<String>, ReasonCode> {
        let mut path = Vec::new();
        let mut next = Some(id);
        while let Some(n) = next {
            if path.len() >= 9 {
                return Err(Invalid);
            }
            let u = self
                .org_units
                .iter()
                .find(|u| u.org_unit_id == n)
                .ok_or(ReasonCode::OrgUnitUnknown)?;
            path.push(n.to_owned());
            next = u.parent_unit_id.as_deref();
        }
        path.reverse();
        Ok(path)
    }
    fn validate(&self) -> Result<(), ReasonCode> {
        if self.schema_version != "1.0"
            || !(1..=MAX_SAFE_INT).contains(&self.policy_revision)
            || self.effective_at_unix >= self.expires_at_unix
            || self.org_units.len() > 32
            || self.role_bindings.len() > 256
            || self.budget_envelopes.len() > 64
            || self.threshold_rules.len() > 32
            || self
                .org_units
                .iter()
                .filter(|u| u.parent_unit_id.is_none())
                .count()
                != 1
        {
            return Err(Invalid);
        }
        let mut nodes = BTreeMap::new();
        for u in &self.org_units {
            if !unit_id(&u.org_unit_id)
                || !matches!(u.status.as_str(), "active" | "frozen")
                || nodes.insert(&u.org_unit_id, u).is_some()
            {
                return Err(Invalid);
            }
            self.path(&u.org_unit_id)?;
        }
        let mut bindings = BTreeSet::new();
        for b in &self.role_bindings {
            if !nodes.contains_key(&b.org_unit_id)
                || b.person_subject.trim().is_empty()
                || b.person_subject.trim() != b.person_subject
                || !bindings.insert((&b.org_unit_id, &b.person_subject, b.org_role))
            {
                return Err(Invalid);
            }
        }
        let mut caps = BTreeMap::new();
        for e in &self.budget_envelopes {
            if !nodes.contains_key(&e.org_unit_id)
                || !period(&e.period_id)
                || e.unit != "operations"
                || e.hard_cap > MAX_SAFE_INT
                || caps
                    .insert((&e.org_unit_id, &e.period_id), e.hard_cap)
                    .is_some()
            {
                return Err(Invalid);
            }
        }
        let mut sums = BTreeMap::new();
        for ((id, month), cap) in &caps {
            if let Some(parent) = &nodes[id].parent_unit_id {
                let key = (parent, *month);
                let sum = sums.entry(key).or_insert(0u64);
                *sum = sum.checked_add(*cap).ok_or(Invalid)?;
                if *sum > *caps.get(&key).ok_or(ReasonCode::OrgBudgetEnvelopeMissing)? {
                    return Err(ReasonCode::OrgBudgetExceeded);
                }
            }
        }
        let mut rules = BTreeSet::new();
        for r in &self.threshold_rules {
            if !identifier(&r.threshold_id, "tr_")
                || !rules.insert(&r.threshold_id)
                || !nodes.contains_key(&r.org_unit_id)
                || !matches!(r.action_class.as_str(), "*" | "merge" | "mcp.*")
                || r.unit != "operations"
                || r.min_amount == 0
                || (r.action_class == "merge" && r.min_amount != 1)
                || !(1..=5).contains(&r.required_approvals)
                || r.required_roles.is_empty()
            {
                return Err(Invalid);
            }
        }
        Ok(())
    }
}
impl OrgTrustRoot {
    /// Decodes a strong Ed25519 public key.
    pub fn key(&self) -> Result<VerifyingKey, ReasonCode> {
        let bytes = hex::decode(&self.public_key_hex).map_err(|_| Invalid)?;
        let key = VerifyingKey::from_bytes(&bytes.try_into().map_err(|_| Invalid)?)
            .map_err(|_| Invalid)?;
        if key.is_weak() || self.purpose != "org_policy" || self.key_id.is_empty() {
            return Err(Invalid);
        }
        Ok(key)
    }
}
impl OrgConfig {
    /// Verifies the exact signed payload against this organization's pinned key.
    pub fn verify(
        &self,
        raw: &[u8],
        sig: &OrgSignature,
    ) -> Result<(OrgPolicyBundle, Digest), ReasonCode> {
        let (p, d) = OrgPolicyBundle::parse(raw)?;
        if p.org_id != self.org_id {
            return Err(ReasonCode::OrgPolicyOrgMismatch);
        }
        let key = self
            .trust_roots
            .iter()
            .find(|k| k.key_id == sig.key_id)
            .ok_or(ReasonCode::OrgIssuerUnauthorized)?
            .key()?;
        let s = Signature::from_slice(&hex::decode(&sig.signature_hex).map_err(|_| Invalid)?)
            .map_err(|_| Invalid)?;
        key.verify_strict(format!("{DOMAIN}\n{d}").as_bytes(), &s)
            .map_err(|_| ReasonCode::OrgIssuerUnauthorized)?;
        Ok((p, d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn id(i: usize) -> String {
        format!("ou_{i:032x}")
    }
    fn node(i: usize, parent: Option<usize>) -> Value {
        json!({"org_unit_id":id(i),"parent_unit_id":parent.map(id),"status":"active"})
    }
    fn cap(i: usize, n: u64) -> Value {
        json!({"org_unit_id":id(i),"period_id":"2026-12","hard_cap":n,"unit":"operations"})
    }
    fn payload() -> Value {
        json!({"schema_version":"1.0","org_id":"org_00000000000000000000000000000001","policy_revision":1,"effective_at_unix":1,"expires_at_unix":2,
 "org_units":[node(0,None),node(1,Some(0)),node(2,Some(0))],"role_bindings":[],
 "budget_envelopes":[cap(0,5),cap(1,2),cap(2,3)],
 "threshold_rules":[{"threshold_id":"tr_00000000000000000000000000000001","org_unit_id":id(0),"action_class":"merge","unit":"operations","min_amount":1,"required_roles":["risk_officer"],"required_approvals":1,"allow_ancestor_approval":true}]})
    }
    fn parse(p: &Value) -> Result<Digest, ReasonCode> {
        OrgPolicyBundle::parse(p.to_string().as_bytes()).map(|x| x.1)
    }
    #[test]
    fn strict_payload_and_canonical_digest() {
        let p = payload();
        let d = parse(&p).unwrap();
        let mut raw = serde_json::to_vec_pretty(&p).unwrap();
        raw.resize(MAX_BYTES, b' ');
        assert_eq!(OrgPolicyBundle::parse(&raw).unwrap().1, d);
        raw.push(b' ');
        assert!(OrgPolicyBundle::parse(&raw).is_err());
        for extra in [
            r#""domain":"invalid""#,
            r#""bundle_sha256":"invalid""#,
            r#""policy_revision":1"#,
        ] {
            let raw = format!("{{{extra},{}", &p.to_string()[1..]);
            assert!(OrgPolicyBundle::parse(raw.as_bytes()).is_err())
        }
        for revision in [json!(0), json!(1.0), json!(MAX_SAFE_INT + 1)] {
            let mut v = p.clone();
            v["policy_revision"] = revision;
            assert!(parse(&v).is_err())
        }
        let mut v = p;
        v["policy_revision"] = json!(MAX_SAFE_INT);
        assert!(parse(&v).is_ok());
        for _ in 0..17 {
            v = json!([v])
        }
        assert!(parse(&v).is_err());
    }
    #[test]
    fn only_one_acyclic_tree_with_eight_edges() {
        let mut p = payload();
        p["budget_envelopes"] = json!([]);
        for parent in [None, Some(1), Some(99)] {
            p["org_units"][1] = node(1, parent);
            assert!(parse(&p).is_err())
        }
        p["org_units"] = json!([node(0, None), node(1, Some(2)), node(2, Some(1))]);
        assert!(parse(&p).is_err());
        p["org_units"] = json!((0usize..9)
            .map(|i| node(i, i.checked_sub(1)))
            .collect::<Vec<_>>());
        assert!(parse(&p).is_ok());
        p["org_units"]
            .as_array_mut()
            .unwrap()
            .push(node(9, Some(8)));
        assert!(parse(&p).is_err());
    }
    #[test]
    fn direct_children_conserve_each_month() {
        let mut p = payload();
        assert!(parse(&p).is_ok());
        p["budget_envelopes"][0] = cap(0, 4);
        assert_eq!(parse(&p), Err(ReasonCode::OrgBudgetExceeded));
        p["budget_envelopes"] = json!([cap(0, MAX_SAFE_INT), cap(1, MAX_SAFE_INT), cap(2, 1)]);
        assert_eq!(parse(&p), Err(ReasonCode::OrgBudgetExceeded));
        p["budget_envelopes"][0] = cap(0, MAX_SAFE_INT + 1);
        assert!(parse(&p).is_err());
        p["org_units"][2] = node(2, Some(1));
        p["budget_envelopes"] = json!([cap(1, 4), cap(2, 3)]);
        assert_eq!(parse(&p), Err(ReasonCode::OrgBudgetEnvelopeMissing));
        for month in ["2026-00", "2026-13", "2026-1", "202x-12"] {
            assert!(!period(month))
        }
    }
    #[test]
    fn thresholds_are_reachable_and_bounded() {
        for (field, bad) in [
            ("min_amount", json!(2)),
            ("min_amount", json!(0)),
            ("required_approvals", json!(6)),
            ("required_approvals", json!(0)),
            ("required_roles", json!([])),
            ("action_class", json!("other")),
            ("unit", json!("tokens")),
        ] {
            let mut p = payload();
            p["threshold_rules"][0][field] = bad;
            assert!(parse(&p).is_err(), "{field}");
        }
        let mut p = payload();
        p["threshold_rules"][0]["action_class"] = json!("mcp.*");
        p["threshold_rules"][0]["min_amount"] = json!(2);
        assert!(parse(&p).is_ok());
        let duplicate = p["threshold_rules"][0].clone();
        p["threshold_rules"].as_array_mut().unwrap().push(duplicate);
        assert!(parse(&p).is_err());
    }
}
