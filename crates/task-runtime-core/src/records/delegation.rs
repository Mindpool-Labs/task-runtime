//! Bounded grants and offline verification.
use super::grant::{AuthorityGrant, BudgetValues};
use super::policy::{ApprovalClass, BudgetMode, PolicyRecord};
use crate::{digest::Digest, ids::Id, instant::Instant, reason::ReasonCode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashSet;
use ReasonCode::InputAmbiguous as Invalid;

/// Maximum number of delegation hops.
pub const MAX_DELEGATION_DEPTH: u8 = 4;
/// Lifetime fan-out per grant.
pub const MAX_DIRECT_CHILDREN: u8 = 16;
/// Lifetime size including the root.
pub const MAX_TREE_GRANTS: u16 = 256;
/// Maximum child lifetime from issuance.
pub const MAX_CHILD_TTL_SECONDS: u64 = 900;

/// Limits for further delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delegation {
    /// No descendants.
    None,
    /// Finite subtree.
    Bounded {
        /// Remaining hops.
        max_remaining_depth: u8,
        /// Lifetime direct children.
        max_direct_children: u8,
        /// Inherited tree limit.
        max_tree_grants: u16,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Limits {
    Bounded {
        max_remaining_depth: u8,
        max_direct_children: u8,
        max_tree_grants: u16,
    },
}
impl Delegation {
    fn valid(self) -> bool {
        match self {
            Self::None => true,
            Self::Bounded {
                max_remaining_depth,
                max_direct_children,
                max_tree_grants,
            } => {
                (1..=MAX_DELEGATION_DEPTH).contains(&max_remaining_depth)
                    && (1..=MAX_DIRECT_CHILDREN).contains(&max_direct_children)
                    && (1..=MAX_TREE_GRANTS).contains(&max_tree_grants)
            }
        }
    }
}
impl Serialize for Delegation {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !self.valid() {
            return Err(serde::ser::Error::custom(Invalid));
        }
        match *self {
            Self::None => s.serialize_str("none"),
            Self::Bounded {
                max_remaining_depth,
                max_direct_children,
                max_tree_grants,
            } => Limits::Bounded {
                max_remaining_depth,
                max_direct_children,
                max_tree_grants,
            }
            .serialize(s),
        }
    }
}
impl<'de> Deserialize<'de> for Delegation {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Text(String),
            Object(Limits),
        }
        match Wire::deserialize(d)? {
            Wire::Text(v) if v == "none" => Ok(Self::None),
            Wire::Object(Limits::Bounded {
                max_remaining_depth,
                max_direct_children,
                max_tree_grants,
            }) => {
                let v = Self::Bounded {
                    max_remaining_depth,
                    max_direct_children,
                    max_tree_grants,
                };
                if v.valid() {
                    return Ok(v);
                }
                Err(serde::de::Error::custom(Invalid))
            }
            _ => Err(serde::de::Error::custom(Invalid)),
        }
    }
}
/// The immutable ancestry of a child.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationLineage {
    /// First grant.
    pub root_grant_id: Id,
    /// Issuing grant.
    pub parent_grant_id: Id,
    /// Hop count.
    pub depth: u8,
    /// Root through child, inclusive.
    pub lineage_path: Vec<Id>,
    /// Digest commitment to all grants in order.
    pub grant_chain_sha256: Digest,
}
pub(super) fn present_lineage<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<DelegationLineage>, D::Error> {
    DelegationLineage::deserialize(d).map(Some)
}
/// Closed set of ordered requirements.
#[derive(Clone, Copy, Debug, PartialOrd, Ord, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegatedApproval {
    /// No additional approval.
    None,
    /// Operator approval.
    OperatorConfirm,
    /// Hardware proof.
    HardwareKeyStepUp,
    /// Two hardware proofs.
    DualPartyHardware,
}
impl AuthorityGrant {
    /// Whether exact caps apply.
    pub fn bounded_tree(&self) -> bool {
        self.lineage.is_some() || self.delegation != Delegation::None
    }
    /// Path including this grant.
    pub fn effective_lineage_path(&self) -> Vec<Id> {
        self.lineage
            .as_ref()
            .map_or_else(|| vec![self.grant_id.clone()], |l| l.lineage_path.clone())
    }
    /// Root identity, including for a root.
    pub fn root_id(&self) -> &Id {
        self.lineage
            .as_ref()
            .map_or(&self.grant_id, |l| &l.root_grant_id)
    }
    /// Parse only supported requirements.
    pub fn delegated_approval(&self) -> Result<DelegatedApproval, ReasonCode> {
        serde_json::from_value(self.required_approval_class.clone().into()).map_err(|_| Invalid)
    }
    pub(super) fn validate_shape(&self) -> Result<(), ReasonCode> {
        if self.schema_version.minor != 0
            || self.schema_version.major != if self.bounded_tree() { 2 } else { 1 }
            || !self.delegation.valid()
        {
            return Err(Invalid);
        }
        if self.bounded_tree() {
            self.delegated_approval()?;
        }
        if let Some(l) = &self.lineage {
            let p = &l.lineage_path;
            if self.expires_at > self.not_before.plus_seconds(MAX_CHILD_TTL_SECONDS)
                || !(1..=MAX_DELEGATION_DEPTH).contains(&l.depth)
                || p.len() != usize::from(l.depth) + 1
                || p[0] != l.root_grant_id
                || p[p.len() - 2] != l.parent_grant_id
                || p.last() != Some(&self.grant_id)
                || p.iter().collect::<HashSet<_>>().len() != p.len()
                || matches!(self.delegation, Delegation::Bounded { max_remaining_depth, .. }
                    if l.depth + max_remaining_depth > MAX_DELEGATION_DEPTH)
            {
                return Err(Invalid);
            }
        }
        Ok(())
    }
    /// Recompute and compare the canonical digest.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        if self.digest()? != self.grant_digest {
            return Err(Invalid);
        }
        Ok(())
    }
    /// Chain uses the suite-prefixed digest wire bytes.
    pub fn chain_digest(&self, parent: Option<&Digest>) -> Result<Digest, ReasonCode> {
        self.validate()?;
        let bytes = match (parent, &self.lineage) {
            (None, None) => format!("oags.delegation.root.v1|{}", self.grant_digest),
            (Some(p), Some(_)) => format!("oags.delegation.chain.v1|{p}{}", self.grant_digest),
            _ => return Err(Invalid),
        };
        Ok(Digest::sha256(bytes.as_bytes()))
    }
    /// Check every allowed action and target. Policy rules are independent of context.
    pub fn check_delegation_policy(&self, p: &PolicyRecord) -> Result<(), ReasonCode> {
        if !p.allow_bounded_delegation
            || p.policy_id != self.policy_id
            || p.policy_version != self.policy_version
            || p.digest()? != self.policy_digest
            || p.policy_digest != self.policy_digest
            || self.context_limits.is_empty()
            || self.actions.is_empty()
            || self.targets.is_empty()
        {
            return Err(ReasonCode::PolicyChanged);
        }
        for a in &self.actions {
            let (adapter, method) = if (self.audience == crate::mcp::ADAPTER
                && a.starts_with("mcp."))
                || (self.audience == crate::motion::EDGE_MOTION_ADAPTER
                    && a == "motion_envelope.patrol_velocity_envelope")
                || (self.audience == crate::motion::EDGE_OBSERVE_ADAPTER
                    && a == "edge_observe.record_observation")
            {
                (self.audience.as_str(), a.as_str())
            } else {
                a.split_once('.').unwrap_or((&self.audience, a))
            };
            if adapter != self.audience {
                return Err(Invalid);
            }
            for t in &self.targets {
                let c = p
                    .classify(adapter, method, t)
                    .ok_or(ReasonCode::GrantMissing)?;
                if c.rule().budget_mode != BudgetMode::HardCap
                    || (self.delegated_approval()? != DelegatedApproval::None
                        && c.rule().approval != ApprovalClass::Required)
                {
                    return Err(ReasonCode::UsageBoundUnenforceable);
                }
            }
        }
        Ok(())
    }
    /// Check the complete edge against its parent at the issuance instant.
    pub fn check_child(&self, c: &Self, p: &PolicyRecord, now: Instant) -> Result<(), ReasonCode> {
        self.validate()?;
        c.validate()?;
        self.check_delegation_policy(p)?;
        c.check_delegation_policy(p)?;
        let Delegation::Bounded {
            max_remaining_depth: d,
            max_direct_children: n,
            max_tree_grants: m,
        } = self.delegation
        else {
            return Err(Invalid);
        };
        if let Delegation::Bounded {
            max_remaining_depth,
            max_direct_children,
            max_tree_grants,
        } = c.delegation
        {
            if max_remaining_depth >= d || max_direct_children > n || max_tree_grants != m {
                return Err(Invalid);
            }
        }
        let mut path = self.effective_lineage_path();
        path.push(c.grant_id.clone());
        let subset = |a: &[String], b: &[String]| a.iter().all(|x| b.contains(x));
        if c.effective_lineage_path() != path
            || self.org_id != c.org_id
            || self.task_id != c.task_id
            || self.audience != c.audience
            || self.acceptance_ref != c.acceptance_ref
            || self.revocation_version != c.revocation_version
            || self.revocation_source != c.revocation_source
            || self.org_unit_id != c.org_unit_id
            || self.subject != c.issuer_subject
            || self.subject == c.subject
            || now < self.not_before
            || now >= self.expires_at
            || c.not_before < now
            || c.not_before >= c.expires_at
            || c.expires_at > self.expires_at
            || c.expires_at > now.plus_seconds(MAX_CHILD_TTL_SECONDS)
            || !subset(&c.actions, &self.actions)
            || !subset(&c.targets, &self.targets)
            || !subset(&c.context_limits, &self.context_limits)
            || c.delegated_approval()? < self.delegated_approval()?
            || !fits(&c.budget_limits, &self.budget_limits)
        {
            return Err(Invalid);
        }
        let parent = match &self.lineage {
            None => self.chain_digest(None)?,
            Some(l) => l.grant_chain_sha256.clone(),
        };
        if c.chain_digest(Some(&parent))? != c.lineage.as_ref().ok_or(Invalid)?.grant_chain_sha256 {
            return Err(Invalid);
        }
        Ok(())
    }
}
fn fits(c: &BudgetValues, p: &BudgetValues) -> bool {
    c.entries().iter().all(|v| {
        p.entries()
            .iter()
            .any(|u| u.unit == v.unit && u.amount >= v.amount)
    })
}
/// Verify a complete root-to-leaf commitment.
pub fn verify_grant_chain(grants: &[AuthorityGrant]) -> Result<Digest, ReasonCode> {
    let root = grants.first().ok_or(Invalid)?;
    let mut digest = root.chain_digest(None)?;
    for pair in grants.windows(2) {
        let c = &pair[1];
        let mut expected = pair[0].effective_lineage_path();
        expected.push(c.grant_id.clone());
        digest = c.chain_digest(Some(&digest))?;
        if expected != c.effective_lineage_path()
            || digest != c.lineage.as_ref().ok_or(Invalid)?.grant_chain_sha256
        {
            return Err(Invalid);
        }
    }
    Ok(digest)
}
/// Authority commitment captured on a child action receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedReceipt {
    /// First grant.
    pub root_grant_id: Id,
    /// Issuer grant.
    pub parent_grant_id: Id,
    /// Acting grant.
    pub grant_id: Id,
    /// Number of edges.
    pub depth: u8,
    /// Commitment to all ancestors.
    pub grant_chain_sha256: Digest,
    /// Last local revocation observed for this organization.
    pub lineage_revocation_seq: i64,
}
/// Offline conclusions keep policy evidence separate from subsequent revocations.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineStatus {
    /// An ancestor, issuance instant or policy was absent.
    AttenuationUnverified,
    /// All hops verified but live status needs a trusted log.
    UnknownOffline,
    /// A trusted log contains a revoked ancestor.
    Revoked,
    /// All hops and an authenticated log verified.
    Verified,
}
/// Verify the supplied path and canonical policy. The caller authenticates the
/// complete organization log before passing its revoked identifiers here.
pub fn verify_delegated_receipt(
    receipt: &DelegatedReceipt,
    grants: &[AuthorityGrant],
    policy: Option<&PolicyRecord>,
    issued: &[Instant],
    authenticated_log: Option<&HashSet<Id>>,
) -> Result<OfflineStatus, ReasonCode> {
    let Some(p) = policy else {
        return Ok(OfflineStatus::AttenuationUnverified);
    };
    if grants.len() != usize::from(receipt.depth) + 1 || issued.len() != usize::from(receipt.depth)
    {
        return Ok(OfflineStatus::AttenuationUnverified);
    }
    let leaf = grants.last().ok_or(Invalid)?;
    let l = leaf.lineage.as_ref().ok_or(Invalid)?;
    if leaf.grant_id != receipt.grant_id
        || l.parent_grant_id != receipt.parent_grant_id
        || l.root_grant_id != receipt.root_grant_id
        || verify_grant_chain(grants)? != receipt.grant_chain_sha256
    {
        return Err(Invalid);
    }
    for (edge, now) in grants.windows(2).zip(issued) {
        edge[0].check_child(&edge[1], p, *now)?;
    }
    Ok(match authenticated_log {
        None => OfflineStatus::UnknownOffline,
        Some(log) if l.lineage_path.iter().any(|id| log.contains(id)) => OfflineStatus::Revoked,
        Some(_) => OfflineStatus::Verified,
    })
}
