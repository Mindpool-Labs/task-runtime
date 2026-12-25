use super::*;
use std::collections::BTreeMap;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CounterpartyDisclosure {
    schema_version: String,
    profile: String,
    pub org_id: Id,
    disclosure_id: Id,
    task_id: Id,
    exported_at: String,
    software_version: String,
    pub source_manifest_digest: Digest,
    pub source_chain_head: Option<Head>,
    grant_lineage: Vec<Grant>,
    outcomes: Vec<Outcome>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Head {
    seq: u64,
    hash: Digest,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    grant_id: Id,
    parent_grant_id: Option<Id>,
    root_grant_id: Id,
    depth: u8,
    not_before: String,
    expires_at: String,
    policy_digest: Digest,
    org_unit_id: Option<Id>,
    budget_limits: BTreeMap<String, u64>,
    actions: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    policy_revision: u64,
    bundle_sha256: Digest,
    org_unit_id: Id,
    org_budget_ceiling: u64,
    satisfied_threshold_ids: Vec<Id>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    action_id: Id,
    grant_id: Id,
    method: String,
    runtime_outcome: String,
    approver_count: u64,
    approver_refs: Vec<Digest>,
    policy_check_stage: String,
    org_policy: Option<Policy>,
    receipt_digest: Digest,
}

fn timestamp(text: &str) -> Check<OffsetDateTime> {
    let b = text.as_bytes();
    if !(matches!(b.len(), 24 | 29)
        && b[10] == b'T'
        && b[19] == b'.'
        && b[20..23].iter().all(u8::is_ascii_digit)
        && matches!(b[23], b'Z' | b'+' | b'-')
        && b[17] < b'6')
    {
        return Err(INVALID);
    }
    OffsetDateTime::parse(text, &Rfc3339).map_err(|_| INVALID)
}
fn version(s: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_digit() || b.is_ascii_lowercase();
    let labels: Vec<_> = s.strip_suffix('.').unwrap_or(s).split('.').collect();
    let domain = labels.len() > 1
        && labels
            .last()
            .is_some_and(|x| x.len() >= 2 && x.bytes().all(|b| b.is_ascii_lowercase()))
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| alnum(b) || b == b'-'));
    !domain
        && s.len() <= 64
        && s.bytes().next().is_some_and(alnum)
        && s.bytes().all(|b| alnum(b) || b"._+-".contains(&b))
}

pub(super) fn decode(value: &Value) -> Check<CounterpartyDisclosure> {
    let d: CounterpartyDisclosure = serde_json::from_value(value.clone()).map_err(|_| INVALID)?;
    // A missing nullable member must not be treated as an explicit null.
    if serde_json::to_value(&d).map_err(|_| INVALID)? != *value
        || d.schema_version != "1.0"
        || d.profile != PROFILE
        || d.org_id.prefix() != "org"
        || d.disclosure_id.prefix() != "dsc"
        || d.task_id.prefix() != "task"
        || !version(&d.software_version)
        || d.source_chain_head.as_ref().is_some_and(|h| h.seq == 0)
        || d.outcomes.is_empty()
        || d.grant_lineage.is_empty()
    {
        return Err(INVALID);
    }
    timestamp(&d.exported_at)?;
    if d.grant_lineage.len() > 9 {
        return Err(LIMIT);
    }
    for g in &d.grant_lineage {
        if g.depth > 8 {
            return Err(LIMIT);
        }
        if g.grant_id.prefix() != "grt"
            || g.root_grant_id.prefix() != "grt"
            || g.parent_grant_id
                .as_ref()
                .is_some_and(|id| id.prefix() != "grt")
            || g.org_unit_id.as_ref().is_some_and(|id| id.prefix() != "ou")
            || !g.actions.iter().all(|a| method(a))
            || !g.budget_limits.keys().all(|s| {
                matches!(
                    s.as_str(),
                    "operations" | "tokens" | "usd_cents" | "budget_units"
                )
            })
            || timestamp(&g.not_before)? >= timestamp(&g.expires_at)?
        {
            return Err(INVALID);
        }
    }
    for o in &d.outcomes {
        if o.action_id.prefix() != "act"
            || o.grant_id.prefix() != "grt"
            || !method(&o.method)
            || !matches!(
                o.runtime_outcome.as_str(),
                "succeeded" | "failed" | "denied" | "reconcile_needed" | "cancelled"
            )
            || !matches!(
                o.policy_check_stage.as_str(),
                "commit_marker" | "intent_recorded"
            )
        {
            return Err(INVALID);
        }
        if let Some(p) = &o.org_policy {
            if p.policy_revision == 0
                || p.org_unit_id.prefix() != "ou"
                || p.satisfied_threshold_ids.iter().any(|i| i.prefix() != "tr")
            {
                return Err("org_policy_inconsistent");
            }
        }
    }
    Ok(d)
}

const WIDENED: &str = "attenuation_widened";
const POLICY: &str = "org_policy_inconsistent";
impl Grant {
    fn attenuation(
        &self,
        grants: &BTreeMap<&Id, &Grant>,
        diagnostics: &mut BTreeSet<&'static str>,
    ) -> Check<&'static str> {
        let mut child = self;
        let mut status = if self.depth == 0 {
            "not_applicable"
        } else {
            "disclosed_fields_consistent"
        };
        while child.depth > 0 {
            let Some(parent) = child.parent_grant_id.as_ref().and_then(|id| grants.get(id)) else {
                diagnostics.insert("ancestor_missing");
                return Ok("unverified");
            };
            if parent.depth + 1 != child.depth
                || parent.root_grant_id != child.root_grant_id
                || parent.org_unit_id != child.org_unit_id
                || timestamp(&child.not_before)? < timestamp(&parent.not_before)?
                || timestamp(&child.expires_at)? > timestamp(&parent.expires_at)?
                || child.actions.iter().any(|a| !parent.actions.contains(a))
                || parent
                    .budget_limits
                    .keys()
                    .any(|k| !child.budget_limits.contains_key(k))
                || child
                    .budget_limits
                    .iter()
                    .any(|(k, v)| parent.budget_limits.get(k).is_none_or(|max| v > max))
            {
                return Err(WIDENED);
            }
            if child.policy_digest != parent.policy_digest {
                diagnostics.insert("policy_digest_mismatch");
                status = "unverified"
            }
            child = parent;
        }
        if child.root_grant_id != child.grant_id || child.parent_grant_id.is_some() {
            return Err(WIDENED);
        }
        Ok(status)
    }
}
impl CounterpartyDisclosure {
    pub(super) fn assess(&self) -> Check<(Vec<Value>, BTreeSet<&'static str>)> {
        let grants: BTreeMap<_, _> = self
            .grant_lineage
            .iter()
            .map(|g| (&g.grant_id, g))
            .collect();
        if grants.len() != self.grant_lineage.len() {
            return Err(WIDENED);
        }
        let mut diagnostics = BTreeSet::new();
        let mut revisions = BTreeMap::new();
        let mut outcomes = vec![];
        for o in &self.outcomes {
            let refs: BTreeSet<_> = o.approver_refs.iter().collect();
            if refs.len() != o.approver_refs.len() || refs.len() as u64 != o.approver_count {
                return Err("approver_count_mismatch");
            }
            let g = grants.get(&o.grant_id).ok_or(WIDENED)?;
            if !g.actions.contains(&o.method) {
                return Err(WIDENED);
            }
            if let Some(p) = &o.org_policy {
                if Some(&p.org_unit_id) != g.org_unit_id.as_ref()
                    || (!p.satisfied_threshold_ids.is_empty() && refs.is_empty())
                    || p.satisfied_threshold_ids
                        .iter()
                        .collect::<BTreeSet<_>>()
                        .len()
                        != p.satisfied_threshold_ids.len()
                    || revisions
                        .insert(p.policy_revision, &p.bundle_sha256)
                        .is_some_and(|prior| prior != &p.bundle_sha256)
                {
                    return Err(POLICY);
                }
            } else if g.org_unit_id.is_some() {
                return Err(POLICY);
            }
            let status = g.attenuation(&grants, &mut diagnostics)?;
            outcomes.push(json!({
                "action_id": o.action_id,
                "grant_id": o.grant_id,
                "method": o.method,
                "runtime_outcome": o.runtime_outcome,
                "approver_count": o.approver_count,
                "policy_check_stage": o.policy_check_stage,
                "attenuation_status": status,
                "org_policy_revision": o.org_policy.as_ref().map(|p|p.policy_revision),
                "org_budget_ceiling": o.org_policy.as_ref().map(|p|p.org_budget_ceiling),
            }));
        }
        Ok((outcomes, diagnostics))
    }
}
