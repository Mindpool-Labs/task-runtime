//! Offline replay of host authority and call evidence.
use super::{
    bundle::{Loaded, Parsed},
    chain::Row,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use task_runtime_core::interrupt::{BridgeInterruptV1, DirectiveCode, Interrupt};
use task_runtime_core::records::{
    action_intent::{ActionIntent, ActionState},
    placement_ref::PlacementDecisionRef,
};
use task_runtime_runtime::governance::{ReviewAuthorization, RunPolicy, SubGrantV1, Units};
use task_runtime_store::{KeyPart, ObjectKind};

#[derive(Default)]
struct History {
    parent: Value,
    generation: u64,
    sequence: u64,
    prefix: u64,
    closed: bool,
    events: BTreeSet<String>,
    approvals: BTreeMap<String, Value>,
    children: BTreeMap<String, SubGrantV1>,
    live: BTreeSet<String>,
    policy: Option<RunPolicy>,
    calls: BTreeMap<String, Claim>,
    seen: BTreeSet<String>,
    root: Units,
    compact: Units,
    shares: BTreeMap<String, Units>,
    terminal: BTreeSet<String>,
    started: BTreeSet<String>,
}
struct Claim {
    bound: Units,
    child: Option<String>,
    compact: bool,
}
fn subtract(total: Units, part: Units) -> Option<Units> {
    Some(Units {
        operations: total.operations.checked_sub(part.operations)?,
        tokens: total.tokens.checked_sub(part.tokens)?,
    })
}
fn add(total: Units, part: Units) -> Option<Units> {
    Some(Units {
        operations: total.operations.checked_add(part.operations)?,
        tokens: total.tokens.checked_add(part.tokens)?,
    })
}
fn destination(policy: &RunPolicy, event: &Value) -> Option<()> {
    let name = text(event, "endpoint")?;
    let supply = policy.admitted_profile_models.get(name)?;
    if !policy.allowed_model_supplies.contains(name)
        || policy.denials.contains(name)
        || !policy.labels.is_subset(&supply.clearance)
        || supply.model != text(event, "model")?
    {
        return None;
    }
    match text(event, "class")? {
        "primary" => Some(()),
        "critic" if supply.capable && policy.critic_role_supplies.contains(name) => Some(()),
        "compaction"
            if supply.local_owned
                && policy.compaction.as_ref()?.allowed_supplies.contains(name) =>
        {
            Some(())
        }
        _ => None,
    }
}
impl History {
    fn refund(&mut self, id: &str) -> Option<()> {
        if self.terminal.contains(id)
            && !self.calls.values().any(|v| v.child.as_deref() == Some(id))
        {
            self.root = add(self.root, self.shares.remove(id)?)?;
        }
        Some(())
    }
    fn claim(&mut self, key: &str, c: Claim) -> Option<()> {
        if !self.seen.insert(key.into()) || c.bound.operations != 1 {
            return None;
        }
        if let Some(id) = &c.child {
            let free = self.shares.get_mut(id)?;
            *free = subtract(*free, c.bound)?;
        } else {
            self.root = subtract(self.root, c.bound)?;
        }
        if c.compact {
            if self.calls.values().any(|other| other.compact) {
                return None;
            }
            self.compact = subtract(self.compact, c.bound)?;
        }
        self.calls.insert(key.into(), c);
        Some(())
    }
    fn settle(&mut self, key: &str, cost: Units) -> Option<()> {
        let c = self.calls.remove(key)?;
        let unused = subtract(c.bound, cost)?;
        if let Some(id) = c.child {
            let free = self.shares.get_mut(&id)?;
            *free = add(*free, unused)?;
            self.refund(&id)?;
        } else {
            self.root = add(self.root, unused)?
        }
        if c.compact {
            self.compact = add(self.compact, unused)?
        }
        Some(())
    }
}
fn text<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}
impl History {
    fn apply(&mut self, row: &Row, task: &str, epoch: u64, d: &Value) -> Option<()> {
        let e = &d["event"];
        let generation = d["generation"].as_u64()?;
        let kind = row.entry.kind.strip_prefix("governance.")?;
        if kind == "parent" {
            if !self.parent.is_null() {
                return None;
            }
            let p: RunPolicy = serde_json::from_value(d["policy"].clone()).ok()?;
            if p.policy_generation != generation
                || p.authorized != serde_json::from_value::<Units>(d["authorized"].clone()).ok()?
            {
                return None;
            }
            self.root = p.authorized;
            if let Some(grant) = &p.compaction {
                let ppm = grant
                    .max_compaction_budget_ppm
                    .unwrap_or(150000)
                    .min(1000000);
                let limit = |n: u64| ((n as u128 * ppm as u128) / 1000000) as u64;
                self.compact = Units {
                    operations: limit(self.root.operations),
                    tokens: limit(self.root.tokens),
                };
            }
            self.policy = Some(p);
            self.parent = d.clone();
            self.generation = generation;
            return Some(());
        }
        if matches!(kind, "model" | "effect") && e["not_sent"] == true {
            return (!self.parent.is_null()
                && self.generation == generation
                && e.get("reserved").is_none()
                && self.seen.insert(text(e, "call_id")?.into()))
            .then_some(());
        }
        if self.parent.is_null()
            || self.closed
                && matches!(
                    kind,
                    "model" | "launch" | "started" | "effect" | "authorize"
                )
        {
            return None;
        }
        match kind {
            "interrupt" if e["coalesced"] == true => {}
            "interrupt" => {
                self.sequence = self.sequence.checked_add(1)?;
                if e["interrupt_seq"] != self.sequence
                    || e["run_epoch"] != epoch
                    || !self.events.insert(text(e, "event_id")?.into())
                {
                    return None;
                }
                let event: BridgeInterruptV1 =
                    serde_json::from_value(e["interrupt"].clone()).ok()?;
                match event.event() {
                    Interrupt::PolicyRevoked { .. } | Interrupt::LeaseExpiring { .. } => {
                        self.closed = true
                    }
                    Interrupt::ApproverDirective { payload, .. }
                        if payload.directive_code == DirectiveCode::ScopeNarrowed =>
                    {
                        self.generation = self.generation.checked_add(1)?;
                        if self.generation != payload.applied_policy_generation {
                            return None;
                        }
                        self.closed = true
                    }
                    _ => {}
                }
            }
            "receipt" => {
                if e["ack"]
                    .as_u64()
                    .is_some_and(|n| n == 0 || n > self.sequence)
                {
                    return None;
                }
            }
            "authorize" => {
                let a: ReviewAuthorization =
                    serde_json::from_value(e["authorization"].clone()).ok()?;
                let p = self.policy.as_ref()?;
                if !p.allow_critic_delegation
                    || p.budget_mode != task_runtime_core::records::policy::BudgetMode::HardCap
                    || p.workflow_step != a.workflow_step
                    || a.parent_run_epoch != epoch
                    || a.parent_task_id.as_str() != task
                    || a.parent_policy_generation != generation
                    || self
                        .approvals
                        .insert(
                            text(e, "authorization_id")?.into(),
                            e["authorization"].clone(),
                        )
                        .is_some()
                {
                    return None;
                }
            }
            "launch" if e.get("replay").is_some() => {
                self.live.get(text(e, "replay")?)?;
            }
            "launch" => {
                let c: SubGrantV1 = serde_json::from_value(e["grant"].clone()).ok()?;
                let p = self.policy.as_ref()?;
                if self.children.len() >= p.max_lifetime_subgrants_per_parent.unwrap_or(8)
                    || self.children.len() - self.terminal.len() >= 2
                    || c.labels != p.labels
                    || c.obligations != p.obligations
                    || c.denials != p.denials
                    || c.allowed_model_supplies
                        != p.allowed_model_supplies
                            .intersection(&p.critic_role_supplies)
                            .cloned()
                            .collect()
                {
                    return None;
                }
                self.root = subtract(self.root, c.authorization.budget_cap)?;
                self.shares
                    .insert(c.child_id.to_string(), c.authorization.budget_cap);
                if self.approvals.remove(text(e, "authorization_id")?)?
                    != e["grant"]["authorization"]
                    || e["role"] != "critic"
                    || e["drive"] != "ro"
                    || c.delegation_depth != 1
                    || e["grant"]["profile_digest"] != self.parent["profile_digest"]
                    || e["grant"]["admission_id"] != self.parent["admission_id"]
                    || c.authorization.lease_expires_at_ms <= row.entry.at.unix_ms()
                    || self.children.insert(c.child_id.to_string(), c).is_some()
                {
                    return None;
                }
            }
            "started" => {
                let id = text(e, "child_id")?;
                self.children.get(id)?;
                if !self.started.insert(id.into())
                    || self.terminal.contains(id)
                    || !self.live.insert(id.into())
                    || self.live.len() > 2
                {
                    return None;
                }
            }
            "stop" | "terminal" => {
                let id = text(e, "child_id")?;
                self.children.get(id)?;
                self.live.remove(id);
                if kind == "terminal" {
                    if !self.terminal.insert(id.into()) {
                        return None;
                    }
                    self.refund(id)?;
                }
            }
            "recovery" => self.closed = true,
            "effect" | "model" => {
                let mut bound = Units {
                    operations: 1,
                    tokens: 0,
                };
                let mut child_id = None;
                if kind == "model" {
                    destination(self.policy.as_ref()?, e)?;
                    bound = serde_json::from_value(e["reserved"].clone()).ok()?;
                    let prefix = e["prefix_epoch"].as_u64()?;
                    match text(e, "class")? {
                        "primary"
                            if prefix == self.prefix
                                || self.prefix.checked_add(1) == Some(prefix) =>
                        {
                            self.prefix = prefix
                        }
                        "compaction" if prefix == self.prefix => {}
                        "critic" if prefix == self.prefix => {
                            let id = self.live.get(text(e, "child_id")?)?;
                            child_id = Some(id.clone());
                            let child = self.children.get(id)?;
                            if !child.allowed_model_supplies.contains(text(e, "endpoint")?)
                                || child.authorization.lease_expires_at_ms <= row.entry.at.unix_ms()
                            {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
                self.claim(
                    text(e, "call_id")?,
                    Claim {
                        bound,
                        child: child_id,
                        compact: e["class"] == "compaction",
                    },
                )?;
            }
            "settle" => self.settle(
                text(e, "call_id")?,
                serde_json::from_value(e["settled"].clone()).ok()?,
            )?,
            _ => return None,
        }
        (self.generation == generation).then_some(())
    }
}
// Placement and marker records precede their handoff claims. Consume each
// claim once, with the task, epoch, call identity and destination bound.
fn completeness(loaded: &Loaded, rows: &[Row]) -> Result<(), String> {
    enum Expected<'a> {
        Model(&'a PlacementDecisionRef),
        Effect(&'a ActionIntent),
    }
    let mut placements = BTreeMap::new();
    let mut actions = BTreeMap::new();
    let mut leases = BTreeMap::new();
    for record in &loaded.records {
        match &record.parsed {
            Parsed::Placement(p) => {
                placements.insert(p.placement_ref_id.as_str(), p);
            }
            Parsed::Action(a) => {
                actions.insert((a.action_id.as_str(), a.attempt_id.as_str()), a);
            }
            Parsed::Lease(l) => {
                leases.insert(l.lease_id.as_str(), l);
            }
            _ => {}
        }
    }
    let mut active = BTreeMap::new();
    let mut required = BTreeMap::new();
    for row in rows {
        let entry = &row.entry;
        let key = entry.object.key.as_slice();
        let invalid = || format!("invalid governed evidence at row {}", row.seq);
        match (entry.kind.as_str(), key) {
            ("lease.issued", [KeyPart::Text(id)]) => {
                let lease = leases.get(id.as_str()).ok_or_else(invalid)?;
                active.remove(lease.task_id.as_str());
            }
            ("governance.parent", [KeyPart::Text(task)]) => {
                let d = entry.details.as_ref().ok_or_else(invalid)?.as_value();
                active.insert(task.as_str(), d["run_epoch"].as_u64().ok_or_else(invalid)?);
            }
            ("placement.recorded", [KeyPart::Text(id)]) => {
                let p = placements.get(id.as_str()).ok_or_else(invalid)?;
                let task = p.task_id.as_str();
                if let Some(&epoch) = active.get(task) {
                    let k = (
                        task,
                        epoch,
                        "governance.model",
                        p.action_or_inference_id.as_str(),
                    );
                    if required.insert(k, Expected::Model(p)).is_some() {
                        return Err(invalid());
                    }
                }
            }
            ("action.dispatch-marked", [KeyPart::Text(id), KeyPart::Text(attempt)]) => {
                let a = actions
                    .get(&(id.as_str(), attempt.as_str()))
                    .ok_or_else(invalid)?;
                let task = a.task_id.as_str();
                if let Some(&epoch) = active.get(task) {
                    let k = (task, epoch, "governance.effect", attempt.as_str());
                    if epoch != a.run_epoch || required.insert(k, Expected::Effect(a)).is_some() {
                        return Err(invalid());
                    }
                }
            }
            (kind @ ("governance.model" | "governance.effect"), [KeyPart::Text(task)]) => {
                let d = entry.details.as_ref().ok_or_else(invalid)?.as_value();
                let event = &d["event"];
                let k = (
                    task.as_str(),
                    d["run_epoch"].as_u64().ok_or_else(invalid)?,
                    kind,
                    text(event, "call_id").ok_or_else(invalid)?,
                );
                match required.remove(&k).ok_or_else(invalid)? {
                    Expected::Effect(a) => {
                        if event["not_sent"] == true {
                            if a.state != ActionState::KnownNoEffect {
                                return Err(invalid());
                            }
                        } else if event["target_id"] != a.normalized_target
                            || text(event, "operation_id") != Some(a.operation_id.as_str())
                        {
                            return Err(invalid());
                        }
                    }
                    Expected::Model(p) => {
                        if event["endpoint"] != p.endpoint_ref
                            || text(event, "model") != p.model_ref.as_deref()
                            || (event["class"] == "compaction"
                                && p.estimate.as_value()["tier"] != "owned")
                        {
                            return Err(invalid());
                        }
                    }
                }
            }
            ("placement.recorded" | "action.dispatch-marked", _) => return Err(invalid()),
            _ => {}
        }
    }
    if let Some(((task, epoch, kind, id), _)) = required.first_key_value() {
        return Err(format!("missing {kind} for {task} epoch {epoch} call {id}"));
    }
    Ok(())
}

pub(super) fn check(loaded: &Loaded, rows: &[Row]) -> Result<(), String> {
    let mut runs = BTreeMap::<_, History>::new();
    for row in rows
        .iter()
        .filter(|r| r.entry.kind.starts_with("governance."))
    {
        let valid = (|| {
            let [KeyPart::Text(task)] = row.entry.object.key.as_slice() else {
                return None;
            };
            if row.entry.object.kind != ObjectKind::Tasks {
                return None;
            }
            let d = row.entry.details.as_ref()?.as_value();
            let epoch = d["run_epoch"].as_u64()?;
            runs.entry((task, epoch))
                .or_default()
                .apply(row, task, epoch, d)
        })();
        if valid.is_none() {
            return Err(format!("invalid host authority at row {}", row.seq));
        }
    }
    if runs.is_empty() {
        return Ok(());
    }
    completeness(loaded, rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn units(operations: u64, tokens: u64) -> Units {
        Units { operations, tokens }
    }
    fn claim(child: Option<&str>, compact: bool) -> Claim {
        Claim {
            bound: units(1, 8),
            child: child.map(str::to_owned),
            compact,
        }
    }
    #[test]
    fn replay_checks_envelopes_and_refunds_only_after_the_last_call() {
        let mut h = History {
            root: units(1, 10),
            shares: [("child".into(), units(1, 8))].into(),
            ..History::default()
        };
        h.claim("a", claim(Some("child"), false)).unwrap();
        h.terminal.insert("child".into());
        h.refund("child").unwrap();
        assert_eq!(h.root, units(1, 10));
        assert!(h.claim("b", claim(Some("child"), false)).is_none());
        h.settle("a", units(1, 3)).unwrap();
        assert_eq!(h.root, units(1, 15));
        assert!(h.settle("a", units(0, 0)).is_none());
        h.claim("c", claim(None, false)).unwrap();
        assert!(h.claim("d", claim(None, false)).is_none());
        let mut h = History {
            root: units(10, 100),
            compact: units(2, 15),
            ..History::default()
        };
        h.claim("e", claim(None, true)).unwrap();
        h.settle("e", units(1, 8)).unwrap();
        assert!(h.claim("f", claim(None, true)).is_none());
    }
    #[test]
    fn replay_refuses_a_local_endpoint_outside_the_task() {
        let mut p:RunPolicy=serde_json::from_value(json!({
"workflow_step":"review","policy_generation":1,"authorized":{"operations":10,"tokens":100},
"budget_mode":"hard_cap","allow_critic_delegation":true,
"admitted_profile_models":{"local":{"model":"m","clearance":["private"],"local_owned":true,"capable":true}},
"allowed_model_supplies":[],"critic_role_supplies":["local"],"labels":["private"],"obligations":[],"denials":[],"workspace_paths":[],
"compaction":{"allowed_supplies":["local"]}
})).unwrap();
        for class in ["primary", "compaction", "critic"] {
            let event = json!({"class":class,"endpoint":"local","model":"m"});
            assert!(destination(&p, &event).is_none());
            p.allowed_model_supplies.insert("local".into());
            assert!(destination(&p, &event).is_some());
            p.allowed_model_supplies.clear();
        }
    }
}
