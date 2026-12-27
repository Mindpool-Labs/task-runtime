//! Organization policy, monthly ledgers and independent approval rules.
use crate::evidence::{KeyPart, ObjectKind, ObjectRef};
use crate::{ReservationOwner, Store, StoreError, Tx};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use task_runtime_core::{
    digest::Digest,
    ids::Id,
    instant::Instant,
    org_policy::*,
    reason::ReasonCode as R,
    records::{
        action_intent::{ActionIntent, ActionState},
        grant::AuthorityGrant,
        BoundedValue,
    },
};
type Result<T> = std::result::Result<T, StoreError>;

impl Store {
    /// Pins local policy authorities before sharing the store with the runtime.
    pub fn with_org_config(mut self, config: Vec<OrgConfig>) -> Result<Self> {
        let mut orgs = BTreeSet::new();
        for c in &config {
            if !orgs.insert(&c.org_id) || c.min_policy_revision > MAX_SAFE_INT {
                return Err(R::InputAmbiguous.into());
            }
            let mut keys = BTreeSet::new();
            for k in &c.trust_roots {
                k.key()?;
                if !keys.insert(&k.key_id) {
                    return Err(R::InputAmbiguous.into());
                }
            }
        }
        self.org_config = config;
        Ok(self)
    }
}

fn encode(v: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(v).map_err(|_| R::InputAmbiguous.into())
}

impl Tx<'_> {
    fn config(&self, org: &Id) -> Option<&OrgConfig> {
        self.org_config.iter().find(|c| &c.org_id == org)
    }
    fn floor(&self, org: &Id) -> u64 {
        self.config(org).map_or(0, |c| c.min_policy_revision)
    }
    /// Checks local configuration first, including when no revision survived a restore.
    pub fn org_governed(&self, org: &Id) -> Result<bool> {
        if self
            .config(org)
            .is_some_and(|c| c.min_policy_revision > 0 || !c.trust_roots.is_empty())
        {
            return Ok(true);
        }
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM org_policy_revisions WHERE org_id=?1)",
            [org.as_str()],
            |r| r.get(0),
        )?)
    }
    fn latest(&self, org: &Id) -> Result<Option<(OrgPolicyBundle, Digest)>> {
        let row: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT bundle_json,bundle_sha256 FROM org_policy_revisions WHERE org_id=? ORDER \
             BY policy_revision DESC LIMIT 1",
                [org.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(raw, d)| {
            let (p, digest) = OrgPolicyBundle::parse(raw.as_bytes())?;
            if &p.org_id != org || d != digest.to_string() {
                return Err(R::OrgPolicyConflict.into());
            }
            Ok((p, digest))
        })
        .transpose()
    }
    fn fenced(&self, org: &Id) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM org_restore_fence WHERE org_id=? AND cleared_at_unix \
             IS NULL)",
            [org.as_str()],
            |r| r.get(0),
        )?)
    }
    fn active(&self, org: &Id, now: Instant) -> Result<(OrgPolicyBundle, Digest)> {
        if self.fenced(org)? {
            return Err(R::OrgRestoreFenceActive.into());
        }
        let (p, d) = self.latest(org)?.ok_or(R::OrgPolicyExpired)?;
        if p.policy_revision < self.floor(org)
            || !(p.effective_at_unix..p.expires_at_unix).contains(&now.unix_seconds())
        {
            return Err(R::OrgPolicyExpired.into());
        }
        Ok((p, d))
    }
    /// Shows the latest signed payload and its restore state.
    pub fn org_policy_show(&self, org: &Id) -> Result<Value> {
        let latest = self.latest(org)?;
        Ok(json!({
        "org_id": org,
        "governed": self.org_governed(org)?,
        "restore_fence": self.fenced(org)?,
        "bundle": latest.as_ref().map(|x|&x.0),
        "bundle_sha256": latest.as_ref().map(|x|&x.1)
        }))
    }
    /// Applies a verified revision and retains all accounting history.
    pub fn apply_org_policy(
        &mut self,
        org: &Id,
        raw: &[u8],
        signature: &OrgSignature,
        now: Instant,
    ) -> Result<Value> {
        let db = self.writable()?;
        let (p, d) = self
            .config(org)
            .ok_or(R::OrgIssuerUnauthorized)?
            .verify(raw, signature)?;
        if p.policy_revision < self.floor(org)
            || !(p.effective_at_unix..p.expires_at_unix).contains(&now.unix_seconds())
        {
            return Err(R::OrgPolicyExpired.into());
        }
        let id = org.as_str();
        if let Some((old, digest)) = self.latest(org)? {
            if p.policy_revision == old.policy_revision && digest == d {
                if self.fenced(org)? {
                    return Err(R::OrgRestoreFenceActive.into());
                }
                return self.org_policy_show(org);
            }
            if p.policy_revision <= old.policy_revision {
                return Err(R::OrgPolicyConflict.into());
            }
            for u in &old.org_units {
                let unchanged = p.org_units.iter().any(|v| {
                    v.org_unit_id == u.org_unit_id && v.parent_unit_id == u.parent_unit_id
                });
                if unchanged {
                    continue;
                }
                let open: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM org_budget_ledgers
                     WHERE org_id=? AND org_unit_id=? AND reserved>0)",
                    params![id, u.org_unit_id],
                    |r| r.get(0),
                )?;
                if open {
                    return Err(R::OrgPolicyOpenReservations.into());
                }
            }
        }
        db.execute(
            "INSERT INTO org_policy_revisions VALUES (?,?,?,?,?,?,?,?)",
            params![
                id,
                p.policy_revision as i64,
                d.to_string(),
                signature.key_id,
                p.effective_at_unix,
                p.expires_at_unix,
                std::str::from_utf8(raw).map_err(|_| R::InputAmbiguous)?,
                now.unix_seconds()
            ],
        )?;
        for table in ["org_units", "org_role_bindings", "org_threshold_rules"] {
            db.execute(&format!("DELETE FROM {table} WHERE org_id=?"), [id])?;
        }
        for u in &p.org_units {
            db.execute(
                "INSERT INTO org_units VALUES (?,?,?,?,?)",
                params![
                    id,
                    u.org_unit_id,
                    u.parent_unit_id,
                    u.status,
                    (p.path(&u.org_unit_id)?.len() - 1) as i64
                ],
            )?;
        }
        for b in &p.role_bindings {
            let role = serde_json::to_value(b.org_role).map_err(|_| R::InputAmbiguous)?;
            db.execute(
                "INSERT INTO org_role_bindings VALUES (?,?,?,?)",
                params![id, b.person_subject, b.org_unit_id, role.as_str()],
            )?;
        }
        for r in &p.threshold_rules {
            db.execute(
                "INSERT INTO org_threshold_rules VALUES (?,?,?,?,?,?,?,?,?)",
                params![
                    id,
                    r.threshold_id,
                    r.org_unit_id,
                    r.action_class,
                    r.unit,
                    r.min_amount as i64,
                    r.required_approvals,
                    encode(&r.required_roles)?,
                    r.allow_ancestor_approval
                ],
            )?;
        }
        // A removed envelope has no available funds. Retain its counters for settlement and reissue.
        db.execute(
            "UPDATE org_budget_ledgers SET hard_cap=0 WHERE org_id=?",
            [id],
        )?;
        let mut envelopes = Vec::new();
        for e in &p.budget_envelopes {
            envelopes.push((p.path(&e.org_unit_id)?, e))
        }
        envelopes.sort_by_key(|(path, e)| (path.clone(), &e.period_id));
        for (_, e) in envelopes {
            db.execute(
                "INSERT INTO org_budget_ledgers VALUES (?,?,?,?,?,0,0) ON \
             CONFLICT(org_id,org_unit_id,period_id,unit) DO UPDATE SET \
             hard_cap=excluded.hard_cap",
                params![id, e.org_unit_id, e.period_id, e.unit, e.hard_cap as i64],
            )?;
        }
        crate::dispatch::append_entry(
            self,
            "org_policy_applied",
            ObjectRef::new(
                ObjectKind::OrgPolicyRevisions,
                vec![
                    KeyPart::Text(id.to_owned()),
                    KeyPart::Integer(p.policy_revision),
                ],
            )?,
            None,
            "runtime",
            now,
            Some(BoundedValue::new(
                json!({"org_policy_revision":p.policy_revision,"org_policy_digest":d,"key_id":signature.key_id}),
            )?),
        )?;
        self.org_policy_show(org)
    }
    /// Lists counters and saturating availability in a consistent snapshot.
    pub fn org_budget_snapshot(
        &self,
        org: &Id,
        unit: Option<&str>,
        month: Option<&str>,
    ) -> Result<Value> {
        if unit.is_some_and(|s| !unit_id(s)) || month.is_some_and(|s| !period(s)) {
            return Err(R::InputAmbiguous.into());
        }
        let mut q=self.connection.prepare(
            "SELECT org_unit_id,period_id,hard_cap,reserved,settled,max(0,hard_cap-reserved-settled)
             FROM org_budget_ledgers WHERE org_id=?1 AND (?2 IS NULL OR org_unit_id=?2)
             AND (?3 IS NULL OR period_id=?3) ORDER BY period_id,org_unit_id",
        )?;
        let rows = q
            .query_map(params![org.as_str(), unit, month], |r| {
                Ok(json!({
                "org_unit_id":r.get::<_,String>(0)?,
                "period_id": r.get::<_,String>(1)?,
                "unit": "operations",
                "hard_cap": r.get::<_,i64>(2)?,
                "reserved": r.get::<_,i64>(3)?,
                "settled": r.get::<_,i64>(4)?,
                "available": r.get::<_,i64>(5)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"org_id":org,"ledgers":rows}))
    }
    pub(crate) fn fence_orgs(&mut self, epoch: &Id) -> Result<()> {
        let db = self.writable()?;
        db.execute(
            "INSERT OR REPLACE INTO org_restore_fence SELECT \
             org_id,?,max(policy_revision),NULL FROM org_policy_revisions GROUP BY org_id",
            [epoch.as_str()],
        )?;
        for c in self.org_config {
            if c.min_policy_revision > 0 || !c.trust_roots.is_empty() {
                db.execute(
                    "INSERT INTO org_restore_fence VALUES (?,?,?,NULL)
                     ON CONFLICT(org_id) DO UPDATE SET restored_epoch=excluded.restored_epoch,
                     min_required_revision=max(min_required_revision,excluded.min_required_revision),
                     cleared_at_unix=NULL",
                    params![c.org_id.as_str(),epoch.as_str(),c.min_policy_revision as i64],
                )?;
            }
        }
        Ok(())
    }
    /// Clears the current restore fence only after a newer policy is active.
    pub fn clear_org_fence(
        &mut self,
        org: &Id,
        database_epoch: &Id,
        revision: u64,
        now: Instant,
    ) -> Result<()> {
        let db = self.writable()?;
        let (p, _) = self.latest(org)?.ok_or(R::OrgRestoreFenceActive)?;
        if p.policy_revision != revision
            || revision <= self.floor(org)
            || !(p.effective_at_unix..p.expires_at_unix).contains(&now.unix_seconds())
        {
            return Err(R::OrgRestoreFenceActive.into());
        }
        if db.execute(
            "UPDATE org_restore_fence SET cleared_at_unix=? WHERE org_id=? AND \
             cleared_at_unix IS NULL AND min_required_revision<? AND restored_epoch=(SELECT \
             restore_epoch FROM restore_epochs ORDER BY seq DESC LIMIT 1) AND ?=(SELECT value \
             FROM meta WHERE key='database_epoch')",
            params![
                now.unix_seconds(),
                org.as_str(),
                revision as i64,
                database_epoch.as_str()
            ],
        )? != 1
        {
            return Err(R::OrgRestoreFenceActive.into());
        }
        crate::dispatch::append_entry(
            self,
            "org_restore_fence_cleared",
            ObjectRef::new(
                ObjectKind::OrgRestoreFence,
                vec![KeyPart::Text(org.as_str().to_owned())],
            )?,
            None,
            "runtime",
            now,
            Some(BoundedValue::new(
                json!({"org_policy_revision":revision,"database_epoch":database_epoch}),
            )?),
        )
    }
}

struct Scope {
    policy: OrgPolicyBundle,
    digest: Digest,
    path: Vec<String>,
    excluded: BTreeSet<String>,
}

impl Tx<'_> {
    fn org_scope(&self, g: &AuthorityGrant, now: Instant) -> Result<Scope> {
        let (policy, digest) = self.active(&g.org_id, now)?;
        let unit = g.org_unit_id.as_deref().ok_or(R::OrgUnitUnknown)?;
        let path = policy.path(unit)?;
        if policy
            .org_units
            .iter()
            .any(|u| path.contains(&u.org_unit_id) && u.status == "frozen")
        {
            return Err(R::OrgUnitFrozen.into());
        }
        let mut excluded = BTreeSet::new();
        let mut issuer = g.issuer_subject.clone();
        for id in g.effective_lineage_path() {
            let member = if id == g.grant_id {
                g.clone()
            } else {
                self.current_grant(&id)?.ok_or(R::GrantMissing)?
            };
            if member.org_id != g.org_id || member.org_unit_id != g.org_unit_id {
                return Err(R::OrgPolicyOrgMismatch.into());
            }
            if &id == g.root_id() {
                issuer.clone_from(&member.issuer_subject)
            }
            excluded.insert(member.subject);
            excluded.insert(member.issuer_subject);
        }
        if !policy.role_bindings.iter().any(|b| {
            b.person_subject == issuer && b.org_unit_id == unit && b.org_role == OrgRole::UnitOwner
        }) {
            return Err(R::OrgIssuerUnauthorized.into());
        }
        let task = self.get_task(&g.task_id)?.ok_or(R::GrantMissing)?;
        if task.org_id != g.org_id {
            return Err(R::OrgPolicyOrgMismatch.into());
        }
        excluded.insert(task.initiator_subject);
        Ok(Scope {
            policy,
            digest,
            path,
            excluded,
        })
    }
    /// Checks the issuing person and the entire unit path at grant issue.
    pub fn check_org_grant(&self, g: &AuthorityGrant, now: Instant) -> Result<()> {
        if self.org_governed(&g.org_id)? {
            self.org_scope(g, now)?;
        }
        Ok(())
    }

    fn current_org_attempt(&self, a: &ActionIntent) -> Result<bool> {
        // Stored JSON has canonical key order, including nested adapter parameters.
        let stored = self
            .get_action(&a.action_id)?
            .ok_or(R::ApprovalDigestMismatch)?;
        Ok(
            task_runtime_core::canonical::bytes(&stored)?
                == task_runtime_core::canonical::bytes(a)?,
        )
    }

    /// Pins the core of a complete policy-exempt binding when creating an attempt.
    pub fn pin_org_binding(
        &mut self,
        a: &ActionIntent,
        binding: &task_runtime_core::records::approval::ApprovalBindingV1,
    ) -> Result<()> {
        if !self.org_governed(&a.org_id)? {
            return Ok(());
        }
        if binding.digest()? != a.approval_binding_digest || !self.current_org_attempt(a)? {
            return Err(R::ApprovalDigestMismatch.into());
        }
        if self.writable()?.execute(
            "UPDATE actions SET org_binding_core_digest=? WHERE org_id=? AND action_id=? AND \
             attempt_id=? AND org_binding_core_digest IS NULL",
            params![
                binding.core().digest()?.to_string(),
                a.org_id.as_str(),
                a.action_id.as_str(),
                a.attempt_id.as_str()
            ],
        )? != 1
        {
            return Err(R::ApprovalDigestMismatch.into());
        }
        Ok(())
    }
    /// Canonical core digest for an organization vote.
    pub fn binding(&self, a: &ActionIntent) -> Result<Digest> {
        if let Some(reference) = &a.approval_ref {
            let approval = self
                .get_approval(&reference.id)?
                .ok_or(R::ApprovalRequired)?;
            if approval.binding_digest != a.approval_binding_digest {
                return Err(R::ApprovalDigestMismatch.into());
            }
            return Ok(approval.binding.core().digest()?);
        }
        if a.state == ActionState::ApprovalPending {
            return Ok(a.approval_binding_digest.clone());
        }
        let core: Option<String> = self.connection.query_row(
            "SELECT org_binding_core_digest FROM actions WHERE org_id=? AND action_id=? AND \
             attempt_id=?",
            params![
                a.org_id.as_str(),
                a.action_id.as_str(),
                a.attempt_id.as_str()
            ],
            |r| r.get(0),
        )?;
        Ok(Digest::parse(&core.ok_or(R::ApprovalDigestMismatch)?)?)
    }
    /// Records an authenticated person's vote against the exact stored attempt and binding.
    pub fn approve_org_action(
        &mut self,
        a: &ActionIntent,
        person: &str,
        digest: &Digest,
        now: Instant,
    ) -> Result<()> {
        self.record_vote(a, person, digest, now, false)
    }
    /// Counts an ordinary approval once, including when the same person voted earlier.
    pub fn count_org_approval(
        &mut self,
        a: &ActionIntent,
        person: &str,
        now: Instant,
    ) -> Result<()> {
        self.record_vote(a, person, &a.approval_binding_digest, now, true)
    }
    fn record_vote(
        &mut self,
        a: &ActionIntent,
        person: &str,
        digest: &Digest,
        now: Instant,
        ordinary: bool,
    ) -> Result<()> {
        let db = self.writable()?;
        if !self.org_governed(&a.org_id)? {
            return Err(R::OrgUnitUnknown.into());
        }
        if !matches!(a.state, ActionState::ApprovalPending | ActionState::Ready)
            || now >= a.expires_at
            || !self.current_org_attempt(a)?
            || self.binding(a)? != *digest
        {
            return Err(R::ApprovalDigestMismatch.into());
        }
        let g = self
            .current_grant(&a.grant_ref.id)?
            .ok_or(R::GrantMissing)?;
        if a.org_id != g.org_id || a.task_id != g.task_id || a.grant_ref.digest != g.grant_digest {
            return Err(R::OrgPolicyOrgMismatch.into());
        }
        let scope = self.org_scope(&g, now)?;
        if scope.excluded.contains(person) || person.trim().is_empty() {
            return Err(R::OrgThresholdUnsatisfied.into());
        }
        if db.execute(
            "INSERT OR IGNORE INTO org_action_approvals(org_id,attempt_id,approver_person_subject,binding_core_digest,approved_at_unix) VALUES (?,?,?,?,?)",
            params![
                a.org_id.as_str(),
                a.attempt_id.as_str(),
                person,
                digest.to_string(),
                now.unix_seconds()
            ],
        )? != 1
        {
            if ordinary {
                let same: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM org_action_approvals
                     WHERE org_id=? AND attempt_id=? AND approver_person_subject=?
                     AND binding_core_digest=?)",
                    params![
                        a.org_id.as_str(),
                        a.attempt_id.as_str(),
                        person,
                        digest.to_string()
                    ],
                    |r| r.get(0),
                )?;
                if same {
                    return Ok(());
                }
            }
            return Err(R::IdempotencyConflict.into());
        }
        Ok(())
    }

    fn thresholds(
        &self,
        scope: &Scope,
        a: &ActionIntent,
        amount: u64,
        ceiling: u64,
    ) -> Result<BoundedValue> {
        let p = &scope.policy;
        let mut q = self.connection.prepare(
            "SELECT approver_person_subject FROM org_action_approvals
             WHERE org_id=? AND attempt_id=? AND binding_core_digest=?",
        )?;
        let voters = q
            .query_map(
                params![
                    p.org_id.as_str(),
                    a.attempt_id.as_str(),
                    self.binding(a)?.to_string()
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        let mut satisfied = BTreeSet::new();
        let mut people = BTreeSet::new();
        for rule in &p.threshold_rules {
            if !scope.path.contains(&rule.org_unit_id) {
                continue;
            }
            if amount < rule.min_amount
                || !match rule.action_class.as_str() {
                    "*" => true,
                    "merge" => a.adapter_id == "merge_change" && a.method == "merge",
                    "mcp.*" => a.adapter_id == task_runtime_core::mcp::ADAPTER,
                    _ => false,
                }
            {
                continue;
            }
            let eligible: BTreeSet<_> = p
                .role_bindings
                .iter()
                .filter(|b| {
                    (scope.path.last() == Some(&b.org_unit_id)
                        || (rule.allow_ancestor_approval && scope.path.contains(&b.org_unit_id)))
                        && rule.required_roles.contains(&b.org_role)
                        && voters.contains(&b.person_subject)
                        && self
                            .verified_voters
                            .as_ref()
                            .is_none_or(|v| v.contains(&b.person_subject))
                        && !scope.excluded.contains(&b.person_subject)
                })
                .map(|b| &b.person_subject)
                .collect();
            if eligible.len() < usize::from(rule.required_approvals) {
                return Err(R::OrgThresholdUnsatisfied.into());
            }
            people.extend(eligible);
            satisfied.insert(&rule.threshold_id);
        }
        Ok(BoundedValue::action_details(json!({
        "org_policy_revision": p.policy_revision,
        "org_policy_digest": scope.digest,
        "org_unit_id": scope.path.last(),
        "org_budget_ceiling": ceiling,
        "satisfied_threshold_ids": satisfied,
        "approver_person_subjects": people
        }))?)
    }

    pub(crate) fn reserve_org(
        &mut self,
        g: &AuthorityGrant,
        owner: &ReservationOwner,
        id: &Id,
        amount: u64,
        now: Option<Instant>,
    ) -> Result<Option<BoundedValue>> {
        if !self.org_governed(&g.org_id)? {
            return Ok(None);
        }
        let now = now.ok_or(R::TrustedTimeUncertain)?;
        let scope = self.org_scope(g, now)?;
        let month = now.to_string()[..7].to_owned();
        let details = match owner {
            ReservationOwner::Attempt {
                action_id,
                attempt_id,
            } => {
                let a = self.get_action(action_id)?.ok_or(R::GrantMissing)?;
                if a.attempt_id != *attempt_id
                    || a.org_id != g.org_id
                    || a.task_id != g.task_id
                    || a.grant_ref.digest != g.grant_digest
                {
                    return Err(R::OrgPolicyOrgMismatch.into());
                }
                if amount == 0 {
                    return Err(R::OrgBudgetEnvelopeMissing.into());
                }
                Some(self.thresholds(&scope, &a, amount, scope.ceiling(&month)?)?)
            }
            ReservationOwner::Inference { .. } if amount == 0 => return Ok(None),
            _ => None,
        };
        let db = self.writable()?;
        for u in &scope.path {
            scope.cap(u, &month)?;
            if db.execute(
                "UPDATE org_budget_ledgers SET reserved=reserved+?1 WHERE org_id=?2 AND \
             org_unit_id=?3 AND period_id=?4 AND hard_cap-reserved-settled>=?1",
                params![amount as i64, g.org_id.as_str(), u, month],
            )? != 1
            {
                return Err(R::OrgBudgetExceeded.into());
            }
        }
        db.execute(
            "UPDATE reservations SET org_unit_id=?,org_period_id=?,org_charged_path_json=? \
             WHERE reservation_id=? AND org_id=?",
            params![
                g.org_unit_id,
                month,
                encode(&scope.path)?,
                id.as_str(),
                g.org_id.as_str()
            ],
        )?;
        Ok(details)
    }

    fn charged_path(&self, org: &Id, id: &Id) -> Result<Option<(String, Vec<String>)>> {
        let row: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT org_period_id,org_charged_path_json FROM reservations WHERE org_id=? AND \
             reservation_id=? AND org_charged_path_json IS NOT NULL",
                params![org.as_str(), id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(month, json)| {
            Ok((
                month,
                serde_json::from_str(&json).map_err(|_| R::InputAmbiguous)?,
            ))
        })
        .transpose()
    }
    /// Recheck the reserved attempt against current policy immediately before sending.
    pub fn check_org_handoff(&self, a: &ActionIntent, now: Instant) -> Result<()> {
        self.org_marker(a, now).map(|_| ())
    }

    pub(crate) fn org_marker(
        &self,
        a: &ActionIntent,
        now: Instant,
    ) -> Result<Option<BoundedValue>> {
        if !self.org_governed(&a.org_id)? {
            return Ok(None);
        }
        let g = self
            .current_grant(&a.grant_ref.id)?
            .ok_or(R::GrantMissing)?;
        if g.org_id != a.org_id || g.grant_digest != a.grant_ref.digest {
            return Err(R::OrgPolicyOrgMismatch.into());
        }
        let scope = self.org_scope(&g, now)?;
        let (month, path) = self
            .charged_path(&a.org_id, &a.budget_reservation_id)?
            .ok_or(R::OrgBudgetEnvelopeMissing)?;
        if scope.path != path {
            return Err(R::OrgPolicyConflict.into());
        }
        let held = self
            .get_reservation(&a.budget_reservation_id)?
            .ok_or(R::OrgBudgetEnvelopeMissing)?
            .held
            .get("operations");
        if held == 0 {
            return Err(R::OrgBudgetEnvelopeMissing.into());
        }
        Ok(Some(self.thresholds(
            &scope,
            a,
            held,
            scope.ceiling(&month)?,
        )?))
    }
    pub(crate) fn settle_org(&mut self, org: &Id, id: &Id, held: u64, actual: u64) -> Result<()> {
        let Some((month, path)) = self.charged_path(org, id)? else {
            return Ok(());
        };
        if actual > held {
            return Err(R::OrgBudgetExceeded.into());
        }
        let db = self.writable()?;
        for u in path {
            if db.execute(
                "UPDATE org_budget_ledgers SET reserved=reserved-?1,settled=settled+?2 WHERE \
             org_id=?3 AND org_unit_id=?4 AND period_id=?5 AND reserved>=?1",
                params![held as i64, actual as i64, org.as_str(), u, month],
            )? != 1
            {
                return Err(R::OrgBudgetEnvelopeMissing.into());
            }
        }
        Ok(())
    }
}
impl Scope {
    fn cap(&self, u: &str, month: &str) -> Result<u64> {
        self.policy
            .budget_envelopes
            .iter()
            .find(|e| e.org_unit_id == u && e.period_id == month)
            .map(|e| e.hard_cap)
            .ok_or(R::OrgBudgetEnvelopeMissing.into())
    }
    fn ceiling(&self, month: &str) -> Result<u64> {
        self.path
            .iter()
            .try_fold(MAX_SAFE_INT, |n, u| Ok(n.min(self.cap(u, month)?)))
    }
}
