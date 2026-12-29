//! Child transfers move the owner's limits. Transfer holds are audit records,
//! never part of the action and inference holds in the owner's ledger.
use super::*;
use crate::{EvidenceEntry, KeyPart, ObjectKind, ObjectRef};

/// Work committed with a revocation and acknowledged after successful delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationWork {
    /// Publish a local tombstone.
    Push,
    /// Stop critics in a subtree.
    Subtree,
    /// Stop the specified task epoch and its critics. The target is a task ID.
    Run,
}

impl RevocationWork {
    fn name(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Subtree => "subtree",
            Self::Run => "run",
        }
    }
}
use task_runtime_core::records::{grant::Delegation, policy::PolicyRecord};

impl Tx<'_> {
    /// Reject a missing, frozen, restored, or revoked member of the path.
    pub fn check_lineage(&self, g: &AuthorityGrant) -> Result<(), StoreError> {
        for id in g.effective_lineage_path() {
            let live: bool = self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM grants g WHERE org_id=?1 AND grant_id=?2 AND \
                 root_grant_id=?3 AND frozen=0 AND restore_fenced=0 AND NOT EXISTS(SELECT 1 \
                 FROM revoked_grant_ancestors WHERE org_id=?1 AND grant_id=?2))",
                params![g.org_id.as_str(), id.as_str(), g.root_id().as_str()],
                |r| r.get(0),
            )?;
            if !live {
                return Err(ReasonCode::GrantRevoked.into());
            }
        }
        Ok(())
    }
    /// Latest committed sequence for the organization.
    pub fn lineage_sequence(&self, org: &Id) -> Result<i64, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT lineage_revocation_seq FROM lineage_counters WHERE org_id=?",
                [org.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }
    /// Check whether a grant was already revoked.
    pub fn is_tombstoned(&self, id: &Id) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked_grant_ancestors WHERE grant_id=?)",
            [id.as_str()],
            |r| r.get(0),
        )?)
    }
    /// Commit one tombstone without walking descendants.
    pub fn revoke_lineage(
        &mut self,
        id: &Id,
        actor: &str,
        now: Instant,
    ) -> Result<i64, StoreError> {
        let g = self.current_grant(id)?.ok_or_else(ambiguous)?;
        let org = g.org_id.as_str();
        let db = self.writable()?;
        if let Some(seq) = db
            .query_row(
                "SELECT lineage_revocation_seq FROM revoked_grant_ancestors WHERE org_id=? AND \
                 grant_id=?",
                [org, id.as_str()],
                |r| r.get(0),
            )
            .optional()?
        {
            return Ok(seq);
        }
        let seq: i64 = db.query_row(
            "INSERT INTO lineage_counters VALUES(?,1) ON CONFLICT(org_id) DO UPDATE SET \
                 lineage_revocation_seq=lineage_revocation_seq+1 RETURNING \
                 lineage_revocation_seq",
            [org],
            |r| r.get(0),
        )?;
        db.execute(
            "INSERT INTO revoked_grant_ancestors VALUES(?,?,?,?,?,'GRANT_REVOKED',?)",
            params![
                org,
                id.as_str(),
                g.root_id().as_str(),
                seq,
                now.unix_seconds(),
                actor
            ],
        )?;
        db.execute(
            "UPDATE grants SET frozen=1 WHERE org_id=? AND grant_id=?",
            [org, id.as_str()],
        )?;
        let task = self.get_task(&g.task_id)?.ok_or_else(ambiguous)?;
        self.queue_revocation(id, task.run_epoch, RevocationWork::Subtree)?;
        self.queue_revocation(id, 0, RevocationWork::Push)?;
        let object = ObjectRef::new(
            ObjectKind::Grants,
            vec![
                KeyPart::Text(id.to_string()),
                KeyPart::Integer(g.grant_version),
            ],
        )?;
        let state = self.object_state(&object)?.ok_or_else(ambiguous)?;
        self.evidence_append(&EvidenceEntry {
            kind: "grant.revoked".into(),
            object,
            object_version: state.version,
            object_digest: state.digest,
            actor: actor.into(),
            reason: Some("GRANT_REVOKED".into()),
            at: now,
            details: Some(task_runtime_core::records::BoundedValue::new(
                serde_json::json!({"lineage_revocation_seq":seq,"root_grant_id":g.root_id()}),
            )?),
        })?;
        Ok(seq)
    }

    /// Schedule an idempotent operation in the current transaction.
    pub fn queue_revocation(
        &mut self,
        id: &Id,
        epoch: u64,
        work: RevocationWork,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO revocation_work VALUES(?,?,?) ON CONFLICT DO NOTHING",
            params![id.as_str(), integer(epoch)?, work.name()],
        )?;
        Ok(())
    }

    /// Snapshot work before calling adapters outside the transaction.
    pub fn pending_revocations(&self) -> Result<Vec<(Id, u64, RevocationWork)>, StoreError> {
        self.revocation_snapshot(None)
    }

    /// Select work by indexed grant identity without decoding unrelated grant records.
    /// Missing owners cannot safely be attributed to another task.
    pub fn pending_revocations_for_task(
        &self,
        task: &Id,
    ) -> Result<Vec<(Id, u64, RevocationWork)>, StoreError> {
        self.revocation_snapshot(Some(task))
    }

    fn revocation_snapshot(
        &self,
        task: Option<&Id>,
    ) -> Result<Vec<(Id, u64, RevocationWork)>, StoreError> {
        let mut stmt = self.connection.prepare(
            "SELECT DISTINCT w.target_id,w.run_epoch,w.operation,
                    (?1 IS NOT NULL AND w.operation<>'run' AND g.grant_id IS NULL) AS orphan
             FROM revocation_work w LEFT JOIN grants g
               ON ?1 IS NOT NULL AND w.operation IN ('push','subtree') AND g.grant_id=w.target_id
             WHERE ?1 IS NULL OR (w.operation='run' AND w.target_id=?1)
                OR (w.operation IN ('push','subtree') AND (g.task_id=?1 OR g.grant_id IS NULL))
             ORDER BY w.operation='push',w.target_id",
        )?;
        let rows = stmt.query_map([task.map(Id::as_str)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (id, epoch, op, orphan) = row?;
            if orphan {
                return Err(ambiguous());
            }
            Ok((
                parse_id(&id)?,
                u64::try_from(epoch).map_err(|_| ambiguous())?,
                match op.as_str() {
                    "push" => RevocationWork::Push,
                    "subtree" => RevocationWork::Subtree,
                    "run" => RevocationWork::Run,
                    _ => return Err(ambiguous()),
                },
            ))
        })
        .collect()
    }

    /// Acknowledge only the operation and epoch that succeeded.
    pub fn finish_revocation(
        &mut self,
        id: &Id,
        epoch: u64,
        work: RevocationWork,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "DELETE FROM revocation_work WHERE target_id=? AND run_epoch=? AND operation=?",
            params![id.as_str(), integer(epoch)?, work.name()],
        )?;
        Ok(())
    }
    /// Release a task fence after reconciliation.
    pub fn reconcile_grants(&mut self, task: &Id) -> Result<(), StoreError> {
        let db = self.writable()?;
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM inference_requests WHERE task_id=? AND state!='settled')",
            [task.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(ReasonCode::ReconciliationRequired.into());
        }
        db.execute(
            "UPDATE grants SET restore_fenced=0 WHERE task_id=?",
            [task.as_str()],
        )?;
        Ok(())
    }
    /// Recheck current authority and atomically debit the parent and credit the child.
    pub fn carve_child(
        &mut self,
        parent: &AuthorityGrant,
        child: &AuthorityGrant,
        policy: &PolicyRecord,
        now: Instant,
        key: &str,
        request_digest: &str,
    ) -> Result<AuthorityGrant, StoreError> {
        let org = parent.org_id.as_str();
        let pid = parent.grant_id.as_str();
        if key.is_empty()
            || key.len() > 256
            || self.current_grant(&parent.grant_id)?.as_ref() != Some(parent)
        {
            return Err(ambiguous());
        }
        self.check_lineage(parent)?;
        if self
            .get_policy(&parent.policy_id, parent.policy_version)?
            .as_ref()
            != Some(policy)
        {
            return Err(ReasonCode::PolicyChanged.into());
        }
        let task = self.get_task(&parent.task_id)?.ok_or_else(ambiguous)?;
        if task.state.is_terminal()
            || !task.grant_ids.contains(parent.root_id())
            || task.org_id != parent.org_id
        {
            return Err(ReasonCode::GrantMissing.into());
        }
        let db = self.writable()?;
        if let Some((digest, id)) = db
            .query_row(
                "SELECT request_digest,child_grant_id FROM child_issuance WHERE org_id=? AND \
                 parent_grant_id=? AND idempotency_key=?",
                [org, pid, key],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
        {
            if digest != request_digest {
                return Err(ReasonCode::IdempotencyConflict.into());
            }
            return self.current_grant(&parse_id(&id)?)?.ok_or_else(ambiguous);
        }
        parent.check_child(child, policy, now)?;
        self.check_org_grant(child, now)?;
        let Delegation::Bounded {
            max_direct_children,
            max_tree_grants,
            ..
        } = parent.delegation
        else {
            return Err(ambiguous());
        };
        let count = |sql: &str, id: &str| db.query_row(sql, [org, id], |r| r.get::<_, u32>(0));
        if count(
            "SELECT count(DISTINCT grant_id) FROM grants WHERE org_id=? AND \
                 parent_grant_id=?",
            pid,
        )? >= u32::from(max_direct_children)
            || count(
                "SELECT count(DISTINCT grant_id) FROM grants WHERE org_id=? AND \
                 root_grant_id=?",
                parent.root_id().as_str(),
            )? >= u32::from(max_tree_grants)
            || count(
                "SELECT count(*) FROM reservations WHERE org_id=? AND grant_id=? AND \
                 mode='estimate'",
                parent.root_id().as_str(),
            )? > 0
        {
            return Err(ReasonCode::BudgetUnavailable.into());
        }
        let cid = child.grant_id.as_str();
        self.insert_tree_member(child)?;
        self.insert_ledger_for(child)?;
        self.move_limits(parent, &child.budget_limits, false)?;
        let amounts = encode_values(&child.budget_limits)?;
        db.execute(
            "INSERT INTO reservations (reservation_id, org_id, grant_id, child_grant_id, \
             mode, label, amounts, held, settled, row_version) \
             VALUES (?1,?2,?3,?1,'hard_cap','maximum',?4,?4,'[]',0)",
            params![cid, org, pid, amounts],
        )?;
        db.execute(
            "INSERT INTO child_issuance VALUES(?,?,?,?,?)",
            [org, pid, key, request_digest, cid],
        )?;
        Ok(child.clone())
    }
    fn move_limits(
        &mut self,
        g: &AuthorityGrant,
        amounts: &BudgetValues,
        credit: bool,
    ) -> Result<(), StoreError> {
        let org = g.org_id.as_str();
        let id = g.grant_id.as_str();
        let db = self.writable()?;
        let old = load_ledger(db, org, id)?.ok_or_else(ambiguous)?;
        let mut next = old.ledger.clone();
        let mut limits = next.limits.entries().to_vec();
        for v in amounts.entries() {
            let limit = limits
                .iter_mut()
                .find(|l| l.unit == v.unit)
                .ok_or_else(ambiguous)?;
            if credit {
                limit.amount = limit
                    .amount
                    .checked_add(v.amount)
                    .filter(|v| *v <= g.budget_limits.get(&limit.unit))
                    .ok_or_else(ambiguous)?
            } else {
                if v.amount > next.available(&v.unit) {
                    return Err(ReasonCode::BudgetUnavailable.into());
                }
                limit.amount -= v.amount
            }
        }
        next.limits = BudgetValues::new(limits)?;
        self.touched.ledgers.insert((org.into(), id.into()));
        write_ledger(db, org, id, &old, old.grant_version, &next)
    }
    /// Freeze and settle one leaf. False means pending work or a prior settlement.
    pub fn reclaim_child(&mut self, id: &Id, op: &str, now: Instant) -> Result<bool, StoreError> {
        let g = self.current_grant(id)?.ok_or_else(ambiguous)?;
        let l = g.lineage.as_ref().ok_or_else(ambiguous)?;
        let p = self
            .current_grant(&l.parent_grant_id)?
            .ok_or_else(ambiguous)?;
        let org = g.org_id.as_str();
        let cid = id.as_str();
        let db = self.writable()?;
        let mut retired = false;
        let mut revoked = false;
        for member in &l.lineage_path {
            let (fence, tomb): (bool, bool) = db.query_row(
                "SELECT restore_fenced,EXISTS(SELECT 1 FROM revoked_grant_ancestors WHERE \
                 org_id=?1 AND grant_id=?2) FROM grants WHERE org_id=?1 AND grant_id=?2",
                [org, member.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if fence {
                return Err(ReasonCode::ReconciliationRequired.into());
            }
            revoked |= tomb;
            retired |= tomb && member != id;
        }
        if !revoked && now < g.expires_at {
            return Ok(false);
        }
        db.execute("UPDATE grants SET frozen=1 WHERE grant_id=?", [cid])?;
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM budget_reclamations WHERE child_grant_id=?1) OR \
                 EXISTS(SELECT 1 FROM reservations WHERE grant_id=?1 AND (child_grant_id IS \
                 NOT NULL AND NOT EXISTS(SELECT 1 FROM budget_reclamations b WHERE \
                 b.child_grant_id=reservations.child_grant_id) OR child_grant_id IS NULL AND \
                 held!='[]')) OR EXISTS(SELECT 1 FROM inference_requests WHERE grant_id=?1 AND \
                 state IN ('reserved','unknown'))",
            [cid],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(false);
        }
        let ledger = load_ledger(db, org, cid)?.ok_or_else(ambiguous)?.ledger;
        let mut free = ledger.limits.entries().to_vec();
        for v in &mut free {
            v.amount = ledger.available(&v.unit)
        }
        let free = BudgetValues::new(free)?;
        self.move_limits(&g, &free, false)?;
        db.execute(
            "INSERT INTO budget_reclamations VALUES(?,?,?,?,?)",
            params![
                op,
                cid,
                p.grant_id.as_str(),
                now.unix_seconds(),
                if retired {
                    encode_values(&free)?
                } else {
                    "[]".into()
                }
            ],
        )?;
        if !retired {
            self.move_limits(&p, &free, true)?
        }
        if db.execute(
            "UPDATE reservations SET held='[]',settled=?1,row_version=row_version+1 WHERE \
                 child_grant_id=?2",
            params![encode_values(&free)?, cid],
        )? != 1
        {
            return Err(ambiguous());
        }
        Ok(true)
    }
}
impl Tx<'_> {
    /// Build receipt metadata from stored authority, never from a proposal.
    pub fn receipt_lineage(
        &self,
        attempt: &ActionIntent,
    ) -> Result<Option<task_runtime_core::records::grant::DelegatedReceipt>, StoreError> {
        let g = self
            .get_grant(&attempt.grant_ref.id, attempt.grant_ref.version)?
            .ok_or_else(ambiguous)?;
        let Some(l) = g.lineage else { return Ok(None) };
        Ok(Some(task_runtime_core::records::grant::DelegatedReceipt {
            root_grant_id: l.root_grant_id,
            parent_grant_id: l.parent_grant_id,
            grant_id: g.grant_id,
            depth: l.depth,
            grant_chain_sha256: l.grant_chain_sha256,
            lineage_revocation_seq: self.lineage_sequence(&g.org_id)?,
        }))
    }
    /// Snapshot identities for startup reconciliation without holding a transaction over I/O.
    pub fn grant_statuses(&self) -> Result<Vec<(Id, bool)>, StoreError> {
        let mut stmt = self.connection.prepare(
            "SELECT DISTINCT g.grant_id,r.grant_id IS NOT NULL FROM grants g LEFT JOIN \
                 revoked_grant_ancestors r ON g.org_id=r.org_id AND g.grant_id=r.grant_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?;
        rows.map(|v| {
            let (id, revoked) = v?;
            Ok((parse_id(&id)?, revoked))
        })
        .collect()
    }
}

impl Tx<'_> {
    /// Keep the existing task harness bound to a newly minted root subject.
    pub fn rotate_root_channel(
        &mut self,
        grant: &AuthorityGrant,
        initiator: &str,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO rotated_root_channels VALUES(?,?)",
            [grant.grant_id.as_str(), initiator],
        )?;
        Ok(())
    }
    /// Resolve a runtime-issued rotation without accepting caller-supplied identities.
    pub fn root_channel_subject(
        &self,
        g: &AuthorityGrant,
        initiator: &str,
    ) -> Result<String, StoreError> {
        if g.bounded_tree() && g.lineage.is_none() {
            let rotated: bool = self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM rotated_root_channels
 WHERE grant_id=? AND initiator_subject=?)",
                [g.grant_id.as_str(), initiator],
                |r| r.get(0),
            )?;
            if rotated {
                return Ok(g.subject.clone());
            }
        }
        Ok(initiator.to_owned())
    }
}

impl Tx<'_> {
    /// Tasks with unsettled transfers, including those without a running workspace.
    pub fn pending_transfer_tasks(&self) -> Result<Vec<Id>, StoreError> {
        let mut stmt = self.connection.prepare(
            "SELECT DISTINCT g.task_id FROM child_issuance i
             JOIN grants g ON g.grant_id=i.child_grant_id
             LEFT JOIN budget_reclamations b ON b.child_grant_id=i.child_grant_id
             WHERE b.child_grant_id IS NULL AND g.restore_fenced=0",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|row| parse_id(&row?)).collect()
    }
}

impl Tx<'_> {
    /// Return the original result only for the same authorized request.
    pub fn rotation_result(
        &self,
        old: &Id,
        digest: &str,
    ) -> Result<Option<AuthorityGrant>, StoreError> {
        let saved = self
            .connection
            .query_row(
                "SELECT replacement_id,request_digest FROM root_rotations WHERE previous_id=?",
                [old.as_str()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((id, expected)) = saved else {
            return Ok(None);
        };
        if expected != digest {
            return Err(ReasonCode::IdempotencyConflict.into());
        }
        Ok(Some(
            self.current_grant(&parse_id(&id)?)?.ok_or_else(ambiguous)?,
        ))
    }

    /// The previous root already includes all earlier rotations. Add each
    /// descendant ledger once, excluding transfer holds and unused limits.
    pub fn carry_tree_usage(
        &mut self,
        old: &Id,
        new: &AuthorityGrant,
        digest: &str,
    ) -> Result<(), StoreError> {
        let org = new.org_id.as_str();
        let id = new.grant_id.as_str();
        let db = self.writable()?;
        let mut stmt =
            db.prepare("SELECT DISTINCT grant_id FROM grants WHERE org_id=? AND root_grant_id=?")?;
        let mut reserved = BTreeMap::<String, u64>::new();
        let mut settled = BTreeMap::<String, u64>::new();
        for row in stmt.query_map([org, old.as_str()], |r| r.get::<_, String>(0))? {
            let ledger = load_ledger(db, org, &row?)?.ok_or_else(ambiguous)?.ledger;
            for (sum, values) in [
                (&mut reserved, ledger.reserved),
                (&mut settled, ledger.settled),
            ] {
                for (unit, n) in totals(&values)? {
                    let amount = sum.entry(unit).or_default();
                    *amount = amount.checked_add(n).ok_or_else(ambiguous)?;
                }
            }
        }
        for unit in reserved.keys().chain(settled.keys()) {
            let spent = settled.get(unit).copied().unwrap_or_default();
            if spent
                .checked_add(reserved.get(unit).copied().unwrap_or_default())
                .is_none_or(|n| n > new.budget_limits.get(unit))
            {
                return Err(ReasonCode::BudgetUnavailable.into());
            }
        }
        db.execute(
            "INSERT INTO root_rotations VALUES(?,?,?)",
            [old.as_str(), id, digest],
        )?;
        let stored = load_ledger(db, org, id)?.ok_or_else(ambiguous)?;
        let values = |map: BTreeMap<String, u64>| {
            BudgetValues::new(
                map.into_iter()
                    .map(|(unit, amount)| BudgetValue { unit, amount })
                    .collect(),
            )
        };
        let ledger = Ledger {
            limits: new.budget_limits.clone(),
            reserved: values(reserved)?,
            settled: values(settled)?,
        };
        write_ledger(db, org, id, &stored, new.grant_version, &ledger)
    }

    // Late reconciliation releases the same hold on every successor.
    pub(super) fn settle_rotations(
        &mut self,
        owner: &Id,
        held: &Reservation,
        settlement: &Settlement,
        now: Instant,
    ) -> Result<(), StoreError> {
        let g = self.current_grant(owner)?.ok_or_else(ambiguous)?;
        let org = g.org_id.as_str();
        let mut root = g.root_id().to_string();
        while let Some(id) = self
            .connection
            .query_row(
                "SELECT replacement_id FROM root_rotations WHERE previous_id=?",
                [&root],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            let stored = load_ledger(self.connection, org, &id)?.ok_or_else(ambiguous)?;
            let (ledger, _) = core::settle(&stored.ledger, held, settlement)?;
            write_ledger(
                self.writable()?,
                org,
                &id,
                &stored,
                stored.grant_version,
                &ledger,
            )?;
            self.touched.ledgers.insert((org.into(), id.clone()));
            let object = ObjectRef::new(
                ObjectKind::Ledgers,
                vec![KeyPart::Text(org.into()), KeyPart::Text(id.clone())],
            )?;
            let state = self.object_state(&object)?.ok_or_else(ambiguous)?;
            self.evidence_append(&EvidenceEntry {
                kind: "ledger.updated".into(),
                object,
                object_version: state.version,
                object_digest: state.digest,
                actor: "runtime".into(),
                reason: None,
                at: now,
                details: None,
            })?;
            root = id;
        }
        Ok(())
    }
}
