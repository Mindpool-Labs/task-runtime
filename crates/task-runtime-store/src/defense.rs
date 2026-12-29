//! Persistent causal marks, inspection bindings and tenant policy revisions.
use crate::{StoreError, Tx};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{
    DefensePolicyDigest, DefensePolicyV1, InspectionDigestV1, InspectionReportV1,
    InspectionWarning, TaintClass, TaintSetDigest, TaskId, TenantId, WorkspaceStorageId,
};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeSet, VecDeque};
use task_runtime_core::{ids::Id, reason::ReasonCode, records::task_run::TaskRun};
const DENY: ReasonCode = ReasonCode::AuthorityDenied;
const STALE: ReasonCode = ReasonCode::StaleInspection;
type Result<T> = std::result::Result<T, StoreError>;

/// State after an attachment and all resulting mark transfers.
#[derive(Debug)]
pub struct WorkspaceAttachOutcome {
    /// Current classes in wire order.
    pub task_taint_classes: Vec<TaintClass>,
    /// Canonical set digest.
    pub task_taint_digest: TaintSetDigest,
    /// Tasks that acquired new marks.
    pub escalated_task_ids: Vec<TaskId>,
}
/// State after ingestion.
#[derive(Debug)]
pub struct TaintMutationOutcome {
    /// Current classes in wire order.
    pub task_taint_classes: Vec<TaintClass>,
    /// Canonical set digest.
    pub task_taint_digest: TaintSetDigest,
    /// Whether the source task acquired this mark.
    pub newly_marked: bool,
    /// Readers that acquired new marks.
    pub affected_reader_tasks: Vec<TaskId>,
}
/// The two inspected values bound to a proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefenseBinding {
    /// Canonical task taint.
    pub taint_set_digest: TaintSetDigest,
    /// Canonical tenant policy.
    pub defense_policy_digest: DefensePolicyDigest,
}
impl DefenseBinding {
    fn parse((t, p): (String, String)) -> Result<Self> {
        Ok(Self {
            taint_set_digest: TaintSetDigest::parse_oags(&t).map_err(|_| STALE)?,
            defense_policy_digest: DefensePolicyDigest::parse_oags(&p).map_err(|_| STALE)?,
        })
    }
}
/// Validated effective policy, including the implicit initial revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefensePolicyState {
    /// Owner.
    pub tenant_id: TenantId,
    /// Validated settings.
    pub policy: DefensePolicyV1,
    /// Digest of the canonical policy.
    pub effective_policy_digest: DefensePolicyDigest,
    /// Monotonically increasing revision.
    pub policy_revision: u64,
    /// Commit time, or zero for the initial policy.
    pub updated_at_ms: i64,
}
/// Durable single-use authorization request.
#[derive(Clone, Debug)]
pub struct RelaxationRecord {
    /// Random request identifier.
    pub challenge_id: String,
    /// Owner.
    pub tenant_id: TenantId,
    /// Inspected policy.
    pub old_policy_digest: DefensePolicyDigest,
    /// Requested policy.
    pub new_policy_digest: DefensePolicyDigest,
    /// Inspected revision.
    pub policy_revision: u64,
    /// Random challenge nonce.
    pub nonce: String,
    /// Signing ledger.
    pub ledger_id: String,
    /// Signing epoch.
    pub database_epoch: String,
    /// Issuance time.
    pub created_at_ms: i64,
    /// Exclusive deadline.
    pub expires_at_ms: i64,
    /// Consumption or invalidation time.
    pub consumed_at_ms: Option<i64>,
}

/// Immutable decision fields for an attempt or its approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInspectionBinding {
    /// Digest over the complete inspection report.
    pub inspection_digest: InspectionDigestV1,
    /// Inspector algorithm.
    pub inspector_version: u32,
    /// Whether any content was outside the scan limit.
    pub payload_truncated: bool,
    /// Ordered warning set.
    pub warnings: Vec<InspectionWarning>,
    /// Integer entropy of scanned content.
    pub entropy_milli_bits: u32,
    /// Adapter certification at proposal time.
    pub cloud_display_safe: bool,
}
impl StoredInspectionBinding {
    /// Compare every persisted report field with a fresh inspection.
    pub fn matches(&self, report: &InspectionReportV1) -> bool {
        self.inspection_digest == report.inspection_digest
            && self.inspector_version == report.inspector_version
            && self.payload_truncated == report.payload_truncated
            && self.entropy_milli_bits == report.entropy_milli_bits
            && self.warnings.iter().eq(report.warnings.iter())
    }
}
impl Tx<'_> {
    /// Read the cumulative score without applying time decay.
    pub fn task_friction_score(&self, task_id: &Id) -> Result<u64> {
        Ok(self
            .connection
            .query_row(
                "SELECT cumulative_score FROM task_friction_counters WHERE task_id=?",
                [task_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0) as u64)
    }
    /// Add a positive score in the task's creation epoch. Saturate at SQLite's integer limit.
    pub fn record_task_friction(
        &mut self,
        tenant: &TenantId,
        task_id: &TaskId,
        delta: u32,
        now: i64,
    ) -> Result<u64> {
        let task = self.owned(tenant, task_id)?;
        if self.task_created_database_epoch(&task.task_id)?.as_deref()
            != Some(self.database_epoch()?.as_str())
        {
            return Err(ReasonCode::QuarantinedRestore.into());
        }
        let sql = "INSERT INTO task_friction_counters VALUES (?,?,?,?)
            ON CONFLICT(task_id) DO UPDATE SET
            cumulative_score = min(cumulative_score, 9223372036854775807 - excluded.cumulative_score) + excluded.cumulative_score,
            updated_at_ms = excluded.updated_at_ms WHERE tenant_id = excluded.tenant_id
            RETURNING cumulative_score";
        Ok(self.writable()?.query_row(
            sql,
            params![task_id.as_str(), tenant.as_str(), delta.max(1), now],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }
    /// Pin the report in the same transaction as the proposal.
    pub fn bind_inspection(
        &mut self,
        action: &Id,
        attempt: &Id,
        approval: Option<&Id>,
        report: &InspectionReportV1,
        cloud_display_safe: bool,
    ) -> Result<()> {
        let digest = report.inspection_digest.to_oags_string();
        let warnings = serde_json::to_string(&report.warnings).map_err(|_| STALE)?;
        self.writable()?.execute(
            "INSERT INTO action_inspection_bindings VALUES (?,?,?,?,?,?,?,?)",
            params![
                action.as_str(),
                attempt.as_str(),
                digest,
                report.inspector_version,
                report.payload_truncated,
                warnings,
                report.entropy_milli_bits,
                cloud_display_safe
            ],
        )?;
        if let Some(id) = approval {
            self.writable()?.execute("INSERT INTO approval_inspection_bindings SELECT ?, inspection_digest, inspector_version, payload_truncated, warnings_json, entropy_milli_bits, cloud_display_safe FROM action_inspection_bindings WHERE action_id=? AND attempt_id=?", params![id.as_str(),action.as_str(),attempt.as_str()])?;
        }
        Ok(())
    }
    fn inspection_binding(
        &self,
        sql: &str,
        keys: impl rusqlite::Params,
    ) -> Result<Option<StoredInspectionBinding>> {
        let mut statement = self.connection.prepare(sql)?;
        let mut rows = statement.query(keys)?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(StoredInspectionBinding {
            inspection_digest: InspectionDigestV1::parse_oags(&row.get::<_, String>(0)?)
                .map_err(|_| STALE)?,
            inspector_version: row.get(1).map_err(|_| STALE)?,
            payload_truncated: row.get(2)?,
            warnings: serde_json::from_str(&row.get::<_, String>(3)?).map_err(|_| STALE)?,
            entropy_milli_bits: row.get(4).map_err(|_| STALE)?,
            cloud_display_safe: row.get(5)?,
        }))
    }
    /// Fetch the inspection for an exact attempt.
    pub fn action_inspection_binding(
        &self,
        action: &Id,
        attempt: &Id,
    ) -> Result<Option<StoredInspectionBinding>> {
        self.inspection_binding("SELECT inspection_digest, inspector_version, payload_truncated, warnings_json, entropy_milli_bits, cloud_display_safe FROM action_inspection_bindings WHERE action_id=? AND attempt_id=?", [action.as_str(),attempt.as_str()])
    }
    /// Fetch the inspection for a pending or settled request.
    pub fn approval_inspection_binding(&self, id: &Id) -> Result<Option<StoredInspectionBinding>> {
        self.inspection_binding("SELECT inspection_digest, inspector_version, payload_truncated, warnings_json, entropy_milli_bits, cloud_display_safe FROM approval_inspection_bindings WHERE approval_id=?", [id.as_str()])
    }

    fn strings(&self, sql: &str, key: &str) -> Result<Vec<String>> {
        let mut stmt = self.connection.prepare(sql)?;
        let rows = stmt.query_map([key], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    fn owned(&self, tenant: &TenantId, id: &TaskId) -> Result<TaskRun> {
        self.get_task(&Id::parse(id.as_str())?)?
            .filter(|t| t.org_id.as_str() == tenant.as_str())
            .ok_or(DENY.into())
    }
    fn executable(&self, tenant: &TenantId, id: &TaskId) -> Result<TaskRun> {
        let task = self.owned(tenant, id)?;
        if task.state.is_terminal() {
            return Err(DENY.into());
        }
        self.require_task_execution(&task.task_id)?;
        Ok(task)
    }

    /// Read the canonical class set without changing its provenance.
    pub fn task_taint_classes(&self, id: &Id) -> Result<(Vec<TaintClass>, TaintSetDigest)> {
        let classes = self
            .strings(
                "SELECT taint_class FROM task_taint_marks WHERE task_id=? ORDER BY taint_class",
                id.as_str(),
            )?
            .into_iter()
            .map(|s| TaintClass::parse(&s).map_err(|_| DENY))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let digest =
            TaintSetDigest::compute(&classes, |b| FipsHasher.sha256(b)).map_err(|_| DENY)?;
        Ok((classes, digest))
    }
    fn mark_task(
        &mut self,
        t: &TaskRun,
        class: TaintClass,
        source: &str,
        now: i64,
    ) -> Result<bool> {
        let sql = "INSERT INTO task_taint_marks VALUES (?,?,?,?,?,?) ON CONFLICT(task_id,
                   taint_class) DO NOTHING";
        Ok(self.writable()?.execute(
            sql,
            params![
                t.task_id.as_str(),
                t.org_id.as_str(),
                class.wire(),
                crate::records::integer(t.run_epoch)?,
                source,
                now
            ],
        )? == 1)
    }
    fn check_workspace(&self, ws: &str, owner: Option<&TenantId>) -> Result<()> {
        // With no owner, IS NOT NULL matches every recorded tenant.
        let sql = "SELECT EXISTS(
            SELECT 1 FROM workspace_provenance WHERE workspace_storage_id=?1 AND tenant_id IS NOT ?2
            UNION ALL
            SELECT 1 FROM workspace_taint_marks WHERE workspace_storage_id=?1 AND tenant_id IS NOT ?2
            UNION ALL
            SELECT 1 FROM workspace_attachments WHERE workspace_storage_id=?1 AND tenant_id IS NOT ?2)";
        let used: bool =
            self.connection
                .query_row(sql, params![ws, owner.map(TenantId::as_str)], |r| r.get(0))?;
        if used {
            return Err(DENY.into());
        }
        Ok(())
    }

    /// Register only storage never seen by this database.
    pub fn register_clean_workspace(
        &mut self,
        tenant: &TenantId,
        id: &WorkspaceStorageId,
        now: i64,
    ) -> Result<()> {
        self.check_workspace(id.as_str(), None)?;
        self.writable()?.execute(
            "INSERT INTO workspace_provenance VALUES (?,?,?,?)",
            params![id.as_str(), tenant.as_str(), self.database_epoch()?, now],
        )?;
        Ok(())
    }
    fn mark_workspace(
        &mut self,
        tenant: &TenantId,
        ws: &str,
        class: TaintClass,
        source: Option<&TaskId>,
        now: i64,
    ) -> Result<()> {
        let sql = "INSERT INTO workspace_taint_marks VALUES (?,?,?,?,?,?) ON
                   CONFLICT(workspace_storage_id, taint_class) DO NOTHING";
        self.writable()?.execute(
            sql,
            params![
                ws,
                tenant.as_str(),
                class.wire(),
                source.map(TaskId::as_str),
                self.database_epoch()?,
                now
            ],
        )?;
        Ok(())
    }
    // A reader may itself write another workspace. Only new reader marks enter
    // the queue, so even cyclic attachment graphs reach a fixed point.
    fn propagate(
        &mut self,
        tenant: &TenantId,
        writer: &TaskId,
        classes: &[TaintClass],
        now: i64,
    ) -> Result<BTreeSet<TaskId>> {
        let mut changed = BTreeSet::new();
        let mut queue: VecDeque<_> = classes.iter().map(|c| (writer.clone(), *c)).collect();
        let writers = "SELECT workspace_storage_id FROM workspace_attachments
                       WHERE task_id=? AND mode='read_write'";
        let readers = "SELECT task_id FROM workspace_attachments
                       WHERE workspace_storage_id=? AND mode='read_only'";
        while let Some((id, class)) = queue.pop_front() {
            for ws in self.strings(writers, id.as_str())? {
                self.check_workspace(&ws, Some(tenant))?;
                self.mark_workspace(tenant, &ws, class, Some(&id), now)?;
                let source = hex::encode(FipsHasher.sha256(ws.as_bytes()));
                for reader in self.strings(readers, &ws)? {
                    let reader = TaskId::parse(&reader).map_err(|_| DENY)?;
                    let task = self.owned(tenant, &reader)?;
                    for c in [TaintClass::CrossSessionArtifact, class] {
                        if self.mark_task(&task, c, &source, now)? {
                            changed.insert(reader.clone());
                            queue.push_back((reader.clone(), c));
                        }
                    }
                }
            }
        }
        Ok(changed)
    }

    /// Latch a class and transfer it through all writable attachments.
    pub fn record_task_taint(
        &mut self,
        tenant: &TenantId,
        id: &TaskId,
        class: TaintClass,
        source: &str,
        now: i64,
    ) -> Result<TaintMutationOutcome> {
        if source.trim().is_empty() || source.chars().count() > 128 {
            return Err(ReasonCode::InputAmbiguous.into());
        }
        let task = self.executable(tenant, id)?;
        let newly_marked = self.mark_task(&task, class, source, now)?;
        let mut changed = self.propagate(tenant, id, &[class], now)?;
        changed.remove(id);
        let (task_taint_classes, task_taint_digest) = self.task_taint_classes(&task.task_id)?;
        Ok(TaintMutationOutcome {
            task_taint_classes,
            task_taint_digest,
            newly_marked,
            affected_reader_tasks: changed.into_iter().collect(),
        })
    }

    /// Import existing marks and publish writer marks before the transaction commits.
    pub fn attach_workspace(
        &mut self,
        tenant: &TenantId,
        id: &TaskId,
        storage: &WorkspaceStorageId,
        writable: bool,
        now: i64,
    ) -> Result<WorkspaceAttachOutcome> {
        let task = self.executable(tenant, id)?;
        let ws = storage.as_str();
        self.check_workspace(ws, Some(tenant))?;
        let sql =
            "SELECT EXISTS(SELECT 1 FROM workspace_attachments WHERE workspace_storage_id=? AND
                   mode='read_write' AND task_id<>?)";
        if writable
            && self
                .connection
                .query_row(sql, params![ws, id.as_str()], |r| r.get::<_, bool>(0))?
        {
            return Err(ReasonCode::TargetConflict.into());
        }
        let epoch: Option<String> = self
            .connection
            .query_row(
                "SELECT database_epoch FROM workspace_provenance WHERE workspace_storage_id=?",
                [ws],
                |r| r.get(0),
            )
            .optional()?;
        if epoch.as_deref() != Some(self.database_epoch()?.as_str()) {
            self.mark_workspace(tenant, ws, TaintClass::CrossSessionArtifact, None, now)?;
        }
        let mut gained = false;
        let marks = self.strings(
            "SELECT taint_class FROM workspace_taint_marks WHERE workspace_storage_id=?",
            ws,
        )?;
        if !marks.is_empty() {
            let source = hex::encode(FipsHasher.sha256(ws.as_bytes()));
            gained = self.mark_task(&task, TaintClass::CrossSessionArtifact, &source, now)?;
            for mark in marks {
                gained |= self.mark_task(
                    &task,
                    TaintClass::parse(&mark).map_err(|_| DENY)?,
                    &source,
                    now,
                )?;
            }
        }
        let sql = "INSERT INTO workspace_attachments VALUES (?,?,?,?,?) ON
                   CONFLICT(workspace_storage_id, task_id) DO UPDATE SET mode='read_write',
                   attached_at_ms=excluded.attached_at_ms WHERE excluded.mode='read_write' AND
                   mode='read_only'";
        self.writable()?.execute(
            sql,
            params![
                ws,
                tenant.as_str(),
                id.as_str(),
                if writable { "read_write" } else { "read_only" },
                now
            ],
        )?;
        let mut changed = BTreeSet::new();
        if gained || writable {
            let (classes, _) = self.task_taint_classes(&task.task_id)?;
            changed = self.propagate(tenant, id, &classes, now)?;
        }
        if gained {
            changed.insert(id.clone());
        }
        let (task_taint_classes, task_taint_digest) = self.task_taint_classes(&task.task_id)?;
        Ok(WorkspaceAttachOutcome {
            task_taint_classes,
            task_taint_digest,
            escalated_task_ids: changed.into_iter().collect(),
        })
    }

    /// Release the attachment only. Provenance and marks are permanent.
    pub fn detach_workspace(
        &mut self,
        tenant: &TenantId,
        id: &TaskId,
        storage: &WorkspaceStorageId,
    ) -> Result<()> {
        self.owned(tenant, id)?;
        self.check_workspace(storage.as_str(), Some(tenant))?;
        let sql =
            "DELETE FROM workspace_attachments WHERE workspace_storage_id=? AND tenant_id=? AND
                   task_id=?";
        self.writable()?
            .execute(sql, params![storage.as_str(), tenant.as_str(), id.as_str()])?;
        Ok(())
    }

    /// Pin an attempt's inspection, and the request's if approval is pending.
    pub fn bind_defense(
        &mut self,
        action: &Id,
        attempt: &Id,
        approval: Option<&Id>,
        b: DefenseBinding,
    ) -> Result<()> {
        let t = b.taint_set_digest.to_oags_string();
        let p = b.defense_policy_digest.to_oags_string();
        self.writable()?.execute(
            "INSERT INTO action_defense_bindings VALUES (?,?,?,?)",
            params![action.as_str(), attempt.as_str(), t, p],
        )?;
        if let Some(id) = approval {
            let sql = "INSERT INTO approval_defense_bindings (approval_id, taint_set_digest,
                       defense_policy_digest) VALUES (?,?,?)";
            self.writable()?.execute(sql, params![id.as_str(), t, p])?;
        }
        Ok(())
    }

    /// Missing or invalid inspection data cannot authorize dispatch.
    pub fn action_defense_binding(&self, action: &Id, attempt: &Id) -> Result<DefenseBinding> {
        let sql =
            "SELECT taint_set_digest, defense_policy_digest FROM action_defense_bindings WHERE
                   action_id=? AND attempt_id=?";
        DefenseBinding::parse(
            self.connection
                .query_row(sql, params![action.as_str(), attempt.as_str()], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?
                .ok_or(STALE)?,
        )
    }

    /// Read the inspected values and accepted hardware challenge version.
    pub fn approval_defense_binding(&self, id: &Id) -> Result<(DefenseBinding, u8)> {
        let sql = "SELECT taint_set_digest, defense_policy_digest, challenge_version FROM
                   approval_defense_bindings WHERE approval_id=?";
        let (pair, v) = self
            .connection
            .query_row(sql, [id.as_str()], |r| {
                Ok(((r.get(0)?, r.get(1)?), r.get(2)?))
            })
            .optional()?
            .ok_or(STALE)?;
        Ok((DefenseBinding::parse(pair)?, v))
    }

    /// Record the challenge actually verified with the approval.
    pub fn set_challenge_version(&mut self, id: &Id, v: u8) -> Result<()> {
        if self.writable()?.execute(
            "UPDATE approval_defense_bindings SET challenge_version=? WHERE approval_id=?",
            params![v, id.as_str()],
        )? != 1
        {
            return Err(STALE.into());
        }
        Ok(())
    }

    /// Verify stored settings on every read, including their canonical digest.
    pub fn effective_defense_policy(&self, tenant: &TenantId) -> Result<DefensePolicyState> {
        let sql = "SELECT policy_json, effective_policy_digest, policy_revision, updated_at_ms, database_epoch FROM
                   defense_policy_state WHERE tenant_id=?";
        let row = self
            .connection
            .query_row(sql, [tenant.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .optional()?;
        let (policy, expected, policy_revision, updated_at_ms) = match row {
            Some((_, _, r, _, epoch)) if epoch != self.database_epoch()? => (
                DefensePolicyV1::strict_default(),
                None,
                u64::try_from(r).map_err(|_| DENY)? + 1,
                0,
            ),
            Some((json, d, r, t, _)) => (
                serde_json::from_str(&json).map_err(|_| DENY)?,
                Some(d),
                u64::try_from(r).map_err(|_| DENY)?,
                t,
            ),
            None => (DefensePolicyV1::strict_default(), None, 0, 0),
        };
        let effective_policy_digest = policy.digest(|b| FipsHasher.sha256(b)).map_err(|_| DENY)?;
        if expected.is_some_and(|d| d != effective_policy_digest.to_oags_string()) {
            return Err(DENY.into());
        }
        Ok(DefensePolicyState {
            tenant_id: tenant.clone(),
            policy,
            effective_policy_digest,
            policy_revision,
            updated_at_ms,
        })
    }

    /// Read only pending changes that belong to this database epoch.
    pub fn pending_defense_policy(
        &self,
        tenant: &TenantId,
    ) -> Result<Option<(DefensePolicyState, u64)>> {
        let mut stmt = self.connection.prepare(
            "SELECT policy_json, policy_digest, policy_revision, receipt_seq, updated_at_ms
            FROM pending_defense_policy_changes WHERE tenant_id=? AND database_epoch=?",
        )?;
        let mut rows = stmt.query(params![tenant.as_str(), self.database_epoch()?])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let policy: DefensePolicyV1 =
            serde_json::from_str(&row.get::<_, String>(0)?).map_err(|_| DENY)?;
        let digest = policy.digest(|b| FipsHasher.sha256(b)).map_err(|_| DENY)?;
        let revision = u64::try_from(row.get::<_, i64>(2)?).map_err(|_| DENY)?;
        let current = self.effective_defense_policy(tenant)?;
        if digest.to_oags_string() != row.get::<_, String>(1)?
            || current.policy_revision.checked_add(1) != Some(revision)
            || !policy.is_relaxation_from(&current.policy)
        {
            return Err(DENY.into());
        }
        Ok(Some((
            DefensePolicyState {
                tenant_id: tenant.clone(),
                policy,
                effective_policy_digest: digest,
                policy_revision: revision,
                updated_at_ms: row.get(4)?,
            },
            u64::try_from(row.get::<_, i64>(3)?).map_err(|_| DENY)?,
        )))
    }

    /// Reserve the next revision without making it effective.
    pub fn stage_defense_policy(&mut self, next: &DefensePolicyState, seq: u64) -> Result<()> {
        let tenant = &next.tenant_id;
        let epoch = self.database_epoch()?;
        self.writable()?.execute(
            "DELETE FROM pending_defense_policy_changes WHERE tenant_id=? AND database_epoch<>?",
            params![tenant.as_str(), epoch],
        )?;
        if self.pending_defense_policy(tenant)?.is_some() {
            return Err(DENY.into());
        }
        self.invalidate_relaxations(tenant, next.updated_at_ms)?;
        self.writable()?.execute(
            "INSERT INTO pending_defense_policy_changes VALUES (?,?,?,?,?,?,?)",
            params![
                tenant.as_str(),
                serde_json::to_string(&next.policy).map_err(|_| DENY)?,
                next.effective_policy_digest.to_oags_string(),
                crate::records::integer(next.policy_revision)?,
                epoch,
                crate::records::integer(seq)?,
                next.updated_at_ms
            ],
        )?;
        Ok(())
    }

    /// Advance the inspected revision and retire every outstanding challenge.
    pub fn advance_defense_policy(
        &mut self,
        current: &DefensePolicyState,
        policy: DefensePolicyV1,
        now: i64,
    ) -> Result<DefensePolicyState> {
        let tenant = &current.tenant_id;
        if self.effective_defense_policy(tenant)? != *current {
            return Err(DENY.into());
        }
        let digest = policy.digest(|b| FipsHasher.sha256(b)).map_err(|_| DENY)?;
        let revision = current.policy_revision.checked_add(1).ok_or(DENY)?;
        let sql = "INSERT INTO defense_policy_state VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id) DO
                   UPDATE SET policy_json=excluded.policy_json,
                   effective_policy_digest=excluded.effective_policy_digest,
                   policy_revision=excluded.policy_revision, database_epoch=excluded.database_epoch, updated_at_ms=excluded.updated_at_ms";
        self.writable()?.execute(
            sql,
            params![
                tenant.as_str(),
                serde_json::to_string(&policy).map_err(|_| DENY)?,
                digest.to_oags_string(),
                crate::records::integer(revision)?,
                self.database_epoch()?,
                now
            ],
        )?;
        self.writable()?.execute(
            "DELETE FROM pending_defense_policy_changes WHERE tenant_id=?",
            [tenant.as_str()],
        )?;
        self.invalidate_relaxations(tenant, now)?;
        self.effective_defense_policy(tenant)
    }

    /// Persist a fresh challenge.
    pub fn insert_relaxation(&mut self, c: &RelaxationRecord) -> Result<()> {
        self.writable()?.execute(
            "INSERT INTO defense_relaxation_challenges VALUES (?,?,?,?,?,?,?,?,?,?,NULL)",
            params![
                c.challenge_id,
                c.tenant_id.as_str(),
                c.old_policy_digest.to_oags_string(),
                c.new_policy_digest.to_oags_string(),
                crate::records::integer(c.policy_revision)?,
                c.nonce,
                c.ledger_id,
                c.database_epoch,
                c.created_at_ms,
                c.expires_at_ms
            ],
        )?;
        Ok(())
    }

    /// Retrieve a challenge, including its consumption state.
    pub fn relaxation(&self, id: &str) -> Result<Option<RelaxationRecord>> {
        let mut statement = self.connection.prepare(
            "SELECT tenant_id, old_policy_digest, new_policy_digest, policy_revision,
                    nonce, ledger_id, database_epoch, created_at_ms, expires_at_ms, consumed_at_ms
             FROM defense_relaxation_challenges WHERE challenge_id=?",
        )?;
        let mut rows = statement.query([id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let text = |i| row.get::<_, String>(i);
        Ok(Some(RelaxationRecord {
            challenge_id: id.to_owned(),
            tenant_id: TenantId::parse(&text(0)?).map_err(|_| DENY)?,
            old_policy_digest: DefensePolicyDigest::parse_oags(&text(1)?).map_err(|_| DENY)?,
            new_policy_digest: DefensePolicyDigest::parse_oags(&text(2)?).map_err(|_| DENY)?,
            policy_revision: u64::try_from(row.get::<_, i64>(3)?).map_err(|_| DENY)?,
            nonce: text(4)?,
            ledger_id: text(5)?,
            database_epoch: text(6)?,
            created_at_ms: row.get(7)?,
            expires_at_ms: row.get(8)?,
            consumed_at_ms: row.get(9)?,
        }))
    }

    /// Consume exactly one outstanding challenge.
    pub fn consume_relaxation(&mut self, id: &str, now: i64) -> Result<()> {
        let sql =
            "UPDATE defense_relaxation_challenges SET consumed_at_ms=? WHERE challenge_id=? AND
                   consumed_at_ms IS NULL";
        if self.writable()?.execute(sql, params![now, id])? != 1 {
            return Err(DENY.into());
        }
        Ok(())
    }

    /// Invalidate all remaining requests for this tenant.
    pub fn invalidate_relaxations(&mut self, tenant: &TenantId, now: i64) -> Result<()> {
        let sql = "UPDATE defense_relaxation_challenges SET consumed_at_ms=? WHERE tenant_id=? AND
                   consumed_at_ms IS NULL";
        self.writable()?
            .execute(sql, params![now, tenant.as_str()])?;
        Ok(())
    }
}
