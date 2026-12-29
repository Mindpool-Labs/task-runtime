//! Authenticated harness sessions and durable task containment.
use crate::{
    error::from_reason,
    runtime::{principal_actor, Principal, Runtime},
};
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_types::{
    BootSessionEpoch, DatabaseEpoch, SessionId, Sha256Digest, SinkholeBoundsV1,
    SinkholeCloseReason, TaskId, TenantId,
};
use task_runtime_core::{
    error::RuntimeError, ids::Id, motion::StopReason, reason::ReasonCode,
    records::task_run::TaskRun, roles::Role,
};
pub use task_runtime_store::{
    SessionRecord, SessionSinkholeRecord, SessionTombstoneRecord, SinkholeQuotaLimits,
    TaskQuarantineRecord,
};
use task_runtime_store::{StoreError, Tx};

/// Result of a committed sinkhole escalation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkholeEscalationOutcome {
    /// True when delivery and critic teardown were confirmed.
    pub drain_complete: bool,
}

const DENY: ReasonCode = ReasonCode::AuthorityDenied;
fn local(id: &str) -> Result<Id, RuntimeError> {
    Id::parse(id).map_err(from_reason)
}
fn active(
    tx: &Tx<'_>,
    peer: &Principal,
    tenant: &TenantId,
    id: &SessionId,
    boot: &BootSessionEpoch,
) -> Result<SessionRecord, StoreError> {
    let s = tx.get_session(id)?.ok_or(DENY)?;
    if &s.tenant_id != tenant
        || s.peer_uid != peer.uid
        || &s.boot_session_epoch != boot
        || s.database_epoch.as_str() != tx.database_epoch()?
        || s.closed_cleanly_at_ms.is_some()
        || s.contained_at_ms.is_some()
    {
        return Err(DENY.into());
    }
    tx.require_task_execution(&Id::parse(s.task_id.as_str())?)?;
    Ok(s)
}

impl Runtime {
    /// Read the indexed creation time while admitting a session.
    pub fn task_created_at_ms(&self, task: &Id) -> Result<Option<i64>, RuntimeError> {
        self.read(|tx| tx.task_created_at_ms(task))
    }

    /// Check for a durable task-wide fence.
    pub fn is_task_quarantined(&self, task: &Id) -> Result<bool, RuntimeError> {
        self.read(|tx| tx.is_task_contained_or_quarantined(task))
    }

    /// Trusted host only. Fence one session without revoking task authority.
    pub fn record_session_only_tombstone(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        session: &SessionId,
        reason: &str,
        actor: &str,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        let now = self.session_time()?;
        self.immediate(|tx| {
            tx.record_session_only_tombstone(tenant, task, session, reason, actor, now)
        })
    }

    /// Trusted host only. Revoke matching grant lineages and deliver their teardown work.
    pub async fn revoke_active_grants_scoped(
        &self,
        org_id: &str,
        task_ids: &[Id],
        reason: &str,
        actor: &str,
    ) -> Result<usize, RuntimeError> {
        self.refuse_while_restoring()?;
        if [reason, actor]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256)
        {
            return Err(from_reason(DENY));
        }
        // A slow teardown or an unreadable record must not delay another stop.
        for id in task_ids {
            self.stop_task_motion_for_org(id, org_id, StopReason::GrantRevoked);
        }
        let now = self.time()?.instant;
        let mut failure = None;
        let mut count = 0;
        let mut pending = Vec::new();
        for id in task_ids {
            let result = self.immediate(|tx| {
                if !tx
                    .get_task(id)?
                    .is_some_and(|t| t.org_id.as_str() == org_id)
                {
                    return Ok(None);
                }
                let mut grants = Vec::new();
                for grant in tx.list_task_grants(id)? {
                    if grant.org_id.as_str() == org_id
                        && grant.task_id == *id
                        && !tx.is_tombstoned(&grant.grant_id)?
                    {
                        tx.revoke_lineage(&grant.grant_id, actor, now)?;
                        grants.push(grant.grant_id);
                    }
                }
                Ok(Some(grants))
            });
            let grants = match result {
                Ok(Some(grants)) => grants,
                Ok(None) => continue,
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            };
            count += grants.len();
            for grant in &grants {
                self.inner.gateway.revoke(grant);
            }
            pending.push(id);
        }
        // Commit all local revocations before waiting for external delivery.
        // A timed-out delivery stays queued for the next attempt.
        for id in pending {
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.drain_task_revocations(id),
            )
            .await
            .unwrap_or_else(|_| Err(from_reason(ReasonCode::DependencyUnavailable)));
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(count), Err)
    }

    /// The epoch that the trusted host must use for sessions on this runtime.
    pub fn boot_session_epoch(&self) -> &BootSessionEpoch {
        &self.inner.boot_session_epoch
    }

    fn session_time(&self) -> Result<i64, RuntimeError> {
        i64::try_from(self.time()?.instant.unix_ms()).map_err(|_| from_reason(DENY))
    }
    async fn harness_subject(
        &self,
        p: &Principal,
        tenant: &TenantId,
    ) -> Result<Option<String>, RuntimeError> {
        self.refuse_while_restoring()?;
        let map = self
            .inner
            .adapters
            .identity
            .role_map()
            .await
            .map_err(from_reason)?;
        let entry = map
            .entry(p.uid)
            .ok_or_else(|| from_reason(ReasonCode::AuthPeerUnmapped))?;
        if !entry.roles.contains(&Role::HarnessBridge)
            || !entry.org_ids.contains(&local(tenant.as_str())?)
        {
            return Err(from_reason(ReasonCode::AuthRoleDenied));
        }
        Ok(entry.person_subject.clone())
    }
    /// Trusted host only. Recover crashed sessions and return all fences before accepting connections.
    pub async fn quarantine_unresolved_prior_boot_sessions(
        &self,
        current_boot_epoch: &BootSessionEpoch,
    ) -> Result<Vec<SessionTombstoneRecord>, RuntimeError> {
        self.refuse_while_restoring()?;
        if current_boot_epoch != self.boot_session_epoch() {
            return Err(from_reason(DENY));
        }
        let now = self.time()?.instant;
        let now_ms = i64::try_from(now.unix_ms()).map_err(|_| from_reason(DENY))?;
        let tasks = self.read(|tx| tx.unresolved_session_tasks(current_boot_epoch))?;
        let mut failure = None;
        for id in tasks {
            // Commit each fence and its revocations together. Continue after a damaged task
            // so healthy tasks are secured even when startup must report an error.
            if let Err(error) = self.immediate(|tx| {
                if tx.recover_task_sessions(&id, current_boot_epoch, now_ms)? {
                    for grant in tx.list_task_grants(&id)? {
                        tx.revoke_lineage(&grant.grant_id, "runtime", now)?;
                    }
                }
                Ok(())
            }) {
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.list_session_tombstones().await
    }
    /// Bind a unique session to the task initiator and this boot.
    pub async fn open_session(
        &self,
        principal: &Principal,
        tenant_id: &TenantId,
        task_id: &TaskId,
        boot_session_epoch: &BootSessionEpoch,
    ) -> Result<SessionRecord, RuntimeError> {
        let person = self.harness_subject(principal, tenant_id).await?;
        let id = local(task_id.as_str())?;
        let mut random = [0; 16];
        FipsCsprng
            .fill_bytes(&mut random)
            .map_err(|_| from_reason(ReasonCode::DependencyUnavailable))?;
        let now = self.session_time()?;
        self.immediate(|tx| {
            let task = tx.get_task(&id)?.ok_or(DENY)?;
            if task.org_id.as_str() != tenant_id.as_str()
                || task.state.is_terminal()
                || task.cancel_requested_at.is_some()
                || (task.initiator_subject != principal_actor(principal)
                    && person.as_deref() != Some(task.initiator_subject.as_str()))
                || boot_session_epoch != self.boot_session_epoch()
            {
                return Err(DENY.into());
            }
            if let Some(reason) = crate::admission::open_quarantine_reason(tx, &id)? {
                return Err(reason.into());
            }
            let s = SessionRecord {
                session_id: SessionId::parse(&format!("sess_{}", hex::encode(random)))
                    .map_err(|_| DENY)?,
                tenant_id: tenant_id.clone(),
                task_id: task_id.clone(),
                peer_uid: principal.uid,
                database_epoch: DatabaseEpoch::parse(&tx.database_epoch()?).map_err(|_| DENY)?,
                boot_session_epoch: boot_session_epoch.clone(),
                opened_at_ms: now,
                closed_cleanly_at_ms: None,
                contained_at_ms: None,
            };
            tx.insert_session(&s)?;
            Ok(s)
        })
    }
    /// Authenticate an existing connection against the current epochs and fences.
    pub async fn validate_active_session(
        &self,
        principal: &Principal,
        tenant_id: &TenantId,
        session_id: &SessionId,
        boot_session_epoch: &BootSessionEpoch,
    ) -> Result<SessionRecord, RuntimeError> {
        let person = self.harness_subject(principal, tenant_id).await?;
        self.read(|tx| {
            let s = active(tx, principal, tenant_id, session_id, boot_session_epoch)?;
            let task = tx.get_task(&Id::parse(s.task_id.as_str())?)?.ok_or(DENY)?;
            if task.state.is_terminal()
                || task.cancel_requested_at.is_some()
                || (task.initiator_subject != principal_actor(principal)
                    && person.as_deref() != Some(task.initiator_subject.as_str()))
            {
                return Err(DENY.into());
            }
            Ok(s)
        })
    }
    /// Record an orderly disconnect only for the authenticated peer.
    pub async fn close_session_cleanly(
        &self,
        principal: &Principal,
        tenant_id: &TenantId,
        session_id: &SessionId,
        boot_session_epoch: &BootSessionEpoch,
    ) -> Result<(), RuntimeError> {
        self.harness_subject(principal, tenant_id).await?;
        let now = self.session_time()?;
        self.immediate(|tx| {
            active(tx, principal, tenant_id, session_id, boot_session_epoch)?;
            tx.close_session_cleanly(session_id, now)
        })
    }
    /// Trusted host only. Fence a session even after a racing close. Retries keep the first cause.
    pub async fn commit_session_tombstone(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        session_id: &SessionId,
        reason: &str,
        contained_by: &str,
        boot_session_epoch: &BootSessionEpoch,
    ) -> Result<SessionTombstoneRecord, RuntimeError> {
        self.commit_session_tombstone_with_close_reason(
            tenant_id,
            task_id,
            session_id,
            reason,
            contained_by,
            boot_session_epoch,
            SinkholeCloseReason::OperatorEscalated,
        )
        .await
    }

    /// Trusted host only. Fence a session with an explicit observation close reason.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_session_tombstone_with_close_reason(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        session_id: &SessionId,
        reason: &str,
        contained_by: &str,
        boot_session_epoch: &BootSessionEpoch,
        close_reason: SinkholeCloseReason,
    ) -> Result<SessionTombstoneRecord, RuntimeError> {
        self.refuse_while_restoring()?;
        let id = local(task_id.as_str())?;
        if [reason, contained_by]
            .iter()
            .any(|v| v.trim().is_empty() || v.len() > 256)
            || boot_session_epoch != self.boot_session_epoch()
        {
            return Err(from_reason(DENY));
        }
        let target = |tx: &Tx<'_>| -> Result<SessionRecord, StoreError> {
            let s = tx.get_session(session_id)?.ok_or(DENY)?;
            if &s.tenant_id != tenant_id
                || &s.task_id != task_id
                || &s.boot_session_epoch != boot_session_epoch
                || s.database_epoch.as_str() != tx.database_epoch()?
                || tx.task_created_database_epoch(&id)?.as_deref()
                    != Some(s.database_epoch.as_str())
            {
                return Err(DENY.into());
            }
            Ok(s)
        };
        // Wake a pending first write before waiting for the handoff lock it holds.
        self.read(target)?;
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        let _guard = self.handoff(&id).lock_owned().await;
        let now = self.session_time()?;
        let fence = self.immediate(|tx| {
            let s = target(tx)?;
            tx.insert_or_get_session_tombstone_with_close_reason(
                &s,
                reason,
                contained_by,
                boot_session_epoch,
                now,
                close_reason,
            )
        })?;
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        Ok(fence)
    }
    /// Trusted host only. Record completion while retaining the permanent fence.
    pub async fn mark_session_tombstone_contained(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        let now = self.session_time()?;
        self.immediate(|tx| tx.mark_session_tombstone_contained(tenant_id, session_id, now))
    }
    /// Trusted host only. Read all durable fences.
    pub async fn list_session_tombstones(
        &self,
    ) -> Result<Vec<SessionTombstoneRecord>, RuntimeError> {
        self.read(|tx| tx.list_session_tombstones())
    }
    /// Stop motion, revoke all grant lineages and cancel under tenant administrator authority.
    pub async fn contain_task_as_admin(
        &self,
        principal: &Principal,
        tenant_id: &TenantId,
        task_id: &Id,
    ) -> Result<TaskRun, RuntimeError> {
        self.refuse_while_restoring()?;
        let person = self
            .authorize(
                principal,
                Role::RuntimeAdministrator,
                &local(tenant_id.as_str())?,
            )
            .await?;
        let task = self
            .read(|tx| tx.get_task(task_id))?
            .ok_or_else(|| from_reason(DENY))?;
        if task.org_id.as_str() != tenant_id.as_str() {
            return Err(from_reason(DENY));
        }
        self.stop_if_present(task_id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(task_id);
        let guard = self.handoff(task_id).lock_owned().await;
        let actor = principal_actor(principal);
        let now = self.time_or(task.updated_at);
        let grants = self.immediate(|tx| {
            tx.quarantine_task(
                &TaskId::parse(task_id.as_str()).map_err(|_| DENY)?,
                tenant_id,
                "admin_containment",
                &actor,
                self.boot_session_epoch(),
                i64::try_from(now.unix_ms()).map_err(|_| DENY)?,
            )?;
            let grants = tx.list_task_grants(task_id)?;
            for grant in &grants {
                tx.revoke_lineage(&grant.grant_id, &actor, now)?;
            }
            Ok(grants)
        })?;
        for grant in grants {
            self.inner.gateway.revoke(&grant.grant_id);
        }
        self.stop_if_present(task_id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(task_id);
        let mut attempts = 0;
        let result = loop {
            attempts += 1;
            match self.cancel_authorized(&actor, self.load_task(task_id)?, person.clone()) {
                Err(e) if e.reason_code == ReasonCode::StaleStateVersion && attempts < 3 => {
                    continue
                }
                result => break result,
            }
        };
        drop(guard);
        self.drain_task_revocations(task_id).await?;
        result
    }

    /// Trusted host only. Durably quarantine a task, revoke grants, and stop live motion/MCP
    /// even when no harness session row is open for the task.
    pub async fn quarantine_task_for_defense(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        reason: &str,
        actor: &str,
    ) -> Result<(), RuntimeError> {
        let id = self
            .quarantine_for_host(
                tenant_id,
                task_id,
                reason,
                actor,
                SinkholeCloseReason::OperatorEscalated,
            )
            .await?;
        let _ = self.drain_task_revocations(&id).await;
        Ok(())
    }

    /// Trusted host only. End observation and drain this task's revoked authority.
    pub async fn quarantine_task_for_sinkhole_escalation(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        reason: &str,
        actor: &str,
        close_reason: SinkholeCloseReason,
    ) -> Result<SinkholeEscalationOutcome, RuntimeError> {
        let id = self
            .quarantine_for_host(tenant_id, task_id, reason, actor, close_reason)
            .await?;
        let drain_complete = self.drain_task_revocations(&id).await.is_ok();
        Ok(SinkholeEscalationOutcome { drain_complete })
    }

    async fn quarantine_for_host(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        reason: &str,
        actor: &str,
        close: SinkholeCloseReason,
    ) -> Result<Id, RuntimeError> {
        self.refuse_while_restoring()?;
        if [reason, actor]
            .iter()
            .any(|v| v.trim().is_empty() || v.len() > 256)
        {
            return Err(from_reason(DENY));
        }
        let id = local(task_id.as_str())?;
        let task = self
            .read(|tx| tx.get_task(&id))?
            .ok_or_else(|| from_reason(DENY))?;
        if task.org_id.as_str() != tenant_id.as_str() {
            return Err(from_reason(DENY));
        }
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        let guard = self.handoff(&id).lock_owned().await;
        let now = self.time_or(task.updated_at);
        let now_ms = i64::try_from(now.unix_ms()).map_err(|_| from_reason(DENY))?;
        let grants = self.immediate(|tx| {
            let live_task = tx.get_task(&id)?.ok_or(DENY)?;
            if live_task.org_id.as_str() != tenant_id.as_str() {
                return Err(DENY.into());
            }
            tx.quarantine_task_with_close_reason(
                task_id,
                tenant_id,
                reason,
                actor,
                self.boot_session_epoch(),
                now_ms,
                close,
            )?;
            let grants = tx.list_task_grants(&id)?;
            for grant in &grants {
                tx.revoke_lineage(&grant.grant_id, actor, now)?;
            }
            Ok(grants)
        })?;
        for grant in grants {
            self.inner.gateway.revoke(&grant.grant_id);
        }
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        drop(guard);
        Ok(id)
    }

    /// Trusted host only. Fence execution before starting bounded observation.
    #[allow(clippy::too_many_arguments)]
    pub async fn engage_session_sinkhole(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        session: &SessionId,
        reason: &str,
        engaged_by: &str,
        boot: &BootSessionEpoch,
        bounds: &SinkholeBoundsV1,
        limits: SinkholeQuotaLimits,
    ) -> Result<SessionSinkholeRecord, RuntimeError> {
        self.refuse_while_restoring()?;
        if boot != self.boot_session_epoch()
            || [reason, engaged_by]
                .iter()
                .any(|v| v.trim().is_empty() || v.len() > 256)
        {
            return Err(from_reason(DENY));
        }
        bounds.validate().map_err(|_| from_reason(DENY))?;
        limits.validate().map_err(crate::error::from_store)?;
        let id = local(task.as_str())?;
        self.read(|tx| {
            tx.require_task_execution(&id)?;
            let s = tx.get_active_session_for_task(task)?.ok_or(DENY)?;
            if &s.session_id != session
                || &s.tenant_id != tenant
                || &s.boot_session_epoch != boot
                || s.database_epoch.as_str() != tx.database_epoch()?
            {
                return Err(DENY.into());
            }
            tx.check_sinkhole_quota(tenant, task, session, limits)
        })?;
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        let guard = self.handoff(&id).lock_owned().await;
        let now = self.time()?.instant;
        let now_ms = i64::try_from(now.unix_ms()).map_err(|_| from_reason(DENY))?;
        let grants = self.immediate(|tx| {
            tx.engage_session_sinkhole(
                tenant, task, session, reason, engaged_by, boot, bounds, limits, now_ms,
            )?;
            let grants = tx.list_task_grants(&id)?;
            for grant in &grants {
                tx.revoke_lineage(&grant.grant_id, engaged_by, now)?;
            }
            Ok(grants)
        })?;
        for grant in grants {
            self.inner.gateway.revoke(&grant.grant_id);
        }
        self.stop_if_present(&id, StopReason::Cancelled);
        self.inner.gateway.revoke_task(&id);
        drop(guard);
        self.drain_task_revocations(&id).await?;
        self.read(|tx| {
            let record = tx.get_session_sinkhole(session)?.ok_or(DENY)?;
            if record.escalated_at_ms.is_some() || tx.has_session_tombstone(session)? {
                return Err(DENY.into());
            }
            Ok(record)
        })
    }

    /// Trusted host only. Attach immutable evidence to a closed observation.
    pub async fn record_sinkhole_capture_digest(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        digest: Option<&Sha256Digest>,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        self.immediate(|tx| tx.record_sinkhole_capture_digest(tenant_id, session_id, digest))
    }
    /// Trusted host only. Read a session's observation state.
    pub async fn get_session_sinkhole(
        &self,
        id: &SessionId,
    ) -> Result<Option<SessionSinkholeRecord>, RuntimeError> {
        self.read(|tx| tx.get_session_sinkhole(id))
    }
    /// Trusted host only. List observations, optionally scoped to one tenant.
    pub async fn list_session_sinkholes(
        &self,
        tenant: Option<&TenantId>,
    ) -> Result<Vec<SessionSinkholeRecord>, RuntimeError> {
        self.read(|tx| tx.list_session_sinkholes(tenant))
    }
    /// Trusted host only. Check for a permanent fence.
    pub async fn has_session_tombstone(&self, id: &SessionId) -> Result<bool, RuntimeError> {
        self.read(|tx| tx.has_session_tombstone(id))
    }
}
