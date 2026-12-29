//! Authenticated harness sessions and durable task containment.
use crate::{
    error::from_reason,
    runtime::{principal_actor, Principal, Runtime},
};
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_types::{BootSessionEpoch, DatabaseEpoch, SessionId, TaskId, TenantId};
use task_runtime_core::{
    error::RuntimeError, ids::Id, motion::StopReason, reason::ReasonCode,
    records::task_run::TaskRun, roles::Role,
};
pub use task_runtime_store::{SessionRecord, SessionTombstoneRecord, TaskQuarantineRecord};
use task_runtime_store::{StoreError, Tx};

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
        let now = self.session_time()?;
        self.immediate(|tx| tx.quarantine_unresolved_prior_boot_sessions(current_boot_epoch, now))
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
            tx.insert_or_get_session_tombstone(&s, reason, contained_by, boot_session_epoch, now)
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
        self.drain_revocations().await?;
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
            tx.quarantine_task(
                task_id,
                tenant_id,
                reason,
                actor,
                self.boot_session_epoch(),
                now_ms,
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
        self.drain_revocations().await?;
        Ok(())
    }
}
