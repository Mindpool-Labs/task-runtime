//! Runtime-issued channel capabilities and bounded delegation.
use crate::{
    error::from_reason,
    ids::mint,
    runtime::{Inner, Principal, Runtime},
};
use std::sync::{Arc, Weak};
use task_runtime_core::{
    canonical,
    digest::Digest,
    error::RuntimeError,
    ids::Id,
    instant::Instant,
    reason::ReasonCode,
    records::grant::{
        AuthorityGrant, BudgetValues, DelegatedApproval, Delegation, DelegationLineage,
    },
    roles::Role,
};
use task_runtime_store::{KeyPart, ObjectKind, ObjectRef, RevocationWork, StoreError, Tx};
type Result<T> = std::result::Result<T, RuntimeError>;

/// An opaque capability. Only a local issuer or a successful spawn can obtain it.
#[derive(Clone)]
pub struct GrantChannel {
    runtime: Weak<Inner>,
    pub(crate) org_id: Id,
    pub(crate) grant_id: Id,
    pub(crate) subject: String,
}
/// The caller chooses only the restrictions. All identity fields come from the runtime.
#[derive(Clone, serde::Serialize)]
pub struct ChildRequest {
    /// Allowed methods.
    pub actions: Vec<String>,
    /// Exact targets.
    pub targets: Vec<String>,
    /// Allowed context classes.
    pub context_limits: Vec<String>,
    /// Units transferred to the new owner.
    pub budget_limits: BudgetValues,
    /// Minimum approval.
    pub approval: DelegatedApproval,
    /// Inclusive validity start.
    pub not_before: Instant,
    /// Exclusive expiry.
    pub expires_at: Instant,
    /// Further delegation limits.
    pub delegation: Delegation,
}
fn transfer_evidence(
    tx: &mut Tx<'_>,
    g: &AuthorityGrant,
    now: Instant,
    issued: bool,
) -> std::result::Result<(), StoreError> {
    let l = g.lineage.as_ref().ok_or(ReasonCode::GrantMissing)?;
    let text = |id: &Id| KeyPart::Text(id.as_str().to_owned());
    let mut append = |kind, table, keys| {
        crate::runtime::chain(
            tx,
            kind,
            ObjectRef::new(table, keys)?,
            "runtime",
            None,
            now,
            None,
        )
    };
    if issued {
        append(
            "grant.issued",
            ObjectKind::Grants,
            vec![text(&g.grant_id), KeyPart::Integer(g.grant_version)],
        )?;
    }
    append(
        if issued {
            "delegation.transferred"
        } else {
            "delegation.reclaimed"
        },
        ObjectKind::Reservations,
        vec![text(&g.grant_id)],
    )?;
    for id in [&l.parent_grant_id, &g.grant_id] {
        append(
            "ledger.updated",
            ObjectKind::Ledgers,
            vec![text(&g.org_id), text(id)],
        )?;
    }
    Ok(())
}

impl Runtime {
    /// Reconcile both directions once per process before granting authority.
    pub(crate) async fn reconcile_revocations(&self) -> Result<()> {
        self.inner
            .lineage_ready
            .get_or_try_init(|| async {
                let source = &self.inner.adapters.revocation;
                for (id, local) in self.read(|tx| tx.grant_statuses())? {
                    if local {
                        if !matches!(source.is_revoked(&id).await, Ok(true)) {
                            self.immediate(|tx| tx.queue_revocation(&id, 0, RevocationWork::Push))?;
                        }
                    } else if matches!(source.is_revoked(&id).await, Ok(true)) {
                        let now = self.time()?.instant;
                        self.immediate(|tx| tx.revoke_lineage(&id, "external", now))?;
                        let g = self.load_grant(&id)?;
                        self.stop_if_present(
                            &g.task_id,
                            task_runtime_core::motion::StopReason::GrantRevoked,
                        );
                    }
                }
                Ok::<(), RuntimeError>(())
            })
            .await
            .map(|_| ())
    }

    // No task lock or database transaction may be held across critic teardown.
    pub(crate) async fn drain_revocations(&self) -> Result<()> {
        self.deliver_revocations(self.read(|tx| tx.pending_revocations())?)
            .await?;
        Ok(())
    }

    /// Deliver only this task's work and stop critics even without a grant lineage.
    pub async fn drain_task_revocations(&self, task_id: &Id) -> Result<()> {
        self.refuse_while_restoring()?;
        let snapshot = || self.read(|tx| tx.pending_revocations_for_task(task_id));
        for _ in 0..4 {
            let mut failed = self.deliver_revocations(snapshot()?).await?;
            for (name, epoch) in self.read(|tx| tx.governed_keys())? {
                if name == task_id.as_str() && self.stop_children(task_id, epoch).await.is_err() {
                    failed = true;
                }
            }
            if failed {
                break;
            }
            // A lease check can enqueue run teardown while an adapter is awaiting a stop.
            if snapshot()?.is_empty() {
                return Ok(());
            }
        }
        Err(from_reason(ReasonCode::DependencyUnavailable))
    }

    // Return whether any delivery failed. Only successful deliveries are acknowledged.
    async fn deliver_revocations(&self, work: Vec<(Id, u64, RevocationWork)>) -> Result<bool> {
        let mut failed = false;
        for (id, epoch, operation) in work {
            let done = match operation {
                RevocationWork::Push => self.inner.adapters.revocation.revoke(&id).await.is_ok(),
                RevocationWork::Run => {
                    self.signal_epoch(&id, Some(epoch));
                    self.stop_children(&id, epoch).await.is_ok()
                }
                RevocationWork::Subtree => {
                    let Ok(g) = self.load_grant(&id) else {
                        failed = true;
                        continue;
                    };
                    self.stop_subtree_children(&g.task_id, epoch, &g)
                        .await
                        .is_ok()
                }
            };
            if done {
                self.immediate(|tx| tx.finish_revocation(&id, epoch, operation))?;
            } else {
                failed = true;
            }
        }
        Ok(failed)
    }

    pub(crate) fn channel_for(&self, g: &AuthorityGrant) -> GrantChannel {
        GrantChannel {
            runtime: Arc::downgrade(&self.inner),
            org_id: g.org_id.clone(),
            grant_id: g.grant_id.clone(),
            subject: g.subject.clone(),
        }
    }
    /// Bind a local issuer to a root. Children cannot be selected by identifier.
    pub async fn root_channel(&self, principal: &Principal, id: &Id) -> Result<GrantChannel> {
        self.refuse_while_restoring()?;
        let g = self.load_grant(id)?;
        self.authorize(principal, Role::Issuer, &g.org_id).await?;
        if g.lineage.is_some() || !g.bounded_tree() {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let _lock = self.handoff(&g.task_id).lock_owned().await;
        self.sync_lineage(&g).await?;
        Ok(self.channel_for(&g))
    }
    pub(crate) fn load_grant(&self, id: &Id) -> Result<AuthorityGrant> {
        self.read(|tx| tx.current_grant(id))?
            .ok_or_else(|| from_reason(ReasonCode::GrantMissing))
    }
    pub(crate) fn pinned(&self, c: &GrantChannel) -> Result<AuthorityGrant> {
        if !c.runtime.ptr_eq(&Arc::downgrade(&self.inner)) {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let g = self.load_grant(&c.grant_id)?;
        if g.subject != c.subject || g.org_id != c.org_id {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        Ok(g)
    }
    /// Caller holds the task handoff lock. Never await with a SQLite snapshot.
    pub(crate) async fn sync_lineage(&self, g: &AuthorityGrant) -> Result<()> {
        self.reconcile_revocations().await?;
        let source = &self.inner.adapters.revocation;
        for id in g.effective_lineage_path() {
            if source.is_revoked(&id).await.map_err(from_reason)? {
                let now = self.time()?.instant;
                self.immediate(|tx| tx.revoke_lineage(&id, "external", now))?;
                self.stop_if_present(
                    &g.task_id,
                    task_runtime_core::motion::StopReason::GrantRevoked,
                );
                self.inner.gateway.revoke(&id);
            }
        }
        self.immediate(|tx| tx.check_lineage(g))
    }
    /// Check live inputs just before a reservation or irreversible handoff.
    pub(crate) async fn admit_grant(&self, g: &AuthorityGrant) -> Result<()> {
        if g.lineage.is_some() {
            let path = g
                .effective_lineage_path()
                .iter()
                .map(|id| self.load_grant(id))
                .collect::<Result<Vec<_>>>()?;
            task_runtime_core::records::grant::verify_grant_chain(&path).map_err(from_reason)?;
        }
        if g.bounded_tree() {
            let source = &self.inner.adapters;
            let policy = source
                .policy
                .current(&g.org_id)
                .await
                .map_err(from_reason)?;
            g.check_delegation_policy(&policy).map_err(from_reason)?;
            if source
                .revocation
                .version(&g.org_id)
                .await
                .map_err(from_reason)?
                != g.revocation_version
            {
                return Err(from_reason(ReasonCode::GrantRevoked));
            }
            let task = self.load_task(&g.task_id)?;
            self.check_context_classes(&task, g)?;
            if !task.grant_ids.contains(g.root_id()) {
                return Err(from_reason(ReasonCode::GrantRevoked));
            }
        }
        self.sync_lineage(g).await?;
        if g.bounded_tree() {
            let now = self.time()?.instant;
            if now < g.not_before || now >= g.expires_at {
                return Err(from_reason(ReasonCode::GrantExpired));
            }
        }
        Ok(())
    }
    /// Mint and transfer in one serialized admission.
    pub async fn spawn_child(
        &self,
        channel: &GrantChannel,
        request: &ChildRequest,
        key: &str,
    ) -> Result<(AuthorityGrant, GrantChannel)> {
        self.issue_child(channel, request, key, None).await
    }
    /// Replace a direct child. Old authority is revoked even when it has no children.
    pub async fn reissue_child(
        &self,
        channel: &GrantChannel,
        old: &Id,
        request: &ChildRequest,
        key: &str,
    ) -> Result<(AuthorityGrant, GrantChannel)> {
        self.issue_child(channel, request, key, Some(old)).await
    }
    async fn issue_child(
        &self,
        channel: &GrantChannel,
        request: &ChildRequest,
        key: &str,
        replace: Option<&Id>,
    ) -> Result<(AuthorityGrant, GrantChannel)> {
        self.refuse_while_restoring()?;
        let parent = self.pinned(channel)?;
        let _guard = self.handoff(&parent.task_id).lock_owned().await;
        self.read(|tx| tx.require_task_execution(&parent.task_id))?;
        let policy = self
            .inner
            .adapters
            .policy
            .current(&parent.org_id)
            .await
            .map_err(from_reason)?;
        if self
            .inner
            .adapters
            .revocation
            .version(&parent.org_id)
            .await
            .map_err(from_reason)?
            != parent.revocation_version
        {
            return Err(from_reason(ReasonCode::GrantRevoked));
        }
        self.sync_lineage(&parent).await?;
        let now = self.time()?.instant;
        if now < parent.not_before || now >= parent.expires_at {
            return Err(from_reason(ReasonCode::GrantExpired));
        }
        parent
            .check_delegation_policy(&policy)
            .map_err(from_reason)?;
        let digest = Digest::sha256(&canonical::bytes(&(request, replace)).map_err(from_reason)?)
            .to_string();
        let mut child = parent.clone();
        child.grant_id = mint("grt").map_err(from_reason)?;
        child.grant_version = 1;
        child.subject = format!("agent:{}", crate::ids::nonce());
        child.issuer_subject = parent.subject.clone();
        child.actions = request.actions.clone();
        child.targets = request.targets.clone();
        child.context_limits = request.context_limits.clone();
        child.required_approval_class = serde_json::to_value(request.approval)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| from_reason(ReasonCode::InputAmbiguous))?;
        child.budget_limits = request.budget_limits.clone();
        child.not_before = request.not_before;
        child.expires_at = request.expires_at;
        child.delegation = request.delegation;
        let mut path = parent.effective_lineage_path();
        let depth = path.len() as u8;
        path.push(child.grant_id.clone());
        let chain = match &parent.lineage {
            Some(l) => l.grant_chain_sha256.clone(),
            None => parent.chain_digest(None).map_err(from_reason)?,
        };
        child.lineage = Some(DelegationLineage {
            root_grant_id: parent.root_id().clone(),
            parent_grant_id: parent.grant_id.clone(),
            depth,
            lineage_path: path,
            grant_chain_sha256: chain.clone(),
        });
        child.grant_digest = child.digest().map_err(from_reason)?;
        let digest_chain = child.chain_digest(Some(&chain)).map_err(from_reason)?;
        if let Some(l) = &mut child.lineage {
            l.grant_chain_sha256 = digest_chain;
        }
        let previous = replace.map(|id| self.load_grant(id)).transpose()?;
        let issued = self.immediate(|tx| {
            tx.require_task_execution(&parent.task_id)?;
            if let Some(old) = &previous {
                if !old
                    .lineage
                    .as_ref()
                    .is_some_and(|l| l.parent_grant_id == parent.grant_id)
                {
                    return Err(ReasonCode::GrantMissing.into());
                }
                tx.revoke_lineage(&old.grant_id, &parent.subject, now)?;
                if !crate::governance::has_attached_critics(tx, old)?
                    && tx.reclaim_child(&old.grant_id, &crate::ids::nonce(), now)?
                {
                    transfer_evidence(tx, old, now, false)?;
                }
            }
            let actual = tx.carve_child(&parent, &child, &policy, now, key, &digest)?;
            if actual.grant_id == child.grant_id {
                transfer_evidence(tx, &actual, now, true)?;
            }
            Ok(actual)
        })?;
        if let Some(old) = &previous {
            self.stop_if_present(
                &parent.task_id,
                task_runtime_core::motion::StopReason::GrantRevoked,
            );
            self.inner.gateway.revoke(&old.grant_id)
        }
        drop(_guard);
        if previous.is_some() {
            self.drain_revocations().await?;
        }
        let channel = self.channel_for(&issued);
        Ok((issued, channel))
    }
    /// Revoke self or a descendant, never a sibling or ancestor.
    pub async fn revoke_descendant(&self, c: &GrantChannel, target: &Id) -> Result<()> {
        self.refuse_while_restoring()?;
        let caller = self.pinned(c)?;
        let g = self.load_grant(target)?;
        if caller.org_id != g.org_id || !g.effective_lineage_path().contains(&caller.grant_id) {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let guard = self.handoff(&g.task_id).lock_owned().await;
        if caller.grant_id != *target {
            self.sync_lineage(&caller).await?;
            let now = self.time()?.instant;
            if now < caller.not_before || now >= caller.expires_at {
                return Err(from_reason(ReasonCode::GrantExpired));
            }
        }
        self.commit_revocation(&g, &caller.subject)?;
        drop(guard);
        self.drain_revocations().await
    }
    pub(crate) fn commit_revocation(&self, g: &AuthorityGrant, actor: &str) -> Result<()> {
        let now = self.time()?.instant;
        self.immediate(|tx| tx.revoke_lineage(&g.grant_id, actor, now))?;
        self.stop_if_present(
            &g.task_id,
            task_runtime_core::motion::StopReason::GrantRevoked,
        );
        self.inner.gateway.revoke(&g.grant_id);
        Ok(())
    }
    /// Sweep leaves first, separately from constant-time revocation.
    pub async fn reclaim_expired(&self, task: &Id) -> Result<usize> {
        self.refuse_while_restoring()?;
        let epoch = self.load_task(task)?.run_epoch;
        let mut grants = self.read(|tx| tx.list_task_grants(task))?;
        grants.retain(|g| g.lineage.is_some());
        grants.sort_by_key(|g| std::cmp::Reverse(g.effective_lineage_path().len()));
        let mut count = 0;

        for grant in grants {
            let revoked = match self.sync_lineage(&grant).await {
                Ok(()) => false,
                Err(e) if e.reason_code == ReasonCode::GrantRevoked => true,
                Err(e) => return Err(e),
            };
            let now = self.time()?.instant;
            if !revoked && now < grant.expires_at {
                continue;
            }
            self.stop_subtree_children(task, epoch, &grant).await?;
            let _lock = self.handoff(task).lock_owned().await;
            count += usize::from(self.immediate(|tx| {
                let reclaimed = tx.reclaim_child(&grant.grant_id, &crate::ids::nonce(), now)?;
                if reclaimed {
                    transfer_evidence(tx, &grant, now, false)?;
                }
                Ok(reclaimed)
            })?);
        }
        Ok(count)
    }
}
