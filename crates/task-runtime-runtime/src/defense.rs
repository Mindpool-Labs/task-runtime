//! Trusted host ingestion, inspection and hardware-authorized tenant policy changes.
//! Model inference through `bound_model_proxy` uses the egress placeholder tripwire
//! and inference budgets. It does not require a FIDO2 assertion for each prompt.
use crate::{
    error::{error, from_reason},
    runtime::{Principal, Runtime},
    HardwareKeySubmission,
};
use neuronedge_os_crypto_fips::{FipsCsprng, FipsHasher};
use neuronedge_os_crypto_traits::{Csprng, Hasher};
use neuronedge_os_receipts::{ReceiptKindV2, ReceiptSubject};
use neuronedge_os_types::{
    inspect_action, DefenseEventKind, DefensePolicyDigest, DefensePolicyV1, DefenseSeverity,
    InspectionReportV1, Sha256Digest, TaintClass, TaintSetDigest, TaskId, TenantId,
    WorkspaceStorageId, INSPECTOR_VERSION_V1,
};
use task_runtime_core::motion::StopReason;
use task_runtime_core::{
    canonical, error::RuntimeError, ids::Id, reason::ReasonCode,
    records::action_intent::ActionIntent, roles::Role,
};
use task_runtime_store::{DefenseBinding, RelaxationRecord, StoreError, Tx};
pub use task_runtime_store::{DefensePolicyState, TaintMutationOutcome, WorkspaceAttachOutcome};

const DENY: ReasonCode = ReasonCode::AuthorityDenied;
const STALE: ReasonCode = ReasonCode::StaleInspection;
fn denied() -> RuntimeError {
    from_reason(DENY)
}
fn store(e: RuntimeError) -> StoreError {
    e.reason_code.into()
}

/// Classify adapters conservatively. Individual read-only MCP tools are
/// identified separately by the signed catalog.
pub fn is_side_effecting_action(adapter_id: &str) -> bool {
    adapter_id != task_runtime_core::motion::EDGE_OBSERVE_ADAPTER
}

pub(crate) fn report(bytes: &[u8]) -> Result<InspectionReportV1, StoreError> {
    inspect_action(bytes, INSPECTOR_VERSION_V1, |b| FipsHasher.sha256(b)).map_err(|_| STALE.into())
}
impl Runtime {
    pub(crate) fn cloud_summary(a: &ActionIntent) -> Result<Vec<u8>, StoreError> {
        Ok(canonical::bytes(&serde_json::json!({
            "adapter":a.adapter_id,"version":a.adapter_version,"method":a.method,
            "target":a.normalized_target,"parameters":a.canonical_parameters,
        }))?)
    }
    pub(crate) fn display_safe(&self, a: &ActionIntent) -> bool {
        self.inner
            .adapters
            .actions
            .get(&a.adapter_id)
            .is_some_and(|adapter| {
                adapter.id() == a.adapter_id
                    && adapter.version() == a.adapter_version
                    && adapter.cloud_approval_display_safe(a)
                    && Self::cloud_summary(a).is_ok_and(|s| s.len() <= 512)
            })
    }
}
pub(crate) struct Inspection {
    pub classes: Vec<TaintClass>,
    pub binding: DefenseBinding,
    pub step_up: bool,
}
impl Inspection {
    pub fn load(tx: &Tx<'_>, task: &Id, org: &Id, adapter: &str) -> Result<Self, StoreError> {
        let (classes, taint_set_digest) = tx.task_taint_classes(task)?;
        let policy =
            tx.effective_defense_policy(&TenantId::parse(org.as_str()).map_err(|_| DENY)?)?;
        let step_up = is_side_effecting_action(adapter)
            && classes
                .iter()
                .any(|c| policy.policy.taint_step_up_classes.contains(c));
        Ok(Self {
            classes,
            binding: DefenseBinding {
                taint_set_digest,
                defense_policy_digest: policy.effective_policy_digest,
            },
            step_up,
        })
    }
    pub fn pin(
        &self,
        rt: &Runtime,
        core: &task_runtime_core::records::approval::ApprovalBindingCore,
        tx: &mut Tx<'_>,
        a: &ActionIntent,
        request: Option<&Id>,
    ) -> Result<(), StoreError> {
        let live = Self::load(tx, &a.task_id, &a.org_id, &a.adapter_id)?;
        if live.binding != self.binding {
            return Err(STALE.into());
        }
        tx.bind_defense(&a.action_id, &a.attempt_id, request, self.binding)?;
        let inspection = report(&canonical::bytes(core)?)?;
        tx.bind_inspection(
            &a.action_id,
            &a.attempt_id,
            request,
            &inspection,
            rt.display_safe(a),
        )
    }
    pub fn check(
        rt: &Runtime,
        tx: &Tx<'_>,
        a: &ActionIntent,
        request: Option<&Id>,
    ) -> Result<Self, StoreError> {
        let live = Self::load(tx, &a.task_id, &a.org_id, &a.adapter_id)?;
        let task = tx.get_task(&a.task_id)?.ok_or(STALE)?;
        let current = tx.get_action_versioned(&a.action_id)?.ok_or(STALE)?.0;
        if current.attempt_id != a.attempt_id
            || current.canonical_parameters != a.canonical_parameters
        {
            return Err(STALE.into());
        }
        let core = Runtime::inspection_core(tx, &task, &current)?;
        if (request.is_some() || a.approval_ref.is_some()) && core.digest()? != tx.binding(a)? {
            return Err(STALE.into());
        }
        let inspection = report(&canonical::bytes(&core)?)?;
        let bound = tx
            .action_inspection_binding(&a.action_id, &a.attempt_id)?
            .ok_or(STALE)?;
        if inspection.payload_truncated || !bound.matches(&inspection) {
            return Err(STALE.into());
        }
        if live.binding != tx.action_defense_binding(&a.action_id, &a.attempt_id)? {
            return Err(STALE.into());
        }
        if let Some(id) = request.or_else(|| a.approval_ref.as_ref().map(|r| &r.id)) {
            if tx.approval_defense_binding(id)?.0 != live.binding
                || tx.approval_inspection_binding(id)?.as_ref() != Some(&bound)
            {
                return Err(STALE.into());
            }
        } else if live.step_up
            && !rt.read_only_mcp(&a.adapter_id, a.canonical_parameters.as_value())
        {
            return Err(STALE.into());
        }
        Ok(live)
    }
}

/// A single-use request and the exact hardware assertion challenge.
#[derive(Clone, Debug)]
pub struct DefenseRelaxationChallenge {
    /// Stored request fields.
    pub record: RelaxationRecord,
    /// Bytes for the administrator's authenticator.
    pub challenge_bytes: [u8; 32],
}
impl std::ops::Deref for DefenseRelaxationChallenge {
    type Target = RelaxationRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}
/// Bind the transition to one tenant, revision, deadline and signing epoch.
#[allow(clippy::too_many_arguments)]
pub fn defense_policy_relaxation_hardware_challenge(
    tenant_id: &TenantId,
    old_policy_digest: &DefensePolicyDigest,
    new_policy_digest: &DefensePolicyDigest,
    policy_revision: u64,
    nonce: &str,
    expires_at_ms: i64,
    ledger_id: &str,
    database_epoch: &str,
) -> Result<[u8; 32], RuntimeError> {
    let payload = serde_json::json!({
        "domain": "neuronedge-os.defense-policy-relax.v1",
        "tenant_id": tenant_id,
        "old_policy_digest": old_policy_digest,
        "new_policy_digest": new_policy_digest,
        "policy_revision": policy_revision,
        "nonce": nonce,
        "expires_at_ms": expires_at_ms,
        "ledger_id": ledger_id,
        "database_epoch": database_epoch,
    });
    let bytes = canonical::bytes(&payload).map_err(from_reason)?;
    Ok(FipsHasher.sha256(&bytes))
}
fn challenge(c: &RelaxationRecord) -> Result<[u8; 32], StoreError> {
    defense_policy_relaxation_hardware_challenge(
        &c.tenant_id,
        &c.old_policy_digest,
        &c.new_policy_digest,
        c.policy_revision,
        &c.nonce,
        c.expires_at_ms,
        &c.ledger_id,
        &c.database_epoch,
    )
    .map_err(store)
}

/// Result of one durable friction increase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrictionOutcome {
    /// Total after this signal.
    pub cumulative_score: u64,
    /// Freeze threshold for the tenant.
    pub threshold: u32,
    /// The engine is active and the threshold was reached.
    pub threshold_exceeded: bool,
    /// Policy used for this decision.
    pub policy_digest: DefensePolicyDigest,
}
impl Runtime {
    /// Read a task score after verifying tenant ownership.
    pub fn task_friction_score(
        &self,
        tenant: &TenantId,
        task_id: &TaskId,
    ) -> Result<u64, RuntimeError> {
        self.read(|tx| {
            let id = Id::parse(task_id.as_str())?;
            tx.get_task(&id)?
                .filter(|t| t.org_id.as_str() == tenant.as_str())
                .ok_or(DENY)?;
            tx.task_friction_score(&id)
        })
    }
    /// Record a signal and evaluate the current policy in one transaction.
    pub fn record_task_friction(
        &self,
        tenant: &TenantId,
        task_id: &TaskId,
        signal: neuronedge_os_types::FrictionSignalKind,
        weight_override: Option<u32>,
    ) -> Result<FrictionOutcome, RuntimeError> {
        self.refuse_while_restoring()?;
        self.immediate(|tx| {
            let policy = tx.effective_defense_policy(tenant)?;
            let threshold = policy.policy.friction_freeze_threshold;
            let default_w = signal.default_weight();
            let delta = weight_override.map_or(default_w, |w| w.max(default_w));
            let cumulative_score =
                tx.record_task_friction(tenant, task_id, delta, self.defense_time()?)?;
            Ok(FrictionOutcome {
                cumulative_score,
                threshold,
                threshold_exceeded: policy.policy.friction_engine_enabled
                    && cumulative_score >= u64::from(threshold),
                policy_digest: policy.effective_policy_digest,
            })
        })
    }

    pub(crate) fn defense_time(&self) -> Result<i64, StoreError> {
        i64::try_from(self.time().map_err(store)?.instant.unix_ms()).map_err(|_| DENY.into())
    }

    /// Inspect a task's persistent causal marks.
    pub fn task_taint_classes(
        &self,
        id: &Id,
    ) -> Result<(Vec<TaintClass>, TaintSetDigest), RuntimeError> {
        self.read(|tx| {
            tx.get_task(id)?.ok_or(DENY)?;
            tx.task_taint_classes(id)
        })
    }

    /// Trusted host only. Register newly created storage before first use.
    pub async fn register_clean_workspace(
        &self,
        tenant: &TenantId,
        ws: &WorkspaceStorageId,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        self.immediate(|tx| tx.register_clean_workspace(tenant, ws, self.defense_time()?))
    }

    /// Trusted host only. Import and propagate marks before exposing storage.
    pub async fn attach_workspace(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        ws: &WorkspaceStorageId,
        writable: bool,
    ) -> Result<WorkspaceAttachOutcome, RuntimeError> {
        self.refuse_while_restoring()?;
        let outcome = self.immediate(|tx| {
            tx.attach_workspace(tenant, task, ws, writable, self.defense_time()?)
        })?;
        for id in &outcome.escalated_task_ids {
            self.stop_if_present(
                &Id::parse(id.as_str()).map_err(from_reason)?,
                StopReason::Cancelled,
            );
        }
        Ok(outcome)
    }

    /// Trusted host only. Release access without clearing any marks.
    pub async fn detach_workspace(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        ws: &WorkspaceStorageId,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        self.immediate(|tx| tx.detach_workspace(tenant, task, ws))
    }

    /// Trusted host only. Record exposure before delivering untrusted input.
    pub async fn record_task_taint(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        class: TaintClass,
        source: &str,
    ) -> Result<TaintMutationOutcome, RuntimeError> {
        self.refuse_while_restoring()?;
        let outcome = self.immediate(|tx| {
            tx.record_task_taint(tenant, task, class, source, self.defense_time()?)
        })?;
        self.stop_tainted_motion(&Id::parse(task.as_str()).map_err(from_reason)?, &outcome)?;
        Ok(outcome)
    }
    pub(crate) fn stop_tainted_motion(
        &self,
        task: &Id,
        outcome: &TaintMutationOutcome,
    ) -> Result<(), RuntimeError> {
        if outcome.newly_marked {
            self.stop_if_present(task, StopReason::Cancelled);
        }
        for id in &outcome.affected_reader_tasks {
            self.stop_if_present(
                &Id::parse(id.as_str()).map_err(from_reason)?,
                StopReason::Cancelled,
            );
        }
        Ok(())
    }

    /// Read the verified tenant policy or the strict initial policy.
    pub fn effective_defense_policy(
        &self,
        tenant: &TenantId,
    ) -> Result<DefensePolicyState, RuntimeError> {
        self.read(|tx| tx.effective_defense_policy(tenant))
    }
    async fn defense_admin(
        &self,
        p: &Principal,
        tenant: &TenantId,
    ) -> Result<String, RuntimeError> {
        self.refuse_while_restoring()?;
        self.authorize(
            p,
            Role::RuntimeAdministrator,
            &Id::parse(tenant.as_str()).map_err(from_reason)?,
        )
        .await
        .map_err(|_| denied())
    }

    /// Issue a short-lived challenge for a specific weakening of the current policy.
    pub async fn issue_defense_relaxation_challenge(
        &self,
        p: &Principal,
        tenant: &TenantId,
        policy: DefensePolicyV1,
        ttl_ms: u64,
    ) -> Result<DefenseRelaxationChallenge, RuntimeError> {
        self.strict().ok_or_else(denied)?;
        self.defense_admin(p, tenant).await?;
        if !(1..=900_000).contains(&ttl_ms) {
            return Err(denied());
        }
        let new_policy_digest = policy
            .digest(|b| FipsHasher.sha256(b))
            .map_err(|_| denied())?;
        let mut random = [0; 48];
        FipsCsprng
            .fill_bytes(&mut random)
            .map_err(|_| from_reason(ReasonCode::DependencyUnavailable))?;
        self.immediate(|tx| {
            let current = tx.effective_defense_policy(tenant)?;
            if !policy.is_relaxation_from(&current.policy) {
                return Err(DENY.into());
            }
            let (ledger_id, database_epoch) = self.signing_identity(tx)?;
            let now = self.defense_time()?;
            let record = RelaxationRecord {
                challenge_id: format!("drc_{}", hex::encode(&random[..16])),
                tenant_id: tenant.clone(),
                old_policy_digest: current.effective_policy_digest,
                new_policy_digest,
                policy_revision: current.policy_revision,
                nonce: hex::encode(&random[16..]),
                ledger_id,
                database_epoch,
                created_at_ms: now,
                expires_at_ms: now.checked_add(ttl_ms as i64).ok_or(DENY)?,
                consumed_at_ms: None,
            };
            let challenge_bytes = challenge(&record)?;
            tx.insert_relaxation(&record)?;
            Ok(DefenseRelaxationChallenge {
                record,
                challenge_bytes,
            })
        })
    }

    /// Apply only a strictly stronger policy.
    pub async fn tighten_defense_policy(
        &self,
        p: &Principal,
        tenant: &TenantId,
        policy: DefensePolicyV1,
    ) -> Result<DefensePolicyState, RuntimeError> {
        self.change_defense_policy(p, tenant, policy, None).await
    }

    /// Authorize one weakening with a fresh administrator hardware assertion.
    pub async fn relax_defense_policy(
        &self,
        p: &Principal,
        tenant: &TenantId,
        id: &str,
        policy: DefensePolicyV1,
        proof: &HardwareKeySubmission,
    ) -> Result<DefensePolicyState, RuntimeError> {
        self.strict().ok_or_else(denied)?;
        self.change_defense_policy(p, tenant, policy, Some((id, proof)))
            .await
    }
    async fn change_defense_policy(
        &self,
        p: &Principal,
        tenant: &TenantId,
        policy: DefensePolicyV1,
        relax: Option<(&str, &HardwareKeySubmission)>,
    ) -> Result<DefensePolicyState, RuntimeError> {
        let person = self.defense_admin(p, tenant).await?;
        let digest = policy
            .digest(|b| FipsHasher.sha256(b))
            .map_err(|_| denied())?;
        let _guard = self.inner.confirmation.lock().await;
        self.refuse_while_restoring()?;
        let (state, event) = self.immediate(|tx| {
            let current = tx.effective_defense_policy(tenant)?;
            let now = self.defense_time()?;
            if let Some((id, proof)) = relax {
                let cfg = self.strict().ok_or(DENY)?;
                let c = tx.relaxation(id)?.ok_or(DENY)?;
                let (ledger, epoch) = self.signing_identity(tx)?;
                if c.consumed_at_ms.is_some()
                    || &c.tenant_id != tenant
                    || now < c.created_at_ms
                    || now >= c.expires_at_ms
                    || c.old_policy_digest != current.effective_policy_digest
                    || c.new_policy_digest != digest
                    || c.policy_revision != current.policy_revision
                    || c.ledger_id != ledger
                    || c.database_epoch != epoch
                    || !policy.is_relaxation_from(&current.policy)
                {
                    return Err(DENY.into());
                }
                self.verify_hardware(
                    tx,
                    proof,
                    Role::RuntimeAdministrator,
                    &person,
                    &[],
                    challenge(&c)?,
                )?;
                cfg.checkpoint_sink
                    .check_capacity(&tx.live_authorizations()?, &tx.hardware_counts()?)
                    .map_err(|_| ReasonCode::DependencyUnavailable)?;
                tx.consume_relaxation(id, now)?;
            } else if !policy.is_tightening_from(&current.policy) {
                return Err(DENY.into());
            }
            let next = if relax.is_some() {
                DefensePolicyState {
                    tenant_id: tenant.clone(),
                    policy,
                    effective_policy_digest: digest,
                    policy_revision: current.policy_revision.checked_add(1).ok_or(DENY)?,
                    updated_at_ms: now,
                }
            } else {
                tx.advance_defense_policy(&current, policy, now)?
            };
            let event = if self.strict().is_some() {
                let metadata = canonical::bytes(&(
                    "task-runtime.defense-policy-change.v1",
                    tenant,
                    current.effective_policy_digest,
                    digest,
                    next.policy_revision,
                    &person,
                    relax.map(|(id, _)| id),
                ))?;
                Some(self.append_defense_event_in_tx(
                    tx,
                    ReceiptSubject::Tenant {
                        tenant_id: tenant.clone(),
                    },
                    ReceiptKindV2::DefenseEvent {
                        kind: DefenseEventKind::DefensePolicyChanged,
                        severity: DefenseSeverity::High,
                        ttp_id: None,
                        metadata_digest: Sha256Digest::from_bytes(FipsHasher.sha256(&metadata)),
                    },
                    *digest.as_digest(),
                )?)
            } else {
                None
            };
            if relax.is_some() {
                tx.stage_defense_policy(&next, event.as_ref().ok_or(DENY)?.seq)?;
            }
            Ok((next, event))
        })?;
        if relax.is_none() {
            self.stop_tenant_motion(tenant);
        }
        if let Some(entry) = event {
            let _confirmation = self.confirm_stored_defense(&entry).await.map_err(|_| {
                error(
                    ReasonCode::DependencyUnavailable,
                    format!(
                        "Checkpoint confirmation failed for policy revision {} at receipt {}.",
                        state.policy_revision, entry.seq
                    ),
                )
            })?;
            if relax.is_some() {
                return self.promote_policy(state, entry.seq, entry.database_epoch.as_str());
            }
        }
        Ok(state)
    }

    /// Recover a staged relaxation only after verifying its checkpoint in this epoch.
    pub async fn finalize_pending_defense_policy(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<DefensePolicyState>, RuntimeError> {
        let _guard = self.inner.confirmation.lock().await;
        self.refuse_while_restoring()?;
        let Some((state, seq)) = self.read(|tx| tx.pending_defense_policy(tenant_id))? else {
            return Ok(None);
        };
        let cp = self
            .confirm_existing_defense_event_locked(seq, Some(&state))
            .await?;
        self.promote_policy(state, seq, cp.database_epoch.as_str())
            .map(Some)
    }

    fn promote_policy(
        &self,
        state: DefensePolicyState,
        seq: u64,
        epoch: &str,
    ) -> Result<DefensePolicyState, RuntimeError> {
        self.refuse_while_restoring()?;
        self.immediate(|tx| {
            let t = &state.tenant_id;
            if tx.database_epoch()? != epoch
                || tx.pending_defense_policy(t)? != Some((state.clone(), seq))
            {
                return Err(DENY.into());
            }
            let current = tx.effective_defense_policy(t)?;
            tx.advance_defense_policy(&current, state.policy, state.updated_at_ms)
        })
    }
}
