//! Host-owned run authority, interrupt delivery and exclusive budget reservations.
use crate::{
    error::from_reason,
    ids::mint,
    runtime::{chain, task_object, Runtime, RUNTIME_ACTOR},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    sync::Arc,
};
use task_runtime_adapters::traits::ReadOnlyDrive;
use task_runtime_core::{
    digest::Digest,
    error::RuntimeError,
    ids::Id,
    interrupt::{BridgeInterruptV1, DirectiveCode, Interrupt},
    reason::ReasonCode::{self, *},
    records::{lease::DrainState, policy::BudgetMode},
    state::TaskState,
};
use task_runtime_store::{StoreError, Tx};
type Result<T> = std::result::Result<T, RuntimeError>;
type Check<T> = std::result::Result<T, ReasonCode>;

/// Independently metered units.
#[derive(Default, Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Units {
    /// Count of external operations.
    pub operations: u64,
    /// Maximum total tokens.
    pub tokens: u64,
}
impl Units {
    fn minus(self, b: Self) -> Check<Self> {
        Ok(Self {
            operations: self
                .operations
                .checked_sub(b.operations)
                .ok_or(BudgetUnavailable)?,
            tokens: self.tokens.checked_sub(b.tokens).ok_or(BudgetUnavailable)?,
        })
    }
    fn plus(self, b: Self) -> Check<Self> {
        Ok(Self {
            operations: self
                .operations
                .checked_add(b.operations)
                .ok_or(BudgetUnavailable)?,
            tokens: self.tokens.checked_add(b.tokens).ok_or(BudgetUnavailable)?,
        })
    }
    fn fraction(self, ppm: u64) -> Self {
        let part = |n: u64| ((n as u128 * ppm.min(1_000_000) as u128) / 1_000_000) as u64;
        Self {
            operations: part(self.operations),
            tokens: part(self.tokens),
        }
    }
}

/// A verified endpoint from the admitted profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Supply {
    /// Model identity at the pinned endpoint.
    pub model: String,
    /// Allowed data labels.
    pub clearance: Set<String>,
    /// Replaced at admission with the host registry classification.
    pub local_owned: bool,
    /// Endpoint can perform a review.
    pub capable: bool,
}
/// Independent host permission for synchronous compaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompactionGrant {
    /// Allowed endpoint references.
    pub allowed_supplies: Set<String>,
    /// Per-unit cap, default 150000.
    pub max_compaction_budget_ppm: Option<u64>,
}
/// Host policy installed once for an admitted run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunPolicy {
    /// Active workflow step.
    pub workflow_step: String,
    /// Initial policy generation.
    pub policy_generation: u64,
    /// Initial budget.
    pub authorized: Units,
    /// Enforcement mode.
    pub budget_mode: BudgetMode,
    /// Whether the parent may delegate a review.
    pub allow_critic_delegation: bool,
    /// Maximum reviews over the run, default eight.
    pub max_lifetime_subgrants_per_parent: Option<usize>,
    /// Admitted endpoints and model identities.
    pub admitted_profile_models: Map<String, Supply>,
    /// Task endpoint restrictions.
    pub allowed_model_supplies: Set<String>,
    /// Review endpoint restrictions.
    pub critic_role_supplies: Set<String>,
    /// Perimeter labels.
    pub labels: Set<String>,
    /// Required handling rules.
    pub obligations: Set<String>,
    /// Forbidden endpoint references.
    pub denials: Set<String>,
    /// Permitted regular file names.
    pub workspace_paths: Set<String>,
    /// Optional independent compaction authority.
    pub compaction: Option<CompactionGrant>,
}
/// A single-use review right scoped to one host workflow step.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewAuthorization {
    /// Parent identity.
    pub parent_task_id: Id,
    /// Parent run.
    pub parent_run_epoch: u64,
    /// Generation at issuance.
    pub parent_policy_generation: u64,
    /// Authorized step.
    pub workflow_step: String,
    /// Exclusive share.
    pub budget_cap: Units,
    /// Last allowed time, exclusive.
    pub lease_expires_at_ms: u64,
}
/// A read-only child grant. Only the runtime constructs a live grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubGrantV1 {
    /// Stable handle.
    pub child_id: Id,
    /// Parent and budget binding.
    pub authorization: ReviewAuthorization,
    /// Admitted profile.
    pub profile_digest: Digest,
    /// Parent admission.
    pub admission_id: Id,
    /// Immutable workspace hash.
    pub snapshot_sha256: Digest,
    /// Always one.
    #[serde(deserialize_with = "depth_one")]
    pub delegation_depth: u8,
    /// No broker actions.
    pub allowed_action_classes: [String; 0],
    /// Review destinations.
    pub allowed_model_supplies: Set<String>,
    /// Inherited labels.
    pub labels: Set<String>,
    /// Inherited handling rules.
    pub obligations: Set<String>,
    /// Inherited restrictions.
    pub denials: Set<String>,
}
fn depth_one<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u8, D::Error> {
    match u8::deserialize(d)? {
        1 => Ok(1),
        _ => Err(serde::de::Error::custom("critic depth must be one")),
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Child {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lineage: Vec<Id>,
    grant: SubGrantV1,
    live: bool,
    terminal: bool,
    refunded: bool,
    account: Account,
}
#[derive(Default, Clone, Serialize, Deserialize)]
struct Account {
    settled: Units,
    held: Map<String, Units>,
}
impl Account {
    fn free(&self, limit: Units) -> Check<Units> {
        self.held
            .values()
            .try_fold(limit.minus(self.settled)?, |free, v| free.minus(*v))
    }
    fn reserve(&mut self, key: &str, cost: Units, limit: Units) -> Check<()> {
        self.free(limit)?.minus(cost)?;
        if self.held.insert(key.into(), cost).is_some() {
            return Err(IdempotencyConflict);
        }
        Ok(())
    }
    fn settle(&mut self, key: &str, cost: Units) -> Check<()> {
        self.held.remove(key).ok_or(InputAmbiguous)?.minus(cost)?;
        self.settled = self.settled.plus(cost)?;
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Delivery {
    interrupt_seq: u64,
    event_id: Id,
    run_epoch: u64,
    interrupt: BridgeInterruptV1,
}
#[derive(Default, Clone, Serialize, Deserialize)]
struct State {
    policy: Option<RunPolicy>,
    closed: bool,
    seq: u64,
    pending: Vec<Delivery>,
    last_poll: Option<u64>,
    authorizations: Map<String, ReviewAuthorization>,
    children: Map<String, Child>,
    root: Account,
    compact: Account,
    prefix: Option<(usize, Digest)>,
    prefix_epoch: u64,
}
impl State {
    fn policy(&self) -> Check<&RunPolicy> {
        self.policy.as_ref().ok_or(GrantMissing)
    }
    fn limit(&self) -> Check<Units> {
        self.children
            .values()
            .filter(|c| !c.refunded)
            .try_fold(self.policy()?.authorized, |n, c| {
                n.minus(c.grant.authorization.budget_cap)
            })
    }
    fn refund(&mut self, key: &str) -> Check<()> {
        let c = self.children.get_mut(key).ok_or(GrantMissing)?;
        if c.terminal && !c.refunded && c.account.held.is_empty() {
            self.root.settled = self.root.settled.plus(c.account.settled)?;
            c.refunded = true;
        }
        Ok(())
    }
    fn enqueue(&mut self, epoch: u64, event: BridgeInterruptV1) -> Check<Value> {
        let urgent = matches!(
            event.event(),
            Interrupt::PolicyRevoked { .. } | Interrupt::LeaseExpiring { .. }
        );
        if matches!(event.event(), Interrupt::BudgetWatermark { .. })
            && self.pending.iter().any(|d| d.interrupt == event)
        {
            return Ok(json!({"coalesced":true}));
        }
        let narrow = matches!(event.event(),Interrupt::ApproverDirective{payload,..} if payload.directive_code==DirectiveCode::ScopeNarrowed);
        if !urgent && !narrow && self.pending.len() >= 61 {
            return Err(BudgetUnavailable);
        }
        match event.event() {
            Interrupt::PolicyRevoked { .. } | Interrupt::LeaseExpiring { .. } => {
                self.closed = true;
                self.pending.retain(|d| {
                    std::mem::discriminant(d.interrupt.event())
                        != std::mem::discriminant(event.event())
                });
            }
            Interrupt::ApproverDirective { payload, .. }
                if payload.directive_code == DirectiveCode::ScopeNarrowed =>
            {
                self.pending.retain(|d|!matches!(d.interrupt.event(),Interrupt::ApproverDirective{payload,..} if payload.directive_code==DirectiveCode::ScopeNarrowed));
                let p = self.policy.as_mut().ok_or(GrantMissing)?;
                if p.policy_generation.checked_add(1) != Some(payload.applied_policy_generation) {
                    return Err(PolicyChanged);
                }
                p.policy_generation = payload.applied_policy_generation;
                self.closed = true;
            }
            _ => {}
        }
        self.seq = self.seq.checked_add(1).ok_or(InputAmbiguous)?;
        let d = Delivery {
            interrupt_seq: self.seq,
            run_epoch: epoch,
            event_id: mint("evt")?,
            interrupt: event,
        };
        let detail = json!(d);
        self.pending.push(d);
        Ok(detail)
    }
}
pub(crate) fn has_attached_critics(
    tx: &Tx<'_>,
    g: &task_runtime_core::records::grant::AuthorityGrant,
) -> std::result::Result<bool, StoreError> {
    let task = tx.get_task(&g.task_id)?.ok_or(GrantMissing)?;
    Ok(read(tx, &g.task_id, task.run_epoch)?.is_some_and(|s| {
        s.children
            .values()
            .any(|c| !c.terminal && c.lineage.contains(&g.grant_id))
    }))
}

fn read(tx: &Tx<'_>, id: &Id, epoch: u64) -> std::result::Result<Option<State>, StoreError> {
    tx.governed_run(id, epoch)?
        .map(|b| serde_json::from_slice(&b).map_err(|_| InputAmbiguous.into()))
        .transpose()
}
fn save(tx: &mut Tx<'_>, id: &Id, epoch: u64, s: &State) -> std::result::Result<(), StoreError> {
    tx.put_governed_run(
        id,
        epoch,
        &serde_json::to_vec(s).map_err(|_| InputAmbiguous)?,
    )
}
impl Runtime {
    pub(crate) fn dispatch_open(&self) -> Result<()> {
        if self
            .inner
            .recovery_required
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(from_reason(QuarantinedInflight));
        }
        Ok(())
    }
    pub(crate) fn handoff(&self, id: &Id) -> Arc<tokio::sync::Mutex<()>> {
        self.run_lock(id, 0)
    }
    pub(crate) fn run_lock(&self, id: &Id, lane: u8) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .inner
            .handoffs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.retain(|_, v| v.strong_count() > 0);
        if let Some(lock) = locks.get(&(id.clone(), lane)).and_then(|v| v.upgrade()) {
            return lock;
        }
        let lock = Arc::default();
        locks.insert((id.clone(), lane), Arc::downgrade(&lock));
        lock
    }
    /// Activates the extended bridge for this run. A second installation is refused.
    pub async fn enable_v03(&self, id: &Id, epoch: u64, policy: RunPolicy) -> Result<()> {
        let _lock = self.handoff(id).lock_owned().await;
        let now = self.time()?.instant;
        self.immediate(|tx| self.install_policy(tx, id, epoch, policy, now))
    }
    fn change<T>(
        &self,
        id: &Id,
        epoch: u64,
        kind: &str,
        live: bool,
        f: impl FnOnce(&mut State, u64) -> Check<(T, Value)>,
    ) -> Result<T> {
        if live {
            self.dispatch_open()?
        }
        let reading = self.time()?;
        self.immediate(|tx| {
            let mut s = read(tx, id, epoch)?.ok_or(GrantMissing)?;
            let task = tx.get_task(id)?.ok_or(GrantMissing)?;
            if live {
                tx.require_task_execution(id)?;
                if s.closed
                    || task.run_epoch != epoch
                    || task.state != TaskState::Running
                    || !self.run_registered_at(id, epoch)
                {
                    return Err(GrantRevoked.into());
                }
                let lease = tx
                    .get_lease(&task.execution_lease_ref.as_ref().ok_or(GrantMissing)?.id)?
                    .ok_or(GrantMissing)?;
                self.check_lease(&task, &lease, &reading)?;
                if lease.drain_state != DrainState::None
                    || lease.run_epoch != epoch
                    || reading.instant >= lease.not_after
                {
                    return Err(GrantExpired.into());
                }
            }
            let (result, details) = f(&mut s, reading.instant.unix_ms())?;
            if kind == "governance.receipt" && details.is_null() {
                return Ok(result);
            }
            save(tx, id, epoch, &s)?;
            chain(
                tx,
                kind,
                task_object(id)?,
                RUNTIME_ACTOR,
                None,
                reading.instant,
                Some(json!({
                "run_epoch":epoch,
                "generation":s.policy()?.policy_generation,
                "event":details
                })),
            )?;
            Ok(result)
        })
    }
    /// Commits the interrupt and any authority change before workspace shutdown.
    pub async fn interrupt(&self, id: &Id, epoch: u64, event: BridgeInterruptV1) -> Result<()> {
        let _guard = self.handoff(id).lock_owned().await;
        let halt = matches!(event.event(), Interrupt::PolicyRevoked { .. });
        let close = halt
            || matches!(event.event(), Interrupt::LeaseExpiring { .. })
            || matches!(event.event(),Interrupt::ApproverDirective{payload,..} if payload.directive_code==DirectiveCode::ScopeNarrowed);
        self.change(id, epoch, "governance.interrupt", false, |s, _| {
            Ok(((), s.enqueue(epoch, event)?))
        })?;
        if halt {
            self.stop_if_present(id, task_runtime_core::motion::StopReason::GrantRevoked);
        }
        drop(_guard);
        if halt && self.run_registered_at(id, epoch) {
            self.signal_run(id)
        }
        if close {
            self.stop_children(id, epoch).await?;
        }
        Ok(())
    }
    pub(crate) fn pending_interrupts(&self, id: &Id, epoch: u64) -> Result<Vec<Value>> {
        let Some(mut s) = self.read(|tx| read(tx, id, epoch))? else {
            return Ok(vec![]);
        };
        s.pending.sort_by_key(|d| match d.interrupt.event() {
            Interrupt::PolicyRevoked { .. } => 0,
            Interrupt::LeaseExpiring { .. } => 1,
            Interrupt::BudgetWatermark { .. } => 3,
            _ => 2,
        });
        Ok(s.pending.iter().take(8).map(|d| json!(d)).collect())
    }
    pub(crate) fn receipt(&self, id: &Id, epoch: u64, seq: Option<u64>) -> Result<Value> {
        self.change(id, epoch, "governance.receipt", false, |s, now| {
            if let Some(n) = seq {
                if n == 0 || n > s.seq {
                    return Err(InputAmbiguous);
                }
                if !s.pending.iter().any(|d| d.interrupt_seq == n) {
                    return Ok((json!({}), Value::Null));
                }
                s.pending.retain(|d| d.interrupt_seq != n);
            }
            if s.last_poll.is_some_and(|t| now.saturating_sub(t) < 100) {
                return Err(BudgetUnavailable);
            }
            s.last_poll = Some(now);
            Ok((json!({}), json!({"ack":seq})))
        })
    }
}

/// Builds a sector-aligned USTAR image with only regular, read-only files.
fn snapshot(files: &Map<String, String>, paths: &Set<String>) -> Check<Vec<u8>> {
    if files.is_empty() || files.len() > 128 {
        return Err(InputAmbiguous);
    }
    let mut image = Vec::new();
    let mut remaining = 262144usize;
    for (path, text) in files {
        remaining = remaining.checked_sub(text.len()).ok_or(InputAmbiguous)?;
        if !paths.contains(path)
            || path.len() > 100
            || path.split('/').any(|part| {
                matches!(part, "" | "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            || path
                .match_indices('/')
                .any(|(n, _)| files.contains_key(&path[..n]))
        {
            return Err(InputAmbiguous);
        }
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000444\0");
        header[108..124].copy_from_slice(b"0000000\x000000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", text.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = header.iter().copied().map(u32::from).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        image.extend_from_slice(&header);
        image.extend_from_slice(text.as_bytes());
        image.resize(image.len().next_multiple_of(512), 0);
    }
    image.resize(image.len() + 1024, 0);
    Ok(image)
}

impl Runtime {
    /// Issues a host-only right. The identifier has meaning only in its parent run.
    pub fn authorize_review(&self, auth: ReviewAuthorization) -> Result<Id> {
        let key = mint("review").map_err(from_reason)?;
        self.change(
            &auth.parent_task_id.clone(),
            auth.parent_run_epoch,
            "governance.authorize",
            true,
            |s, now| {
                let p = s.policy()?;
                if !p.allow_critic_delegation
                    || p.budget_mode != BudgetMode::HardCap
                    || auth.workflow_step != p.workflow_step
                    || auth.parent_policy_generation != p.policy_generation
                    || now >= auth.lease_expires_at_ms
                {
                    return Err(AuthRoleDenied);
                }
                s.root.free(s.limit()?)?.minus(auth.budget_cap)?;
                let detail = json!({"authorization_id":key,"authorization":auth});
                s.authorizations.insert(key.to_string(), auth);
                Ok((key, detail))
            },
        )
    }
    /// Redeems a review once, before the irreversible launch.
    pub async fn request_critic(
        &self,
        id: &Id,
        epoch: u64,
        key: &str,
        files: Map<String, String>,
    ) -> Result<Id> {
        self.launch_critic(id, epoch, key, files, None).await
    }
    /// Attach an authorized critic to the channel's subtree.
    pub async fn request_delegated_critic(
        &self,
        c: &crate::delegation::GrantChannel,
        epoch: u64,
        key: &str,
        files: Map<String, String>,
    ) -> Result<Id> {
        let grant = self.pinned(c)?;
        self.launch_critic(&grant.task_id, epoch, key, files, Some(&grant))
            .await
    }
    async fn launch_critic(
        &self,
        id: &Id,
        epoch: u64,
        key: &str,
        files: Map<String, String>,
        bound: Option<&task_runtime_core::records::grant::AuthorityGrant>,
    ) -> Result<Id> {
        let _guard = self.handoff(id).lock_owned().await;
        self.read(|tx| tx.require_task_execution(id))?;
        let task = self.load_task(id)?;
        let generation = self.imported_generation(&task, bound.map(|g| g.root_id()), None)?;
        let lineage = if let Some(g) = bound {
            self.admit_grant(g).await?;
            let now = self.time()?.instant;
            if now < g.not_before || now >= g.expires_at || !task.grant_ids.contains(g.root_id()) {
                return Err(from_reason(GrantRevoked));
            }
            self.check_context_classes(&task, g)?;
            g.effective_lineage_path()
        } else {
            vec![]
        };
        let profile = task
            .execution_profile_ref
            .ok_or_else(|| from_reason(GrantMissing))?;
        let admission = task
            .execution_admission_ref
            .ok_or_else(|| from_reason(GrantMissing))?;
        let (child, drive) = self.change(id, epoch, "governance.launch", true, |s, now| {
            let p = s.policy()?;
            let bytes = snapshot(&files, &p.workspace_paths)?;
            let digest = Digest::sha256(&bytes);
            if let Some(c) = s.children.get(key) {
                if c.live
                    && c.lineage == lineage
                    && c.grant.snapshot_sha256 == digest
                    && now < c.grant.authorization.lease_expires_at_ms
                {
                    return Ok((
                        (c.grant.child_id.clone(), None),
                        json!({"replay":c.grant.child_id}),
                    ));
                }
                return Err(ApprovalConsumed);
            }
            let a = s.authorizations.get(key).ok_or(GrantMissing)?.clone();
            if a.parent_task_id != *id
                || a.parent_run_epoch != epoch
                || a.parent_policy_generation != p.policy_generation
                || a.workflow_step != p.workflow_step
                || now >= a.lease_expires_at_ms
                || !p.allow_critic_delegation
                || p.budget_mode != BudgetMode::HardCap
                || s.children.len() >= p.max_lifetime_subgrants_per_parent.unwrap_or(8)
                || s.children.values().filter(|c| !c.terminal).count() >= 2
            {
                return Err(AuthRoleDenied);
            }
            s.root.free(s.limit()?)?.minus(a.budget_cap)?;
            let supplies: Set<_> = p
                .allowed_model_supplies
                .intersection(&p.critic_role_supplies)
                .cloned()
                .collect();
            if !supplies
                .iter()
                .any(|e| p.permits(e).is_some_and(|m| m.capable))
            {
                return Err(AuthRoleDenied);
            }
            let child = mint("critic")?;
            let grant = SubGrantV1 {
                child_id: child.clone(),
                authorization: a,
                profile_digest: profile.digest,
                admission_id: admission.id,
                snapshot_sha256: digest.clone(),
                delegation_depth: 1,
                allowed_action_classes: [],
                allowed_model_supplies: supplies,
                labels: p.labels.clone(),
                obligations: p.obligations.clone(),
                denials: p.denials.clone(),
            };
            let detail = json!({
            "authorization_id":key,
            "role":"critic",
            "drive":"ro",
            "grant":grant
            });
            s.authorizations.remove(key);
            s.children.insert(
                key.into(),
                Child {
                    lineage,
                    grant,
                    live: false,
                    terminal: false,
                    refunded: false,
                    account: Account::default(),
                },
            );
            Ok((
                (
                    child.clone(),
                    Some(ReadOnlyDrive {
                        child_id: child,
                        snapshot_sha256: digest,
                        bytes,
                    }),
                ),
                detail,
            ))
        })?;
        if let Some(drive) = drive {
            let launch_guard = self.run_lock(&child, 3).lock_owned().await;
            let started = match self.inner.adapters.workspace.stage_critic(&drive).await {
                Err(reason) => Err(reason),
                Ok(()) => handoff_once(
                    self,
                    generation,
                    _guard,
                    self.inner.adapters.workspace.launch_staged_critic(drive),
                )
                .await
                .and_then(|result| result),
            }
            .map_err(from_reason)
            .and_then(|()| {
                self.change(id, epoch, "governance.started", true, |s, now| {
                    let c = s.children.get_mut(key).ok_or(GrantMissing)?;
                    if now >= c.grant.authorization.lease_expires_at_ms {
                        return Err(GrantExpired);
                    }
                    c.live = true;
                    Ok(((), json!({"child_id":child})))
                })
            });
            drop(launch_guard);
            if let Err(e) = started {
                self.finish_critic(id, epoch, &child).await?;
                return Err(e);
            }
        }
        Ok(child)
    }
    pub(crate) async fn stop_subtree_children(
        &self,
        id: &Id,
        epoch: u64,
        g: &task_runtime_core::records::grant::AuthorityGrant,
    ) -> Result<()> {
        self.stop_matching_children(id, epoch, Some(&g.grant_id))
            .await
    }
    pub(crate) async fn stop_children(&self, id: &Id, epoch: u64) -> Result<()> {
        self.stop_matching_children(id, epoch, None).await
    }
    async fn stop_matching_children(
        &self,
        id: &Id,
        epoch: u64,
        subtree: Option<&Id>,
    ) -> Result<()> {
        let Some(s) = self.read(|tx| read(tx, id, epoch))? else {
            return Ok(());
        };
        let mut result = Ok(());
        for c in s
            .children
            .values()
            .filter(|c| !c.terminal && subtree.is_none_or(|id| c.lineage.contains(id)))
        {
            if let Err(e) = self.finish_critic(id, epoch, &c.grant.child_id).await {
                result = Err(e)
            }
        }
        result
    }
    /// Stops the child and returns its unused share once all calls settle.
    pub async fn finish_critic(&self, id: &Id, epoch: u64, child: &Id) -> Result<()> {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.stop_and_refund(id, epoch, child),
        )
        .await
        .map_err(|_| from_reason(DependencyUnavailable))?
    }
    async fn stop_and_refund(&self, id: &Id, epoch: u64, child: &Id) -> Result<()> {
        let _child_guard = self.run_lock(child, 3).lock_owned().await;
        let guard = self.handoff(id).lock_owned().await;
        if self.read(|tx| {
            Ok(read(tx, id, epoch)?.is_some_and(|s| {
                s.children
                    .values()
                    .any(|c| c.grant.child_id == *child && c.terminal)
            }))
        })? {
            return Ok(());
        }
        let key = self.change(id, epoch, "governance.stop", false, |s, _| {
            let (key, c) = s
                .children
                .iter_mut()
                .find(|(_, c)| c.grant.child_id == *child)
                .ok_or(GrantMissing)?;
            c.live = false;
            Ok((key.clone(), json!({"child_id":child})))
        })?;
        drop(guard);
        self.inner
            .adapters
            .workspace
            .stop_critic(child)
            .await
            .map_err(from_reason)?;
        self.change(id, epoch, "governance.terminal", false, |s, _| {
            s.children.get_mut(&key).ok_or(GrantMissing)?.terminal = true;
            s.refund(&key)?;
            Ok(((), json!({"child_id":child})))
        })
    }
    pub(crate) async fn recover_governance(
        &self,
        report: &mut crate::recovery::RecoveryReport,
    ) -> Result<()> {
        for (name, epoch) in self.read(|tx| tx.governed_keys())? {
            let id = Id::parse(&name).map_err(from_reason)?;
            if self.run_registered_at(&id, epoch) {
                continue;
            }
            let children = self.change(&id, epoch, "governance.recovery", false, |s, _| {
                s.closed = true;
                let ids = s
                    .children
                    .values()
                    .filter(|c| !c.terminal)
                    .map(|c| c.grant.child_id.clone())
                    .collect::<Vec<_>>();
                Ok((
                    ids,
                    json!({
                    "outcome":"outcome_uncertain",
                    "held":s.root.held.keys().collect::<Vec<_>>()
                    }),
                ))
            })?;
            for child in children {
                if let Err(failure) = self.finish_critic(&id, epoch, &child).await {
                    self.survive(failure)?;
                    crate::recovery::push_once(&mut report.manual, &id);
                }
            }
        }
        Ok(())
    }
}
impl RunPolicy {
    fn permits(&self, e: &str) -> Option<&Supply> {
        self.admitted_profile_models.get(e).filter(|m| {
            self.allowed_model_supplies.contains(e)
                && !self.denials.contains(e)
                && self.labels.is_subset(&m.clearance)
        })
    }
}

use crate::inference::{prompt_digest, BridgeInferenceRequest, InferenceAnswer};
use task_runtime_adapters::traits::{PlacementRequest, PlacementV2};
use task_runtime_core::records::placement_ref::PlacementDecisionRef;

#[derive(Clone, Copy)]
pub(crate) enum CallClass<'a> {
    Primary,
    Compaction,
    Critic(&'a Id),
}
impl CallClass<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Compaction => "compaction",
            Self::Critic(_) => "critic",
        }
    }
}
impl State {
    fn next_prefix(&self, r: &BridgeInferenceRequest) -> Result<u64> {
        if let Some((len, hash)) = &self.prefix {
            if r.messages.len() < *len || prompt_digest(&r.messages[..*len])? != *hash {
                return self
                    .prefix_epoch
                    .checked_add(1)
                    .ok_or_else(|| from_reason(InputAmbiguous));
            }
        }
        Ok(self.prefix_epoch)
    }
    fn child_key(&self, id: &Id, now: u64) -> Check<String> {
        let (key, c) = self
            .children
            .iter()
            .find(|(_, c)| c.grant.child_id == *id)
            .ok_or(GrantMissing)?;
        let a = &c.grant.authorization;
        if !c.live
            || c.terminal
            || a.parent_policy_generation != self.policy()?.policy_generation
            || now >= a.lease_expires_at_ms
        {
            return Err(GrantExpired);
        }
        Ok(key.clone())
    }
    fn allowed(&self, class: CallClass<'_>, e: &str, model: &str) -> bool {
        let Ok(p) = self.policy() else { return false };
        p.permits(e).is_some_and(|m| {
            m.model == model
                && match class {
                    CallClass::Primary => true,
                    CallClass::Compaction => {
                        m.local_owned
                            && p.compaction
                                .as_ref()
                                .is_some_and(|g| g.allowed_supplies.contains(e))
                    }
                    CallClass::Critic(_) => m.capable && p.critic_role_supplies.contains(e),
                }
        })
    }
}
impl Runtime {
    /// Performs one synchronous compaction using the host grant.
    pub async fn compact(
        &self,
        id: &Id,
        epoch: u64,
        r: BridgeInferenceRequest,
    ) -> Result<InferenceAnswer> {
        self.model_proxy(id, epoch, r, CallClass::Compaction).await
    }
    /// Handles inference on a host-bound child channel.
    pub async fn critic_inference(
        &self,
        id: &Id,
        epoch: u64,
        child: &Id,
        r: BridgeInferenceRequest,
    ) -> Result<InferenceAnswer> {
        let bound = self.read(|tx| {
            Ok(read(tx, id, epoch)?.and_then(|s| {
                s.children
                    .values()
                    .find(|c| &c.grant.child_id == child)
                    .and_then(|c| c.lineage.last().cloned())
            }))
        })?;
        let channel = bound
            .map(|member| self.load_grant(&member).map(|g| self.channel_for(&g)))
            .transpose()?;
        self.bound_model_proxy(id, epoch, r, CallClass::Critic(child), channel.as_ref())
            .await
    }
    pub(crate) async fn model_placement(
        &self,
        req: PlacementRequest,
        r: &BridgeInferenceRequest,
        epoch: u64,
        class: CallClass<'_>,
    ) -> Result<PlacementDecisionRef> {
        let adapter = &self.inner.adapters.placement;
        let Some(s) = self.read(|tx| read(tx, &req.task_id, epoch))? else {
            return match class {
                CallClass::Primary => adapter.place(req).await.map_err(from_reason),
                CallClass::Compaction => Err(from_reason(CompactionDenied)),
                _ => Err(from_reason(GrantMissing)),
            };
        };
        if s.closed {
            return Err(from_reason(GrantRevoked));
        }
        if let CallClass::Critic(child) = class {
            s.child_key(child, self.time()?.instant.unix_ms())
                .map_err(from_reason)?;
        }
        let id = req.task_id.clone();
        let call = req.action_or_inference_id.clone();
        let valid = |p: &PlacementDecisionRef| {
            p.task_id == id
                && p.action_or_inference_id == call
                && p.model_ref
                    .as_ref()
                    .is_some_and(|m| s.allowed(class, &p.endpoint_ref, m))
        };
        if matches!(class, CallClass::Compaction) {
            return adapter
                .feasible(req)
                .await
                .map_err(|_| from_reason(CompactionDenied))?
                .into_iter()
                .find(|p| valid(p) && p.estimate.as_value()["tier"] == "owned")
                .ok_or_else(|| from_reason(CompactionDenied));
        }
        let endpoints = s
            .policy()
            .map_err(from_reason)?
            .admitted_profile_models
            .iter()
            .filter(|(e, m)| s.allowed(class, e, &m.model))
            .map(|(e, _)| e.clone())
            .collect::<Vec<_>>();
        if endpoints.is_empty() {
            return Err(from_reason(AuthRoleDenied));
        }
        let bounds = PlacementV2 {
            schema_version: 2,
            prefix_epoch: if matches!(class, CallClass::Primary) {
                s.next_prefix(r)?
            } else {
                0
            },
            endpoints,
            review_requested: matches!(class, CallClass::Critic(_)),
        };
        let decision = adapter.place_v2(req, bounds).await.map_err(from_reason)?;
        if !valid(&decision) {
            return Err(from_reason(AuthRoleDenied));
        }
        Ok(decision)
    }
    pub(crate) fn governed(&self, id: &Id, epoch: u64) -> Result<bool> {
        self.read(|tx| Ok(tx.governed_run(id, epoch)?.is_some()))
    }
    pub(crate) fn claim_model(
        &self,
        epoch: u64,
        p: &PlacementDecisionRef,
        r: &BridgeInferenceRequest,
        class: CallClass<'_>,
    ) -> Result<()> {
        let id = &p.task_id;
        let key = p.action_or_inference_id.as_str();
        let digest = prompt_digest(&r.messages)?;
        let cost = Units {
            operations: 1,
            tokens: r.max_units,
        };
        self.change(id, epoch, "governance.model", true, |s, now| {
            if !s.allowed(
                class,
                &p.endpoint_ref,
                p.model_ref.as_deref().ok_or(GrantMissing)?,
            ) {
                return Err(AuthRoleDenied);
            }
            let mut child = None;
            match class {
                CallClass::Critic(c) => {
                    let k = s.child_key(c, now)?;
                    let a = s.children.get_mut(&k).ok_or(GrantMissing)?;
                    a.account
                        .reserve(key, cost, a.grant.authorization.budget_cap)?;
                    child = Some(c);
                }
                _ => {
                    s.root.reserve(key, cost, s.limit()?)?;
                    if matches!(class, CallClass::Compaction) {
                        let policy = s.policy()?;
                        let ppm = policy
                            .compaction
                            .as_ref()
                            .ok_or(CompactionDenied)?
                            .max_compaction_budget_ppm
                            .unwrap_or(150000);
                        if !s.compact.held.is_empty() {
                            return Err(CompactionDenied);
                        }
                        s.compact
                            .reserve(key, cost, policy.authorized.fraction(ppm))?;
                    } else {
                        s.prefix_epoch = s.next_prefix(r).map_err(|e| e.reason_code)?;
                        s.prefix = Some((r.messages.len(), digest.clone()));
                    }
                }
            }
            Ok((
                (),
                json!({
                "call_id":key,
                "class":class.name(),
                "child_id":child,
                "endpoint":p.endpoint_ref,
                "model":p.model_ref,
                "prefix_epoch":s.prefix_epoch,
                "digest":digest,
                "reserved":cost
                }),
            ))
        })
    }
    pub(crate) fn claim_effect(
        &self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> Result<()> {
        let operations = self.operation_units(&a.adapter_id, a.canonical_parameters.as_value())?;
        self.change(
            &a.task_id,
            a.run_epoch,
            "governance.effect",
            true,
            |s, _| {
                s.root.reserve(
                    a.attempt_id.as_str(),
                    Units {
                        operations,
                        tokens: 0,
                    },
                    s.limit()?,
                )?;
                Ok((
                    (),
                    json!({
                    "call_id":a.attempt_id,
                    "operation_id":a.operation_id,
                    "target_id":a.normalized_target,
                    "binding":a.approval_binding_digest
                    }),
                ))
            },
        )
    }
}
impl Runtime {
    pub(crate) fn settle_effect(
        &self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
        no_effect: bool,
    ) -> Result<()> {
        let operations = self.operation_units(&a.adapter_id, a.canonical_parameters.as_value())?;
        let key = a.attempt_id.as_str();
        let now = self.time_or(a.intent_recorded_at);
        self.immediate(|tx| {
            settle_bound(
                tx,
                &a.task_id,
                a.run_epoch,
                key,
                Units {
                    operations,
                    tokens: 0,
                },
                now,
                no_effect.then(|| ("governance.effect", json!({"call_id":key,"not_sent":true}))),
            )
        })
    }
}
pub(crate) fn settle_bound(
    tx: &mut Tx<'_>,
    id: &Id,
    epoch: u64,
    key: &str,
    cost: Units,
    now: task_runtime_core::instant::Instant,
    refusal: Option<(&str, Value)>,
) -> std::result::Result<(), StoreError> {
    let Some(mut s) = read(tx, id, epoch)? else {
        return Ok(());
    };
    if !s.root.held.contains_key(key)
        && !s
            .children
            .values()
            .any(|c| c.account.held.contains_key(key))
    {
        // Placement and the action marker precede the final credential and
        // authority checks. Record a refusal only when no handoff was claimed.
        if let Some((kind, event)) = refusal {
            chain(
                tx,
                kind,
                task_object(id)?,
                RUNTIME_ACTOR,
                None,
                now,
                Some(json!({
                    "run_epoch":epoch,"generation":s.policy()?.policy_generation,"event":event
                })),
            )?;
        }
        return Ok(());
    }
    if let Some((k, c)) = s
        .children
        .iter_mut()
        .find(|(_, c)| c.account.held.contains_key(key))
    {
        c.account.settle(key, cost)?;
        let k = k.clone();
        s.refund(&k)?;
    } else {
        s.root.settle(key, cost)?;
        if s.compact.held.contains_key(key) {
            s.compact.settle(key, cost)?
        }
    }

    save(tx, id, epoch, &s)?;
    let details = json!({
    "run_epoch":epoch,"generation":s.policy()?.policy_generation,
    "event":{"call_id":key,"settled":cost}
    });
    chain(
        tx,
        "governance.settle",
        task_object(id)?,
        RUNTIME_ACTOR,
        None,
        now,
        Some(details),
    )
}

/// Enter the adapter while the ordering lock is held. The adapter owns the
/// submitted request from its first poll. Waiting for its reply holds no fence.
pub(crate) async fn handoff_once<F: std::future::Future>(
    runtime: &Runtime,
    generation: Option<u64>,
    guard: tokio::sync::OwnedMutexGuard<()>,
    future: F,
) -> Check<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut guard = Some(guard);
    std::future::poll_fn(|cx| {
        let _fence = if guard.is_some() {
            runtime.dispatch_fence(generation)?
        } else {
            None
        };
        let result = future.as_mut().poll(cx).map(Ok);
        drop(guard.take());
        result
    })
    .await
}

/// Adds a lifecycle change to the same transaction as its delivery record.
pub(crate) fn close_run(
    tx: &mut Tx<'_>,
    id: &Id,
    epoch: u64,
    now: task_runtime_core::instant::Instant,
    expiry: Option<u64>,
) -> std::result::Result<bool, StoreError> {
    use task_runtime_core::interrupt::{
        Drain, Halt, LeaseExpiring, PolicyRevoked, RevocationReasonCode,
    };
    let Some(mut s) = read(tx, id, epoch)? else {
        return Ok(false);
    };
    let generation = s.policy()?.policy_generation;
    let event = match expiry {
        Some(deadline) => Interrupt::LeaseExpiring {
            severity: Drain::Drain,
            payload: LeaseExpiring {
                lease_expires_at_ms: deadline,
            },
            effective_deadline_ms: deadline.min(now.unix_ms()),
        },
        None => Interrupt::PolicyRevoked {
            severity: Halt::Halt,
            payload: PolicyRevoked {
                revocation_reason_code: RevocationReasonCode::GrantRevoked,
                revoked_generation: generation,
            },
        },
    };
    let detail = s.enqueue(epoch, event.try_into().map_err(|_| InputAmbiguous)?)?;
    save(tx, id, epoch, &s)?;
    let details = json!({"run_epoch":epoch,"generation":generation,"event":detail});
    chain(
        tx,
        "governance.interrupt",
        task_object(id)?,
        RUNTIME_ACTOR,
        None,
        now,
        Some(details),
    )?;
    Ok(true)
}

impl Runtime {
    pub(crate) fn install_policy(
        &self,
        tx: &mut Tx<'_>,
        id: &Id,
        epoch: u64,
        mut policy: RunPolicy,
        now: task_runtime_core::instant::Instant,
    ) -> std::result::Result<(), StoreError> {
        let task = tx.get_task(id)?.ok_or(GrantMissing)?;
        if task.run_epoch != epoch
            || task.state != TaskState::Running
            || read(tx, id, epoch)?.is_some()
        {
            return Err(StaleStateVersion.into());
        }
        policy.admitted_profile_models.retain(|endpoint, supply| {
            let Some(tier) = self
                .inner
                .adapters
                .placement
                .supply_tier(endpoint, &supply.model)
            else {
                return false;
            };
            supply.local_owned = tier == task_runtime_adapters::traits::SupplyTier::Owned;
            true
        });
        let profile = task.execution_profile_ref.ok_or(GrantMissing)?;
        let admission = task.execution_admission_ref.ok_or(GrantMissing)?;
        let details = json!({
        "run_epoch":epoch,
        "profile_digest":profile.digest,
        "admission_id":admission.id,
        "generation":policy.policy_generation,
        "authorized":policy.authorized,
        "policy":RunPolicy{workspace_paths:Set::new(),..policy.clone()}
        });
        save(
            tx,
            id,
            epoch,
            &State {
                policy: Some(policy),
                ..State::default()
            },
        )?;
        chain(
            tx,
            "governance.parent",
            task_object(id)?,
            RUNTIME_ACTOR,
            None,
            now,
            Some(details),
        )
    }
}
