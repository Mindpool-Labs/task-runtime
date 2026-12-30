//! Host enforcement for an isolated simulator. No physical transport is provided.
use crate::{
    config::RuntimeConfig,
    error::{from_reason, from_store},
    ids::nonce,
    runtime::{Runtime, RUNTIME_ACTOR},
};
use async_trait::async_trait;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use task_runtime_adapters::traits::TimeReading;
use task_runtime_core::{
    canonical,
    digest::Digest,
    ed25519::SigningKey,
    error::RuntimeError,
    ids::Id,
    motion::*,
    profile::lease_check_ms,
    reason::ReasonCode,
    records::{
        action_intent::{ActionIntent, ActionState},
        action_receipt::ActionReceipt,
        task_run::TaskRun,
    },
    state::TaskState,
    strict_json::{from_slice, StrictMode},
};
use task_runtime_store::{Store, StoreError, Tx};
type Result<T> = std::result::Result<T, RuntimeError>;
type Command = SignedEnvelope<SignedMotionCommandV1>;
const CLOSED: ReasonCode = ReasonCode::EnvelopeClosed;
const BOUNDS: ReasonCode = ReasonCode::EnvelopeBoundsExceeded;
/// Space retained for each unresolved receipt.
pub const CLOSURE_RESERVE_BYTES: u64 = 64 * 1024;
/// Free bytes available to the database writer.
pub trait AuditStorageProbe: Send + Sync + std::fmt::Debug {
    /// Fail closed if the available capacity cannot be measured.
    fn available_bytes(&self) -> std::io::Result<u64>;
}
/// Installation gate checked before any motion envelope challenge, open, or setpoint emission.
pub trait MotionActivationGate: Send + Sync + std::fmt::Debug {
    /// Return `true` only while motion actuation is actively enabled by the host.
    fn is_motion_active(&self) -> bool;
}
#[derive(Debug)]
struct Filesystem(std::path::PathBuf);
impl AuditStorageProbe for Filesystem {
    fn available_bytes(&self) -> std::io::Result<u64> {
        let s = rustix::fs::statvfs(&self.0)?;
        s.f_bavail
            .checked_mul(s.f_frsize)
            .ok_or(std::io::ErrorKind::InvalidData.into())
    }
}
/// Count durable holds directly so rollback and recovery cannot leak capacity.
pub struct AuditStorageGuard {
    probe: Arc<dyn AuditStorageProbe>,
    required: std::sync::atomic::AtomicU64,
}
impl AuditStorageGuard {
    fn has_capacity(&self) -> bool {
        self.probe
            .available_bytes()
            .is_ok_and(|v| v >= self.required.load(std::sync::atomic::Ordering::Acquire))
    }
    pub(crate) fn check(
        &self,
        tx: &Tx<'_>,
        additional: u64,
    ) -> std::result::Result<(), StoreError> {
        let required = tx
            .count_unsettled_attempts()?
            .checked_add(additional)
            .and_then(|n| n.checked_mul(CLOSURE_RESERVE_BYTES))
            .and_then(|n| n.checked_add(1024 * 1024))
            .ok_or(ReasonCode::DependencyUnavailable)?;
        self.required
            .store(required, std::sync::atomic::Ordering::Release);
        if self.has_capacity() {
            Ok(())
        } else {
            Err(ReasonCode::DependencyUnavailable.into())
        }
    }
}
/// An installation-supplied isolated loopback receiver.
#[async_trait]
pub trait SimReceiver: Send + Sync {
    /// Return the isolated simulator domain.
    fn isolated_sim_domain_id(&self) -> &str;
    /// Return the bound direct control endpoint.
    fn direct_control_socket(&self) -> &str;
    /// Answer a fresh host challenge.
    async fn challenge(
        &self,
        host_request_nonce_hex: &str,
    ) -> std::result::Result<SignedEnvelope<ReceiverChallengeV1>, ReasonCode>;
    /// Enqueue the signed open on the first poll. Await only the receiver reply.
    /// The queue must preserve order with terminal commands.
    async fn open(
        &self,
        open: SignedEnvelope<EnvelopeOpenV1>,
    ) -> std::result::Result<SignedEnvelope<EnvelopeOpenAckV1>, ReasonCode>;
    /// Queue the terminal command without waiting for an acknowledgement.
    fn stop(&self, command: &Command);
}
#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    Pending,
    Opening,
    Active,
    Closing,
    Uncertain,
    Settled,
}
/// State protected by one mutex per installation lock owner.
pub struct ActiveMotionEnvelope {
    intent: ActionIntent,
    state: State,
    profile: (Id, String),
    open: EnvelopeOpenV1,
    action: MotionEnvelopeActionV1,
    input: EdgeMotionEnvelopeInputV1,
    cfg: PinnedSimActuatorConfig,
    sent: u64,
    anchor: u64,
    last: u64,
    boot: u64,
    limiting_bound_cause: StopReason,
    generation: Option<u64>,
    coordinator: Option<String>,
    pose: Option<TrustedPoseV1>,
    emitted: u64,
    rejected: u64,
    closing_mono_ms: Option<u64>,
    closing_boot: Option<u64>,
    closing_at: Option<tokio::time::Instant>,
    driver: tokio::runtime::Handle,
    settlement: Arc<tokio::sync::Mutex<()>>,
    stop: Option<Command>,
    open_handed_off: bool,
    key: SigningKey,
    receiver: Arc<dyn SimReceiver>,
}
type Slot = Arc<Mutex<ActiveMotionEnvelope>>;
/// Registry of live owners. SQLite provides exclusion across tasks and restarts.
pub struct MotionEnvelopeController {
    pub(crate) audit: AuditStorageGuard,
    slots: Mutex<BTreeMap<Id, Slot>>,
    queries: Mutex<BTreeMap<Id, String>>,
    last_healthy_req_sent_mono_ms: Mutex<BTreeMap<String, u64>>,
}
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
impl MotionEnvelopeController {
    pub(crate) fn new(store: &Store, c: &RuntimeConfig) -> Result<Self> {
        for (id, cfg) in &c.pinned_sim_actuators {
            cfg.validate().map_err(from_reason)?;
            if *id != cfg.robot_id {
                return Err(from_reason(BOUNDS));
            }
        }
        let probe = match c.audit_storage_guard.clone() {
            Some(p) => p,
            None => Arc::new(Filesystem(
                store.read(|tx| tx.audit_store_path()).map_err(from_store)?,
            )),
        };
        store
            .read(|tx| tx.count_unsettled_attempts())
            .map_err(from_store)?;
        Ok(Self {
            audit: AuditStorageGuard {
                probe,
                required: Default::default(),
            },
            slots: Mutex::default(),
            queries: Mutex::default(),
            last_healthy_req_sent_mono_ms: Mutex::default(),
        })
    }
    fn slot(&self, id: &Id) -> Result<Slot> {
        lock(&self.slots)
            .get(id)
            .cloned()
            .ok_or_else(|| from_reason(CLOSED))
    }
    pub(crate) fn healthy(&self, id: &str, start: &TimeReading, end: &TimeReading) {
        if start.boot_generation == end.boot_generation
            && end
                .monotonic_ms
                .checked_sub(start.monotonic_ms)
                .is_some_and(|d| d <= COORDINATOR_HTTP_TIMEOUT_MS)
        {
            let mut times = lock(&self.last_healthy_req_sent_mono_ms);
            let entry = times.entry(id.into()).or_default();
            *entry = (*entry).max(start.monotonic_ms);
        }
    }
    fn health_stop(&self, e: &ActiveMotionEnvelope) -> Option<u64> {
        let Some(id) = &e.coordinator else {
            return Some(u64::MAX);
        };
        lock(&self.last_healthy_req_sent_mono_ms)
            .get(id)?
            .checked_add(COORDINATOR_HEALTH_MAX_AGE_MS)?
            .checked_sub(e.anchor)?
            .checked_sub(e.action.t_stop_max_ms + 2 * e.cfg.link_margin_ms)
    }
}
pub(crate) fn decode<T: DeserializeOwned>(v: &serde_json::Value) -> Result<T> {
    from_slice(
        &canonical::bytes(v).map_err(from_reason)?,
        StrictMode::NoFloats,
    )
    .map_err(from_reason)
}
impl Runtime {
    pub(crate) fn sim_config(&self, id: &str) -> Result<&PinnedSimActuatorConfig> {
        self.inner
            .config
            .pinned_sim_actuators
            .get(id)
            .ok_or_else(|| from_reason(ReasonCode::TargetDenied))
    }
    pub(crate) fn edge_input<T: DeserializeOwned + Serialize>(&self, t: &TaskRun) -> Result<T> {
        let bytes = crate::files::read(&self.input_path(&t.task_id)).map_err(from_reason)?;
        let i: T = from_slice(&bytes, StrictMode::NoFloats).map_err(from_reason)?;
        if crate::tasks::input_digest(&i).map_err(from_reason)? != t.input_digest {
            return Err(from_reason(ReasonCode::InputAmbiguous));
        }
        Ok(i)
    }
    fn motion_lease(
        &self,
        tx: &Tx<'_>,
        task: &TaskRun,
        r: &TimeReading,
    ) -> std::result::Result<u64, StoreError> {
        let id = &task
            .execution_lease_ref
            .as_ref()
            .ok_or(ReasonCode::ExecutionLeaseExpired)?
            .id;
        let lease = tx.get_lease(id)?.ok_or(ReasonCode::ExecutionLeaseExpired)?;
        let elapsed = lock(&self.inner.runs)
            .get(&task.task_id)
            .filter(|s| s.epoch == task.run_epoch)
            .and_then(|s| r.monotonic_ms.checked_sub(s.anchor_ms));
        Ok(lease_check_ms(
            &lease,
            r.instant,
            &r.boot_generation.to_string(),
            elapsed.is_some(),
            elapsed.unwrap_or_default(),
        )?)
    }
}

impl Runtime {
    pub(crate) async fn motion_preflight(
        &self,
        t: &TaskRun,
        a: &ActionIntent,
    ) -> Result<Option<crate::coordinator::AuthorityWindow>> {
        match self.require_online_authority(a).await {
            Ok(window) => Ok(window),
            Err(e) => {
                let task = self.load_task(&t.task_id)?;
                if matches!(
                    e.reason_code,
                    ReasonCode::CoordinatorRefused | ReasonCode::CoordinatorDenied
                ) {
                    let _guard = self.handoff(&task.task_id).lock_owned().await;
                    self.stop_if_present(&task.task_id, stop_cause(e.reason_code));
                    self.cancel_imported_motion(&task)?;
                } else {
                    let now = self.time()?.instant;
                    let (task, _) = self.close_unsent_attempt(RUNTIME_ACTOR, &task, now)?;
                    self.pause_on_dependency(&task, e.reason_code, now)?;
                    self.signal_run(&task.task_id);
                }
                Err(e)
            }
        }
    }
    fn motion_gate_active(&self) -> bool {
        self.inner
            .config
            .motion_activation_gate
            .as_ref()
            .is_none_or(|gate| gate.is_motion_active())
    }
    /// Open a ready action through a pinned simulation receiver. The host retains the signing key.
    pub async fn open_motion_envelope(
        &self,
        task_id: &Id,
        action_id: &Id,
        receiver: Arc<dyn SimReceiver>,
        key: SigningKey,
    ) -> Result<SignedEnvelope<EnvelopeOpenV1>> {
        self.refuse_while_restoring()?;
        if !self.motion_gate_active() {
            return Err(from_reason(ReasonCode::PolicyChanged));
        }
        self.read(|tx| tx.require_task_execution(task_id))?;
        let task = self.load_task(task_id)?;
        let a = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| from_reason(CLOSED))?
            .0;
        if task.workflow_id != EDGE_MOTION_WORKFLOW
            || a.adapter_id != EDGE_MOTION_ADAPTER
            || a.task_id != *task_id
            || a.state != ActionState::Ready
            || task.active_action_id.as_ref() != Some(action_id)
            || task.state != TaskState::Running
        {
            return Err(from_reason(CLOSED));
        }
        let input: EdgeMotionEnvelopeInputV1 = self.edge_input(&task)?;
        let action: MotionEnvelopeActionV1 = decode(a.canonical_parameters.as_value())?;
        let cfg = self.sim_config(&input.robot_id)?.clone();
        if receiver.isolated_sim_domain_id() != cfg.isolated_sim_domain_id
            || receiver.direct_control_socket() != cfg.direct_control_socket
        {
            return Err(from_reason(ReasonCode::TargetDenied));
        }
        let window = self.motion_preflight(&task, &a).await?;
        validate_motion_action(&action, &input, &cfg, window.is_some()).map_err(from_reason)?;
        let actuator = cfg.actuator_id();
        let now = self.time()?.instant;
        #[cfg(test)]
        crate::containment_races::before_write().await;
        self.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            self.inner.motion.audit.check(tx, 1)?;
            // Multiple restored proposals can name the same actuator. Each
            // needs its own proof, even if no lock existed at backup time.
            if tx
                .list_attempts_in_states(&[ActionState::ReconcileNeeded])?
                .iter()
                .any(|held| {
                    held.adapter_id == EDGE_MOTION_ADAPTER
                        && held.dispatch_started_at.is_none()
                        && held.normalized_target == a.normalized_target
                })
            {
                return Err(ReasonCode::TargetConflict.into());
            }
            tx.claim_actuator_lock(&actuator, task_id, action_id, &a.attempt_id, now)
        })?;
        let mut claim = PendingClaim {
            runtime: self,
            attempt: &a,
            actuator: actuator.clone(),
            armed: true,
        };
        let host = nonce();
        let sent = self.time()?;
        let reply = tokio::time::timeout(
            Duration::from_millis(2 * cfg.link_margin_ms),
            receiver.challenge(&host),
        )
        .await
        .map_err(|_| from_reason(CLOSED))?
        .map_err(from_reason)?;
        let anchor = self.time()?;
        let ch = reply
            .verify(&cfg.receiver_pubkey_ed25519)
            .map_err(from_reason)?;
        if ch.host_request_nonce_hex != host
            || ch.actuator_id != actuator
            || ch.boot_generation != anchor.boot_generation.to_string()
            || anchor.boot_generation != sent.boot_generation
            || anchor
                .monotonic_ms
                .checked_sub(sent.monotonic_ms)
                .is_none_or(|d| d > 2 * cfg.link_margin_ms)
        {
            return Err(from_reason(BOUNDS));
        }
        let open = EnvelopeOpenV1 {
            receiver_session_id: ch.receiver_session_id.clone(),
            receiver_nonce_hex: ch.receiver_nonce_hex.clone(),
            envelope_id: nonce(),
            attempt_id: a.attempt_id.to_string(),
            task_id: task_id.to_string(),
            run_epoch: task.run_epoch,
            boot_generation: ch.boot_generation.clone(),
            actuator_id: actuator.clone(),
            topic: cfg.derived_topic(),
            publisher_id: cfg.authorized_publisher_id.clone(),
            max_linear_mm_s: action.max_linear_mm_s,
            max_angular_mrad_s: action.max_angular_mrad_s,
            max_hold_ms: action.max_hold_ms,
            envelope_deadline_offset_ms: 0,
            stop_trigger_offset_ms: 0,
            t_stop_max_ms: action.t_stop_max_ms,
            link_margin_ms: cfg.link_margin_ms,
        };
        let profile = &a.execution_profile_ref;
        let slot = Arc::new(Mutex::new(ActiveMotionEnvelope {
            intent: a.clone(),
            profile: (profile.id.clone(), profile.version.clone()),
            state: State::Pending,
            open: open.clone(),
            action,
            input,
            cfg: cfg.clone(),
            sent: sent.monotonic_ms,
            anchor: anchor.monotonic_ms,
            last: 0,
            boot: anchor.boot_generation,
            limiting_bound_cause: StopReason::EnvelopeTtl,
            generation: window.and_then(|w| w.generation),
            coordinator: window.and_then(|_| {
                self.inner
                    .coordinator
                    .get()
                    .map(|c| c.coordinator_id().into())
            }),
            pose: None,
            emitted: 0,
            rejected: 0,
            closing_mono_ms: None,
            closing_boot: None,
            closing_at: None,
            driver: tokio::runtime::Handle::current(),
            settlement: Default::default(),
            stop: None,
            open_handed_off: false,
            key,
            receiver: receiver.clone(),
        }));
        lock(&self.inner.motion.slots).insert(task_id.clone(), slot.clone());
        self.immediate(|tx| {
            tx.update_actuator_lock_handshake(
                &actuator,
                task_id,
                &a.attempt_id,
                &ch.receiver_session_id,
                &ch.receiver_nonce_hex,
                &open.envelope_id,
                anchor.instant,
            )
        })?;
        let (marked, _, mut permit) = self.begin_dispatch(task_id, action_id, None, true).await?;
        permit.online_until = window.map(|w| w.wall);
        // Give queued cancellations a chance to retire the pending slot before opening.
        tokio::task::yield_now().await;
        let lifecycle = self.inner.adapters.lifecycle.current().await;
        let gate = self.handoff(task_id).lock_owned().await;
        let authority = self.admit_grant(&self.load_grant(&a.grant_ref.id)?).await;
        let prepared = (|| {
            if !self.motion_gate_active() {
                return Err(from_reason(ReasonCode::PolicyChanged));
            }
            authority?;
            let life = lifecycle.map_err(from_reason)?;
            if life.drain_requested
                || life.input.status != task_runtime_core::profile::LifecycleStatusRead::Compatible
            {
                return Err(from_reason(ReasonCode::LifecycleDrainRequired));
            }
            let task = self.load_task(task_id)?;
            let grant = self.load_grant(&a.grant_ref.id)?;
            let acceptance = self.accepted_now(&task)?;
            if self.governed(task_id, a.run_epoch)? {
                self.claim_effect(&marked)?
            }
            let r = self.time()?;
            if window
                .is_some_and(|w| r.boot_generation != w.boot || r.monotonic_ms < w.sent_mono_ms)
            {
                return Err(from_reason(ReasonCode::TrustedTimeUncertain));
            }
            if window
                .is_some_and(|w| r.instant.unix_ms() < w.wall.0 || r.instant.unix_ms() >= w.wall.1)
            {
                return Err(from_reason(ReasonCode::AuthorityDenied));
            }
            permit.check(&marked, r.instant).map_err(from_reason)?;
            let remaining = self.read(|tx| {
                tx.require_task_execution(task_id)?;
                self.inner.motion.audit.check(tx, 0)?;
                self.motion_lease(tx, &task, &r)
            })?;
            let mut e = lock(&slot);
            let elapsed = r
                .monotonic_ms
                .checked_sub(e.anchor)
                .ok_or_else(|| from_reason(CLOSED))?;
            if e.state == State::Pending
                && self
                    .inner
                    .motion
                    .health_stop(&e)
                    .is_none_or(|d| d <= elapsed)
            {
                return Err(from_reason(ReasonCode::CoordinatorUnavailable));
            }
            if e.state != State::Pending
                || task.state != TaskState::Running
                || task.cancel_requested_at.is_some()
                || task.run_epoch != a.run_epoch
                || grant.grant_digest != a.grant_ref.digest
                || !task.grant_ids.contains(grant.root_id())
                || r.instant < grant.not_before
                || r.boot_generation != e.boot
                || r.monotonic_ms
                    .checked_sub(e.sent)
                    .and_then(|age| age.checked_add(cfg.link_margin_ms))
                    .is_none_or(|age| age >= ch.challenge_ttl_ms)
            {
                return Err(from_reason(CLOSED));
            }
            let now = r.instant.unix_ms();
            let mut ttl = e.action.envelope_ttl_ms;
            for (bound, cause) in [
                (remaining, StopReason::LeaseExpired),
                (
                    grant.expires_at.unix_ms().saturating_sub(now),
                    StopReason::GrantExpired,
                ),
                (
                    acceptance.expires_at.unix_ms().saturating_sub(now),
                    StopReason::ProfileWithdrawn,
                ),
                (
                    a.expires_at.unix_ms().saturating_sub(now),
                    StopReason::EnvelopeTtl,
                ),
                (
                    window.map_or(u64::MAX, |w| {
                        let (start, end) = w.wall;
                        end.saturating_sub(now)
                            .min((end - start).saturating_sub(r.monotonic_ms - w.sent_mono_ms))
                    }),
                    StopReason::PreflightExpired,
                ),
            ] {
                if bound < ttl {
                    ttl = bound;
                    e.limiting_bound_cause = cause
                }
            }
            let reserve = e.action.t_stop_max_ms + 2 * cfg.link_margin_ms;
            if ttl <= reserve {
                return Err(from_reason(stop_code(e.limiting_bound_cause)));
            }
            let end = elapsed
                .checked_add(ttl)
                .ok_or_else(|| from_reason(BOUNDS))?;
            e.open.envelope_deadline_offset_ms = end;
            e.open.stop_trigger_offset_ms = end - reserve;
            let signed = SignedEnvelope::sign(e.open.clone(), &e.key).map_err(from_reason)?;
            e.state = State::Opening;
            e.last = elapsed;
            Ok((signed, r.monotonic_ms))
        })();
        let (signed, start) = match prepared {
            Ok(p) => p,
            Err(err) => {
                drop(gate);
                let cause = stop_cause(err.reason_code);
                self.stop_if_present(task_id, cause);
                let cause = lock(&slot)
                    .stop
                    .as_ref()
                    .and_then(|s| s.payload.stop_reason)
                    .unwrap_or(cause);
                self.motion_receipt(&marked, MotionOutcome::unsent(cause))
                    .await?;
                claim.armed = false;
                return Err(err);
            }
        };
        claim.armed = false;
        let mut opening = OpeningGuard(Some((self, task_id)));
        let timeout = 2 * cfg.link_margin_ms;
        // The first poll hands the open to the loopback queue. A synchronous
        // stop during that poll must follow the open, never precede it.
        let mut send = std::pin::pin!(receiver.open(signed.clone()));
        let mut gate = Some(gate);
        let handoff = std::future::poll_fn(|cx| {
            // Opening is committed under the handoff guard. No receiver
            // callback runs under that guard, even on the first poll.
            let first = gate.is_some();
            drop(gate.take());
            let result = {
                let _fence = if first {
                    self.dispatch_fence(window.and_then(|w| w.generation))?
                } else {
                    None
                };
                std::future::Future::poll(send.as_mut(), cx)
            };
            if first {
                let pending = {
                    let mut e = lock(&slot);
                    e.open_handed_off = true;
                    e.stop.clone()
                };
                if let Some(stop) = pending {
                    self.drive_stop(task_id, &slot, stop)
                }
            }
            result
        });
        let ack = tokio::time::timeout(Duration::from_millis(timeout), handoff)
            .await
            .ok()
            .and_then(std::result::Result::ok);
        if !lock(&slot).open_handed_off {
            opening.0 = None;
            self.stop_if_present(task_id, StopReason::CoordinatorUnavailable);
            self.motion_receipt(
                &marked,
                MotionOutcome::unsent(StopReason::CoordinatorUnavailable),
            )
            .await?;
            return Err(from_reason(ReasonCode::CoordinatorUnavailable));
        }
        let end = self.time().ok();
        let accepted = ack
            .as_ref()
            .and_then(|v| v.verify(&cfg.receiver_pubkey_ed25519).ok())
            .is_some_and(|v| {
                v.accepted
                    && v.receiver_session_id == open.receiver_session_id
                    && v.receiver_nonce_hex == open.receiver_nonce_hex
                    && v.envelope_id == open.envelope_id
                    && v.attempt_id == open.attempt_id
                    && v.actuator_id == actuator
                    && end.as_ref().is_some_and(|r| {
                        r.boot_generation == anchor.boot_generation
                            && r.monotonic_ms
                                .checked_sub(start)
                                .is_some_and(|d| d <= timeout)
                            && v.opened_offset_ms
                                <= r.monotonic_ms.saturating_sub(sent.monotonic_ms)
                    })
            });
        {
            let mut e = lock(&slot);
            if accepted && e.state == State::Opening {
                e.state = State::Active
            } else {
                drop(e);
                self.stop_if_present(task_id, StopReason::AckTimeout);
                return Err(from_reason(CLOSED));
            }
        }
        opening.0 = None;
        self.check_envelope_timer(task_id)?;
        self.watch_envelope(task_id.clone(), &slot);
        Ok(signed)
    }
    fn watch_envelope(&self, id: Id, slot: &Slot) {
        let runtime = Arc::downgrade(&self.inner);
        let owner = Arc::downgrade(slot);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                let (Some(inner), Some(s)) = (runtime.upgrade(), owner.upgrade()) else {
                    break;
                };
                if lock(&s).state != State::Active {
                    break;
                }
                let rt = Runtime { inner };
                if rt.check_envelope_timer(&id).is_err() {
                    break;
                }
            }
        });
    }
}
/// Before transmission a dropped future has no receiver effect.
struct PendingClaim<'a> {
    runtime: &'a Runtime,
    attempt: &'a ActionIntent,
    actuator: String,
    armed: bool,
}
impl Drop for PendingClaim<'_> {
    fn drop(&mut self) {
        if self.armed {
            let a = self.attempt;
            let marked = self
                .runtime
                .read(|tx| tx.get_action_versioned(&a.action_id));
            if let Ok(Some((current, _))) = marked {
                if current.attempt_id == a.attempt_id && current.state == ActionState::Dispatching {
                    let rt = self.runtime.clone();
                    tokio::spawn(async move {
                        let _ = rt
                            .motion_receipt(&current, MotionOutcome::unsent(StopReason::AckTimeout))
                            .await;
                    });
                    return;
                }
            } else {
                return;
            }
            lock(&self.runtime.inner.motion.slots).remove(&a.task_id);
            let _ = self.runtime.immediate(|tx| {
                tx.release_actuator_lock(&self.actuator, &a.task_id, &a.attempt_id)
            });
        }
    }
}
impl ActiveMotionEnvelope {
    fn command(
        &self,
        linear: i64,
        angular: i64,
        apply: u64,
        hold: u64,
        reason: Option<StopReason>,
    ) -> Result<Command> {
        let o = &self.open;
        SignedEnvelope::sign(
            SignedMotionCommandV1 {
                receiver_session_id: o.receiver_session_id.clone(),
                receiver_nonce_hex: o.receiver_nonce_hex.clone(),
                envelope_id: o.envelope_id.clone(),
                attempt_id: o.attempt_id.clone(),
                task_id: o.task_id.clone(),
                run_epoch: o.run_epoch,
                actuator_id: o.actuator_id.clone(),
                topic: o.topic.clone(),
                publisher_id: o.publisher_id.clone(),
                seq: self.emitted + 1,
                apply_by_offset_ms: apply,
                hold_until_offset_ms: hold,
                linear_mm_s: linear,
                angular_mrad_s: angular,
                safe_stop: reason.is_some(),
                stop_reason: reason,
            },
            &self.key,
        )
        .map_err(from_reason)
    }
    fn close(&mut self, cause: StopReason, now: Option<TimeReading>) -> Result<(Command, bool)> {
        if let Some(stop) = &self.stop {
            return Ok((stop.clone(), false));
        }
        if self.state == State::Settled {
            return Err(from_reason(CLOSED));
        }
        let send = self.open_handed_off;
        self.closing_mono_ms = now.as_ref().map(|r| r.monotonic_ms);
        self.closing_boot = now.map(|r| r.boot_generation);
        self.closing_at = Some(tokio::time::Instant::now());
        self.state = State::Closing;
        let command = self.command(0, 0, 0, 0, Some(cause))?;
        self.stop = Some(command.clone());
        Ok((command, send))
    }
    fn pose_ok(&self, p: &TrustedPoseV1, now: u64) -> bool {
        if p.receiver_session_id != self.open.receiver_session_id
            || p.receiver_nonce_hex != self.open.receiver_nonce_hex
            || p.actuator_id != self.open.actuator_id
            || p.coordinate_frame_id != self.cfg.coordinate_frame_id
            || p.uncertainty_mm > self.input.pose_uncertainty_mm
            || now
                .checked_sub(self.sent)
                .and_then(|v| v.checked_sub(p.pose_offset_ms))
                .is_none_or(|age| age > self.input.pose_max_age_ms)
        {
            return false;
        }
        if let Some(prev) = &self.pose {
            if p.pose_seq == prev.pose_seq {
                return p == prev;
            }
            if p.pose_seq < prev.pose_seq || p.pose_offset_ms < prev.pose_offset_ms {
                return false;
            }
            let delta = i128::from(p.pose_offset_ms - prev.pose_offset_ms);
            let dx = i128::from(p.x_mm) - i128::from(prev.x_mm);
            let dy = i128::from(p.y_mm) - i128::from(prev.y_mm);
            let max = delta * i128::from(self.cfg.sim_hard_linear_mm_s)
                + 1000 * (2 * i128::from(self.input.pose_uncertainty_mm) + 1);
            if dx.abs() > max / 1000
                || dy.abs() > max / 1000
                || (dx * dx + dy * dy) * 1_000_000 > max * max
            {
                return false;
            }
        }
        self.action
            .margin(&self.input, &self.cfg)
            .is_ok_and(|margin| {
                point_strictly_inside(p.x_mm, p.y_mm, &self.action.geofence_mm, margin)
            })
    }
}
impl Runtime {
    /// Stop live motion for this tenant without database access.
    pub fn stop_tenant_motion(&self, org_id: &neuronedge_os_types::TenantId) {
        let ids: Vec<_> = lock(&self.inner.motion.slots).keys().cloned().collect();
        for id in ids {
            self.stop_task_motion_for_org(&id, org_id.as_str(), StopReason::Cancelled);
        }
    }
    pub(crate) fn stop_task_motion_for_org(&self, id: &Id, org_id: &str, cause: StopReason) {
        let _ = self.request_scoped_stop(id, cause, Some(org_id));
    }
    pub(crate) fn stop_coordinator_motion(&self, coordinator: &str, cause: StopReason) {
        let slots = lock(&self.inner.motion.slots).clone();
        for (id, slot) in slots {
            if lock(&slot).coordinator.as_deref() == Some(coordinator) {
                self.stop_if_present(&id, cause);
            }
        }
    }
    pub(crate) fn stop_all_motion(&self, cause: StopReason) {
        let _ = self.stop_all_motion_envelopes(cause);
    }
    /// Stop every live in-memory motion envelope immediately without reading the database.
    pub fn stop_all_motion_envelopes(&self, cause: StopReason) -> usize {
        let ids: Vec<_> = lock(&self.inner.motion.slots).keys().cloned().collect();
        let mut stopped = 0;
        for id in ids {
            if self.request_stop_envelope(&id, cause).is_ok() {
                stopped += 1;
            }
        }
        stopped
    }
    pub(crate) fn stop_if_present(&self, id: &Id, cause: StopReason) {
        let _ = self.request_stop_envelope(id, cause);
    }
    pub(crate) fn stop_profile(&self, id: &Id, version: &str) {
        let slots = lock(&self.inner.motion.slots).clone();
        for (task, slot) in slots {
            let matches = {
                let e = lock(&slot);
                e.profile.0 == *id && e.profile.1 == version
            };
            if matches {
                self.stop_if_present(&task, StopReason::ProfileWithdrawn)
            }
        }
    }
    /// Close once. Every caller gets the same terminal bytes, even after a competing stop.
    pub fn request_stop_envelope(&self, id: &Id, cause: StopReason) -> Result<Command> {
        self.request_scoped_stop(id, cause, None)
    }
    fn request_scoped_stop(
        &self,
        id: &Id,
        cause: StopReason,
        org_id: Option<&str>,
    ) -> Result<Command> {
        let slot = self.inner.motion.slot(id)?;
        let mut e = lock(&slot);
        if org_id.is_some_and(|org| org != e.intent.org_id.as_str()) {
            return Err(from_reason(CLOSED));
        }
        let (command, send) = e.close(cause, self.time().ok())?;
        drop(e);
        if send {
            self.drive_stop(id, &slot, command.clone())
        }
        Ok(command)
    }
    /// Check host deadlines independently of incoming proposals.
    pub fn check_envelope_timer(&self, id: &Id) -> Result<()> {
        self.evaluate_motion(id, None).map(|_| ())
    }
    /// Authenticate a pose and issue at most one bounded command.
    pub fn evaluate_setpoint(
        &self,
        id: &Id,
        linear_mm_s: i64,
        angular_mrad_s: i64,
        signed_pose: &SignedEnvelope<TrustedPoseV1>,
    ) -> Result<Command> {
        self.evaluate_motion(id, Some((linear_mm_s, angular_mrad_s, signed_pose)))?
            .ok_or_else(|| from_reason(CLOSED))
    }
    fn evaluate_motion(
        &self,
        id: &Id,
        proposal: Option<(i64, i64, &SignedEnvelope<TrustedPoseV1>)>,
    ) -> Result<Option<Command>> {
        let controller = &self.inner.motion;
        let slot = controller.slot(id)?;
        let intent = {
            let e = lock(&slot);
            if e.state != State::Active {
                return Err(from_reason(CLOSED));
            }
            e.intent.clone()
        };
        if let Err(err) = self.read(|tx| crate::defense::Inspection::check(self, tx, &intent, None))
        {
            self.stop_if_present(id, StopReason::Cancelled);
            return Err(err);
        }
        let mut e = lock(&slot);
        if e.state != State::Active {
            return Err(from_reason(CLOSED));
        }
        let reading = self.time();
        let mut local_only_stop = false;
        let result = (|| {
            use StopReason::*;
            if !self.motion_gate_active() {
                return Err(PackDisabled);
            }
            let r = reading.map_err(|_| ClockFault)?;
            let elapsed = r.monotonic_ms.checked_sub(e.anchor).ok_or(ClockFault)?;
            if e.boot != r.boot_generation || elapsed < e.last {
                return Err(ClockFault);
            }
            if elapsed >= e.open.stop_trigger_offset_ms {
                return Err(e.limiting_bound_cause);
            }
            if !controller.audit.has_capacity() {
                return Err(AuditStorageExhausted);
            }
            let _fence = self.try_dispatch_fence(e.generation).map_err(|err| {
                local_only_stop = matches!(err, crate::reconnect::FenceError::Contended);
                CoordinatorUnavailable
            })?;
            let health = controller.health_stop(&e).ok_or_else(|| {
                local_only_stop = true;
                CoordinatorUnavailable
            })?;
            if elapsed >= health {
                local_only_stop = true;
                return Err(CoordinatorUnavailable);
            }

            if elapsed - e.last >= e.action.max_hold_ms {
                return Err(HoldExpired);
            }
            if e.emitted >= e.action.max_setpoints || e.emitted >= MAX_MOTION_SEQ {
                return Err(MaxSetpoints);
            }
            let Some((linear, angular, signed)) = proposal else {
                return Ok(None);
            };
            if linear.unsigned_abs() > e.action.max_linear_mm_s
                || angular.unsigned_abs() > e.action.max_angular_mrad_s
            {
                return Err(BoundsViolation);
            }
            let p = signed
                .verify(&e.cfg.receiver_pubkey_ed25519)
                .map_err(|_| PoseFault)?;
            if !e.pose_ok(p, r.monotonic_ms) {
                return Err(PoseFault);
            }
            let hold = elapsed
                .checked_add(e.action.max_hold_ms)
                .ok_or(ClockFault)?
                .min(e.open.stop_trigger_offset_ms)
                .min(health);
            let apply = elapsed
                .checked_add(e.cfg.link_margin_ms)
                .ok_or(ClockFault)?
                .min(hold);
            let signed = e
                .command(linear, angular, apply, hold, None)
                .map_err(|_| BoundsViolation)?;
            e.last = elapsed;
            e.emitted += 1;
            e.pose = Some(p.clone());
            Ok(Some(signed))
        })();
        match result {
            Ok(cmd) => Ok(cmd),
            Err(reason) => {
                if !local_only_stop
                    && matches!(
                        reason,
                        StopReason::CoordinatorUnavailable | StopReason::ClockFault
                    )
                {
                    self.disarm_fence();
                }
                if proposal.is_some() {
                    e.rejected += 1;
                }
                let (cmd, send) = e.close(reason, self.time().ok())?;
                drop(e);
                if send {
                    self.drive_stop(id, &slot, cmd)
                }
                Err(from_reason(
                    if matches!(reason, StopReason::BoundsViolation | StopReason::PoseFault) {
                        BOUNDS
                    } else {
                        CLOSED
                    },
                ))
            }
        }
    }
    /// Settle a closed attempt only on authenticated evidence of zero velocity.
    pub async fn settle_motion_envelope(
        &self,
        id: &Id,
        ack: Option<&SignedEnvelope<SafeStopAckV1>>,
    ) -> Result<ActionReceipt> {
        let slot = self.inner.motion.slot(id)?;
        let serial = lock(&slot).settlement.clone();
        let _settling = serial.lock().await;
        let (attempt, outcome) = {
            let e = lock(&slot);
            if !matches!(e.state, State::Closing | State::Uncertain)
                || !e.open_handed_off
                || e.open.stop_trigger_offset_ms == 0
            {
                return Err(from_reason(CLOSED));
            }
            let stop = &e.stop.as_ref().ok_or_else(|| from_reason(CLOSED))?.payload;
            let valid = e.ack_timely(self.time().ok())
                && ack
                    .and_then(|a| a.verify(&e.cfg.receiver_pubkey_ed25519).ok())
                    .is_some_and(|a| {
                        a.receiver_session_id == stop.receiver_session_id
                            && a.receiver_nonce_hex == stop.receiver_nonce_hex
                            && a.envelope_id == stop.envelope_id
                            && a.attempt_id == stop.attempt_id
                            && a.task_id == stop.task_id
                            && a.run_epoch == stop.run_epoch
                            && a.actuator_id == stop.actuator_id
                            && a.stop_seq == stop.seq
                            && Some(a.stop_reason) == stop.stop_reason
                            && a.stop_accepted
                            && a.observed_stationary
                            && a.observed_linear_mm_s == 0
                            && a.observed_angular_mrad_s == 0
                    });
            let digest = if valid {
                Some(Digest::sha256(
                    &canonical::bytes(&ack).map_err(from_reason)?,
                ))
            } else {
                None
            };
            (
                stop.attempt_id.clone(),
                MotionOutcome {
                    cause: stop.stop_reason,
                    amount: valid.then_some(e.emitted),
                    emitted: Some(e.emitted),
                    rejected: Some(e.rejected),
                    ack_digest: digest,
                    ..Default::default()
                },
            )
        };
        let a = self.motion_attempt(id)?;
        if a.attempt_id.as_str() == attempt
            && a.state == ActionState::ReconcileNeeded
            && outcome.ack_digest.is_some()
        {
            // A previous invalid answer already quarantined this attempt.
            // Stop retries on timely proof, but require a fresh status query
            // to change a durable unknown receipt.
            let prior = self
                .read(|tx| tx.get_receipt_for(&a.action_id, &a.attempt_id))?
                .ok_or_else(|| from_reason(CLOSED))?
                .0;
            let mut slots = lock(&self.inner.motion.slots);
            if slots.get(id).is_some_and(|s| Arc::ptr_eq(s, &slot)) {
                lock(&slot).state = State::Settled;
                slots.remove(id);
            }
            return Ok(prior);
        }
        if a.attempt_id.as_str() != attempt || a.state != ActionState::Dispatching {
            return Err(from_reason(CLOSED));
        }
        self.motion_receipt(&a, outcome).await
    }
    fn motion_attempt(&self, id: &Id) -> Result<ActionIntent> {
        let task = self.load_task(id)?;
        let action = task.active_action_id.ok_or_else(|| from_reason(CLOSED))?;
        self.read(|tx| tx.get_action_versioned(&action))?
            .map(|v| v.0)
            .filter(|a| a.task_id == *id && a.adapter_id == EDGE_MOTION_ADAPTER)
            .ok_or_else(|| from_reason(CLOSED))
    }
    /// Issue one fresh status challenge for the current uncertain attempt.
    pub fn receiver_status_query(
        &self,
        id: &Id,
        key: &SigningKey,
    ) -> Result<SignedEnvelope<ReceiverStatusQueryV1>> {
        let a = self.motion_attempt(id)?;
        if a.state != ActionState::ReconcileNeeded {
            return Err(from_reason(CLOSED));
        }
        let action: MotionEnvelopeActionV1 = decode(a.canonical_parameters.as_value())?;
        let cfg = self.sim_config(&action.robot_id)?;
        if a.dispatch_started_at.is_none() {
            // An attempt-wide query names no historical receiver session.
            let query = SignedEnvelope::sign(
                ReceiverStatusQueryV1 {
                    query_nonce_hex: nonce(),
                    actuator_id: cfg.actuator_id(),
                    attempt_id: a.attempt_id.to_string(),
                    envelope_id: a.attempt_id.to_string(),
                    expected_receiver_session_id: "restore".into(),
                    expected_receiver_nonce_hex: "0".repeat(64),
                },
                key,
            )
            .map_err(from_reason)?;
            lock(&self.inner.motion.queries)
                .insert(a.attempt_id, query.payload.query_nonce_hex.clone());
            return Ok(query);
        }
        let l = self
            .read(|tx| tx.get_actuator_lock(&cfg.actuator_id()))?
            .filter(|l| l.task_id == *id && l.attempt_id == a.attempt_id)
            .ok_or_else(|| from_reason(CLOSED))?;
        let query = SignedEnvelope::sign(
            ReceiverStatusQueryV1 {
                query_nonce_hex: nonce(),
                actuator_id: l.actuator_id,
                envelope_id: l.envelope_id.ok_or_else(|| from_reason(CLOSED))?,
                attempt_id: l.attempt_id.to_string(),
                expected_receiver_session_id: l
                    .receiver_session_id
                    .ok_or_else(|| from_reason(CLOSED))?,
                expected_receiver_nonce_hex: l
                    .receiver_nonce_hex
                    .ok_or_else(|| from_reason(CLOSED))?,
            },
            key,
        )
        .map_err(from_reason)?;
        lock(&self.inner.motion.queries)
            .insert(a.attempt_id, query.payload.query_nonce_hex.clone());
        Ok(query)
    }
    /// Resolve an uncertain outcome against the durable handshake after a restart.
    pub async fn reconcile_actuator_from_status(
        &self,
        id: &Id,
        query_nonce_hex: &str,
        reply: &SignedEnvelope<ReceiverStatusReplyV1>,
    ) -> Result<ActionReceipt> {
        self.reconcile_motion(id, query_nonce_hex, reply, None)
            .await
    }
    pub(crate) async fn reconcile_motion(
        &self,
        id: &Id,
        query_nonce_hex: &str,
        reply: &SignedEnvelope<ReceiverStatusReplyV1>,
        operator: Option<String>,
    ) -> Result<ActionReceipt> {
        let a = self.motion_attempt(id)?;
        let action: MotionEnvelopeActionV1 = decode(a.canonical_parameters.as_value())?;
        let cfg = self.sim_config(&action.robot_id)?;
        let v = reply
            .verify(&cfg.receiver_pubkey_ed25519)
            .map_err(from_reason)?;
        if a.dispatch_started_at.is_none() {
            let actor = operator.ok_or_else(|| from_reason(ReasonCode::ReconciliationRequired))?;
            if a.state != ActionState::ReconcileNeeded
                || v.query_nonce_hex != query_nonce_hex
                || v.actuator_id != cfg.actuator_id()
                || v.attempt_id != a.attempt_id.as_str()
                || v.envelope_id != v.attempt_id
                || !v.observed_stationary
                || v.observed_linear_mm_s != 0
                || v.observed_angular_mrad_s != 0
                || v.accepted_setpoints > action.max_setpoints
            {
                return Err(from_reason(ReasonCode::ReconciliationRequired));
            }
            use task_runtime_core::state::ActionOutcome;
            let outcome = match v.status {
                ReceiverSessionStatus::NeverOpenedStationary if v.accepted_setpoints == 0 => {
                    ActionOutcome::KnownNoEffect
                }
                ReceiverSessionStatus::ResetStationaryNoSession => ActionOutcome::Failed,
                _ => return Err(from_reason(ReasonCode::ReconciliationRequired)),
            };
            let _ledger = self.ledger_lock().await;
            self.consume_status_nonce(&a.attempt_id, query_nonce_hex)?;
            let digest = Digest::sha256(&canonical::bytes(reply).map_err(from_reason)?);
            let settlement = if outcome == ActionOutcome::Failed
                && self
                    .read(|tx| tx.get_reservation(&a.budget_reservation_id))?
                    .is_some()
            {
                let mut entries = self
                    .read(|tx| tx.get_reservation(&a.budget_reservation_id))?
                    .map(|r| crate::authority::entries_of(&r.reservation.values))
                    .transpose()?
                    .unwrap_or_default();
                for entry in &mut entries {
                    if entry.unit == "operations" {
                        entry.amount = 1;
                    } else if entry.unit == "motion_setpoints" {
                        entry.amount = action.max_setpoints;
                    } else {
                        entry.amount = 0;
                    }
                }
                let values = task_runtime_core::records::grant::BudgetValues::new(entries)
                    .map_err(from_reason)?;
                Some(task_runtime_core::budget::Settlement::Known(values))
            } else {
                None
            };
            return self.record_resolution(
                &actor,
                &a,
                crate::reconcile::Resolution {
                    outcome,
                    reason: Some(ReasonCode::OutcomeUnknown),
                    provider_action_id: None,
                    status_query_ref: None,
                    evidence_ref: Some(digest.to_string()),
                    response_digest: Some(digest),
                    settlement,
                },
                false,
                &actor,
            );
        }
        let l = self
            .read(|tx| tx.get_actuator_lock(&cfg.actuator_id()))?
            .ok_or_else(|| from_reason(CLOSED))?;
        let session = l.receiver_session_id.ok_or_else(|| from_reason(CLOSED))?;
        let same = v.current_receiver_session_id == session;
        use ReceiverSessionStatus::*;
        if a.state != ActionState::ReconcileNeeded
            || l.task_id != *id
            || l.action_id != a.action_id
            || l.attempt_id != a.attempt_id
            || v.query_nonce_hex != query_nonce_hex
            || v.actuator_id != l.actuator_id
            || Some(&v.envelope_id) != l.envelope_id.as_ref()
            || v.attempt_id != a.attempt_id.as_str()
            || !v.observed_stationary
            || v.observed_linear_mm_s != 0
            || v.observed_angular_mrad_s != 0
            || v.accepted_setpoints > action.max_setpoints
            || !matches!(
                (v.status, same),
                (ClosedStationary | NeverOpenedStationary, true)
                    | (ResetStationaryNoSession, false)
            )
        {
            return Err(from_reason(ReasonCode::ReconciliationRequired));
        }
        self.consume_status_nonce(&a.attempt_id, query_nonce_hex)?;
        self.motion_receipt(
            &a,
            MotionOutcome {
                amount: Some(action.max_setpoints),
                reply_digest: Some(Digest::sha256(
                    &canonical::bytes(reply).map_err(from_reason)?,
                )),
                operator,
                ..Default::default()
            },
        )
        .await
    }
    fn consume_status_nonce(&self, id: &Id, nonce: &str) -> Result<()> {
        let mut pending = lock(&self.inner.motion.queries);
        if pending.get(id).map(String::as_str) != Some(nonce) {
            return Err(from_reason(ReasonCode::ReconciliationRequired));
        }
        pending.remove(id);
        Ok(())
    }
    pub(crate) fn commit_motion_receipt(
        &self,
        a: &ActionIntent,
        mut request: task_runtime_store::ReceiptRequest,
        cause: Option<StopReason>,
    ) -> Result<()> {
        let action: MotionEnvelopeActionV1 = decode(a.canonical_parameters.as_value())?;
        let actuator = self.sim_config(&action.robot_id)?.actuator_id();
        let id = &a.task_id;
        let unknown = request.next_state == ActionState::ReconcileNeeded;
        let paused = self.immediate(|tx| {
            let current = tx.get_task(id)?.ok_or(CLOSED)?;
            let owner = tx.get_actuator_lock(&actuator)?.ok_or(CLOSED)?;
            if current.active_action_id.as_ref() != Some(&a.action_id)
                || current.run_epoch != a.run_epoch
                || owner.attempt_id != a.attempt_id
                || owner.task_id != *id
                || current.state.is_terminal()
            {
                return Err(CLOSED.into());
            }
            let live = self
                .time()
                .is_ok_and(|r| self.motion_lease(tx, &current, &r).is_ok());
            let mut next = current.clone();
            if unknown {
                next.state = TaskState::ReconcileNeeded
            } else {
                next.active_action_id = None;
                let imported_grant_expired = cause == Some(StopReason::GrantExpired)
                    && current
                        .external_refs
                        .iter()
                        .any(|r| r.coordinator_id.is_some());
                if current.cancel_requested_at.is_some() || imported_grant_expired {
                    if next.cancel_requested_at.is_none() {
                        next.cancel_requested_at = Some(request.now);
                        next.cancel_requested_by =
                            Some(crate::coordinator::COORDINATOR_ACTOR.to_owned());
                    }
                    next.state = TaskState::Cancelled;
                    next.terminal_at = Some(request.now)
                } else if !matches!(
                    cause,
                    Some(
                        StopReason::NormalCompletion
                            | StopReason::MaxSetpoints
                            | StopReason::EnvelopeTtl
                    )
                ) || !live
                    || current.state != TaskState::Running
                    || request.next_state == ActionState::KnownNoEffect
                    || a.state == ActionState::ReconcileNeeded
                {
                    next.state = TaskState::PausedDependency
                }
                tx.release_actuator_lock(&actuator, id, &a.attempt_id)?;
            }
            let pause = next.state != TaskState::Running;
            if pause {
                if let Some(l) = &current.execution_lease_ref {
                    let reason = match cause.map(stop_code) {
                        Some(ReasonCode::NormalStop) if unknown => ReasonCode::OutcomeUnknown,
                        Some(ReasonCode::NormalStop) if !live => ReasonCode::ExecutionLeaseExpired,
                        Some(code) => code,
                        None => request
                            .receipt
                            .outcome_reason_code
                            .unwrap_or(ReasonCode::OutcomeUnknown),
                    };
                    crate::tasks::stop_live_lease_for(
                        tx,
                        &l.id,
                        reason,
                        &request.actor,
                        request.now,
                    )?;
                }
            }
            next.state_version += 1;
            next.updated_at = request.now;
            request.task = Some(task_runtime_store::TaskUpdate {
                next,
                expected_version: current.state_version,
            });
            tx.record_receipt(&request)?;
            if let Some(digest) = &request.receipt.response_digest {
                crate::reconcile::chain_reconciled(
                    tx,
                    a,
                    &digest.to_string(),
                    &request.actor,
                    request.now,
                )?;
            }
            self.log_outcome(tx, &request.receipt, request.now)?;
            if !unknown {
                crate::governance::settle_bound(
                    tx,
                    id,
                    a.run_epoch,
                    a.attempt_id.as_str(),
                    crate::governance::Units {
                        operations: u64::from(request.next_state == ActionState::Succeeded),
                        tokens: 0,
                    },
                    request.now,
                    None,
                )?;
            }
            if !unknown {
                crate::reconcile::clear_in_flight_quarantines(
                    tx,
                    id,
                    &request.actor,
                    &request.actor,
                    request.now,
                )?
            }
            Ok(pause)
        })?;
        let mut slots = lock(&self.inner.motion.slots);
        if let Some(s) = slots.get(id) {
            let mut e = lock(s);
            if e.open.attempt_id == a.attempt_id.as_str() {
                if unknown {
                    e.state = State::Uncertain;
                } else {
                    e.state = State::Settled;
                    drop(e);
                    slots.remove(id);
                }
            }
        }
        drop(slots);
        if paused {
            self.signal_run(id)
        }
        Ok(())
    }
}

/// A cancelled open future may already have reached the receiver.
struct OpeningGuard<'a>(Option<(&'a Runtime, &'a Id)>);
impl Drop for OpeningGuard<'_> {
    fn drop(&mut self) {
        if let Some((rt, id)) = self.0.take() {
            rt.stop_if_present(id, StopReason::AckTimeout);
        }
    }
}

#[derive(Default)]
pub(crate) struct MotionOutcome {
    pub cause: Option<StopReason>,
    pub amount: Option<u64>,
    pub emitted: Option<u64>,
    pub rejected: Option<u64>,
    pub ack_digest: Option<Digest>,
    pub reply_digest: Option<Digest>,
    pub operator: Option<String>,
    pub unsent: bool,
}
impl MotionOutcome {
    // A restart cannot recover in-memory counters. Preserve unknown values
    // instead of reporting zero emitted commands for a crashed attempt.
    pub(crate) fn bounded_result(
        &self,
    ) -> std::result::Result<task_runtime_core::records::BoundedValue, ReasonCode> {
        task_runtime_core::records::BoundedValue::new(serde_json::json!({
            "setpoints_emitted":self.emitted,"rejected_setpoints":self.rejected,
            "stop_cause":self.cause,"stop_ack_digest":self.ack_digest
        }))
    }
    pub(crate) fn recovered(
        a: &ActionIntent,
    ) -> std::result::Result<Option<task_runtime_core::records::BoundedValue>, ReasonCode> {
        (a.adapter_id == EDGE_MOTION_ADAPTER)
            .then(|| Self::default().bounded_result())
            .transpose()
    }
    fn unsent(cause: StopReason) -> Self {
        Self {
            cause: Some(cause),
            unsent: true,
            emitted: Some(0),
            rejected: Some(0),
            ..Default::default()
        }
    }
}
pub(crate) fn stop_code(reason: StopReason) -> ReasonCode {
    use StopReason::*;
    match reason {
        NormalCompletion | MaxSetpoints | EnvelopeTtl => ReasonCode::NormalStop,
        BoundsViolation | PoseFault => BOUNDS,
        ClockFault => ReasonCode::TrustedTimeUncertain,
        LeaseExpired => ReasonCode::ExecutionLeaseExpired,
        GrantExpired => ReasonCode::GrantExpired,
        GrantRevoked => ReasonCode::GrantRevoked,
        LifecycleDrain => ReasonCode::LifecycleDrainRequired,
        ProfileWithdrawn => ReasonCode::ProfileWithdrawn,
        PackDisabled => ReasonCode::PolicyChanged,
        CoordinatorUnavailable | PreflightExpired => ReasonCode::CoordinatorUnavailable,
        CoordinatorRefused => ReasonCode::CoordinatorRefused,
        CoordinatorAuthRejected => ReasonCode::CoordinatorAuthRejected,
        AuditStorageExhausted => ReasonCode::DependencyUnavailable,
        HoldExpired | Cancelled => CLOSED,
        AckTimeout => ReasonCode::OutcomeUnknown,
    }
}
pub(crate) fn stop_cause(code: ReasonCode) -> StopReason {
    use ReasonCode::*;
    match code {
        LifecycleDrainRequired => StopReason::LifecycleDrain,
        ExecutionLeaseExpired => StopReason::LeaseExpired,
        TrustedTimeUncertain => StopReason::ClockFault,
        GrantExpired => StopReason::GrantExpired,
        GrantRevoked | GrantMissing | CoordinatorDenied => StopReason::GrantRevoked,
        ProfileExpired | ProfileWithdrawn | ProfileUntrusted => StopReason::ProfileWithdrawn,
        PolicyChanged => StopReason::PackDisabled,
        CoordinatorRefused => StopReason::CoordinatorRefused,
        CoordinatorAuthRejected => StopReason::CoordinatorAuthRejected,
        CoordinatorUnavailable => StopReason::CoordinatorUnavailable,
        DependencyUnavailable => StopReason::AuditStorageExhausted,
        AuthorityDenied => StopReason::PreflightExpired,
        EnvelopeBoundsExceeded => StopReason::BoundsViolation,
        _ => StopReason::AckTimeout,
    }
}
impl ActiveMotionEnvelope {
    fn retry_expired(&self, now: Option<TimeReading>) -> bool {
        let budget = self.action.t_stop_max_ms + 2 * self.cfg.link_margin_ms;
        self.closing_at
            .is_some_and(|t| t.elapsed() > Duration::from_millis(budget))
            || now.is_some_and(|r| {
                Some(r.boot_generation) == self.closing_boot
                    && self
                        .closing_mono_ms
                        .and_then(|t| r.monotonic_ms.checked_sub(t))
                        .is_some_and(|d| d > budget)
            })
    }
    fn ack_timely(&self, now: Option<TimeReading>) -> bool {
        let budget = self.action.t_stop_max_ms + 2 * self.cfg.link_margin_ms;
        self.closing_at
            .is_some_and(|t| t.elapsed() <= Duration::from_millis(budget))
            && (self.closing_mono_ms.is_none()
                || now.is_some_and(|r| {
                    Some(r.boot_generation) == self.closing_boot
                        && self
                            .closing_mono_ms
                            .and_then(|t| r.monotonic_ms.checked_sub(t))
                            .is_some_and(|dt| dt <= budget)
                }))
    }
}
impl Runtime {
    // The first transmission is synchronous. Only the owner of the transition
    // to Closing starts a retry loop, including a stop during the open poll.
    fn drive_stop(&self, id: &Id, slot: &Slot, command: Command) {
        let (receiver, handle, interval) = {
            let e = lock(slot);
            (
                e.receiver.clone(),
                e.driver.clone(),
                Duration::from_millis(e.cfg.link_margin_ms.clamp(1, 25)),
            )
        };
        receiver.stop(&command);
        let rt = self.clone();
        let id = id.clone();
        let slot = slot.clone();
        handle.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                {
                    let e = lock(&slot);
                    if !matches!(e.state, State::Closing | State::Uncertain) {
                        return;
                    }
                    if e.retry_expired(rt.time().ok()) {
                        break;
                    }
                }
                receiver.stop(&command);
            }
            if rt
                .inner
                .motion
                .slot(&id)
                .is_ok_and(|s| Arc::ptr_eq(&s, &slot))
            {
                if lock(&slot).state == State::Closing {
                    let _ = rt.settle_motion_envelope(&id, None).await;
                }
                let mut slots = lock(&rt.inner.motion.slots);
                if slots.get(&id).is_some_and(|s| Arc::ptr_eq(s, &slot))
                    && lock(&slot).state == State::Uncertain
                {
                    slots.remove(&id);
                }
            }
        });
    }
}
