//! The runtime handle: its construction, the role check of each call, the evidence helpers, and
//! the run loop of a started task.

use crate::config::RuntimeConfig;
use crate::error::{error, from_reason, from_store};
use crate::statelock::StateDirLock;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use task_runtime_adapters::capabilities::{Capabilities, Capability};
use task_runtime_adapters::traits::{
    ActionAdapter, AdmissionEvidenceSource, ExecutionProfileSource, IdentitySource,
    InferenceAdapter, LifecycleStatus, PlacementAdapter, PolicySource, RevocationSource,
    SecretSource, TargetStatus, TimeReading, TrustedTime, WorkspaceAdapter, WorkspaceHandle,
};
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::workflow::{workflow_digest, WorkflowContract};
use task_runtime_core::roles::Role;
use task_runtime_store::{EvidenceEntry, KeyPart, ObjectKind, ObjectRef, Store, StoreError, Tx};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// The authenticated local peer of one call. Its uid is the only identity the runtime trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    /// The operating system user of the peer.
    pub uid: u32,
}

/// The adapters that the runtime calls. Each one is shared, so one value may fill two maps.
pub struct Adapters {
    /// The role map of the local peers.
    pub identity: Arc<dyn IdentitySource>,
    /// The policy of each organization.
    pub policy: Arc<dyn PolicySource>,
    /// The revocation state of each organization and grant.
    pub revocation: Arc<dyn RevocationSource>,
    /// The credentials for the adapters.
    pub secrets: Arc<dyn SecretSource>,
    /// The execution profiles and the publisher trust source.
    pub profile_source: Arc<dyn ExecutionProfileSource>,
    /// The external lifecycle status of the host.
    pub lifecycle: Arc<dyn LifecycleStatus>,
    /// The trusted clock.
    pub time: Arc<dyn TrustedTime>,
    /// The workspace adapter that starts the harness.
    pub workspace: Arc<dyn WorkspaceAdapter>,
    /// The admission observations of the host.
    pub observations: Arc<dyn AdmissionEvidenceSource>,
    /// The placement decisions.
    pub placement: Arc<dyn PlacementAdapter>,
    /// The inference adapter.
    pub inference: Arc<dyn InferenceAdapter>,
    /// The action adapters, by adapter identifier.
    pub actions: BTreeMap<String, Arc<dyn ActionAdapter>>,
    /// The target status queries, by adapter identifier.
    pub target_status: BTreeMap<String, Arc<dyn TargetStatus>>,
}

/// A started task: its stored state, and the run loop that ends with the task.
pub struct Started {
    /// The task as it is stored after the start.
    pub task: TaskRun,
    /// The run loop. It ends when the task is cancelled, and it returns the stored task.
    pub run: JoinHandle<Result<TaskRun, RuntimeError>>,
}

/// What the runtime keeps for a task that has a run in this process.
pub(crate) struct RunSlot {
    /// The signal that stops the run loop of the task.
    pub(crate) notify: Arc<Notify>,
    /// The run epoch that the run serves.
    pub(crate) epoch: u64,
    /// The monotonic count of the clock reading that issued the lease of the run.
    pub(crate) anchor_ms: u64,
}

type RunLocks = BTreeMap<(Id, u8), std::sync::Weak<tokio::sync::Mutex<()>>>;

/// The shared state of one runtime.
pub(crate) struct Inner {
    pub(crate) boot_session_epoch: neuronedge_os_types::BootSessionEpoch,
    pub(crate) motion: crate::motion::MotionEnvelopeController,
    pub(crate) confirmation: tokio::sync::Mutex<()>,
    pub(crate) gateway: crate::mcp::Gateway,
    pub(crate) store: Store,
    pub(crate) lineage_ready: tokio::sync::OnceCell<()>,
    pub(crate) handoffs: Mutex<RunLocks>,
    pub(crate) recovery_required: std::sync::atomic::AtomicBool,
    pub(crate) adapters: Adapters,
    pub(crate) config: RuntimeConfig,
    pub(crate) runs: Mutex<BTreeMap<Id, RunSlot>>,
    /// The last reading that the trusted clock accepted. A record that is written while the clock
    /// refuses its reading takes its time from here.
    pub(crate) last_reading: Mutex<Option<TimeReading>>,
    /// Serializes each check of a task file against the write of that file and its record. A
    /// holder must not await while it holds the lock.
    pub(crate) claims: Mutex<()>,
    /// Holds the lock of the state directory until the last clone of the runtime drops.
    pub(crate) _lock: StateDirLock,
    /// Immutable host consent and the last verified capability deadline.
    pub(crate) defense_telemetry_opt_in: std::sync::OnceLock<Option<neuronedge_os_types::TenantId>>,
    pub(crate) export_head_anchor_opt_in:
        std::sync::OnceLock<Option<neuronedge_os_types::TenantId>>,
    pub(crate) sinkhole_telemetry_until: std::sync::atomic::AtomicU64,
    pub(crate) export_head_anchor_until: std::sync::atomic::AtomicU64,
    pub(crate) export_head_anchor_denied_until: std::sync::atomic::AtomicU64,
    pub(crate) anchor_lock: tokio::sync::Mutex<()>,
    pub(crate) defense_telemetry_until: std::sync::atomic::AtomicU64,
    pub(crate) disarmed: std::sync::atomic::AtomicBool,
    pub(crate) reconnect: Mutex<crate::reconnect::Fence>,
    pub(crate) coordinator:
        std::sync::OnceLock<Arc<dyn task_runtime_adapters::traits::CoordinatorClient>>,
}

/// The runtime. Clones share one store, one set of adapters, and one set of run loops.
#[derive(Clone)]
pub struct Runtime {
    pub(crate) inner: Arc<Inner>,
}

/// The actor of an entry that a principal's call writes.
pub(crate) fn principal_actor(principal: &Principal) -> String {
    format!("uid:{}", principal.uid)
}

/// The actor of an entry that the runtime writes on its own.
pub(crate) const RUNTIME_ACTOR: &str = "runtime";

/// Returns the evidence object of a task row.
pub(crate) fn task_object(task_id: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::Tasks,
        vec![KeyPart::Text(task_id.as_str().to_owned())],
    )
}

/// Appends one evidence entry for a row. The entry names the row's state as it is inside the
/// open transaction, so the call comes after the last write to the row.
pub(crate) fn chain(
    tx: &mut Tx<'_>,
    kind: &str,
    object: ObjectRef,
    actor: &str,
    reason: Option<&str>,
    at: Instant,
    details: Option<serde_json::Value>,
) -> Result<(), StoreError> {
    let state = tx
        .object_state(&object)?
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    let details = details
        .map(task_runtime_core::records::BoundedValue::new)
        .transpose()
        .map_err(StoreError::Reason)?;
    tx.evidence_append(&EvidenceEntry {
        kind: kind.to_owned(),
        object,
        object_version: state.version,
        object_digest: state.digest,
        actor: actor.to_owned(),
        reason: reason.map(str::to_owned),
        at,
        details,
    })?;
    Ok(())
}

impl Runtime {
    /// Builds a runtime over a store, its adapters, and its configuration.
    ///
    /// The lock must guard the state directory of the configuration. The runtime keeps it for as
    /// long as it lives, so no other process runs over the same directory. The state directory
    /// must be absolute, each workflow digest must compute, and each workflow
    /// profile must name a registered workflow. Each adapter that the runtime calls must declare
    /// its capability.
    pub fn new(
        store: Store,
        adapters: Adapters,
        config: RuntimeConfig,
        lock: StateDirLock,
    ) -> Result<Self, RuntimeError> {
        Self::new_with_boot_session_epoch(store, adapters, config, lock, None)
    }

    /// Trusted hosts can supply a unique epoch for this boot or request a fresh random epoch.
    pub fn new_with_boot_session_epoch(
        store: Store,
        adapters: Adapters,
        config: RuntimeConfig,
        lock: StateDirLock,
        boot: Option<neuronedge_os_types::BootSessionEpoch>,
    ) -> Result<Self, RuntimeError> {
        use neuronedge_os_crypto_fips::{startup_self_test, FipsCsprng, FipsPolicy};
        use neuronedge_os_crypto_traits::Csprng;
        startup_self_test(if cfg!(feature = "fips") {
            FipsPolicy::Required
        } else {
            FipsPolicy::RequiredOrDevOverride {
                allow_unvalidated_dev: true,
            }
        })
        .map_err(|_| from_reason(ReasonCode::AuthorityDenied))?;
        if let crate::AuthorityHardening::NeuronEdgeOsStrict(strict) = &config.authority_hardening {
            strict.validate()?;
            if let Some(path) = strict.checkpoint_sink.checkpoint_path() {
                crate::checkpoint::validate_path(path, &config.state_dir)?;
            }
        }
        if !config.state_dir.is_absolute() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the state directory is not absolute",
            ));
        }
        if std::fs::canonicalize(&config.state_dir).ok().as_deref() != Some(lock.state_dir()) {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the lock guards another directory than the state directory",
            ));
        }
        if let Some(adapter) = adapters.actions.get(task_runtime_core::mcp::ADAPTER) {
            adapter
                .mcp()
                .ok_or_else(|| from_reason(ReasonCode::InputAmbiguous))?
                .separate(&config.action_credential_refs)
                .map_err(from_reason)?;
        }
        for contract in &config.workflows {
            workflow_digest(contract).map_err(from_reason)?;
        }
        for workflow_id in config.workflow_profiles.keys() {
            if !config
                .workflows
                .iter()
                .any(|contract| contract.workflow_id == *workflow_id)
            {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "a workflow profile names no registered workflow",
                ));
            }
        }
        require(adapters.identity.capabilities(), Capability::RoleMap)?;
        require(adapters.policy.capabilities(), Capability::PolicyCurrent)?;
        require(
            adapters.revocation.capabilities(),
            Capability::RevocationStatus,
        )?;
        require(
            adapters.profile_source.capabilities(),
            Capability::ProfileLoad,
        )?;
        require(
            adapters.lifecycle.capabilities(),
            Capability::LifecycleStatus,
        )?;
        require(adapters.time.capabilities(), Capability::TrustedTime)?;
        require(
            adapters.workspace.capabilities(),
            Capability::WorkspaceStart,
        )?;
        require(
            adapters.observations.capabilities(),
            Capability::AdmissionEvidence,
        )?;
        let boot_session_epoch = match boot {
            Some(epoch) => epoch,
            None => {
                let mut bytes = [0; 16];
                FipsCsprng
                    .fill_bytes(&mut bytes)
                    .map_err(|_| from_reason(ReasonCode::DependencyUnavailable))?;
                neuronedge_os_types::BootSessionEpoch::parse(&format!(
                    "boot_{}",
                    hex::encode(bytes)
                ))
                .map_err(|_| from_reason(ReasonCode::AuthorityDenied))?
            }
        };
        let recovering = store
            .read(|tx| Ok(!tx.governed_keys()?.is_empty()))
            .map_err(from_store)?;
        Ok(Self {
            inner: Arc::new(Inner {
                motion: crate::motion::MotionEnvelopeController::new(&store, &config)?,
                confirmation: tokio::sync::Mutex::new(()),
                gateway: crate::mcp::Gateway::new()?,
                recovery_required: std::sync::atomic::AtomicBool::new(recovering),
                store: store.with_boot_session_epoch(boot_session_epoch.clone()),
                boot_session_epoch,
                adapters,
                config,
                runs: Mutex::new(BTreeMap::new()),
                last_reading: Mutex::new(None),
                claims: Mutex::new(()),
                _lock: lock,
                handoffs: Mutex::default(),
                lineage_ready: tokio::sync::OnceCell::new(),
                defense_telemetry_opt_in: std::sync::OnceLock::new(),
                export_head_anchor_opt_in: Default::default(),
                sinkhole_telemetry_until: Default::default(),
                export_head_anchor_until: Default::default(),
                export_head_anchor_denied_until: Default::default(),
                anchor_lock: Default::default(),
                defense_telemetry_until: std::sync::atomic::AtomicU64::new(0),
                disarmed: Default::default(),
                reconnect: Default::default(),
                coordinator: std::sync::OnceLock::new(),
            }),
        })
    }

    /// Attaches the optional coordinator client. The first attachment stays, and a second one is
    /// refused with `INPUT_AMBIGUOUS`.
    pub fn attach_coordinator(
        &self,
        client: Arc<dyn task_runtime_adapters::traits::CoordinatorClient>,
    ) -> Result<(), RuntimeError> {
        self.inner.defense_telemetry_opt_in.get_or_init(|| None);
        self.inner.coordinator.set(client).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "a coordinator is already attached",
            )
        })
    }

    /// Returns the coordinator service. Without an attached client it is `DEPENDENCY_UNAVAILABLE`.
    pub fn coordinator(&self) -> Result<crate::coordinator::CoordinatorService, RuntimeError> {
        let client = self
            .inner
            .coordinator
            .get()
            .ok_or_else(|| from_reason(ReasonCode::DependencyUnavailable))?;
        crate::coordinator::CoordinatorService::new(self.clone(), Arc::clone(client))
    }

    /// Sets the fault point of the store that this runtime writes to, or clears it. The point stays
    /// set until the next call.
    #[cfg(feature = "fault-injection")]
    pub fn set_fault(&self, point: Option<task_runtime_store::FaultPoint>) {
        self.inner.store.set_fault(point);
    }

    /// Checks that the peer maps to an entry of the role map that holds the role. A principal method
    /// runs this check before it reads a record, so a peer that may not call learns nothing about the
    /// stored records. The organization check runs after the read.
    pub(crate) async fn map_peer(
        &self,
        principal: &Principal,
        role: Role,
    ) -> Result<(), RuntimeError> {
        let map = self
            .inner
            .adapters
            .identity
            .role_map()
            .await
            .map_err(from_reason)?;
        let entry = map
            .entry(principal.uid)
            .ok_or_else(|| error(ReasonCode::AuthPeerUnmapped, "the peer maps to no role"))?;
        if entry.roles.contains(&role) {
            Ok(())
        } else {
            Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role"))
        }
    }

    /// Checks that the peer maps to a role, that the role names the organization, and that the
    /// peer has a person subject. Returns the person subject. The check runs on every call.
    pub(crate) async fn authorize(
        &self,
        principal: &Principal,
        role: Role,
        org_id: &Id,
    ) -> Result<String, RuntimeError> {
        let map = self
            .inner
            .adapters
            .identity
            .role_map()
            .await
            .map_err(from_reason)?;
        let entry = map
            .entry(principal.uid)
            .ok_or_else(|| error(ReasonCode::AuthPeerUnmapped, "the peer maps to no role"))?;
        match &entry.person_subject {
            Some(subject) if entry.roles.contains(&role) && entry.org_ids.contains(org_id) => {
                Ok(subject.clone())
            }
            _ => Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role")),
        }
    }

    /// Reads one task. A task that is not stored is an ambiguous input.
    pub(crate) fn load_task(&self, task_id: &Id) -> Result<TaskRun, RuntimeError> {
        self.read(|tx| tx.get_task(task_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task is not stored"))
    }

    /// Returns the registered contract of a workflow version.
    pub(crate) fn contract(
        &self,
        workflow_id: &str,
        workflow_version: u64,
    ) -> Result<WorkflowContract, RuntimeError> {
        self.inner
            .config
            .workflows
            .iter()
            .find(|contract| {
                contract.workflow_id == workflow_id && contract.workflow_version == workflow_version
            })
            .cloned()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the workflow is not registered"))
    }

    /// Reads the trusted clock.
    pub(crate) fn time(&self) -> Result<TimeReading, RuntimeError> {
        let reading = self
            .inner
            .adapters
            .time
            .now()
            .inspect_err(|_| self.disarm_fence())
            .map_err(from_reason)?;
        let mut last = self
            .inner
            .last_reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The trusted source rejects clock regressions. Concurrent callers can
        // publish successful readings out of order after the source returns.
        let boot_changed = last
            .as_ref()
            .is_some_and(|old| old.boot_generation != reading.boot_generation);
        *last = Some(reading.clone());
        drop(last);
        if boot_changed {
            self.disarm_fence();
        }
        Ok(reading)
    }

    /// Returns the time for a record that is written on a refusal path. A reading that the clock
    /// accepts gives its instant. Otherwise the later of the last accepted reading and the fallback
    /// gives it, so the instant is never earlier than the fallback. The record never needs a
    /// second reading that can fail.
    pub(crate) fn time_or(&self, fallback: Instant) -> Instant {
        match self.time() {
            Ok(reading) => reading.instant,
            Err(_) => self
                .inner
                .last_reading
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map_or(fallback, |reading| reading.instant.max(fallback)),
        }
    }

    /// Takes the lock that serializes the task files with their records. The guard covers only
    /// synchronous work, so no await runs while it is held.
    pub(crate) fn claim_files(&self) -> MutexGuard<'_, ()> {
        self.inner
            .claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs one write transaction on the store.
    pub(crate) fn immediate<T>(
        &self,
        write: impl FnOnce(&mut Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, RuntimeError> {
        self.inner.store.immediate(write).map_err(from_store)
    }

    /// Runs one read on the store.
    pub(crate) fn read<T>(
        &self,
        read: impl FnOnce(&Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, RuntimeError> {
        self.inner.store.read(read).map_err(from_store)
    }

    /// Registers the cancel signal of a task before its start commits. A cancel that arrives
    /// from then on finds the signal, even before the loop starts. A second registration for the
    /// same task is refused. The registration records the run epoch that the run serves, and the
    /// monotonic count of the reading that issues its lease.
    pub(crate) fn register_run(
        &self,
        task_id: &Id,
        run_epoch: u64,
        anchor_ms: u64,
    ) -> Result<Registration, RuntimeError> {
        let notify = Arc::new(Notify::new());
        let mut runs = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if runs.contains_key(task_id) {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task already has a run",
            ));
        }
        runs.insert(
            task_id.clone(),
            RunSlot {
                notify: Arc::clone(&notify),
                epoch: run_epoch,
                anchor_ms,
            },
        );
        Ok(Registration {
            runtime: self.clone(),
            task_id: task_id.clone(),
            notify: Some(notify),
        })
    }

    /// Returns whether a run loop of this process serves the task.
    pub(crate) fn run_registered(&self, task_id: &Id) -> bool {
        self.inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(task_id)
    }

    /// Returns whether a run loop of this process serves the task at the given run epoch.
    pub(crate) fn run_registered_at(&self, task_id: &Id, run_epoch: u64) -> bool {
        self.inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(task_id)
            .is_some_and(|slot| slot.epoch == run_epoch)
    }

    /// Removes the registration of a task, when it is still the one that the caller holds.
    pub(crate) fn forget_run(&self, task_id: &Id, notify: &Arc<Notify>) {
        let mut runs = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if runs
            .get(task_id)
            .is_some_and(|slot| Arc::ptr_eq(&slot.notify, notify))
        {
            if let Some(slot) = runs.remove(task_id) {
                self.inner.gateway.end_run(task_id, slot.epoch)
            }
        }
    }

    /// Signals the run loop of a task to stop its workspace. A task without a loop is not signaled.
    pub(crate) fn signal_run(&self, task_id: &Id) {
        self.signal_epoch(task_id, None);
    }
    pub(crate) fn signal_epoch(&self, task_id: &Id, epoch: Option<u64>) {
        if let Some(notify) = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(task_id)
            .filter(|slot| epoch.is_none_or(|expected| slot.epoch == expected))
            .map(|slot| &slot.notify)
        {
            notify.notify_one();
        }
    }
}

/// A run that is registered for its cancel signal. Dropping it without spawning the loop removes
/// the registration, so a start that fails leaves no signal behind.
pub(crate) struct Registration {
    runtime: Runtime,
    task_id: Id,
    notify: Option<Arc<Notify>>,
}

impl Registration {
    /// Starts the run loop of the task with its workspace handle, and returns the loop's handle.
    pub(crate) fn spawn(
        mut self,
        handle: Box<dyn WorkspaceHandle>,
        run_epoch: u64,
    ) -> JoinHandle<Result<TaskRun, RuntimeError>> {
        let notify = self
            .notify
            .take()
            .unwrap_or_else(|| Arc::new(Notify::new()));
        let runtime = self.runtime.clone();
        let task_id = self.task_id.clone();
        tokio::spawn(async move { runtime.run_loop(task_id, run_epoch, handle, notify).await })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(notify) = self.notify.take() {
            self.runtime.forget_run(&self.task_id, &notify);
        }
    }
}

/// Stops a lease in the open transaction, with the reason and the stop time. A lease that is
/// mid-drain records `LIFECYCLE_DRAIN_REQUIRED` instead of the reason.
pub(crate) fn stop_lease(
    tx: &mut Tx<'_>,
    lease_id: &Id,
    reason: ReasonCode,
    actor: &str,
    at: Instant,
) -> Result<(), StoreError> {
    let (mut lease, version) = tx
        .get_lease_versioned(lease_id)?
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    // A lease that is mid-drain stops for the drain, whatever reason the caller names.
    let reason = if crate::lifecycle::mid_drain(&lease) {
        ReasonCode::LifecycleDrainRequired
    } else {
        reason
    };
    lease.drain_state = DrainState::Stopped;
    lease.stopped_at = Some(at);
    lease.reason_code = reason;
    tx.update_lease(&lease, version)?;
    chain(
        tx,
        "lease.stopped",
        ObjectRef::new(
            ObjectKind::Leases,
            vec![KeyPart::Text(lease_id.as_str().to_owned())],
        )?,
        actor,
        Some(&reason.to_string()),
        at,
        Some(serde_json::json!({ "generation": lease.lifecycle_generation })),
    )
}

fn require(caps: Capabilities, capability: Capability) -> Result<(), RuntimeError> {
    caps.require(capability).map_err(from_reason)
}
