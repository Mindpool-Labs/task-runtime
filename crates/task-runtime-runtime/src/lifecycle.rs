//! The lifecycle drain: the poll of the external lifecycle status, and the handshake that walks
//! the lease of each running task from a drain request to a stop.
//!
//! The runtime reads the status once per poll. A drain request, or an incompatible status, starts
//! the handshake for every task of the store that is running, waits for approval, is in
//! reconciliation, or is paused, and whose lease is live or mid-drain. A handshake that a failed
//! step, a lost run, or a restart left is finished by the next poll. Each step is safe to repeat.
//!
//! 1. The lease records the request and the generation: `Requested`.
//! 2. The runtime acknowledges the drain to the host once, for all tasks, and each lease then
//!    records `Acknowledged`. A failed or unsupported acknowledgement does not stop the drain.
//! 3. The task moves to `PausedDependency`, and the lease is `Draining`. A task in reconciliation
//!    keeps its state, attempt, claim, and reservation.
//! 4. The lease stops with `LIFECYCLE_DRAIN_REQUIRED`: `Stopped`.
//! 5. The run loop of the task, if this process has one, stops the workspace. The poll signals it
//!    only after the stop is stored.
//!
//! A lease that an ended task still holds is stopped and its run signaled, with no change to the
//! task. The runtime acknowledges the stop to the host, on every poll while the drain stands, only
//! when no lease of any task is live or mid-drain and this runtime has no run, which includes a
//! run whose workspace is still stopping. A poll that has nothing left to stop sends only that
//! acknowledgement.
//!
//! The runtime calls only `current` and `acknowledge_drain` on the lifecycle source. A drain never
//! cancels a remote effect.

use crate::recovery::{push_once, LeaseStep};
use crate::runtime::{chain, stop_lease, Runtime, RUNTIME_ACTOR};
use serde_json::{json, Value};
use std::sync::PoisonError;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::LifecycleStatusRead;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::state::TaskState;
use task_runtime_store::{KeyPart, ObjectKind, ObjectRef, StoreError, Tx};

/// What one lifecycle poll did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecyclePollReport {
    /// The generation of the status that the poll read. It is 0 when the status could not be read.
    pub generation: u64,
    /// Whether the status asked for a drain.
    pub drain: bool,
    /// The tasks whose lease this poll stopped. A lease that another path stopped before this
    /// poll reached it is not listed.
    pub drained: Vec<Id>,
    /// The tasks whose handshake failed. The next poll finishes it.
    pub failed: Vec<Id>,
    /// The last state that the host accepted an acknowledgement for in this poll.
    pub acknowledged: Option<DrainState>,
    /// Whether an acknowledgement of this poll failed.
    pub acknowledgement_failed: bool,
}

/// The largest integer that the canonical form carries: 2^53 - 1.
const MAX_GENERATION: u64 = (1 << 53) - 1;

fn lease_object(lease_id: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::Leases,
        vec![KeyPart::Text(lease_id.as_str().to_owned())],
    )
}

/// Returns whether a lease is live or mid-drain: it has not stopped.
fn unstopped(lease: &ExecutionLease) -> bool {
    lease.drain_state != DrainState::Stopped && lease.stopped_at.is_none()
}

/// Returns whether a task has ended.
fn ended(task: &TaskRun) -> bool {
    matches!(
        task.state,
        TaskState::Succeeded | TaskState::Failed | TaskState::Cancelled
    )
}

/// Returns whether a lease is mid-drain: the drain began and the lease has not stopped.
pub(crate) fn mid_drain(lease: &ExecutionLease) -> bool {
    unstopped(lease)
        && matches!(
            lease.drain_state,
            DrainState::Requested | DrainState::Acknowledged | DrainState::Draining
        )
}

/// Moves the lease to `Draining` in the open transaction, and writes its entry. A lease that is
/// stopped, or already draining, is left as it is.
pub(crate) fn mark_draining(
    tx: &mut Tx<'_>,
    lease_id: &Id,
    now: Instant,
) -> Result<(), StoreError> {
    let Some((mut lease, version)) = tx.get_lease_versioned(lease_id)? else {
        return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
    };
    if !unstopped(&lease) || lease.drain_state == DrainState::Draining {
        return Ok(());
    }
    lease.drain_state = DrainState::Draining;
    tx.update_lease(&lease, version)?;
    chain(
        tx,
        "lease.draining",
        lease_object(lease_id)?,
        RUNTIME_ACTOR,
        Some(&ReasonCode::LifecycleDrainRequired.to_string()),
        now,
        Some(json!({ "generation": lease.lifecycle_generation })),
    )
}

impl Runtime {
    /// Reads the external lifecycle status once, and drains the tasks of the store when it asks
    /// for that.
    ///
    /// A drain is a drain request, or an incompatible status. A status that cannot be read, or
    /// that reads as unreadable, writes nothing and drains nothing, because a transient failure of
    /// the source must not stop running work. Dispatch already refuses on an unreadable status.
    ///
    /// The lease takes the larger of its stored generation and the reading's, while the store
    /// allows the change. A lower reading, or one above 2^53 - 1, never blocks the drain, and the
    /// chain entries carry the value stored on the lease. When the generation rises between two
    /// polls of a drain that is not finished, the lease keeps the value that it stored, because
    /// the store allows no change once the lease is not live. The acknowledgements carry the
    /// generation of the reading.
    ///
    /// The runtime acknowledges the request once per poll, after the request is recorded on every
    /// task. It acknowledges the stop once per poll, after the work, only when no task holds a
    /// live or mid-drain lease, so a lost acknowledgement is sent again. No acknowledgement is
    /// sent when the profile of each selected task does not support it. A failure for one task
    /// lists it in `failed` and does not end the poll, unless the store cannot be read.
    pub async fn lifecycle_poll(&self) -> Result<LifecyclePollReport, RuntimeError> {
        self.refuse_while_restoring()?;
        let Ok(reading) = self.inner.adapters.lifecycle.current().await else {
            return Ok(LifecyclePollReport::default());
        };
        let generation = reading.input.generation;
        let mut outcome = LifecyclePollReport {
            generation,
            ..LifecyclePollReport::default()
        };
        if reading.input.status == LifecycleStatusRead::Unreadable {
            return Ok(outcome);
        }
        outcome.drain =
            reading.drain_requested || reading.input.status == LifecycleStatusRead::Incompatible;
        if !outcome.drain {
            return Ok(outcome);
        }
        self.stop_all_motion(task_runtime_core::motion::StopReason::LifecycleDrain);
        let selected = self.drainable()?;
        let mut work = Vec::with_capacity(selected.len());
        for (task, lease) in &selected {
            let _guard = self.handoff(&task.task_id).lock_owned().await;
            self.stop_if_present(
                &task.task_id,
                task_runtime_core::motion::StopReason::LifecycleDrain,
            );
            let now = self.time_or(lease.issued_at);
            let requested = if lease.drain_state == DrainState::None && !ended(task) {
                self.record_drain_request(&lease.lease_id, generation, now)
            } else {
                Ok(())
            };
            match requested {
                Ok(()) => work.push((task.clone(), lease.clone(), now)),
                Err(failure) => {
                    self.survive(failure)?;
                    push_once(&mut outcome.failed, &task.task_id);
                }
            }
        }
        let acknowledges = selected.is_empty()
            || selected
                .iter()
                .any(|(task, _)| self.acknowledgement_supported(task));
        let mut host_has_request = false;
        // The request is acknowledged only while something is left to stop.
        if acknowledges && !selected.is_empty() {
            host_has_request = self
                .acknowledge(generation, DrainState::Acknowledged, &mut outcome)
                .await;
        }
        for (task, lease, now) in work {
            match self.drain_task(&task, &lease, now, host_has_request, &mut outcome) {
                Ok(()) => {}
                Err(failure) => {
                    self.survive(failure)?;
                    push_once(&mut outcome.failed, &task.task_id);
                }
            }
        }
        if acknowledges && self.drainable()?.is_empty() && !self.has_runs() {
            self.acknowledge(generation, DrainState::Stopped, &mut outcome)
                .await;
        }
        Ok(outcome)
    }

    /// Returns whether this runtime has a run, which includes a run whose workspace is still
    /// stopping.
    fn has_runs(&self) -> bool {
        !self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Sends one acknowledgement to the host, and records its result in the report. Returns
    /// whether the host accepted it.
    async fn acknowledge(
        &self,
        generation: u64,
        state: DrainState,
        outcome: &mut LifecyclePollReport,
    ) -> bool {
        match self
            .inner
            .adapters
            .lifecycle
            .acknowledge_drain(generation, state)
            .await
        {
            Ok(()) => {
                outcome.acknowledged = Some(state);
                true
            }
            Err(_) => {
                outcome.acknowledgement_failed = true;
                false
            }
        }
    }

    /// Returns each task with its lease when the lease is live or mid-drain, whatever the state of
    /// the task, so a lease that an ended task still holds is found too.
    fn drainable(&self) -> Result<Vec<(TaskRun, ExecutionLease)>, RuntimeError> {
        let tasks = self.read(|tx| {
            tx.list_tasks_in_states(&[
                TaskState::Running,
                TaskState::PausedApproval,
                TaskState::ReconcileNeeded,
                TaskState::PausedDependency,
                TaskState::Succeeded,
                TaskState::Failed,
                TaskState::Cancelled,
            ])
        })?;
        let mut found = Vec::new();
        for task in tasks {
            let Some(reference) = &task.execution_lease_ref else {
                continue;
            };
            let lease = self.read(|tx| tx.get_lease(&reference.id))?;
            if let Some(lease) = lease.filter(unstopped) {
                found.push((task, lease));
            }
        }
        Ok(found)
    }

    /// Runs the steps after the request for one task: the acknowledgement on its lease, the pause
    /// with the `Draining` state, and the stop. The run loop is signaled after the stop is stored.
    fn drain_task(
        &self,
        task: &TaskRun,
        lease: &ExecutionLease,
        now: Instant,
        host_has_request: bool,
        outcome: &mut LifecyclePollReport,
    ) -> Result<(), RuntimeError> {
        let task_id = &task.task_id;
        self.stop_if_present(
            task_id,
            task_runtime_core::motion::StopReason::LifecycleDrain,
        );
        let ended = ended(task);
        let state = if lease.drain_state == DrainState::None {
            DrainState::Requested
        } else {
            lease.drain_state
        };
        if !ended && state == DrainState::Requested && host_has_request {
            self.record_drain_acknowledgement(&lease.lease_id, now)?;
        }
        if !ended && state != DrainState::Draining {
            let task = self.load_task(task_id)?;
            let task = match task.state {
                TaskState::Running | TaskState::PausedApproval => {
                    match self.close_unsent_attempt(RUNTIME_ACTOR, &task, now) {
                        Ok((closed, _)) => closed,
                        Err(failure)
                            if failure.reason_code == ReasonCode::ReconciliationRequired =>
                        {
                            task
                        }
                        Err(failure) => return Err(failure),
                    }
                }
                _ => task,
            };
            self.pause_with(&task, LeaseStep::Drain, now)?;
        }
        let stopped_at = self.time_or(now);
        let reason = if ended {
            ReasonCode::NormalStop
        } else {
            ReasonCode::LifecycleDrainRequired
        };
        let stopped_here = self.immediate(|tx| match tx.get_lease(&lease.lease_id)? {
            Some(stored) if unstopped(&stored) => {
                stop_lease(tx, &lease.lease_id, reason, RUNTIME_ACTOR, stopped_at)?;
                Ok(true)
            }
            _ => Ok(false),
        })?;
        // The run is signaled after the stop is stored.
        self.signal_run(task_id);
        if stopped_here {
            push_once(&mut outcome.drained, task_id);
        }
        Ok(())
    }

    /// Returns whether the profile of the task supports the acknowledgement of a drain. A task
    /// whose profile cannot be read does not.
    fn acknowledgement_supported(&self, task: &TaskRun) -> bool {
        let Some(profile) = &task.execution_profile_ref else {
            return false;
        };
        self.read(|tx| tx.get_profile(&profile.id, &profile.version))
            .ok()
            .flatten()
            .and_then(|stored| {
                stored
                    .lifecycle_integration
                    .as_value()
                    .get("acknowledgement_supported")
                    .and_then(Value::as_bool)
            })
            .unwrap_or(false)
    }

    /// Step 1: records the request, its time, and the generation of the reading.
    fn record_drain_request(
        &self,
        lease_id: &Id,
        generation: u64,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.immediate(|tx| {
            let Some((mut lease, version)) = tx.get_lease_versioned(lease_id)? else {
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            };
            if lease.drain_state != DrainState::None || !unstopped(&lease) {
                return Ok(());
            }
            lease.drain_state = DrainState::Requested;
            lease.drain_requested_at = Some(now);
            if generation <= MAX_GENERATION {
                lease.lifecycle_generation = lease.lifecycle_generation.max(generation);
            }
            tx.update_lease(&lease, version)?;
            crate::governance::close_run(
                tx,
                &lease.task_id,
                lease.run_epoch,
                now,
                Some(lease.not_after.unix_ms()),
            )?;
            chain(
                tx,
                "lease.drain-requested",
                lease_object(lease_id)?,
                RUNTIME_ACTOR,
                Some(&ReasonCode::LifecycleDrainRequired.to_string()),
                now,
                Some(json!({ "generation": lease.lifecycle_generation })),
            )
        })
    }

    /// Step 2: records that the source has the acknowledgement.
    fn record_drain_acknowledgement(
        &self,
        lease_id: &Id,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.immediate(|tx| {
            let Some((mut lease, version)) = tx.get_lease_versioned(lease_id)? else {
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            };
            if lease.drain_state != DrainState::Requested || !unstopped(&lease) {
                return Ok(());
            }
            lease.drain_state = DrainState::Acknowledged;
            tx.update_lease(&lease, version)?;
            chain(
                tx,
                "lease.drain-acknowledged",
                lease_object(lease_id)?,
                RUNTIME_ACTOR,
                Some(&ReasonCode::LifecycleDrainRequired.to_string()),
                now,
                Some(json!({ "generation": lease.lifecycle_generation })),
            )
        })
    }
}
