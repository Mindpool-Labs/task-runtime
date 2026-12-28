//! Lease enforcement: the arguments of every lease check, and the tick that stops the work of a
//! run whose lease bound cannot be proved.

use crate::error::{error, from_reason};
use crate::lifecycle::mid_drain;
use crate::runtime::{Runtime, RUNTIME_ACTOR};
use crate::tasks::stop_live_lease_for;
use std::sync::PoisonError;
use task_runtime_adapters::traits::TimeReading;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::lease_check;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::state::TaskState;

/// What one lease tick did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseTickReport {
    /// The tasks whose work the tick stopped, each with the reason of the stop.
    pub paused: Vec<(Id, ReasonCode)>,
}

impl Runtime {
    /// Returns the two monotonic arguments of a lease check for the run of a task at an epoch.
    ///
    /// The first is whether a run of this process serves the task at that epoch, with a reading
    /// that is not before the one that issued its lease. The second is the whole seconds that the
    /// monotonic clock has run since that reading. A task that has no such run cannot prove its
    /// bound, so its first argument is false.
    pub(crate) fn lease_arguments(
        &self,
        task_id: &Id,
        run_epoch: u64,
        reading: &TimeReading,
    ) -> (bool, u64) {
        let runs = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match runs.get(task_id) {
            Some(slot) if slot.epoch == run_epoch && reading.monotonic_ms >= slot.anchor_ms => {
                (true, (reading.monotonic_ms - slot.anchor_ms) / 1000)
            }
            _ => (false, 0),
        }
    }
}

impl Runtime {
    /// Checks the lease of a task against a clock reading, with the monotonic arguments of its
    /// run. Returns the whole seconds that remain, or the reason of the refusal.
    pub(crate) fn check_lease(
        &self,
        task: &TaskRun,
        lease: &ExecutionLease,
        reading: &TimeReading,
    ) -> Result<u64, ReasonCode> {
        let (monotonic_ok, monotonic_elapsed_seconds) =
            self.lease_arguments(&task.task_id, task.run_epoch, reading);
        lease_check(
            lease,
            reading.instant,
            reading.boot_generation,
            monotonic_ok,
            monotonic_elapsed_seconds,
        )
    }

    /// Checks the stored lease of a task against a clock reading. A task without a stored lease is
    /// an ambiguous input, and a refused lease gives its reason.
    pub(crate) fn require_live_lease(
        &self,
        task: &TaskRun,
        reading: &TimeReading,
    ) -> Result<(), RuntimeError> {
        let reference = task
            .execution_lease_ref
            .as_ref()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no lease"))?;
        let lease = self
            .read(|tx| tx.get_lease(&reference.id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the lease is not stored"))?;
        self.check_lease(task, &lease, reading)
            .map(|_| ())
            .map_err(from_reason)
    }

    /// Stops the work of each run of this process whose lease bound has passed or cannot be proved.
    ///
    /// For each run, the tick reads the task, its lease, and the clock, and checks the lease. A
    /// refusal, or a clock that gives no reading, has a reason. A running task, or one that waits
    /// for approval, then closes the open attempt that never reached its intent, moves to
    /// `PausedDependency`, and stops its lease with the reason. An attempt that holds an intent or
    /// was sent stays as it is. A task in reconciliation keeps its state, attempt, claim, and
    /// reservation, and only its lease stops. A lease that is mid-drain stops with
    /// `LIFECYCLE_DRAIN_REQUIRED`, whatever the refusal. The run loop then stops the
    /// workspace. A failure for one task does not end the tick, unless the store cannot be read.
    /// The report lists each task that this call changed, so a second tick reports nothing. The
    /// bound `not_after` is never moved.
    pub fn lease_tick(&self) -> Result<LeaseTickReport, RuntimeError> {
        self.refuse_while_restoring()?;
        let runs: Vec<(Id, u64)> = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(task_id, slot)| (task_id.clone(), slot.epoch))
            .collect();
        let mut report = LeaseTickReport::default();
        for (task_id, epoch) in runs {
            match self.tick_one(&task_id, epoch) {
                Ok(Some(reason)) => report.paused.push((task_id, reason)),
                Ok(None) => {}
                Err(failure) => self.survive(failure)?,
            }
        }
        Ok(report)
    }

    /// The tick for one run. Returns the reason when this call changed the task or its lease.
    fn tick_one(&self, task_id: &Id, epoch: u64) -> Result<Option<ReasonCode>, RuntimeError> {
        let task = self.load_task(task_id)?;
        let Some(reference) = task.execution_lease_ref.clone() else {
            return Ok(None);
        };
        if task.run_epoch != epoch {
            return Ok(None);
        }
        let lease = self
            .read(|tx| tx.get_lease(&reference.id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the lease is not stored"))?;
        let (reason, now) = match self.time() {
            Ok(reading) => match self.check_lease(&task, &lease, &reading) {
                Ok(_) => return Ok(None),
                Err(reason) => (reason, reading.instant),
            },
            Err(failure) => (failure.reason_code, self.last_accepted_instant(&lease)),
        };
        let reason = if mid_drain(&lease) {
            ReasonCode::LifecycleDrainRequired
        } else {
            reason
        };
        self.stop_if_present(task_id, crate::motion::stop_cause(reason));
        let changed = match task.state {
            TaskState::Running | TaskState::PausedApproval => {
                let task = match self.close_unsent_attempt(RUNTIME_ACTOR, &task, now) {
                    Ok((closed, _)) => closed,
                    Err(failure) if failure.reason_code == ReasonCode::ReconciliationRequired => {
                        task.clone()
                    }
                    Err(failure) => return Err(failure),
                };
                self.pause_on_dependency(&task, reason, now)?;
                true
            }
            TaskState::ReconcileNeeded | TaskState::PausedDependency => {
                let live = lease.drain_state != DrainState::Stopped && lease.stopped_at.is_none();
                if live {
                    self.immediate(|tx| {
                        stop_live_lease_for(tx, &reference.id, reason, RUNTIME_ACTOR, now)
                    })?;
                }
                live
            }
            _ => return Ok(None),
        };
        self.signal_run(task_id);
        Ok(changed.then_some(reason))
    }

    /// The time for a record that is written while the clock refuses its reading: the last
    /// reading that the clock accepted, or the start of the lease when it accepted none.
    fn last_accepted_instant(&self, lease: &ExecutionLease) -> Instant {
        self.inner
            .last_reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(lease.issued_at, |reading| reading.instant)
    }
}

impl Runtime {
    /// Recheck live authority for the daemon's fixed-duration leases. A tick
    /// never extends a lease. Renewal requires a fresh admission.
    pub async fn authority_tick(&self) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        let runs: Vec<_> = self
            .inner
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, slot)| (id.clone(), slot.epoch))
            .collect();
        let mut result = Ok(());
        for (id, epoch) in runs {
            if let Err(e) = self.check_run_authority(id, epoch).await {
                result = Err(e);
            }
        }
        self.drain_revocations().await?;
        for id in self.read(|tx| tx.pending_transfer_tasks())? {
            if let Err(e) = self.reclaim_expired(&id).await {
                result = Err(e);
            }
        }
        result
    }

    async fn check_run_authority(&self, id: Id, epoch: u64) -> Result<(), RuntimeError> {
        let _guard = self.handoff(&id).lock_owned().await;
        let task = self.load_task(&id)?;
        if task.run_epoch != epoch
            || !matches!(task.state, TaskState::Running | TaskState::PausedApproval)
        {
            return Ok(());
        }
        let now = self.time()?.instant;
        let mut live = false;
        let mut reason = ReasonCode::GrantMissing;
        let mut invalid = Vec::new();
        for root in &task.grant_ids {
            match self.check_root(&task, root, now).await {
                Ok(()) => live = true,
                Err(e) => {
                    reason = e.reason_code;
                    if matches!(reason, ReasonCode::GrantExpired | ReasonCode::GrantRevoked) {
                        self.inner.gateway.revoke(root);
                        invalid.push(root);
                    }
                }
            }
        }
        if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW {
            if let Some(action) = &task.active_action_id {
                let active = async {
                    let (a, _) = self
                        .read(|tx| tx.get_action_versioned(action))?
                        .ok_or_else(|| crate::error::from_reason(ReasonCode::GrantMissing))?;
                    let grant = self.load_grant(&a.grant_ref.id)?;
                    if grant.grant_digest != a.grant_ref.digest
                        || !task.grant_ids.contains(grant.root_id())
                    {
                        return Err(crate::error::from_reason(ReasonCode::GrantRevoked));
                    }
                    self.admit_grant(&grant).await
                }
                .await;
                if let Err(e) = active {
                    live = false;
                    reason = e.reason_code;
                }
            }
        }
        if !live || !invalid.is_empty() {
            self.stop_if_present(&id, crate::motion::stop_cause(reason));
        }
        if matches!(
            reason,
            ReasonCode::GrantRevoked
                | ReasonCode::GrantExpired
                | ReasonCode::CoordinatorRefused
                | ReasonCode::CoordinatorDenied
        ) && (!live || !invalid.is_empty())
        {
            self.cancel_imported_motion(&task)?;
            if self.load_task(&id)?.cancel_requested_at.is_some() {
                return Ok(());
            }
        }
        if !live {
            self.pause_with_teardown(&task, crate::recovery::LeaseStep::Stop(reason), now, true)?;
        } else if !invalid.is_empty() {
            self.immediate(|tx| {
                for root in invalid {
                    tx.queue_revocation(root, epoch, task_runtime_store::RevocationWork::Subtree)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
