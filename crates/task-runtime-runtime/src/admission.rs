//! Starting a task: the profile and acceptance checks, admission, the lease, and the commit that
//! precedes the workspace start.

use crate::error::{error, from_reason};
use crate::ids::mint;
use crate::runtime::{
    chain, principal_actor, task_object, Principal, Runtime, Started, RUNTIME_ACTOR,
};
use crate::tasks::stop_live_lease;
use serde_json::json;
use std::fs;
use task_runtime_adapters::traits::WorkspaceSpec;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::{
    check_compatibility, evaluate_admission, issue_lease, parse_profile, LifecycleStatusRead,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::AcceptanceDecision;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::admission::AdmissionResult;
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{record_reference_digest, TaskRun, VersionedDigestRef};
use task_runtime_core::roles::Role;
use task_runtime_core::state::{task_transition, TaskEvent, TaskState};
use task_runtime_store::{KeyPart, ObjectKind, ObjectRef, StoreError, Tx};

/// Returns the acceptance, which must be `Accepted`, of the stored profile version.
fn accepted(
    tx: &Tx<'_>,
    profile_id: &Id,
    profile_version: &str,
) -> Result<task_runtime_core::records::acceptance::ExecutionProfileAcceptance, StoreError> {
    match tx.current_acceptance(profile_id, profile_version)? {
        None => Err(StoreError::Reason(ReasonCode::ProfileUntrusted)),
        Some(acceptance) => match acceptance.decision {
            AcceptanceDecision::Accepted => Ok(acceptance),
            AcceptanceDecision::Withdrawn => Err(StoreError::Reason(ReasonCode::ProfileWithdrawn)),
            AcceptanceDecision::Rejected => Err(StoreError::Reason(ReasonCode::ProfileUntrusted)),
        },
    }
}

/// Returns whether a task holds an open quarantine, or an attempt that has an intent, was sent, or
/// is in reconciliation. Such a task does not resume until a reconciliation settles it.
pub(crate) fn resume_blocked(tx: &Tx<'_>, task_id: &Id) -> Result<bool, StoreError> {
    let quarantined = !tx.open_quarantines(task_id)?.is_empty();
    let in_flight = tx.list_task_attempts(task_id)?.iter().any(|attempt| {
        matches!(
            attempt.state,
            ActionState::IntentRecorded
                | ActionState::Dispatching
                | ActionState::Acknowledged
                | ActionState::ReconcileNeeded
        )
    });
    Ok(quarantined || in_flight)
}

/// Returns the reason of the first open quarantine of a task, if it holds one. A start refuses a
/// task that holds a quarantine, with this reason.
pub(crate) fn open_quarantine_reason(
    tx: &Tx<'_>,
    task_id: &Id,
) -> Result<Option<ReasonCode>, StoreError> {
    Ok(tx
        .open_quarantines(task_id)?
        .first()
        .map(|quarantine| quarantine.reason))
}

/// The entry into a run: a first start, or a resume after a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunEntry {
    /// A `Ready` task starts.
    Start,
    /// A `PausedDependency` task resumes.
    Resume,
}

impl Runtime {
    /// Starts a `Ready` task as a run at the next epoch.
    ///
    /// The steps run in this order. The profile must be stored and accepted, and compatible with
    /// the workflow. The admission evidence is evaluated for the instance. A denied admission
    /// records `admission.denied` on the task, and the task stays `Ready`. An admitted one commits
    /// the admission, the lease, and the task (`Running`, the next epoch, and the four references)
    /// in one transaction, and only then starts the workspace. A failed start stops the lease and
    /// pauses the task on a dependency.
    pub async fn start_task(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<Started, RuntimeError> {
        self.start_with_policy(principal, task_id, None).await
    }
    /// Installs host authority in the admission transaction before opening the channel.
    pub async fn start_task_v03(
        &self,
        principal: &Principal,
        task_id: &Id,
        policy: crate::governance::RunPolicy,
    ) -> Result<Started, RuntimeError> {
        self.dispatch_open()?;
        self.start_with_policy(principal, task_id, Some(policy))
            .await
    }
    async fn start_with_policy(
        &self,
        principal: &Principal,
        task_id: &Id,
        run_policy: Option<crate::governance::RunPolicy>,
    ) -> Result<Started, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        self.authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        if task.state != TaskState::Ready {
            return Err(error(ReasonCode::InputAmbiguous, "the task is not ready"));
        }
        if let Some(reason) = self.read(|tx| open_quarantine_reason(tx, task_id))? {
            return Err(from_reason(reason));
        }
        self.read(|tx| tx.require_task_execution(task_id))?;
        let actor = principal_actor(principal);
        self.begin_run(RunEntry::Start, &actor, task, run_policy)
            .await
    }

    /// Runs the steps that a start and a resume share, from the profile onward: the profile and its
    /// acceptance, the admission for the instance, the grants and the policy, the lease, one
    /// commit of the admission, the lease, and the task at the next epoch, and then the workspace
    /// start. A start moves a `Ready` task with `Start`, and a resume moves a `PausedDependency`
    /// task with `DependencyRestored`. A resume first closes the open attempt of the old epoch that
    /// never reached its intent, once every check has passed.
    pub(crate) async fn begin_run(
        &self,
        entry: RunEntry,
        actor: &str,
        task: TaskRun,
        run_policy: Option<crate::governance::RunPolicy>,
    ) -> Result<Started, RuntimeError> {
        self.reconcile_revocations().await?;
        let task_id = &task.task_id.clone();
        self.read(|tx| tx.require_task_execution(task_id))?;
        let generation = self.imported_generation(&task, None, None)?;
        let contract = self.contract(&task.workflow_id, task.workflow_version)?;
        let (profile_id, profile_version) = self
            .inner
            .config
            .workflow_profiles
            .get(&task.workflow_id)
            .cloned()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the workflow names no profile"))?;
        let bytes = self
            .inner
            .adapters
            .profile_source
            .load(&profile_id, &profile_version)
            .await
            .map_err(from_reason)?;
        let reading = self.time()?;
        let now = reading.instant;
        let profile = parse_profile(&bytes, now).map_err(from_reason)?;
        self.require_stored_profile(&profile_id, &profile_version, &profile)?;
        let acceptance = self.read(|tx| accepted(tx, &profile_id, &profile_version))?;
        check_compatibility(&profile, &contract.task_requirements).map_err(from_reason)?;

        let instance = self
            .inner
            .adapters
            .workspace
            .instance()
            .map_err(from_reason)?;
        let observations = self
            .inner
            .adapters
            .observations
            .observations(&instance)
            .await
            .map_err(from_reason)?;
        // The run is registered before the first read of the lifecycle, so a poll that runs from
        // here on sees it. A refusal below drops the registration.
        let registration = self.register_run(task_id, task.run_epoch + 1, reading.monotonic_ms)?;
        let lifecycle = self
            .inner
            .adapters
            .lifecycle
            .current()
            .await
            .map_err(from_reason)?;
        if lifecycle.drain_requested {
            return Err(from_reason(ReasonCode::LifecycleDrainRequired));
        }

        let mut epoch_task = task.clone();
        epoch_task.run_epoch = task.run_epoch + 1;
        let admission_id = mint("adm").map_err(from_reason)?;
        let lease_id = mint("lse").map_err(from_reason)?;
        let admission = evaluate_admission(
            &profile,
            &acceptance,
            &epoch_task,
            &contract,
            &observations,
            &instance,
            &lifecycle.input,
            &reading.trusted_time_ref,
            now,
            admission_id.clone(),
            &task.org_id,
            &task.task_id,
            epoch_task.run_epoch,
        )
        .map_err(from_reason)?;
        if admission.admission_result == AdmissionResult::Denied {
            let reason = admission.reason_code;
            let evidence = record_reference_digest(&admission).map_err(from_reason)?;
            self.immediate(|tx| {
                chain(
                    tx,
                    "admission.denied",
                    task_object(&task.task_id)?,
                    actor,
                    Some(&reason.to_string()),
                    now,
                    Some(json!({ "evidence_digest": evidence.to_string() })),
                )
            })?;
            return Err(from_reason(reason));
        }

        let policy = self
            .inner
            .adapters
            .policy
            .current(&task.org_id)
            .await
            .map_err(from_reason)?;
        let mut grant_refs = Vec::with_capacity(task.grant_ids.len());
        for grant_id in &task.grant_ids {
            let grant = self
                .read(|tx| tx.current_grant(grant_id))?
                .ok_or_else(|| error(ReasonCode::InputAmbiguous, "a listed grant is not stored"))?;
            grant_refs.push(VersionedDigestRef {
                id: grant.grant_id.clone(),
                version: grant.grant_version,
                digest: grant.grant_digest.clone(),
            });
        }
        let policy_ref = VersionedDigestRef {
            id: policy.policy_id.clone(),
            version: policy.policy_version,
            digest: policy.policy_digest.clone(),
        };
        let lease = issue_lease(
            &admission,
            &profile,
            &grant_refs,
            &policy_ref,
            0,
            reading.boot_generation,
            lifecycle.input.generation,
            now,
            &reading.trusted_time_ref,
            lease_id.clone(),
        )
        .map_err(from_reason)?;

        let task = match entry {
            RunEntry::Start => task,
            RunEntry::Resume => self.close_unsent_attempt(actor, &task, now)?.0,
        };
        let event = match entry {
            RunEntry::Start => TaskEvent::Start,
            RunEntry::Resume => TaskEvent::DependencyRestored,
        };
        let mut running = task.clone();
        running.state = task_transition(task.state, &event).map_err(from_reason)?;
        running.state_version = task.state_version + 1;
        running.run_epoch = epoch_task.run_epoch;
        running.execution_profile_ref = Some(admission.execution_profile_ref.clone());
        running.execution_profile_acceptance_ref = Some(VersionedDigestRef {
            id: acceptance.acceptance_id.clone(),
            version: acceptance.acceptance_version,
            digest: record_reference_digest(&acceptance).map_err(from_reason)?,
        });
        running.execution_admission_ref = Some(VersionedDigestRef {
            id: admission_id.clone(),
            version: 0,
            digest: record_reference_digest(&admission).map_err(from_reason)?,
        });
        running.execution_lease_ref = Some(VersionedDigestRef {
            id: lease_id.clone(),
            version: 0,
            digest: record_reference_digest(&lease).map_err(from_reason)?,
        });
        running.updated_at = now;
        let guard = self.handoff(task_id).lock_owned().await;
        if entry == RunEntry::Resume {
            self.check_grants_alive(&task).await?;
        } else {
            for id in &task.grant_ids {
                let g = self.load_grant(id)?;
                if g.bounded_tree() {
                    self.admit_grant(&g).await?;
                }
            }
        }
        self.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            if entry == RunEntry::Resume && resume_blocked(tx, &task.task_id)? {
                return Err(StoreError::Reason(ReasonCode::ReconciliationRequired));
            }
            if entry == RunEntry::Start {
                if let Some(reason) = open_quarantine_reason(tx, &task.task_id)? {
                    return Err(StoreError::Reason(reason));
                }
            }
            if entry == RunEntry::Resume && tx.governed_run(task_id, task.run_epoch)?.is_some() {
                return Err(ReasonCode::GrantRevoked.into());
            }
            tx.insert_admission_evidence(&admission)?;
            chain(
                tx,
                "admission.recorded",
                ObjectRef::new(
                    ObjectKind::AdmissionEvidence,
                    vec![KeyPart::Text(admission_id.as_str().to_owned())],
                )?,
                actor,
                None,
                now,
                None,
            )?;
            for id in &task.grant_ids {
                let g = tx.current_grant(id)?.ok_or(ReasonCode::GrantMissing)?;
                tx.check_lineage(&g)?;
            }
            tx.insert_lease(&lease)?;
            chain(
                tx,
                "lease.issued",
                ObjectRef::new(
                    ObjectKind::Leases,
                    vec![KeyPart::Text(lease_id.as_str().to_owned())],
                )?,
                actor,
                None,
                now,
                None,
            )?;
            tx.update_task(&running, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&running.task_id)?,
                actor,
                None,
                now,
                None,
            )?;
            if let Some(policy) = run_policy {
                self.install_policy(tx, task_id, running.run_epoch, policy, now)?;
            }
            Ok(())
        })?;

        drop(guard);
        // The lifecycle is read again after the commit, so a drain that began since the first read
        // does not start a workspace. A poll that ran in between saw the registered run. Nothing
        // runs yet, so a status that cannot be read fails closed.
        let refusal = match self.inner.adapters.lifecycle.current().await {
            Err(_) => Some(ReasonCode::LifecycleStatusUnavailable),
            Ok(again) => match again.input.status {
                _ if again.drain_requested => Some(ReasonCode::LifecycleDrainRequired),
                LifecycleStatusRead::Incompatible => Some(ReasonCode::LifecycleDrainRequired),
                LifecycleStatusRead::Unreadable => Some(ReasonCode::LifecycleStatusUnavailable),
                LifecycleStatusRead::Compatible => None,
            },
        };
        if let Some(reason) = refusal {
            self.pause_after_failed_start(&running, &lease_id, reason, now)?;
            return Err(from_reason(reason));
        }
        let workspace_dir = self
            .inner
            .config
            .state_dir
            .join("workspaces")
            .join(task.task_id.as_str());
        let spec = WorkspaceSpec {
            task_id: task.task_id.clone(),
            run_epoch: running.run_epoch,
            lease: lease.clone(),
            workspace_dir: workspace_dir.clone(),
            harness_command: self.inner.config.harness_command.clone(),
        };
        let start = match fs::create_dir_all(&workspace_dir) {
            Ok(()) => crate::governance::handoff_once(
                self,
                generation,
                self.handoff(task_id).lock_owned().await,
                self.inner.adapters.workspace.start(spec),
            )
            .await
            .and_then(|v| v),
            Err(_) => Err(ReasonCode::DependencyUnavailable),
        };
        let handle = match start {
            Ok(handle) => handle,
            Err(reason) => {
                self.pause_after_failed_start(&running, &lease_id, reason, now)?;
                return Err(from_reason(reason));
            }
        };
        if *handle.instance() != instance {
            let _ = handle.stop().await;
            self.pause_after_failed_start(
                &running,
                &lease_id,
                ReasonCode::ProfileInstanceChanged,
                now,
            )?;
            return Err(from_reason(ReasonCode::ProfileInstanceChanged));
        }
        let current = self.load_task(task_id)?;
        let lease_live = self
            .read(|tx| tx.get_lease(&lease_id))?
            .is_some_and(|lease| {
                lease.drain_state == DrainState::None && lease.stopped_at.is_none()
            });
        if current.state != TaskState::Running
            || current.run_epoch != running.run_epoch
            || !lease_live
        {
            let _ = handle.stop().await;
            if current.state == TaskState::Running && current.run_epoch == running.run_epoch {
                self.pause_after_failed_start(
                    &running,
                    &lease_id,
                    ReasonCode::StaleStateVersion,
                    now,
                )?;
            }
            let mut refused = error(
                ReasonCode::StaleStateVersion,
                "the task changed while its workspace started",
            );
            refused.state = Some(format!("{:?}", current.state));
            refused.state_version = Some(current.state_version);
            return Err(refused);
        }
        let run = registration.spawn(handle, running.run_epoch);
        let stored = self.load_task(task_id)?;
        Ok(Started { task: stored, run })
    }

    /// Checks that the stored profile version is the one that was loaded. A profile that is not
    /// stored has no acceptance, so the check refuses it as untrusted.
    fn require_stored_profile(
        &self,
        profile_id: &Id,
        profile_version: &str,
        profile: &ExecutionAssuranceProfile,
    ) -> Result<(), RuntimeError> {
        let stored = self.read(|tx| tx.get_profile_versioned(profile_id, profile_version))?;
        match stored {
            Some((stored, _)) if stored.profile_digest == profile.profile_digest => Ok(()),
            _ => Err(from_reason(ReasonCode::ProfileUntrusted)),
        }
    }

    /// Stops the lease and pauses the running task on a dependency, in one transaction. The task
    /// is read again inside the transaction, so a change that does not move the run (a grant
    /// version, for example) does not block the pause. A task that is no longer running at the
    /// epoch keeps its state, and only its live lease stops. The epoch stays raised, so the run
    /// is not reused.
    fn pause_after_failed_start(
        &self,
        running: &TaskRun,
        lease_id: &Id,
        reason: ReasonCode,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.immediate(|tx| {
            let current = tx
                .get_task(&running.task_id)?
                .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
            if current.state != TaskState::Running || current.run_epoch != running.run_epoch {
                return stop_live_lease(tx, lease_id, RUNTIME_ACTOR, now);
            }
            let mut paused = current.clone();
            paused.state = task_transition(current.state, &TaskEvent::DependencyLost)
                .map_err(StoreError::Reason)?;
            paused.state_version = current.state_version + 1;
            paused.updated_at = now;
            crate::runtime::stop_lease(tx, lease_id, reason, RUNTIME_ACTOR, now)?;
            tx.update_task(&paused, current.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&paused.task_id)?,
                RUNTIME_ACTOR,
                Some(&reason.to_string()),
                now,
                None,
            )
        })
    }
}
