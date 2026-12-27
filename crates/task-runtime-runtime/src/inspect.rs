//! Read calls for a local peer: the state of the runtime, the tasks of an organization, the
//! approval requests that wait, and the authority of a task.
//!
//! Each call checks the role of the peer before it reads a record, so a peer that may not call
//! learns nothing about the stored records. The organization check runs after the read. No call
//! of this module writes a row, except [`Runtime::recover_as`], which runs the recovery.

use crate::actions::approval_id_for;
use crate::authority::Evaluation;
use crate::error::{error, from_reason};
use crate::ids::mint;
use crate::recovery::RecoveryReport;
use crate::restore::MARKER_FILE;
use crate::runtime::{Principal, Runtime};
use serde_json::Value;
use task_runtime_adapters::traits::RoleMapEntry;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::approval::ApprovalBindingV1;
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_store::QuarantineRow;

/// The roles that may read the tasks of an organization.
const READER_ROLES: [Role; 4] = [
    Role::Issuer,
    Role::Approver,
    Role::Reconciler,
    Role::AuditConsumer,
];

/// What the role map gives to a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerView {
    /// The operating system user of the peer.
    pub uid: u32,
    /// The roles of the peer.
    pub roles: Vec<Role>,
    /// The organizations that the peer may act for.
    pub org_ids: Vec<Id>,
}

/// The state of the runtime, as a mapped peer may read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeStatus {
    /// The version of the runtime.
    pub software_version: String,
    /// The epoch of the open database.
    pub database_epoch: Id,
    /// Whether a prepared restore waits for its begin. Every call that writes is refused until
    /// then.
    pub restore_pending: bool,
    /// What the role map gives to the peer.
    pub peer: PeerView,
}

/// One task with the records that an operator reads beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskInspection {
    /// The task.
    pub task: TaskRun,
    /// Every attempt of the task, in insertion order.
    pub attempts: Vec<ActionIntent>,
    /// The grants of the task.
    pub grants: Vec<AuthorityGrant>,
    /// The quarantines of the task that are not cleared.
    pub open_quarantines: Vec<QuarantineRow>,
}

/// An approval request that waits for a decision. It does not hold the nonce: the approver reads
/// the nonce with [`Runtime::get_approval_request`], which checks the scope of the approver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    /// The approval identifier.
    pub approval_id: Id,
    /// The task of the attempt.
    pub task_id: Id,
    /// The action of the attempt.
    pub action_id: Id,
    /// The attempt that waits.
    pub attempt_id: Id,
    /// The method of the action.
    pub method: String,
    /// The normalized target of the action.
    pub normalized_target: String,
    /// When the request was created.
    pub created_at: Instant,
    /// When the attempt expires.
    pub expires_at: Instant,
}

impl Runtime {
    /// Reads the entry of the peer in the role map. A peer with no entry is `AUTH_PEER_UNMAPPED`.
    pub(crate) async fn peer_entry(
        &self,
        principal: &Principal,
    ) -> Result<RoleMapEntry, RuntimeError> {
        let map = self
            .inner
            .adapters
            .identity
            .role_map()
            .await
            .map_err(from_reason)?;
        map.entry(principal.uid)
            .cloned()
            .ok_or_else(|| error(ReasonCode::AuthPeerUnmapped, "the peer maps to no role"))
    }

    /// Checks that the peer holds a role that may read tasks, and returns its entry.
    async fn map_reader(&self, principal: &Principal) -> Result<RoleMapEntry, RuntimeError> {
        let entry = self.peer_entry(principal).await?;
        if entry.roles.iter().any(|role| READER_ROLES.contains(role)) {
            Ok(entry)
        } else {
            Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role"))
        }
    }

    /// Returns what the role map gives to the peer. The daemon calls this for each connection,
    /// and a peer with no entry is `AUTH_PEER_UNMAPPED`.
    pub async fn peer(&self, principal: &Principal) -> Result<PeerView, RuntimeError> {
        let entry = self.peer_entry(principal).await?;
        Ok(PeerView {
            uid: entry.uid,
            roles: entry.roles,
            org_ids: entry.org_ids,
        })
    }

    /// Returns the state of the runtime. Any mapped peer may call.
    pub async fn status(&self, principal: &Principal) -> Result<RuntimeStatus, RuntimeError> {
        let peer = self.peer(principal).await?;
        let marker = self.inner.config.state_dir.join(MARKER_FILE);
        Ok(RuntimeStatus {
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            database_epoch: self.read(|tx| Ok(Id::parse(&tx.neuron_epoch()?)?))?,
            restore_pending: std::fs::symlink_metadata(marker).is_ok(),
            peer,
        })
    }

    /// Returns one task. The peer must hold the issuer, approver, reconciler, or audit consumer
    /// role, and must name the organization of the task.
    pub async fn get_task(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<TaskRun, RuntimeError> {
        let entry = self.map_reader(principal).await?;
        let task = self.load_task(task_id)?;
        in_organization(&entry, &task.org_id)?;
        Ok(task)
    }

    /// Returns one task with its attempts, its grants, and its open quarantines, under the rule
    /// of [`Runtime::get_task`]. The records come from one read transaction.
    pub async fn inspect_task(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<TaskInspection, RuntimeError> {
        let entry = self.map_reader(principal).await?;
        let inspection = self
            .read(|tx| {
                let Some(task) = tx.get_task(task_id)? else {
                    return Ok(None);
                };
                Ok(Some(TaskInspection {
                    attempts: tx.list_task_attempts(task_id)?,
                    grants: tx.list_task_grants(task_id)?,
                    open_quarantines: tx.open_quarantines(task_id)?,
                    task,
                }))
            })?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task is not stored"))?;
        in_organization(&entry, &inspection.task.org_id)?;
        Ok(inspection)
    }

    /// Lists the tasks of an organization, in insertion order, under the rule of
    /// [`Runtime::get_task`].
    pub async fn list_tasks(
        &self,
        principal: &Principal,
        org_id: &Id,
    ) -> Result<Vec<TaskRun>, RuntimeError> {
        let entry = self.map_reader(principal).await?;
        in_organization(&entry, org_id)?;
        self.read(|tx| tx.list_tasks(org_id))
    }

    /// Lists the approval requests of an organization that wait for a decision and that the scope
    /// of the approver covers. The peer must hold the approver role for the organization.
    pub async fn list_approval_requests(
        &self,
        principal: &Principal,
        org_id: &Id,
    ) -> Result<Vec<PendingApproval>, RuntimeError> {
        self.authorize(principal, Role::Approver, org_id).await?;
        let waiting = self.read(|tx| {
            let mut waiting = Vec::new();
            for attempt in tx.list_attempts_in_states(&[ActionState::ApprovalPending])? {
                if attempt.org_id != *org_id {
                    continue;
                }
                let approval_id = approval_id_for(&attempt.attempt_id);
                if let Some(request) = tx.get_approval_request(&approval_id)? {
                    waiting.push((attempt, request));
                }
            }
            Ok(waiting)
        })?;
        Ok(waiting
            .into_iter()
            .filter(|(attempt, _)| self.check_scope(principal.uid, attempt).is_ok())
            .map(|(attempt, request)| PendingApproval {
                approval_id: request.approval_id,
                task_id: request.task_id,
                action_id: request.action_id,
                attempt_id: request.attempt_id,
                method: attempt.method,
                normalized_target: attempt.normalized_target,
                created_at: request.created_at,
                expires_at: attempt.expires_at,
            })
            .collect())
    }

    /// Evaluates a proposed action against the authority of a task, for an issuer of the
    /// organization of the task. The call writes nothing: it mints an action identifier and an
    /// operation identifier for the evaluation only, and it reserves no budget.
    pub async fn evaluate_as(
        &self,
        principal: &Principal,
        task_id: &Id,
        raw: &Value,
        adapter_id: &str,
    ) -> Result<Evaluation, RuntimeError> {
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        self.authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        let action_id = mint("act").map_err(from_reason)?;
        let operation_id = mint("op").map_err(from_reason)?;
        self.evaluate(&task, raw, adapter_id, &action_id, &operation_id)
            .await
    }

    /// Rebuilds the approval binding of an action from the current records, under the rule of
    /// [`Runtime::get_task`].
    pub async fn inspect_binding(
        &self,
        principal: &Principal,
        task_id: &Id,
        action_id: &Id,
    ) -> Result<ApprovalBindingV1, RuntimeError> {
        self.get_task(principal, task_id).await?;
        self.rebuild_binding(task_id, action_id).await
    }

    /// Runs the recovery for a runtime administrator. See [`Runtime::recover`].
    pub async fn recover_as(&self, principal: &Principal) -> Result<RecoveryReport, RuntimeError> {
        self.map_peer(principal, Role::RuntimeAdministrator).await?;
        self.recover().await
    }
}

/// Checks that the entry names the organization and a person subject, as every call for an
/// organization requires.
fn in_organization(entry: &RoleMapEntry, org_id: &Id) -> Result<(), RuntimeError> {
    if entry.person_subject.is_some() && entry.org_ids.contains(org_id) {
        Ok(())
    } else {
        Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role"))
    }
}
