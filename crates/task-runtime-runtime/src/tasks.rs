//! Task creation, grants, cancellation, and the refusal of resume.

use crate::actions::attempt_object;
use crate::authority::zero_settlement;
use crate::error::{error, from_reason, from_store};
use crate::files;
use crate::ids::mint;
use crate::runtime::{chain, principal_actor, task_object, Principal, Runtime, Started};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;
use task_runtime_core::budget::Settlement;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::context_ref::TaskContextRef;
use task_runtime_core::records::grant::{AuthorityGrant, BudgetValues, Delegation};
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::task_run::{ExternalRef, TaskRun, TriggerKind};
use task_runtime_core::records::workflow::{workflow_digest, ChangeReviewInputV1};
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::{
    action_transition, task_transition, ActionEvent, TaskEvent, TaskState,
};
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{
    KeyPart, NoEffectRequest, ObjectKind, ObjectRef, StoreError, TaskUpdate, Tx,
};

/// Returns the task with the cancel request recorded: the state, the next version, the request
/// time and subject, and, when the state is terminal, the end time with no open action.
pub(crate) fn cancel_record(
    task: &TaskRun,
    state: TaskState,
    person: String,
    now: Instant,
) -> TaskRun {
    let mut next = task.clone();
    next.state = state;
    next.state_version = task.state_version + 1;
    next.cancel_requested_at = Some(now);
    next.cancel_requested_by = Some(person);
    next.updated_at = now;
    if state.is_terminal() {
        next.terminal_at = Some(now);
        next.active_action_id = None;
    }
    next
}

/// Stops a lease when it is still live. A lease that is already stopped is left alone.
pub(crate) fn stop_live_lease(
    tx: &mut Tx<'_>,
    lease_id: &Id,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    stop_live_lease_for(tx, lease_id, ReasonCode::NormalStop, actor, now)
}

/// Stops a lease with the given reason when it is still live. A lease that is already stopped is
/// left alone.
pub(crate) fn stop_live_lease_for(
    tx: &mut Tx<'_>,
    lease_id: &Id,
    reason: ReasonCode,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    match tx.get_lease(lease_id)? {
        Some(lease) if lease.drain_state != DrainState::Stopped && lease.stopped_at.is_none() => {
            crate::runtime::stop_lease(tx, lease_id, reason, actor, now)
        }
        _ => Ok(()),
    }
}

/// Reference change review workflow.
pub(crate) const CHANGE_REVIEW: &str = "change-review";

/// A request to create a task. The input bytes are the strict JSON of the workflow input.
#[derive(Clone, Debug)]
pub struct CreateTaskRequest {
    /// The identifier of the new task. Every context reference must name it.
    pub task_id: Id,
    /// The organization that owns the task.
    pub org_id: Id,
    /// The workflow that the task runs.
    pub workflow_id: String,
    /// The workflow version that the task pins.
    pub workflow_version: u64,
    /// The strict JSON input of the workflow.
    pub input: Vec<u8>,
    /// Context references listed beside the input. Each one names the task.
    pub context_refs: Vec<TaskContextRef>,
    /// How the task was triggered.
    pub trigger_kind: TriggerKind,
    /// The trigger reference.
    pub trigger_ref: String,
    /// The customer retention class of the task.
    pub retention_class: String,
    /// The external correlations of the task. A reference that names a coordinator binds the task
    /// to that coordinator, and only that coordinator can cancel or check it.
    pub external_refs: Vec<ExternalRef>,
}

/// A request to issue an authority grant to a task.
#[derive(Clone, Debug, serde::Serialize)]
pub struct GrantRequest {
    /// Unit charged for operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_unit_id: Option<String>,
    /// The grant identifier.
    pub grant_id: Id,
    /// The grant version.
    pub grant_version: u64,
    /// The organization of the task.
    pub org_id: Id,
    /// The task that the grant is for.
    pub task_id: Id,
    /// The subject that the grant covers.
    pub subject: String,
    /// The audience that the grant covers.
    pub audience: String,
    /// The actions that the grant covers.
    pub actions: Vec<String>,
    /// The targets that the grant covers.
    pub targets: Vec<String>,
    /// The context limits of the grant.
    pub context_limits: Vec<String>,
    /// The budget that the grant allows, by unit.
    pub budget_limits: BudgetValues,
    /// The approval class that the grant requires.
    pub required_approval_class: String,
    /// The first instant that the grant is valid.
    pub not_before: Instant,
    /// The instant after which the grant is not valid.
    pub expires_at: Instant,
    /// The delegation of the grant.
    pub delegation: Delegation,
}

/// Returns whether a context reference names the task.
fn names_task(reference: &TaskContextRef, task_id: &Id) -> bool {
    reference.task_id == *task_id
}

/// Returns every context reference of the task: the two inside the input, then the listed ones.
/// Each reference must name the task, and no two may share an identifier.
fn context_refs_of(
    input: &ChangeReviewInputV1,
    request: &CreateTaskRequest,
) -> Result<Vec<TaskContextRef>, RuntimeError> {
    let refs: Vec<TaskContextRef> = [input.diff_ref.clone(), input.policy_ref.clone()]
        .into_iter()
        .chain(request.context_refs.iter().cloned())
        .collect();
    let mut seen = BTreeSet::new();
    for reference in &refs {
        if !names_task(reference, &request.task_id)
            || !seen.insert(reference.context_ref_id.clone())
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "a context reference names another task or repeats an identifier",
            ));
        }
    }
    Ok(refs)
}

/// Returns the input digest: the SHA-256 of the canonical bytes of the input with the domain
/// member `task-runtime.task-input`.
pub(crate) fn input_digest(input: &impl serde::Serialize) -> Result<Digest, ReasonCode> {
    let mut value = serde_json::to_value(input).map_err(|_| ReasonCode::InputAmbiguous)?;
    value
        .as_object_mut()
        .ok_or(ReasonCode::InputAmbiguous)?
        .insert("domain".to_owned(), json!("task-runtime.task-input"));
    Ok(Digest::sha256(&canonical::bytes(&value)?))
}

/// Returns the local acceptance reference of a grant: `<grant_id>@<version>#<hex>`, where the hex is
/// the digest of the issue preimage.
fn acceptance_ref(
    grant_id: &Id,
    grant_version: u64,
    issuer: &str,
    issued_at: Instant,
) -> Result<String, RuntimeError> {
    let preimage = json!({
        "domain": "task-runtime.local-grant-issue",
        "grant_id": grant_id.as_str(),
        "grant_version": grant_version,
        "issuer_subject": issuer,
        "issued_at": issued_at,
    });
    let digest = Digest::sha256(&canonical::bytes(&preimage).map_err(from_reason)?).to_string();
    let hex = digest.strip_prefix("sha-256:").ok_or_else(|| {
        error(
            ReasonCode::InputAmbiguous,
            "the digest has no sha-256 prefix",
        )
    })?;
    Ok(format!("{}@{}#{}", grant_id.as_str(), grant_version, hex))
}

/// Stores the policy record when no record of its version exists. A stored record with another
/// digest is a changed policy.
pub(crate) fn insert_policy_if_absent(
    tx: &mut Tx<'_>,
    policy: &PolicyRecord,
    actor: &str,
    at: Instant,
) -> Result<(), StoreError> {
    match tx.get_policy(&policy.policy_id, policy.policy_version)? {
        Some(stored) if stored.policy_digest == policy.policy_digest => Ok(()),
        Some(_) => Err(StoreError::Reason(ReasonCode::PolicyChanged)),
        None => {
            tx.insert_policy(policy)?;
            chain(
                tx,
                "policy.inserted",
                ObjectRef::new(
                    ObjectKind::Policies,
                    vec![
                        KeyPart::Text(policy.policy_id.as_str().to_owned()),
                        KeyPart::Integer(policy.policy_version),
                    ],
                )?,
                actor,
                None,
                at,
                None,
            )
        }
    }
}

impl Runtime {
    /// Creates a task in the `Ready` state from the registered workflow input.
    ///
    /// The caller must hold the issuer role for the organization. The head revision is checked by
    /// resolving the merge action before any row is written. The input file is written with mode
    /// 0600 under the file lock, after a check that no row claims the task identifier. The file is
    /// removed when the transaction fails, unless the call kept a file with the same bytes.
    pub async fn create_task(
        &self,
        principal: &Principal,
        request: CreateTaskRequest,
    ) -> Result<TaskRun, RuntimeError> {
        self.refuse_while_restoring()?;
        let person = self
            .authorize(principal, Role::Issuer, &request.org_id)
            .await?;
        if !matches!(
            request.workflow_id.as_str(),
            CHANGE_REVIEW
                | task_runtime_core::mcp::WORKFLOW
                | task_runtime_core::motion::EDGE_MOTION_WORKFLOW
                | task_runtime_core::motion::EDGE_OBSERVE_WORKFLOW
        ) {
            return Err(from_reason(ReasonCode::SchemaUnsupported));
        }
        let contract = self.contract(&request.workflow_id, request.workflow_version)?;
        if request.task_id.prefix() != "task" {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task identifier has no task prefix",
            ));
        }
        use task_runtime_core::motion::*;
        let (input, refs, merge) = if matches!(
            request.workflow_id.as_str(),
            EDGE_OBSERVE_WORKFLOW | EDGE_MOTION_WORKFLOW
        ) {
            let (adapter, input) = if request.workflow_id == EDGE_OBSERVE_WORKFLOW {
                let i: EdgeObserveInputV1 =
                    strict_json::from_slice(&request.input, StrictMode::NoFloats)
                        .map_err(from_reason)?;
                i.validate().map_err(from_reason)?;
                (EDGE_OBSERVE_ADAPTER, json!(i))
            } else {
                let i: EdgeMotionEnvelopeInputV1 =
                    strict_json::from_slice(&request.input, StrictMode::NoFloats)
                        .map_err(from_reason)?;
                validate_motion_input(&i, self.sim_config(&i.robot_id)?).map_err(from_reason)?;
                (EDGE_MOTION_ADAPTER, json!(i))
            };
            if !request.context_refs.is_empty()
                || contract.action_classes.len() != 1
                || contract.action_classes[0].adapter_id != adapter
                || contract.action_classes[0].version != 1
            {
                return Err(from_reason(ReasonCode::SchemaUnsupported));
            }
            (input, vec![], None)
        } else if request.workflow_id == task_runtime_core::mcp::WORKFLOW {
            if contract.action_classes.len() != 1
                || contract.action_classes[0].adapter_id != task_runtime_core::mcp::ADAPTER
                || contract.action_classes[0].version != 1
                || !request.context_refs.is_empty()
            {
                return Err(from_reason(ReasonCode::InputAmbiguous));
            }
            let input = self.parse_mcp(&request.input)?;
            (json!(input), vec![], None)
        } else {
            let input: ChangeReviewInputV1 =
                strict_json::from_slice(&request.input, StrictMode::NoFloats)
                    .map_err(from_reason)?;
            let refs = context_refs_of(&input, &request)?;
            (json!(input), refs, Some(input))
        };
        if self.read(|tx| tx.get_task(&request.task_id))?.is_some() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task identifier is already stored",
            ));
        }

        let class = contract
            .action_classes
            .first()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the workflow names no action"))?;
        let adapter = self
            .inner
            .adapters
            .actions
            .get(&class.adapter_id)
            .ok_or_else(|| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the action adapter is not present",
                )
            })?;
        if let Some(input) = merge {
            let merge_method = serde_json::to_value(input.merge_method).map_err(|_| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the merge method does not serialize",
                )
            })?;
            adapter
                .resolve(&json!({
                    "repository": input.repository,
                    "change_number": input.change_number,
                    "head_revision": input.head_revision,
                    "merge_method": merge_method,
                }))
                .map_err(from_reason)?;
        }
        let policy = self
            .inner
            .adapters
            .policy
            .current(&request.org_id)
            .await
            .map_err(from_reason)?;
        let now = self.time()?.instant;
        let digest = input_digest(&input).map_err(from_reason)?;
        let canonical_input = canonical::bytes(&input).map_err(from_reason)?;
        let path = self.input_path(&request.task_id);
        let _claim = self.claim_files();
        if self.read(|tx| tx.get_task(&request.task_id))?.is_some() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task identifier is already stored",
            ));
        }
        let wrote = files::write_unclaimed(&path, &canonical_input).map_err(from_reason)?;

        let created = TaskRun {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            task_id: request.task_id.clone(),
            org_id: request.org_id.clone(),
            workflow_id: request.workflow_id.clone(),
            workflow_version: request.workflow_version,
            workflow_digest: workflow_digest(&contract).map_err(from_reason)?,
            initiator_subject: person,
            trigger_kind: request.trigger_kind,
            trigger_ref: request.trigger_ref.clone(),
            input_digest: digest,
            context_refs: refs
                .iter()
                .map(|reference| reference.context_ref_id.clone())
                .collect(),
            state: TaskState::Created,
            state_version: 0,
            run_epoch: 0,
            execution_profile_ref: None,
            execution_profile_acceptance_ref: None,
            execution_admission_ref: None,
            execution_lease_ref: None,
            grant_ids: Vec::new(),
            active_action_id: None,
            retention_class: request.retention_class.clone(),
            created_at: now,
            updated_at: now,
            terminal_at: None,
            cancel_requested_at: None,
            cancel_requested_by: None,
            external_refs: request.external_refs.clone(),
        };
        let ready = TaskRun {
            state: TaskState::Ready,
            state_version: 1,
            ..created.clone()
        };
        let actor = principal_actor(principal);
        let written = self.immediate(|tx| {
            insert_policy_if_absent(tx, &policy, &actor, now)?;
            for reference in &refs {
                tx.insert_context_ref(reference)?;
                chain(
                    tx,
                    "context-ref.inserted",
                    ObjectRef::new(
                        ObjectKind::ContextRefs,
                        vec![
                            KeyPart::Text(reference.context_ref_id.as_str().to_owned()),
                            KeyPart::Integer(reference.version),
                        ],
                    )?,
                    &actor,
                    None,
                    now,
                    None,
                )?;
            }
            tx.insert_task(&created)?;
            tx.update_task(&ready, 0)?;
            chain(
                tx,
                "task.created",
                task_object(&ready.task_id)?,
                &actor,
                None,
                now,
                None,
            )
        });
        if let Err(failure) = written {
            if wrote {
                let _ = std::fs::remove_file(&path);
            }
            return Err(failure);
        }
        Ok(ready)
    }

    /// Issues an authority grant to a task that is not terminal. The grant, its ledger, and the
    /// grant identifier on the task are written in one transaction.
    pub async fn issue_grant(
        &self,
        principal: &Principal,
        task_id: &Id,
        request: GrantRequest,
    ) -> Result<AuthorityGrant, RuntimeError> {
        self.issue_root(principal, task_id, request, None).await
    }
    pub(crate) async fn issue_root(
        &self,
        principal: &Principal,
        task_id: &Id,
        request: GrantRequest,
        origin: Option<(&str, &str)>,
    ) -> Result<AuthorityGrant, RuntimeError> {
        if self.strict().is_some() {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.issue_verified(principal, task_id, request, origin, None)
            .await
    }
    /// Issue the signed request and advance its authenticator counter atomically.
    pub async fn issue_grant_with_hardware_key(
        &self,
        principal: &Principal,
        request: GrantRequest,
        request_nonce: &str,
        submission: &crate::HardwareKeySubmission,
    ) -> Result<AuthorityGrant, RuntimeError> {
        if self.strict().is_none() {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.issue_verified(
            principal,
            &request.task_id.clone(),
            request,
            None,
            Some((submission, request_nonce)),
        )
        .await
    }
    async fn issue_verified(
        &self,
        principal: &Principal,
        task_id: &Id,
        request: GrantRequest,
        origin: Option<(&str, &str)>,
        submission: Option<(&crate::HardwareKeySubmission, &str)>,
    ) -> Result<AuthorityGrant, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        let person = self
            .authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        self.read(|tx| tx.require_task_execution(task_id))?;
        if task.state.is_terminal()
            || request.task_id != task.task_id
            || request.org_id != task.org_id
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the grant does not fit the task",
            ));
        }
        let policy = self
            .inner
            .adapters
            .policy
            .current(&task.org_id)
            .await
            .map_err(from_reason)?;
        let revocation_version = self
            .inner
            .adapters
            .revocation
            .version(&task.org_id)
            .await
            .map_err(from_reason)?;
        let now = self.time()?.instant;
        let _guard = self.handoff(task_id).lock_owned().await;
        self.reconcile_revocations().await?;
        let previous = self.read(|tx| {
            tx.require_task_execution(task_id)?;
            tx.current_grant(&request.grant_id)
        })?;
        if previous
            .as_ref()
            .is_some_and(|old| old.org_unit_id.is_some() && old.org_unit_id != request.org_unit_id)
        {
            return Err(from_reason(ReasonCode::OrgUnitUnknown));
        }
        let replace = previous
            .as_ref()
            .filter(|old| old.bounded_tree() || request.delegation != Delegation::None);
        let request_digest =
            Digest::sha256(&canonical::bytes(&(&request, &person, origin)).map_err(from_reason)?)
                .to_string();
        if let Some(old) = replace {
            if let Some(saved) =
                self.read(|tx| tx.rotation_result(&old.grant_id, &request_digest))?
            {
                drop(_guard);
                self.drain_revocations().await?;
                if submission.is_some() {
                    return Err(from_reason(ReasonCode::AuthorityDenied));
                }
                return Ok(saved);
            }
            if old.lineage.is_some()
                || request.subject != task.initiator_subject
                || old.task_id != task.task_id
                || old.org_id != task.org_id
                || request.grant_version <= old.grant_version
                || request.delegation == Delegation::None
                || !task.grant_ids.contains(&old.grant_id)
            {
                return Err(from_reason(ReasonCode::GrantMissing));
            }
        }
        let grant_id = if replace.is_some() {
            mint("grt").map_err(from_reason)?
        } else {
            request.grant_id.clone()
        };
        let acceptance = acceptance_ref(&grant_id, request.grant_version, &person, now)?;
        let mut grant = AuthorityGrant {
            org_unit_id: request.org_unit_id.clone(),
            schema_version: SchemaVersion {
                major: if request.delegation == Delegation::None {
                    1
                } else {
                    2
                },
                minor: 0,
            },
            grant_id,
            lineage: None,
            grant_version: request.grant_version,
            org_id: request.org_id.clone(),
            task_id: request.task_id.clone(),
            issuer_subject: person,
            subject: if replace.is_some() {
                format!("agent:{}", crate::ids::nonce())
            } else {
                request.subject
            },
            audience: request.audience,
            actions: request.actions,
            targets: request.targets,
            context_limits: request.context_limits,
            budget_limits: request.budget_limits,
            required_approval_class: request.required_approval_class,
            policy_id: policy.policy_id.clone(),
            policy_version: policy.policy_version,
            policy_digest: policy.policy_digest.clone(),
            not_before: request.not_before,
            expires_at: request.expires_at,
            revocation_source: "local".to_owned(),
            revocation_version,
            delegation: request.delegation,
            grant_digest: policy.policy_digest.clone(),
            acceptance_ref: acceptance,
        };
        if grant.bounded_tree() {
            grant
                .check_delegation_policy(&policy)
                .map_err(from_reason)?;
        }
        grant.grant_digest = grant.digest().map_err(from_reason)?;
        let mut next = task.clone();
        if let Some(old) = replace {
            next.grant_ids.retain(|id| id != &old.grant_id);
        }
        if !next.grant_ids.contains(&grant.grant_id) {
            next.grant_ids.push(grant.grant_id.clone());
        }
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        let actor = principal_actor(principal);
        let _lock = self.ledger_lock().await;
        self.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            insert_policy_if_absent(tx, &policy, &actor, now)?;
            if let Some(old) = replace {
                tx.check_lineage(old)?;
                if tx.root_channel_subject(old, &task.initiator_subject)? != old.subject {
                    return Err(ReasonCode::GrantMissing.into());
                }
                tx.revoke_lineage(&old.grant_id, &actor, now)?;
                tx.rotate_root_channel(&grant, &task.initiator_subject)?;
            }
            if let Some((coordinator, request)) = origin {
                tx.bind_root_import(coordinator, request, &grant)?;
            }
            tx.check_org_grant(&grant, now)?;
            if let Some((proof, nonce)) = submission {
                let (ledger, epoch) = self.signing_identity(tx)?;
                let challenge = crate::grant_hardware_challenge(
                    &GrantRequest::from(&grant),
                    &grant.policy_digest,
                    &ledger,
                    &epoch,
                    nonce,
                )
                .map_err(|e| StoreError::Reason(e.reason_code))?;
                let mut stored = self.verify_hardware(
                    tx,
                    proof,
                    Role::Issuer,
                    &grant.issuer_subject,
                    &[&task.initiator_subject, &grant.subject],
                    challenge,
                )?;
                stored.nonce = Some(nonce.into());
                tx.bind_hardware_authority(&grant.grant_digest, &stored)?;
                self.log_grant(tx, &grant, challenge, now)?;
            }
            tx.insert_grant(&grant)?;
            chain(
                tx,
                "grant.issued",
                ObjectRef::new(
                    ObjectKind::Grants,
                    vec![
                        KeyPart::Text(grant.grant_id.as_str().to_owned()),
                        KeyPart::Integer(grant.grant_version),
                    ],
                )?,
                &actor,
                None,
                now,
                None,
            )?;
            let stored_ledger = tx.get_ledger_versioned(&grant.org_id, &grant.grant_id)?;
            let ledger_kind = match stored_ledger {
                None => {
                    tx.insert_ledger_for(&grant)?;
                    if let Some(old) = replace {
                        tx.carry_tree_usage(&old.grant_id, &grant, &request_digest)?;
                    }
                    "ledger.inserted"
                }
                Some(stored) => {
                    tx.reissue_ledger(&grant, stored.row_version)?;
                    "ledger.updated"
                }
            };
            chain(
                tx,
                ledger_kind,
                ObjectRef::new(
                    ObjectKind::Ledgers,
                    vec![
                        KeyPart::Text(grant.org_id.as_str().to_owned()),
                        KeyPart::Text(grant.grant_id.as_str().to_owned()),
                    ],
                )?,
                &actor,
                None,
                now,
                None,
            )?;
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            if replace.is_some() {
                Self::close_revoked_run(tx, &next, now, false)?;
            }
            Ok(())
        })?;
        if previous.is_some() {
            self.stop_if_present(task_id, task_runtime_core::motion::StopReason::GrantRevoked);
        }
        if let Some(old) = replace {
            self.inner.gateway.revoke(&old.grant_id)
        }
        drop(_guard);
        if replace.is_some() {
            self.drain_revocations().await?;
        }
        Ok(grant)
    }

    fn close_revoked_run(
        tx: &mut Tx<'_>,
        task: &TaskRun,
        now: Instant,
        has_live_root: bool,
    ) -> Result<TaskRun, StoreError> {
        let governed = crate::governance::close_run(tx, &task.task_id, task.run_epoch, now, None)?;
        if !governed && has_live_root {
            return Ok(task.clone());
        }
        Self::pause_in_transaction(
            tx,
            task,
            crate::recovery::LeaseStep::Stop(ReasonCode::GrantRevoked),
            now,
            true,
        )
    }

    /// Removes a grant from the task, so that no later call finds it. The grant row does not
    /// change.
    pub async fn revoke_grant(
        &self,
        principal: &Principal,
        task_id: &Id,
        grant_id: &Id,
    ) -> Result<TaskRun, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        self.authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        let _guard = self.handoff(task_id).lock_owned().await;
        let target = self.load_grant(grant_id)?;
        if target.org_id != task.org_id || target.task_id != task.task_id {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        if target.lineage.is_some() {
            self.commit_revocation(&target, &principal_actor(principal))?;
            self.stop_if_present(task_id, task_runtime_core::motion::StopReason::GrantRevoked);
            drop(_guard);
            self.drain_revocations().await?;
            return Ok(task);
        }
        if !task.grant_ids.contains(grant_id) && self.read(|tx| tx.is_tombstoned(grant_id))? {
            drop(_guard);
            self.drain_revocations().await?;
            return Ok(task);
        }
        if task.state.is_terminal() || !task.grant_ids.contains(grant_id) {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the grant is not on the task",
            ));
        }
        let now = self.time()?.instant;
        let mut next = task.clone();
        next.grant_ids.retain(|listed| listed != grant_id);
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        let actor = principal_actor(principal);
        let mut has_live_root = false;
        for root in &next.grant_ids {
            if self.check_root(&next, root, now).await.is_ok() {
                has_live_root = true;
                break;
            }
        }
        let next = self.immediate(|tx| {
            tx.revoke_lineage(grant_id, &actor, now)?;
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            Self::close_revoked_run(tx, &next, now, has_live_root)
        })?;
        self.stop_if_present(task_id, task_runtime_core::motion::StopReason::GrantRevoked);
        self.cancel_imported_motion(&task)?;
        self.inner.gateway.revoke(grant_id);
        drop(_guard);
        self.drain_revocations().await?;
        Ok(next)
    }

    /// Cancels a task that is not terminal.
    ///
    /// The open action, if any, decides the steps. A proposal that waits for approval is
    /// cancelled with the task. A ready attempt is recorded as known to have no effect, with
    /// `PRE_DISPATCH_INTERRUPTED`. An attempt that may have reached its target keeps its state,
    /// and the task records the request. A cancelled task stops its live lease with
    /// `NORMAL_STOP`, and its run loop stops the workspace. A repeated call returns the stored
    /// task.
    pub async fn cancel_task(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<TaskRun, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        let person = self
            .authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        let actor = principal_actor(principal);
        if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW {
            self.stop_if_present(task_id, task_runtime_core::motion::StopReason::Cancelled);
            let _guard = self.handoff(task_id).lock_owned().await;
            return self.cancel_authorized(&actor, self.load_task(task_id)?, person);
        }
        self.cancel_authorized(&actor, task, person)
    }

    /// Cancels a task whose caller the role map has already authorized. The actor names the
    /// caller in the evidence, and the person names the subject that asked for the cancel.
    pub(crate) fn cancel_authorized(
        &self,
        actor: &str,
        task: TaskRun,
        person: String,
    ) -> Result<TaskRun, RuntimeError> {
        if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW {
            self.stop_if_present(
                &task.task_id,
                task_runtime_core::motion::StopReason::Cancelled,
            );
            let now = self.time_or(task.updated_at);
            let result = self.immediate(|tx| {
                let current = tx
                    .get_task(&task.task_id)?
                    .ok_or(ReasonCode::InputAmbiguous)?;
                if current.state.is_terminal() || current.cancel_requested_at.is_some() {
                    return Ok(Some(current));
                }
                let ambiguous = if let Some(action) = &current.active_action_id {
                    let (a, _) = tx
                        .get_action_versioned(action)?
                        .ok_or(ReasonCode::InputAmbiguous)?;
                    if !matches!(
                        a.state,
                        ActionState::Dispatching
                            | ActionState::Acknowledged
                            | ActionState::ReconcileNeeded
                    ) {
                        return Ok(None);
                    }
                    true
                } else {
                    false
                };
                let state = task_transition(
                    current.state,
                    &TaskEvent::CancelRequested {
                        has_ambiguous_action: ambiguous,
                    },
                )?;
                let next = cancel_record(&current, state, person.clone(), now);
                if state == TaskState::Cancelled {
                    if let Some(l) = &current.execution_lease_ref {
                        stop_live_lease(tx, &l.id, actor, now)?
                    }
                }
                tx.update_task(&next, current.state_version)?;
                chain(
                    tx,
                    "task.updated",
                    task_object(&next.task_id)?,
                    actor,
                    None,
                    now,
                    None,
                )?;
                Ok(Some(next))
            })?;
            self.stop_if_present(
                &task.task_id,
                task_runtime_core::motion::StopReason::Cancelled,
            );
            if let Some(next) = result {
                if next.state == TaskState::Cancelled {
                    self.signal_run(&next.task_id)
                }
                return Ok(next);
            }
        }
        if task.state.is_terminal() || task.cancel_requested_at.is_some() {
            return Ok(task);
        }
        let now = self.time()?.instant;
        let open = match &task.active_action_id {
            None => None,
            Some(action_id) => Some(
                self.read(|tx| tx.get_action_versioned(action_id))?
                    .ok_or_else(|| {
                        error(ReasonCode::InputAmbiguous, "the open action is not stored")
                    })?,
            ),
        };
        let Some((attempt, version)) = open else {
            return self.close_task(actor, &task, person, now, None);
        };
        match attempt.state {
            ActionState::Proposed | ActionState::ApprovalPending => {
                let mut closed = attempt.clone();
                closed.state =
                    action_transition(attempt.state, &ActionEvent::Cancel).map_err(from_reason)?;
                self.close_task(actor, &task, person, now, Some((closed, version)))
            }
            ActionState::Ready | ActionState::IntentRecorded => {
                self.cancel_before_dispatch(actor, &task, person, now, &attempt, version)
            }
            ActionState::Dispatching | ActionState::Acknowledged | ActionState::ReconcileNeeded => {
                self.request_cancel(actor, &task, person, now)
            }
            _ => Err(error(
                ReasonCode::InputAmbiguous,
                "the open action is not open",
            )),
        }
    }

    /// Closes a task as cancelled, with its open attempt when one is given. The live lease stops
    /// in the same transaction, and the run loop is then signaled.
    pub(crate) fn close_task(
        &self,
        actor: &str,
        task: &TaskRun,
        person: String,
        now: Instant,
        closing: Option<(ActionIntent, u64)>,
    ) -> Result<TaskRun, RuntimeError> {
        let state = task_transition(
            task.state,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        .map_err(from_reason)?;
        let next = cancel_record(task, state, person, now);
        let lease_id = task
            .execution_lease_ref
            .as_ref()
            .map(|reference| reference.id.clone());
        self.immediate(|tx| {
            if let Some((attempt, version)) = &closing {
                tx.update_action(attempt, *version)?;
                chain(
                    tx,
                    "action.updated",
                    attempt_object(&attempt.action_id, &attempt.attempt_id)?,
                    actor,
                    None,
                    now,
                    None,
                )?;
            }
            if let Some(lease_id) = &lease_id {
                stop_live_lease(tx, lease_id, actor, now)?;
            }
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                actor,
                None,
                now,
                None,
            )
        })?;
        self.signal_run(&task.task_id);
        Ok(next)
    }

    /// Cancels a task whose open attempt is ready or has an intent. The attempt is recorded as
    /// known to have no effect.
    fn cancel_before_dispatch(
        &self,
        actor: &str,
        task: &TaskRun,
        person: String,
        now: Instant,
        attempt: &ActionIntent,
        version: u64,
    ) -> Result<TaskRun, RuntimeError> {
        let state = task_transition(
            task.state,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        .map_err(from_reason)?;
        let next = cancel_record(task, state, person, now);
        self.close_before_dispatch(actor, task, next, attempt, version)
    }

    /// Records an open attempt that is ready or has an intent as known to have no effect, with the
    /// task moved to `next`. The lease stops after that record, so a stopped lease never sits under
    /// a running task. The run loop of the task is signaled.
    pub(crate) fn close_before_dispatch(
        &self,
        actor: &str,
        task: &TaskRun,
        next: TaskRun,
        attempt: &ActionIntent,
        version: u64,
    ) -> Result<TaskRun, RuntimeError> {
        let now = next.updated_at;
        let settlement = match attempt.state {
            ActionState::IntentRecorded => {
                let stored = self
                    .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))?
                    .ok_or_else(|| {
                        error(ReasonCode::InputAmbiguous, "the reservation is not stored")
                    })?;
                zero_settlement(&stored.reservation.values)?
            }
            _ => Settlement::Unknown,
        };
        let request = NoEffectRequest {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            expected_attempt_version: version,
            reason: ReasonCode::PreDispatchInterrupted,
            receipt_id: mint("rcpt").map_err(from_reason)?,
            settlement,
            task: Some(TaskUpdate {
                next: next.clone(),
                expected_version: task.state_version,
            }),
            actor: actor.to_owned(),
            now,
        };
        self.close_verified(&request).map_err(from_store)?;
        if let Some(reference) = &task.execution_lease_ref {
            let lease_id = reference.id.clone();
            self.immediate(|tx| stop_live_lease(tx, &lease_id, actor, now))?;
        }
        self.signal_run(&task.task_id);
        Ok(next)
    }

    /// Records a cancel request for a task whose open attempt may have reached its target. The
    /// task keeps its state, and the attempt keeps its state.
    fn request_cancel(
        &self,
        actor: &str,
        task: &TaskRun,
        person: String,
        now: Instant,
    ) -> Result<TaskRun, RuntimeError> {
        let state = task_transition(
            task.state,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
        )
        .map_err(from_reason)?;
        let next = cancel_record(task, state, person, now);
        self.immediate(|tx| {
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                actor,
                None,
                now,
                None,
            )
        })?;
        Ok(next)
    }

    /// Resumes a task that is paused on a dependency, as a run at the next epoch.
    ///
    /// The task must be paused, hold no open quarantine, and hold no attempt that has an intent,
    /// was sent, or is in reconciliation. Any of those is `RECONCILIATION_REQUIRED`. A task with a
    /// recorded cancel request ends cancelled instead: the call stores the task as `Cancelled`,
    /// stops its live lease, starts no run, and returns `INPUT_AMBIGUOUS`. Every grant of
    /// the task is checked first, and an expired or revoked grant refuses the resume. The start
    /// steps then run again from the profile, with the next epoch, a new admission, and a new
    /// lease, and the open attempt of the old epoch closes. An approval of the old epoch stays
    /// stored, and its scope names the old epoch, so it is not usable.
    pub async fn resume_task(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<Started, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Issuer).await?;
        let task = self.load_task(task_id)?;
        self.authorize(principal, Role::Issuer, &task.org_id)
            .await?;
        self.read(|tx| tx.require_task_execution(task_id))?;
        match task.state {
            TaskState::PausedDependency => {}
            TaskState::ReconcileNeeded => {
                return Err(from_reason(ReasonCode::ReconciliationRequired))
            }
            _ => {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "the task is not paused on a dependency",
                ))
            }
        }
        let blocked = self.read(|tx| crate::admission::resume_blocked(tx, task_id))?;
        if blocked {
            return Err(from_reason(ReasonCode::ReconciliationRequired));
        }
        let actor = principal_actor(principal);
        if task.cancel_requested_at.is_some() {
            let now = self.time()?.instant;
            let (cancelled, _) = self.end_cancelled(&actor, &task, now)?;
            let mut refusal = error(ReasonCode::InputAmbiguous, "the task was cancelled");
            refusal.state = Some(format!("{:?}", cancelled.state));
            refusal.state_version = Some(cancelled.state_version);
            return Err(refusal);
        }
        // Preserve refusal order before profile evaluation. Admission repeats this
        // check at commit because profile reads can take arbitrary time.
        {
            let _guard = self.handoff(task_id).lock_owned().await;
            self.check_grants_alive(&task).await?;
        }
        self.begin_run(crate::admission::RunEntry::Resume, &actor, task, None)
            .await
    }

    /// Resume verifies each root before issuing a new lease.
    pub(crate) async fn check_grants_alive(&self, task: &TaskRun) -> Result<(), RuntimeError> {
        let now = self.time()?.instant;
        for id in &task.grant_ids {
            self.check_root(task, id, now).await?;
        }
        Ok(())
    }

    pub(crate) async fn check_root(
        &self,
        task: &TaskRun,
        id: &Id,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        let grant = self.load_grant(id)?;
        if grant.lineage.is_some() {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let version = self
            .inner
            .adapters
            .revocation
            .version(&task.org_id)
            .await
            .map_err(from_reason)?;
        self.admit_grant(&grant).await?;
        if version > grant.revocation_version {
            return Err(from_reason(ReasonCode::GrantRevoked));
        }
        if now < grant.not_before || now >= grant.expires_at {
            return Err(from_reason(ReasonCode::GrantExpired));
        }
        Ok(())
    }

    /// Reads the input file of a task. The file must hash to the input digest of the task.
    pub(crate) fn stored_input(&self, task: &TaskRun) -> Result<ChangeReviewInputV1, RuntimeError> {
        let bytes = files::read(&self.input_path(&task.task_id)).map_err(from_reason)?;
        let input: ChangeReviewInputV1 =
            strict_json::from_slice(&bytes, StrictMode::NoFloats).map_err(from_reason)?;
        if input_digest(&input).map_err(from_reason)? != task.input_digest {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the input file does not match the task",
            ));
        }
        Ok(input)
    }

    /// Returns the path of the input file of a task.
    pub(crate) fn input_path(&self, task_id: &Id) -> PathBuf {
        self.inner
            .config
            .state_dir
            .join("inputs")
            .join(format!("{}.json", task_id.as_str()))
    }
}
