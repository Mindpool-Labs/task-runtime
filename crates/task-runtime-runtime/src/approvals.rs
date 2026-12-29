//! Approvals: the view of a pending request, and the submission or denial of an approval.

use crate::actions::{attempt_object, request_digest};
use crate::error::{error, from_reason};
use crate::runtime::{chain, principal_actor, task_object, Principal, Runtime};
use serde_json::json;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::approval::{
    Approval, ApprovalBindingCore, ApprovalBindingV1, ApprovalMember, ApprovalRecordRef,
    ApprovalState, RequiredApproval,
};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::{action_transition, task_transition, ActionEvent, TaskEvent};
use task_runtime_store::{
    idempotency_check, ApprovalRequest, IdempotencyDecision, IdempotencyScope, KeyPart, ObjectKind,
    ObjectRef, StoreError, Tx,
};

/// The view of a pending approval request that an approver reads before deciding.
pub struct ApprovalView {
    /// Digest of the canonical inspection.
    pub inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
    /// Inspector algorithm.
    pub inspector_version: Option<u32>,
    /// Some bytes were outside the scan limit.
    pub payload_truncated: bool,
    /// Warnings in deterministic order.
    pub inspection_warnings: Vec<neuronedge_os_types::InspectionWarning>,
    /// Entropy of scanned bytes.
    pub entropy_milli_bits: Option<u32>,
    /// All decision fields can be approved through the coordinator.
    pub cloud_approval_eligible: bool,
    /// The current taint or policy no longer matches the pending request.
    pub stale_inspection: bool,
    /// Classes inspected by the approver.
    pub taint_classes: Vec<neuronedge_os_types::TaintClass>,
    /// Canonical digest bound to version three assertions.
    pub taint_set_digest: neuronedge_os_types::TaintSetDigest,
    /// Current tenant policy digest.
    pub defense_policy_digest: neuronedge_os_types::DefensePolicyDigest,
    /// The approval identifier.
    pub approval_id: Id,
    /// The nonce that the approver must echo.
    pub nonce: String,
    /// The binding fields that the approval covers, rebuilt from the current records.
    pub core: ApprovalBindingCore,
    /// The canonical bytes of the binding fields.
    pub core_bytes: Vec<u8>,
    /// The digest of the binding fields.
    pub core_digest: Digest,
    /// Authenticated local call details. Never export these with the approval record.
    pub mcp: Option<serde_json::Map<String, serde_json::Value>>,
}

impl std::fmt::Debug for ApprovalView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalView")
            .field("approval_id", &self.approval_id)
            .field("core_digest", &self.core_digest)
            .finish_non_exhaustive()
    }
}

/// Returns the assertion reference of an approval: the digest of the local assertion preimage.
fn assertion_ref(
    approval_id: &Id,
    nonce: &str,
    uid: u32,
    approved_at: Instant,
) -> Result<String, RuntimeError> {
    let preimage = json!({
        "domain": "task-runtime.local-approval-assertion",
        "approval_id": approval_id.as_str(),
        "nonce": nonce,
        "uid": uid,
        "approved_at": approved_at,
    });
    canonical::bytes(&preimage)
        .map(|bytes| Digest::sha256(&bytes).to_string())
        .map_err(from_reason)
}

/// Returns the stored request and its open attempt, with the attempt's row version.
fn request_and_attempt(
    tx: &Tx<'_>,
    approval_id: &Id,
) -> Result<(ApprovalRequest, ActionIntent, u64), StoreError> {
    let request = tx
        .get_approval_request(approval_id)?
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    let (attempt, version) = tx
        .get_action_versioned(&request.action_id)?
        .filter(|(attempt, _)| attempt.attempt_id == request.attempt_id)
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    Ok((request, attempt, version))
}

impl Runtime {
    /// Returns the pending approval request for an approver, with the binding it covers.
    ///
    /// The approver must hold the approver role for the organization, and its scope must cover
    /// the method and the target of the attempt. An attempt past its expiry is refused with
    /// `APPROVAL_EXPIRED`.
    pub async fn get_approval_request(
        &self,
        principal: &Principal,
        approval_id: &Id,
    ) -> Result<ApprovalView, RuntimeError> {
        self.map_peer(principal, Role::Approver).await?;
        let (request, task, attempt, _) = self.pending(approval_id)?;
        self.authorize(principal, Role::Approver, &request.org_id)
            .await?;
        self.check_scope(principal.uid, &attempt)?;
        self.check_open(&attempt, self.time()?.instant)?;
        let rebuilt = self.rebuild_core(&task, &attempt).await?;
        let core_bytes = canonical::bytes(&rebuilt.core).map_err(from_reason)?;
        let core_digest = rebuilt.core.digest().map_err(from_reason)?;
        let report = crate::defense::report(&core_bytes).map_err(crate::error::from_store)?;
        let (inspected, stale_inspection, cloud_approval_eligible) = self.read(|tx| {
            let live = crate::defense::Inspection::load(
                tx,
                &attempt.task_id,
                &attempt.org_id,
                &attempt.adapter_id,
            )?;
            let pinned = tx.approval_inspection_binding(approval_id)?;
            let stale = !pinned.as_ref().is_some_and(|p| p.matches(&report))
                || pinned
                    != tx.action_inspection_binding(&attempt.action_id, &attempt.attempt_id)?
                || core_digest != attempt.approval_binding_digest
                || live.binding != tx.approval_defense_binding(approval_id)?.0
                || live.binding
                    != tx.action_defense_binding(&attempt.action_id, &attempt.attempt_id)?;
            let eligible = !stale
                && live.classes.is_empty()
                && !report.payload_truncated
                && report.warnings.is_empty()
                && pinned.is_some_and(|p| p.cloud_display_safe)
                && self.display_safe(&attempt);
            Ok((live, stale, eligible))
        })?;
        Ok(ApprovalView {
            inspection_digest: Some(report.inspection_digest),
            inspector_version: Some(report.inspector_version),
            inspection_warnings: report.warnings.into_iter().collect(),
            payload_truncated: report.payload_truncated,
            entropy_milli_bits: Some(report.entropy_milli_bits),
            cloud_approval_eligible,
            stale_inspection,
            taint_classes: inspected.classes,
            taint_set_digest: inspected.binding.taint_set_digest,
            defense_policy_digest: inspected.binding.defense_policy_digest,
            mcp: self.approval_mcp(&attempt)?,
            approval_id: approval_id.clone(),
            nonce: request.nonce,
            core: rebuilt.core,
            core_bytes,
            core_digest,
        })
    }

    /// Submits an approval of a pending request.
    ///
    /// The role is checked first. A repeated submit with the same key returns the stored answer,
    /// or refuses a different request with the same key, before the attempt of the request is
    /// read. The nonce must match the request, and the attempt must still be open. The grant of the
    /// attempt must still cover it under the current policy. The binding rebuilt from the records
    /// must match the digest that the attempt stored. The approval moves the attempt to `Ready`
    /// and the task to `Running`. A repeated submit with the same key returns the stored answer.
    /// The same key with other parameters is an idempotency conflict.
    pub async fn submit_approval(
        &self,
        principal: &Principal,
        approval_id: &Id,
        nonce_echo: &str,
        request_idempotency_key: &str,
    ) -> Result<Approval, RuntimeError> {
        if self.strict().is_some() {
            if self
                .get_approval_request(principal, approval_id)
                .await
                .is_ok_and(|v| v.stale_inspection)
            {
                return Err(from_reason(ReasonCode::StaleInspection));
            }
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.submit_decision(
            principal,
            approval_id,
            nonce_echo,
            request_idempotency_key,
            None,
        )
        .await
    }
    /// Approve the exact pending core and consume a fresh WebAuthn assertion.
    pub async fn submit_approval_with_hardware_key(
        &self,
        principal: &Principal,
        approval_id: &Id,
        nonce_echo: &str,
        request_idempotency_key: &str,
        expires_at: Instant,
        submission: &crate::HardwareKeySubmission,
    ) -> Result<Approval, RuntimeError> {
        self.submit_decision(
            principal,
            approval_id,
            nonce_echo,
            request_idempotency_key,
            Some((submission, expires_at)),
        )
        .await
    }
    async fn submit_decision(
        &self,
        principal: &Principal,
        approval_id: &Id,
        nonce_echo: &str,
        request_idempotency_key: &str,
        submission: Option<(&crate::HardwareKeySubmission, Instant)>,
    ) -> Result<Approval, RuntimeError> {
        if submission.is_some() != self.strict().is_some() {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Approver).await?;
        let request = self
            .read(|tx| tx.get_approval_request(approval_id))?
            .ok_or_else(|| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the approval request is not stored",
                )
            })?;
        self.authorize(principal, Role::Approver, &request.org_id)
            .await?;
        self.read(|tx| tx.require_task_execution(&request.task_id))?;
        let scope = IdempotencyScope {
            org_id: request.org_id.clone(),
            method: "submit_approval".to_owned(),
            principal: principal_actor(principal),
        };
        let digest = request_digest(
            "submit_approval",
            json!({"approval_id": approval_id.as_str(), "nonce": nonce_echo}),
        )?;
        let stored = self.read(|tx| tx.idempotency_lookup(&scope, request_idempotency_key))?;
        match idempotency_check(stored.as_ref(), &digest) {
            IdempotencyDecision::Replay(bytes) => {
                if submission.is_some() {
                    return Err(from_reason(ReasonCode::AuthorityDenied));
                }
                return serde_json::from_slice(&bytes).map_err(|_| {
                    error(
                        ReasonCode::InputAmbiguous,
                        "the stored answer does not parse",
                    )
                });
            }
            IdempotencyDecision::Conflict => {
                return Err(from_reason(ReasonCode::IdempotencyConflict));
            }
            IdempotencyDecision::New => {}
        }
        let (request, task, attempt, attempt_version) = self.pending(approval_id)?;
        self.check_scope(principal.uid, &attempt)?;
        if nonce_echo != request.nonce {
            return Err(from_reason(ReasonCode::ApprovalDigestMismatch));
        }
        if attempt.state != ActionState::ApprovalPending {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action is not waiting for approval",
            ));
        }
        self.check_bound_to_input(&task, attempt.canonical_parameters.as_value())?;
        let now = self.time()?.instant;
        self.check_open(&attempt, now)?;
        self.check_attempt_grant(&task, &attempt, now).await?;
        let rebuilt = self.rebuild_core(&task, &attempt).await?;
        if rebuilt.core.digest().map_err(from_reason)? != attempt.approval_binding_digest {
            return Err(from_reason(ReasonCode::ApprovalDigestMismatch));
        }
        let person = self.person_of(principal, &request).await?;
        let mut approval = self.decided_approval(
            &request,
            principal.uid,
            person.clone(),
            rebuilt.core,
            ApprovalState::Approved,
            now,
        )?;

        if let Some((_, expiry)) = submission {
            let ApprovalMember::Required(m) = &mut approval.binding.approval else {
                return Err(from_reason(ReasonCode::AuthorityDenied));
            };
            if expiry <= now || expiry > m.expires_at {
                return Err(from_reason(ReasonCode::AuthorityDenied));
            }
            m.expires_at = expiry;
            approval.binding_digest = approval.binding.digest().map_err(from_reason)?;
        }
        let mut next_attempt = attempt.clone();
        next_attempt.state = action_transition(attempt.state, &ActionEvent::ApprovalAccepted)
            .map_err(from_reason)?;
        next_attempt.approval_ref = Some(approval_reference(&approval));
        next_attempt.approval_binding_digest = approval.binding_digest.clone();
        let mut next_task = task.clone();
        next_task.state =
            task_transition(task.state, &TaskEvent::ApprovalStored).map_err(from_reason)?;
        next_task.state_version = task.state_version + 1;
        next_task.updated_at = now;
        let response = serde_json::to_vec(&approval).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "the approval does not serialize",
            )
        })?;
        let actor = principal_actor(principal);
        #[cfg(test)]
        crate::containment_races::before_write().await;
        self.immediate(|tx| {
            tx.require_task_execution(&attempt.task_id)?;
            let inspected =
                crate::defense::Inspection::check(self, tx, &attempt, Some(approval_id))?;
            let report = tx
                .approval_inspection_binding(approval_id)?
                .ok_or(ReasonCode::StaleInspection)?;
            if !report.warnings.is_empty() && submission.is_none() {
                return Err(ReasonCode::AuthorityDenied.into());
            }
            let mut stored = None;
            if let Some((proof, expiry)) = submission {
                let (ledger, epoch) = self.signing_identity(tx)?;
                let v4 = crate::approval_hardware_challenge_with_inspection(
                    &attempt.approval_binding_digest,
                    approval_id,
                    nonce_echo,
                    expiry,
                    &ledger,
                    &epoch,
                    &inspected.binding.taint_set_digest,
                    &report.inspection_digest,
                    report.inspector_version,
                )
                .map_err(|e| StoreError::Reason(e.reason_code))?;
                let v3 = crate::approval_hardware_challenge_with_taint(
                    &attempt.approval_binding_digest,
                    approval_id,
                    nonce_echo,
                    expiry,
                    &ledger,
                    &epoch,
                    &inspected.binding.taint_set_digest,
                )
                .map_err(|e| StoreError::Reason(e.reason_code))?;
                let mut verify = |challenge| {
                    self.verify_hardware(
                        tx,
                        proof,
                        Role::Approver,
                        &person,
                        &[&task.initiator_subject, &attempt.subject],
                        challenge,
                    )
                };
                let (p, version) = match verify(v4) {
                    Ok(p) => (p, 4),
                    Err(StoreError::Reason(ReasonCode::AuthorityDenied))
                        if report.warnings.is_empty() =>
                    {
                        match verify(v3) {
                            Ok(p) => (p, 3),
                            Err(StoreError::Reason(ReasonCode::AuthorityDenied))
                                if inspected.classes.is_empty() =>
                            {
                                let v2 = crate::approval_hardware_challenge(
                                    &attempt.approval_binding_digest,
                                    approval_id,
                                    nonce_echo,
                                    expiry,
                                    &ledger,
                                    &epoch,
                                )
                                .map_err(|e| StoreError::Reason(e.reason_code))?;
                                (verify(v2)?, 2)
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                };
                tx.set_challenge_version(approval_id, version)?;
                tx.bind_hardware_authority(&approval.binding_digest, &p)?;
                stored = Some(p);
            }
            if report.warnings.is_empty() && tx.org_governed(&attempt.org_id)? {
                tx.count_org_approval(&attempt, &person, now)?;
                if let Some(p) = stored {
                    tx.bind_vote(&attempt, &person, &p)?;
                }
            }
            write_decision(
                tx,
                &approval,
                &next_attempt,
                attempt_version,
                &next_task,
                task.state_version,
                &actor,
                now,
            )?;
            tx.idempotency_record(&scope, request_idempotency_key, &digest, &response)
        })?;
        Ok(approval)
    }

    /// Denies a pending request. The attempt moves to `Denied`, and the task moves to `Running`
    /// with no open action. A denial grants no authority, so an attempt past its expiry, a
    /// binding that has changed, or a policy that no longer classifies the action can still be
    /// denied. The binding fields come from the records that the attempt names. The role, the
    /// scope, the nonce, and the state are checked.
    pub async fn deny_approval(
        &self,
        principal: &Principal,
        approval_id: &Id,
        nonce_echo: &str,
    ) -> Result<Approval, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Approver).await?;
        let (request, task, attempt, attempt_version) = self.pending(approval_id)?;
        self.authorize(principal, Role::Approver, &request.org_id)
            .await?;
        self.check_scope(principal.uid, &attempt)?;
        if nonce_echo != request.nonce {
            return Err(from_reason(ReasonCode::ApprovalDigestMismatch));
        }
        if attempt.state != ActionState::ApprovalPending {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action is not waiting for approval",
            ));
        }
        let core = self.rebuild_stored_core(&task, &attempt)?;
        let now = self.time()?.instant;
        let approval = self.decided_approval(
            &request,
            principal.uid,
            self.person_of(principal, &request).await?,
            core,
            ApprovalState::Denied,
            now,
        )?;

        let mut next_attempt = attempt.clone();
        next_attempt.state =
            action_transition(attempt.state, &ActionEvent::Deny).map_err(from_reason)?;
        next_attempt.approval_ref = Some(approval_reference(&approval));
        let mut next_task = task.clone();
        next_task.state =
            task_transition(task.state, &TaskEvent::ApprovalStored).map_err(from_reason)?;
        next_task.state_version = task.state_version + 1;
        next_task.active_action_id = None;
        next_task.updated_at = now;
        let actor = principal_actor(principal);
        self.immediate(|tx| {
            write_decision(
                tx,
                &approval,
                &next_attempt,
                attempt_version,
                &next_task,
                task.state_version,
                &actor,
                now,
            )
        })?;
        Ok(approval)
    }

    /// Reads a pending request, its task, and its open attempt with the attempt's version.
    fn pending(
        &self,
        approval_id: &Id,
    ) -> Result<(ApprovalRequest, TaskRun, ActionIntent, u64), RuntimeError> {
        let (request, attempt, version) = self.read(|tx| request_and_attempt(tx, approval_id))?;
        let task = self.load_task(&request.task_id)?;
        Ok((request, task, attempt, version))
    }

    /// Refuses an attempt whose expiry has passed at `now`.
    fn check_open(&self, attempt: &ActionIntent, now: Instant) -> Result<(), RuntimeError> {
        if now >= attempt.expires_at {
            Err(from_reason(ReasonCode::ApprovalExpired))
        } else {
            Ok(())
        }
    }

    /// Refuses unless the approver's scope covers the method and the target of the attempt.
    pub(crate) fn check_scope(&self, uid: u32, attempt: &ActionIntent) -> Result<(), RuntimeError> {
        let covered = self
            .inner
            .config
            .approval_scopes
            .get(&uid)
            .is_some_and(|scope| {
                scope.methods.contains(&attempt.method)
                    && scope.targets.contains(&attempt.normalized_target)
            });
        if covered {
            Ok(())
        } else {
            Err(from_reason(ReasonCode::AuthRoleDenied))
        }
    }

    /// Returns the person subject of the approver. The role check runs again on each call.
    async fn person_of(
        &self,
        principal: &Principal,
        request: &ApprovalRequest,
    ) -> Result<String, RuntimeError> {
        self.authorize(principal, Role::Approver, &request.org_id)
            .await
    }

    /// Builds an approval record with the required member, which the approver's decision names.
    fn decided_approval(
        &self,
        request: &ApprovalRequest,
        uid: u32,
        approver_subject: String,
        core: ApprovalBindingCore,
        state: ApprovalState,
        now: Instant,
    ) -> Result<Approval, RuntimeError> {
        let member = RequiredApproval {
            id: request.approval_id.clone(),
            nonce: request.nonce.clone(),
            approver_subject,
            identity_source: "local".to_owned(),
            assertion_ref: assertion_ref(&request.approval_id, &request.nonce, uid, now)?,
            approved_at: now,
            expires_at: now.plus_seconds(self.inner.config.max_approval_lifetime_seconds),
        };
        let binding = ApprovalBindingV1::new(core, ApprovalMember::Required(member));
        let binding_digest = binding.digest().map_err(from_reason)?;
        Ok(Approval {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            approval_id: request.approval_id.clone(),
            nonce: request.nonce.clone(),
            binding,
            binding_digest,
            digest_suite: "sha-256".to_owned(),
            state,
            consumed_by_claim: None,
        })
    }
}

/// Returns the reference that an attempt keeps to its approval.
fn approval_reference(approval: &Approval) -> ApprovalRecordRef {
    ApprovalRecordRef {
        id: approval.approval_id.clone(),
        version: 0,
        digest: approval.binding_digest.clone(),
    }
}

/// Writes one decision: the approval, the attempt, and the task, each with its evidence.
#[allow(clippy::too_many_arguments)]
fn write_decision(
    tx: &mut Tx<'_>,
    approval: &Approval,
    attempt: &ActionIntent,
    attempt_version: u64,
    task: &TaskRun,
    task_version: u64,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    tx.insert_approval(approval)?;
    chain(
        tx,
        "approval.stored",
        ObjectRef::new(
            ObjectKind::Approvals,
            vec![KeyPart::Text(approval.approval_id.as_str().to_owned())],
        )?,
        actor,
        None,
        now,
        None,
    )?;
    tx.update_action(attempt, attempt_version)?;
    chain(
        tx,
        "action.updated",
        attempt_object(&attempt.action_id, &attempt.attempt_id)?,
        actor,
        None,
        now,
        None,
    )?;
    tx.update_task(task, task_version)?;
    chain(
        tx,
        "task.updated",
        task_object(&task.task_id)?,
        actor,
        None,
        now,
        None,
    )
}
