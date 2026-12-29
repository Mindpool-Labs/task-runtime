//! Local organization administration and authenticated action votes.
use crate::{
    error::from_reason,
    runtime::{Principal, Runtime},
};
use serde_json::{json, Value};
use task_runtime_core::{
    error::RuntimeError,
    local_api::{OrgApply, OrgClear, OrgQuery, OrgVote},
    org_policy::OrgPolicyBundle,
    reason::ReasonCode as R,
    roles::Role,
};

impl Runtime {
    /// Applies a locally signed policy for an organization administered by this peer.
    pub async fn org_apply(
        &self,
        principal: &Principal,
        input: OrgApply,
    ) -> Result<Value, RuntimeError> {
        self.refuse_while_restoring()?;
        let peer = self.peer_entry(principal).await?;
        if !peer.roles.contains(&Role::RuntimeAdministrator) {
            return Err(from_reason(R::AuthRoleDenied));
        }
        let raw = input.bundle_json.as_bytes();
        let (p, _) = OrgPolicyBundle::parse(raw).map_err(from_reason)?;
        if !peer.org_ids.contains(&p.org_id) {
            return Err(from_reason(R::AuthRoleDenied));
        }
        let now = self.time()?.instant;
        self.immediate(|tx| tx.apply_org_policy(&p.org_id, raw, &input.signature, now))
    }
    /// Reads policy or budget within a peer's audit scope.
    pub async fn org_inspect(
        &self,
        principal: &Principal,
        q: OrgQuery,
        budget: bool,
    ) -> Result<Value, RuntimeError> {
        let peer = self.peer_entry(principal).await?;
        if !peer.roles.contains(&Role::RuntimeAdministrator)
            && !peer.roles.contains(&Role::AuditConsumer)
        {
            return Err(from_reason(R::AuthRoleDenied));
        }
        let org = match (&q.org_id, peer.org_ids.as_slice()) {
            (Some(id), ids) if ids.contains(id) => id,
            (None, [id]) => id,
            _ => return Err(from_reason(R::AuthRoleDenied)),
        };
        self.read(|tx| {
            if budget {
                tx.org_budget_snapshot(org, q.unit.as_deref(), q.period.as_deref())
            } else {
                tx.org_policy_show(org)
            }
        })
    }
    /// Clears an organization fence for the current restored database.
    pub async fn org_clear(
        &self,
        principal: &Principal,
        q: OrgClear,
    ) -> Result<Value, RuntimeError> {
        self.refuse_while_restoring()?;
        let peer = self.peer_entry(principal).await?;
        if !peer.roles.contains(&Role::RuntimeAdministrator) || !peer.org_ids.contains(&q.org_id) {
            return Err(from_reason(R::AuthRoleDenied));
        }
        let now = self.time()?.instant;
        self.immediate(|tx| {
            tx.clear_org_fence(&q.org_id, &q.database_epoch, q.policy_revision, now)
        })?;
        Ok(json!({"cleared":true}))
    }
    /// Adds an independent approval without consuming the normal approval request.
    pub async fn org_approve(
        &self,
        principal: &Principal,
        q: OrgVote,
    ) -> Result<Value, RuntimeError> {
        if self.strict().is_some() {
            return Err(from_reason(R::AuthorityDenied));
        }
        self.vote(principal, q, None).await
    }
    /// Record a hardware-authenticated vote for one exact attempt.
    pub async fn org_approve_with_hardware_key(
        &self,
        principal: &Principal,
        q: OrgVote,
        submission: &crate::HardwareKeySubmission,
    ) -> Result<Value, RuntimeError> {
        if self.strict().is_none() {
            return Err(from_reason(R::AuthorityDenied));
        }
        self.vote(principal, q, Some(submission)).await
    }
    async fn vote(
        &self,
        principal: &Principal,
        q: OrgVote,
        submission: Option<&crate::HardwareKeySubmission>,
    ) -> Result<Value, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Approver).await?;
        let a = self
            .read(|tx| tx.get_action(&q.action_id))?
            .filter(|a| a.attempt_id == q.attempt_id)
            .ok_or_else(|| from_reason(R::ApprovalDigestMismatch))?;
        let person = self.authorize(principal, Role::Approver, &a.org_id).await?;
        self.check_scope(principal.uid, &a)?;
        let now = self.time()?.instant;
        self.immediate(|tx| {
            let pending = (a.state
                == task_runtime_core::records::action_intent::ActionState::ApprovalPending)
                .then(|| crate::actions::approval_id_for(&a.attempt_id));
            crate::defense::Inspection::check(self, tx, &a, pending.as_ref())?;
            if submission.is_none()
                && !tx
                    .action_inspection_binding(&a.action_id, &a.attempt_id)?
                    .ok_or(R::StaleInspection)?
                    .warnings
                    .is_empty()
            {
                return Err(R::AuthorityDenied.into());
            }
            tx.approve_org_action(&a, &person, &q.binding_core_digest, now)?;
            if let Some(s) = submission {
                let (ledger, epoch) = self.signing_identity(tx)?;
                let c = crate::hardware::vote_challenge(
                    tx,
                    &a,
                    &q.binding_core_digest,
                    &ledger,
                    &epoch,
                )?;
                let task = tx.get_task(&a.task_id)?.ok_or(R::AuthorityDenied)?;
                let p = self.verify_hardware(
                    tx,
                    s,
                    Role::Approver,
                    &person,
                    &[&task.initiator_subject, &a.subject],
                    c,
                )?;
                tx.bind_vote(&a, &person, &p)?;
            }
            Ok(())
        })?;
        Ok(json!({"attempt_id":a.attempt_id,"approved":true}))
    }
}
