//! Authority: the evaluation of a proposed action against the grants and the policy of its task,
//! and the rebuild of the approval binding from the stored records.

use crate::error::{error, from_reason};
use crate::runtime::Runtime;
use crate::tasks::CHANGE_REVIEW;
use serde_json::{json, Value};
use task_runtime_adapters::traits::ResolvedAction;
use task_runtime_core::budget::{ReservationRequest, Settlement};
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::approval::{
    ApprovalAction, ApprovalActor, ApprovalAdapter, ApprovalBindingCore, ApprovalBindingV1,
    ApprovalBudget, ApprovalContext, ApprovalExecutionProfile, ApprovalMember, ApprovalRecordRef,
    ApprovalScope, NotRequiredApproval,
};
use task_runtime_core::records::context_ref::approval_context;
use task_runtime_core::records::grant::{AuthorityGrant, BudgetValue, BudgetValues, GrantCheck};
use task_runtime_core::records::policy::{ApprovalClass, BudgetMode, PolicyRecord, PolicyRule};
use task_runtime_core::records::task_run::{TaskRun, VersionedDigestRef};
use task_runtime_core::records::{context_ref::TaskContextRef, BoundedValue};
use task_runtime_store::{StoreError, Tx};

/// The members that a proposal may not name. Each one is part of the authority the runtime
/// reads from its own records.
const SECURITY_FIELDS: [&str; 7] = [
    "subject",
    "audience",
    "grant",
    "policy",
    "task_id",
    "org_id",
    "run_epoch",
];

/// The unit that every action reserves, one unit per action.
pub(crate) const ACTION_UNIT: &str = "operations";

/// The result of evaluating one proposed action against the authority of its task.
pub struct Evaluation {
    pub(crate) inspection: crate::defense::Inspection,
    /// The action as its adapter resolved it.
    pub resolved: ResolvedAction,
    /// The grant that covers the action.
    pub grant: AuthorityGrant,
    /// The policy that classifies the action.
    pub policy: PolicyRecord,
    /// The rule that matched the action.
    pub rule: PolicyRule,
    /// The reference of the matched rule, `<policy_id>@<version>#<rule_id>`.
    pub policy_rule_ref: String,
    /// The binding fields that precede an approval decision.
    pub core: ApprovalBindingCore,
    /// The complete binding when the rule needs no approval.
    pub not_required: Option<ApprovalBindingV1>,
    /// The budget that the action reserves.
    pub budget: ReservationRequest,
}

/// The binding fields rebuilt from the records, with the not-required evidence when the rule
/// needs no approval.
pub(crate) struct Rebuilt {
    pub(crate) core: ApprovalBindingCore,
    pub(crate) not_required: Option<NotRequiredApproval>,
    /// The rule that matches the attempt under the current policy.
    pub(crate) rule: PolicyRule,
}

/// Returns the budget values of a grant, each unit at zero, in the grant's order.
pub(crate) fn zero_units(grant: &AuthorityGrant) -> Result<Vec<BudgetValue>, RuntimeError> {
    zero_units_of(&grant.budget_limits)
}

/// Returns the units of budget values, each at zero, in their order.
pub(crate) fn zero_units_of(values: &BudgetValues) -> Result<Vec<BudgetValue>, RuntimeError> {
    Ok(entries_of(values)?
        .into_iter()
        .map(|entry| BudgetValue {
            unit: entry.unit,
            amount: 0,
        })
        .collect())
}

/// Returns the settlement that names every reserved unit at zero. A reservation that names no unit
/// holds nothing, and a known settlement must name a unit, so its settlement is unknown.
pub(crate) fn zero_settlement(reserved: &BudgetValues) -> Result<Settlement, RuntimeError> {
    let units = zero_units_of(reserved)?;
    if units.is_empty() {
        return Ok(Settlement::Unknown);
    }
    Ok(Settlement::Known(
        BudgetValues::new(units).map_err(from_reason)?,
    ))
}

/// Returns the entries of budget values, in their order.
pub(crate) fn entries_of(values: &BudgetValues) -> Result<Vec<BudgetValue>, RuntimeError> {
    let value = serde_json::to_value(values).map_err(|_| {
        error(
            ReasonCode::InputAmbiguous,
            "the budget values do not serialize",
        )
    })?;
    serde_json::from_value(value)
        .map_err(|_| error(ReasonCode::InputAmbiguous, "the budget values do not parse"))
}

/// Reserve the operation count and the exact additional unit of each edge adapter.
/// An edge grant must bound both units under a hard cap.
pub(crate) fn reservation_request(
    grant: &AuthorityGrant,
    rule: &PolicyRule,
    units: u64,
    adapter: &str,
    params: &Value,
) -> Result<ReservationRequest, RuntimeError> {
    if grant.bounded_tree()
        && (rule.budget_mode != BudgetMode::HardCap
            || grant.delegated_approval().map_err(from_reason)?
                > task_runtime_core::records::grant::DelegatedApproval::OperatorConfirm)
    {
        return Err(from_reason(ReasonCode::UsageBoundUnenforceable));
    }
    let mut values = zero_units(grant)?;
    use task_runtime_core::motion::*;
    let extra = match adapter {
        EDGE_MOTION_ADAPTER => Some((
            "motion_setpoints",
            params["max_setpoints"]
                .as_u64()
                .ok_or_else(|| from_reason(ReasonCode::InputAmbiguous))?,
        )),
        EDGE_OBSERVE_ADAPTER => Some(("observation_records", 1)),
        _ => None,
    };
    if let Some((unit, amount)) = extra {
        if rule.budget_mode != BudgetMode::HardCap || !values.iter().any(|v| v.unit == ACTION_UNIT)
        {
            return Err(from_reason(ReasonCode::UsageBoundUnenforceable));
        }
        values
            .iter_mut()
            .find(|v| v.unit == unit)
            .ok_or_else(|| from_reason(ReasonCode::UsageBoundUnenforceable))?
            .amount = amount;
    }
    let enforceable_bound = values.iter().any(|entry| entry.unit == ACTION_UNIT);
    for entry in &mut values {
        if entry.unit == ACTION_UNIT {
            entry.amount = units;
        }
    }
    Ok(ReservationRequest {
        mode: rule.budget_mode,
        values: BudgetValues::new(values).map_err(from_reason)?,
        enforceable_bound,
        estimate_opted_in: rule.budget_mode == BudgetMode::Estimate,
    })
}

impl Runtime {
    /// Evaluates a proposed action against the authority of its task.
    ///
    /// The proposal is an object with no authority member. The adapter must be registered and
    /// listed in the workflow. The first covering grant decides the action, and a refusal gives
    /// the code of the first grant that does not cover it. The policy rule must match the action,
    /// or the grant is missing. This call writes nothing.
    pub async fn evaluate(
        &self,
        task: &TaskRun,
        raw: &Value,
        adapter_id: &str,
        action_id: &Id,
        operation_id: &Id,
    ) -> Result<Evaluation, RuntimeError> {
        self.evaluate_bound(task, raw, adapter_id, action_id, operation_id, None)
            .await
    }
    pub(crate) async fn evaluate_bound(
        &self,
        task: &TaskRun,
        raw: &Value,
        adapter_id: &str,
        action_id: &Id,
        operation_id: &Id,
        channel: Option<&crate::delegation::GrantChannel>,
    ) -> Result<Evaluation, RuntimeError> {
        if (task.workflow_id == task_runtime_core::mcp::WORKFLOW)
            != (adapter_id == task_runtime_core::mcp::ADAPTER)
            || adapter_id == task_runtime_core::mcp::ADAPTER && channel.is_none()
        {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let members = raw
            .as_object()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the proposal is not an object"))?;
        if SECURITY_FIELDS
            .iter()
            .any(|name| members.contains_key(*name))
        {
            return Err(from_reason(ReasonCode::UnknownSecurityField));
        }
        let contract = self.contract(&task.workflow_id, task.workflow_version)?;
        let adapter = self
            .inner
            .adapters
            .actions
            .get(adapter_id)
            .filter(|adapter| adapter.id() == adapter_id)
            .ok_or_else(|| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the action adapter is not present",
                )
            })?;
        let listed = contract.action_classes.iter().any(|class| {
            class.adapter_id == adapter_id && class.version.to_string() == adapter.version()
        });
        if !listed {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action adapter is not listed by the workflow",
            ));
        }
        let resolved = adapter.resolve(raw).map_err(from_reason)?;
        self.check_bound_to_input(task, &Value::Object(resolved.parameters.clone()))?;

        let policy = self
            .inner
            .adapters
            .policy
            .current(&task.org_id)
            .await
            .map_err(from_reason)?;
        let classification = policy
            .classify(adapter_id, &resolved.method, &resolved.normalized_target)
            .ok_or_else(|| from_reason(ReasonCode::GrantMissing))?;
        let mut rule = classification.rule().clone();
        let inspection = self.read(|tx| {
            crate::defense::Inspection::load(tx, &task.task_id, &task.org_id, adapter_id)
        })?;
        if inspection.step_up && !self.read_only_mcp(adapter_id, raw) {
            rule.approval = ApprovalClass::Required;
        }
        let policy_rule_ref = classification.policy_rule_ref().to_owned();
        let revocation_version = self
            .inner
            .adapters
            .revocation
            .version(&task.org_id)
            .await
            .map_err(from_reason)?;
        let now = self.time()?.instant;
        let grant = self
            .select_grant(
                channel,
                task,
                adapter_id,
                &resolved,
                &policy,
                revocation_version,
                now,
            )
            .await?;
        self.check_context_classes(task, &grant)?;
        let budget = reservation_request(
            &grant,
            &rule,
            self.operation_units(adapter_id, raw)?,
            adapter_id,
            raw,
        )?;
        let execution_profile =
            Self::execution_profile(task, None).map_err(crate::error::from_store)?;
        let context = self.read(|tx| Self::context_of(tx, task))?;
        let core = ApprovalBindingCore::new(
            ApprovalScope {
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                run_epoch: task.run_epoch,
                action_id: action_id.clone(),
                operation_id: operation_id.clone(),
            },
            execution_profile,
            ApprovalActor {
                effective_subject: grant.subject.clone(),
                audience: adapter_id.to_owned(),
            },
            context,
            ApprovalAdapter {
                id: adapter_id.to_owned(),
                version: adapter.version().to_owned(),
            },
            approval_action(&resolved)?,
            grant_ref(&grant),
            policy_ref(&policy),
            ApprovalBudget::from_authority(&classification, &grant),
        );
        let not_required = match rule.approval {
            ApprovalClass::NotRequired => {
                let evidence = NotRequiredApproval::from_classification(&classification)
                    .map_err(from_reason)?;
                Some(ApprovalBindingV1::new(
                    core.clone(),
                    ApprovalMember::NotRequired(evidence),
                ))
            }
            ApprovalClass::Required => None,
        };
        Ok(Evaluation {
            inspection,
            resolved,
            grant,
            policy,
            rule,
            policy_rule_ref,
            core,
            not_required,
            budget,
        })
    }

    /// Rebuilds the approval binding of an attempt from the current records.
    ///
    /// The grant version, the policy, the profile acceptance, and the context are read again.
    /// The action fields come from the stored attempt, and the adapter is not called. A rule that
    /// needs approval uses the member of the stored approval, and no approval yet is
    /// `APPROVAL_REQUIRED`.
    pub async fn rebuild_binding(
        &self,
        task_id: &Id,
        action_id: &Id,
    ) -> Result<ApprovalBindingV1, RuntimeError> {
        let task = self.load_task(task_id)?;
        let (attempt, _) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        if attempt.task_id != task.task_id {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action belongs to another task",
            ));
        }
        self.check_bound_to_input(&task, attempt.canonical_parameters.as_value())?;
        let rebuilt = self.rebuild_core(&task, &attempt).await?;
        let member = match rebuilt.not_required {
            Some(evidence) => ApprovalMember::NotRequired(evidence),
            None => self.stored_approval_member(&attempt)?,
        };
        Ok(ApprovalBindingV1::new(rebuilt.core, member))
    }

    /// Check the pinned service catalog or the exact change-review inputs.
    pub(crate) fn check_bound_to_input(
        &self,
        task: &TaskRun,
        parameters: &Value,
    ) -> Result<(), RuntimeError> {
        if task.workflow_id == task_runtime_core::mcp::WORKFLOW {
            let input = self.mcp_input(task)?;
            if !input
                .allowed_services
                .iter()
                .any(|s| parameters["service"] == *s)
            {
                return Err(from_reason(ReasonCode::GrantMissing));
            }
            return Ok(());
        }
        use task_runtime_core::motion::*;
        match task.workflow_id.as_str() {
            EDGE_OBSERVE_WORKFLOW => {
                let input: EdgeObserveInputV1 = self.edge_input(task)?;
                let a: EdgeObserveActionV1 = crate::motion::decode(parameters)?;
                a.validate().map_err(from_reason)?;
                return if a.node_id == input.node_id && input.sensor_channels.contains(&a.channel) {
                    Ok(())
                } else {
                    Err(from_reason(ReasonCode::TargetDenied))
                };
            }
            EDGE_MOTION_WORKFLOW => {
                let input: EdgeMotionEnvelopeInputV1 = self.edge_input(task)?;
                return validate_motion_action(
                    &crate::motion::decode(parameters)?,
                    &input,
                    self.sim_config(&input.robot_id)?,
                    task.external_refs
                        .iter()
                        .any(|r| r.coordinator_id.is_some() || r.kind == "coordination"),
                )
                .map_err(from_reason);
            }
            CHANGE_REVIEW => {}
            _ => return Err(from_reason(ReasonCode::SchemaUnsupported)),
        }
        let input = self.stored_input(task)?;
        let merge_method = serde_json::to_value(input.merge_method).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "the merge method does not serialize",
            )
        })?;
        let bound = json!({
            "repository": input.repository,
            "change_number": input.change_number,
            "head_revision": input.head_revision,
            "merge_method": merge_method,
        });
        let bound_members = [
            "repository",
            "change_number",
            "head_revision",
            "merge_method",
        ];
        if bound_members
            .iter()
            .all(|name| parameters.get(*name) == bound.get(*name))
        {
            Ok(())
        } else {
            Err(error(
                ReasonCode::InputAmbiguous,
                "the proposed action does not match the task input",
            ))
        }
    }

    /// Rebuilds the binding fields of an attempt from the current records.
    pub(crate) async fn rebuild_core(
        &self,
        task: &TaskRun,
        attempt: &ActionIntent,
    ) -> Result<Rebuilt, RuntimeError> {
        let policy = self
            .inner
            .adapters
            .policy
            .current(&task.org_id)
            .await
            .map_err(from_reason)?;
        let classification = policy
            .classify(
                &attempt.adapter_id,
                &attempt.method,
                &attempt.normalized_target,
            )
            .ok_or_else(|| from_reason(ReasonCode::PolicyChanged))?;
        let grant = self
            .read(|tx| tx.current_grant(&attempt.grant_ref.id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the grant is not stored"))?;
        let mut rule = classification.rule().clone();
        if attempt.approval_ref.is_some()
            || attempt.state
                == task_runtime_core::records::action_intent::ActionState::ApprovalPending
        {
            rule.approval = ApprovalClass::Required;
        }
        let not_required = match rule.approval {
            ApprovalClass::NotRequired => Some(
                NotRequiredApproval::from_classification(&classification).map_err(from_reason)?,
            ),
            ApprovalClass::Required => None,
        };
        let core = self.read(|tx| {
            Self::binding_core(
                tx,
                Self::execution_profile(task, Some(tx))?,
                task,
                attempt,
                grant_ref(&grant),
                policy_ref(&policy),
                ApprovalBudget::from_authority(&classification, &grant),
            )
        })?;
        Ok(Rebuilt {
            core,
            not_required,
            rule,
        })
    }

    /// Builds the binding fields of an attempt from its stored members, the grant, the policy, and
    /// the budget given, and the profile and the context as they are now.
    fn binding_core(
        tx: &Tx<'_>,
        profile: ApprovalExecutionProfile,
        task: &TaskRun,
        attempt: &ActionIntent,
        grant: ApprovalRecordRef,
        policy: ApprovalRecordRef,
        budget: ApprovalBudget,
    ) -> Result<ApprovalBindingCore, StoreError> {
        Ok(ApprovalBindingCore::new(
            ApprovalScope {
                org_id: attempt.org_id.clone(),
                task_id: attempt.task_id.clone(),
                run_epoch: attempt.run_epoch,
                action_id: attempt.action_id.clone(),
                operation_id: attempt.operation_id.clone(),
            },
            profile,
            ApprovalActor {
                effective_subject: attempt.subject.clone(),
                audience: attempt.audience.clone(),
            },
            Self::context_of(tx, task)?,
            ApprovalAdapter {
                id: attempt.adapter_id.clone(),
                version: attempt.adapter_version.clone(),
            },
            ApprovalAction {
                schema_version: attempt.action_schema_version,
                method: attempt.method.clone(),
                normalized_target: attempt.normalized_target.clone(),
                parameters: attempt.canonical_parameters.clone(),
            },
            grant,
            policy,
            budget,
        ))
    }

    /// Rebuilds the binding fields of an attempt from the records that it names, not from the
    /// current policy: the grant version of its reference, its policy reference, and its budget
    /// mode. A denial grants no authority, so it needs no policy that still classifies the action.
    /// The grant must still match the digest of the reference.
    pub(crate) fn rebuild_stored_core(
        &self,
        task: &TaskRun,
        attempt: &ActionIntent,
    ) -> Result<ApprovalBindingCore, RuntimeError> {
        self.read(|tx| Self::inspection_core(tx, task, attempt))
    }

    pub(crate) fn inspection_core(
        tx: &Tx<'_>,
        task: &TaskRun,
        attempt: &ActionIntent,
    ) -> Result<ApprovalBindingCore, StoreError> {
        let grant = tx
            .get_grant(&attempt.grant_ref.id, attempt.grant_ref.version)?
            .ok_or(ReasonCode::InputAmbiguous)?;
        if grant.grant_digest != attempt.grant_ref.digest {
            return Err(ReasonCode::ApprovalDigestMismatch.into());
        }
        let budget = ApprovalBudget {
            mode: attempt.budget_mode,
            values: grant.budget_limits.clone(),
        };
        Self::binding_core(
            tx,
            Self::execution_profile(task, None)?,
            task,
            attempt,
            grant_ref(&grant),
            attempt.policy_ref.clone(),
            budget,
        )
    }

    /// Returns the required member of the stored approval of an attempt.
    pub(crate) fn stored_approval_member(
        &self,
        attempt: &ActionIntent,
    ) -> Result<ApprovalMember, RuntimeError> {
        let reference = attempt
            .approval_ref
            .as_ref()
            .ok_or_else(|| from_reason(ReasonCode::ApprovalRequired))?;
        let approval = self
            .read(|tx| tx.get_approval(&reference.id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the approval is not stored"))?;
        Ok(approval.binding.approval)
    }

    // A host-bound channel never falls through to the task's grant list.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn select_grant(
        &self,
        channel: Option<&crate::delegation::GrantChannel>,
        task: &TaskRun,
        adapter_id: &str,
        resolved: &ResolvedAction,
        policy: &PolicyRecord,
        revocation_version: u64,
        now: Instant,
    ) -> Result<AuthorityGrant, RuntimeError> {
        if let Some(c) = channel {
            let g = self.pinned(c)?;
            if !task.grant_ids.contains(g.root_id()) {
                return Err(from_reason(ReasonCode::GrantRevoked));
            }
            g.check_delegation_policy(policy).map_err(from_reason)?;
            let check = GrantCheck {
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                subject: c.subject.clone(),
                audience: adapter_id.into(),
                action: resolved.method.clone(),
                normalized_target: resolved.normalized_target.clone(),
                policy_id: policy.policy_id.clone(),
                policy_version: policy.policy_version,
                policy_digest: policy.policy_digest.clone(),
                revocation_version,
            };
            self.check_grant(&g, &check, now).await?;
            Ok(g)
        } else {
            self.covering_grant(task, adapter_id, resolved, policy, revocation_version, now)
                .await
        }
    }
    /// Returns the first grant of the task that covers the action. A revoked grant is skipped.
    /// With no covering grant, the first refusal that is not a missing grant is the error.
    pub(crate) async fn covering_grant(
        &self,
        task: &TaskRun,
        adapter_id: &str,
        resolved: &ResolvedAction,
        policy: &PolicyRecord,
        revocation_version: u64,
        now: Instant,
    ) -> Result<AuthorityGrant, RuntimeError> {
        let mut refusal: Option<ReasonCode> = None;
        for grant_id in &task.grant_ids {
            let Some(grant) = self.read(|tx| tx.current_grant(grant_id))? else {
                continue;
            };
            if grant.lineage.is_some() {
                continue;
            }
            let check = GrantCheck {
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                subject: self
                    .read(|tx| tx.root_channel_subject(&grant, &task.initiator_subject))?,
                audience: adapter_id.to_owned(),
                action: resolved.method.clone(),
                normalized_target: resolved.normalized_target.clone(),
                policy_id: policy.policy_id.clone(),
                policy_version: policy.policy_version,
                policy_digest: policy.policy_digest.clone(),
                revocation_version,
            };
            match self.check_grant(&grant, &check, now).await {
                Ok(()) => return Ok(grant),
                Err(refused) if refused.reason_code == ReasonCode::GrantMissing => {}
                Err(refused) => {
                    refusal.get_or_insert(refused.reason_code);
                }
            }
        }
        Err(from_reason(refusal.unwrap_or(ReasonCode::GrantMissing)))
    }

    /// Checks one grant against a request. A revoked grant is refused with `GRANT_REVOKED`.
    /// Otherwise the coverage of the grant decides.
    async fn check_grant(
        &self,
        grant: &AuthorityGrant,
        check: &GrantCheck,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        let _guard = self.handoff(&grant.task_id).lock_owned().await;
        self.sync_lineage(grant).await?;
        grant.covers(check, now).map_err(from_reason)
    }

    /// Runs the grant check of an attempt again, at an approval. The grant must still be listed on
    /// the task, and it must cover the attempt at `now` under the current policy. The attempt
    /// keeps the grant that evaluation chose, so the check names that grant.
    pub(crate) async fn check_attempt_grant(
        &self,
        task: &TaskRun,
        attempt: &ActionIntent,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        let grant = self
            .read(|tx| tx.current_grant(&attempt.grant_ref.id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the grant is not stored"))?;
        if !task.grant_ids.contains(grant.root_id())
            || grant.grant_digest != attempt.grant_ref.digest
            || grant.grant_version != attempt.grant_ref.version
        {
            return Err(from_reason(ReasonCode::GrantRevoked));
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
        let check = GrantCheck {
            org_id: task.org_id.clone(),
            task_id: task.task_id.clone(),
            subject: attempt.subject.clone(),
            audience: attempt.adapter_id.clone(),
            action: attempt.method.clone(),
            normalized_target: attempt.normalized_target.clone(),
            policy_id: policy.policy_id.clone(),
            policy_version: policy.policy_version,
            policy_digest: policy.policy_digest.clone(),
            revocation_version,
        };
        self.check_context_classes(task, &grant)?;
        self.check_grant(&grant, &check, now).await
    }

    /// Returns the execution profile reference of the task. The acceptance is the one the task
    /// was admitted under, or, when `current` is set, the acceptance that is current now.
    fn execution_profile(
        task: &TaskRun,
        current: Option<&Tx<'_>>,
    ) -> Result<ApprovalExecutionProfile, StoreError> {
        let profile = task
            .execution_profile_ref
            .as_ref()
            .ok_or(ReasonCode::InputAmbiguous)?;
        let acceptance_ref = if let Some(tx) = current {
            let acceptance = tx
                .current_acceptance(&profile.id, &profile.version)?
                .ok_or(ReasonCode::ProfileUntrusted)?;
            VersionedDigestRef::for_record(
                &acceptance.acceptance_id,
                acceptance.acceptance_version,
                &acceptance,
            )?
            .to_ref_string()
        } else {
            task.execution_profile_acceptance_ref
                .as_ref()
                .ok_or(ReasonCode::InputAmbiguous)?
                .to_ref_string()
        };
        Ok(ApprovalExecutionProfile {
            id: profile.id.clone(),
            version: profile.version.clone(),
            digest: profile.digest.clone(),
            execution_profile_acceptance_ref: acceptance_ref,
        })
    }

    pub(crate) fn check_context_classes(
        &self,
        task: &TaskRun,
        g: &AuthorityGrant,
    ) -> Result<(), RuntimeError> {
        if g.bounded_tree() {
            self.read(|tx| {
                for id in &task.context_refs {
                    let r = tx
                        .current_context_ref(id)?
                        .ok_or(ReasonCode::GrantMissing)?;
                    if !g.context_limits.contains(&r.redaction_class) {
                        return Err(ReasonCode::GrantMissing.into());
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    /// Returns the approval context of the task: the current version of each context reference.
    fn context_of(tx: &Tx<'_>, task: &TaskRun) -> Result<ApprovalContext, StoreError> {
        let refs: Vec<TaskContextRef> = task
            .context_refs
            .iter()
            .map(|id| {
                tx.current_context_ref(id)?
                    .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(approval_context(&refs)?)
    }
}

/// Returns the approval action fields of a resolved action.
fn approval_action(resolved: &ResolvedAction) -> Result<ApprovalAction, RuntimeError> {
    Ok(ApprovalAction {
        schema_version: resolved.action_schema_version,
        method: resolved.method.clone(),
        normalized_target: resolved.normalized_target.clone(),
        parameters: BoundedValue::new(Value::Object(resolved.parameters.clone()))
            .map_err(from_reason)?,
    })
}

/// Returns the reference of a grant as the binding names it.
fn grant_ref(grant: &AuthorityGrant) -> ApprovalRecordRef {
    ApprovalRecordRef {
        id: grant.grant_id.clone(),
        version: grant.grant_version,
        digest: grant.grant_digest.clone(),
    }
}

/// Returns the reference of a policy as the binding names it.
fn policy_ref(policy: &PolicyRecord) -> ApprovalRecordRef {
    ApprovalRecordRef {
        id: policy.policy_id.clone(),
        version: policy.policy_version,
        digest: policy.policy_digest.clone(),
    }
}
