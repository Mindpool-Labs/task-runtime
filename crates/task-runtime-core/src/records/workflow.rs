//! The reference workflow contract defines typed input and result records.

use super::action_intent::ActionState;
use super::context_ref::{AuthorityRelevance, ContextKind, TaskContextRef};
use super::{
    adapter_identifier, bounded_string, bounded_strings, bounded_vec, positive_u64,
    required_option, schema_v1,
};
use crate::canonical;
use crate::digest::Digest;
use crate::ids::Id;
use crate::profile::TaskRequirements;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// One adapter action class declared by a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActionClass {
    /// The adapter identifier.
    #[serde(deserialize_with = "adapter_identifier")]
    pub adapter_id: String,
    /// The action class version.
    pub version: u64,
}

/// A versioned workflow contract.
///
/// The contract declares the requirements that admission compares with a profile; see
/// [`workflow_digest`] for the digest a task pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowContract {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The workflow identifier.
    #[serde(deserialize_with = "bounded_string")]
    pub workflow_id: String,
    /// The workflow version.
    pub workflow_version: u64,
    /// The workflow input schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub input_schema_version: SchemaVersion,
    /// The workflow result schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub result_schema_version: SchemaVersion,
    /// The permitted action classes.
    #[serde(deserialize_with = "bounded_vec")]
    pub action_classes: Vec<WorkflowActionClass>,
    /// The eligible task class.
    #[serde(deserialize_with = "bounded_string")]
    pub eligible_task_class: String,
    /// The task requirements; `task_class` equals `eligible_task_class`.
    #[serde(deserialize_with = "task_requirements")]
    pub task_requirements: TaskRequirements,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkflowContractWire {
    #[serde(deserialize_with = "schema_v1")]
    schema_version: SchemaVersion,
    #[serde(deserialize_with = "bounded_string")]
    workflow_id: String,
    workflow_version: u64,
    #[serde(deserialize_with = "schema_v1")]
    input_schema_version: SchemaVersion,
    #[serde(deserialize_with = "schema_v1")]
    result_schema_version: SchemaVersion,
    #[serde(deserialize_with = "bounded_vec")]
    action_classes: Vec<WorkflowActionClass>,
    #[serde(deserialize_with = "bounded_string")]
    eligible_task_class: String,
    #[serde(deserialize_with = "task_requirements")]
    task_requirements: TaskRequirements,
}

impl<'de> Deserialize<'de> for WorkflowContract {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WorkflowContractWire::deserialize(deserializer)?;
        if wire.task_requirements.task_class != wire.eligible_task_class {
            return Err(serde::de::Error::custom(
                "workflow requirements must name the eligible task class",
            ));
        }
        Ok(Self {
            schema_version: wire.schema_version,
            workflow_id: wire.workflow_id,
            workflow_version: wire.workflow_version,
            input_schema_version: wire.input_schema_version,
            result_schema_version: wire.result_schema_version,
            action_classes: wire.action_classes,
            eligible_task_class: wire.eligible_task_class,
            task_requirements: wire.task_requirements,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequirementsWire {
    #[serde(deserialize_with = "bounded_string")]
    task_class: String,
    #[serde(deserialize_with = "bounded_string")]
    consequence_class: String,
    #[serde(deserialize_with = "bounded_string")]
    data_class: String,
    #[serde(deserialize_with = "bounded_strings")]
    tools: Vec<String>,
    #[serde(deserialize_with = "bounded_strings")]
    action_classes: Vec<String>,
    needs_human_approval: bool,
    #[serde(deserialize_with = "bounded_runtime")]
    runtime: BTreeMap<String, String>,
}

fn task_requirements<'de, D>(deserializer: D) -> Result<TaskRequirements, D::Error>
where
    D: Deserializer<'de>,
{
    // A struct also decodes from an array, which bypasses `deny_unknown_fields`. The checked
    // decode refuses that form even when the outer decode does not.
    let value = Value::deserialize(deserializer)?;
    let wire: TaskRequirementsWire =
        crate::strict_json::from_value(value).map_err(serde::de::Error::custom)?;
    Ok(TaskRequirements {
        task_class: wire.task_class,
        consequence_class: wire.consequence_class,
        data_class: wire.data_class,
        tools: wire.tools,
        action_classes: wire.action_classes,
        needs_human_approval: wire.needs_human_approval,
        runtime: wire.runtime,
    })
}

fn bounded_runtime<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    let values = BTreeMap::<String, String>::deserialize(deserializer)?;
    if values.len() > 64
        || values.iter().any(|(key, value)| {
            key.is_empty() || key.len() > 256 || value.is_empty() || value.len() > 256
        })
    {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(values)
}

/// Computes the domain-separated digest that a task pins as its `workflow_digest`.
pub fn workflow_digest(contract: &WorkflowContract) -> Result<Digest, ReasonCode> {
    let mut value = serde_json::to_value(contract).map_err(|_| ReasonCode::InputAmbiguous)?;
    let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
    object.insert(
        "domain".to_owned(),
        Value::String("task-runtime.workflow-contract".to_owned()),
    );
    Ok(Digest::sha256(&canonical::bytes(&value)?))
}

/// A merge method declared by the typed target adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    /// Create a merge commit.
    Merge,
    /// Squash changes into one commit.
    Squash,
    /// Rebase changes before the merge.
    Rebase,
}

/// Version-one input for the change review workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReviewInputV1 {
    /// The input schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The normalized opaque repository reference.
    #[serde(deserialize_with = "bounded_string")]
    pub repository: String,
    /// The positive target change number.
    #[serde(deserialize_with = "positive_u64")]
    pub change_number: u64,
    /// The base revision reported by the target.
    #[serde(deserialize_with = "bounded_string")]
    pub base_revision: String,
    /// The head revision reported by the target.
    #[serde(deserialize_with = "bounded_string")]
    pub head_revision: String,
    /// The input context containing the unified diff.
    pub diff_ref: TaskContextRef,
    /// The input context containing review policy text.
    pub policy_ref: TaskContextRef,
    /// The declared merge method.
    pub merge_method: MergeMethod,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeReviewInputWire {
    #[serde(deserialize_with = "schema_v1")]
    schema_version: SchemaVersion,
    #[serde(deserialize_with = "bounded_string")]
    repository: String,
    #[serde(deserialize_with = "positive_u64")]
    change_number: u64,
    #[serde(deserialize_with = "bounded_string")]
    base_revision: String,
    #[serde(deserialize_with = "bounded_string")]
    head_revision: String,
    diff_ref: TaskContextRef,
    policy_ref: TaskContextRef,
    merge_method: MergeMethod,
}

impl<'de> Deserialize<'de> for ChangeReviewInputV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChangeReviewInputWire::deserialize(deserializer)?;
        for context in [&wire.diff_ref, &wire.policy_ref] {
            if context.kind != ContextKind::Input
                || context.authority_relevance != AuthorityRelevance::InvalidatesApproval
            {
                return Err(serde::de::Error::custom(
                    "workflow input references must invalidate approval",
                ));
            }
        }
        Ok(Self {
            schema_version: wire.schema_version,
            repository: wire.repository,
            change_number: wire.change_number,
            base_revision: wire.base_revision,
            head_revision: wire.head_revision,
            diff_ref: wire.diff_ref,
            policy_ref: wire.policy_ref,
            merge_method: wire.merge_method,
        })
    }
}

/// A short result reason and the diff hunks it cites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReviewReason {
    /// The bounded reason statement.
    #[serde(deserialize_with = "bounded_string")]
    pub statement: String,
    /// The cited hunk indexes.
    #[serde(deserialize_with = "bounded_vec")]
    pub hunk_indexes: Vec<u64>,
}

/// The workflow verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReviewVerdict {
    /// Accept the proposed change.
    Accept,
    /// Request changes without a merge action.
    RequestChanges,
}

/// Exact parameters for a proposed merge action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedMergeAction {
    /// The normalized opaque repository reference.
    #[serde(deserialize_with = "bounded_string")]
    pub repository: String,
    /// The target change number.
    #[serde(deserialize_with = "positive_u64")]
    pub change_number: u64,
    /// The expected target head revision.
    #[serde(deserialize_with = "bounded_string")]
    pub head_revision: String,
    /// The declared merge method.
    pub merge_method: MergeMethod,
}

/// The terminal logical action result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReviewActionOutcome {
    /// The terminal action state.
    pub state: ActionState,
    /// The terminal receipt identifier.
    pub receipt_ref: Id,
    /// The reconciliation state when required.
    pub reconciliation_state: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeReviewActionOutcomeWire {
    state: ActionState,
    receipt_ref: Id,
    #[serde(default, deserialize_with = "super::optional_bounded_string")]
    reconciliation_state: Option<String>,
}

impl<'de> Deserialize<'de> for ChangeReviewActionOutcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChangeReviewActionOutcomeWire::deserialize(deserializer)?;
        if !matches!(
            wire.state,
            ActionState::Succeeded
                | ActionState::Failed
                | ActionState::KnownNoEffect
                | ActionState::Denied
                | ActionState::Cancelled
                | ActionState::ReconcileNeeded
        ) {
            return Err(serde::de::Error::custom(
                "workflow result requires a named terminal action state",
            ));
        }
        if (wire.state == ActionState::ReconcileNeeded) != wire.reconciliation_state.is_some() {
            return Err(serde::de::Error::custom(
                "reconciliation state must match the action state",
            ));
        }
        Ok(Self {
            state: wire.state,
            receipt_ref: wire.receipt_ref,
            reconciliation_state: wire.reconciliation_state,
        })
    }
}

/// Version-one result for the change review workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReviewResultV1 {
    /// The result schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The workflow verdict.
    pub verdict: ChangeReviewVerdict,
    /// Bounded reasons for the verdict.
    #[serde(deserialize_with = "bounded_vec")]
    pub reasons: Vec<ChangeReviewReason>,
    /// Ordered cited hunk indexes.
    #[serde(deserialize_with = "bounded_vec")]
    pub cited_hunks: Vec<u64>,
    /// The merge action proposed for an accepted change.
    pub proposed_action: Option<ProposedMergeAction>,
    /// The terminal action result when an action was proposed.
    pub action_outcome: Option<ChangeReviewActionOutcome>,
    /// Settled inference usage units.
    pub inference_units_used: u64,
    /// Settled host-time usage units.
    pub host_time_units_used: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeReviewResultWire {
    #[serde(deserialize_with = "schema_v1")]
    schema_version: SchemaVersion,
    verdict: ChangeReviewVerdict,
    #[serde(deserialize_with = "bounded_vec")]
    reasons: Vec<ChangeReviewReason>,
    #[serde(deserialize_with = "bounded_vec")]
    cited_hunks: Vec<u64>,
    #[serde(deserialize_with = "required_option")]
    proposed_action: Option<ProposedMergeAction>,
    #[serde(deserialize_with = "required_option")]
    action_outcome: Option<ChangeReviewActionOutcome>,
    inference_units_used: u64,
    host_time_units_used: u64,
}

impl<'de> Deserialize<'de> for ChangeReviewResultV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChangeReviewResultWire::deserialize(deserializer)?;
        let action_required = wire.verdict == ChangeReviewVerdict::Accept;
        if action_required != wire.proposed_action.is_some()
            || wire.proposed_action.is_some() != wire.action_outcome.is_some()
        {
            return Err(serde::de::Error::custom(
                "workflow verdict, proposed action, and outcome do not agree",
            ));
        }
        Ok(Self {
            schema_version: wire.schema_version,
            verdict: wire.verdict,
            reasons: wire.reasons,
            cited_hunks: wire.cited_hunks,
            proposed_action: wire.proposed_action,
            action_outcome: wire.action_outcome,
            inference_units_used: wire.inference_units_used,
            host_time_units_used: wire.host_time_units_used,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::records::approval::ApprovalAdapter;
    use crate::records::policy::PolicyRule;
    use crate::strict_json::{from_slice, StrictMode};

    const CONTRACT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/workflows/change-review-1.json"
    ));
    const INPUT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/workflows/change-review-input.json"
    ));

    #[test]
    fn workflow_fixtures_parse_strictly() {
        from_slice::<WorkflowContract>(CONTRACT, StrictMode::NoFloats).unwrap();
        from_slice::<ChangeReviewInputV1>(INPUT, StrictMode::NoFloats).unwrap();
    }

    fn contract_value() -> serde_json::Value {
        serde_json::from_slice(CONTRACT).unwrap()
    }

    fn decode(value: &serde_json::Value) -> Result<WorkflowContract, ReasonCode> {
        from_slice(&serde_json::to_vec(value).unwrap(), StrictMode::NoFloats)
    }

    #[test]
    fn requirements_task_class_must_equal_the_eligible_task_class() {
        let mut value = contract_value();
        value["task_requirements"]["task_class"] = serde_json::json!("incident-triage");
        assert_eq!(decode(&value), Err(ReasonCode::InputAmbiguous));

        let mut value = contract_value();
        value["eligible_task_class"] = serde_json::json!("incident-triage");
        assert_eq!(decode(&value), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn task_requirements_decode_strictly() {
        let mut unknown = contract_value();
        unknown["task_requirements"]["priority"] = serde_json::json!("high");
        assert_eq!(decode(&unknown), Err(ReasonCode::UnknownSecurityField));

        // The member values in the wire struct's declaration order, so the array decodes
        // positionally and only the object check refuses it.
        let mut array = contract_value();
        let object = array["task_requirements"].as_object().unwrap().clone();
        let members: Vec<_> = [
            "task_class",
            "consequence_class",
            "data_class",
            "tools",
            "action_classes",
            "needs_human_approval",
            "runtime",
        ]
        .iter()
        .map(|member| object[*member].clone())
        .collect();
        // Each member lands in its own field, so a reorder of two same-type fields fails here.
        let wire =
            TaskRequirementsWire::deserialize(serde_json::Value::Array(members.clone())).unwrap();
        assert_eq!(serde_json::json!(wire.task_class), object["task_class"]);
        assert_eq!(
            serde_json::json!(wire.consequence_class),
            object["consequence_class"]
        );
        assert_eq!(serde_json::json!(wire.data_class), object["data_class"]);
        assert_eq!(serde_json::json!(wire.tools), object["tools"]);
        assert_eq!(
            serde_json::json!(wire.action_classes),
            object["action_classes"]
        );
        assert_eq!(
            serde_json::json!(wire.needs_human_approval),
            object["needs_human_approval"]
        );
        assert_eq!(serde_json::json!(wire.runtime), object["runtime"]);
        array["task_requirements"] = serde_json::Value::Array(members);
        assert_eq!(decode(&array), Err(ReasonCode::InputAmbiguous));

        for member in [
            "task_class",
            "consequence_class",
            "data_class",
            "tools",
            "action_classes",
            "needs_human_approval",
            "runtime",
        ] {
            let mut missing = contract_value();
            missing["task_requirements"]
                .as_object_mut()
                .unwrap()
                .remove(member);
            assert_eq!(
                decode(&missing),
                Err(ReasonCode::InputAmbiguous),
                "missing {member}"
            );
        }

        let mut absent = contract_value();
        absent.as_object_mut().unwrap().remove("task_requirements");
        assert_eq!(decode(&absent), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn task_requirements_strings_lists_and_runtime_are_bounded() {
        let long = "a".repeat(257);
        let edits: [(&str, serde_json::Value); 9] = [
            ("consequence_class", serde_json::json!("")),
            ("data_class", serde_json::json!(long)),
            ("tools", serde_json::json!([""])),
            ("action_classes", serde_json::json!(vec!["x"; 65])),
            ("runtime", serde_json::json!({"model": ""})),
            ("runtime", serde_json::json!({"": "none"})),
            ("runtime", serde_json::json!({"model": long})),
            (
                "runtime",
                serde_json::Value::Object(
                    [(long.clone(), serde_json::json!("none"))]
                        .into_iter()
                        .collect(),
                ),
            ),
            (
                "runtime",
                serde_json::Value::Object(
                    (0..65)
                        .map(|index| (format!("key-{index}"), serde_json::json!("value")))
                        .collect(),
                ),
            ),
        ];
        for (member, invalid) in edits {
            let mut value = contract_value();
            value["task_requirements"][member] = invalid;
            assert_eq!(decode(&value), Err(ReasonCode::InputAmbiguous), "{member}");
        }
    }

    #[test]
    fn shipped_profiles_admit_the_workflow_requirements() {
        let now = crate::instant::Instant::parse("2026-09-17T12:00:00.000+00:00").unwrap();
        let contract = from_slice::<WorkflowContract>(CONTRACT, StrictMode::NoFloats).unwrap();
        for profile in [
            include_bytes!("../../../../fixtures/profiles/conformance-process-1.json").as_slice(),
            include_bytes!("../../../../fixtures/profiles/linux-kvm-reference-1.json").as_slice(),
            include_bytes!("../../../../fixtures/profiles/publisher-signed-1.json").as_slice(),
        ] {
            let profile = crate::profile::parse_profile(profile, now).unwrap();
            assert_eq!(
                crate::profile::check_compatibility(&profile, &contract.task_requirements),
                Ok(())
            );
        }
    }

    #[test]
    fn workflow_digest_covers_the_task_requirements() {
        let contract = from_slice::<WorkflowContract>(CONTRACT, StrictMode::NoFloats).unwrap();
        let mut changed = contract.clone();
        changed.task_requirements.needs_human_approval = false;
        assert_ne!(
            workflow_digest(&contract).unwrap(),
            workflow_digest(&changed).unwrap()
        );
    }

    #[test]
    fn undeclared_merge_method_is_rejected() {
        let invalid = String::from_utf8(INPUT.to_vec()).unwrap().replace(
            "\"merge_method\": \"squash\"",
            "\"merge_method\": \"stack\"",
        );
        assert_eq!(
            from_slice::<ChangeReviewInputV1>(invalid.as_bytes(), StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn input_contexts_bind_changes_to_approval() {
        for (field, member, invalid) in [
            ("diff_ref", "kind", "artifact"),
            ("diff_ref", "authority_relevance", "none"),
            ("policy_ref", "kind", "artifact"),
            ("policy_ref", "authority_relevance", "none"),
        ] {
            let mut value: serde_json::Value = serde_json::from_slice(INPUT).unwrap();
            value[field][member] = serde_json::json!(invalid);
            assert!(serde_json::from_value::<ChangeReviewInputV1>(value).is_err());
        }
    }

    fn result_value() -> serde_json::Value {
        serde_json::json!({
            "schema_version": "1.0",
            "verdict": "accept",
            "reasons": [],
            "cited_hunks": [],
            "proposed_action": {
                "repository": "repository/example",
                "change_number": 17,
                "head_revision": "head-0123456789abcdef",
                "merge_method": "squash"
            },
            "action_outcome": {
                "state": "Succeeded",
                "receipt_ref": "rcpt_00000000000000000000000000000001"
            },
            "inference_units_used": 1,
            "host_time_units_used": 1
        })
    }

    #[test]
    fn result_cross_field_rules_are_enforced() {
        let mut accept_without_action = result_value();
        accept_without_action["proposed_action"] = serde_json::Value::Null;
        accept_without_action["action_outcome"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ChangeReviewResultV1>(accept_without_action).is_err());

        let mut changes_with_action = result_value();
        changes_with_action["verdict"] = serde_json::json!("request_changes");
        assert!(serde_json::from_value::<ChangeReviewResultV1>(changes_with_action).is_err());

        let mut non_terminal = result_value();
        non_terminal["action_outcome"]["state"] = serde_json::json!("Proposed");
        assert!(serde_json::from_value::<ChangeReviewResultV1>(non_terminal).is_err());

        let mut missing_reconciliation = result_value();
        missing_reconciliation["action_outcome"]["state"] = serde_json::json!("ReconcileNeeded");
        assert!(serde_json::from_value::<ChangeReviewResultV1>(missing_reconciliation).is_err());

        let mut extra_reconciliation = result_value();
        extra_reconciliation["action_outcome"]["reconciliation_state"] =
            serde_json::json!("complete");
        assert!(serde_json::from_value::<ChangeReviewResultV1>(extra_reconciliation).is_err());
    }

    #[test]
    fn empty_reconciliation_state_is_rejected() {
        let mut value = result_value();
        value["action_outcome"]["state"] = serde_json::json!("ReconcileNeeded");
        value["action_outcome"]["reconciliation_state"] = serde_json::json!("");
        assert!(serde_json::from_value::<ChangeReviewResultV1>(value).is_err());
    }

    #[test]
    fn dotted_adapter_identifiers_are_rejected() {
        assert!(
            serde_json::from_value::<WorkflowActionClass>(serde_json::json!({
                "adapter_id": "a.b",
                "version": 1
            }))
            .is_err()
        );
        assert!(serde_json::from_value::<PolicyRule>(serde_json::json!({
            "rule_id": "merge",
            "adapter_id": "a.b",
            "methods": ["merge"],
            "targets": ["repository/1"],
            "approval": "required",
            "budget_mode": "hard_cap",
            "retry_reuses_approval": false
        }))
        .is_err());
        assert!(
            serde_json::from_value::<ApprovalAdapter>(serde_json::json!({
                "id": "a.b",
                "version": "1.0.0"
            }))
            .is_err()
        );
    }
}
