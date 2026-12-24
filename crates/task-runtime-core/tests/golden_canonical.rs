use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::profile::{task_requirements_digest, TaskRequirements};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
use task_runtime_core::records::approval::{ApprovalBindingV1, ApprovalMember, RequiredApproval};
use task_runtime_core::records::context_ref::{approval_context, TaskContextRef};
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::task_run::{record_reference_digest, ReferencedRecord};
use task_runtime_core::records::workflow::{workflow_digest, WorkflowContract};
use task_runtime_core::strict_json::{from_slice, StrictMode};

#[derive(Deserialize)]
struct BindingFixture {
    version: u64,
    cases: Vec<BindingCase>,
    record_digest_cases: Vec<RecordDigestCase>,
    context_reduction: ContextReductionCase,
    mutations: Vec<Mutation>,
    rejects: Vec<Reject>,
}

#[derive(Deserialize)]
struct RecordDigestCase {
    name: String,
    value: Value,
    canonical: String,
    digest: String,
}

#[derive(Deserialize)]
struct ContextReductionCase {
    references: Vec<Value>,
    canonical: String,
    digest: String,
    empty_digest: String,
}

#[derive(Deserialize)]
struct BindingCase {
    name: String,
    value: Value,
    canonical: String,
    digest: String,
}

#[derive(Deserialize)]
struct Mutation {
    name: String,
    path: String,
    new_value: Value,
    digest: String,
}

#[derive(Deserialize)]
struct Reject {
    name: String,
    path: String,
    operation: Option<String>,
    new_value: Option<Value>,
    duplicate_value: Option<Value>,
}

fn binding_fixture() -> BindingFixture {
    serde_json::from_str(include_str!(
        "../../../fixtures/canonical/approval-binding-v1.json"
    ))
    .unwrap()
}

fn set_pointer(value: &mut Value, path: &str, replacement: Value) {
    let (parent_path, field) = path.rsplit_once('/').unwrap();
    let parent = value.pointer_mut(parent_path).unwrap();
    match parent {
        Value::Object(object) => {
            object.insert(field.to_owned(), replacement);
        }
        Value::Array(array) => array[field.parse::<usize>().unwrap()] = replacement,
        _ => panic!("mutation parent is not a container"),
    }
}

fn remove_pointer(value: &mut Value, path: &str) {
    let (parent_path, field) = path.rsplit_once('/').unwrap();
    let parent = value.pointer_mut(parent_path).unwrap();
    match parent {
        Value::Object(object) => {
            object.remove(field).unwrap();
        }
        Value::Array(array) => {
            array.remove(field.parse::<usize>().unwrap());
        }
        _ => panic!("rejection parent is not a container"),
    }
}

#[test]
fn binding_cases_match_independent_golden_bytes_and_digests() {
    let fixture = binding_fixture();
    assert_eq!(fixture.version, 1);
    let mut bytes = HashSet::new();
    let mut digests = HashSet::new();
    for case in fixture.cases {
        let arrival = serde_json::to_vec(&case.value).unwrap();
        let binding: ApprovalBindingV1 = from_slice(&arrival, StrictMode::NoFloats).unwrap();
        let canonical = binding.canonical_bytes().unwrap();
        assert_eq!(canonical, case.canonical.as_bytes(), "{} bytes", case.name);
        assert_eq!(
            binding.digest().unwrap().to_string(),
            case.digest,
            "{} digest",
            case.name
        );
        assert!(bytes.insert(canonical), "duplicate bytes for {}", case.name);
        assert!(
            digests.insert(case.digest),
            "duplicate digest for {}",
            case.name
        );
    }
}

#[test]
fn context_reduction_uses_only_approval_relevant_references() {
    let fixture = binding_fixture().context_reduction;
    let references: Vec<TaskContextRef> = fixture
        .references
        .iter()
        .cloned()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .unwrap();
    let reduced = approval_context(&references).unwrap();

    assert_eq!(reduced.version, 1);
    assert_eq!(reduced.digest.to_string(), fixture.digest);
    assert!(!fixture.canonical.contains("authority_relevance"));
    assert!(!fixture.canonical.contains("customer_uri"));

    let empty = approval_context(&[]).unwrap();
    assert_eq!(empty.version, 1);
    assert_eq!(empty.digest.to_string(), fixture.empty_digest);

    let base_digest = reduced.digest;
    for relevance in ["none", "invalidates_resume"] {
        let index = fixture
            .references
            .iter()
            .position(|reference| reference["authority_relevance"] == relevance)
            .unwrap();
        let mut changed = fixture.references.clone();
        changed[index]["content_digest"] = Value::String(format!("sha-256:{}", "f".repeat(64)));
        let changed: Vec<TaskContextRef> = changed
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(approval_context(&changed).unwrap().digest, base_digest);
    }

    let index = fixture
        .references
        .iter()
        .position(|reference| reference["authority_relevance"] == "invalidates_approval")
        .unwrap();
    let mut changed = fixture.references;
    changed[index]["content_digest"] = Value::String(format!("sha-256:{}", "e".repeat(64)));
    let changed: Vec<TaskContextRef> = changed
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_ne!(approval_context(&changed).unwrap().digest, base_digest);
}

#[test]
fn context_reduction_rejects_duplicate_identifiers_and_mixed_tasks() {
    let fixture = binding_fixture().context_reduction;
    let mut duplicate = fixture.references[..2].to_vec();
    duplicate[1]["context_ref_id"] = duplicate[0]["context_ref_id"].clone();
    for references in [duplicate.clone(), duplicate.into_iter().rev().collect()] {
        let references: Vec<TaskContextRef> = references
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            approval_context(&references),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    let mut mixed_tasks = fixture.references[..2].to_vec();
    mixed_tasks[1]["task_id"] = Value::String("task_99999999999999999999999999999999".into());
    let mixed_tasks: Vec<TaskContextRef> = mixed_tasks
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        approval_context(&mixed_tasks),
        Err(ReasonCode::InputAmbiguous)
    );
}

#[test]
fn every_named_mutation_has_its_own_digest() {
    let fixture = binding_fixture();
    let base = fixture
        .cases
        .iter()
        .find(|case| case.name == "required")
        .unwrap();
    let base_binding: ApprovalBindingV1 = serde_json::from_value(base.value.clone()).unwrap();
    let base_digest = base_binding.digest().unwrap().to_string();
    let mut names = HashSet::new();
    let mut digests = HashSet::new();

    for mutation in fixture.mutations {
        let mut value = base.value.clone();
        set_pointer(&mut value, &mutation.path, mutation.new_value);
        let parsed = serde_json::from_value::<ApprovalBindingV1>(value);
        if matches!(
            mutation.name.as_str(),
            "domain" | "version" | "context_version"
        ) {
            assert!(parsed.is_err(), "{} was accepted", mutation.name);
            assert_ne!(mutation.digest, base_digest);
            assert!(names.insert(mutation.name));
            assert!(digests.insert(mutation.digest));
            continue;
        }
        let actual = parsed.unwrap().digest().unwrap().to_string();
        assert_eq!(actual, mutation.digest, "{} digest", mutation.name);
        assert_ne!(
            actual, base_digest,
            "{} retained base digest",
            mutation.name
        );
        assert!(names.insert(mutation.name.clone()));
        assert!(
            digests.insert(actual),
            "shared digest for {}",
            mutation.name
        );
    }
    let expected = HashSet::from(
        [
            "organization",
            "task",
            "run_epoch",
            "profile_id",
            "profile_version",
            "profile_digest",
            "acceptance_ref",
            "action_id",
            "operation_id",
            "method",
            "target",
            "parameter",
            "default",
            "context_version",
            "context_digest",
            "subject",
            "audience",
            "approver_subject",
            "grant_id",
            "grant_version",
            "grant_digest",
            "policy_id",
            "policy_version",
            "policy_digest",
            "budget_mode",
            "budget_amount",
            "budget_unit",
            "approval_expiry",
            "action_schema_version",
            "adapter_version",
            "adapter_id",
            "approval_id",
            "approval_nonce",
            "approval_identity_source",
            "approval_assertion_ref",
            "approval_time",
            "domain",
            "version",
        ]
        .map(str::to_owned),
    );
    assert_eq!(names, expected);
}

#[test]
fn binding_integers_outside_the_canonical_range_are_rejected() {
    let fixture = binding_fixture();
    let base = &fixture
        .cases
        .iter()
        .find(|case| case.name == "required")
        .unwrap()
        .value;
    for path in [
        "/scope/run_epoch",
        "/budget/values/0/amount",
        "/action/parameters/attempts",
    ] {
        let mut value = base.clone();
        set_pointer(
            &mut value,
            path,
            serde_json::json!(9_007_199_254_740_992_u64),
        );
        let bytes = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            from_slice::<ApprovalBindingV1>(&bytes, StrictMode::NoFloats),
            Err(task_runtime_core::reason::ReasonCode::InputAmbiguous),
            "{path}"
        );
    }
}

#[test]
fn workspace_does_not_enable_raw_json_values() {
    let manifest = include_str!("../../../Cargo.toml");
    assert!(!manifest.contains("raw_value"));
}

#[test]
fn malformed_binding_variants_are_rejected() {
    let fixture = binding_fixture();
    let base = fixture
        .cases
        .iter()
        .find(|case| case.name == "required")
        .unwrap();
    for reject in fixture.rejects {
        let input = if reject.name == "repeated_key" {
            let value = reject.duplicate_value.unwrap();
            let text = serde_json::to_string(&base.value).unwrap();
            text.replacen(
                "\"version\":1",
                &format!("\"version\":1,\"version\":{value}"),
                1,
            )
            .into_bytes()
        } else {
            let mut value = base.value.clone();
            if reject.operation.as_deref() == Some("remove") {
                remove_pointer(&mut value, &reject.path);
            } else {
                set_pointer(&mut value, &reject.path, reject.new_value.unwrap());
            }
            serde_json::to_vec(&value).unwrap()
        };
        assert!(
            from_slice::<ApprovalBindingV1>(&input, StrictMode::NoFloats).is_err(),
            "{} was accepted",
            reject.name
        );
    }
}

#[test]
fn not_required_binding_and_required_context_remain_distinct() {
    let fixture = binding_fixture();
    let case = fixture
        .cases
        .iter()
        .find(|case| case.name == "not_required")
        .unwrap();
    let binding: ApprovalBindingV1 = serde_json::from_value(case.value.clone()).unwrap();
    assert!(matches!(binding.approval, ApprovalMember::NotRequired(_)));

    let mut changed = case.value.clone();
    set_pointer(
        &mut changed,
        "/approval/policy_rule_ref",
        Value::String("pol_77777777777777777777777777777777@8#other".into()),
    );
    let changed: ApprovalBindingV1 = serde_json::from_value(changed).unwrap();
    assert_ne!(binding.digest().unwrap(), changed.digest().unwrap());
    assert!(serde_json::from_value::<RequiredApproval>(case.value["approval"].clone()).is_err());
}

#[test]
fn malformed_policy_content_and_rule_reference_are_ambiguous_input() {
    let fixture = binding_fixture();
    let case = fixture
        .cases
        .iter()
        .find(|case| case.name == "not_required")
        .unwrap();
    let mut binding_value = case.value.clone();
    binding_value["approval"]["policy_rule_ref"] =
        Value::String("pol_99999999999999999999999999999999@8#merge".into());
    assert_eq!(
        from_slice::<ApprovalBindingV1>(
            &serde_json::to_vec(&binding_value).unwrap(),
            StrictMode::NoFloats
        ),
        Err(ReasonCode::InputAmbiguous)
    );

    let case = fixture
        .record_digest_cases
        .iter()
        .find(|case| case.name == "policy")
        .unwrap();
    let mut policy = case.value.clone();
    policy["policy_digest"] = Value::String(case.digest.clone());
    policy["policy_version"] = serde_json::json!(9);
    assert_eq!(
        from_slice::<PolicyRecord>(&serde_json::to_vec(&policy).unwrap(), StrictMode::NoFloats),
        Err(ReasonCode::InputAmbiguous)
    );
}

#[test]
fn separator_like_identifiers_do_not_collide() {
    let fixture = binding_fixture();
    let base = fixture
        .cases
        .iter()
        .find(|case| case.name == "required")
        .unwrap();
    let pairs = [
        ("a|b", "c"),
        ("a", "b|c"),
        ("a:b", "c"),
        ("a", "b:c"),
        ("a\nb", "c"),
        ("a", "b\nc"),
        ("a\"b", "c"),
        ("a", "b\"c"),
    ];
    let mut bytes = HashSet::new();
    for (subject, audience) in pairs {
        let mut value = base.value.clone();
        set_pointer(
            &mut value,
            "/actor/effective_subject",
            Value::String(subject.into()),
        );
        set_pointer(
            &mut value,
            "/actor/audience",
            Value::String(audience.into()),
        );
        let binding: ApprovalBindingV1 = serde_json::from_value(value).unwrap();
        assert!(bytes.insert(binding.canonical_bytes().unwrap()));
    }
}

#[test]
fn core_omits_only_the_approval_member() {
    let fixture = binding_fixture();
    let case = fixture
        .cases
        .iter()
        .find(|case| case.name == "required")
        .unwrap();
    let binding: ApprovalBindingV1 = serde_json::from_value(case.value.clone()).unwrap();
    let core = binding.core();
    let mut expected = case.value.clone();
    expected.as_object_mut().unwrap().remove("approval");
    assert_eq!(serde_json::to_value(&core).unwrap(), expected);
    assert_ne!(core.digest().unwrap(), binding.digest().unwrap());
}

#[test]
fn policy_digest_omits_the_digest_field() {
    let rules = serde_json::from_value(serde_json::json!([{
        "rule_id": "merge",
        "adapter_id": "merge_change",
        "methods": ["merge"],
        "targets": ["repository/example"],
        "approval": "required",
        "budget_mode": "hard_cap",
        "retry_reuses_approval": false
    }]))
    .unwrap();
    let mut policy = PolicyRecord {
        allow_bounded_delegation: false,
        schema_version: task_runtime_core::schema::SchemaVersion::parse("1.0").unwrap(),
        policy_id: task_runtime_core::ids::Id::parse("pol_77777777777777777777777777777777")
            .unwrap(),
        policy_version: 8,
        policy_digest: Digest::sha256(b"placeholder"),
        rules,
    };
    let first = policy.digest().unwrap();
    policy.policy_digest = Digest::sha256(b"different stored digest");
    assert_eq!(policy.digest().unwrap(), first);
}

#[test]
fn record_digest_preimages_match_independent_golden_vectors() {
    for case in binding_fixture().record_digest_cases {
        assert_eq!(
            Digest::sha256(case.canonical.as_bytes()).to_string(),
            case.digest,
            "{} fixture digest",
            case.name
        );
        let (digest_member, domain) = match case.name.as_str() {
            "grant" => {
                let mut value = case.value.clone();
                value["grant_digest"] = Value::String(case.digest.clone());
                let record: AuthorityGrant = serde_json::from_value(value).unwrap();
                assert_eq!(record.digest().unwrap().to_string(), case.digest);
                let mut serialized = serde_json::to_value(record).unwrap();
                serialized.as_object_mut().unwrap().remove("grant_digest");
                assert_eq!(serialized, case.value);
                ("grant_digest", "task-runtime.authority-grant")
            }
            "policy" => {
                let mut value = case.value.clone();
                value["policy_digest"] = Value::String(case.digest.clone());
                let record: PolicyRecord = serde_json::from_value(value).unwrap();
                assert_eq!(record.digest().unwrap().to_string(), case.digest);
                let mut serialized = serde_json::to_value(record).unwrap();
                serialized.as_object_mut().unwrap().remove("policy_digest");
                assert_eq!(serialized, case.value);
                ("policy_digest", "task-runtime.policy")
            }
            name => panic!("unknown record digest case {name}"),
        };
        let mut preimage = case.value.clone();
        assert!(preimage.get(digest_member).is_none(), "{}", case.name);
        preimage
            .as_object_mut()
            .unwrap()
            .insert("domain".to_owned(), Value::String(domain.to_owned()));
        assert_eq!(
            canonical::bytes(&preimage).unwrap(),
            case.canonical.as_bytes(),
            "{} bytes",
            case.name
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordReferenceFixture {
    version: u64,
    cases: Vec<RecordReferenceCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordReferenceCase {
    name: String,
    domain: String,
    value: Value,
    canonical: String,
    digest: String,
}

fn reference_digest<T: ReferencedRecord + DeserializeOwned>(case: &RecordReferenceCase) -> Digest {
    let record: T = from_slice(
        &serde_json::to_vec(&case.value).unwrap(),
        StrictMode::NoFloats,
    )
    .unwrap();
    assert_eq!(T::DOMAIN, case.domain, "{} domain", case.name);
    assert_eq!(
        serde_json::to_value(&record).unwrap(),
        case.value,
        "{} value",
        case.name
    );
    record_reference_digest(&record).unwrap()
}

#[test]
fn record_references_match_independent_golden_bytes_and_digests() {
    let fixture: RecordReferenceFixture = serde_json::from_str(include_str!(
        "../../../fixtures/canonical/record-digests-v1.json"
    ))
    .unwrap();
    assert_eq!(fixture.version, 1);
    let names: Vec<_> = fixture
        .cases
        .iter()
        .map(|case| case.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "execution-profile-acceptance",
            "execution-admission-evidence",
            "execution-lease"
        ]
    );
    for case in &fixture.cases {
        let mut preimage = case.value.clone();
        preimage
            .as_object_mut()
            .unwrap()
            .insert("domain".to_owned(), Value::String(case.domain.clone()));
        assert_eq!(
            canonical::bytes(&preimage).unwrap(),
            case.canonical.as_bytes(),
            "{} bytes",
            case.name
        );
        assert_eq!(
            Digest::sha256(case.canonical.as_bytes()).to_string(),
            case.digest,
            "{} preimage digest",
            case.name
        );
        let actual = match case.name.as_str() {
            "execution-profile-acceptance" => reference_digest::<ExecutionProfileAcceptance>(case),
            "execution-admission-evidence" => reference_digest::<ExecutionAdmissionEvidence>(case),
            "execution-lease" => reference_digest::<ExecutionLease>(case),
            name => panic!("unknown record reference case {name}"),
        };
        assert_eq!(actual.to_string(), case.digest, "{} digest", case.name);
    }
}

#[derive(Deserialize)]
struct TaskRequirementsFixture {
    version: u64,
    cases: Vec<TaskRequirementsCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequirementsCase {
    name: String,
    value: TaskRequirementsInput,
    canonical: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequirementsInput {
    task_class: String,
    consequence_class: String,
    data_class: String,
    tools: Vec<String>,
    action_classes: Vec<String>,
    needs_human_approval: bool,
    runtime: BTreeMap<String, String>,
}

#[test]
fn task_requirements_match_independent_golden_bytes_and_digests() {
    let fixture: TaskRequirementsFixture = serde_json::from_str(include_str!(
        "../../../fixtures/canonical/task-requirements-v1.json"
    ))
    .unwrap();
    assert_eq!(fixture.version, 1);
    assert_eq!(fixture.cases.len(), 2);
    for case in fixture.cases {
        let input = case.value;
        let requirements = TaskRequirements {
            task_class: input.task_class,
            consequence_class: input.consequence_class,
            data_class: input.data_class,
            tools: input.tools,
            action_classes: input.action_classes,
            needs_human_approval: input.needs_human_approval,
            runtime: input.runtime,
        };
        let mut preimage = serde_json::to_value(&requirements).unwrap();
        preimage.as_object_mut().unwrap().insert(
            "domain".to_owned(),
            Value::String("task-runtime.task-requirements".to_owned()),
        );
        assert_eq!(
            canonical::bytes(&preimage).unwrap(),
            case.canonical.as_bytes(),
            "{} bytes",
            case.name
        );
        assert_eq!(
            Digest::sha256(case.canonical.as_bytes()).to_string(),
            case.digest,
            "{} preimage digest",
            case.name
        );
        assert_eq!(
            task_requirements_digest(&requirements).unwrap().to_string(),
            case.digest,
            "{} digest",
            case.name
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkflowContractFixture {
    version: u64,
    cases: Vec<RecordDigestCase>,
}

#[test]
fn workflow_contract_matches_independent_golden_bytes_and_digest() {
    let fixture: WorkflowContractFixture = serde_json::from_str(include_str!(
        "../../../fixtures/canonical/workflow-contract-v1.json"
    ))
    .unwrap();
    assert_eq!(fixture.version, 1);
    assert_eq!(fixture.cases.len(), 1);
    let shipped: Value = serde_json::from_str(include_str!(
        "../../../fixtures/workflows/change-review-1.json"
    ))
    .unwrap();
    for case in fixture.cases {
        assert_eq!(case.value, shipped, "{} value", case.name);
        let contract: WorkflowContract = from_slice(
            &serde_json::to_vec(&case.value).unwrap(),
            StrictMode::NoFloats,
        )
        .unwrap();
        let mut preimage = serde_json::to_value(&contract).unwrap();
        preimage.as_object_mut().unwrap().insert(
            "domain".to_owned(),
            Value::String("task-runtime.workflow-contract".to_owned()),
        );
        assert_eq!(
            canonical::bytes(&preimage).unwrap(),
            case.canonical.as_bytes(),
            "{} bytes",
            case.name
        );
        assert_eq!(
            Digest::sha256(case.canonical.as_bytes()).to_string(),
            case.digest,
            "{} preimage digest",
            case.name
        );
        assert_eq!(
            workflow_digest(&contract).unwrap().to_string(),
            case.digest,
            "{} digest",
            case.name
        );
    }
}
