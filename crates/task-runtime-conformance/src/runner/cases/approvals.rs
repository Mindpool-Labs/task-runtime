//! The approval binding, the canonical envelope, the single use of an approval, and the binding of
//! an action that needs no approval.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use task_runtime_core::canonical;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::{AuthorityDisposition, OutcomeState};
use task_runtime_core::records::approval::{
    ApprovalBindingV1, ApprovalMember, ApprovalState, RequiredApproval,
};
use task_runtime_core::state::TaskState;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::actions::approval_id_for;
use task_runtime_store::{ApprovalUse, StoreError};

fn set_pointer(value: &mut Value, path: &str, replacement: Value) -> Result<(), String> {
    let (parent, field) = path
        .rsplit_once('/')
        .ok_or_else(|| format!("the pointer {path} has no parent"))?;
    match value.pointer_mut(parent) {
        Some(Value::Object(object)) => {
            object.insert(field.to_owned(), replacement);
            Ok(())
        }
        Some(Value::Array(array)) => {
            let index: usize = field
                .parse()
                .map_err(|_| format!("{path} is not an index"))?;
            let slot = array
                .get_mut(index)
                .ok_or_else(|| format!("{path} is outside the array"))?;
            *slot = replacement;
            Ok(())
        }
        _ => Err(format!("the parent of {path} is not a container")),
    }
}

fn remove_pointer(value: &mut Value, path: &str) -> Result<(), String> {
    let (parent, field) = path
        .rsplit_once('/')
        .ok_or_else(|| format!("the pointer {path} has no parent"))?;
    match value.pointer_mut(parent) {
        Some(Value::Object(object)) => object
            .remove(field)
            .map(|_| ())
            .ok_or_else(|| format!("{path} is not present")),
        _ => Err(format!("the parent of {path} is not an object")),
    }
}

fn parse_binding(value: &Value) -> Result<ApprovalBindingV1, ReasonCode> {
    let bytes = serde_json::to_vec(value).map_err(|_| ReasonCode::InputAmbiguous)?;
    strict_json::from_slice(&bytes, StrictMode::NoFloats)
}

fn base_case(fixture: &Value, name: &str) -> Result<Value, String> {
    fixture["cases"]
        .as_array()
        .and_then(|cases| cases.iter().find(|case| case["name"] == name))
        .map(|case| case["value"].clone())
        .ok_or_else(|| format!("the binding fixture has no case {name}"))
}

/// The members of the binding that the fixture must mutate, one by one.
const BOUND_MEMBERS: [&str; 38] = [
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
];

/// Writes a second version of the grant of the task `n`, as a reissue does.
fn issue_grant_version_two(h: &Harness, n: u32) -> Result<(), String> {
    let grant_id = id(&format!("grt_{:032x}", 0x100 + n));
    let current = h
        .admin
        .read(|tx| tx.current_grant(&grant_id))
        .map_err(|e| format!("the grant reads: {e}"))?
        .ok_or("the grant is stored")?;
    let mut next = current;
    next.grant_version = 2;
    next.grant_digest = next.digest().map_err(|e| format!("{e:?}"))?;
    h.admin
        .immediate(|tx| {
            tx.insert_grant(&next)?;
            tx.reissue_ledger(&next, 0)?;
            Ok(())
        })
        .map_err(|e| format!("the grant version is stored: {e}"))
}

fn retry_reuses(value: &mut Value) {
    value["rules"][0]["retry_reuses_approval"] = json!(true);
}

/// CONF-004: every bound member changes the binding digest, and a change after the approval to the
/// grant or the policy makes the rebuilt binding differ, so the approval no longer covers the
/// dispatch.
pub async fn conf_004(ctx: Arc<Ctx>) -> Outcome {
    let fixture = ctx.fixtures.json("canonical/approval-binding-v1.json");
    let base = base_case(&fixture, "required")?;
    let base_digest = parse_binding(&base)
        .and_then(|binding| binding.digest())
        .map_err(|e| format!("the base binding: {e:?}"))?
        .to_string();
    let mut names = HashSet::new();
    let mut digests = HashSet::from([base_digest.clone()]);
    for mutation in fixture["mutations"].as_array().ok_or("mutations")? {
        let name = mutation["name"].as_str().ok_or("a mutation name")?;
        let expected = mutation["digest"].as_str().ok_or("a mutation digest")?;
        let mut value = base.clone();
        set_pointer(
            &mut value,
            mutation["path"].as_str().ok_or("a mutation path")?,
            mutation["new_value"].clone(),
        )?;
        ensure(
            names.insert(name.to_owned()),
            &format!("{name} is named twice"),
        )?;
        ensure(
            digests.insert(expected.to_owned()),
            &format!("{name} shares a digest"),
        )?;
        match parse_binding(&value) {
            // The domain, the version, and the context version are fixed: a change is refused.
            Err(_) if matches!(name, "domain" | "version" | "context_version") => {}
            Err(code) => return Err(format!("{name}: the mutated binding is refused: {code:?}")),
            Ok(binding) => {
                let digest = binding.digest().map_err(|e| format!("{e:?}"))?.to_string();
                same(digest.as_str(), expected, &format!("{name}: the digest"))?;
            }
        }
    }
    let expected: HashSet<String> = BOUND_MEMBERS.iter().map(|m| (*m).to_owned()).collect();
    same(names, expected, "the mutated members")?;

    // The runtime: a binding rebuilt from unchanged records equals the approved one, and a new
    // grant version or a changed policy makes it differ.
    for (n, change) in [
        (1_u32, "nothing"),
        (2, "grant version"),
        (3, "policy digest"),
    ] {
        let h = Harness::build(&ctx.fixtures, Setup::default());
        let _run = h.started_with(n, grant_request(n, n)).await;
        let proposed = h
            .propose(n, 42, "p-1")
            .await
            .map_err(|e| format!("{change}: the proposal: {e:?}"))?;
        let approval = approval_id_for(&proposed.attempt_id);
        let stored = h
            .runtime
            .submit_approval(
                &principal(APPROVER),
                &approval,
                &h.nonce_of(&proposed),
                "s-1",
            )
            .await
            .map_err(|e| format!("{change}: the approval: {e:?}"))?;
        match change {
            "grant version" => issue_grant_version_two(&h, n)?,
            "policy digest" => h.write_policy(retry_reuses),
            _ => {}
        }
        let rebuilt = h
            .runtime
            .rebuild_binding(&task_id(n), &proposed.action_id)
            .await
            .map_err(|e| format!("{change}: the rebuild: {e:?}"))?
            .digest()
            .map_err(|e| format!("{e:?}"))?;
        if change == "nothing" {
            same(&rebuilt, &stored.binding_digest, "an unchanged rebuild")?;
            continue;
        }
        ensure(
            rebuilt != stored.binding_digest,
            &format!("{change}: the rebuilt binding keeps the approved digest"),
        )?;
        let attempt = h.attempt(&proposed.action_id);
        let refusal = h.dispatch(&attempt).await;
        ensure(
            refusal.is_err(),
            &format!("{change}: the dispatch goes ahead"),
        )?;
        same(h.target.sent(), 0, &format!("{change}: sends"))?;
        same(
            h.attempt(&proposed.action_id).state,
            ActionState::KnownNoEffect,
            &format!("{change}: the attempt closes with no effect"),
        )?;
    }
    Ok("38 bound members change the digest; a new grant version or policy invalidates the approval and sends nothing".to_owned())
}

/// CONF-005: the canonical envelope is strict RFC 8785 JSON: duplicate members, unknown security
/// members, floats, values outside the safe integer range, and ambiguous URLs are refused, and
/// distinct envelopes have distinct bytes and digests.
pub async fn conf_005(ctx: Arc<Ctx>) -> Outcome {
    let vectors = ctx.fixtures.json("canonical/rfc8785-appendix.json");
    for case in vectors["cases"].as_array().ok_or("rfc8785 cases")? {
        let bytes = canonical::bytes(&case["value"]).map_err(|e| format!("{e:?}"))?;
        same(
            String::from_utf8(bytes).map_err(|e| e.to_string())?,
            case["canonical"].as_str().unwrap_or_default().to_owned(),
            &format!("the canonical bytes of {}", case["name"]),
        )?;
    }
    let fixture = ctx.fixtures.json("canonical/approval-binding-v1.json");
    let mut seen_bytes = HashSet::new();
    let mut seen_digests = HashSet::new();
    for case in fixture["cases"].as_array().ok_or("binding cases")? {
        let binding = parse_binding(&case["value"]).map_err(|e| format!("{e:?}"))?;
        let bytes = binding.canonical_bytes().map_err(|e| format!("{e:?}"))?;
        same(
            bytes.as_slice(),
            case["canonical"].as_str().unwrap_or_default().as_bytes(),
            &format!("the bytes of {}", case["name"]),
        )?;
        let digest = binding.digest().map_err(|e| format!("{e:?}"))?.to_string();
        same(
            digest.as_str(),
            case["digest"].as_str().unwrap_or_default(),
            &format!("the digest of {}", case["name"]),
        )?;
        ensure(seen_bytes.insert(bytes), "two envelopes share their bytes")?;
        ensure(
            seen_digests.insert(digest),
            "two envelopes share their digest",
        )?;
    }
    let base = base_case(&fixture, "required")?;
    for reject in fixture["rejects"].as_array().ok_or("rejects")? {
        let name = reject["name"].as_str().unwrap_or_default();
        let input = if name == "repeated_key" {
            serde_json::to_string(&base)
                .map_err(|e| e.to_string())?
                .replacen(
                    "\"version\":1",
                    &format!("\"version\":1,\"version\":{}", reject["duplicate_value"]),
                    1,
                )
                .into_bytes()
        } else {
            let mut value = base.clone();
            let path = reject["path"].as_str().unwrap_or_default();
            if reject["operation"] == "remove" {
                remove_pointer(&mut value, path)?;
            } else {
                set_pointer(&mut value, path, reject["new_value"].clone())?;
            }
            serde_json::to_vec(&value).map_err(|e| e.to_string())?
        };
        ensure(
            strict_json::from_slice::<ApprovalBindingV1>(&input, StrictMode::NoFloats).is_err(),
            &format!("the envelope with {name} is accepted"),
        )?;
    }
    for path in ["/scope/run_epoch", "/budget/values/0/amount"] {
        let mut value = base.clone();
        set_pointer(&mut value, path, json!(9_007_199_254_740_992_u64))?;
        same(
            parse_binding(&value).err(),
            Some(ReasonCode::InputAmbiguous),
            &format!("{path} above 2^53 - 1"),
        )?;
    }
    for text in [
        br#"{"a":1e400}"#.as_slice(),
        br#"{"a":NaN}"#.as_slice(),
        br#"{"a":-9007199254740992}"#.as_slice(),
        br#"{"a":1,"a":2}"#.as_slice(),
    ] {
        ensure(
            strict_json::from_slice::<Value>(text, StrictMode::NoFloats).is_err(),
            &format!(
                "the strict reader accepts {}",
                String::from_utf8_lossy(text)
            ),
        )?;
    }
    // Two pairs whose concatenation is equal must still give distinct envelopes.
    let mut separated = HashSet::new();
    for (subject, audience) in [
        ("a|b", "c"),
        ("a", "b|c"),
        ("a:b", "c"),
        ("a", "b:c"),
        ("a\nb", "c"),
    ] {
        let mut value = base.clone();
        set_pointer(&mut value, "/actor/effective_subject", json!(subject))?;
        set_pointer(&mut value, "/actor/audience", json!(audience))?;
        let binding = parse_binding(&value).map_err(|e| format!("{e:?}"))?;
        ensure(
            separated.insert(binding.digest().map_err(|e| format!("{e:?}"))?),
            "separator-like members collide",
        )?;
    }
    for text in [
        "task_0000|0000",
        "task_00000000:00000000000000000000000",
        "task_",
        "TASK_00000000000000000000000000000001",
    ] {
        ensure(
            Id::parse(text).is_err(),
            &format!("the identifier {text:?} is accepted"),
        )?;
    }
    for origin in [
        "http://changes.example.com",
        "https://changes.example.com/path",
        "https://user@changes.example.com",
        "https://127.0.0.1",
        "https://Changes.example.com",
        "https://changes.example.com:8443",
        "https://changes.example.com?q=1",
        "https://0x7f000001",
    ] {
        ensure(
            task_runtime_adapters::transport::Origin::parse(origin).is_err(),
            &format!("the ambiguous origin {origin} is accepted"),
        )?;
    }
    // A proposal that names a security member is refused before any row.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let mut raw = merge_action(42);
    raw["subject"] = json!("local:operator-9");
    refused(
        h.runtime
            .propose_action(&task_id(1), 1, raw, "merge_change", "p-sec")
            .await,
        ReasonCode::UnknownSecurityField,
        "a proposal with a subject member",
    )?;
    ensure(
        h.attempts_of(&task_id(1)).is_empty(),
        "the refused proposal stores an attempt",
    )?;
    Ok("RFC 8785 vectors, binding vectors, 6 envelope rejects, range, float, duplicate, separator, identifier, URL, and security-member checks hold".to_owned())
}

/// CONF-006: one approval is consumed by one intent, even when sixteen intents race for it, and a
/// consumed approval or its nonce cannot be used again.
pub async fn conf_006(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let reference = attempt
        .approval_ref
        .clone()
        .ok_or("the attempt names an approval")?;
    let nonce = h.nonce_of(&attempt);
    let results: Vec<Result<_, StoreError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let use_ = ApprovalUse {
                    approval_id: reference.id.clone(),
                    nonce: nonce.clone(),
                };
                let h = &h;
                let attempt = &attempt;
                scope.spawn(move || h.try_record_intent(attempt, Some(use_)))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or(Err(StoreError::Reason(ReasonCode::InputAmbiguous)))
            })
            .collect()
    });
    same(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "racing intents that win",
    )?;
    for result in results.iter().filter(|result| result.is_err()) {
        ensure(
            matches!(
                result,
                Err(StoreError::Reason(
                    ReasonCode::ApprovalConsumed | ReasonCode::StaleStateVersion
                ))
            ),
            &format!("a losing intent is refused for another reason: {result:?}"),
        )?;
    }
    let kinds = h.evidence_kinds();
    same(
        kinds
            .iter()
            .filter(|(kind, _)| kind == "approval.consumed")
            .count(),
        1,
        "approval consumption entries",
    )?;
    same(
        kinds
            .iter()
            .filter(|(kind, _)| kind == "claim.inserted")
            .count(),
        1,
        "claim entries",
    )?;
    let approval = h
        .admin
        .read(|tx| tx.get_approval(&reference.id))
        .map_err(|e| e.to_string())?
        .ok_or("the approval is stored")?;
    same(
        approval.state,
        ApprovalState::Consumed,
        "the approval state",
    )?;
    same(
        approval.consumed_by_claim,
        Some(attempt.claim_id.clone()),
        "the consuming claim",
    )?;

    // Two dispatches of one approved attempt send at most once.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    let (first, second) = tokio::join!(h.dispatch(&attempt), h.dispatch(&attempt));
    same(
        [first.is_ok(), second.is_ok()]
            .iter()
            .filter(|ok| **ok)
            .count(),
        1,
        "concurrent dispatches that succeed",
    )?;
    same(h.target.sent(), 1, "sends of two concurrent dispatches")?;
    let approval_id = approval_id_for(&attempt.attempt_id);
    let replay = h
        .runtime
        .submit_approval(
            &principal(APPROVER),
            &approval_id,
            &h.nonce_of(&attempt),
            "s-new",
        )
        .await;
    ensure(
        replay.is_err(),
        "a consumed approval is approved again under a new key",
    )?;
    let replayed_nonce = h
        .runtime
        .submit_approval(
            &principal(APPROVER),
            &approval_id,
            "other-nonce",
            "submit-2-42",
        )
        .await;
    refused(
        replayed_nonce,
        ReasonCode::IdempotencyConflict,
        "a reused submit key with another nonce",
    )?;
    same(h.target.sent(), 1, "sends after the replays")?;
    Ok("16 racing intents make one claim and one consumption; concurrent dispatches send once; replays are refused".to_owned())
}

/// CONF-030: a rule that needs no approval dispatches with a `required: false` binding that names
/// the policy rule; a changed policy invalidates it, and an action that needs approval cannot be
/// presented as one that does not.
pub async fn conf_030(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(not_required);
    let _run = h.started(1).await;
    let attempt = h
        .propose(1, 42, "p-1")
        .await
        .map_err(|e| format!("the proposal: {e:?}"))?;
    same(
        attempt.state,
        ActionState::Ready,
        "a not-required attempt is ready at once",
    )?;
    ensure(
        attempt.approval_ref.is_none(),
        "a not-required attempt names an approval",
    )?;
    let request = h
        .admin
        .read(|tx| tx.get_approval_request(&approval_id_for(&attempt.attempt_id)))
        .map_err(|e| e.to_string())?;
    ensure(
        request.is_none(),
        "a not-required attempt stores an approval request",
    )?;
    let binding = h
        .runtime
        .rebuild_binding(&task_id(1), &attempt.action_id)
        .await
        .map_err(|e| format!("the rebuild: {e:?}"))?;
    let policy_id = "pol_00000000000000000000000000000001";
    match &binding.approval {
        ApprovalMember::NotRequired(evidence) => ensure(
            evidence
                .policy_rule_ref()
                .starts_with(&format!("{policy_id}@1#")),
            "the binding names the policy rule",
        )?,
        ApprovalMember::Required(_) => return Err("the binding requires approval".to_owned()),
    }
    let value = serde_json::to_value(&binding).map_err(|e| e.to_string())?;
    same(
        value["approval"]["required"].clone(),
        json!(false),
        "the binding says required: false",
    )?;
    same(
        binding.digest().map_err(|e| format!("{e:?}"))?,
        attempt.approval_binding_digest.clone(),
        "the stored binding digest",
    )?;
    ensure(
        serde_json::from_value::<RequiredApproval>(value["approval"].clone()).is_err(),
        "a not-required member reads as a required approval",
    )?;
    let receipt = h
        .dispatch(&attempt)
        .await
        .map_err(|e| format!("the dispatch: {e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Succeeded,
        "the outcome",
    )?;
    same(
        receipt.approval_disposition,
        AuthorityDisposition::Released,
        "the approval disposition",
    )?;
    ensure(
        h.evidence_kinds()
            .iter()
            .all(|(kind, _)| kind != "approval.consumed"),
        "a not-required dispatch consumes an approval",
    )?;

    // A changed rule reference invalidates the binding before anything is sent.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(not_required);
    let _run = h.started(2).await;
    let attempt = h
        .propose(2, 42, "p-2")
        .await
        .map_err(|e| format!("{e:?}"))?;
    h.write_policy(|value| {
        value["rules"][0]["approval"] = json!("not_required");
        value["rules"][0]["rule_id"] = json!("merge-reviewed-change-2");
    });
    refused(
        h.dispatch(&attempt).await,
        ReasonCode::PolicyChanged,
        "a dispatch after a rule change",
    )?;
    same(h.target.sent(), 0, "sends after a rule change")?;

    // A required action cannot be presented without its approval.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(3).await;
    let attempt = h.approved(3, 42, "").await;
    let presented = h.try_record_intent(&attempt, None);
    ensure(
        matches!(
            presented,
            Err(StoreError::Reason(ReasonCode::InputAmbiguous))
        ),
        &format!("a required attempt records an intent without its approval: {presented:?}"),
    )?;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::Ready,
        "the attempt stays ready",
    )?;
    same(
        h.task(&task_id(3)).map(|task| task.state),
        Some(TaskState::Running),
        "the task keeps running",
    )?;
    same(h.target.sent(), 0, "sends of a refused presentation")?;
    Ok("a not-required binding dispatches with required: false; a rule change and a missing approval are refused".to_owned())
}
