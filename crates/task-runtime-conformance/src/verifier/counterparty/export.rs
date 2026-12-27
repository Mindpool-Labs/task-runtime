use super::*;
use aws_lc_rs::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use task_runtime_core::ed25519::{Signer as _, SigningKey};
use task_runtime_core::records::{
    action_intent::{ActionIntent, ActionState},
    action_receipt::{ActionReceipt, OutcomeState},
    approval::ApprovalMember,
    grant::AuthorityGrant,
};
use zeroize::Zeroizing;

fn grant(g: &AuthorityGrant) -> Value {
    let limits: serde_json::Map<_, _> = g
        .budget_limits
        .entries()
        .iter()
        .map(|v| (v.unit.clone(), json!(v.amount)))
        .collect();
    json!({
        "grant_id": g.grant_id,
        "parent_grant_id": g.lineage.as_ref().map(|l|&l.parent_grant_id),
        "root_grant_id": g.root_id(),
        "depth": g.lineage.as_ref().map_or(0,|l|l.depth),
        "not_before": g.not_before,
        "expires_at": g.expires_at,
        "policy_digest": g.policy_digest,
        "org_unit_id": g.org_unit_id,
        "budget_limits": limits,
        "actions": g.actions,
    })
}

fn approval<'a>(src: &'a Source, a: &ActionIntent) -> Check<Option<&'a str>> {
    let Some(reference) = &a.approval_ref else {
        return Ok(None);
    };
    for r in &src.records {
        match &r.parsed {
            Parsed::Approval(p)
                if p.approval_id == reference.id && p.binding.scope.action_id == a.action_id =>
            {
                if let ApprovalMember::Required(member) = &p.binding.approval {
                    return Ok(Some(&member.approver_subject));
                }
            }
            Parsed::RedactedApproval(p)
                if p["approval_id"] == reference.id.as_str()
                    && p["binding"]["scope"]["action_id"] == a.action_id.as_str() =>
            {
                return p["binding"]["approval"]["approver_subject"]
                    .as_str()
                    .map(Some)
                    .ok_or(INVALID)
            }
            _ => (),
        }
    }
    Err("unbound approval")
}

fn attribution(
    src: &Source,
    record: &Record,
    a: &ActionIntent,
    key: &hmac::Key,
) -> Check<(Value, Vec<String>, &'static str)> {
    let rows = || {
        src.rows
            .iter()
            .filter(|row| row.entry.object == record.entry.object)
    };
    let (row, stage) =
        if let Some(marker) = rows().find(|r| r.entry.kind == "action.dispatch-marked") {
            (marker, "commit_marker")
        } else {
            (
                rows()
                    .find(|r| r.entry.kind == "action.intent-recorded")
                    .ok_or("missing intent")?,
                "intent_recorded",
            )
        };
    let mut people = BTreeSet::new();
    let policy = if let Some(detail) = &row.entry.details {
        let d = detail.as_value();
        for person in d["approver_person_subjects"].as_array().ok_or(INVALID)? {
            people.insert(person.as_str().filter(|s| !s.is_empty()).ok_or(INVALID)?);
        }
        if d.get("approver_count")
            .is_some_and(|count| count.as_u64() != Some(people.len() as u64))
        {
            return Err("approver_count_mismatch");
        }
        json!({
            "policy_revision": d["org_policy_revision"],
            "bundle_sha256": d["org_policy_digest"],
            "org_unit_id": d["org_unit_id"],
            "org_budget_ceiling": d["org_budget_ceiling"],
            "satisfied_threshold_ids": d["satisfied_threshold_ids"],
        })
    } else {
        if let Some(person) = approval(src, a)? {
            people.insert(person);
        }
        Value::Null
    };
    let mut refs: Vec<_> = people
        .iter()
        .map(|s| {
            format!(
                "sha-256:{}",
                hex::encode(hmac::sign(key, s.as_bytes()).as_ref())
            )
        })
        .collect();
    refs.sort();
    Ok((policy, refs, stage))
}

pub(crate) fn outcome(state: ActionState, receipt: &ActionReceipt) -> &'static str {
    if receipt.outcome_state == OutcomeState::KnownNoEffect
        && receipt.outcome_reason_code
            == Some(task_runtime_core::reason::ReasonCode::PreDispatchCheckDenied)
    {
        return "denied";
    }
    match receipt.outcome_state {
        OutcomeState::Succeeded => "succeeded",
        OutcomeState::Failed => "failed",
        OutcomeState::Unknown => "reconcile_needed",
        OutcomeState::KnownNoEffect => match state {
            ActionState::Denied => "denied",
            ActionState::Cancelled => "cancelled",
            _ => "failed",
        },
    }
}

fn project(src: &Source, at: Instant) -> Check<Value> {
    let rng = SystemRandom::new();
    let mut random = [0; 16];
    rng.fill(&mut random).map_err(|_| IO)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    rng.fill(secret.as_mut()).map_err(|_| IO)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_ref());
    drop(secret);
    let mut outcomes = vec![];
    let mut grants = vec![];
    for r in &src.records {
        match &r.parsed {
            Parsed::Grant(g) => grants.push(grant(g)),
            Parsed::Receipt(receipt) => {
                let (record, a) = src.action(&receipt.action_id, &receipt.attempt_id)?;
                let (policy, refs, stage) = attribution(src, record, a, &key)?;
                outcomes.push(json!({
                    "action_id": a.action_id,
                    "grant_id": a.grant_ref.id,
                    "method": a.method,
                    "runtime_outcome": outcome(a.state,receipt),
                    "approver_count": refs.len(),
                    "approver_refs": refs,
                    "policy_check_stage": stage,
                    "org_policy": policy,
                    "receipt_digest": r.entry.sha256,
                }));
            }
            _ => (),
        }
    }
    // Fill any parent budget key omitted by a child grant with explicit 0 (matching omitted-means-zero semantics).
    let by_id: std::collections::BTreeMap<String, serde_json::Map<String, Value>> = grants
        .iter()
        .filter_map(|g| {
            let id = g.get("grant_id")?.as_str()?.to_owned();
            let limits = g.get("budget_limits")?.as_object()?.clone();
            Some((id, limits))
        })
        .collect();
    for g in &mut grants {
        if let Some(pid) = g
            .get("parent_grant_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
        {
            if let Some(parent_limits) = by_id.get(&pid) {
                if let Some(child_limits) =
                    g.get_mut("budget_limits").and_then(Value::as_object_mut)
                {
                    for k in parent_limits.keys() {
                        child_limits.entry(k.clone()).or_insert_with(|| json!(0));
                    }
                }
            }
        }
    }
    let m = &src.manifest;
    Ok(json!({
        "schema_version": "1.0",
        "profile": PROFILE,
        "org_id": src.org,
        "disclosure_id": format!("dsc_{}",hex::encode(random)),
        "task_id": m.task_id,
        "exported_at": at,
        "software_version": env!("CARGO_PKG_VERSION"),
        "source_manifest_digest": m.manifest_digest,
        "source_chain_head": m.chain.as_ref().map(|c|&c.head),
        "grant_lineage": grants,
        "outcomes": outcomes,
    }))
}

pub(super) fn sign(mut unsigned: Value, key_id: &str, key: &SigningKey) -> Check<Vec<u8>> {
    let digest = Digest::sha256(&digest_input(unsigned.clone())?);
    let sig = key.sign(message(&digest).as_bytes());
    unsigned["disclosure_digest"] = json!(digest);
    unsigned["signature"] = json!({"key_id":key_id,"ed25519_hex":hex::encode(sig.to_bytes())});
    canonical::bytes(&unsigned).map_err(|_| INVALID)
}

/// Export a disclosure with a local hex seed whose public key must match the named signer.
pub fn export_counterparty(
    dir: &Path,
    trust: &Path,
    history: &Path,
    at: Instant,
    key_id: &str,
    seed_file: &Path,
    out: &Path,
) -> Result<(), &'static str> {
    let src = source(dir, trust, history, at)?;
    external(dir, seed_file)?;
    let public = src.trust.key(&src.org, key_id, PROFILE)?;
    let unsigned = project(&src, at)?;
    disclosure::decode(&unsigned)?.assess()?;
    let text = Zeroizing::new(bundle::read_bounded(seed_file, 66).map_err(|_| IO)?);
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim_ascii(), seed.as_mut()).map_err(|_| "invalid signing seed")?;
    let key = SigningKey::from_bytes(&seed);
    if key.verifying_key() != public {
        return Err("key_untrusted");
    }
    let bytes = sign(unsigned, key_id, &key)?;
    if bytes.len() as u64 > bundle::RECORD_LIMIT {
        return Err(LIMIT);
    }
    publish(out, &bytes)
}
