//! Deterministic OCSF 1.3.0 events from verified local evidence.
use crate::verifier::{
    bundle::Parsed,
    chain::Row,
    counterparty::{method, outcome, publish, source, Source},
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};
use task_runtime_core::{
    canonical,
    instant::Instant,
    records::action_intent::{ActionIntent, ActionState},
};

fn api(action: &ActionIntent, status: u8) -> Value {
    json!({
        "category_uid": 6,
        "class_uid": 6003,
        "activity_id": 99,
        "type_uid": 600399,
        "severity_id": 1,
        "status_id": status,
        "actor": {"user":{"uid":action.grant_ref.id}},
        "api": {"operation":action.method},
        "src_endpoint": {"uid":action.task_id},
    })
}

fn finding(row: &Row) -> Option<Value> {
    let (kind, severity) = match (row.entry.kind.as_str(), row.entry.reason.as_deref()) {
        ("policy.freeze" | "policy.frozen", _) | (_, Some("ORG_UNIT_FROZEN")) => {
            ("policy_freeze", 5)
        }
        ("threshold.blocked" | "policy.threshold-blocked", _)
        | (_, Some("ORG_THRESHOLD_UNSATISFIED")) => ("threshold_block", 4),
        _ => return None,
    };
    Some(json!({
        "category_uid": 2,
        "class_uid": 2004,
        "activity_id": 1,
        "type_uid": 200401,
        "severity_id": severity,
        "finding_info": {
            "uid": format!("finding_{}", row.seq),
            "title": "Policy violation",
            "types": [kind],
        },
    }))
}

fn events(src: &Source, row: &Row) -> Result<Vec<Value>, &'static str> {
    let entry = &row.entry;
    let record = src.records.iter().find(|r| r.entry.object == entry.object);
    let parsed = record.map(|r| &r.parsed);
    let mut policy = None;
    let mut events: Vec<_> = finding(row).into_iter().collect();
    let activity = match (entry.kind.as_str(), parsed) {
        ("grant.issued" | "grant.revoked", Some(Parsed::Grant(g))) => {
            let privileges: BTreeSet<_> = g.actions.iter().collect();
            if privileges.is_empty() || !privileges.iter().all(|a| method(a)) {
                return Err("unsupported privileges");
            }
            let activity = if entry.kind == "grant.issued" { 1 } else { 2 };
            policy = Some(&g.policy_digest);
            Some(json!({
                "category_uid": 3,
                "class_uid": 3005,
                "activity_id": activity,
                "type_uid": 300500+activity,
                "severity_id": 1,
                "status_id": 1,
                "actor": {"user":{"uid":g.org_id}},
                "user": {"uid":g.grant_id},
                "privileges": privileges,
            }))
        }
        (
            "action.intent-recorded"
            | "action.dispatch-marked"
            | "action.denied"
            | "action.failed"
            | "action.cancelled",
            Some(Parsed::Action(a)),
        ) => {
            policy = Some(&a.policy_ref.digest);
            Some(api(
                a,
                match entry.kind.as_str() {
                    "action.denied" | "action.failed" => 2,
                    _ => 99,
                },
            ))
        }
        ("receipt.recorded" | "receipt.updated", Some(Parsed::Receipt(r))) => {
            let (_, a) = src.action(&r.action_id, &r.attempt_id)?;
            policy = Some(&a.policy_ref.digest);
            let status = if record.is_some_and(|record| record.entry.entry_seq == Some(row.seq)) {
                match outcome(a.state, r) {
                    "succeeded" => 1,
                    "failed" | "denied" => 2,
                    _ => 99,
                }
            } else {
                99
            };
            Some(api(a, status))
        }
        (_, Some(Parsed::Action(a)))
            if a.state == ActionState::ReconcileNeeded
                && entry.kind == "action.reconcile-needed" =>
        {
            policy = Some(&a.policy_ref.digest);
            Some(api(a, 99))
        }
        _ => None,
    };
    events.extend(activity);
    for event in &mut events {
        event["metadata"] =
            json!({"version":"1.3.0","product":{"name":"Task Runtime","vendor_name":"OAGS"}});
        event["time"] = json!(entry.at.unix_ms());
        event["unmapped"] = json!({
            "oags_bundle_id": src.manifest.bundle_id,
            "source_manifest_digest": src.manifest.manifest_digest,
            "policy_digest": policy,
            "chain_seq": row.seq,
            "evidence_source": "local_verified_bundle",
            "verification_status": "cryptographically_verified",
        });
    }
    Ok(events)
}

/// Verify the source before writing any events. Emit one canonical JSON line per event in chain order.
pub fn export_ocsf(
    dir: &Path,
    trust: &Path,
    history: &Path,
    at: Instant,
    out: &Path,
) -> Result<(), &'static str> {
    let src = source(dir, trust, history, at)?;
    let mut bytes = Vec::new();
    for row in &src.rows {
        for value in events(&src, row)? {
            bytes.extend(canonical::bytes(&value).map_err(|_| "invalid event")?);
            bytes.push(b'\n');
        }
    }
    publish(out, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconciliation_does_not_backdate_success() {
        let dir = tempfile::tempdir().unwrap();
        let trust = dir.path().join("trust");
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        std::fs::write(
            &trust,
            r#"[[trusted_signers]]
org_id="org_00000000000000000000000000000001"
key_id="audit-key-1"
purpose="bundle_manifest"
ed25519_pub_hex="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
"#,
        )
        .unwrap();
        let mut src = source(
            &fixtures.join("bundles/signed-dispatch"),
            &trust,
            &fixtures.join("trust/status-history.json"),
            Instant::parse("2026-10-31T12:00:00.000+00:00").unwrap(),
        )
        .unwrap();
        let mut row = src.rows.remove(
            src.rows
                .iter()
                .position(|r| r.entry.kind == "receipt.recorded")
                .unwrap(),
        );
        row.seq -= 1;
        assert_eq!(events(&src, &row).unwrap()[0]["status_id"], 99);
        row.seq += 1;
        row.entry.kind = "receipt.updated".into();
        assert_eq!(events(&src, &row).unwrap()[0]["status_id"], 1);
        let mut grant = src.rows.remove(
            src.rows
                .iter()
                .position(|r| r.entry.kind == "grant.issued")
                .unwrap(),
        );
        grant.entry.kind = "grant.revoked".into();
        assert_eq!(events(&src, &grant).unwrap()[0]["type_uid"], 300502);
    }
}
