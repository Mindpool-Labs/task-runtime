//! Exercise the full offline path with signed policy and action evidence.
mod common;
use common::*;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use task_runtime_conformance::{
    ocsf::export_ocsf,
    verifier::counterparty::{export_counterparty, verify_counterparty},
};
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::{canonical, records::grant::AuthorityGrant};
use task_runtime_runtime::export::{signing_input, BundleManifest, ManifestSignature};
use task_runtime_store::{entry_hash, row_digest, EntryHash};

fn write(path: &Path, v: &Value) {
    fs::write(path, canonical::bytes(v).unwrap()).unwrap()
}

fn governed_bundle(dir: &Path, marked: bool) {
    let bundle = copy_bundle("signed-dispatch", dir);
    let key = SigningKey::from_bytes(&[27; 32]);
    let org = "org_00000000000000000000000000000001";
    let unit = "ou_00000000000000000000000000000001";
    let mut trust = String::new();
    for purpose in ["bundle_manifest", "counterparty_disclosure"] {
        trust.push_str(&format!("[[trusted_signers]]\norg_id=\"{org}\"\nkey_id=\"local\"\npurpose=\"{purpose}\"\ned25519_pub_hex=\"{}\"\n",hex::encode(key.verifying_key().as_bytes())));
    }
    fs::write(dir.join("trust"), trust).unwrap();
    fs::write(dir.join("seed"), hex::encode([27u8; 32])).unwrap();
    let path = |kind: &str| bundle.join(format!("records/{kind}/000001.json"));
    let mut grant: AuthorityGrant = serde_json::from_value(read_json(&path("grants"))).unwrap();
    grant.org_unit_id = Some(unit.into());
    grant.grant_digest = grant.digest().unwrap();
    write(&path("grants"), &json!(grant));
    let mut action = read_json(&path("actions"));
    action["grant_ref"]["digest"] = json!(grant.grant_digest);
    let mut receipt = read_json(&path("receipts"));
    if !marked {
        action["dispatch_started_at"] = Value::Null;
        action["dispatch_authority_snapshot"] = Value::Null;
    }
    action["state"] = json!("ReconcileNeeded");
    receipt["outcome_state"] = json!("unknown");
    write(&path("actions"), &action);
    write(&path("receipts"), &receipt);
    let mut prev = EntryHash::genesis();
    let mut bytes = vec![];
    for line in fs::read_to_string(bundle.join("chain.jsonl"))
        .unwrap()
        .lines()
    {
        let mut row: Value = serde_json::from_str(line).unwrap();
        let entry = &mut row["entry"];
        let kind = entry["kind"].as_str().unwrap().to_owned();
        if !marked && kind == "action.dispatch-marked" {
            continue;
        }
        if matches!(
            kind.as_str(),
            "action.dispatch-marked" | "action.intent-recorded"
        ) {
            entry["details"] = json!({"org_policy_revision":if kind=="action.dispatch-marked"{2}else{1},"org_policy_digest":grant.policy_digest,"org_unit_id":unit,"org_budget_ceiling":100,
 "satisfied_threshold_ids":["tr_00000000000000000000000000000001"],"approver_person_subjects":["person-private","second-private"]});
        }
        if kind == "action.succeeded" {
            entry["kind"] = json!("action.reconcile-needed");
            entry["reason"] = json!("ORG_UNIT_FROZEN");
        }
        if kind == "receipt.recorded" {
            entry["reason"] = json!("ORG_THRESHOLD_UNSATISFIED");
        }
        let table = entry["object"]["kind"].as_str().unwrap().to_owned();
        if matches!(
            kind.as_str(),
            "grant.issued" | "action.succeeded" | "receipt.recorded"
        ) {
            entry["object_digest"] = json!(row_digest(read_json(&path(&table)), &table).unwrap());
        }
        let hash = entry_hash(&prev, &serde_json::from_value(entry.clone()).unwrap()).unwrap();
        row["prev_hash"] = json!(prev.to_string());
        row["hash"] = json!(hash.to_string());
        prev = hash;
        bytes.extend(canonical::bytes(&row).unwrap());
        bytes.push(b'\n');
    }
    fs::write(bundle.join("chain.jsonl"), bytes).unwrap();
    reseal(&bundle);
    let file = bundle.join("manifest.json");
    let mut manifest: BundleManifest = serde_json::from_value(read_json(&file)).unwrap();
    manifest.signature = Some(ManifestSignature {
        key_id: "local".into(),
        ed25519_hex: hex::encode(
            key.sign(&signing_input(&manifest.manifest_digest))
                .to_bytes(),
        ),
    });
    fs::write(file, manifest.to_bytes().unwrap()).unwrap();
    fs::rename(bundle, dir.join("source")).unwrap();
}

// Optional independent schema validation with the published schema directory.
fn schemas(dir: &Path) {
    if let Some(root) = std::env::var_os("OAGS_SCHEMA_DIR") {
        assert!(Command::new("python3").args(["-c",r#"
import json, pathlib, sys, jsonschema
root = pathlib.Path(sys.argv[1])
for name, schema in [('proof','counterparty-disclosure'),('report','counterparty-proof-report'),('events','ocsf-v1.3-governance-event')]:
    validator = jsonschema.Draft202012Validator(json.loads((root/(schema+'.schema.json')).read_text()))
    for line in pathlib.Path(name).read_text().splitlines():
        validator.validate(json.loads(line))
"#]).arg(root).current_dir(dir).status().unwrap().success());
    }
}

#[test]
fn verified_policy_attribution_and_uncertain_outcome() {
    for marked in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        governed_bundle(dir, marked);
        let bundle = dir.join("source");
        let trust = dir.join("trust");
        let history = fixtures().join("trust/status-history.json");
        let at = instant("2026-10-31T12:00:00.000+00:00");
        let proof = dir.join("proof");
        export_counterparty(
            &bundle,
            &trust,
            &history,
            at,
            "local",
            &dir.join("seed"),
            &proof,
        )
        .unwrap();
        let report = verify_counterparty(&proof, &trust, None);
        assert_eq!(report.exit_status(), 0);
        write(&dir.join("report"), &json!(report));
        let v = read_json(&proof);
        let o = &v["outcomes"][0];
        assert_eq!(
            o["policy_check_stage"],
            if marked {
                "commit_marker"
            } else {
                "intent_recorded"
            }
        );
        assert_eq!(
            o["org_policy"]["policy_revision"],
            if marked { 2 } else { 1 }
        );
        assert_eq!(o["approver_count"], 2);
        assert_eq!(o["runtime_outcome"], "reconcile_needed");
        assert!(!v.to_string().contains("private"));
        export_ocsf(&bundle, &trust, &history, at, &dir.join("events")).unwrap();
        let text = fs::read_to_string(dir.join("events")).unwrap();
        let events: Vec<Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert!(!text.contains("private"));
        for (kind, level) in [("policy_freeze", 5), ("threshold_block", 4)] {
            assert!(events
                .iter()
                .any(|e| e["finding_info"]["types"] == json!([kind])
                    && e["severity_id"] == level
                    && e["type_uid"] == 200401));
        }
        assert!(events
            .iter()
            .any(|e| e["unmapped"]["chain_seq"] == 25 && e["status_id"] == 99));
        for e in events {
            assert_eq!(
                e["metadata"],
                json!({"version":"1.3.0","product":{"name":"Task Runtime","vendor_name":"OAGS"}})
            );
            assert_eq!(e["unmapped"].as_object().unwrap().len(), 6);
            assert_eq!(
                e["unmapped"]["source_manifest_digest"],
                v["source_manifest_digest"]
            );
            assert_eq!(
                e["unmapped"]["verification_status"],
                "cryptographically_verified"
            );
            assert_eq!(e["unmapped"]["evidence_source"], "local_verified_bundle");
        }
        schemas(dir);

        // A signer can attest to a contradictory count. Check it after signature verification.
        let mut changed = v;
        changed["outcomes"][0]["approver_count"] = json!(1);
        let fields = changed.as_object_mut().unwrap();
        fields.remove("signature");
        fields.remove("disclosure_digest");
        let domain = "oags.counterparty-disclosure.v1";
        changed["domain"] = json!(domain);
        let digest =
            task_runtime_core::digest::Digest::sha256(&canonical::bytes(&changed).unwrap());
        changed.as_object_mut().unwrap().remove("domain");
        let signature =
            SigningKey::from_bytes(&[27; 32]).sign(format!("{domain}\n{digest}").as_bytes());
        changed["disclosure_digest"] = json!(digest);
        changed["signature"] =
            json!({"key_id":"local","ed25519_hex":hex::encode(signature.to_bytes())});
        write(&dir.join("contradiction"), &changed);
        let invalid = verify_counterparty(&dir.join("contradiction"), &trust, None);
        assert_eq!(invalid.exit_status(), 2);
        assert_eq!(
            json!(invalid)["diagnostics"],
            json!(["approver_count_mismatch"])
        );
    }
}
