//! Offline disclosure, scoped trust and verified inputs for local exports.
mod disclosure;
mod export;
pub use export::export_counterparty;

use super::{
    bundle::{self, Parsed, Record},
    chain::Row,
    report::AxisResult,
    trust, Anchor, VerifierInputs,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::Write, path::Path};
use task_runtime_core::ed25519::{Signature, VerifyingKey};
use task_runtime_core::{
    canonical, digest::Digest, ids::Id, instant::Instant, profile::validate_public_key,
};
use task_runtime_runtime::export::BundleManifest;

const PROFILE: &str = "counterparty_disclosure";
const DOMAIN: &str = "oags.counterparty-disclosure.v1";
const IO: &str = "io_or_symlink_fault";
const LIMIT: &str = "resource_limit_exceeded";
const INVALID: &str = "canonical_mismatch";
type Check<T> = Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    trusted_signers: Vec<Signer>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signer {
    org_id: Id,
    key_id: String,
    purpose: String,
    ed25519_pub_hex: String,
}

fn token(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}
pub(crate) fn method(s: &str) -> bool {
    if s == "merge" {
        return true;
    }
    let mut parts = s.split('.');
    matches!((parts.next(),parts.next(),parts.next(),parts.next()),(Some("mcp"),Some(service),Some(op),None) if token(service,32)&&token(op,32))
}
fn read(path: &Path) -> Check<Vec<u8>> {
    bundle::read_bounded(path, bundle::RECORD_LIMIT).map_err(|e| match e {
        super::Hard::Input(s) if s.ends_with("larger than 1048576 bytes") => LIMIT,
        _ => IO,
    })
}
impl Trust {
    fn load(path: &Path) -> Check<Self> {
        let bytes = read(path)?;
        let store: Self =
            toml::from_str(std::str::from_utf8(&bytes).map_err(|_| IO)?).map_err(|_| IO)?;
        let mut seen = BTreeSet::new();
        for s in &store.trusted_signers {
            if s.org_id.prefix() != "org"
                || !token(&s.key_id, 64)
                || !matches!(s.purpose.as_str(), PROFILE | "bundle_manifest")
                || !seen.insert((&s.org_id, &s.key_id, &s.purpose))
            {
                return Err(IO);
            }
        }
        Ok(store)
    }
    fn key(&self, org: &Id, key: &str, purpose: &str) -> Check<VerifyingKey> {
        let mut failure = "key_untrusted";
        for s in self.trusted_signers.iter().filter(|s| s.key_id == key) {
            if s.org_id != *org {
                if failure == "key_untrusted" {
                    failure = "org_mismatch"
                }
                continue;
            }
            if s.purpose != purpose {
                failure = "purpose_mismatch";
                continue;
            }
            return validate_public_key(&s.ed25519_pub_hex).map_err(|_| "key_untrusted");
        }
        Err(failure)
    }
}

pub(crate) struct Source {
    pub manifest: BundleManifest,
    pub records: Vec<Record>,
    pub rows: Vec<Row>,
    org: Id,
    trust: Trust,
}

fn external(dir: &Path, file: &Path) -> Check<()> {
    if file
        .canonicalize()
        .map_err(|_| IO)?
        .starts_with(dir.canonicalize().map_err(|_| IO)?)
    {
        return Err(IO);
    }
    Ok(())
}

pub(crate) fn source(dir: &Path, trust: &Path, history: &Path, at: Instant) -> Check<Source> {
    external(dir, trust)?;
    external(dir, history)?;
    let trust = Trust::load(trust)?;
    let mut errors = vec![];
    let loaded = bundle::load_limited(dir, &mut errors, 254, true);
    if !errors.is_empty() {
        return Err("invalid bundle input");
    }
    let m = loaded.manifest.as_ref().ok_or(IO)?;
    let mut tasks = loaded.records.iter().filter_map(|r| match &r.parsed {
        Parsed::Task(t) => Some(t),
        _ => None,
    });
    let task = tasks.next().ok_or(IO)?;
    if tasks.next().is_some() || task.task_id != m.task_id || m.task_id.prefix() != "task" {
        return Err("ambiguous task");
    }
    let org = task.org_id.clone();
    for r in &loaded.records {
        match &r.parsed {
            Parsed::Action(a)
                if a.org_id != org
                    || a.task_id != m.task_id
                    || !method(&a.method)
                    || !loaded.records.iter().any(|r| {
                        matches!(&r.parsed,Parsed::Grant(g) if
                    g.grant_id==a.grant_ref.id && g.grant_version==a.grant_ref.version &&
                    g.grant_digest==a.grant_ref.digest && g.policy_digest==a.policy_ref.digest)
                    }) =>
            {
                return Err("invalid action")
            }
            Parsed::Grant(g)
                if g.grant_id.prefix() != "grt"
                    || g.org_id != org
                    || g.task_id != m.task_id
                    || g.lineage
                        .as_ref()
                        .is_some_and(|l| l.depth > 8 || l.lineage_path.len() > 9) =>
            {
                return Err("invalid grant")
            }
            _ => (),
        }
    }
    let sig = m.signature.as_ref().ok_or("signature_missing")?;
    let key = trust.key(&org, &sig.key_id, "bundle_manifest")?;
    let keys = trust::KeyStore([(sig.key_id.clone(), hex::encode(key.as_bytes()))].into());
    let inputs = VerifierInputs {
        evaluation_time: at,
        trust_store: None,
        status_history: Some(history.into()),
        verifier_policy: None,
        expected_head: None,
    };
    let (report, rows) = super::evaluate(&loaded, &inputs, errors, Some(keys));
    if report.exit_status != 0
        || report.signature.result != AxisResult::Valid
        || report.key_trust.result != AxisResult::Valid
    {
        return Err("source verification failed");
    }
    let src = Source {
        manifest: loaded.manifest.ok_or(IO)?,
        records: loaded.records,
        rows,
        org,
        trust,
    };
    for record in &src.records {
        if let Parsed::Receipt(r) = &record.parsed {
            let (_, action) = src.action(&r.action_id, &r.attempt_id)?;
            if action.operation_id != r.operation_id {
                return Err("receipt operation mismatch");
            }
        }
    }
    Ok(src)
}

/// Create an exclusive temporary file, then publish the complete file without replacement.
pub(crate) fn publish(path: &Path, bytes: &[u8]) -> Check<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new("."))).map_err(|_| IO)?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| IO)?;
    file.persist_noclobber(path).map_err(|_| IO)?;
    Ok(())
}

fn digest_input(mut unsigned: Value) -> Check<Vec<u8>> {
    unsigned["domain"] = json!(DOMAIN);
    canonical::bytes(&unsigned).map_err(|_| INVALID)
}
fn message(digest: &Digest) -> String {
    format!("{DOMAIN}\n{digest}")
}

/// A closed verification report. The process status is separate from its JSON representation.
#[derive(Serialize)]
#[serde(transparent)]
pub struct CounterpartyVerificationReport(Value);
impl CounterpartyVerificationReport {
    /// The process status associated with this verdict.
    pub fn exit_status(&self) -> u8 {
        match self.0["verdict"].as_str() {
            Some("signer_attested") => 0,
            Some("invalid") => 2,
            Some("untrusted_key") => 3,
            Some("unsupported_version") => 4,
            Some("attenuation_unverified") => 7,
            _ => 5,
        }
    }
}

/// Verify a canonical disclosure with an external signer and optional chain anchor.
pub fn verify_counterparty(
    path: &Path,
    trust: &Path,
    expected: Option<&Anchor>,
) -> CounterpartyVerificationReport {
    let mut report = json!({
        "schema_version": "1.0",
        "profile": PROFILE,
        "org_id": null,
        "verdict": "invalid",
        "signer_key_id": null,
        "signer_key_fingerprint": null,
        "completeness": "unknown",
        "revocation_freshness": "unknown_offline",
        "threshold_attestation": "signer_attested",
        "expected_head_matched": null,
        "source_manifest_digest": null,
        "source_chain_head": null,
        "outcomes": [],
        "diagnostics": [],
    });
    if let Err(reason) = verify(path, trust, expected, &mut report) {
        report["diagnostics"] = json!([reason]);
        report["verdict"] = json!(match reason {
            IO | LIMIT => "fault",
            "key_untrusted" | "org_mismatch" | "purpose_mismatch" => "untrusted_key",
            "unsupported_version" => "unsupported_version",
            _ => "invalid",
        });
    }
    CounterpartyVerificationReport(report)
}

fn verify(path: &Path, trust: &Path, expected: Option<&Anchor>, report: &mut Value) -> Check<()> {
    let bytes = read(path)?;
    bundle::check_depth(&bytes).map_err(|_| LIMIT)?;
    let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    if canonical::bytes(&value).map_err(|_| INVALID)? != bytes {
        return Err(INVALID);
    }
    if value["schema_version"].as_str().is_some_and(|v| v != "1.0") {
        return Err("unsupported_version");
    }
    let obj = value.as_object_mut().ok_or(INVALID)?;
    let sig = obj
        .remove("signature")
        .filter(|s| !s.is_null())
        .ok_or("signature_missing")?;
    let key_id = sig["key_id"]
        .as_str()
        .filter(|s| token(s, 64))
        .ok_or("signature_invalid")?;
    let text = sig["ed25519_hex"].as_str().ok_or("signature_invalid")?;
    if sig.as_object().is_none_or(|s| s.len() != 2)
        || text.len() != 128
        || text.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err("signature_invalid");
    }
    let signature = Signature::from_slice(&hex::decode(text).map_err(|_| "signature_invalid")?)
        .map_err(|_| "signature_invalid")?;
    let claimed = obj.remove("disclosure_digest").ok_or("digest_mismatch")?;
    let unsigned = disclosure::decode(&value)?;
    let digest = Digest::sha256(&digest_input(value)?);
    if claimed != json!(digest) {
        return Err("digest_mismatch");
    }
    report["org_id"] = json!(unsigned.org_id);
    report["signer_key_id"] = json!(key_id);
    let key = Trust::load(trust)?.key(&unsigned.org_id, key_id, PROFILE)?;
    key.verify_strict(message(&digest).as_bytes(), &signature)
        .map_err(|_| "signature_invalid")?;
    report["signer_key_fingerprint"] = json!(Digest::sha256(key.as_bytes()));
    report["source_manifest_digest"] = json!(unsigned.source_manifest_digest);
    report["source_chain_head"] = json!(unsigned.source_chain_head);
    if let Some(anchor) = expected {
        let matched =
            report["source_chain_head"] == json!({"seq":anchor.seq,"hash":anchor.hash.to_string()});
        report["expected_head_matched"] = json!(matched);
        if !matched {
            return Err("expected_head_mismatch");
        }
    }
    let (outcomes, diagnostics) = unsigned.assess()?;
    report["verdict"] = json!(if diagnostics.is_empty() {
        "signer_attested"
    } else {
        "attenuation_unverified"
    });
    report["diagnostics"] = json!(diagnostics);
    report["outcomes"] = json!(outcomes);
    Ok(())
}

#[cfg(test)]
mod tests;

pub(crate) use export::outcome;
impl Source {
    pub(crate) fn action(
        &self,
        id: &Id,
        attempt: &Id,
    ) -> Check<(
        &Record,
        &task_runtime_core::records::action_intent::ActionIntent,
    )> {
        self.records
            .iter()
            .find_map(|r| match &r.parsed {
                Parsed::Action(a) if &a.action_id == id && &a.attempt_id == attempt => {
                    Some((r, a.as_ref()))
                }
                _ => None,
            })
            .ok_or("missing attempt")
    }
}
