//! The evidence bundle of one task: its files, its chain, its redaction, its signature, and the
//! refusals that leave nothing behind.

mod support;

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use support::*;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::ed25519::{Signature, VerifyingKey};
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::profile::{decide_acceptance, ProvenanceDecision};
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::export::{
    redacted_nonce, signing_input, BundleManifest, EvidenceBundle, ExportOptions, RedactionClass,
};
use task_runtime_runtime::restore::restore_state;
use task_runtime_runtime::runtime::{Principal, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_store::{
    entry_hash, DecisionRequest, EntryHash, EvidenceEntry, KeyPart, ObjectKind, ObjectRef, Store,
};

/// The audit consumer of the first organization, in the fixture role map.
const AUDIT: u32 = 1007;
/// An audit consumer and an issuer of the other organization, added by `other_org_roles`.
const OTHER_AUDIT: u32 = 1010;
const OTHER_ISSUER: u32 = 1011;
/// The seed of the first test key of RFC 8032, and its public key.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SEED_REF: &str = "bundle-seed";

/// A test that drops a state-directory lock and takes it again runs alone, as in the lock tests.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn audit() -> Principal {
    principal(AUDIT)
}

fn unsigned() -> ExportOptions {
    ExportOptions {
        redaction_class: RedactionClass::Default,
        sign_with: None,
    }
}

fn signed() -> ExportOptions {
    ExportOptions {
        redaction_class: RedactionClass::Default,
        sign_with: Some("audit-key-1".to_owned()),
    }
}

fn bundles(h: &Harness) -> PathBuf {
    let dir = h.dir.path().join("bundles");
    std::fs::create_dir_all(&dir).expect("the bundles directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
        .expect("the mode of the bundles directory");
    dir
}

/// The directory of the first organization below the export directory.
fn org_dir(h: &Harness) -> PathBuf {
    bundles(h).join(ORG)
}

fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("the directory reads")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    found.sort();
    found
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("the path exists")
        .permissions()
        .mode()
        & 0o777
}

/// Every file below `dir`, by relative path.
fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).expect("the directory reads") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let relative = path
                    .strip_prefix(dir)
                    .expect("inside")
                    .to_string_lossy()
                    .into_owned();
                found.insert(relative, std::fs::read(&path).expect("the file reads"));
            }
        }
    }
    found
}

fn directories_of(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).expect("the directory reads") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                found.push(path.clone());
                stack.push(path);
            }
        }
    }
    found
}

fn manifest_in(dir: &Path) -> BundleManifest {
    serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).expect("the manifest reads"))
        .expect("the manifest parses")
}

fn json_of(dir: &Path, path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join(path)).expect("the file reads"))
        .expect("the file is JSON")
}

/// One line of the chain file.
struct Line {
    seq: u64,
    prev: String,
    hash: String,
    entry: EvidenceEntry,
}

fn chain_of(dir: &Path) -> Vec<Line> {
    let text = std::fs::read_to_string(dir.join("chain.jsonl")).expect("the chain reads");
    assert!(text.ends_with('\n'), "every line ends with a line feed");
    text.lines()
        .map(|line| {
            let raw: Value = serde_json::from_str(line).expect("a line is JSON");
            assert_eq!(
                canonical::bytes(&raw).expect("canonical"),
                line.as_bytes(),
                "a line holds RFC 8785 bytes"
            );
            let object = raw.as_object().expect("a line is an object");
            let mut members: Vec<&str> = object.keys().map(String::as_str).collect();
            members.sort_unstable();
            assert_eq!(
                members,
                ["entry", "hash", "prev_hash", "seq"],
                "every line holds a whole entry and nothing else"
            );
            Line {
                seq: raw["seq"].as_u64().expect("a seq"),
                prev: raw["prev_hash"].as_str().expect("a prev").to_owned(),
                hash: raw["hash"].as_str().expect("a hash").to_owned(),
                entry: serde_json::from_value(raw["entry"].clone()).expect("an entry"),
            }
        })
        .collect()
}

/// The digest that the store forms for a row of a kind, from the bytes of the record file.
fn row_digest(kind: &str, bytes: &[u8]) -> Digest {
    let domain = match kind {
        "acceptances" => "task-runtime.record.execution-profile-acceptance".to_owned(),
        "admission_evidence" => "task-runtime.record.execution-admission-evidence".to_owned(),
        "leases" => "task-runtime.record.execution-lease".to_owned(),
        other => format!("task-runtime.row.{other}"),
    };
    let mut value: Value = serde_json::from_slice(bytes).expect("a record is JSON");
    value
        .as_object_mut()
        .expect("a record is an object")
        .insert("domain".to_owned(), json!(domain));
    Digest::sha256(&canonical::bytes(&value).expect("canonical"))
}

fn kind_counts(manifest: &BundleManifest) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for record in &manifest.records {
        *counts
            .entry(record.object.kind.as_str().to_owned())
            .or_insert(0) += 1;
    }
    counts
}

/// A task that ran one approved dispatch to the fake target.
async fn dispatched(
    n: u32,
) -> (
    Fixture,
    task_runtime_core::records::action_intent::ActionIntent,
) {
    let f = plain(n).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the dispatch succeeds");
    (f, attempt)
}

fn write_seed(h: &Harness, text: &str) {
    write_secret(&h.dir.path().join("secrets"), SEED_REF, text);
}

async fn export(f: &Fixture, name: &str, options: ExportOptions) -> EvidenceBundle {
    f.h.runtime
        .export_evidence(&audit(), &task_id(f.n), name, options)
        .await
        .expect("the export succeeds")
}

fn role_map_with_other_org() -> String {
    let text = std::fs::read_to_string(fixture("config/role-map.toml")).expect("role map");
    format!(
        "{text}\n[[entries]]\nuid = {OTHER_AUDIT}\nroles = [\"audit_consumer\"]\nperson_subject = \"local:operator-10\"\norg_ids = [\"{OTHER_ORG}\"]\n\n[[entries]]\nuid = {OTHER_ISSUER}\nroles = [\"issuer\"]\nperson_subject = \"local:operator-11\"\norg_ids = [\"{OTHER_ORG}\"]\n"
    )
}

// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_task_that_ran_an_approved_dispatch_exports_every_row_it_owns() {
    let (f, attempt) = dispatched(1).await;

    let bundle = export(&f, "one", unsigned()).await;

    let manifest = &bundle.manifest;
    assert_eq!(manifest, &manifest_in(&bundle.path));
    assert_eq!(manifest.task_id, task_id(1));
    let counts = kind_counts(manifest);
    let admin = &f.h.admin;
    let (task, attempts, approvals, grants, contexts, admissions, leases) = admin
        .read(|tx| {
            let id = task_id(1);
            Ok((
                tx.get_task(&id)?.expect("the task"),
                tx.list_task_attempts(&id)?,
                tx.list_task_approvals(&id)?,
                tx.list_task_grants(&id)?,
                tx.list_context_refs(&id)?,
                tx.list_task_admission_evidence(&id)?,
                tx.list_task_leases(&id)?,
            ))
        })
        .expect("the rows read");
    let acceptances = admin
        .read(|tx| {
            let reference = task.execution_profile_ref.clone().expect("a profile");
            tx.list_acceptances(&reference.id, &reference.version)
        })
        .expect("the acceptances read");
    let expected = |kind: &str| counts.get(kind).copied().unwrap_or(0);
    assert_eq!(expected("tasks"), 1);
    assert_eq!(expected("actions"), attempts.len());
    assert_eq!(expected("actions"), 1);
    assert_eq!(expected("receipts"), 1);
    assert_eq!(expected("approvals"), approvals.len());
    assert_eq!(expected("approvals"), 1);
    assert_eq!(expected("grants"), grants.len());
    assert_eq!(expected("context_refs"), contexts.len());
    assert_eq!(expected("placements"), 0);
    assert_eq!(expected("admission_evidence"), admissions.len());
    assert_eq!(expected("admission_evidence"), 1);
    assert_eq!(expected("leases"), leases.len());
    assert_eq!(expected("leases"), 1);
    assert_eq!(expected("profiles"), 1);
    assert_eq!(expected("acceptances"), acceptances.len());
    assert!(!acceptances.is_empty());
    assert_eq!(expected("policies"), 1);
    assert_eq!(counts.values().sum::<usize>(), manifest.records.len());

    let action = manifest
        .records
        .iter()
        .find(|record| record.object.kind == ObjectKind::Actions)
        .expect("an action file");
    assert_eq!(
        action.object.key,
        vec![
            KeyPart::Text(attempt.action_id.as_str().to_owned()),
            KeyPart::Text(attempt.attempt_id.as_str().to_owned())
        ]
    );
    let action_json = json_of(&bundle.path, &action.path);
    assert!(
        action_json["dispatch_authority_snapshot"].is_object(),
        "the dispatch snapshot is in the action record"
    );
    let admission = manifest
        .records
        .iter()
        .find(|record| record.object.kind == ObjectKind::AdmissionEvidence)
        .expect("an admission file");
    let observations = json_of(&bundle.path, &admission.path)["observations"].clone();
    assert!(!observations.as_array().expect("a list").is_empty());
    for observation in observations.as_array().expect("a list") {
        assert!(observation["assurance_origin"].is_string(), "{observation}");
    }
    assert!(manifest
        .records
        .iter()
        .any(|record| record.object.kind == ObjectKind::Leases));
}

#[tokio::test]
async fn every_listed_file_matches_its_digest_and_the_directory_holds_nothing_else() {
    let (f, _) = dispatched(2).await;

    let bundle = export(&f, "two", unsigned()).await;

    let manifest = &bundle.manifest;
    let files = files_of(&bundle.path);
    let mut listed: Vec<String> = manifest
        .records
        .iter()
        .map(|record| record.path.clone())
        .collect();
    listed.extend(["manifest.json".to_owned(), "chain.jsonl".to_owned()]);
    listed.sort();
    assert_eq!(files.keys().cloned().collect::<Vec<_>>(), listed);
    let mut sorted = manifest.records.clone();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(&sorted, &manifest.records, "the records are sorted by path");
    for record in &manifest.records {
        let bytes = &files[&record.path];
        assert_eq!(Digest::sha256(bytes), record.sha256, "{}", record.path);
        assert_eq!(bytes.len() as u64, record.bytes, "{}", record.path);
        assert!(
            !bytes.ends_with(b"\n"),
            "a record has no trailing line feed"
        );
        let value: Value = serde_json::from_slice(bytes).expect("JSON");
        assert_eq!(canonical::bytes(&value).expect("canonical"), *bytes);
    }
    let chain = manifest.chain.as_ref().expect("a chain section");
    assert_eq!(Digest::sha256(&files["chain.jsonl"]), chain.sha256);
    assert_eq!(files["chain.jsonl"].len() as u64, chain.bytes);
    // The digest recomputes, by the library and by hand.
    assert_eq!(manifest.digest().expect("digest"), manifest.manifest_digest);
    let mut preimage: Value =
        serde_json::from_slice(&files["manifest.json"]).expect("the manifest is JSON");
    let object = preimage.as_object_mut().expect("an object");
    object.remove("manifest_digest");
    object.remove("signature");
    object.insert(
        "domain".to_owned(),
        json!("task-runtime.evidence-bundle-manifest"),
    );
    assert_eq!(
        Digest::sha256(&canonical::bytes(&preimage).expect("canonical")),
        manifest.manifest_digest
    );
    assert_eq!(
        files["manifest.json"],
        canonical::bytes(manifest).expect("canonical"),
        "the manifest file holds the canonical bytes"
    );
    assert_eq!(mode_of(&bundle.path), 0o700);
    for directory in directories_of(&bundle.path) {
        assert_eq!(mode_of(&directory), 0o700, "{directory:?}");
    }
    for path in files.keys() {
        assert_eq!(mode_of(&bundle.path.join(path)), 0o600, "{path}");
    }
    assert_eq!(names(&org_dir(&f.h)), ["two"], "no partial directory stays");
    assert_eq!(bundle.path, org_dir(&f.h).join("two"));
    assert_eq!(mode_of(&org_dir(&f.h)), 0o700);
}

#[tokio::test]
async fn the_chain_file_holds_only_whole_rows_about_the_records_of_the_bundle() {
    let (f, _) = dispatched(3).await;

    let bundle = export(&f, "three", unsigned()).await;

    let lines = chain_of(&bundle.path);
    let manifest = &bundle.manifest;
    let chain = manifest.chain.as_ref().expect("a chain section");
    assert_eq!(chain.rows as usize, lines.len());
    let section = serde_json::to_value(chain).expect("the section serializes");
    let mut members: Vec<&str> = section
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(members, ["bytes", "head", "path", "rows", "sha256"]);
    let last = lines.last().expect("a line");
    assert_eq!(chain.head.seq, last.seq);
    assert_eq!(chain.head.hash.to_string(), last.hash);
    // The sequence rises, and two rows with neighbouring numbers are linked. A gap is not marked.
    let mut gaps = 0;
    for pair in lines.windows(2) {
        assert!(pair[1].seq > pair[0].seq);
        if pair[1].seq == pair[0].seq + 1 {
            assert_eq!(pair[1].prev, pair[0].hash, "row {}", pair[1].seq);
        } else {
            gaps += 1;
        }
    }
    assert!(gaps > 0, "rows of other records lie between the rows kept");
    for line in &lines {
        let rehashed = entry_hash(&EntryHash::parse(&line.prev).expect("a hash"), &line.entry)
            .expect("the hash computes");
        assert_eq!(rehashed.to_string(), line.hash, "row {}", line.seq);
        assert_ne!(
            line.entry.object.kind,
            ObjectKind::Policies,
            "a policy row never enters the file"
        );
        // Every row is about a record of the bundle, or about the restore of the database.
        assert!(
            manifest
                .records
                .iter()
                .any(|record| record.object == line.entry.object)
                || line.entry.object.kind == ObjectKind::RestoreEpochs
                || line.entry.object.kind == ObjectKind::Quarantines,
            "row {} is about {:?}",
            line.seq,
            line.entry.object
        );
    }
    // The first row of the file names a record of the task.
    assert!(manifest
        .records
        .iter()
        .any(|record| record.object == lines[0].entry.object));
    // A profile and an acceptance written before the task have rows in the file.
    let first_own = lines
        .iter()
        .find(|line| {
            !matches!(
                line.entry.object.kind,
                ObjectKind::Profiles | ObjectKind::Acceptances
            )
        })
        .expect("an own row")
        .seq;
    for kind in [ObjectKind::Profiles, ObjectKind::Acceptances] {
        let record = manifest
            .records
            .iter()
            .find(|record| record.object.kind == kind)
            .expect("a shared record");
        let seq = record.entry_seq.expect("the file holds a row about it");
        assert!(seq < first_own, "{kind:?} was written before the task");
        assert!(lines.iter().any(|line| line.seq == seq));
    }
    // The row at `entry_seq` is the last whole entry about each record, and it carries the
    // digest of the record file.
    for record in &manifest.records {
        let Some(seq) = record.entry_seq else {
            assert_eq!(
                record.object.kind,
                ObjectKind::Policies,
                "only a policy has no entry: {}",
                record.path
            );
            continue;
        };
        let last = lines
            .iter()
            .rev()
            .find(|line| line.entry.object == record.object)
            .unwrap_or_else(|| panic!("an entry about {}", record.path));
        assert_eq!(last.seq, seq, "{}", record.path);
        let entry = &last.entry;
        assert_eq!(
            entry.object_version, record.object_version,
            "{}",
            record.path
        );
        let bytes = std::fs::read(bundle.path.join(&record.path)).expect("the file reads");
        let recomputed = row_digest(record.object.kind.as_str(), &bytes);
        if record.object.kind == ObjectKind::Approvals {
            assert_ne!(
                entry.object_digest, recomputed,
                "a redacted record does not recompute"
            );
        } else {
            assert_eq!(entry.object_digest, recomputed, "{}", record.path);
        }
    }
    for record in &manifest.records {
        if record.object.kind == ObjectKind::Policies {
            assert_eq!(record.entry_seq, None);
        }
    }
}

#[tokio::test]
async fn a_bundle_holds_nothing_of_another_task_of_another_organization() {
    let revocations = tempfile::tempdir().expect("a directory");
    let revocation_path = revocations.path().join("revocation.json");
    std::fs::write(
        &revocation_path,
        json!({"orgs": {ORG: {"version": 3}, OTHER_ORG: {"version": 1}}, "revoked_grants": []})
            .to_string(),
    )
    .expect("the revocation file");
    let setup = Setup {
        revocation_path: Some(revocation_path),
        ..Setup::default()
    };
    let f = world(4, setup, None, None).await;
    f.h.write_role_map(&role_map_with_other_org());
    std::fs::copy(
        fixture("config/policy-change-review-1.json"),
        f.h.dir
            .path()
            .join("policies")
            .join(format!("{OTHER_ORG}.json")),
    )
    .expect("the policy of the other organization");
    // The second task belongs to the other organization.
    let mut request = create_request(5);
    request.org_id = id(OTHER_ORG);
    f.h.runtime
        .create_task(&principal(OTHER_ISSUER), request)
        .await
        .expect("the second task is created");
    let mut grant = grant_request(5, 5);
    grant.org_id = id(OTHER_ORG);
    grant.subject = "local:operator-11".to_owned();
    f.h.runtime
        .issue_grant(&principal(OTHER_ISSUER), &task_id(5), grant)
        .await
        .expect("the grant is issued");
    f.h.runtime
        .start_task(&principal(OTHER_ISSUER), &task_id(5))
        .await
        .expect("the second task starts");
    let _second_lane = f.lanes.take_lane();
    let other =
        f.h.runtime
            .propose_action(&task_id(5), 1, merge_action(42), "merge_change", "p-5-42")
            .await
            .expect("the second task proposes an action");
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the dispatch succeeds");

    let bundle = export(&f, "four", unsigned()).await;

    let needles = [
        task_id(5).as_str().to_owned(),
        other.action_id.as_str().to_owned(),
        other.attempt_id.as_str().to_owned(),
        "local:operator-11".to_owned(),
        "uid:1011".to_owned(),
        OTHER_ORG.to_owned(),
    ];
    for (path, bytes) in files_of(&bundle.path) {
        let text = String::from_utf8_lossy(&bytes);
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{path} holds {needle}");
        }
    }
    // Rows of the other task lie between the rows of this task, and none of them is in the file.
    let lines = chain_of(&bundle.path);
    let rows =
        f.h.admin
            .evidence_walk(lines[0].seq)
            .expect("the chain walks");
    let about_other: Vec<u64> = rows
        .iter()
        .filter(|row| {
            let text = serde_json::to_string(&row.entry).expect("serializes");
            text.contains(task_id(5).as_str()) || text.contains(other.action_id.as_str())
        })
        .map(|row| row.seq)
        .collect();
    assert!(!about_other.is_empty());
    for seq in about_other {
        assert!(
            lines.iter().all(|line| line.seq != seq),
            "row {seq} is not in the file"
        );
    }
}

#[tokio::test]
async fn the_nonce_the_seed_and_the_target_credential_stay_out_of_every_file() {
    let (f, attempt) = dispatched(6).await;
    write_seed(&f.h, SEED);
    let reference = attempt.approval_ref.clone().expect("an approval");
    let nonce =
        f.h.admin
            .read(|tx| tx.get_approval(&reference.id))
            .expect("reads")
            .expect("the approval")
            .nonce;

    let bundle = export(&f, "six", signed()).await;

    for (path, bytes) in files_of(&bundle.path) {
        for needle in [nonce.as_str(), SEED, "test-credential-value"] {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{path} holds a secret"
            );
        }
    }
    let record = bundle
        .manifest
        .records
        .iter()
        .find(|record| record.object.kind == ObjectKind::Approvals)
        .expect("an approval file");
    let approval = json_of(&bundle.path, &record.path);
    let expected = redacted_nonce(&nonce);
    assert!(expected.starts_with("redacted:sha-256:"));
    assert_eq!(approval["nonce"], json!(expected));
    assert_eq!(approval["binding"]["approval"]["nonce"], json!(expected));
    assert_eq!(bundle.manifest.redaction.class, RedactionClass::Default);
    assert_eq!(bundle.manifest.redaction.records.len(), 1);
    assert_eq!(bundle.manifest.redaction.records[0].path, record.path);
    assert_eq!(
        bundle.manifest.redaction.records[0].members,
        ["/nonce", "/binding/approval/nonce"]
    );
    // The signature fields hold no public key.
    let text = std::fs::read_to_string(bundle.path.join("manifest.json")).expect("reads");
    assert!(!text.contains(PUBLIC));
}

#[tokio::test]
async fn a_signed_manifest_verifies_over_its_tagged_digest_and_not_over_the_bare_one() {
    let (f, _) = dispatched(7).await;
    write_seed(&f.h, SEED);

    let signed_bundle = export(&f, "signed", signed()).await;
    let unsigned_bundle = export(&f, "unsigned", unsigned()).await;

    let manifest = &signed_bundle.manifest;
    let signature = manifest.signature.as_ref().expect("a signature");
    assert_eq!(signature.key_id, "audit-key-1");
    assert_eq!(signature.ed25519_hex.len(), 128);
    assert!(signature
        .ed25519_hex
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let key = VerifyingKey::from_bytes(
        &hex::decode(PUBLIC)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    )
    .expect("a key");
    let bytes: [u8; 64] = hex::decode(&signature.ed25519_hex)
        .expect("hex")
        .try_into()
        .expect("64 bytes");
    let signature = Signature::from_bytes(&bytes);
    let input = signing_input(&manifest.manifest_digest);
    assert_eq!(
        input,
        format!(
            "task-runtime/evidence-bundle/v1\n{}",
            manifest.manifest_digest
        )
        .into_bytes()
    );
    key.verify_strict(&input, &signature)
        .expect("the signature verifies");
    assert!(key
        .verify_strict(manifest.manifest_digest.to_string().as_bytes(), &signature)
        .is_err());
    // The signature is not part of the digest.
    let mut bare = manifest.clone();
    bare.signature = None;
    assert_eq!(bare.digest().expect("digest"), manifest.manifest_digest);
    assert!(unsigned_bundle.manifest.signature.is_none());
    // Apart from the identifier, the time, and the signature, the two manifests are equal, and
    // so are the inputs of their digests.
    let mut signed_form = signed_bundle.manifest.clone();
    let mut unsigned_form = unsigned_bundle.manifest.clone();
    assert_ne!(signed_form.bundle_id, unsigned_form.bundle_id);
    unsigned_form.bundle_id = signed_form.bundle_id.clone();
    unsigned_form.exported_at = signed_form.exported_at;
    signed_form.signature = None;
    assert_eq!(
        unsigned_form.digest().expect("digest"),
        signed_form.digest().expect("digest")
    );
    unsigned_form.manifest_digest = signed_form.manifest_digest.clone();
    assert_eq!(unsigned_form, signed_form);
    let text = std::fs::read_to_string(unsigned_bundle.path.join("manifest.json")).expect("reads");
    assert!(text.contains("\"signature\":null"));
    assert_eq!(
        unsigned_bundle.manifest.digest().expect("digest"),
        unsigned_bundle.manifest.manifest_digest
    );
}

async fn refusal_of(
    runtime: &Runtime,
    who: &Principal,
    task: &Id,
    name: &str,
    options: ExportOptions,
) -> RuntimeError {
    runtime
        .export_evidence(who, task, name, options)
        .await
        .expect_err("the export is refused")
}

#[tokio::test]
async fn a_refused_export_leaves_nothing_at_the_destination() {
    let (f, _) = dispatched(8).await;
    f.h.write_role_map(&role_map_with_other_org());
    let parent = bundles(&f.h);
    let unknown = id("task_000000000000000000000000000000ff");
    let task = task_id(8);
    let refuse = |who: Principal, task: Id, name: &'static str, options: ExportOptions| {
        let runtime = f.h.runtime.clone();
        async move {
            runtime
                .export_evidence(&who, &task, name, options)
                .await
                .expect_err("the export is refused")
                .reason_code
        }
    };

    assert_eq!(
        refuse(principal(ISSUER), task.clone(), "refused", unsigned()).await,
        ReasonCode::AuthRoleDenied,
        "no audit role"
    );
    assert_eq!(
        refuse(principal(OTHER_AUDIT), task.clone(), "refused", unsigned()).await,
        ReasonCode::AuthRoleDenied,
        "another organization"
    );
    assert_eq!(
        refuse(principal(UNMAPPED), task.clone(), "refused", unsigned()).await,
        ReasonCode::AuthPeerUnmapped
    );
    assert_eq!(
        refuse(audit(), unknown, "refused", unsigned()).await,
        ReasonCode::InputAmbiguous,
        "unknown task"
    );
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));

    // An existing destination stays as it is.
    let org = parent.join(ORG);
    std::fs::create_dir(&org).expect("the directory of the organization");
    let dest = org.join("refused");
    std::fs::create_dir(&dest).expect("a directory");
    std::fs::write(dest.join("keep"), b"kept").expect("a file");
    assert_eq!(
        refuse(audit(), task.clone(), "refused", unsigned()).await,
        ReasonCode::InputAmbiguous
    );
    assert_eq!(names(&dest), ["keep"]);
    assert_eq!(std::fs::read(dest.join("keep")).expect("reads"), b"kept");
    std::fs::remove_dir_all(&dest).expect("removed");

    // A pending restore refuses every export.
    std::fs::write(f.h.state_dir.join("restore-pending.json"), b"{}").expect("a marker");
    assert_eq!(
        refuse(audit(), task, "refused", unsigned()).await,
        ReasonCode::QuarantinedRestore
    );
    assert!(names(&org).is_empty(), "{:?}", names(&org));
}

#[tokio::test]
async fn a_key_that_is_not_valid_not_configured_or_not_allowed_is_refused_before_any_secret_read() {
    let (f, _) = dispatched(12).await;
    write_seed(&f.h, SEED);
    let parent = bundles(&f.h);
    let task = task_id(12);
    let long = "a".repeat(65);
    let with = |key: &str| ExportOptions {
        redaction_class: RedactionClass::Default,
        sign_with: Some(key.to_owned()),
    };
    let mut failures = Vec::new();
    for bad in [
        "",
        "Upper",
        "-lead",
        "has space",
        long.as_str(),
        "unknown-key",
    ] {
        let refusal = refusal_of(&f.h.runtime, &audit(), &task, "keyed", with(bad)).await;
        assert_eq!(
            refusal.reason_code,
            ReasonCode::InputAmbiguous,
            "key {bad:?}"
        );
        failures.push((refusal.reason_code, refusal.message));
    }
    // The key exists, but only for another organization.
    let other = f.h.restart_with(|config| {
        config
            .evidence_signing_keys
            .get_mut("audit-key-1")
            .expect("the key")
            .org_ids = vec![id(OTHER_ORG)];
    });
    let refusal = refusal_of(&other, &audit(), &task, "keyed", signed()).await;
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    failures.push((refusal.reason_code, refusal.message));
    // A key that no organization may use.
    let none =
        f.h.restart_with(|config| config.evidence_signing_keys.clear());
    let refusal = refusal_of(&none, &audit(), &task, "keyed", signed()).await;
    failures.push((refusal.reason_code, refusal.message));

    assert!(
        f.h.secrets.calls_for(SEED_REF).is_empty(),
        "no secret is read for a key that the task may not use"
    );
    assert_eq!(failures.len(), 8);
    for failure in &failures {
        assert_eq!(failure, &failures[0], "one code and one message");
    }
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
}

#[tokio::test]
async fn every_failure_after_the_secret_read_gives_one_code_and_one_message() {
    let (f, _) = dispatched(13).await;
    let parent = bundles(&f.h);
    let task = task_id(13);
    let seed_path = f.h.dir.path().join("secrets").join(SEED_REF);
    let upper = SEED.to_uppercase();
    let mut failures = Vec::new();

    // The secret does not resolve.
    let refusal = refusal_of(&f.h.runtime, &audit(), &task, "sealed", signed()).await;
    failures.push((refusal.reason_code, refusal.message));
    // The secret has the wrong form.
    for bad in [&SEED[..63], upper.as_str(), "", &format!("{SEED}00")] {
        write_seed(&f.h, bad);
        let refusal = refusal_of(&f.h.runtime, &audit(), &task, "sealed", signed()).await;
        failures.push((refusal.reason_code, refusal.message));
    }
    let raw: Vec<u8> = (0x80u8..0xa0).collect();
    std::fs::remove_file(&seed_path).expect("removed");
    std::fs::write(&seed_path, &raw).expect("written");
    std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let refusal = refusal_of(&f.h.runtime, &audit(), &task, "sealed", signed()).await;
    failures.push((refusal.reason_code, refusal.message));
    // The source fails.
    write_seed(&f.h, SEED);
    f.h.secrets.fail_resolves();
    let refusal = refusal_of(&f.h.runtime, &audit(), &task, "sealed", signed()).await;
    failures.push((refusal.reason_code, refusal.message));
    f.h.secrets.allow_resolves();

    assert!(!f.h.secrets.calls_for(SEED_REF).is_empty());
    assert_eq!(failures.len(), 7);
    for failure in &failures {
        assert_eq!(failure, &failures[0], "one code and one message");
    }
    assert_eq!(failures[0].0, ReasonCode::DependencyUnavailable);
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
}

#[tokio::test]
async fn a_name_that_is_not_one_plain_component_is_refused_and_nothing_is_created() {
    let (f, _) = dispatched(14).await;
    let parent = bundles(&f.h);
    let task = task_id(14);
    let before = names(f.h.dir.path());
    let long = "a".repeat(65);
    for bad in [
        "",
        "a/b",
        "/abs",
        "..",
        ".",
        ".hidden",
        "../escape",
        "Upper",
        "has space",
        "a\\b",
        long.as_str(),
    ] {
        let refusal = refusal_of(&f.h.runtime, &audit(), &task, bad, unsigned()).await;
        assert_eq!(
            refusal.reason_code,
            ReasonCode::InputAmbiguous,
            "name {bad:?}"
        );
    }
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
    assert_eq!(names(f.h.dir.path()), before, "nothing outside the root");
    // The longest and the plainest names work.
    let longest = "a".repeat(64);
    let bundle = export(&f, &longest, unsigned()).await;
    assert_eq!(bundle.path, parent.join(ORG).join(&longest));
    export(&f, "a.b_c-1", unsigned()).await;
}

/// The path of `target` from the working directory of the test process, as a relative path.
fn relative_to_working_directory(target: &Path) -> PathBuf {
    let here = std::env::current_dir().expect("a working directory");
    let up = here
        .components()
        .filter(|part| matches!(part, std::path::Component::Normal(_)))
        .count();
    let mut relative = PathBuf::new();
    for _ in 0..up {
        relative.push("..");
    }
    for part in target.components() {
        if let std::path::Component::Normal(name) = part {
            relative.push(name);
        }
    }
    relative
}

#[tokio::test]
async fn an_export_root_that_is_missing_a_link_or_inside_the_state_directory_refuses_every_export()
{
    let (f, _) = dispatched(15).await;
    let parent = bundles(&f.h);
    let task = task_id(15);
    let before = names(f.h.dir.path());

    // No root is configured.
    let none = f.h.restart_with(|config| config.evidence_export_dir = None);
    let refusal = refusal_of(&none, &audit(), &task, "x", unsigned()).await;
    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);

    // The root does not exist, or is a file, or is relative.
    let absent = f.h.dir.path().join("absent");
    let file = f.h.dir.path().join("a-file");
    std::fs::write(&file, b"x").expect("a file");
    let link = f.h.dir.path().join("link");
    std::os::unix::fs::symlink(&parent, &link).expect("a link");
    let inside = f.h.state_dir.join("bundles");
    std::fs::create_dir(&inside).expect("a directory inside the state directory");
    let alias = f.h.state_dir.join("..").join("state").join("bundles");
    let before = {
        let mut all = before;
        all.extend(["a-file".to_owned(), "link".to_owned()]);
        all.sort();
        all
    };
    // A relative path that names the existing export directory from the working directory of the
    // test process. Only the check for an absolute path refuses it.
    let relative = relative_to_working_directory(&parent);
    assert!(relative.is_relative());
    assert!(std::fs::symlink_metadata(&relative)
        .expect("the relative path exists")
        .is_dir());
    assert_eq!(
        std::fs::canonicalize(&relative).expect("resolves"),
        std::fs::canonicalize(&parent).expect("resolves")
    );
    for root in [absent, file, link, inside.clone(), alias, relative] {
        let changed = root.clone();
        let runtime =
            f.h.restart_with(move |config| config.evidence_export_dir = Some(changed));
        let refusal = refusal_of(&runtime, &audit(), &task, "x", unsigned()).await;
        assert_eq!(
            refusal.reason_code,
            ReasonCode::DependencyUnavailable,
            "root {root:?}"
        );
    }
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
    assert!(names(&inside).is_empty(), "{:?}", names(&inside));
    assert_eq!(names(f.h.dir.path()), before, "nothing outside the root");
}

#[tokio::test]
async fn a_row_that_changed_behind_the_chain_stops_the_export() {
    let (f, _) = dispatched(9).await;
    let parent = bundles(&f.h);
    // A write that appends no entry changes a row behind the chain.
    let task = f.task();
    f.h.admin
        .immediate(|tx| {
            let mut next = task.clone();
            next.state_version = task.state_version + 1;
            next.updated_at = at("2026-10-31T12:30:00.000+00:00");
            tx.update_task(&next, task.state_version)
        })
        .expect("the row changes");
    let head = f.h.admin.evidence_head().expect("reads");

    let refusal =
        f.h.runtime
            .export_evidence(&audit(), &task_id(9), "nine", unsigned())
            .await
            .expect_err("the export is refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        names(&parent.join(ORG)).is_empty(),
        "{:?}",
        names(&parent.join(ORG))
    );
    assert_eq!(f.h.admin.evidence_head().expect("reads"), head);
}

#[tokio::test]
async fn a_stored_entry_that_is_not_json_stops_the_export_whatever_it_is_about() {
    let (f, _) = dispatched(41).await;
    let parent = bundles(&f.h);
    // The damaged row is the last row of the database, and it is about no record of the task.
    raw_database(&f.h)
        .execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (x'6e6f74206a736f6e', 'p', 'h')",
            [],
        )
        .expect("a damaged row is stored");

    let refusal = refusal_of(
        &f.h.runtime,
        &audit(),
        &task_id(41),
        "forty-one",
        unsigned(),
    )
    .await;

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(refusal.message, "an evidence entry is damaged");
    assert!(
        names(&parent.join(ORG)).is_empty(),
        "{:?}",
        names(&parent.join(ORG))
    );
}

#[tokio::test]
async fn the_export_changes_no_row_and_adds_no_entry() {
    let (f, _) = dispatched(10).await;
    write_seed(&f.h, SEED);
    let before = f.h.admin.evidence_walk(0).expect("the chain walks");
    let states = |manifest: Option<&BundleManifest>| -> Vec<(u64, Digest)> {
        let manifest = manifest.expect("a manifest");
        manifest
            .records
            .iter()
            .map(|record| {
                let state =
                    f.h.admin
                        .read(|tx| tx.object_state(&record.object))
                        .expect("reads")
                        .expect("a row");
                (state.version, state.digest)
            })
            .collect()
    };
    let first = export(&f, "ten", signed()).await;
    let after_first = states(Some(&first.manifest));
    let second = export(&f, "ten-again", unsigned()).await;

    assert_eq!(f.h.admin.evidence_walk(0).expect("the chain walks"), before);
    assert_eq!(states(Some(&second.manifest)), after_first);
    for (record, (version, _)) in first.manifest.records.iter().zip(&after_first) {
        assert_eq!(record.object_version, *version);
    }
    assert_eq!(
        first.manifest.records, second.manifest.records,
        "two exports of one state list the same records"
    );
    assert_ne!(first.manifest.bundle_id, second.manifest.bundle_id);
}

async fn restored_runtime(f: &Fixture) -> (PathBuf, Runtime, std::sync::Arc<Store>) {
    let parent = f.h.dir.path().join("backups");
    std::fs::create_dir_all(&parent).expect("the backups directory");
    let backup = parent.join("export");
    f.h.runtime
        .backup(&principal(RUNTIME_ADMIN), &backup)
        .await
        .expect("the backup is taken");
    let dir = f.h.dir.path().join("restored");
    restore_state(&backup, &dir).expect("the restore runs");
    let (rt, reader) = f.h.runtime_over(&dir);
    (dir, rt, reader)
}

#[tokio::test]
async fn a_quarantined_task_and_a_task_after_a_cleared_quarantine_export_their_restore_entries() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let f = plain(11).await;
    let attempt = f.approved().await;
    let (dir, rt, reader) = restored_runtime(&f).await;
    rt.begin_restore(&principal(RUNTIME_ADMIN))
        .await
        .expect("the restore begins");

    let open = rt
        .export_evidence(&audit(), &task_id(11), "restored-open", unsigned())
        .await
        .expect("a quarantined task exports");

    let kinds = |bundle: &EvidenceBundle| -> Vec<(String, bool)> {
        chain_of(&bundle.path)
            .iter()
            .map(|line| (line.entry.kind.clone(), true))
            .collect()
    };
    let has = |bundle: &EvidenceBundle, kind: &str| kinds(bundle).iter().any(|(k, _)| k == kind);
    assert!(has(&open, "quarantine.created"));
    assert!(has(&open, "restore.begun"));
    // The restore wrote its last entry after the last row about the task, so the file stops before
    // it.
    assert!(!has(&open, "restore.finished"));
    assert!(!has(&open, "quarantine.cleared"));
    let lines = chain_of(&open.path);
    let head = reader.evidence_head().expect("reads").expect("a head");
    let last = lines.last().expect("a line");
    assert!(last.seq < head.0, "the file ends before the head");
    assert_eq!(
        reader
            .evidence_walk(last.seq + 1)
            .expect("the chain walks")
            .iter()
            .map(|row| row.entry.kind.as_str())
            .collect::<Vec<_>>(),
        ["restore.finished"],
        "only the restore entry follows"
    );

    // A reconciler closes the attempt and clears the quarantine.
    let reconciler = principal(RECONCILER);
    rt.release_known_no_effect(
        &reconciler,
        &attempt.action_id,
        task_runtime_core::budget::Settlement::Unknown,
    )
    .await
    .expect("the attempt is released");
    rt.clear_restore_quarantine(&reconciler, &task_id(11))
        .await
        .expect("the quarantine clears");
    let cleared = rt
        .export_evidence(&audit(), &task_id(11), "restored-cleared", unsigned())
        .await
        .expect("a cleared task exports");

    assert!(has(&cleared, "quarantine.created"));
    assert!(has(&cleared, "quarantine.cleared"));
    assert!(has(&cleared, "restore.begun"));
    assert!(has(&cleared, "restore.finished"));
    drop(rt);
    drop(StateDirLock::acquire(&dir));
}

// ---------------------------------------------------------------------------------------------
// The range of the chain file, the shared records, the names, and the failures after the first file.

/// A task of the first organization and a task of the other one, in one database. The task `n`
/// belongs to `ORG`, and the task `other` belongs to `OTHER_ORG`. Both use one policy record.
async fn two_organizations(n: u32, other: u32, other_first: bool) -> Fixture {
    let revocations = tempfile::tempdir().expect("a directory");
    let revocation_path = revocations.path().join("revocation.json");
    std::fs::write(
        &revocation_path,
        json!({"orgs": {ORG: {"version": 3}, OTHER_ORG: {"version": 1}}, "revoked_grants": []})
            .to_string(),
    )
    .expect("the revocation file");
    std::mem::forget(revocations);
    let lanes = std::sync::Arc::new(LaneWorkspace::new(boot_instance()));
    let setup = Setup {
        revocation_path: Some(revocation_path),
        workspace: Some(std::sync::Arc::clone(&lanes)
            as std::sync::Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>),
        ..Setup::default()
    };
    let h = Harness::build(setup);
    h.write_role_map(&role_map_with_other_org());
    copy_policy_to_other_org(&h);
    if other_first {
        create_other_task(&h, other).await;
    }
    let (lane, run) = started_with(&h, &lanes, n, grant_request(n, n)).await;
    if !other_first {
        create_other_task(&h, other).await;
    }
    Fixture {
        h,
        lanes,
        _lane: lane,
        _run: run,
        n,
    }
}

fn copy_policy_to_other_org(h: &Harness) {
    let policies = h.dir.path().join("policies");
    std::fs::copy(
        policies.join(format!("{ORG}.json")),
        policies.join(format!("{OTHER_ORG}.json")),
    )
    .expect("the policy of the other organization");
}

async fn create_other_task(h: &Harness, n: u32) {
    let mut request = create_request(n);
    request.org_id = id(OTHER_ORG);
    h.runtime
        .create_task(&principal(OTHER_ISSUER), request)
        .await
        .expect("the task of the other organization is created");
}

#[tokio::test]
async fn the_first_row_of_the_task_in_the_file_is_the_first_row_about_a_context_reference() {
    let (f, _) = dispatched(16).await;
    let bundle = export(&f, "sixteen", unsigned()).await;
    let lines = chain_of(&bundle.path);
    let rows = f.h.admin.evidence_walk(1).expect("the chain walks");
    let task = task_id(16);
    let is_context = |object: &ObjectRef| {
        object.kind == ObjectKind::ContextRefs
            && f.h
                .admin
                .read(|tx| tx.list_context_refs(&task))
                .expect("the refs read")
                .iter()
                .any(|reference| {
                    object.key.first()
                        == Some(&KeyPart::Text(reference.context_ref_id.as_str().to_owned()))
                })
    };
    let first_context = rows
        .iter()
        .find(|row| is_context(&row.entry.object))
        .expect("a row about a context reference");
    let task_row = rows
        .iter()
        .find(|row| {
            row.entry.object.kind == ObjectKind::Tasks
                && row.entry.object.key == vec![KeyPart::Text(task.as_str().to_owned())]
        })
        .expect("a row about the task");
    assert!(first_context.seq < task_row.seq);
    // The rows about the profile and its acceptance lie before the task, and the file holds them.
    let first_own = lines
        .iter()
        .find(|line| {
            !matches!(
                line.entry.object.kind,
                ObjectKind::Profiles | ObjectKind::Acceptances
            )
        })
        .expect("a row about the task");
    assert!(lines[0].seq < first_own.seq);
    assert_eq!(first_own.seq, first_context.seq);
    assert_eq!(first_own.prev, first_context.prev_hash.to_string());
    assert_eq!(first_own.entry.kind, "context-ref.inserted");
    let manifest = &bundle.manifest;
    for record in &manifest.records {
        if matches!(
            record.object.kind,
            ObjectKind::ContextRefs | ObjectKind::Tasks
        ) {
            assert!(record.entry_seq.is_some(), "{}", record.path);
        }
    }
}

#[tokio::test]
async fn a_new_task_in_a_database_with_many_rows_gets_a_short_chain_file() {
    let (f, _) = dispatched(17).await;
    f.h.runtime
        .create_task(&principal(ISSUER), create_request(18))
        .await
        .expect("a second task is created");
    let before = f.h.admin.evidence_head().expect("reads").expect("a head").0;

    let bundle =
        f.h.runtime
            .export_evidence(&audit(), &task_id(18), "eighteen", unsigned())
            .await
            .expect("the export succeeds");

    let chain = bundle.manifest.chain.as_ref().expect("a chain");
    let lines = chain_of(&bundle.path);
    assert_eq!(chain.rows as usize, lines.len());
    assert!(
        before > 25,
        "the database holds many earlier rows: {before}"
    );
    assert!(lines[0].seq > 25, "the file starts late: {}", lines[0].seq);
    assert!(chain.rows < 10, "the file is short: {}", chain.rows);
    assert_eq!(lines.last().expect("a line").seq, before);
    let entry = &lines[0].entry;
    assert!(
        entry.kind == "context-ref.inserted" && entry.actor.starts_with("uid:"),
        "{entry:?}"
    );
    assert!(
        !chain_of(&bundle.path)
            .iter()
            .any(|line| line.seq < lines[0].seq),
        "no row before the task"
    );
}

#[tokio::test]
async fn a_policy_that_the_other_organization_used_first_leaves_no_trace_of_it_in_the_bundle() {
    let f = two_organizations(19, 20, true).await;
    // The other organization is the first to use a newer policy, after the first task began.
    fn newer(value: &mut Value) {
        value["policy_version"] = json!(2);
    }
    f.h.write_policy(newer);
    copy_policy_to_other_org(&f.h);
    create_other_task(&f.h, 21).await;
    f.h.runtime
        .issue_grant(&principal(ISSUER), &task_id(19), grant_request(19, 190))
        .await
        .expect("a second grant is issued under the newer policy");

    let bundle = export(&f, "nineteen", unsigned()).await;

    let policies: Vec<&_> = bundle
        .manifest
        .records
        .iter()
        .filter(|record| record.object.kind == ObjectKind::Policies)
        .collect();
    assert_eq!(policies.len(), 2, "both policy versions are in the bundle");
    for record in &policies {
        assert_eq!(record.entry_seq, None);
    }
    let lines = chain_of(&bundle.path);
    // The row that wrote the newer policy lies between the rows of the task, and it stays out.
    let rows =
        f.h.admin
            .evidence_walk(lines[0].seq)
            .expect("the chain walks");
    let written: Vec<u64> = rows
        .iter()
        .filter(|row| {
            row.entry.object.kind == ObjectKind::Policies
                && row.entry.object.key.last() == Some(&KeyPart::Integer(2))
        })
        .map(|row| row.seq)
        .collect();
    assert_eq!(written.len(), 1);
    assert!(written[0] > lines[0].seq && written[0] < lines.last().expect("a line").seq);
    assert!(lines.iter().all(|line| line.seq != written[0]));
    assert!(lines
        .iter()
        .all(|line| line.entry.object.kind != ObjectKind::Policies));
    let needles = [
        task_id(20).as_str().to_owned(),
        task_id(21).as_str().to_owned(),
        "local:operator-11".to_owned(),
        "uid:1011".to_owned(),
        OTHER_ORG.to_owned(),
    ];
    for (path, bytes) in files_of(&bundle.path) {
        let text = String::from_utf8_lossy(&bytes);
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{path} holds {needle}");
        }
    }
}

#[tokio::test]
async fn a_lease_that_names_a_policy_version_the_store_never_kept_still_exports() {
    let lanes = std::sync::Arc::new(LaneWorkspace::new(boot_instance()));
    let setup = Setup {
        workspace: Some(std::sync::Arc::clone(&lanes)
            as std::sync::Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>),
        ..Setup::default()
    };
    let h = Harness::build(setup);
    h.runtime
        .create_task(&principal(ISSUER), create_request(40))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(40), grant_request(40, 40))
        .await
        .expect("the grant is issued");
    // The operator moves to a newer policy before the run starts. The lease names it, and no
    // other step stores it.
    fn newer(value: &mut Value) {
        value["policy_version"] = json!(2);
    }
    h.write_policy(newer);
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(40))
        .await
        .expect("the task starts");
    let f = Fixture {
        h,
        lanes: std::sync::Arc::clone(&lanes),
        _lane: lanes.take_lane(),
        _run: started.run,
        n: 40,
    };
    let lease =
        f.h.admin
            .read(|tx| tx.list_task_leases(&task_id(40)))
            .expect("the leases read")
            .remove(0);
    assert_eq!(lease.policy_ref.version, 2);
    assert!(f
        .h
        .admin
        .read(|tx| tx.get_policy(&lease.policy_ref.id, 2))
        .expect("reads")
        .is_none());

    let bundle = export(&f, "forty", unsigned()).await;

    let versions: Vec<&KeyPart> = bundle
        .manifest
        .records
        .iter()
        .filter(|record| record.object.kind == ObjectKind::Policies)
        .filter_map(|record| record.object.key.last())
        .collect();
    assert_eq!(versions, [&KeyPart::Integer(1)], "only the stored version");
    assert!(bundle
        .manifest
        .records
        .iter()
        .any(|record| record.object.kind == ObjectKind::Leases));
}

#[tokio::test]
async fn the_organizations_keep_their_bundle_names_apart() {
    let f = two_organizations(22, 23, false).await;
    let root = bundles(&f.h);

    let first = export(&f, "weekly", unsigned()).await;
    let second =
        f.h.runtime
            .export_evidence(&principal(OTHER_AUDIT), &task_id(23), "weekly", unsigned())
            .await
            .expect("the other organization uses the same name");

    assert_eq!(first.path, root.join(ORG).join("weekly"));
    assert_eq!(second.path, root.join(OTHER_ORG).join("weekly"));
    assert_eq!(names(&root), [ORG, OTHER_ORG]);
    assert_eq!(mode_of(&root.join(OTHER_ORG)), 0o700);
    assert_eq!(first.manifest.task_id, task_id(22));
    assert_eq!(second.manifest.task_id, task_id(23));
    // A name that is taken stays taken for its own organization only.
    let again = refusal_of(&f.h.runtime, &audit(), &task_id(22), "weekly", unsigned()).await;
    assert_eq!(again.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(
        manifest_in(&first.path),
        first.manifest,
        "the refused call changed nothing"
    );
    // The auditor of one organization cannot export the task of the other.
    let crossed =
        f.h.runtime
            .export_evidence(&audit(), &task_id(23), "other", unsigned())
            .await
            .expect_err("another organization");
    assert_eq!(crossed.reason_code, ReasonCode::AuthRoleDenied);
    assert!(!root.join(ORG).join("other").exists());
    assert!(!root.join(OTHER_ORG).join("other").exists());
}

#[tokio::test]
async fn an_organization_path_that_is_not_a_directory_refuses_every_export() {
    let (f, _) = dispatched(24).await;
    let root = bundles(&f.h);
    let target = f.h.dir.path().join("elsewhere");
    std::fs::create_dir(&target).expect("a directory");
    std::os::unix::fs::symlink(&target, root.join(ORG)).expect("a link");
    let linked = refusal_of(&f.h.runtime, &audit(), &task_id(24), "x", unsigned()).await;
    assert_eq!(linked.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        names(&target).is_empty(),
        "nothing is written through a link"
    );
    std::fs::remove_file(root.join(ORG)).expect("removed");
    std::fs::write(root.join(ORG), b"a file").expect("a file");
    let file = refusal_of(&f.h.runtime, &audit(), &task_id(24), "x", unsigned()).await;
    assert_eq!(file.reason_code, ReasonCode::DependencyUnavailable);
    assert_eq!(file.message, linked.message, "one message");
    assert_eq!(std::fs::read(root.join(ORG)).expect("reads"), b"a file");
}

/// A clock that makes the bundle directory non-empty when it reads, so the last step of an export
/// fails after the files exist.
struct BlockingClock {
    inner: std::sync::Arc<task_runtime_adapters::fakes::clock::TestClock>,
    blocked: std::sync::Arc<std::sync::Mutex<Option<PathBuf>>>,
}

impl task_runtime_adapters::traits::TrustedTime for BlockingClock {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        self.inner.capabilities()
    }

    fn now(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        let blocked = self.blocked.lock().expect("the lock").clone();
        if let Some(dir) = blocked.filter(|dir| dir.is_dir()) {
            let _ = std::fs::write(dir.join("blocker"), b"x");
        }
        self.inner.now()
    }

    fn reanchor(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.inner.reanchor()
    }
}

#[tokio::test]
async fn a_failure_after_the_files_exist_removes_its_partial_directory_and_keeps_a_foreign_destination(
) {
    let blocked = std::sync::Arc::new(std::sync::Mutex::new(None));
    let clock_blocked = std::sync::Arc::clone(&blocked);
    let lanes = std::sync::Arc::new(LaneWorkspace::new(boot_instance()));
    let setup = Setup {
        workspace: Some(std::sync::Arc::clone(&lanes)
            as std::sync::Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>),
        clock_wrapper: Some(Box::new(move |inner| {
            std::sync::Arc::new(BlockingClock {
                inner,
                blocked: clock_blocked,
            })
        })),
        ..Setup::default()
    };
    let h = Harness::build(setup);
    let (lane, run) = started_with(&h, &lanes, 25, grant_request(25, 25)).await;
    let f = Fixture {
        h,
        lanes,
        _lane: lane,
        _run: run,
        n: 25,
    };
    let org = org_dir(&f.h);
    *blocked.lock().expect("the lock") = Some(org.join("blocked"));

    let refusal = refusal_of(&f.h.runtime, &audit(), &task_id(25), "blocked", unsigned()).await;

    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    // The partial directory is gone. The destination held a file that another party put there, so
    // the call leaves the directory and the file as they are.
    assert_eq!(
        names(&org),
        ["blocked"],
        "only the foreign destination stays"
    );
    assert_eq!(names(&org.join("blocked")), ["blocker"]);
    assert_eq!(
        std::fs::read(org.join("blocked").join("blocker")).expect("reads"),
        b"x"
    );
    // The same export works when nothing blocks it and the name is free.
    *blocked.lock().expect("the lock") = None;
    std::fs::remove_dir_all(org.join("blocked")).expect("the owner removes the directory");
    export(&f, "blocked", unsigned()).await;
    assert_eq!(names(&org), ["blocked"]);
}

/// The path of the database file of the harness.
fn database_of(h: &Harness) -> PathBuf {
    h.dir.path().join("store.db")
}

fn raw_database(h: &Harness) -> rusqlite::Connection {
    let connection = rusqlite::Connection::open(database_of(h)).expect("the database opens");
    connection
        .busy_timeout(std::time::Duration::from_secs(2))
        .expect("a timeout");
    connection
        .execute_batch(
            "DROP TRIGGER evidence_append_only_update; DROP TRIGGER evidence_append_only_delete;",
        )
        .expect("the triggers drop");
    connection
}

/// The `seq` of a row in the middle of the chain file of a probe export, and the `seq` of two
/// rows of the file with neighbouring numbers.
fn rows_inside(f: &Fixture, name: &str) -> (u64, u64) {
    let bundle = futures_free_export(f, name);
    let lines = chain_of(&bundle.path);
    let pair = lines
        .windows(2)
        .find(|pair| pair[1].seq == pair[0].seq + 1)
        .expect("two neighbouring rows");
    (lines[lines.len() / 2].seq, pair[1].seq)
}

fn futures_free_export(f: &Fixture, name: &str) -> EvidenceBundle {
    let runtime = f.h.runtime.clone();
    let task = task_id(f.n);
    let name = name.to_owned();
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(async move {
                        runtime
                            .export_evidence(&audit(), &task, &name, unsigned())
                            .await
                            .expect("the export succeeds")
                    })
            })
            .join()
            .expect("the thread ends")
    })
}

#[tokio::test]
async fn a_chain_that_breaks_inside_the_file_stops_the_export() {
    let (f, _) = dispatched(26).await;
    let parent = bundles(&f.h);
    let (target, linked) = rows_inside(&f, "probe");
    std::fs::remove_dir_all(parent.join(ORG).join("probe")).expect("the probe goes");
    let connection = raw_database(&f.h);

    // An entry that changed behind its hash, with every link intact.
    let blob: Vec<u8> = connection
        .query_row(
            "SELECT entry FROM evidence WHERE seq = ?1",
            [target as i64],
            |row| row.get(0),
        )
        .expect("the row reads");
    let mut entry: EvidenceEntry = serde_json::from_slice(&blob).expect("an entry");
    entry.actor = "uid:9999".to_owned();
    connection
        .execute(
            "UPDATE evidence SET entry = ?1 WHERE seq = ?2",
            rusqlite::params![canonical::bytes(&entry).expect("canonical"), target as i64],
        )
        .expect("the entry changes");
    let refusal = refusal_of(&f.h.runtime, &audit(), &task_id(26), "broken", unsigned()).await;
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        names(&org_dir(&f.h)).is_empty(),
        "{:?}",
        names(&org_dir(&f.h))
    );

    // A row with a hash that is right for its entry but a link to the row before that is not.
    connection
        .execute(
            "UPDATE evidence SET entry = ?1 WHERE seq = ?2",
            rusqlite::params![blob, target as i64],
        )
        .expect("the entry returns");
    let (linked_blob, linked_prev, linked_hash): (Vec<u8>, String, String) = connection
        .query_row(
            "SELECT entry, prev_hash, hash FROM evidence WHERE seq = ?1",
            [linked as i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("the row reads");
    let linked_entry: EvidenceEntry = serde_json::from_slice(&linked_blob).expect("an entry");
    let other_prev = EntryHash::parse(&format!("sha-256:{}", "5".repeat(64))).expect("a hash");
    let relinked = entry_hash(&other_prev, &linked_entry).expect("a hash");
    connection
        .execute(
            "UPDATE evidence SET prev_hash = ?1, hash = ?2 WHERE seq = ?3",
            rusqlite::params![other_prev.to_string(), relinked.to_string(), linked as i64],
        )
        .expect("the links change");
    let refusal = refusal_of(&f.h.runtime, &audit(), &task_id(26), "broken", unsigned()).await;
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(names(&org_dir(&f.h)).is_empty());

    // The original chain exports again.
    connection
        .execute(
            "UPDATE evidence SET prev_hash = ?1, hash = ?2 WHERE seq = ?3",
            rusqlite::params![linked_prev, linked_hash, linked as i64],
        )
        .expect("the links return");
    export(&f, "healed", unsigned()).await;
}

#[tokio::test]
async fn a_quarantine_of_another_task_stays_out_of_the_file_after_a_restore() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let f = plain(27).await;
    f.approved().await;
    f.h.runtime
        .create_task(&principal(ISSUER), create_request(28))
        .await
        .expect("a second task is created");
    let (dir, rt, reader) = restored_runtime(&f).await;
    rt.begin_restore(&principal(RUNTIME_ADMIN))
        .await
        .expect("the restore begins");
    let others = reader
        .read(|tx| tx.list_task_quarantines(&task_id(28)))
        .expect("the quarantines read");
    assert_eq!(others.len(), 1, "the second task is quarantined");
    let mine = reader
        .read(|tx| tx.list_task_quarantines(&task_id(27)))
        .expect("the quarantines read");
    assert_eq!(mine.len(), 1);

    let bundle = rt
        .export_evidence(&audit(), &task_id(27), "restored-two", unsigned())
        .await
        .expect("the export succeeds");

    let lines = chain_of(&bundle.path);
    let rows = reader.evidence_walk(lines[0].seq).expect("the chain walks");
    let about = |quarantine: &Id| -> Vec<u64> {
        rows.iter()
            .filter(|row| {
                row.entry.object.kind == ObjectKind::Quarantines
                    && row.entry.object.key == vec![KeyPart::Text(quarantine.as_str().to_owned())]
            })
            .map(|row| row.seq)
            .collect()
    };
    let other_rows = about(&others[0].quarantine_id);
    assert!(
        !other_rows.is_empty(),
        "the database holds a row of the other task"
    );
    for seq in other_rows {
        assert!(
            lines.iter().all(|line| line.seq != seq),
            "row {seq} is not in the file"
        );
    }
    for seq in about(&mine[0].quarantine_id) {
        assert!(
            lines.iter().any(|line| line.seq == seq),
            "row {seq} is in the file"
        );
    }
    for (path, bytes) in files_of(&bundle.path) {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(task_id(28).as_str()), "{path}");
    }
    drop(rt);
    drop(StateDirLock::acquire(&dir));
}

#[tokio::test]
async fn every_acceptance_version_of_a_profile_is_in_the_bundle() {
    let (f, _) = dispatched(29).await;
    f.h.withdraw_profile();
    let task = f.task();
    let reference = task.execution_profile_ref.clone().expect("a profile");
    let stored =
        f.h.admin
            .read(|tx| tx.list_acceptances(&reference.id, &reference.version))
            .expect("the acceptances read");
    assert_eq!(stored.len(), 2, "accepted, then withdrawn");

    let bundle = export(&f, "twenty-nine", unsigned()).await;

    let acceptances: Vec<&_> = bundle
        .manifest
        .records
        .iter()
        .filter(|record| record.object.kind == ObjectKind::Acceptances)
        .collect();
    assert_eq!(acceptances.len(), 2);
    for acceptance in &stored {
        assert!(
            acceptances.iter().any(|record| record.object.key
                == vec![KeyPart::Text(acceptance.acceptance_id.as_str().to_owned())]),
            "{}",
            acceptance.acceptance_id
        );
    }
}

/// Stores a second version of the profile of the fixture, and its acceptance, in the database.
fn store_second_profile_version(h: &Harness) {
    let (profile, _) = derived_profile(Some(|value| {
        value["profile_version"] = json!("2.0.0");
    }));
    let acceptance = decide_acceptance(
        &profile,
        None,
        ProvenanceDecision::AdministratorAccepted {
            principal: "local:operator-3".to_owned(),
        },
        None,
        None,
        at(NOW),
        id("acc_0000000000000000000000000000000a"),
    )
    .expect("the acceptance decision");
    h.admin
        .accept_profile(&DecisionRequest {
            profile,
            decision: acceptance,
            expected_version: None,
            scope: scope(PROFILE_ADMIN, "AcceptExecutionProfile"),
            key: "accept-profile-2".to_owned(),
            request_digest: Digest::sha256(b"accept-profile-2"),
            peer: peer(PROFILE_ADMIN, "AcceptExecutionProfile"),
            actor: "local:operator-3".to_owned(),
            now: at(NOW),
        })
        .expect("the second version is accepted");
}

#[tokio::test]
async fn a_row_about_another_version_of_a_profile_of_the_bundle_stays_out_of_the_file() {
    let (f, _) = dispatched(60).await;
    store_second_profile_version(&f.h);
    let other = ObjectRef::new(
        ObjectKind::Profiles,
        vec![
            KeyPart::Text(PROFILE_ID.to_owned()),
            KeyPart::Text("2.0.0".to_owned()),
        ],
    )
    .expect("an object");
    let stored: Vec<_> =
        f.h.admin
            .evidence_walk(1)
            .expect("the chain walks")
            .into_iter()
            .filter(|row| row.entry.object == other)
            .collect();
    assert_eq!(
        stored.len(),
        1,
        "the database holds a row about version 2.0.0"
    );

    let bundle = export(&f, "sixty", unsigned()).await;

    let lines = chain_of(&bundle.path);
    assert!(
        lines.iter().all(|line| line.entry.object != other),
        "the row about the other version is not in the file"
    );
    assert!(
        bundle
            .manifest
            .records
            .iter()
            .all(|record| record.object != other),
        "the bundle holds no record of the other version"
    );
    assert!(
        lines.iter().all(|line| bundle
            .manifest
            .records
            .iter()
            .any(|record| record.object == line.entry.object)
            || matches!(
                line.entry.object.kind,
                ObjectKind::RestoreEpochs | ObjectKind::Quarantines
            )),
        "every row of the file is about a record of the bundle"
    );
    assert_eq!(
        bundle.manifest.chain.as_ref().expect("a chain").rows as usize,
        lines.len()
    );
}

// ---------------------------------------------------------------------------------------------
// The end of the chain file, the index lookups, the bundle limit, and the trust of directories.

/// The `seq` of the last row about a record that the task owns, or about a quarantine of the task,
/// read from the whole chain.
fn last_own_row(f: &Fixture, bundle: &EvidenceBundle) -> u64 {
    let own: Vec<&ObjectRef> = bundle
        .manifest
        .records
        .iter()
        .map(|record| &record.object)
        .filter(|object| {
            !matches!(
                object.kind,
                ObjectKind::Profiles | ObjectKind::Acceptances | ObjectKind::Policies
            )
        })
        .collect();
    f.h.admin
        .evidence_walk(1)
        .expect("the chain walks")
        .iter()
        .filter(|row| own.contains(&&row.entry.object))
        .map(|row| row.seq)
        .max()
        .expect("a row about an own record")
}

#[tokio::test]
async fn the_chain_file_ends_at_the_last_row_about_a_record_of_the_task_and_not_at_the_head() {
    let (f, _) = dispatched(30).await;
    f.h.runtime
        .create_task(&principal(ISSUER), create_request(31))
        .await
        .expect("a later task is created");
    let head = f.h.admin.evidence_head().expect("reads").expect("a head").0;

    let bundle = export(&f, "thirty", unsigned()).await;

    let end = last_own_row(&f, &bundle);
    assert!(end < head, "the database holds later rows: {end} {head}");
    let lines = chain_of(&bundle.path);
    let last = lines.last().expect("a line");
    assert_eq!(last.seq, end);
    let chain = bundle.manifest.chain.as_ref().expect("a chain");
    assert_eq!(chain.head.seq, end);
    assert_eq!(chain.head.hash.to_string(), last.hash);
    assert_eq!(chain.rows as usize, lines.len());
    assert!(
        lines.iter().all(|line| line.seq <= end),
        "no row after the last row of the task"
    );
    for (path, bytes) in files_of(&bundle.path) {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(task_id(31).as_str()), "{path}");
    }
}

/// Adds `count` versions of the first context reference of the task, each with its chain entry.
/// The rows go in through a second connection in one transaction, because the store checks every
/// earlier version at each insert, and a thousand of those checks take a minute.
fn add_context_versions(f: &Fixture, count: u64) {
    let task = task_id(f.n);
    let first =
        f.h.admin
            .read(|tx| tx.list_context_refs(&task))
            .expect("the references read")
            .remove(0);
    let mut connection = rusqlite::Connection::open(database_of(&f.h)).expect("the database opens");
    connection
        .busy_timeout(std::time::Duration::from_secs(5))
        .expect("a timeout");
    let transaction = connection.transaction().expect("a transaction");
    let (mut version, row_version, record): (i64, i64, Vec<u8>) = transaction
        .query_row(
            "SELECT version, row_version, record FROM context_refs \
             WHERE context_ref_id = ?1 ORDER BY version DESC LIMIT 1",
            [first.context_ref_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("the current version reads");
    let mut previous: String = transaction
        .query_row(
            "SELECT hash FROM evidence ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("the head reads");
    let mut value: Value = serde_json::from_slice(&record).expect("a record");
    for _ in 0..count {
        version += 1;
        value["version"] = json!(version);
        let bytes = canonical::bytes(&value).expect("canonical");
        transaction
            .execute(
                "INSERT INTO context_refs \
                 (context_ref_id, version, task_id, fixed_digest, row_version, record) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    first.context_ref_id.as_str(),
                    version,
                    task.as_str(),
                    Digest::sha256(&bytes).to_string(),
                    row_version,
                    bytes
                ],
            )
            .expect("the version is stored");
        let entry = EvidenceEntry {
            kind: "context-ref.inserted".to_owned(),
            object: ObjectRef::new(
                ObjectKind::ContextRefs,
                vec![
                    KeyPart::Text(first.context_ref_id.as_str().to_owned()),
                    KeyPart::Integer(version as u64),
                ],
            )
            .expect("an object"),
            object_version: row_version as u64,
            object_digest: row_digest("context_refs", &bytes),
            actor: format!("bridge:{}", task.as_str()),
            reason: None,
            at: at("2026-10-31T12:40:00.000+00:00"),
            details: None,
        };
        let prev = EntryHash::parse(&previous).expect("a hash");
        let hash = entry_hash(&prev, &entry).expect("a hash");
        transaction
            .execute(
                "INSERT INTO evidence (entry, prev_hash, hash) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    canonical::bytes(&entry).expect("canonical"),
                    previous,
                    hash.to_string()
                ],
            )
            .expect("the entry is stored");
        previous = hash.to_string();
    }
    transaction.commit().expect("the versions commit");
}

#[tokio::test]
async fn a_context_reference_with_more_than_a_thousand_versions_exports() {
    let (f, _) = dispatched(32).await;
    let before = f.h.admin.evidence_head().expect("reads").expect("a head").0;
    add_context_versions(&f, 1100);
    let bundle = export(&f, "thirty-two", unsigned()).await;

    let versions = bundle
        .manifest
        .records
        .iter()
        .filter(|record| record.object.kind == ObjectKind::ContextRefs)
        .count();
    assert!(versions >= 1101, "{versions}");
    let chain = bundle.manifest.chain.as_ref().expect("a chain");
    assert_eq!(chain.head.seq, before + 1100);
    for record in &bundle.manifest.records {
        if record.object.kind == ObjectKind::ContextRefs {
            assert!(record.entry_seq.is_some(), "{}", record.path);
        }
    }
}

#[tokio::test]
async fn an_own_record_that_was_stored_with_no_chain_entry_stops_the_export() {
    let (f, _) = dispatched(33).await;
    let parent = bundles(&f.h);
    let task = task_id(33);
    f.h.admin
        .immediate(|tx| {
            let first = tx.list_context_refs(&task)?.remove(0);
            let mut next = tx
                .current_context_ref(&first.context_ref_id)?
                .expect("a current version");
            next.version += 1;
            tx.insert_context_ref(&next)
        })
        .expect("a context reference version is stored with no entry");

    let refusal = refusal_of(&f.h.runtime, &audit(), &task, "thirty-three", unsigned()).await;

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(
        refusal.message,
        "the chain file holds no entry about a record of the task"
    );
    assert!(
        names(&parent.join(ORG)).is_empty(),
        "{:?}",
        names(&parent.join(ORG))
    );
}

#[tokio::test]
async fn a_shared_record_that_changed_behind_the_chain_stops_the_export() {
    let (f, _) = dispatched(34).await;
    let parent = bundles(&f.h);
    // The policy has no whole entry in the chain file, so the last row about it anywhere is the
    // only check. A new row version changes the state that the chain names.
    raw_database(&f.h)
        .execute("UPDATE policies SET row_version = row_version + 1", [])
        .expect("the policy rows change");

    let refusal = refusal_of(
        &f.h.runtime,
        &audit(),
        &task_id(34),
        "thirty-four",
        unsigned(),
    )
    .await;

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        names(&parent.join(ORG)).is_empty(),
        "{:?}",
        names(&parent.join(ORG))
    );
}

#[tokio::test]
async fn an_organization_holds_at_most_a_thousand_bundles() {
    let (f, _) = dispatched(35).await;
    let org = org_dir(&f.h);
    std::fs::create_dir(&org).expect("the directory of the organization");
    std::fs::set_permissions(&org, std::fs::Permissions::from_mode(0o700)).expect("a mode");
    for index in 0..999 {
        std::fs::create_dir(org.join(format!("old-{index}"))).expect("an old bundle");
    }

    let last = export(&f, "last", unsigned()).await;
    assert_eq!(last.path, org.join("last"));
    assert_eq!(names(&org).len(), 1000);

    let refusal = refusal_of(&f.h.runtime, &audit(), &task_id(35), "over", unsigned()).await;
    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert_eq!(names(&org).len(), 1000, "nothing was added");
    assert!(!org.join("over").exists());
    // The operator removes an old bundle, and the export works again.
    std::fs::remove_dir(org.join("old-0")).expect("an old bundle is removed");
    export(&f, "over", unsigned()).await;
}

#[tokio::test]
async fn a_root_or_organization_directory_that_others_can_write_refuses_every_export() {
    let (f, _) = dispatched(36).await;
    let root = bundles(&f.h);
    let task = task_id(36);
    let org = root.join(ORG);
    let mode = |path: &Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("a mode");
    };

    let mut messages = Vec::new();
    for bits in [0o775, 0o757, 0o777] {
        mode(&root, bits);
        let refusal = refusal_of(&f.h.runtime, &audit(), &task, "x", unsigned()).await;
        assert_eq!(
            refusal.reason_code,
            ReasonCode::DependencyUnavailable,
            "root {bits:o}"
        );
        messages.push(refusal.message);
        assert!(!org.exists(), "nothing is created below a writable root");
    }
    mode(&root, 0o755);

    std::fs::create_dir(&org).expect("the directory of the organization");
    for bits in [0o770, 0o707, 0o777] {
        mode(&org, bits);
        let refusal = refusal_of(&f.h.runtime, &audit(), &task, "x", unsigned()).await;
        assert_eq!(
            refusal.reason_code,
            ReasonCode::DependencyUnavailable,
            "organization directory {bits:o}"
        );
        messages.push(refusal.message);
        assert!(names(&org).is_empty(), "{:?}", names(&org));
    }
    assert!(messages.windows(2).all(|pair| pair[0] == pair[1]));

    // Neither group nor other can write: the export works.
    mode(&org, 0o750);
    export(&f, "x", unsigned()).await;
}

// ---------------------------------------------------------------------------------------------
// The golden vector.

fn golden() -> Value {
    serde_json::from_str(include_str!(
        "../../../fixtures/canonical/evidence-bundle-v1.json"
    ))
    .expect("the fixture is JSON")
}

#[test]
fn the_vector_fixes_the_digest_the_signed_bytes_the_signature_and_the_redaction() {
    let vector = golden();
    assert_eq!(vector["version"], json!(1));
    let domain = vector["domain"].as_str().expect("a domain");
    assert_eq!(domain, "task-runtime.evidence-bundle-manifest");

    // The digest of the manifest value.
    let mut preimage = vector["value"].clone();
    preimage
        .as_object_mut()
        .expect("an object")
        .insert("domain".to_owned(), json!(domain));
    let bytes = canonical::bytes(&preimage).expect("canonical");
    assert_eq!(
        bytes,
        vector["canonical"].as_str().expect("bytes").as_bytes()
    );
    let digest = Digest::sha256(&bytes);
    assert_eq!(
        digest.to_string(),
        vector["digest"].as_str().expect("a digest")
    );
    let mut sealed = vector["value"].clone();
    sealed["manifest_digest"] = json!(digest.to_string());
    sealed["signature"] = Value::Null;
    let manifest: BundleManifest = serde_json::from_value(sealed).expect("the manifest reads");
    assert_eq!(manifest.digest().expect("digest"), digest);
    assert_eq!(
        manifest
            .records
            .iter()
            .map(|record| record.entry_seq)
            .collect::<Vec<_>>(),
        [None, Some(1)],
        "a record has the seq of its last whole entry, or null"
    );
    let paths: Vec<&str> = manifest
        .records
        .iter()
        .map(|record| record.path.as_str())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted, "the records are sorted by path");
    assert!(vector["canonical"]
        .as_str()
        .expect("bytes")
        .contains("\"entry_seq\":null"));

    // The signed bytes and the signature.
    let signed_bytes = signing_input(&digest);
    assert_eq!(
        hex::encode(&signed_bytes),
        vector["signed_bytes_hex"].as_str().expect("signed bytes")
    );
    assert_eq!(
        signed_bytes,
        format!(
            "{}\n{}",
            vector["signing_tag"].as_str().expect("a tag"),
            digest
        )
        .into_bytes()
    );
    let key = &vector["key"];
    assert_eq!(key["public_key_hex"], json!(PUBLIC));
    assert_eq!(key["seed_hex"], json!(SEED));
    let public = VerifyingKey::from_bytes(
        &hex::decode(PUBLIC)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    )
    .expect("a key");
    let signature_bytes: [u8; 64] = hex::decode(vector["signature_hex"].as_str().expect("hex"))
        .expect("hex")
        .try_into()
        .expect("64 bytes");
    public
        .verify_strict(&signed_bytes, &Signature::from_bytes(&signature_bytes))
        .expect("the stored signature verifies");
    let seed: [u8; 32] = hex::decode(SEED)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let signing = task_runtime_core::ed25519::SigningKey::from_bytes(&seed);
    use task_runtime_core::ed25519::Signer;
    assert_eq!(
        hex::encode(signing.sign(&signed_bytes).to_bytes()),
        vector["signature_hex"].as_str().expect("hex"),
        "the signature of the signing key is the stored one"
    );

    // The redaction of a nonce.
    let nonce = &vector["nonce"];
    assert_eq!(
        redacted_nonce(nonce["nonce"].as_str().expect("a nonce")),
        nonce["redacted"].as_str().expect("a redacted form")
    );
    let _ = ObjectRef::new(ObjectKind::Tasks, vec![KeyPart::Text("x".to_owned())]);
}
