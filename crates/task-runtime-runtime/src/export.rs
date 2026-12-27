//! The evidence bundle of one task: its stored records, the evidence rows about them, and a
//! manifest that lists every file with its digest.
//!
//! A bundle is a directory. `manifest.json` lists every other file. `records/<kind>/<nnnnnn>.json`
//! holds one stored record each. `chain.jsonl` holds the whole evidence rows about the records of
//! the bundle and about the quarantines of the task, in `seq` order, and the rows about a restore
//! of the database that lie between them. It holds no row about a policy, and no row of another
//! task. A gap between two rows is not marked. The manifest can carry an Ed25519 signature over
//! its digest. `docs/evidence-bundle.md` describes the form.

use crate::backup::{ambiguous, hash_file, private_dir, sync_dir, unavailable, write_private};
use crate::error::{from_reason, from_store};
use crate::ids;
use crate::runtime::{Principal, Runtime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::records::approval::Approval;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_store::{
    entry_hash, EvidenceRow, KeyPart, ObjectKind, ObjectRef, ObjectState, Tx,
};
use zeroize::Zeroizing;

/// The domain that separates the digest of a bundle manifest from every other digest.
pub const MANIFEST_DOMAIN: &str = "task-runtime.evidence-bundle-manifest";

/// The tag that starts the bytes a manifest signature covers.
pub const SIGNING_TAG: &str = "task-runtime/evidence-bundle/v1";

/// The tag that starts the bytes hashed to redact an approval nonce.
pub const NONCE_TAG: &str = "task-runtime/approval-nonce/v1";

/// The prefix of a redacted nonce.
pub const REDACTED_PREFIX: &str = "redacted:";

/// The members of an approval record that hold the nonce, as JSON pointers.
pub const NONCE_MEMBERS: [&str; 2] = ["/nonce", "/binding/approval/nonce"];

/// The most record files that one bundle holds.
pub const MAX_RECORD_FILES: usize = 100_000;

/// The most chain rows that one bundle holds. Only rows about the task count.
pub const MAX_CHAIN_ROWS: usize = 250_000;

/// The most bundle directories that one organization directory holds.
pub const MAX_BUNDLES_PER_ORGANIZATION: usize = 1_000;

const MANIFEST_FILE: &str = "manifest.json";
const CHAIN_FILE: &str = "chain.jsonl";

/// What a bundle leaves out of its records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionClass {
    /// The approval nonces are replaced by their digests. Every other member stays.
    Default,
}

/// The options of one export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportOptions {
    /// What the bundle leaves out of its records.
    pub redaction_class: RedactionClass,
    /// The identifier of the key that signs the manifest, or `None` for an unsigned bundle. The
    /// operator configures the keys in `RuntimeConfig::evidence_signing_keys`.
    pub sign_with: Option<String>,
}

/// A bundle that an export wrote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBundle {
    /// The directory of the bundle.
    pub path: PathBuf,
    /// The manifest that the bundle holds.
    pub manifest: BundleManifest,
}

/// One record file of a bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleRecord {
    /// The path below the bundle directory. It uses `/`.
    pub path: String,
    /// The stored row that the file holds.
    pub object: ObjectRef,
    /// The version of the row when it was read.
    pub object_version: u64,
    /// The digest of the exact bytes of the file.
    pub sha256: Digest,
    /// The size of the file in bytes.
    pub bytes: u64,
    /// The `seq` of the last row of the chain file about the row, or `None` when the chain file
    /// holds no such row. Only a policy has `None`.
    pub entry_seq: Option<u64>,
}

/// The last row of the chain file. The database can hold later rows, and the bundle does not hold
/// them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainHead {
    /// The position of the row.
    pub seq: u64,
    /// The hash of the row.
    pub hash: Digest,
}

/// The chain file of a bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleChain {
    /// The path below the bundle directory.
    pub path: String,
    /// The digest of the exact bytes of the file.
    pub sha256: Digest,
    /// The size of the file in bytes.
    pub bytes: u64,
    /// The number of rows in the file.
    pub rows: u64,
    /// The last row of the file.
    pub head: ChainHead,
}

/// A record whose members the bundle replaced.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedRecord {
    /// The path of the record file.
    pub path: String,
    /// The JSON pointers of the replaced members.
    pub members: Vec<String>,
}

/// What a bundle left out.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redaction {
    /// The class that the export ran under.
    pub class: RedactionClass,
    /// The records with replaced members, sorted by path.
    pub records: Vec<RedactedRecord>,
}

/// The signature of a manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSignature {
    /// The identifier of the key that signed.
    pub key_id: String,
    /// The 64 bytes of the signature, as 128 lowercase hex characters.
    pub ed25519_hex: String,
}

/// The manifest of a bundle. It is canonical JSON. `manifest_digest` covers every member but
/// itself and `signature`, under the domain `task-runtime.evidence-bundle-manifest`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    /// The version of this manifest form.
    pub schema_version: SchemaVersion,
    /// The identifier of this bundle.
    pub bundle_id: Id,
    /// The task that the bundle is about.
    pub task_id: Id,
    /// The epoch of the database that the export read.
    pub database_epoch: Id,
    /// The trusted time of the export.
    pub exported_at: Instant,
    /// The version of the runtime that wrote the bundle.
    pub software_version: String,
    /// What the bundle left out.
    pub redaction: Redaction,
    /// The record files, sorted by path.
    pub records: Vec<BundleRecord>,
    /// The chain file.
    pub chain: Option<BundleChain>,
    /// The digest of every member but this one and `signature`.
    pub manifest_digest: Digest,
    /// The signature, or `None` for an unsigned bundle.
    pub signature: Option<ManifestSignature>,
}

impl BundleManifest {
    /// Computes the digest of every member but `manifest_digest` and `signature`: the SHA-256 of
    /// the canonical bytes of the manifest without those members and with the domain member added.
    pub fn digest(&self) -> Result<Digest, RuntimeError> {
        let mut value =
            serde_json::to_value(self).map_err(|_| ambiguous("the manifest does not serialize"))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| ambiguous("the manifest is not an object"))?;
        object.remove("manifest_digest");
        object.remove("signature");
        object.insert(
            "domain".to_owned(),
            Value::String(MANIFEST_DOMAIN.to_owned()),
        );
        canonical::bytes(&value)
            .map(|bytes| Digest::sha256(&bytes))
            .map_err(from_reason)
    }

    /// Returns the manifest with `manifest_digest` set to the digest of the other members.
    pub fn sealed(mut self) -> Result<Self, RuntimeError> {
        self.manifest_digest = self.digest()?;
        Ok(self)
    }

    /// Returns the canonical bytes that `manifest.json` holds.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RuntimeError> {
        canonical::bytes(self).map_err(from_reason)
    }
}

/// Returns the bytes that a manifest signature covers: the tag, one line feed, and the digest
/// text with its `sha-256:` prefix.
pub fn signing_input(digest: &Digest) -> Vec<u8> {
    format!("{SIGNING_TAG}\n{digest}").into_bytes()
}

/// Returns the text that replaces an approval nonce: `redacted:` and the digest of the tag
/// `task-runtime/approval-nonce/v1`, one line feed, and the nonce.
pub fn redacted_nonce(nonce: &str) -> String {
    let digest = Digest::sha256(format!("{NONCE_TAG}\n{nonce}").as_bytes());
    format!("{REDACTED_PREFIX}{digest}")
}

/// Returns the approval as a JSON value with both nonce members replaced. The two members must
/// hold the same nonce, and the nonce must appear nowhere else in the value.
pub fn redact_approval(approval: &Approval) -> Result<Value, RuntimeError> {
    redact_value(
        serde_json::to_value(approval).map_err(|_| ambiguous("an approval does not serialize"))?,
    )
}

/// Replaces both nonce members of an approval value. When the nonce text still appears anywhere
/// in the result, in a member that the redaction does not know or in a key, the call fails and the
/// value is not used.
fn redact_value(mut value: Value) -> Result<Value, RuntimeError> {
    let nonce = match (
        value.pointer(NONCE_MEMBERS[0]),
        value.pointer(NONCE_MEMBERS[1]),
    ) {
        (Some(Value::String(top)), Some(Value::String(inner))) if top == inner => top.clone(),
        _ => return Err(ambiguous("an approval holds no single nonce")),
    };
    let replacement = Value::String(redacted_nonce(&nonce));
    for member in NONCE_MEMBERS {
        if let Some(slot) = value.pointer_mut(member) {
            *slot = replacement.clone();
        }
    }
    let text =
        serde_json::to_string(&value).map_err(|_| ambiguous("an approval does not serialize"))?;
    if text.contains(&nonce) {
        return Err(ambiguous(
            "an approval holds its nonce in an unknown member",
        ));
    }
    Ok(value)
}

/// Returns whether `name` is 1 to 64 bytes: `a-z` or `0-9` first, then those and `.`, `_`, `-`.
/// A key identifier and the name of a bundle directory have this form.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// A part of a key that sorts text bytewise and integers numerically.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SortPart {
    Text(String),
    Integer(u64),
}

fn text(id: &Id) -> KeyPart {
    KeyPart::Text(id.as_str().to_owned())
}

/// One record that goes into the bundle.
struct Item {
    object: ObjectRef,
    state: ObjectState,
    bytes: Vec<u8>,
    redacted: bool,
}

/// What the records of a task give.
struct Gathered {
    items: Vec<Item>,
    quarantines: BTreeSet<String>,
}

/// Returns whether a record of this kind is shared by tasks. The task does not own it.
fn is_shared(kind: ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::Profiles | ObjectKind::Acceptances | ObjectKind::Policies
    )
}

/// Collects the records of a bundle, keyed by kind and key.
struct Collector<'a, 'b> {
    tx: &'a Tx<'b>,
    max: usize,
    found: BTreeMap<(String, Vec<SortPart>), Item>,
}

impl Collector<'_, '_> {
    fn add<T: Serialize>(
        &mut self,
        kind: ObjectKind,
        key: Vec<KeyPart>,
        record: &T,
        redacted: bool,
    ) -> Result<(), RuntimeError> {
        let sort: Vec<SortPart> = key
            .iter()
            .map(|part| match part {
                KeyPart::Text(text) => SortPart::Text(text.clone()),
                KeyPart::Integer(number) => SortPart::Integer(*number),
            })
            .collect();
        let slot = (kind.as_str().to_owned(), sort);
        if self.found.contains_key(&slot) {
            return Ok(());
        }
        let object = ObjectRef::new(kind, key).map_err(from_store)?;
        let state = self
            .tx
            .object_state(&object)
            .map_err(from_store)?
            .ok_or_else(|| ambiguous("a record of the task has no stored state"))?;
        let bytes = canonical::bytes(record).map_err(from_reason)?;
        self.found.insert(
            slot,
            Item {
                object,
                state,
                bytes,
                redacted,
            },
        );
        check_record_bound(self.found.len(), self.max)
    }
}

fn gather(tx: &Tx<'_>, task_id: &Id, max_records: usize) -> Result<Gathered, RuntimeError> {
    let stored = |failure| from_store(failure);
    let task: TaskRun = tx
        .get_task(task_id)
        .map_err(stored)?
        .ok_or_else(|| ambiguous("the task is not stored"))?;
    let mut collector = Collector {
        tx,
        max: max_records,
        found: BTreeMap::new(),
    };
    collector.add(ObjectKind::Tasks, vec![text(&task.task_id)], &task, false)?;
    let mut profiles: BTreeSet<(String, String)> = BTreeSet::new();
    let mut policies: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut profile_ids: BTreeMap<String, Id> = BTreeMap::new();
    let mut policy_ids: BTreeMap<String, Id> = BTreeMap::new();
    let mut want_profile = |id: &Id, version: &str| {
        profile_ids.insert(id.as_str().to_owned(), id.clone());
        profiles.insert((id.as_str().to_owned(), version.to_owned()));
    };
    if let Some(reference) = &task.execution_profile_ref {
        want_profile(&reference.id, &reference.version);
    }
    let mut want_policy = |id: &Id, version: u64| {
        policy_ids.insert(id.as_str().to_owned(), id.clone());
        policies.insert((id.as_str().to_owned(), version));
    };
    for attempt in tx.list_task_attempts(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::Actions,
            vec![text(&attempt.action_id), text(&attempt.attempt_id)],
            &attempt,
            false,
        )?;
        want_profile(
            &attempt.execution_profile_ref.id,
            &attempt.execution_profile_ref.version,
        );
        want_policy(&attempt.policy_ref.id, attempt.policy_ref.version);
        if let Some((receipt, _)) = tx
            .get_receipt_for(&attempt.action_id, &attempt.attempt_id)
            .map_err(stored)?
        {
            collector.add(
                ObjectKind::Receipts,
                vec![text(&receipt.receipt_id)],
                &receipt,
                false,
            )?;
        }
    }
    for approval in tx.list_task_approvals(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::Approvals,
            vec![text(&approval.approval_id)],
            &redact_approval(&approval)?,
            true,
        )?;
    }
    for grant in tx.list_task_grants(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::Grants,
            vec![text(&grant.grant_id), KeyPart::Integer(grant.grant_version)],
            &grant,
            false,
        )?;
        want_policy(&grant.policy_id, grant.policy_version);
    }
    for reference in tx.list_context_refs(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::ContextRefs,
            vec![
                text(&reference.context_ref_id),
                KeyPart::Integer(reference.version),
            ],
            &reference,
            false,
        )?;
    }
    for placement in tx.list_task_placements(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::Placements,
            vec![text(&placement.placement_ref_id)],
            &placement,
            false,
        )?;
    }
    for admission in tx.list_task_admission_evidence(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::AdmissionEvidence,
            vec![text(&admission.admission_id)],
            &admission,
            false,
        )?;
        want_profile(
            &admission.execution_profile_ref.id,
            &admission.execution_profile_ref.version,
        );
    }
    for lease in tx.list_task_leases(task_id).map_err(stored)? {
        collector.add(
            ObjectKind::Leases,
            vec![text(&lease.lease_id)],
            &lease,
            false,
        )?;
        want_policy(&lease.policy_ref.id, lease.policy_ref.version);
    }
    for (id, version) in &profiles {
        let id = &profile_ids[id];
        let profile = tx
            .get_profile(id, version)
            .map_err(stored)?
            .ok_or_else(|| ambiguous("a profile that the task names is not stored"))?;
        collector.add(
            ObjectKind::Profiles,
            vec![text(id), KeyPart::Text(version.clone())],
            &profile,
            false,
        )?;
        for acceptance in tx.list_acceptances(id, version).map_err(stored)? {
            collector.add(
                ObjectKind::Acceptances,
                vec![text(&acceptance.acceptance_id)],
                &acceptance,
                false,
            )?;
        }
    }
    for (id, version) in &policies {
        let id = &policy_ids[id];
        // A lease names the policy that is current when its run starts, and that step does not
        // store the policy. A version that the database never stored has no record to hold.
        let Some(policy) = tx.get_policy(id, *version).map_err(stored)? else {
            continue;
        };
        collector.add(
            ObjectKind::Policies,
            vec![text(id), KeyPart::Integer(*version)],
            &policy,
            false,
        )?;
    }
    let quarantines = tx
        .list_task_quarantines(task_id)
        .map_err(stored)?
        .into_iter()
        .map(|row| row.quarantine_id.as_str().to_owned())
        .collect();
    Ok(Gathered {
        items: collector.found.into_values().collect(),
        quarantines,
    })
}

/// The identity of an object, for a lookup: its canonical JSON text.
fn object_text(object: &ObjectRef) -> Result<String, RuntimeError> {
    serde_json::to_string(object).map_err(|_| ambiguous("an object does not serialize"))
}

/// Refuses a bundle with more record files than `max`.
fn check_record_bound(files: usize, max: usize) -> Result<(), RuntimeError> {
    if files > max {
        return Err(unavailable("the bundle would exceed its size bounds"));
    }
    Ok(())
}

/// Refuses an organization directory that already holds the most bundles that it may.
fn check_bundle_count(held: usize) -> Result<(), RuntimeError> {
    if held >= MAX_BUNDLES_PER_ORGANIZATION {
        return Err(unavailable(
            "the organization holds the most bundles it may",
        ));
    }
    Ok(())
}

/// The sizes above which an export stops.
#[derive(Clone, Copy)]
struct Bounds {
    records: usize,
    rows: usize,
}

const BOUNDS: Bounds = Bounds {
    records: MAX_RECORD_FILES,
    rows: MAX_CHAIN_ROWS,
};

/// The rows that the chain file asks for, as the objects they are about.
struct Wanted<'a> {
    /// The records that the task owns and the quarantines of the task. The rows about them, and
    /// the restore rows that lie between those rows, go into the file.
    own: &'a [ObjectRef],
    /// The profiles and acceptances of the bundle. Their rows go into the file wherever they lie.
    shared: &'a [ObjectRef],
}

/// Reads the rows of the chain file, in `seq` order.
///
/// The work has two steps. First the index lists the `seq` of every row under each kind and first
/// key part of `wanted`, and under the restore epochs between the lowest and the highest `seq` of
/// the rows about `own`. Each list is cut at the remaining budget, and the call refuses as soon as
/// the lists together hold more than `max_rows` numbers, so a refusal reads no row. Only then does
/// the second step read each row by its `seq` and match the whole key on the decoded row. A row
/// about another object of the same kind and first key part stays out.
fn collect_rows(
    tx: &Tx<'_>,
    wanted: &Wanted<'_>,
    max_rows: usize,
) -> Result<Vec<EvidenceRow>, RuntimeError> {
    let stored = |failure| from_store(failure);
    let over = || unavailable("the bundle would exceed its size bounds");
    let mut remaining = max_rows;
    // The names that each group asks for. The function keeps one set for each group.
    let mut name_sets: Vec<BTreeSet<String>> = Vec::new();
    // Each listed `seq`, with the index of the name set of its group. A restore row has no name
    // set, and every restore row goes into the file.
    let mut listed: BTreeMap<u64, Option<usize>> = BTreeMap::new();
    let mut own_seqs: Option<(u64, u64)> = None;
    for (objects, is_own) in [(wanted.own, true), (wanted.shared, false)] {
        let mut groups: BTreeMap<(&str, String), (ObjectKind, KeyPart, BTreeSet<String>)> =
            BTreeMap::new();
        for object in objects {
            let Some(first) = object.key.first() else {
                continue;
            };
            let part = match first {
                KeyPart::Text(text) => format!("t{text}"),
                KeyPart::Integer(number) => format!("i{number}"),
            };
            groups
                .entry((object.kind.as_str(), part))
                .or_insert_with(|| (object.kind, first.clone(), BTreeSet::new()))
                .2
                .insert(object_text(object)?);
        }
        for (_, (kind, first, names)) in groups {
            let seqs = tx
                .evidence_seqs_under(kind, &first, remaining.saturating_add(1))
                .map_err(stored)?;
            remaining = remaining.checked_sub(seqs.len()).ok_or_else(over)?;
            let group = name_sets.len();
            name_sets.push(names);
            for seq in seqs {
                if is_own {
                    own_seqs = Some(match own_seqs {
                        None => (seq, seq),
                        Some((low, high)) => (low.min(seq), high.max(seq)),
                    });
                }
                listed.insert(seq, Some(group));
            }
        }
    }
    if let Some((low, high)) = own_seqs {
        let seqs = tx
            .evidence_seqs_of_kind_between(
                ObjectKind::RestoreEpochs,
                low,
                high,
                remaining.saturating_add(1),
            )
            .map_err(stored)?;
        remaining.checked_sub(seqs.len()).ok_or_else(over)?;
        for seq in seqs {
            listed.entry(seq).or_insert(None);
        }
    }
    let mut found = Vec::new();
    for (seq, group) in listed {
        let row = tx
            .evidence_row(seq)
            .map_err(stored)?
            .ok_or_else(|| ambiguous("a listed evidence row is missing"))?;
        if let Some(index) = group {
            let names = name_sets
                .get(index)
                .ok_or_else(|| ambiguous("a listed evidence row has no name set"))?;
            if !names.contains(&object_text(&row.entry.object)?) {
                continue;
            }
        }
        found.push(row);
    }
    Ok(found)
}

/// Checks that each row hashes from its own `prev_hash` and entry, and that two rows with
/// neighbouring `seq` are linked.
fn check_rows(rows: &[EvidenceRow]) -> Result<(), RuntimeError> {
    let broken = || ambiguous("the evidence rows do not verify");
    let mut previous: Option<&EvidenceRow> = None;
    for row in rows {
        if entry_hash(&row.prev_hash, &row.entry).map_err(|_| broken())? != row.hash {
            return Err(broken());
        }
        if let Some(before) = previous {
            if row.seq <= before.seq || (row.seq == before.seq + 1 && row.prev_hash != before.hash)
            {
                return Err(broken());
            }
        }
        previous = Some(row);
    }
    Ok(())
}

/// The last row of the chain file about one record.
struct LastEntry {
    seq: u64,
    version: u64,
    digest: Digest,
}

/// The bundle, built in memory and checked, before any file is written.
struct Assembled {
    files: Vec<(String, Vec<u8>)>,
    records: Vec<BundleRecord>,
    redacted: Vec<RedactedRecord>,
    chain_bytes: Vec<u8>,
    chain: BundleChain,
}

/// Reads the records and the evidence rows of the task in the open transaction and builds the
/// bundle.
///
/// The count of the records is checked first, then each record is checked as it is read. The rows
/// come from [`collect_rows`]. Before anything is written, each row must hash from its own
/// `prev_hash`, rows with neighbouring `seq` must link, no stored entry may be damaged, and the last row about each record must
/// carry the version and digest that the record has now.
fn assemble(tx: &Tx<'_>, task_id: &Id, bounds: Bounds) -> Result<Assembled, RuntimeError> {
    let stored = |failure| from_store(failure);
    check_record_bound(
        usize::try_from(tx.count_task_records(task_id).map_err(stored)?).unwrap_or(usize::MAX),
        bounds.records,
    )?;
    // A damaged entry has no kind in the index, so the lookups below would skip it. A row about
    // the task could hide in it, so any damaged entry stops the export.
    if tx.evidence_has_damaged_entry().map_err(stored)? {
        return Err(ambiguous("an evidence entry is damaged"));
    }
    let Gathered { items, quarantines } = gather(tx, task_id, bounds.records)?;
    let mut own: Vec<ObjectRef> = items
        .iter()
        .filter(|item| !is_shared(item.object.kind))
        .map(|item| item.object.clone())
        .collect();
    for id in &quarantines {
        own.push(
            ObjectRef::new(ObjectKind::Quarantines, vec![KeyPart::Text(id.clone())])
                .map_err(stored)?,
        );
    }
    let shared: Vec<ObjectRef> = items
        .iter()
        .filter(|item| {
            matches!(
                item.object.kind,
                ObjectKind::Profiles | ObjectKind::Acceptances
            )
        })
        .map(|item| item.object.clone())
        .collect();
    let rows = collect_rows(
        tx,
        &Wanted {
            own: &own,
            shared: &shared,
        },
        bounds.rows,
    )?;
    check_rows(&rows)?;

    let mut position: HashMap<String, usize> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        position.insert(object_text(&item.object)?, index);
    }
    let mut last: Vec<Option<LastEntry>> = items.iter().map(|_| None).collect();
    let mut chain_bytes = Vec::new();
    for row in &rows {
        if let Some(index) = position.get(&object_text(&row.entry.object)?) {
            last[*index] = Some(LastEntry {
                seq: row.seq,
                version: row.entry.object_version,
                digest: row.entry.object_digest.clone(),
            });
        }
        let line = json!({
            "seq": row.seq,
            "prev_hash": row.prev_hash.to_string(),
            "hash": row.hash.to_string(),
            "entry": serde_json::to_value(&row.entry)
                .map_err(|_| ambiguous("an entry does not serialize"))?,
        });
        chain_bytes.extend(canonical::bytes(&line).map_err(from_reason)?);
        chain_bytes.push(b'\n');
    }

    // The last row about a record must name the state that the record has now. Every own record,
    // profile and acceptance needs one in the file. A policy never has one, so the last row about
    // it anywhere in the chain is the check. That row stays out of the bundle.
    let mismatch = || ambiguous("the last entry about a record does not match the stored record");
    for (item, entry) in items.iter().zip(&last) {
        match entry {
            Some(entry)
                if entry.version == item.state.version && entry.digest == item.state.digest => {}
            Some(_) => return Err(mismatch()),
            None if item.object.kind == ObjectKind::Policies => {
                let seq = tx
                    .evidence_last_seq(&item.object)
                    .map_err(stored)?
                    .ok_or_else(|| ambiguous("no evidence entry names a policy"))?;
                let row = tx
                    .evidence_row(seq)
                    .map_err(stored)?
                    .ok_or_else(|| ambiguous("no evidence entry names a policy"))?;
                if row.entry.object_version != item.state.version
                    || row.entry.object_digest != item.state.digest
                {
                    return Err(mismatch());
                }
            }
            None => {
                return Err(ambiguous(
                    "the chain file holds no entry about a record of the task",
                ))
            }
        }
    }
    let head = rows
        .last()
        .map(|row| ChainHead {
            seq: row.seq,
            hash: row.hash.as_digest().clone(),
        })
        .ok_or_else(|| ambiguous("no evidence entry names a record of the task"))?;

    // The record files, numbered per kind in key order.
    let mut files = Vec::new();
    let mut records = Vec::new();
    let mut redacted = Vec::new();
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for (item, entry) in items.iter().zip(&last) {
        let kind = item.object.kind.as_str();
        let count = counts.entry(kind).or_insert(0);
        *count += 1;
        let path = format!("records/{kind}/{count:06}.json");
        records.push(BundleRecord {
            path: path.clone(),
            object: item.object.clone(),
            object_version: item.state.version,
            sha256: Digest::sha256(&item.bytes),
            bytes: item.bytes.len() as u64,
            entry_seq: entry.as_ref().map(|entry| entry.seq),
        });
        if item.redacted {
            redacted.push(RedactedRecord {
                path: path.clone(),
                members: NONCE_MEMBERS
                    .iter()
                    .map(|member| (*member).to_owned())
                    .collect(),
            });
        }
    }
    for (item, record) in items.into_iter().zip(&records) {
        files.push((record.path.clone(), item.bytes));
    }
    records.sort_by(|a, b| a.path.cmp(&b.path));
    redacted.sort_by(|a, b| a.path.cmp(&b.path));
    let chain = BundleChain {
        path: CHAIN_FILE.to_owned(),
        sha256: Digest::sha256(&chain_bytes),
        bytes: chain_bytes.len() as u64,
        rows: rows.len() as u64,
        head,
    };
    Ok(Assembled {
        files,
        records,
        redacted,
        chain_bytes,
        chain,
    })
}

/// The refusal for every failure after the secret read, so the caller learns nothing about the
/// secret.
fn signing_key_failure() -> RuntimeError {
    unavailable("the signing key cannot be used")
}

/// Resolves the seed and builds the signing key. The seed bytes stay in zeroizing memory.
fn signing_key_of(seed_text: &[u8]) -> Result<SigningKey, RuntimeError> {
    let well_formed = seed_text.len() == 64
        && seed_text
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
    if !well_formed {
        return Err(ambiguous(
            "the signing credential is not 64 lowercase hex characters",
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(seed_text, &mut seed[..])
        .map_err(|_| ambiguous("the signing credential does not decode"))?;
    Ok(SigningKey::from_bytes(&seed))
}

impl Runtime {
    /// Writes the evidence bundle of one task to the directory `<org_id>/<name>` below the
    /// configured export directory, and returns its manifest.
    ///
    /// The caller must hold the audit consumer role for the organization of the task. `name` is
    /// one path component of 1 to 64 bytes: `a-z` or `0-9` first, then those and `.`, `_`, `-`.
    /// The export directory is `RuntimeConfig::evidence_export_dir`. It must exist, it must not
    /// be a symbolic link, and it must not lie inside the state directory. It, and the directory
    /// of the organization, must belong to the owner of the state directory and have no group or
    /// other write bit. The runtime creates the directory of the organization, with mode 0700,
    /// when it is missing, and refuses when that path exists and is not a directory. That
    /// directory holds at most 1000 entries. The bundle must not exist. The work happens in a
    /// sibling directory with mode 0700, which is renamed to the bundle as the last step. A
    /// failure removes the sibling directory, and removes the reserved bundle path with a plain
    /// remove, which leaves a directory that another party filled. The records and the chain come
    /// from one read transaction. The chain file holds the whole rows about the records that the
    /// task owns, about its quarantines, and about the profiles and acceptances of the bundle
    /// wherever they lie in the chain, and the restore rows that lie between the first and the
    /// last row about the records and quarantines of the task. It never holds a row about a
    /// policy. The export lists the `seq` of the rows of every group first, and refuses when the
    /// lists together pass the row bound, before it reads any row. Then it reads each row, checks
    /// each row as a link of the chain, and checks that the last whole entry about each own
    /// record, profile, and acceptance names the state that the record has now. A policy is
    /// checked against the last row about it anywhere in the chain, and that row stays out of the
    /// file. All of this happens before any file is written, and a failure writes nothing. A
    /// bundle that would hold more than 100000 record files, or more than 250000 chain rows, is
    /// `DEPENDENCY_UNAVAILABLE`, and so is every export while any stored evidence entry of the
    /// database is damaged, that is, not valid JSON or with no object kind, until the database is
    /// repaired or restored. A task that exceeds a bound cannot be exported; a harness that
    /// writes more checkpoints than the bound puts its own task past it. The cost of a call
    /// depends on the task and not on the size of the database. The export writes no row and no
    /// entry.
    ///
    /// With `sign_with`, the key must be configured in `RuntimeConfig::evidence_signing_keys` for
    /// the organization of the task. The secret source resolves its credential to the seed, which
    /// must be exactly 64 lowercase hex characters. Every failure after the secret read gives
    /// `DEPENDENCY_UNAVAILABLE` with one message. The bundle holds the key identifier and the
    /// signature, and never the seed or the public key.
    pub async fn export_evidence(
        &self,
        principal: &Principal,
        task_id: &Id,
        name: &str,
        options: ExportOptions,
    ) -> Result<EvidenceBundle, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::AuditConsumer).await?;
        let task = self.load_task(task_id)?;
        self.authorize(principal, Role::AuditConsumer, &task.org_id)
            .await?;
        let RedactionClass::Default = options.redaction_class;
        if !valid_name(name) {
            return Err(ambiguous("the bundle name is not valid"));
        }
        let root = self.export_root()?;
        let signer = match &options.sign_with {
            None => None,
            Some(key_id) => {
                let key = self
                    .inner
                    .config
                    .evidence_signing_keys
                    .get(key_id)
                    .filter(|key| valid_name(key_id) && key.org_ids.contains(&task.org_id))
                    .ok_or_else(|| ambiguous("the signing key is not available for this task"))?;
                let secret = self
                    .inner
                    .adapters
                    .secrets
                    .resolve(&key.credential_ref)
                    .await
                    .map_err(|_| signing_key_failure())?;
                let signing_key =
                    signing_key_of(secret.expose()).map_err(|_| signing_key_failure())?;
                Some((key_id.clone(), signing_key))
            }
        };
        let org_dir = self.organization_directory(&root, &task.org_id)?;
        let held = std::fs::read_dir(&org_dir)
            .map_err(|_| unavailable("the evidence export directory is not usable"))?
            .count();
        check_bundle_count(held)?;
        let dest = org_dir.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&dest)
            .map_err(|failure| {
                if failure.kind() == std::io::ErrorKind::AlreadyExists {
                    ambiguous("the bundle destination exists")
                } else {
                    unavailable("the bundle destination cannot be created")
                }
            })?;
        let partial = org_dir.join(format!("{name}.partial-{}", ids::nonce()));
        let built = self.build_bundle(task_id, &partial, signer);
        let placed = built.and_then(|manifest| {
            std::fs::rename(&partial, &dest)
                .map_err(|_| unavailable("the bundle cannot be moved"))?;
            sync_dir(&org_dir)?;
            Ok(manifest)
        });
        match placed {
            Ok(manifest) => Ok(EvidenceBundle {
                path: dest,
                manifest,
            }),
            Err(failure) => {
                // The partial directory is this call's own tree. The reserved destination is empty
                // until the last rename, so a plain remove takes it away. It fails, and leaves the
                // directory, when another party put something in it.
                let _ = std::fs::remove_dir_all(&partial);
                let _ = std::fs::remove_dir(&dest);
                Err(failure)
            }
        }
    }

    /// Returns the directory of the organization below the export directory, and creates it with
    /// mode 0700 when it is missing. A path that exists and is not a directory, or is a link, is
    /// refused. Every defect gives one message.
    fn organization_directory(&self, root: &Path, org_id: &Id) -> Result<PathBuf, RuntimeError> {
        let unusable = || unavailable("the evidence export directory is not usable");
        let dir = root.join(org_id.as_str());
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => {
                self.check_trusted(&metadata)?;
                Ok(dir)
            }
            Ok(_) => Err(unusable()),
            Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => {
                match DirBuilder::new().mode(0o700).create(&dir) {
                    Ok(()) => {}
                    Err(failure) if failure.kind() == std::io::ErrorKind::AlreadyExists => {
                        let metadata = std::fs::symlink_metadata(&dir).map_err(|_| unusable())?;
                        if !metadata.is_dir() {
                            return Err(unusable());
                        }
                        self.check_trusted(&metadata)?;
                    }
                    Err(_) => return Err(unusable()),
                }
                sync_dir(root)?;
                Ok(dir)
            }
            Err(_) => Err(unusable()),
        }
    }

    /// Refuses a directory that the owner of the state directory does not own, or that a group or
    /// another user can write. Every defect gives the message of an unusable export directory.
    fn check_trusted(&self, metadata: &std::fs::Metadata) -> Result<(), RuntimeError> {
        let unusable = || unavailable("the evidence export directory is not usable");
        let state = std::fs::metadata(&self.inner.config.state_dir).map_err(|_| unusable())?;
        if metadata.uid() != state.uid() || metadata.mode() & 0o022 != 0 {
            return Err(unusable());
        }
        Ok(())
    }

    /// Returns the configured export directory after its checks. Every defect gives one message.
    fn export_root(&self) -> Result<PathBuf, RuntimeError> {
        let unusable = || unavailable("the evidence export directory is not usable");
        let root = self
            .inner
            .config
            .evidence_export_dir
            .as_ref()
            .ok_or_else(|| unavailable("evidence export is not configured"))?;
        if !root.is_absolute() {
            return Err(unusable());
        }
        let metadata = std::fs::symlink_metadata(root).map_err(|_| unusable())?;
        if !metadata.is_dir() {
            return Err(unusable());
        }
        let resolved = std::fs::canonicalize(root).map_err(|_| unusable())?;
        let state = std::fs::canonicalize(&self.inner.config.state_dir).map_err(|_| unusable())?;
        if resolved.starts_with(&state) {
            return Err(unusable());
        }
        self.check_trusted(&metadata)?;
        Ok(root.clone())
    }

    fn build_bundle(
        &self,
        task_id: &Id,
        partial: &Path,
        signer: Option<(String, SigningKey)>,
    ) -> Result<BundleManifest, RuntimeError> {
        let plan = self.read(|tx| Ok(assemble(tx, task_id, BOUNDS)))??;
        private_dir(partial)?;
        private_dir(&partial.join("records"))?;
        let mut made = BTreeSet::new();
        for (path, bytes) in &plan.files {
            let directory = partial.join(
                Path::new(path)
                    .parent()
                    .ok_or_else(|| ambiguous("a record path has no directory"))?,
            );
            if made.insert(directory.clone()) {
                private_dir(&directory)?;
            }
            write_private(&partial.join(path), bytes)?;
        }
        write_private(&partial.join(CHAIN_FILE), &plan.chain_bytes)?;
        let exported_at = self.time()?.instant;
        let database_epoch = self.read(|tx| Ok(Id::parse(&tx.neuron_epoch()?)?))?;
        let mut manifest = BundleManifest {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            bundle_id: ids::mint("bundle").map_err(from_reason)?,
            task_id: task_id.clone(),
            database_epoch,
            exported_at,
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            redaction: Redaction {
                class: RedactionClass::Default,
                records: plan.redacted,
            },
            records: plan.records,
            chain: Some(plan.chain),
            manifest_digest: Digest::sha256(b""),
            signature: None,
        }
        .sealed()?;
        if let Some((key_id, key)) = signer {
            let signature = key.sign(&signing_input(&manifest.manifest_digest));
            drop(key);
            manifest.signature = Some(ManifestSignature {
                key_id,
                ed25519_hex: hex::encode(signature.to_bytes()),
            });
        }
        let manifest_bytes = manifest.to_bytes()?;
        write_private(&partial.join(MANIFEST_FILE), &manifest_bytes)?;
        for path in made {
            sync_dir(&path)?;
        }
        sync_dir(&partial.join("records"))?;
        sync_dir(partial)?;
        // Every file must read back with its digest and size.
        let mismatch = || ambiguous("a written file does not match its listing");
        for record in &manifest.records {
            let (digest, bytes) = hash_file(&partial.join(&record.path))?;
            if digest != record.sha256 || bytes != record.bytes {
                return Err(mismatch());
            }
        }
        let chain = manifest.chain.as_ref().ok_or_else(mismatch)?;
        let (digest, bytes) = hash_file(&partial.join(CHAIN_FILE))?;
        if digest != chain.sha256 || bytes != chain.bytes {
            return Err(mismatch());
        }
        let (digest, bytes) = hash_file(&partial.join(MANIFEST_FILE))?;
        if digest != Digest::sha256(&manifest_bytes) || bytes != manifest_bytes.len() as u64 {
            return Err(mismatch());
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_bundle_count, check_record_bound, check_rows, collect_rows, redact_value, Collector,
        Wanted, MAX_BUNDLES_PER_ORGANIZATION, MAX_CHAIN_ROWS, MAX_RECORD_FILES,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use task_runtime_core::ids::Id;
    use task_runtime_core::instant::Instant;
    use task_runtime_core::reason::ReasonCode;
    use task_runtime_store::{
        EvidenceEntry, KeyPart, ObjectKind, ObjectRef, OpenOptions, Store, StoreError,
    };

    #[test]
    fn a_bundle_of_more_record_files_than_the_bound_is_refused() {
        assert_eq!(MAX_RECORD_FILES, 100_000);
        assert!(check_record_bound(0, MAX_RECORD_FILES).is_ok());
        assert!(check_record_bound(MAX_RECORD_FILES, MAX_RECORD_FILES).is_ok());
        let refusal =
            check_record_bound(MAX_RECORD_FILES + 1, MAX_RECORD_FILES).expect_err("over the bound");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert!(check_record_bound(3, 3).is_ok());
        assert!(check_record_bound(4, 3).is_err());
    }

    #[test]
    fn an_organization_directory_that_holds_the_most_bundles_takes_no_more() {
        assert!(check_bundle_count(0).is_ok());
        assert!(check_bundle_count(MAX_BUNDLES_PER_ORGANIZATION - 1).is_ok());
        let refusal = check_bundle_count(MAX_BUNDLES_PER_ORGANIZATION).expect_err("at the limit");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(MAX_BUNDLES_PER_ORGANIZATION, 1_000);
        assert_eq!(MAX_CHAIN_ROWS, 250_000);
    }

    fn meta() -> ObjectRef {
        ObjectRef::new(
            ObjectKind::Meta,
            vec![KeyPart::Text("database_epoch".to_owned())],
        )
        .expect("an object")
    }

    fn store_with_rows(count: usize) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("a directory");
        let store = Store::open(
            &dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: Id::parse("db_00000000000000000000000000000001").expect("an id"),
            },
        )
        .expect("the store opens");
        store
            .immediate(|tx| {
                for _ in 0..count {
                    let state = tx.object_state(&meta())?.expect("the epoch row");
                    tx.evidence_append(&EvidenceEntry {
                        kind: "epoch.noted".to_owned(),
                        object: meta(),
                        object_version: state.version,
                        object_digest: state.digest,
                        actor: "runtime".to_owned(),
                        reason: None,
                        at: Instant::parse("2026-11-28T12:00:00.000+00:00").expect("an instant"),
                        details: None,
                    })?;
                }
                Ok::<(), StoreError>(())
            })
            .expect("the rows append");
        (dir, store)
    }

    #[test]
    fn the_rows_of_the_file_stop_at_the_bound_and_a_refusal_reads_no_row() {
        let (dir, store) = store_with_rows(5);
        let own = [meta()];
        let wanted = Wanted {
            own: &own,
            shared: &[],
        };
        let rows = store
            .read(|tx| Ok(collect_rows(tx, &wanted, 5)))
            .expect("reads")
            .expect("five rows fit in a bound of five");
        assert_eq!(rows.len(), 5);
        let refusal = store
            .read(|tx| Ok(collect_rows(tx, &wanted, 4)))
            .expect("reads")
            .expect_err("six rows do not fit in four");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);

        // A row that is listed but cannot be read fails a read of that row, so a refusal that
        // comes first shows that the call read no row.
        damage_but_keep_listed(&dir, 1);
        let refusal = store
            .read(|tx| Ok(collect_rows(tx, &wanted, 2)))
            .expect("reads")
            .expect_err("the bound is passed");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(refusal.message, "the bundle would exceed its size bounds");
    }

    fn second_meta() -> ObjectRef {
        ObjectRef::new(ObjectKind::Meta, vec![KeyPart::Text("second".to_owned())])
            .expect("an object")
    }

    /// Stores a second metadata row, and appends `count` rows about it.
    fn append_second_rows(dir: &tempfile::TempDir, store: &Store, count: usize) {
        rusqlite::Connection::open(dir.path().join("store.db"))
            .expect("opens")
            .execute("INSERT INTO meta (key, value) VALUES ('second', 'x')", [])
            .expect("a second row");
        store
            .immediate(|tx| {
                for _ in 0..count {
                    let state = tx.object_state(&second_meta())?.expect("the second row");
                    tx.evidence_append(&EvidenceEntry {
                        kind: "epoch.noted".to_owned(),
                        object: second_meta(),
                        object_version: state.version,
                        object_digest: state.digest,
                        actor: "runtime".to_owned(),
                        reason: None,
                        at: Instant::parse("2026-11-28T12:00:00.000+00:00").expect("an instant"),
                        details: None,
                    })?;
                }
                Ok::<(), StoreError>(())
            })
            .expect("the rows append");
    }

    /// Damages row `seq` so that the index still lists it under the epoch row, and a read of it
    /// fails as a break in the chain.
    fn damage_but_keep_listed(dir: &tempfile::TempDir, seq: u64) {
        let connection = rusqlite::Connection::open(dir.path().join("store.db")).expect("opens");
        connection
            .execute_batch(&format!(
                "DROP TRIGGER evidence_append_only_update; \
                 DROP TRIGGER evidence_append_only_delete; \
                 UPDATE evidence SET entry = \
                 CAST('{{\"object\":{{\"kind\":\"meta\",\"key\":[\"database_epoch\"]}}}}' AS BLOB) \
                 WHERE seq = {seq};"
            ))
            .expect("a row is damaged");
    }

    #[test]
    fn the_rows_of_every_group_are_counted_before_any_row_is_read() {
        // Two groups of three rows each. The first group alone fits in a bound of four, the sum
        // does not. The first row of the first group cannot be read, so a call that reads rows
        // before it has counted every group fails as a broken chain and not as a refusal for size.
        let (dir, store) = store_with_rows(3);
        append_second_rows(&dir, &store, 3);
        damage_but_keep_listed(&dir, 1);
        let own = [meta(), second_meta()];
        let wanted = Wanted {
            own: &own,
            shared: &[],
        };
        let refusal = store
            .read(|tx| Ok(collect_rows(tx, &wanted, 4)))
            .expect("reads")
            .expect_err("six rows do not fit in four");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(refusal.message, "the bundle would exceed its size bounds");
        // With room for every row, the unreadable row is what stops the call.
        let failure = store
            .read(|tx| Ok(collect_rows(tx, &wanted, 6)))
            .expect("reads")
            .expect_err("a row cannot be read");
        assert_ne!(failure.message, "the bundle would exceed its size bounds");
    }

    #[test]
    fn the_record_bound_stops_the_gathering_at_the_first_record_past_it() {
        let (dir, store) = store_with_rows(0);
        rusqlite::Connection::open(dir.path().join("store.db"))
            .expect("opens")
            .execute("INSERT INTO meta (key, value) VALUES ('second', 'x')", [])
            .expect("a second row");
        let second = ObjectRef::new(ObjectKind::Meta, vec![KeyPart::Text("second".to_owned())])
            .expect("an object");
        let refusal = store
            .read(|tx| {
                let mut collector = Collector {
                    tx,
                    max: 1,
                    found: BTreeMap::new(),
                };
                collector
                    .add(ObjectKind::Meta, meta().key, &Value::Null, false)
                    .expect("one record fits in a bound of one");
                // A record that does not exist would fail for another reason, so the refusal for
                // size is the proof that the bound was checked right after the second insert.
                Ok(collector.add(ObjectKind::Meta, second.key.clone(), &Value::Null, false))
            })
            .expect("reads")
            .expect_err("two records do not fit in a bound of one");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(refusal.message, "the bundle would exceed its size bounds");
    }

    #[test]
    fn a_nonce_in_a_member_that_the_redaction_does_not_know_stops_the_export() {
        let nonce = "nonce-0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
        let known = json!({"nonce": nonce, "binding": {"approval": {"nonce": nonce}}});
        let redacted = redact_value(known).expect("the two known members redact");
        assert!(!redacted.to_string().contains(nonce));
        let hidden = json!({
            "nonce": nonce,
            "binding": {"approval": {"nonce": nonce}},
            "note": {"echo": format!("seen {nonce}")},
        });
        let refusal = redact_value(hidden).expect_err("a third place holds the nonce");
        assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
        let in_a_key = json!({
            "nonce": nonce,
            "binding": {"approval": {"nonce": nonce}},
            nonce: 1,
        });
        assert!(redact_value(in_a_key).is_err());
    }

    #[test]
    fn a_row_that_hashes_wrongly_or_links_wrongly_does_not_verify() {
        let (_dir, store) = store_with_rows(3);
        let rows = store.evidence_walk(1).expect("the chain walks");
        assert!(check_rows(&rows).is_ok());
        // A gap is allowed: the rows with `seq` 1 and 3 are not neighbours.
        assert!(check_rows(&[rows[0].clone(), rows[2].clone()]).is_ok());
        let mut wrong = rows.clone();
        wrong[1].entry.actor = "uid:9".to_owned();
        assert!(check_rows(&wrong).is_err());
        assert!(check_rows(&[rows[1].clone(), rows[0].clone()]).is_err());
        let mut relinked = rows.clone();
        relinked[2].prev_hash = rows[0].hash.clone();
        assert!(check_rows(&relinked).is_err());
    }
}
