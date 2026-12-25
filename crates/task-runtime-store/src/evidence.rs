//! The evidence chain: one append-only hash chain for the database.
//!
//! An entry names one stored row by its table, key, version, and digest, and says who did what to
//! it and why. Each stored row also holds the hash of the row before it.
//!
//! The hash has no key. Anyone who can write the database file can rewrite the tail of the chain
//! and recompute every hash after the change, and the result verifies. Verification alone finds
//! accidental damage; an edit of a row's entry, previous hash, or hash, unless its own hash and
//! every hash after it are recomputed; a removal or reorder of a row that has a later row, unless
//! every hash after it is recomputed; and an entry that fails its bounds. It finds nothing more.
//! The `seq` is not part of the hash: a change to the `seq` values that keeps them in increasing
//! order verifies. Removing rows from the end leaves a shorter chain that verifies. To detect a
//! rewrite, a truncated tail, or a rollback of the file up to a known row, keep a `(seq, hash)`
//! pair outside the database. The check is: the walked chain verifies from genesis, and its row at
//! that `seq` has that `hash`. The pair protects only the rows up to its `seq`; rows after it can
//! still be rewritten with recomputed hashes.
//!
//! # Hash
//!
//! The hash of an entry is the SHA-256 of the RFC 8785 bytes of one object: the eight members of
//! the entry, plus `"prev_hash"`, the hash of the previous row in its `sha-256:` wire form, and
//! `"domain"`, set to `task-runtime.evidence-entry`. The first row uses `sha-256:` followed by 64
//! zeros as its previous hash. The `entry` column holds the RFC 8785 bytes of the entry alone; the
//! `prev_hash` and `hash` columns hold the wire form of each digest.
//!
//! # Entry
//!
//! An entry has exactly these members: `kind`, `object`, `object_version`, `object_digest`,
//! `actor`, `reason`, `at`, and `details`. An empty `reason` or `details` is `null`, never
//! omitted. `object` is `{"kind": <ObjectKind>, "key": [<KeyPart>...]}`, where a key part is a
//! JSON string or a JSON integer.
//!
//! # Row check
//!
//! For every object kind except `rejected_acceptance` and `denied_request`,
//! [`Tx::evidence_append`] requires that the named row exists now and that the entry carries the
//! row's current version and digest, which [`Tx::object_state`] returns. The chain then names only
//! states the database held.
//!
//! A `denied_request` entry names a refused profile decision request, whatever the reason: a role
//! check, a stale version, a key reused with another request, or an input the store cannot accept.
//! The `reason` holds the code, and the request changed no row. Its key is the method, the
//! principal, and the idempotency key of the request, its `object_version` is 0, and its
//! `object_digest` is the digest of the request. The same request may be refused again, so the
//! chain can hold several entries with one key.
//!
//! The version and digest of each table:
//!
//! - A record table takes its version from its token column: `state_version` for `tasks`,
//!   `acceptance_version` for `acceptances`, and `row_version` for every other record table. Its
//!   digest is the SHA-256 of the RFC 8785 bytes of the stored record with the member `"domain"`
//!   set to `task-runtime.row.<table>`. The tables `acceptances`, `admission_evidence`, and
//!   `leases` use the record reference digest of their record instead.
//! - A table without a record has a digest over its columns: the SHA-256 of the RFC 8785 bytes of
//!   an object that holds every column except `seq` and `row_version`, plus the `domain` member.
//!   An integer column is a JSON integer, a budget column (`limits`, `reserved`, `settled`,
//!   `amounts`, `held`) is the JSON value its text holds, any other text column is a JSON string,
//!   and SQL `NULL` is `null`. Its version is its `row_version`, or 0 when the table has none.

use crate::records::ambiguous;
use crate::writer::{Store, Tx};
use crate::StoreError;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::OptionalExtension;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::task_run::{record_reference_digest, ReferencedRecord};
use task_runtime_core::records::BoundedValue;
use task_runtime_core::strict_json::{self, StrictMode};

/// The domain member of every entry hash preimage.
const ENTRY_DOMAIN: &str = "task-runtime.evidence-entry";

/// The largest integer the canonical form carries: 2^53 - 1.
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// The columns whose text holds a JSON value.
const BUDGET_COLUMNS: [&str; 5] = ["limits", "reserved", "settled", "amounts", "held"];

/// The hash of one evidence row, or the genesis value that precedes the first row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryHash(Digest);

impl EntryHash {
    /// Returns the previous hash of the first row: `sha-256:` and 64 zeros.
    pub fn genesis() -> EntryHash {
        EntryHash(
            Digest::parse(&format!("sha-256:{}", "0".repeat(64)))
                .expect("64 zeros are a valid digest"),
        )
    }

    /// Returns the digest.
    pub fn as_digest(&self) -> &Digest {
        &self.0
    }

    /// Parses the `sha-256:` wire form.
    pub fn parse(text: &str) -> Result<EntryHash, StoreError> {
        Digest::parse(text)
            .map(EntryHash)
            .map_err(StoreError::Reason)
    }
}

impl std::fmt::Display for EntryHash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The table an entry's object lives in. `RejectedAcceptance` names an acceptance decision that
/// was refused and so has no row. `DeniedRequest` names a refused profile decision request,
/// whatever the reason; its `reason` holds the code. It changes no row, so it has none.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// A task.
    Tasks,
    /// An authority grant version.
    Grants,
    /// An approval.
    Approvals,
    /// One attempt of an action.
    Actions,
    /// An action receipt.
    Receipts,
    /// A task context reference version.
    ContextRefs,
    /// A placement decision reference.
    Placements,
    /// An execution assurance profile version.
    Profiles,
    /// An execution profile acceptance.
    Acceptances,
    /// Execution admission evidence.
    AdmissionEvidence,
    /// An execution lease.
    Leases,
    /// A policy version.
    Policies,
    /// A pending approval request.
    ApprovalRequests,
    /// A claim.
    Claims,
    /// A budget ledger.
    Ledgers,
    /// A budget reservation.
    Reservations,
    /// An inference request.
    InferenceRequests,
    /// A quarantine.
    Quarantines,
    /// A restore epoch.
    RestoreEpochs,
    /// A signed organization policy revision.
    OrgPolicyRevisions,
    /// An organization's restore fence.
    OrgRestoreFence,
    /// A database metadata row.
    Meta,
    /// A refused acceptance decision, which has no row.
    RejectedAcceptance,
    /// A request refused before it changed any row, which has no row.
    DeniedRequest,
}

/// The type of one key part.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Part {
    Text,
    Integer,
}

/// Where a row's version comes from.
#[derive(Clone, Copy)]
enum Version {
    Column(&'static str),
    Zero,
}

/// How a row's digest is built.
#[derive(Clone, Copy)]
enum DigestOf {
    Record,
    Reference,
    Columns,
}

/// The key columns, version, and digest of one table.
struct Spec {
    table: &'static str,
    key: &'static [(&'static str, Part)],
    version: Version,
    digest: DigestOf,
}

impl ObjectKind {
    /// Returns the table name, which is also the wire name of the kind.
    pub fn as_str(self) -> &'static str {
        self.spec().table
    }

    fn spec(self) -> Spec {
        use DigestOf::{Columns, Record, Reference};
        use Part::{Integer, Text};
        use Version::{Column, Zero};
        let (table, key, version, digest): (&str, &'static [(&str, Part)], Version, DigestOf) =
            match self {
                Self::Tasks => (
                    "tasks",
                    &[("task_id", Text)],
                    Column("state_version"),
                    Record,
                ),
                Self::Grants => (
                    "grants",
                    &[("grant_id", Text), ("grant_version", Integer)],
                    Column("row_version"),
                    Record,
                ),
                Self::Approvals => (
                    "approvals",
                    &[("approval_id", Text)],
                    Column("row_version"),
                    Record,
                ),
                Self::Actions => (
                    "actions",
                    &[("action_id", Text), ("attempt_id", Text)],
                    Column("row_version"),
                    Record,
                ),
                Self::Receipts => (
                    "receipts",
                    &[("receipt_id", Text)],
                    Column("row_version"),
                    Record,
                ),
                Self::ContextRefs => (
                    "context_refs",
                    &[("context_ref_id", Text), ("version", Integer)],
                    Column("row_version"),
                    Record,
                ),
                Self::Placements => (
                    "placements",
                    &[("placement_ref_id", Text)],
                    Column("row_version"),
                    Record,
                ),
                Self::Profiles => (
                    "profiles",
                    &[("profile_id", Text), ("profile_version", Text)],
                    Column("row_version"),
                    Record,
                ),
                Self::Acceptances => (
                    "acceptances",
                    &[("acceptance_id", Text)],
                    Column("acceptance_version"),
                    Reference,
                ),
                Self::AdmissionEvidence => (
                    "admission_evidence",
                    &[("admission_id", Text)],
                    Column("row_version"),
                    Reference,
                ),
                Self::Leases => (
                    "leases",
                    &[("lease_id", Text)],
                    Column("row_version"),
                    Reference,
                ),
                Self::Policies => (
                    "policies",
                    &[("policy_id", Text), ("policy_version", Integer)],
                    Column("row_version"),
                    Record,
                ),
                Self::ApprovalRequests => {
                    ("approval_requests", &[("approval_id", Text)], Zero, Columns)
                }
                Self::Claims => ("claims", &[("claim_id", Text)], Zero, Columns),
                Self::Ledgers => (
                    "ledgers",
                    &[("org_id", Text), ("grant_id", Text)],
                    Column("row_version"),
                    Columns,
                ),
                Self::Reservations => (
                    "reservations",
                    &[("reservation_id", Text)],
                    Column("row_version"),
                    Columns,
                ),
                Self::InferenceRequests => (
                    "inference_requests",
                    &[("inference_id", Text)],
                    Column("row_version"),
                    Columns,
                ),
                Self::Quarantines => (
                    "quarantines",
                    &[("quarantine_id", Text)],
                    Column("row_version"),
                    Columns,
                ),
                Self::RestoreEpochs => {
                    ("restore_epochs", &[("restore_epoch", Text)], Zero, Columns)
                }
                Self::OrgPolicyRevisions => (
                    "org_policy_revisions",
                    &[("org_id", Text), ("policy_revision", Integer)],
                    Zero,
                    Columns,
                ),
                Self::OrgRestoreFence => ("org_restore_fence", &[("org_id", Text)], Zero, Columns),
                Self::Meta => ("meta", &[("key", Text)], Zero, Columns),
                Self::RejectedAcceptance => (
                    "rejected_acceptance",
                    &[("acceptance_id", Text)],
                    Zero,
                    Columns,
                ),
                Self::DeniedRequest => (
                    "denied_request",
                    &[
                        ("method", Text),
                        ("principal", Text),
                        ("idempotency_key", Text),
                    ],
                    Zero,
                    Columns,
                ),
            };
        Spec {
            table,
            key,
            version,
            digest,
        }
    }
}

/// One part of an object key: a JSON string or a JSON integer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum KeyPart {
    /// A text part, such as an identifier.
    Text(String),
    /// An integer part, such as a version.
    Integer(u64),
}

impl<'de> Deserialize<'de> for KeyPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(text) => Ok(Self::Text(text)),
            Value::Number(number) => number
                .as_u64()
                .filter(|value| *value <= MAX_INTEGER)
                .map(Self::Integer)
                .ok_or_else(|| serde::de::Error::custom("a key integer is out of range")),
            _ => Err(serde::de::Error::custom(
                "a key part is a string or an integer",
            )),
        }
    }
}

/// The row an entry is about: its table and its key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawObjectRef")]
pub struct ObjectRef {
    /// The table of the row.
    pub kind: ObjectKind,
    /// The key parts of the row, in the order of the table's key columns.
    pub key: Vec<KeyPart>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObjectRef {
    kind: ObjectKind,
    key: Vec<KeyPart>,
}

impl TryFrom<RawObjectRef> for ObjectRef {
    type Error = ReasonCode;

    fn try_from(raw: RawObjectRef) -> Result<Self, Self::Error> {
        let object = Self {
            kind: raw.kind,
            key: raw.key,
        };
        object.check()?;
        Ok(object)
    }
}

impl ObjectRef {
    /// Builds a reference, checking that `key` has the parts, in the order and of the types, that
    /// the table's key has: `tasks` takes one string, `grants` a string then an integer, and so on
    /// down to `meta`, which takes one string. A mismatch fails with `INPUT_AMBIGUOUS`.
    pub fn new(kind: ObjectKind, key: Vec<KeyPart>) -> Result<ObjectRef, StoreError> {
        let object = Self { kind, key };
        object.check().map_err(StoreError::Reason)?;
        Ok(object)
    }

    fn check(&self) -> Result<(), ReasonCode> {
        let shape = self.kind.spec().key;
        if shape.len() != self.key.len() {
            return Err(ReasonCode::InputAmbiguous);
        }
        for ((_, part), value) in shape.iter().zip(&self.key) {
            let fits = match (part, value) {
                (Part::Text, KeyPart::Text(_)) => true,
                (Part::Integer, KeyPart::Integer(number)) => *number <= MAX_INTEGER,
                _ => false,
            };
            if !fits {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        Ok(())
    }

    fn key_values(&self) -> Result<Vec<SqlValue>, StoreError> {
        self.key
            .iter()
            .map(|part| match part {
                KeyPart::Text(text) => Ok(SqlValue::Text(text.clone())),
                KeyPart::Integer(number) => i64::try_from(*number)
                    .map(SqlValue::Integer)
                    .map_err(|_| ambiguous()),
            })
            .collect()
    }
}

/// One entry of the evidence chain.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawEntry")]
pub struct EvidenceEntry {
    /// What happened: 1 to 64 bytes, starting with `a-z`, then `a-z`, `0-9`, `.`, or `-`.
    pub kind: String,
    /// The row the entry is about.
    pub object: ObjectRef,
    /// The version of the row the entry names, at most 2^53 - 1.
    pub object_version: u64,
    /// The digest of the row the entry names.
    pub object_digest: Digest,
    /// Who acted: 1 to 256 bytes.
    pub actor: String,
    /// Why, or `None`; 1 to 256 bytes when present.
    pub reason: Option<String>,
    /// When it happened.
    pub at: Instant,
    /// More detail, or `None`. A JSON `null` is not allowed: it would read back as `None`.
    pub details: Option<BoundedValue>,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    kind: String,
    object: ObjectRef,
    object_version: u64,
    object_digest: Digest,
    actor: String,
    #[serde(deserialize_with = "present")]
    reason: Option<String>,
    at: Instant,
    #[serde(deserialize_with = "present")]
    details: Option<Value>,
}

impl TryFrom<RawEntry> for EvidenceEntry {
    type Error = ReasonCode;

    fn try_from(raw: RawEntry) -> Result<Self, Self::Error> {
        let details = raw
            .details
            .map(|value| match raw.kind.as_str() {
                "action.intent-recorded" | "action.dispatch-marked" => {
                    BoundedValue::action_details(value)
                }
                _ => BoundedValue::new(value),
            })
            .transpose()?;
        let entry = Self {
            kind: raw.kind,
            object: raw.object,
            object_version: raw.object_version,
            object_digest: raw.object_digest,
            actor: raw.actor,
            reason: raw.reason,
            at: raw.at,
            details,
        };
        entry.check()?;
        Ok(entry)
    }
}

impl EvidenceEntry {
    fn check(&self) -> Result<(), ReasonCode> {
        let kind = self.kind.as_bytes();
        let kind_ok = matches!(
            self.kind.as_str(),
            "org_policy_applied" | "org_restore_fence_cleared"
        ) || !kind.is_empty()
            && kind.len() <= 64
            && kind[0].is_ascii_lowercase()
            && kind[1..].iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
            });
        let sized = |text: &str| !text.is_empty() && text.len() <= 256;
        if !kind_ok
            || !sized(&self.actor)
            || self.reason.as_deref().is_some_and(|reason| !sized(reason))
            || self.object_version > MAX_INTEGER
            || self
                .details
                .as_ref()
                .is_some_and(|details| details.as_value().is_null())
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.object.check()
    }
}

/// One stored row of the chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRow {
    /// The position of the row in the chain; it increases by at least one per row.
    pub seq: u64,
    /// The entry.
    pub entry: EvidenceEntry,
    /// The hash of the previous row, or the genesis hash for the first row.
    pub prev_hash: EntryHash,
    /// The hash of this row.
    pub hash: EntryHash,
}

/// The row at which the chain stops verifying, or which the store cannot read as a chain row.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the evidence chain breaks at seq {seq}")]
pub struct ChainBreak {
    /// The `seq` of the first row that fails.
    pub seq: u64,
}

/// The current version and digest of a stored row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectState {
    /// The version of the row.
    pub version: u64,
    /// The digest of the row.
    pub digest: Digest,
}

/// Computes the hash of `entry` after the row whose hash is `prev`.
pub fn entry_hash(prev: &EntryHash, entry: &EvidenceEntry) -> Result<EntryHash, StoreError> {
    let mut preimage = serde_json::to_value(entry).map_err(|_| ambiguous())?;
    let object = preimage.as_object_mut().ok_or_else(ambiguous)?;
    object.insert("prev_hash".to_owned(), Value::String(prev.to_string()));
    object.insert("domain".to_owned(), Value::String(ENTRY_DOMAIN.to_owned()));
    Ok(EntryHash(Digest::sha256(&canonical::bytes(&preimage)?)))
}

/// Verifies `rows` from the start of the chain and returns the hash of the last row.
///
/// The first row must carry the genesis hash as its previous hash. Every row must have a `seq`
/// greater than the row before it, carry the previous row's hash, and hold the hash that its
/// entry produces. The first row that fails is the [`ChainBreak`]. An empty slice verifies to the
/// genesis hash.
///
/// The check finds accidental damage; an edit of a row in `rows` (its entry, previous hash, or
/// hash), unless its own hash and every hash after it are recomputed; a removal or reorder of a row
/// that has a later row, unless every hash after it is recomputed; and an entry that fails its
/// bounds. The `seq` is not part of the hash: a change to the `seq` values that keeps them in
/// increasing order verifies. The hash has no key, so a writer of the database file can rewrite
/// rows and recompute every later hash, and the result verifies. A truncated tail and a rollback of
/// the whole file also verify, because every earlier prefix is a valid chain.
///
/// To detect any of these, keep a `(seq, hash)` pair outside the database. The check against it
/// is: the walked chain verifies from genesis, and its row at that `seq` has that `hash`. The pair
/// protects only the rows up to its `seq`. A later head alone cannot tell an append from a
/// rewrite.
pub fn evidence_verify(rows: &[EvidenceRow]) -> Result<EntryHash, ChainBreak> {
    evidence_verify_from(&EntryHash::genesis(), rows)
}

/// Verifies `rows` that start after a row whose hash is `anchor`, and returns the last hash.
///
/// It applies the rules of [`evidence_verify`], with `anchor` in place of the genesis hash. Use
/// it for a walk that starts after the first row. The anchor is only as trustworthy as the place
/// it was kept in; the same limits on a truncated tail or a rollback apply.
pub fn evidence_verify_from(
    anchor: &EntryHash,
    rows: &[EvidenceRow],
) -> Result<EntryHash, ChainBreak> {
    let mut previous = anchor.clone();
    let mut last_seq: Option<u64> = None;
    for row in rows {
        let broken = ChainBreak { seq: row.seq };
        if last_seq.is_some_and(|last| row.seq <= last) || row.prev_hash != previous {
            return Err(broken);
        }
        row.entry.check().map_err(|_| broken)?;
        let expected = entry_hash(&previous, &row.entry).map_err(|_| broken)?;
        if expected != row.hash {
            return Err(broken);
        }
        last_seq = Some(row.seq);
        previous = row.hash.clone();
    }
    Ok(previous)
}

fn decode_row(
    seq: u64,
    entry: &[u8],
    prev_hash: &str,
    hash: &str,
) -> Result<EvidenceRow, ChainBreak> {
    let broken = ChainBreak { seq };
    let decoded: EvidenceEntry =
        strict_json::from_slice(entry, StrictMode::NoFloats).map_err(|_| broken)?;
    if canonical::bytes(&decoded).map_err(|_| broken)? != entry {
        return Err(broken);
    }
    Ok(EvidenceRow {
        seq,
        entry: decoded,
        prev_hash: EntryHash::parse(prev_hash).map_err(|_| broken)?,
        hash: EntryHash::parse(hash).map_err(|_| broken)?,
    })
}

/// The digest of a record with the row domain of `table`: the SHA-256 of the canonical bytes of
/// the record with the member `domain` set to `task-runtime.row.<table>`.
///
/// This is the digest that an entry carries for the kinds that have no reference digest of their
/// own. The record is the parsed record file, so the store and a reader of an exported bundle
/// form the same digest.
pub fn row_digest(mut object: Value, table: &str) -> Result<Digest, StoreError> {
    let members = object.as_object_mut().ok_or_else(ambiguous)?;
    members.insert(
        "domain".to_owned(),
        Value::String(format!("task-runtime.row.{table}")),
    );
    Ok(Digest::sha256(&canonical::bytes(&object)?))
}

fn reference_digest<T: ReferencedRecord + DeserializeOwned>(
    bytes: &[u8],
) -> Result<Digest, StoreError> {
    let record: T = strict_json::from_slice(bytes, StrictMode::NoFloats)?;
    Ok(record_reference_digest(&record)?)
}

fn to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| ambiguous())
}

fn column_json(name: &str, value: ValueRef<'_>) -> Result<Value, StoreError> {
    match value {
        ValueRef::Null => Ok(Value::Null),
        ValueRef::Integer(number) if number.unsigned_abs() <= MAX_INTEGER => {
            Ok(Value::from(number))
        }
        ValueRef::Text(bytes) if BUDGET_COLUMNS.contains(&name) => {
            Ok(strict_json::from_slice(bytes, StrictMode::NoFloats)?)
        }
        ValueRef::Text(bytes) => Ok(Value::String(
            String::from_utf8(bytes.to_vec()).map_err(|_| ambiguous())?,
        )),
        _ => Err(ambiguous()),
    }
}

fn where_clause(key: &[(&'static str, Part)]) -> String {
    key.iter()
        .enumerate()
        .map(|(index, (column, _))| format!("{column} = ?{}", index + 1))
        .collect::<Vec<_>>()
        .join(" AND ")
}

impl Tx<'_> {
    /// Returns the current version and digest of the row `object` names, or `None` when the row
    /// does not exist. A `rejected_acceptance` or `denied_request` object has no row, so it always
    /// gives `None`.
    ///
    /// A caller builds an entry from this pair; [`Tx::evidence_append`] checks the entry against
    /// it. See the module documentation for the version and digest of each table.
    ///
    /// The pair is the state at the time of the call, inside the open transaction. Read it, and
    /// append the entry, after the last write to the row in this transaction. An entry appended
    /// before a later write names a state that never commits. The store does not check this.
    pub fn object_state(&self, object: &ObjectRef) -> Result<Option<ObjectState>, StoreError> {
        object.check()?;
        let spec = object.kind.spec();
        if matches!(
            object.kind,
            ObjectKind::RejectedAcceptance | ObjectKind::DeniedRequest
        ) {
            return Ok(None);
        }
        let key = object.key_values()?;
        let condition = where_clause(spec.key);
        match spec.digest {
            DigestOf::Columns => self.column_state(&spec, &condition, &key),
            DigestOf::Record | DigestOf::Reference => {
                let Version::Column(token) = spec.version else {
                    return Err(ambiguous());
                };
                let stored: Option<(i64, Vec<u8>)> = self
                    .connection
                    .query_row(
                        &format!(
                            "SELECT {token}, record FROM {} WHERE {condition}",
                            spec.table
                        ),
                        rusqlite::params_from_iter(&key),
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((version, bytes)) = stored else {
                    return Ok(None);
                };
                let digest = match (spec.digest, object.kind) {
                    (DigestOf::Reference, ObjectKind::Acceptances) => {
                        reference_digest::<ExecutionProfileAcceptance>(&bytes)?
                    }
                    (DigestOf::Reference, ObjectKind::AdmissionEvidence) => {
                        reference_digest::<ExecutionAdmissionEvidence>(&bytes)?
                    }
                    (DigestOf::Reference, ObjectKind::Leases) => {
                        reference_digest::<ExecutionLease>(&bytes)?
                    }
                    _ => row_digest(
                        strict_json::from_slice(&bytes, StrictMode::NoFloats)?,
                        spec.table,
                    )?,
                };
                Ok(Some(ObjectState {
                    version: to_u64(version)?,
                    digest,
                }))
            }
        }
    }

    fn column_state(
        &self,
        spec: &Spec,
        condition: &str,
        key: &[SqlValue],
    ) -> Result<Option<ObjectState>, StoreError> {
        let mut statement = self
            .connection
            .prepare(&format!("SELECT * FROM {} WHERE {condition}", spec.table))?;
        let names: Vec<String> = statement.column_names().map(str::to_owned).collect();
        let mut rows = statement.query(rusqlite::params_from_iter(key))?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let mut members = Map::new();
        let mut version = 0;
        for (index, name) in names.iter().enumerate() {
            let value = row.get_ref(index)?;
            match name.as_str() {
                "seq" => {}
                // Keep legacy reservation evidence stable across the schema upgrade.
                "owner_kind" if spec.table == "reservations" => {}
                "child_grant_id" | "org_unit_id" | "org_period_id" | "org_charged_path_json"
                    if matches!(value, ValueRef::Null) => {}
                "row_version" => match value {
                    ValueRef::Integer(number) => version = to_u64(number)?,
                    _ => return Err(ambiguous()),
                },
                _ => {
                    members.insert(name.clone(), column_json(name, value)?);
                }
            }
        }
        if matches!(spec.version, Version::Zero) && version != 0 {
            return Err(ambiguous());
        }
        Ok(Some(ObjectState {
            version,
            digest: row_digest(Value::Object(members), spec.table)?,
        }))
    }

    /// Appends `entry` to the chain and returns its hash.
    ///
    /// The entry must meet its bounds: `kind` of 1 to 64 bytes that start with `a-z` and go on
    /// with `a-z`, `0-9`, `.`, or `-`; `actor` of 1 to 256 bytes; `reason` absent or 1 to 256
    /// bytes; `object_version` at most 2^53 - 1; and an object key that fits its table.
    ///
    /// For every kind except `rejected_acceptance` and `denied_request`, the row must exist and
    /// the entry must carry
    /// its current version and digest, as [`Tx::object_state`] returns them. A
    /// `rejected_acceptance` entry needs no row, but no `acceptances` row may hold its
    /// `acceptance_id`, and `object_version` must be at least 1. The caller supplies the record
    /// reference digest of the refused record. A `denied_request` entry needs no row either, and
    /// its `object_version` must be 0; repeats are allowed. Any failed check gives
    /// `INPUT_AMBIGUOUS`.
    ///
    /// Append after the last write to the named row in the transaction: the entry is checked
    /// against the row as it is at the call, and a later write in the same transaction leaves the
    /// chain naming a state that never committed. The store does not check this.
    ///
    /// The canonical bytes of the entry must read back through the strict reader to the same
    /// bytes, as the walk reads them; an entry that does not, such as `details` nested too deeply,
    /// fails with `INPUT_AMBIGUOUS`. `details` must not be JSON `null`. A `rejected_acceptance`
    /// entry records its `acceptance_id`; a second entry with the same id fails with
    /// `IDEMPOTENCY_CONFLICT`, and an acceptance with that id is refused when inserted. If the
    /// head row of the chain has an unreadable hash, the call fails with [`StoreError::Chain`].
    ///
    /// There is one chain per database. The new row takes the hash of the row with the greatest
    /// `seq` as its previous hash, or the genesis hash when the chain is empty. The append is part
    /// of the caller's transaction and rolls back with it.
    pub fn evidence_append(&mut self, entry: &EvidenceEntry) -> Result<EntryHash, StoreError> {
        let connection = self.writable()?;
        entry.check()?;
        if entry.object.kind == ObjectKind::RejectedAcceptance {
            let KeyPart::Text(acceptance_id) = &entry.object.key[0] else {
                return Err(ambiguous());
            };
            let stored: bool = connection.query_row(
                "SELECT EXISTS (SELECT 1 FROM acceptances WHERE acceptance_id = ?1)",
                [acceptance_id],
                |row| row.get(0),
            )?;
            if stored || entry.object_version < 1 {
                return Err(ambiguous());
            }
        } else if entry.object.kind == ObjectKind::DeniedRequest {
            if entry.object_version != 0 {
                return Err(ambiguous());
            }
        } else {
            let state = self.object_state(&entry.object)?.ok_or_else(ambiguous)?;
            if state.version != entry.object_version || state.digest != entry.object_digest {
                return Err(ambiguous());
            }
        }
        let bytes = canonical::bytes(entry)?;
        let decoded: EvidenceEntry =
            strict_json::from_slice(&bytes, StrictMode::NoFloats).map_err(|_| ambiguous())?;
        if canonical::bytes(&decoded)? != bytes {
            return Err(ambiguous());
        }
        let head: Option<(i64, String)> = connection
            .query_row(
                "SELECT seq, hash FROM evidence ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    let hash = match row.get_ref(1)? {
                        ValueRef::Text(text) => String::from_utf8(text.to_vec()).ok(),
                        _ => None,
                    };
                    Ok((row.get(0)?, hash.unwrap_or_default()))
                },
            )
            .optional()?;
        let previous = match head {
            Some((seq, text)) => EntryHash::parse(&text).map_err(|_| {
                StoreError::Chain(ChainBreak {
                    seq: u64::try_from(seq).unwrap_or(0),
                })
            })?,
            None => EntryHash::genesis(),
        };
        let hash = entry_hash(&previous, entry)?;
        // The refused id is recorded only after every check has passed, so a failed call leaves
        // the id free.
        if let (ObjectKind::RejectedAcceptance, Some(KeyPart::Text(acceptance_id))) =
            (entry.object.kind, entry.object.key.first())
        {
            connection
                .execute(
                    "INSERT INTO rejected_acceptances (acceptance_id) VALUES (?1)",
                    [acceptance_id],
                )
                .map_err(|error| {
                    crate::records::unique_as(error, ReasonCode::IdempotencyConflict)
                })?;
        }
        connection.execute(
            "INSERT INTO evidence (entry, prev_hash, hash) VALUES (?1, ?2, ?3)",
            rusqlite::params![bytes, previous.to_string(), hash.to_string()],
        )?;
        Ok(hash)
    }
}

/// The indexed expression of the object kind of a stored entry. It is `NULL` for an entry that is
/// not JSON, so the index builds, and a lookup runs, over a database that holds a damaged row. The
/// migration that creates the `evidence_object` index holds the same text.
const KIND_EXPRESSION: &str = "CASE WHEN json_valid(CAST(entry AS TEXT)) THEN \
     json_extract(CAST(entry AS TEXT), '$.object.kind') END";

/// The indexed expression of the first key part of the object of a stored entry.
const FIRST_PART_EXPRESSION: &str = "CASE WHEN json_valid(CAST(entry AS TEXT)) THEN \
     json_extract(CAST(entry AS TEXT), '$.object.key[0]') END";

/// The query behind [`Tx::evidence_has_damaged_entry`]. It tests the indexed kind expression for
/// `NULL`, so the index answers it.
const DAMAGED_ENTRY_QUERY: &str = "SELECT EXISTS (SELECT 1 FROM evidence WHERE \
     (CASE WHEN json_valid(CAST(entry AS TEXT)) THEN \
     json_extract(CAST(entry AS TEXT), '$.object.kind') END) IS NULL)";

impl Tx<'_> {
    /// Returns the evidence rows with `seq >= from_seq`, in ascending order, inside this
    /// transaction.
    ///
    /// Each stored entry is read through the strict reader and must encode to the same bytes it
    /// was stored as, and both hashes must parse as digests. A column of the wrong type, text that
    /// is not UTF-8, or a `seq` below 1 also fails. A row that fails any of these fails the whole
    /// walk with [`StoreError::Chain`] at that row's `seq`, or at 0 for a `seq` below 1. Pass the
    /// rows to [`evidence_verify`], or to [`evidence_verify_from`] with the hash of the row before
    /// `from_seq`.
    pub fn evidence_rows(&self, from_seq: u64) -> Result<Vec<EvidenceRow>, StoreError> {
        let from = i64::try_from(from_seq).map_err(|_| ambiguous())?;
        // The first row of a chain has `seq` 1, so a row below 1 is never part of a valid
        // chain. The walk always returns such a row, and it fails as a break at 0.
        let mut statement = self.connection.prepare(
            "SELECT seq, entry, prev_hash, hash FROM evidence \
             WHERE seq >= ?1 OR seq < 1 ORDER BY seq ASC",
        )?;
        let mut stored = statement.query([from])?;
        let mut rows = Vec::new();
        while let Some(row) = stored.next()? {
            rows.push(Self::read_evidence_row(row)?);
        }
        Ok(rows)
    }

    fn read_evidence_row(row: &rusqlite::Row<'_>) -> Result<EvidenceRow, StoreError> {
        let seq = match row.get_ref(0)? {
            ValueRef::Integer(seq) => seq,
            _ => 0,
        };
        let broken = StoreError::Chain(ChainBreak {
            seq: u64::try_from(seq).unwrap_or(0),
        });
        let (
            ValueRef::Integer(_),
            ValueRef::Blob(entry),
            ValueRef::Text(prev),
            ValueRef::Text(hash),
        ) = (
            row.get_ref(0)?,
            row.get_ref(1)?,
            row.get_ref(2)?,
            row.get_ref(3)?,
        )
        else {
            return Err(broken);
        };
        let (Ok(prev), Ok(hash)) = (std::str::from_utf8(prev), std::str::from_utf8(hash)) else {
            return Err(broken);
        };
        let Ok(seq) = u64::try_from(seq) else {
            return Err(broken);
        };
        if seq == 0 {
            return Err(broken);
        }
        decode_row(seq, entry, prev, hash).map_err(StoreError::Chain)
    }

    /// Returns the `seq` of the last evidence row about `object`, or `None` when no row is about
    /// it. The lookup uses the `evidence_object` index and decodes no entry for the caller.
    ///
    /// A row is about an object when its stored entry has that object kind and exactly that many
    /// key parts, each equal to the given part in value and in type. The match is by JSON path and
    /// by bound value, never by a text pattern. The index narrows the rows by kind and first key
    /// part. The other key parts filter the rows that remain. A stored entry that is not JSON is
    /// about no object.
    pub fn evidence_last_seq(&self, object: &ObjectRef) -> Result<Option<u64>, StoreError> {
        let (sql, values) = last_seq_lookup(object)?;
        let found: Option<i64> = self
            .connection
            .query_row(&sql, rusqlite::params_from_iter(values), |row| row.get(0))
            .optional()?;
        found
            .map(|seq| u64::try_from(seq).map_err(|_| ambiguous()))
            .transpose()
    }

    /// Returns the `seq` of the rows whose object has this kind and this first key part, whatever
    /// their other key parts are, in ascending order. At most `limit` values come back. It is one
    /// seek in the `evidence_object` index, and it decodes no entry. The caller reads each row by
    /// its `seq` and matches the whole key on the decoded row.
    pub fn evidence_seqs_under(
        &self,
        kind: ObjectKind,
        first: &KeyPart,
        limit: usize,
    ) -> Result<Vec<u64>, StoreError> {
        let (sql, values) = seqs_under_lookup(kind, first, limit)?;
        self.collect_seqs(&sql, values)
    }

    /// Returns the `seq` of the rows whose object has this kind and whose `seq` lies in
    /// `from_seq..=through_seq`, in ascending order. At most `limit` values come back. The index
    /// holds the kind, so the read does not visit a row of another kind.
    pub fn evidence_seqs_of_kind_between(
        &self,
        kind: ObjectKind,
        from_seq: u64,
        through_seq: u64,
        limit: usize,
    ) -> Result<Vec<u64>, StoreError> {
        let (sql, values) = seqs_of_kind_lookup(kind, from_seq, through_seq, limit)?;
        self.collect_seqs(&sql, values)
    }

    fn collect_seqs(&self, sql: &str, values: Vec<SqlValue>) -> Result<Vec<u64>, StoreError> {
        let mut statement = self.connection.prepare(sql)?;
        let found = statement
            .query_map(rusqlite::params_from_iter(values), |row| {
                row.get::<_, i64>(0)
            })?
            .collect::<Result<Vec<i64>, _>>()?;
        found
            .into_iter()
            .map(|seq| u64::try_from(seq).map_err(|_| ambiguous()))
            .collect()
    }

    /// Returns whether any stored entry is not valid JSON. Such an entry has no object kind in the
    /// `evidence_object` index, so the lookups by object skip it. The check is one index seek.
    pub fn evidence_has_damaged_entry(&self) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .query_row(DAMAGED_ENTRY_QUERY, [], |row| row.get::<_, i64>(0))?
            != 0)
    }

    /// Returns the evidence row at `seq`, or `None` when there is none. The row is checked as
    /// [`Tx::evidence_rows`] checks a row.
    pub fn evidence_row(&self, seq: u64) -> Result<Option<EvidenceRow>, StoreError> {
        let at = i64::try_from(seq).map_err(|_| ambiguous())?;
        let mut statement = self
            .connection
            .prepare_cached("SELECT seq, entry, prev_hash, hash FROM evidence WHERE seq = ?1")?;
        let mut stored = statement.query([at])?;
        stored.next()?.map(Self::read_evidence_row).transpose()
    }
}

fn key_value(part: &KeyPart) -> Result<SqlValue, StoreError> {
    Ok(match part {
        KeyPart::Text(text) => SqlValue::Text(text.clone()),
        KeyPart::Integer(number) => {
            SqlValue::Integer(i64::try_from(*number).map_err(|_| ambiguous())?)
        }
    })
}

fn limit_value(limit: usize) -> SqlValue {
    SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX))
}

/// Builds the query that lists the `seq` of the rows with this kind and first key part. Only the
/// two indexed expressions and `seq` are tested, so the lookup is one index seek.
fn seqs_under_lookup(
    kind: ObjectKind,
    first: &KeyPart,
    limit: usize,
) -> Result<(String, Vec<SqlValue>), StoreError> {
    Ok((
        format!(
            "SELECT seq FROM evidence WHERE {KIND_EXPRESSION} = ? AND {FIRST_PART_EXPRESSION} = ? \
             AND seq >= 1 ORDER BY seq ASC LIMIT ?"
        ),
        vec![
            SqlValue::Text(kind.as_str().to_owned()),
            key_value(first)?,
            limit_value(limit),
        ],
    ))
}

/// Builds the query that lists the `seq` of the rows of one kind in a range of `seq`.
fn seqs_of_kind_lookup(
    kind: ObjectKind,
    from_seq: u64,
    through_seq: u64,
    limit: usize,
) -> Result<(String, Vec<SqlValue>), StoreError> {
    let from = i64::try_from(from_seq).map_err(|_| ambiguous())?;
    let through = i64::try_from(through_seq).map_err(|_| ambiguous())?;
    Ok((
        format!(
            "SELECT seq FROM evidence WHERE {KIND_EXPRESSION} = ? AND seq >= ? AND seq <= ? \
             AND seq >= 1 ORDER BY seq ASC LIMIT ?"
        ),
        vec![
            SqlValue::Text(kind.as_str().to_owned()),
            SqlValue::Integer(from),
            SqlValue::Integer(through),
            limit_value(limit),
        ],
    ))
}

/// Builds the query and the bound values that find the last row about `object`.
///
/// The first two conditions match the expressions of the `evidence_object` index, so the index
/// serves the lookup. The condition on `seq` skips a row below 1, which is never part of a chain.
fn last_seq_lookup(object: &ObjectRef) -> Result<(String, Vec<SqlValue>), StoreError> {
    object.check()?;
    let keys = object.key_values()?;
    let mut conditions = vec![
        format!("{KIND_EXPRESSION} = ?"),
        format!("{FIRST_PART_EXPRESSION} = ?"),
        "seq >= 1".to_owned(),
        "json_array_length(CAST(entry AS TEXT), '$.object.key') = ?".to_owned(),
    ];
    let mut values = vec![
        SqlValue::Text(object.kind.as_str().to_owned()),
        keys.first().cloned().ok_or_else(ambiguous)?,
        SqlValue::Integer(i64::try_from(keys.len()).map_err(|_| ambiguous())?),
    ];
    for (index, value) in keys.into_iter().enumerate().skip(1) {
        conditions.push(format!(
            "json_extract(CAST(entry AS TEXT), '$.object.key[{index}]') = ?"
        ));
        values.push(value);
    }
    Ok((
        format!(
            "SELECT seq FROM evidence WHERE {} ORDER BY seq DESC LIMIT 1",
            conditions.join(" AND ")
        ),
        values,
    ))
}

impl Store {
    /// Returns the evidence rows with `seq >= from_seq`, in ascending order.
    ///
    /// The rows come from one read transaction. See [`Tx::evidence_rows`] for the checks.
    pub fn evidence_walk(&self, from_seq: u64) -> Result<Vec<EvidenceRow>, StoreError> {
        self.read(|tx| tx.evidence_rows(from_seq))
    }
}

#[cfg(test)]
mod tests {
    use super::{last_seq_lookup, seqs_of_kind_lookup, seqs_under_lookup};
    use crate::{KeyPart, ObjectKind, ObjectRef, OpenOptions, Store};
    use rusqlite::types::Value as SqlValue;
    use task_runtime_core::ids::Id;

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: Id::parse("db_00000000000000000000000000000001").unwrap(),
            },
        )
        .unwrap();
        (dir, store)
    }

    /// The lines of the query plan of one lookup.
    fn plan_of(store: &Store, sql: &str, values: Vec<SqlValue>) -> Vec<String> {
        store
            .read(|tx| {
                let mut statement = tx
                    .connection
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let lines: Vec<String> = statement
                    .query_map(rusqlite::params_from_iter(values), |row| row.get(3))?
                    .collect::<Result<_, _>>()?;
                Ok(lines)
            })
            .unwrap()
    }

    #[test]
    fn the_last_row_lookup_uses_the_object_index_and_no_table_scan() {
        let (_dir, store) = open();
        let one = ObjectRef::new(ObjectKind::Tasks, vec![KeyPart::Text("t".to_owned())]).unwrap();
        let two = ObjectRef::new(
            ObjectKind::Grants,
            vec![KeyPart::Text("g".to_owned()), KeyPart::Integer(2)],
        )
        .unwrap();
        for object in [&one, &two] {
            let (sql, values) = last_seq_lookup(object).unwrap();
            let plan = plan_of(&store, &sql, values);
            assert!(
                plan.iter()
                    .any(|line| line.contains("USING INDEX evidence_object")),
                "{plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN")),
                "{plan:?}"
            );
        }
    }

    #[test]
    fn the_lookup_by_kind_and_first_key_part_is_one_index_seek() {
        let (_dir, store) = open();
        let (sql, values) =
            seqs_under_lookup(ObjectKind::ContextRefs, &KeyPart::Text("c".to_owned()), 10).unwrap();
        let plan = plan_of(&store, &sql, values);
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(
            plan[0].starts_with("SEARCH evidence USING COVERING INDEX evidence_object")
                && plan[0].ends_with("(<expr>=? AND <expr>=? AND seq>?)"),
            "{plan:?}"
        );
    }

    #[test]
    fn the_check_for_a_damaged_entry_is_one_index_seek_and_no_scan() {
        let (_dir, store) = open();
        let plan = plan_of(&store, super::DAMAGED_ENTRY_QUERY, Vec::new());
        assert!(
            plan.iter()
                .any(|line| line.contains("USING COVERING INDEX evidence_object")),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|line| line.starts_with("SCAN evidence")),
            "{plan:?}"
        );
    }

    #[test]
    fn the_lookup_by_kind_and_range_is_one_index_seek_on_the_kind() {
        let (_dir, store) = open();
        let (sql, values) = seqs_of_kind_lookup(ObjectKind::RestoreEpochs, 1, 100, 10).unwrap();
        let plan = plan_of(&store, &sql, values);
        // The index seek finds the rows of the kind. Only those rows go through the sort.
        assert!(
            plan[0].starts_with("SEARCH evidence USING COVERING INDEX evidence_object")
                && plan[0].ends_with("(<expr>=?)"),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|line| line.starts_with("SCAN")),
            "{plan:?}"
        );
    }
}
