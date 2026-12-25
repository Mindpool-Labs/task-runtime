//! Reads a bundle directory: the manifest, the layout, and every record file, with bounded
//! reads and without following a link.

use super::Hard;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use task_runtime_core::digest::Digest;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::action_receipt::ActionReceipt;
use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
use task_runtime_core::records::approval::Approval;
use task_runtime_core::records::context_ref::TaskContextRef;
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{record_reference_digest, TaskRun};
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::export::{
    BundleManifest, BundleRecord, MAX_CHAIN_ROWS, MAX_RECORD_FILES, NONCE_MEMBERS,
};
use task_runtime_store::{row_digest, KeyPart};

/// The largest manifest that the verifier reads.
pub const MANIFEST_LIMIT: u64 = 64 << 20;
/// The largest record file that the verifier reads.
pub const RECORD_LIMIT: u64 = 1 << 20;
/// The largest chain file that the verifier reads.
pub const CHAIN_LIMIT: u64 = 1 << 30;
/// The largest input file that the verifier reads: the trust store, the history, the policy.
pub const INPUT_LIMIT: u64 = 16 << 20;

const MANIFEST_FILE: &str = "manifest.json";
const CHAIN_FILE: &str = "chain.jsonl";

/// The wire names of the kinds that a bundle holds.
pub const KINDS: [&str; 12] = [
    "tasks",
    "actions",
    "receipts",
    "approvals",
    "grants",
    "context_refs",
    "placements",
    "admission_evidence",
    "leases",
    "profiles",
    "acceptances",
    "policies",
];

/// Reads a regular file that is not a link, and no more than `limit` bytes. The read stops at the
/// limit whatever the file says about its own size.
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, Hard> {
    let file = open_checked(path, false)
        .map_err(|failure| Hard::Input(format!("{} cannot be read: {failure}", path.display())))?;
    read_file(file, path, limit)
}

// Keep each parent open until its child is open. NOFOLLOW alone protects only the final component.
fn open_checked(path: &Path, directory: bool) -> std::io::Result<fs::File> {
    use rustix::fs::{open, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let start = if path.is_absolute() { "/" } else { "." };
    let base = fs::File::from(open(start, flags, Mode::empty())?);
    let relative = path.strip_prefix("/").unwrap_or(path);
    // macOS provides these system paths as aliases into /private.
    #[cfg(target_os = "macos")]
    if path.is_absolute()
        && ["tmp", "var", "etc"]
            .iter()
            .any(|p| relative.starts_with(p))
    {
        let private = open_relative(&base, Path::new("private"), true)?;
        return open_relative(&private, relative, directory);
    }
    open_relative(&base, relative, directory)
}

fn open_relative(base: &fs::File, path: &Path, directory: bool) -> std::io::Result<fs::File> {
    use rustix::fs::{openat, Mode, OFlags};
    let mut current = base.try_clone()?;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if directory || parts.peek().is_some() {
            flags |= OFlags::DIRECTORY;
        }
        current = fs::File::from(openat(&current, part.as_os_str(), flags, Mode::empty())?);
    }
    Ok(current)
}

fn read_file(file: fs::File, path: &Path, limit: u64) -> Result<Vec<u8>, Hard> {
    let name = path.display();
    let metadata = file
        .metadata()
        .map_err(|_| Hard::Input(format!("{name} cannot be inspected")))?;
    if !metadata.is_file() {
        return Err(Hard::Input(format!("{name} is not a regular file")));
    }
    if metadata.len() > limit {
        return Err(Hard::Input(format!("{name} is larger than {limit} bytes")));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|failure| Hard::Input(format!("{name} cannot be read: {failure}")))?;
    if bytes.len() as u64 > limit {
        return Err(Hard::Input(format!("{name} is larger than {limit} bytes")));
    }
    Ok(bytes)
}

/// Bound nesting before parsing, including each row in a chain file.
pub(super) fn check_depth(bytes: &[u8]) -> Result<(), Hard> {
    let (mut depth, mut quoted, mut escape) = (0u32, false, false);
    for &byte in bytes {
        if escape {
            escape = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escape = true,
            b'"' => quoted = !quoted,
            b'[' | b'{' if !quoted => {
                depth += 1;
                if depth > 16 {
                    return Err(Hard::Input("JSON nesting exceeds 16".into()));
                }
            }
            b']' | b'}' if !quoted => depth = depth.saturating_sub(1),
            _ => (),
        }
    }
    Ok(())
}

/// The members that hold free values: a caller, a target, or an evidence text. No text inside one
/// is a digest of the bundle, whatever its form.
const FREE_MEMBERS: [&str; 17] = [
    "canonical_parameters",
    "bounded_result",
    "parameters",
    "estimate",
    "value",
    "details",
    "publisher_provenance",
    "withdrawal_behavior",
    "trust_boundary",
    "isolation",
    "admission_evidence_requirements",
    "eligible_task_classes",
    "runtime_capabilities",
    "offline_behavior",
    "lifecycle_integration",
    "operator_support",
    "subject",
];

/// Returns whether a member of a typed record or of the manifest holds a digest: the members
/// `sha256`, `hash`, `prev_hash`, `digest`, and every member whose name ends with `_digest`.
fn is_digest_member(name: &str) -> bool {
    matches!(name, "sha256" | "hash" | "prev_hash" | "digest") || name.ends_with("_digest")
}

/// Checks the suite of each digest of a JSON value. Only a member that holds a digest by its
/// type is read: a text of the form of a digest in a free value, a URI, or a subject is not. A
/// digest of another suite makes the whole input unsupported.
pub fn scan_digest_suites(value: &Value, what: &str) -> Result<(), Hard> {
    match value {
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| scan_digest_suites(item, what)),
        Value::Object(members) => members.iter().try_for_each(|(name, item)| {
            if FREE_MEMBERS.contains(&name.as_str()) {
                return Ok(());
            }
            if let (true, Value::String(text)) = (is_digest_member(name), item) {
                if let Some((suite, _)) = text.split_once(':') {
                    let suite_form = suite.starts_with(|c: char| c.is_ascii_lowercase())
                        && suite
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    if suite_form && suite != "sha-256" {
                        return Err(Hard::Schema(format!(
                            "{what} holds a digest of the unsupported suite {suite}"
                        )));
                    }
                }
            }
            scan_digest_suites(item, what)
        }),
        _ => Ok(()),
    }
}

/// Reads the `schema_version` member of an object and refuses a major that the verifier does not
/// read. A text that is not a version is malformed.
pub fn check_schema_member(value: &Value, what: &str) -> Result<(), Hard> {
    let Some(text) = value.get("schema_version").and_then(Value::as_str) else {
        return Ok(());
    };
    let version = SchemaVersion::parse(text)
        .map_err(|_| Hard::Input(format!("{what} has a schema version that is not a version")))?;
    version
        .accepts(1, 0)
        .map_err(|_| Hard::Schema(format!("{what} has the unsupported schema version {text}")))
}

/// Parses JSON bytes strictly and checks the digest suites. A duplicate key or a float is
/// malformed. A digest of another suite is unsupported.
pub fn parse_strict(bytes: &[u8], what: &str) -> Result<Value, Hard> {
    let value: Value = strict_json::from_slice(bytes, StrictMode::NoFloats)
        .map_err(|code| Hard::Input(format!("{what} does not parse: {code}")))?;
    scan_digest_suites(&value, what)?;
    Ok(value)
}

/// Parses a file of the bundle strictly, and reads its schema version before any typed read, so
/// an unsupported form is never reported as a malformed one.
pub fn parse_checked(bytes: &[u8], what: &str) -> Result<Value, Hard> {
    let value = parse_strict(bytes, what)?;
    check_schema_member(&value, what)?;
    Ok(value)
}

/// A record file after its parse.
#[derive(Debug)]
pub enum Parsed {
    /// A task.
    Task(Box<TaskRun>),
    /// An attempt.
    Action(Box<ActionIntent>),
    /// A receipt.
    Receipt(Box<ActionReceipt>),
    /// An approval that holds its nonce.
    Approval(Box<Approval>),
    /// An approval whose nonce the export replaced.
    RedactedApproval(Value),
    /// A grant version.
    Grant(Box<AuthorityGrant>),
    /// A context reference version.
    ContextRef(Box<TaskContextRef>),
    /// A placement.
    Placement(Box<PlacementDecisionRef>),
    /// Admission evidence.
    Admission(Box<ExecutionAdmissionEvidence>),
    /// A lease.
    Lease(Box<ExecutionLease>),
    /// A profile.
    Profile(Box<ExecutionAssuranceProfile>),
    /// An acceptance.
    Acceptance(Box<ExecutionProfileAcceptance>),
    /// A policy.
    Policy(Box<PolicyRecord>),
}

/// One record of the bundle: its listing, its parse, and the digest that an entry carries for it.
#[derive(Debug)]
pub struct Record {
    /// The listing in the manifest.
    pub entry: BundleRecord,
    /// The parsed record.
    pub parsed: Parsed,
    /// The digest that the chain entry about the record carries. A redacted approval has none.
    pub digest: Option<Digest>,
}

impl Record {
    fn key(&self) -> Option<Vec<KeyPart>> {
        let text = |id: &task_runtime_core::ids::Id| KeyPart::Text(id.as_str().to_owned());
        Some(match &self.parsed {
            Parsed::Task(r) => vec![text(&r.task_id)],
            Parsed::Action(r) => vec![text(&r.action_id), text(&r.attempt_id)],
            Parsed::Receipt(r) => vec![text(&r.receipt_id)],
            Parsed::Approval(r) => vec![text(&r.approval_id)],
            Parsed::RedactedApproval(value) => {
                vec![KeyPart::Text(
                    value.get("approval_id")?.as_str()?.to_owned(),
                )]
            }
            Parsed::Grant(r) => vec![text(&r.grant_id), KeyPart::Integer(r.grant_version)],
            Parsed::ContextRef(r) => vec![text(&r.context_ref_id), KeyPart::Integer(r.version)],
            Parsed::Placement(r) => vec![text(&r.placement_ref_id)],
            Parsed::Admission(r) => vec![text(&r.admission_id)],
            Parsed::Lease(r) => vec![text(&r.lease_id)],
            Parsed::Profile(r) => vec![
                text(&r.profile_id),
                KeyPart::Text(r.profile_version.clone()),
            ],
            Parsed::Acceptance(r) => vec![text(&r.acceptance_id)],
            Parsed::Policy(r) => vec![text(&r.policy_id), KeyPart::Integer(r.policy_version)],
        })
    }
}

/// What the directory held.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The manifest, when it could be read.
    pub manifest: Option<BundleManifest>,
    /// The records that could be read, in the order of the manifest.
    pub records: Vec<Record>,
    /// The bytes of the chain file, when they could be read.
    pub chain_bytes: Option<Vec<u8>>,
    /// The contained mismatches: a listing, a size, a digest, or a file that does not agree.
    pub mismatches: Vec<String>,
}

fn path_is_listable(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("records/")?;
    let (kind, file) = rest.split_once('/')?;
    let index = file.strip_suffix(".json")?;
    if KINDS.contains(&kind) && index.len() == 6 && index.bytes().all(|b| b.is_ascii_digit()) {
        Some(kind)
    } else {
        None
    }
}

/// One directory entry as the walk reads it: its name and its path, or the reason that it could
/// not be read.
type Entries = Box<dyn Iterator<Item = std::io::Result<(String, std::path::PathBuf)>>>;

fn list_dir(path: &Path) -> std::io::Result<Entries> {
    use std::os::unix::ffi::OsStrExt;
    let dir = rustix::fs::Dir::new(open_checked(path, true)?)?;
    let path = path.to_owned();
    Ok(Box::new(dir.filter_map(move |item| {
        let entry = match item {
            Ok(entry) => entry,
            Err(e) => return Some(Err(e.into())),
        };
        let bytes = entry.file_name().to_bytes();
        if matches!(bytes, b"." | b"..") {
            return None;
        }
        let name = std::ffi::OsStr::from_bytes(bytes);
        Some(Ok((name.to_string_lossy().into_owned(), path.join(name))))
    })))
}

/// Lists the files below the fixed layout. An entry outside the layout is listed too, so the
/// caller finds it unlisted. A link is unsafe, and so is an entry that cannot be read.
fn walk(root: &Path, hards: &mut Vec<Hard>, bound: usize) -> BTreeSet<String> {
    walk_with(root, hards, bound, &list_dir)
}

fn walk_with(
    root: &Path,
    hards: &mut Vec<Hard>,
    bound: usize,
    list: &dyn Fn(&Path) -> std::io::Result<Entries>,
) -> BTreeSet<String> {
    let mut present = BTreeSet::new();
    let mut seen = 0usize;
    let note = |path: String, is_dir: bool, present: &mut BTreeSet<String>| {
        present.insert(if is_dir { format!("{path}/") } else { path });
    };
    let Ok(entries) = list(root) else {
        hards.push(Hard::Input(
            "the bundle directory cannot be listed".to_owned(),
        ));
        return present;
    };
    for entry in entries {
        seen += 1;
        if seen > bound {
            hards.push(Hard::Input("the bundle holds too many entries".to_owned()));
            return present;
        }
        let Ok((name, path)) = entry else {
            hards.push(Hard::Input(
                "an entry of the bundle directory cannot be read".to_owned(),
            ));
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            hards.push(Hard::Input(format!("{name} cannot be read")));
            continue;
        };
        if meta.file_type().is_symlink() {
            hards.push(Hard::Input(format!("{name} is a link")));
            continue;
        }
        if name == "records" && meta.is_dir() {
            let Ok(kinds) = list(&path) else {
                hards.push(Hard::Input("records cannot be listed".to_owned()));
                continue;
            };
            for kind in kinds {
                seen += 1;
                if seen > bound {
                    hards.push(Hard::Input("the bundle holds too many entries".to_owned()));
                    return present;
                }
                let Ok((kname, kpath)) = kind else {
                    hards.push(Hard::Input("an entry of records cannot be read".to_owned()));
                    continue;
                };
                let Ok(kmeta) = fs::symlink_metadata(&kpath) else {
                    hards.push(Hard::Input(format!("records/{kname} cannot be read")));
                    continue;
                };
                if kmeta.file_type().is_symlink() {
                    hards.push(Hard::Input(format!("records/{kname} is a link")));
                    continue;
                }
                if !(kmeta.is_dir() && KINDS.contains(&kname.as_str())) {
                    note(format!("records/{kname}"), kmeta.is_dir(), &mut present);
                    continue;
                }
                let Ok(files) = list(&kpath) else {
                    hards.push(Hard::Input(format!("records/{kname} cannot be listed")));
                    continue;
                };
                for file in files {
                    seen += 1;
                    if seen > bound {
                        hards.push(Hard::Input("the bundle holds too many entries".to_owned()));
                        return present;
                    }
                    let Ok((fname, fpath)) = file else {
                        hards.push(Hard::Input(format!(
                            "an entry of records/{kname} cannot be read"
                        )));
                        continue;
                    };
                    let Ok(fmeta) = fs::symlink_metadata(&fpath) else {
                        hards.push(Hard::Input(format!(
                            "records/{kname}/{fname} cannot be read"
                        )));
                        continue;
                    };
                    if fmeta.file_type().is_symlink() {
                        hards.push(Hard::Input(format!("records/{kname}/{fname} is a link")));
                        continue;
                    }
                    note(
                        format!("records/{kname}/{fname}"),
                        fmeta.is_dir(),
                        &mut present,
                    );
                }
            }
        } else {
            note(name, meta.is_dir(), &mut present);
        }
    }
    present
}

fn parse_record(
    kind: &str,
    path: &str,
    bytes: &[u8],
    redacted: bool,
) -> Result<(Parsed, Digest), Hard> {
    let value = parse_strict(bytes, path)?;
    if kind != "grants" || value["schema_version"] != "2.0" {
        check_schema_member(&value, path)?;
    }
    let fail = |code| {
        Hard::Input(format!(
            "{path} does not parse as a record of {kind}: {code}"
        ))
    };
    let row = |value: Value| {
        row_digest(value, kind).map_err(|_| Hard::Input(format!("{path} has no row digest")))
    };
    macro_rules! typed {
        ($variant:ident, $type:ty) => {{
            let record: $type =
                strict_json::from_slice(bytes, StrictMode::NoFloats).map_err(fail)?;
            (Parsed::$variant(Box::new(record)), row(value)?)
        }};
    }
    macro_rules! referenced {
        ($variant:ident, $type:ty) => {{
            let record: $type =
                strict_json::from_slice(bytes, StrictMode::NoFloats).map_err(fail)?;
            let digest = record_reference_digest(&record).map_err(fail)?;
            (Parsed::$variant(Box::new(record)), digest)
        }};
    }
    Ok(match kind {
        "tasks" => typed!(Task, TaskRun),
        "actions" => typed!(Action, ActionIntent),
        "receipts" => typed!(Receipt, ActionReceipt),
        "approvals" if redacted => (Parsed::RedactedApproval(value.clone()), row(value)?),
        "approvals" => typed!(Approval, Approval),
        "grants" => typed!(Grant, AuthorityGrant),
        "context_refs" => typed!(ContextRef, TaskContextRef),
        "placements" => typed!(Placement, PlacementDecisionRef),
        "admission_evidence" => referenced!(Admission, ExecutionAdmissionEvidence),
        "leases" => referenced!(Lease, ExecutionLease),
        "profiles" => typed!(Profile, ExecutionAssuranceProfile),
        "acceptances" => referenced!(Acceptance, ExecutionProfileAcceptance),
        "policies" => typed!(Policy, PolicyRecord),
        other => return Err(Hard::Input(format!("{path} has the unknown kind {other}"))),
    })
}

/// Reads the bundle at `dir`. A failure that stops the verifier goes into `hards`; a mismatch that
/// the bundle itself shows goes into [`Loaded::mismatches`].
pub fn load(dir: &Path, hards: &mut Vec<Hard>) -> Loaded {
    load_with(dir, hards, MAX_RECORD_FILES)
}

/// Reads the bundle at `dir` as [`load`] does, and refuses a manifest that lists more than
/// `max_records` record files.
pub fn load_with(dir: &Path, hards: &mut Vec<Hard>, max_records: usize) -> Loaded {
    load_limited(dir, hards, max_records, false)
}

pub(super) fn load_limited(
    dir: &Path,
    hards: &mut Vec<Hard>,
    max_records: usize,
    export: bool,
) -> Loaded {
    let mut loaded = Loaded::default();
    let root = if export {
        match open_checked(dir, true) {
            Ok(root) => Some(root),
            Err(_) => {
                hards.push(Hard::Input("unsafe bundle directory".into()));
                return loaded;
            }
        }
    } else {
        None
    };
    let mut remaining = 16 << 20;
    let mut read = |path: &Path, limit: u64| {
        let Some(root) = &root else {
            return read_bounded(path, limit);
        };
        let relative = path
            .strip_prefix(dir)
            .map_err(|_| Hard::Input("invalid path".into()))?;
        let file = open_relative(root, relative, false)
            .map_err(|_| Hard::Input("unsafe bundle file".into()))?;
        let bytes = read_file(file, path, RECORD_LIMIT.min(remaining))?;
        remaining -= bytes.len() as u64;
        check_depth(&bytes)?;
        Ok(bytes)
    };
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            hards.push(Hard::Input(
                "the bundle path is a link or not a directory".to_owned(),
            ));
            return loaded;
        }
        Err(failure) => {
            hards.push(Hard::Input(format!("the bundle cannot be read: {failure}")));
            return loaded;
        }
    }
    let manifest_bytes = match read(&dir.join(MANIFEST_FILE), MANIFEST_LIMIT) {
        Ok(bytes) => bytes,
        Err(hard) => {
            hards.push(hard);
            return loaded;
        }
    };
    let value = match parse_checked(&manifest_bytes, "the manifest") {
        Ok(value) => value,
        Err(hard) => {
            hards.push(hard);
            return loaded;
        }
    };
    if let Some(signature) = value.get("signature").filter(|value| !value.is_null()) {
        let known = signature.as_object().is_some_and(|members| {
            members.len() == 2
                && members.get("key_id").is_some_and(Value::is_string)
                && members.get("ed25519_hex").is_some_and(Value::is_string)
        });
        if !known {
            hards.push(Hard::Schema(
                "the manifest holds a signature of an unknown form".to_owned(),
            ));
            return loaded;
        }
        let text = signature
            .get("ed25519_hex")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if text.len() != 128
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            hards.push(Hard::Input(
                "the signature in the manifest is not 128 lowercase hexadecimal characters"
                    .to_owned(),
            ));
            return loaded;
        }
    }
    let manifest: BundleManifest = match serde_json::from_value(value) {
        Ok(manifest) => manifest,
        Err(failure) => {
            hards.push(Hard::Input(format!(
                "the manifest does not parse: {failure}"
            )));
            return loaded;
        }
    };
    let Some(chain) = manifest.chain.clone() else {
        hards.push(Hard::Input("the manifest lists no chain file".to_owned()));
        loaded.manifest = Some(manifest);
        return loaded;
    };
    let mut unsafe_path = false;
    if chain.path != CHAIN_FILE {
        hards.push(Hard::Input(format!(
            "the chain path {} is not allowed",
            chain.path
        )));
        unsafe_path = true;
    }
    if manifest.records.len() > max_records {
        hards.push(Hard::Input(
            "the manifest lists too many records".to_owned(),
        ));
        unsafe_path = true;
    }
    for record in &manifest.records {
        if path_is_listable(&record.path).is_none() {
            hards.push(Hard::Input(format!(
                "the record path {} is not allowed",
                record.path
            )));
            unsafe_path = true;
        }
    }
    if unsafe_path {
        loaded.manifest = Some(manifest);
        return loaded;
    }

    let present = walk(dir, hards, max_records + 1_000);
    if export && (present.len() > 256 || !hards.is_empty()) {
        hards.push(Hard::Input("unsafe or oversized bundle".into()));
        return loaded;
    }
    let mut listed: BTreeSet<&str> = BTreeSet::from([MANIFEST_FILE, CHAIN_FILE]);
    let mut mismatches = Vec::new();
    for record in &manifest.records {
        if !listed.insert(record.path.as_str()) {
            mismatches.push(format!("{} is listed twice", record.path));
        }
    }
    for path in &present {
        if !listed.contains(path.as_str()) {
            mismatches.push(format!(
                "{path} is in the bundle and the manifest does not list it"
            ));
        }
    }
    // The records are sorted by path and numbered from 000001 for each kind.
    let mut next: BTreeMap<&str, u32> = BTreeMap::new();
    let mut last: Option<&str> = None;
    for record in &manifest.records {
        if last.is_some_and(|before| before >= record.path.as_str()) {
            mismatches.push("the records are not sorted by path".to_owned());
        }
        last = Some(record.path.as_str());
        if let Some(kind) = path_is_listable(&record.path) {
            let count = next.entry(kind).or_insert(0);
            *count += 1;
            if record.path != format!("records/{kind}/{count:06}.json") {
                mismatches.push(format!("{} breaks the numbering of {kind}", record.path));
            }
            if record.object.kind.as_str() != kind {
                mismatches.push(format!("{} holds a record of another kind", record.path));
            }
        }
    }
    let redacted_paths: BTreeSet<&str> = manifest
        .redaction
        .records
        .iter()
        .map(|record| record.path.as_str())
        .collect();

    for entry in &manifest.records {
        let kind = path_is_listable(&entry.path).unwrap_or("");
        let bytes = if present.contains(&entry.path) {
            match read(&dir.join(&entry.path), RECORD_LIMIT) {
                Ok(bytes) => bytes,
                Err(hard) => {
                    hards.push(hard);
                    continue;
                }
            }
        } else {
            mismatches.push(format!("{} is listed and missing", entry.path));
            continue;
        };
        if Digest::sha256(&bytes) != entry.sha256 || bytes.len() as u64 != entry.bytes {
            mismatches.push(format!("{} does not match its listing", entry.path));
        }
        let redacted = redacted_paths.contains(entry.path.as_str());
        match parse_record(kind, &entry.path, &bytes, redacted && kind == "approvals") {
            Ok((parsed, digest)) => {
                let record = Record {
                    entry: entry.clone(),
                    digest: (!matches!(parsed, Parsed::RedactedApproval(_))).then_some(digest),
                    parsed,
                };
                if record.key().as_ref() != Some(&entry.object.key) {
                    mismatches.push(format!(
                        "{} is not the record that its listing names",
                        entry.path
                    ));
                }
                loaded.records.push(record);
            }
            Err(hard) => hards.push(hard),
        }
    }

    match read(&dir.join(CHAIN_FILE), CHAIN_LIMIT) {
        Ok(bytes) => {
            if Digest::sha256(&bytes) != chain.sha256 || bytes.len() as u64 != chain.bytes {
                mismatches.push("chain.jsonl does not match its listing".to_owned());
            }
            loaded.chain_bytes = Some(bytes);
        }
        Err(Hard::Input(_)) if !present.contains(CHAIN_FILE) => {
            mismatches.push("chain.jsonl is listed and missing".to_owned());
        }
        Err(hard) => hards.push(hard),
    }
    match manifest.digest() {
        Ok(digest) if digest == manifest.manifest_digest => {}
        _ => mismatches.push("the manifest digest does not match the manifest".to_owned()),
    }
    loaded.mismatches = mismatches;
    loaded.manifest = Some(manifest);
    loaded
}

/// The row limit for the chain file.
pub const ROW_LIMIT: usize = MAX_CHAIN_ROWS;

/// The members of a redacted approval that hold the nonce.
pub const REDACTED_MEMBERS: [&str; 2] = NONCE_MEMBERS;

#[cfg(test)]
mod tests {
    use super::*;

    fn committed(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/bundles")
            .join(name)
    }

    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("a directory");
        for entry in std::fs::read_dir(from).expect("the directory reads") {
            let entry = entry.expect("an entry");
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("the file is copied");
            }
        }
    }

    /// Loads a copy of the committed bundle whose manifest `edit` has changed.
    fn load_edited(edit: impl FnOnce(&mut Value)) -> Loaded {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let bundle = dir.path().join("bundle");
        copy_tree(&committed("unsigned-dispatch"), &bundle);
        let path = bundle.join("manifest.json");
        let mut manifest: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("reads")).expect("parses");
        edit(&mut manifest);
        std::fs::write(&path, serde_json::to_vec(&manifest).expect("bytes")).expect("writes");
        let mut hards = Vec::new();
        let loaded = load(&bundle, &mut hards);
        assert!(hards.is_empty(), "{hards:?}");
        loaded
    }

    fn mismatch_mentions(loaded: &Loaded, text: &str) -> bool {
        loaded.mismatches.iter().any(|found| found.contains(text))
    }

    #[test]
    fn the_record_count_bound_is_a_parameter_of_the_load() {
        let mut hards = Vec::new();
        let loaded = load_with(&committed("unsigned-dispatch"), &mut hards, 100);
        assert!(hards.is_empty());
        let count = loaded.records.len();
        assert!(count > 5);
        let mut hards = Vec::new();
        let _ = load_with(&committed("unsigned-dispatch"), &mut hards, count);
        assert!(hards.is_empty(), "{hards:?}");
        let mut hards = Vec::new();
        let _ = load_with(&committed("unsigned-dispatch"), &mut hards, count - 1);
        assert!(
            hards
                .iter()
                .any(|hard| matches!(hard, Hard::Input(text) if text.contains("too many records"))),
            "{hards:?}"
        );
    }

    #[test]
    fn a_path_that_the_manifest_lists_twice_is_a_mismatch() {
        let loaded = load_edited(|manifest| {
            let again = manifest["records"][0].clone();
            manifest["records"]
                .as_array_mut()
                .expect("records")
                .push(again);
        });
        assert!(mismatch_mentions(&loaded, "is listed twice"));
    }

    #[test]
    fn a_listing_of_another_kind_than_its_path_is_a_mismatch() {
        let loaded = load_edited(|manifest| {
            manifest["records"][0]["object"]["kind"] = Value::String("leases".to_owned());
        });
        assert!(mismatch_mentions(&loaded, "holds a record of another kind"));
    }

    fn suite_result(text: &str) -> Result<Value, Hard> {
        parse_strict(text.as_bytes(), "a test input")
    }

    #[test]
    fn a_text_of_the_form_of_a_digest_is_free_text_outside_a_digest_member() {
        let hex64 = "0123456789abcdef".repeat(4);
        let free = format!(
            r#"{{"canonical_parameters":{{"image":"sha256:{hex64}","rev":"commit:{}","digest":"sha-512:{hex64}"}},
               "bounded_result":{{"image_digest":"sha-512:{hex64}"}},
               "subject":"git:{}","customer_uri":"git:{}",
               "details":{{"hash":"md5:{hex64}"}},
               "parameters":{{"digest":"sha-512:{hex64}"}},
               "value":{{"sha256":"sha-512:{hex64}"}},
               "estimate":{{"x_digest":"sha-512:{hex64}"}},
               "publisher_provenance":{{"digest":"sha-512:{hex64}"}}}}"#,
            "0123456789abcdef01234567".repeat(2),
            "0123456789abcdef01234567".repeat(2),
            "0123456789abcdef01234567".repeat(2),
        );
        assert!(suite_result(&free).is_ok());
    }

    #[test]
    fn a_digest_of_another_suite_in_a_digest_member_is_unsupported() {
        let hex64 = "0123456789abcdef".repeat(4);
        for member in [
            "sha256",
            "hash",
            "prev_hash",
            "digest",
            "manifest_digest",
            "object_digest",
            "request_digest",
            "profile_digest",
        ] {
            for nested in [
                format!(r#"{{"{member}":"sha-512:{hex64}"}}"#),
                format!(r#"{{"outer":[{{"{member}":"sha-512:{hex64}"}}]}}"#),
            ] {
                assert!(
                    matches!(suite_result(&nested), Err(Hard::Schema(_))),
                    "{nested}"
                );
            }
        }
        let own = format!(r#"{{"digest":"sha-256:{hex64}","note":"sha-512:{hex64}"}}"#);
        assert!(suite_result(&own).is_ok());
    }

    #[test]
    fn the_walk_counts_the_entries_directly_under_records_against_its_bound() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("records")).expect("a directory");
        for index in 0..6 {
            std::fs::write(dir.path().join(format!("records/stray-{index}")), b"x")
                .expect("a file");
        }
        let mut hards = Vec::new();
        let _ = walk(dir.path(), &mut hards, 4);
        assert!(matches!(hards.as_slice(), [Hard::Input(text)] if text.contains("too many")));
        let mut hards = Vec::new();
        let found = walk(dir.path(), &mut hards, 100);
        assert!(hards.is_empty());
        assert_eq!(found.len(), 6);
    }

    /// Lists a directory as the real listing does, and adds one entry that cannot be read at the
    /// end of the directory whose path ends with `broken`.
    fn lister_that_fails_in(broken: String) -> impl Fn(&Path) -> std::io::Result<Entries> {
        move |path: &Path| {
            let real = list_dir(path)?;
            if path.ends_with(&broken) {
                let failure = std::io::Error::other("the entry cannot be read");
                Ok(Box::new(real.chain(std::iter::once(Err(failure)))))
            } else {
                Ok(real)
            }
        }
    }

    #[test]
    fn a_directory_entry_that_cannot_be_read_stops_the_verifier_at_each_level() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("records/actions")).expect("a directory");
        std::fs::write(dir.path().join("records/actions/000001.json"), b"{}").expect("a file");
        let root = dir.path().file_name().expect("a name").to_string_lossy();
        for broken in [root.as_ref(), "records", "actions"] {
            let mut hards = Vec::new();
            let found = walk_with(
                dir.path(),
                &mut hards,
                100,
                &lister_that_fails_in(broken.to_owned()),
            );
            assert!(
                matches!(hards.as_slice(), [Hard::Input(text)] if text.contains("cannot be read")),
                "{broken}: {hards:?}"
            );
            assert!(found.contains("records/actions/000001.json"), "{broken}");
        }
        let mut hards = Vec::new();
        walk_with(dir.path(), &mut hards, 100, &list_dir);
        assert!(hards.is_empty(), "{hards:?}");
    }
}
