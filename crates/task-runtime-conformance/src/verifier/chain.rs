//! The chain file: its rows, their hashes and links, and the binding of every record of the
//! bundle to the row that names it.

use super::bundle::{parse_checked, Loaded, Parsed, Record, KINDS, REDACTED_MEMBERS, ROW_LIMIT};
use super::report::Axis;
use super::Anchor;
use super::Hard;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::profile::profile_digest;
use task_runtime_runtime::export::REDACTED_PREFIX;
use task_runtime_store::{entry_hash, EntryHash, EvidenceEntry, ObjectKind, ObjectRef};

/// One row of the chain file.
#[derive(Debug)]
pub struct Row {
    /// The position of the row.
    pub seq: u64,
    /// The hash of the row before it.
    pub prev_hash: EntryHash,
    /// The hash of the row.
    pub hash: EntryHash,
    /// The entry.
    pub entry: EvidenceEntry,
}

fn object_text(entry: &EvidenceEntry) -> String {
    object_text_of(&entry.object)
}

fn object_text_of(object: &ObjectRef) -> String {
    serde_json::to_string(object).unwrap_or_default()
}

/// Parses the chain file. Every line is one canonical object with the members `seq`,
/// `prev_hash`, `hash`, and `entry`, and ends with a line feed.
pub fn parse_rows(bytes: &[u8], hards: &mut Vec<Hard>) -> Vec<Row> {
    let mut rows = Vec::new();
    if bytes.is_empty() {
        return rows;
    }
    if bytes.last() != Some(&b'\n') {
        hards.push(Hard::Input(
            "chain.jsonl does not end with a line feed".to_owned(),
        ));
        return rows;
    }
    for (index, line) in bytes[..bytes.len() - 1]
        .split(|byte| *byte == b'\n')
        .enumerate()
    {
        if rows.len() >= ROW_LIMIT {
            hards.push(Hard::Input("chain.jsonl holds too many rows".to_owned()));
            return rows;
        }
        let what = format!("row {} of chain.jsonl", index + 1);
        let value = match parse_checked(line, &what) {
            Ok(value) => value,
            Err(hard) => {
                hards.push(hard);
                return rows;
            }
        };
        let canonical_line = canonical::bytes(&value).is_ok_and(|bytes| bytes == line);
        let members = value.as_object().is_some_and(|members| {
            let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
            names.sort_unstable();
            names == ["entry", "hash", "prev_hash", "seq"]
        });
        if !canonical_line || !members {
            hards.push(Hard::Input(format!("{what} is not a canonical row")));
            return rows;
        }
        let parse = || -> Option<Row> {
            Some(Row {
                seq: value["seq"]
                    .as_u64()
                    .filter(|seq| *seq <= 9_007_199_254_740_991)?,
                prev_hash: EntryHash::parse(value["prev_hash"].as_str()?).ok()?,
                hash: EntryHash::parse(value["hash"].as_str()?).ok()?,
                entry: serde_json::from_value(value["entry"].clone()).ok()?,
            })
        };
        match parse() {
            Some(row) => rows.push(row),
            None => {
                hards.push(Hard::Input(format!("{what} does not parse")));
                return rows;
            }
        }
    }
    rows
}

/// What a check found wrong, in one sentence.
type Check = Result<(), String>;

fn rows_are_sound(rows: &[Row]) -> Check {
    if rows.is_empty() {
        return Err("the chain file holds no row".to_owned());
    }
    let mut previous: Option<&Row> = None;
    for row in rows {
        match entry_hash(&row.prev_hash, &row.entry) {
            Ok(hash) if hash == row.hash => {}
            _ => {
                return Err(format!(
                    "the hash of the row at seq {} does not recompute",
                    row.seq
                ))
            }
        }
        if let Some(before) = previous {
            if row.seq <= before.seq {
                return Err(format!("the seq of the row at {} does not rise", row.seq));
            }
            if row.seq == before.seq + 1 && row.prev_hash != before.hash {
                return Err(format!(
                    "the row at seq {} does not link to the row before it",
                    row.seq
                ));
            }
        }
        previous = Some(row);
    }
    Ok(())
}

fn listing_is_sound(loaded: &Loaded, rows: &[Row]) -> Check {
    let manifest = loaded.manifest.as_ref().ok_or("the manifest is missing")?;
    let chain = manifest
        .chain
        .as_ref()
        .ok_or("the manifest lists no chain")?;
    let last = rows.last().ok_or("the chain file holds no row")?;
    if chain.rows != rows.len() as u64
        || chain.head.seq != last.seq
        || chain.head.hash != *last.hash.as_digest()
    {
        return Err("the rows and the head in the manifest do not match the chain file".to_owned());
    }
    Ok(())
}

fn redaction_is_sound(loaded: &Loaded) -> Check {
    let manifest = loaded.manifest.as_ref().ok_or("the manifest is missing")?;
    let by_path: BTreeMap<&str, &Record> = loaded
        .records
        .iter()
        .map(|record| (record.entry.path.as_str(), record))
        .collect();
    let mut seen = BTreeSet::new();
    let mut last: Option<&str> = None;
    for listed in &manifest.redaction.records {
        if last.is_some_and(|before| before >= listed.path.as_str()) {
            return Err("the redacted records are not sorted by path".to_owned());
        }
        last = Some(listed.path.as_str());
        seen.insert(listed.path.as_str());
        let Some(record) = by_path.get(listed.path.as_str()) else {
            return Err(format!(
                "{} is listed as redacted and is not a record",
                listed.path
            ));
        };
        let Parsed::RedactedApproval(value) = &record.parsed else {
            return Err(format!(
                "{} is listed as redacted and is not an approval",
                listed.path
            ));
        };
        if listed.members != REDACTED_MEMBERS {
            return Err(format!(
                "{} lists members that the redaction does not replace",
                listed.path
            ));
        }
        for member in REDACTED_MEMBERS {
            let ok = value
                .pointer(member)
                .and_then(Value::as_str)
                .and_then(|text| text.strip_prefix(REDACTED_PREFIX))
                .is_some_and(|digest| Digest::parse(digest).is_ok());
            if !ok {
                return Err(format!(
                    "{member} of {} does not hold a redacted nonce",
                    listed.path
                ));
            }
        }
    }
    Ok(())
}

fn bindings_are_sound(loaded: &Loaded, rows: &[Row]) -> Check {
    let by_seq: BTreeMap<u64, usize> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| (row.seq, index))
        .collect();
    let mut last_about: BTreeMap<String, usize> = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        last_about.insert(object_text(&row.entry), index);
    }
    for record in &loaded.records {
        let listing = &record.entry;
        let policy = listing.object.kind == ObjectKind::Policies;
        match (listing.entry_seq, policy) {
            (None, true) => continue,
            (None, false) => {
                return Err(format!("{} has no entry in the chain file", listing.path))
            }
            (Some(_), true) => return Err(format!("{} is a policy and names a row", listing.path)),
            (Some(seq), false) => {
                let Some(index) = by_seq.get(&seq) else {
                    return Err(format!(
                        "{} names the row at seq {seq}, which is not in the file",
                        listing.path
                    ));
                };
                let row = &rows[*index];
                if row.entry.object != listing.object {
                    return Err(format!(
                        "the row at seq {seq} is not about {}",
                        listing.path
                    ));
                }
                if last_about.get(&object_text(&row.entry)) != Some(index) {
                    return Err(format!(
                        "the row at seq {seq} is not the last row about {}",
                        listing.path
                    ));
                }
                if row.entry.object_version != listing.object_version {
                    return Err(format!(
                        "the row at seq {seq} names another version than the manifest"
                    ));
                }
                if let Some(digest) = &record.digest {
                    if row.entry.object_digest != *digest {
                        return Err(format!(
                            "the digest in the row at seq {seq} is not the digest of {}",
                            listing.path
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Every row about an object of a kind that has record files in a bundle has a listed record with
/// that object. Rows about quarantines and restores have no record. The file holds no row about a
/// policy.
fn rows_have_records(loaded: &Loaded, rows: &[Row]) -> Check {
    let held: BTreeSet<String> = loaded
        .records
        .iter()
        .map(|record| object_text_of(&record.entry.object))
        .collect();
    for row in rows {
        let kind = row.entry.object.kind.as_str();
        if kind == "policies" {
            return Err(format!(
                "the row at seq {} is about a policy, and the chain file holds no policy row",
                row.seq
            ));
        }
        if KINDS.contains(&kind) && !held.contains(&object_text_of(&row.entry.object)) {
            return Err(format!(
                "the row at seq {} is about a record of {kind} that the bundle does not hold",
                row.seq
            ));
        }
    }
    Ok(())
}

fn references_are_sound(loaded: &Loaded) -> Check {
    let mut profiles: BTreeMap<(String, String), Digest> = BTreeMap::new();
    let mut policies_named: BTreeSet<(String, u64, Digest)> = BTreeSet::new();
    let mut profile_refs = Vec::new();
    for record in &loaded.records {
        match &record.parsed {
            Parsed::Profile(profile) => {
                let recomputed =
                    profile_digest(profile).map_err(|_| "a profile digest does not compute")?;
                if recomputed != profile.profile_digest {
                    return Err(format!(
                        "{} does not carry its own profile digest",
                        record.entry.path
                    ));
                }
                profiles.insert(
                    (
                        profile.profile_id.to_string(),
                        profile.profile_version.clone(),
                    ),
                    recomputed,
                );
            }
            Parsed::Task(task) => profile_refs.extend(task.execution_profile_ref.clone()),
            Parsed::Action(attempt) => {
                profile_refs.push(attempt.execution_profile_ref.clone());
                let policy = &attempt.policy_ref;
                policies_named.insert((
                    policy.id.to_string(),
                    policy.version,
                    policy.digest.clone(),
                ));
            }
            Parsed::Admission(admission) => {
                profile_refs.push(admission.execution_profile_ref.clone())
            }
            Parsed::Acceptance(acceptance) => {
                profile_refs.push(acceptance.execution_profile_ref.clone())
            }
            Parsed::Lease(lease) => {
                let policy = &lease.policy_ref;
                policies_named.insert((
                    policy.id.to_string(),
                    policy.version,
                    policy.digest.clone(),
                ));
            }
            Parsed::Grant(grant) => {
                policies_named.insert((
                    grant.policy_id.to_string(),
                    grant.policy_version,
                    grant.policy_digest.clone(),
                ));
            }
            _ => {}
        }
    }
    for reference in profile_refs {
        match profiles.get(&(reference.id.to_string(), reference.version.clone())) {
            Some(digest) if *digest == reference.digest => {}
            Some(_) => {
                return Err(format!(
                    "a reference to profile {} names another digest than the profile",
                    reference.id
                ))
            }
            None => {
                return Err(format!(
                    "a reference names profile {}, which the bundle does not hold",
                    reference.id
                ))
            }
        }
    }
    for record in &loaded.records {
        if let Parsed::Policy(policy) = &record.parsed {
            let recomputed = policy
                .digest()
                .map_err(|_| "a policy digest does not compute")?;
            if recomputed != policy.policy_digest {
                return Err(format!(
                    "{} does not carry its own policy digest",
                    record.entry.path
                ));
            }
            let key = (
                policy.policy_id.to_string(),
                policy.policy_version,
                recomputed,
            );
            if !policies_named.contains(&key) {
                return Err(format!(
                    "no attempt, lease, or grant names {}",
                    record.entry.path
                ));
            }
        }
    }
    Ok(())
}

fn verify_mcp(
    a: &task_runtime_core::records::action_intent::ActionIntent,
    r: &task_runtime_core::records::action_receipt::ActionReceipt,
) -> Check {
    use task_runtime_core::{canonical, digest::Digest, mcp::McpCallEvidence};
    let v = r
        .bounded_result
        .as_ref()
        .ok_or("missing MCP evidence")?
        .as_value();
    let e: McpCallEvidence =
        serde_json::from_value(v.clone()).map_err(|_| "invalid MCP evidence")?;
    let hash = Digest::sha256(&canonical::bytes(v).map_err(|_| "invalid MCP evidence")?);
    let b = &e.binding;
    let p = a.canonical_parameters.as_value();
    if e.version != "v1"
        || e.attempt_id != a.attempt_id
        || !r.evidence_refs.contains(&hash.to_string())
        || b.task_id != a.task_id
        || b.org_id != a.org_id
        || b.run_epoch != a.run_epoch
        || b.grant_id != a.grant_ref.id
        || b.grant_digest != a.grant_ref.digest
        || b.caller != a.subject
        || b.normalized_target != a.normalized_target
        || a.method != format!("mcp.{}.{}", b.destination_service, b.operation)
        || p["service"] != b.destination_service
        || p["tool"] != b.tool_name
        || p["target"] != b.normalized_target
        || p["args_sha256"] != b.args_sha256.to_string()
        || p["binding_digest"] != b.digest().map_err(|_| "invalid MCP binding")?.to_string()
    {
        return Err("MCP receipt binding mismatch".into());
    }
    Ok(())
}
fn delegated_receipts(loaded: &Loaded, rows: &[Row]) -> Check {
    use task_runtime_core::records::grant::{verify_delegated_receipt, OfflineStatus};
    use task_runtime_store::KeyPart;
    let mut grants = BTreeMap::new();
    let mut policies = BTreeMap::new();
    let mut actions = BTreeMap::new();
    for record in &loaded.records {
        match &record.parsed {
            Parsed::Grant(g) if g.bounded_tree() => {
                grants.insert(&g.grant_id, g.as_ref());
            }
            Parsed::Policy(p) => {
                policies.insert((&p.policy_id, p.policy_version), p.as_ref());
            }
            Parsed::Action(a) => {
                actions.insert((&a.action_id, &a.attempt_id), a.as_ref());
            }
            _ => {}
        }
    }
    let mut issued = BTreeMap::new();
    for row in rows {
        if row.entry.kind == "grant.issued" && row.entry.object.kind == ObjectKind::Grants {
            if let [KeyPart::Text(id), KeyPart::Integer(version)] = row.entry.object.key.as_slice()
            {
                issued.insert((id.as_str(), *version), row.entry.at);
            }
        }
    }
    for record in &loaded.records {
        let Parsed::Receipt(receipt) = &record.parsed else {
            continue;
        };
        let attempt = actions.get(&(&receipt.action_id, &receipt.attempt_id));
        if let Some(a) = attempt.filter(|a| a.adapter_id == task_runtime_core::mcp::ADAPTER) {
            verify_mcp(a, receipt)?;
        }
        let action = attempt.map(|a| &a.grant_ref);
        let Some(meta) = &receipt.lineage else {
            if action
                .and_then(|a| grants.get(&a.id))
                .is_some_and(|g| g.lineage.is_some())
            {
                return Err("missing delegated receipt lineage".into());
            }
            continue;
        };
        let leaf = *grants
            .get(&meta.grant_id)
            .ok_or("missing delegated grant")?;
        if !action.is_some_and(|a| {
            a.id == leaf.grant_id
                && a.version == leaf.grant_version
                && a.digest == leaf.grant_digest
        }) {
            return Err("delegated receipt does not match its action".into());
        }
        let mut path = Vec::new();
        let mut times = Vec::new();
        for id in leaf.effective_lineage_path() {
            let g = *grants.get(&id).ok_or("missing grant ancestor")?;
            if g.lineage.is_some() {
                times.push(
                    *issued
                        .get(&(id.as_str(), g.grant_version))
                        .ok_or("missing child issuance")?,
                );
            }
            path.push(g.clone());
        }
        let policy = policies
            .get(&(&leaf.policy_id, leaf.policy_version))
            .copied();
        // A task bundle cannot authenticate the complete organization revocation log.
        if verify_delegated_receipt(meta, &path, policy, &times, None)
            != Ok(OfflineStatus::UnknownOffline)
        {
            return Err("invalid or incomplete delegated receipt".into());
        }
    }
    Ok(())
}

/// Checks the chain: each row, the links, the listing, the redaction, and every binding.
pub fn check(loaded: &Loaded, rows: &[Row]) -> Axis {
    let result = rows_are_sound(rows)
        .and_then(|()| super::governance::check(loaded, rows))
        .and_then(|()| listing_is_sound(loaded, rows))
        .and_then(|()| redaction_is_sound(loaded))
        .and_then(|()| bindings_are_sound(loaded, rows))
        .and_then(|()| rows_have_records(loaded, rows))
        .and_then(|()| references_are_sound(loaded))
        .and_then(|()| delegated_receipts(loaded, rows));
    match result {
        Ok(()) => Axis::valid(format!(
            "{} rows hash and link, and every record is bound to the row that names it",
            rows.len()
        )),
        Err(detail) => Axis::invalid(None, detail),
    }
}

const COMPLETENESS_NOTE: &str =
    "the file holds only the rows of the task, and a gap between two rows is not marked";

/// Judges the anchor against the rows: the freshness axis and the completeness axis.
pub fn anchor_axes(rows: &[Row], anchor: &Anchor) -> (Axis, Axis) {
    let Some(last) = rows.last() else {
        return (
            Axis::unknown(Some("ANCHOR_NOT_IN_BUNDLE"), "the chain file holds no row"),
            Axis::unknown(Some("ANCHOR_NOT_IN_BUNDLE"), COMPLETENESS_NOTE),
        );
    };
    if let Some(row) = rows.iter().find(|row| row.seq == anchor.seq) {
        if row.hash == anchor.hash {
            let rest = if row.seq == last.seq {
                Axis::unknown(
                    Some("GAPS_NOT_MARKED"),
                    format!(
                        "the end of the file is anchored, and rows between two rows of the file are not; {COMPLETENESS_NOTE}"
                    ),
                )
            } else {
                Axis::unknown(
                    None,
                    format!("rows after the anchor are not anchored; {COMPLETENESS_NOTE}"),
                )
            };
            return (
                Axis::valid("the row at the anchor seq has the anchor hash"),
                rest,
            );
        }
        return (
            Axis::invalid(
                Some("ANCHOR_MISMATCH"),
                "the row at the anchor seq has another hash",
            ),
            Axis::invalid(Some("ANCHOR_MISMATCH"), COMPLETENESS_NOTE),
        );
    }
    if anchor.seq > last.seq {
        return (
            Axis::invalid(
                Some("ANCHOR_NOT_IN_BUNDLE"),
                "the anchor lies past the last row of the file",
            ),
            Axis::invalid(Some("ANCHOR_NOT_IN_BUNDLE"), COMPLETENESS_NOTE),
        );
    }
    (
        Axis::unknown(
            Some("ANCHOR_NOT_IN_BUNDLE"),
            "the file holds no row at the anchor seq",
        ),
        Axis::unknown(Some("ANCHOR_NOT_IN_BUNDLE"), COMPLETENESS_NOTE),
    )
}

/// The completeness axis when no anchor was given.
pub fn no_anchor_completeness() -> Axis {
    Axis::unknown(
        Some("NO_ANCHOR"),
        format!("no anchor was given; {COMPLETENESS_NOTE}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::bundle;
    use std::path::{Path, PathBuf};
    use task_runtime_store::KeyPart;

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
    }

    fn load() -> (Loaded, Vec<Row>) {
        let mut hards = Vec::new();
        let loaded = bundle::load(&fixtures().join("bundles/unsigned-dispatch"), &mut hards);
        let rows = parse_rows(loaded.chain_bytes.as_deref().expect("a chain"), &mut hards);
        assert!(hards.is_empty(), "{hards:?}");
        assert!(rows_are_sound(&rows).is_ok());
        assert!(bindings_are_sound(&loaded, &rows).is_ok());
        assert!(references_are_sound(&loaded).is_ok());
        (loaded, rows)
    }

    fn record_of(loaded: &mut Loaded, kind: ObjectKind) -> &mut Record {
        loaded
            .records
            .iter_mut()
            .find(|record| record.entry.object.kind == kind)
            .expect("a record of the kind")
    }

    fn failure(check: Check) -> String {
        check.expect_err("the check fails")
    }

    #[test]
    fn delegated_receipt_requires_a_complete_path() {
        let (mut loaded, rows) = load();
        let Parsed::Receipt(receipt) = &mut record_of(&mut loaded, ObjectKind::Receipts).parsed
        else {
            panic!()
        };
        receipt.lineage = Some(task_runtime_core::records::grant::DelegatedReceipt {
            root_grant_id: receipt.action_id.clone(),
            parent_grant_id: receipt.action_id.clone(),
            grant_id: receipt.attempt_id.clone(),
            depth: 1,
            grant_chain_sha256: Digest::sha256(b"invalid"),
            lineage_revocation_seq: 0,
        });
        assert_eq!(
            failure(delegated_receipts(&loaded, &rows)),
            "missing delegated grant"
        );
    }

    #[test]
    fn governed_dispatch_without_effect_claim_fails_replay() {
        use task_runtime_core::records::BoundedValue;
        let (loaded, mut rows) = load();
        let action = loaded
            .records
            .iter()
            .find_map(|r| match &r.parsed {
                Parsed::Action(a) => Some(a),
                _ => None,
            })
            .unwrap();
        let parent = rows
            .iter_mut()
            .find(|r| r.entry.kind == "action.intent-recorded")
            .unwrap();
        parent.entry.kind = "governance.parent".into();
        parent.entry.object = ObjectRef::new(
            ObjectKind::Tasks,
            vec![KeyPart::Text(action.task_id.to_string())],
        )
        .unwrap();
        parent.entry.details=Some(BoundedValue::new(serde_json::json!({
          "run_epoch":action.run_epoch,"generation":1,"authorized":{"operations":2,"tokens":10},
          "policy":{"workflow_step":"review","policy_generation":1,"authorized":{"operations":2,"tokens":10},
          "budget_mode":"hard_cap","allow_critic_delegation":false,"admitted_profile_models":{},
          "allowed_model_supplies":[],"critic_role_supplies":[],"labels":[],"obligations":[],"denials":[],"workspace_paths":[]}
        })).unwrap());
        assert!(super::super::governance::check(&loaded, &rows)
            .unwrap_err()
            .contains("missing governance.effect"));
    }

    #[test]
    fn a_row_about_a_policy_is_refused() {
        let (loaded, mut rows) = load();
        assert!(rows_have_records(&loaded, &rows).is_ok());
        let row = rows.last_mut().expect("a row");
        row.entry.object = ObjectRef::new(
            ObjectKind::Policies,
            vec![KeyPart::Text("p".to_owned()), KeyPart::Integer(1)],
        )
        .expect("an object");
        assert!(failure(rows_have_records(&loaded, &rows)).contains("policy"));
    }

    #[test]
    fn a_record_whose_entry_names_a_row_of_another_object_is_refused() {
        let (mut loaded, mut rows) = load();
        let seq = record_of(&mut loaded, ObjectKind::Actions)
            .entry
            .entry_seq
            .expect("an entry seq");
        // The row keeps the version and the digest of the record, so only its object differs.
        let row = rows.iter_mut().find(|row| row.seq == seq).expect("a row");
        row.entry.object =
            ObjectRef::new(ObjectKind::Quarantines, vec![KeyPart::Text("q".to_owned())])
                .expect("an object");
        assert!(failure(bindings_are_sound(&loaded, &rows)).contains("is not about"));
    }

    #[test]
    fn a_record_whose_entry_names_a_row_that_is_not_the_last_about_it_is_refused() {
        let (mut loaded, mut rows) = load();
        let record = record_of(&mut loaded, ObjectKind::Actions);
        let last = record.entry.entry_seq.expect("an entry seq");
        let version = record.entry.object_version;
        let digest = record.digest.clone().expect("a digest");
        // An earlier row about the same record that carries the same version and digest.
        let earlier = rows
            .iter_mut()
            .find(|row| row.entry.object == record.entry.object && row.seq < last)
            .expect("an earlier row about the record");
        earlier.entry.object_version = version;
        earlier.entry.object_digest = digest;
        record.entry.entry_seq = Some(earlier.seq);
        assert!(failure(bindings_are_sound(&loaded, &rows)).contains("not the last row"));
    }

    #[test]
    fn a_record_with_no_entry_and_a_policy_with_an_entry_are_refused() {
        let (mut loaded, rows) = load();
        record_of(&mut loaded, ObjectKind::Actions).entry.entry_seq = None;
        assert!(failure(bindings_are_sound(&loaded, &rows)).contains("has no entry"));
        let (mut loaded, rows) = load();
        record_of(&mut loaded, ObjectKind::Policies).entry.entry_seq = Some(1);
        assert!(failure(bindings_are_sound(&loaded, &rows)).contains("is a policy"));
    }

    #[test]
    fn a_profile_must_carry_its_own_digest() {
        let (mut loaded, _) = load();
        match &mut record_of(&mut loaded, ObjectKind::Profiles).parsed {
            Parsed::Profile(profile) => {
                profile.profile_digest = Digest::sha256(b"another profile");
            }
            _ => unreachable!("a profile"),
        }
        assert!(failure(references_are_sound(&loaded)).contains("own profile digest"));
    }

    #[test]
    fn a_reference_to_a_profile_names_the_digest_of_the_profile() {
        let (mut loaded, _) = load();
        match &mut record_of(&mut loaded, ObjectKind::Actions).parsed {
            Parsed::Action(attempt) => {
                attempt.execution_profile_ref.digest = Digest::sha256(b"another profile");
            }
            _ => unreachable!("an attempt"),
        }
        assert!(failure(references_are_sound(&loaded)).contains("another digest"));
        let (mut loaded, _) = load();
        loaded
            .records
            .retain(|record| record.entry.object.kind != ObjectKind::Profiles);
        assert!(failure(references_are_sound(&loaded)).contains("does not hold"));
    }

    #[test]
    fn a_policy_must_carry_its_own_digest_and_be_named_by_a_record() {
        let (mut loaded, _) = load();
        match &mut record_of(&mut loaded, ObjectKind::Policies).parsed {
            Parsed::Policy(policy) => {
                policy.policy_digest = Digest::sha256(b"another policy");
            }
            _ => unreachable!("a policy"),
        }
        assert!(failure(references_are_sound(&loaded)).contains("own policy digest"));
        let (mut loaded, _) = load();
        loaded.records.retain(|record| {
            !matches!(
                record.parsed,
                Parsed::Action(_) | Parsed::Lease(_) | Parsed::Grant(_)
            )
        });
        assert!(failure(references_are_sound(&loaded)).contains("names"));
    }

    #[test]
    fn the_redaction_list_is_sorted_and_names_records() {
        let (mut loaded, _) = load();
        let manifest = loaded.manifest.as_mut().expect("a manifest");
        let listed = manifest.redaction.records[0].clone();
        manifest.redaction.records.push(listed);
        assert!(failure(redaction_is_sound(&loaded)).contains("not sorted"));
        let (mut loaded, _) = load();
        let manifest = loaded.manifest.as_mut().expect("a manifest");
        let mut missing = manifest.redaction.records[0].clone();
        missing.path = "records/approvals/000009.json".to_owned();
        manifest.redaction.records.push(missing);
        assert!(failure(redaction_is_sound(&loaded)).contains("is not a record"));
    }

    #[test]
    fn a_head_that_names_another_hash_is_refused() {
        let (mut loaded, rows) = load();
        assert!(listing_is_sound(&loaded, &rows).is_ok());
        let chain = loaded
            .manifest
            .as_mut()
            .and_then(|manifest| manifest.chain.as_mut())
            .expect("a chain");
        chain.head.hash = Digest::sha256(b"another head");
        assert!(failure(listing_is_sound(&loaded, &rows)).contains("head"));
    }
}
