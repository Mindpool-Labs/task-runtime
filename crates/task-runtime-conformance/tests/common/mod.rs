//! Helpers for the verifier tests: the committed bundles, the named edits that tamper with a copy
//! of one, and the inputs of one case.

#![allow(dead_code)]

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use task_runtime_conformance::verifier::{Anchor, VerifierInputs};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::instant::Instant;
use task_runtime_runtime::export::BundleManifest;
use task_runtime_store::EntryHash;

/// The directory of the fixtures of the workspace.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

pub fn instant(text: &str) -> Instant {
    Instant::parse(text).expect("an instant")
}

/// Copies a directory tree. A link is copied as a link.
pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the directory is made");
    for entry in std::fs::read_dir(from).expect("the directory reads") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("the file is copied");
        }
    }
}

/// Copies a committed bundle into a new directory below `dir` and returns its path.
pub fn copy_bundle(name: &str, dir: &Path) -> PathBuf {
    let target = dir.join(name);
    copy_tree(&fixtures().join("bundles").join(name), &target);
    target
}

pub fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("the file reads")).expect("the file is JSON")
}

fn write_canonical(path: &Path, value: &Value) {
    std::fs::write(path, canonical::bytes(value).expect("canonical")).expect("the file writes");
}

/// The lines of a chain file, without their line feeds.
pub fn chain_lines(bundle: &Path) -> Vec<String> {
    std::fs::read_to_string(bundle.join("chain.jsonl"))
        .expect("the chain reads")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn write_chain_lines(bundle: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(bundle.join("chain.jsonl"), text).expect("the chain writes");
}

/// The `seq` and the hash of every row of a chain file.
pub fn rows_of(bundle: &Path) -> Vec<(u64, String)> {
    chain_lines(bundle)
        .iter()
        .map(|line| {
            let row: Value = serde_json::from_str(line).expect("a row");
            (
                row["seq"].as_u64().expect("a seq"),
                row["hash"].as_str().expect("a hash").to_owned(),
            )
        })
        .collect()
}

/// Lists the files and the chain in the manifest again, and seals the manifest. The signature, if
/// any, stays as it is.
pub fn reseal(bundle: &Path) {
    let path = bundle.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&path).expect("the manifest reads"))
            .expect("the manifest parses");
    for record in &mut manifest.records {
        if let Ok(bytes) = std::fs::read(bundle.join(&record.path)) {
            record.sha256 = Digest::sha256(&bytes);
            record.bytes = bytes.len() as u64;
        }
    }
    let lines = chain_lines(bundle);
    let bytes = std::fs::read(bundle.join("chain.jsonl")).expect("the chain reads");
    let last: Value = serde_json::from_str(lines.last().expect("a row")).expect("a row");
    let chain = manifest.chain.as_mut().expect("a chain");
    chain.sha256 = Digest::sha256(&bytes);
    chain.bytes = bytes.len() as u64;
    chain.rows = lines.len() as u64;
    chain.head.seq = last["seq"].as_u64().expect("a seq");
    chain.head.hash = Digest::parse(last["hash"].as_str().expect("a hash")).expect("a digest");
    let sealed = manifest.sealed().expect("the manifest seals");
    std::fs::write(&path, sealed.to_bytes().expect("bytes")).expect("the manifest writes");
}

fn set_pointer(value: &mut Value, pointer: &str, new: Value) {
    *value.pointer_mut(pointer).expect("the member exists") = new;
}

/// Applies one named edit to a copy of a bundle.
pub fn tamper(bundle: &Path, edit: &Value) {
    let text = |key: &str| {
        edit[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is text"))
    };
    let file = || bundle.join(text("path"));
    match text("op") {
        "flip_byte" => {
            // Raises the byte after `find` by one, so the file stays valid JSON of the same size.
            let mut bytes = std::fs::read(file()).expect("the file reads");
            let find = text("find").as_bytes();
            let at = bytes
                .windows(find.len())
                .position(|window| window == find)
                .expect("the text is in the file")
                + find.len();
            bytes[at] += 1;
            std::fs::write(file(), bytes).expect("the file writes");
        }
        "set_pointer" => {
            let mut value = read_json(&file());
            set_pointer(&mut value, text("pointer"), edit["value"].clone());
            write_canonical(&file(), &value);
        }
        "reseal" => reseal(bundle),
        "remove_record" => {
            // Removes a record file and its listing, and leaves the chain file as it is.
            std::fs::remove_file(file()).expect("the file is removed");
            let path = bundle.join("manifest.json");
            let mut manifest = read_json(&path);
            let records = manifest["records"].as_array_mut().expect("records");
            records.retain(|record| record["path"] != edit["path"]);
            write_canonical(&path, &manifest);
        }
        "upper_case" => {
            let mut value = read_json(&file());
            let upper = value
                .pointer(text("pointer"))
                .and_then(Value::as_str)
                .expect("the member is text")
                .to_uppercase();
            set_pointer(&mut value, text("pointer"), Value::String(upper));
            write_canonical(&file(), &value);
        }
        "remove_chain_row" => {
            let mut lines = chain_lines(bundle);
            lines.remove(edit["index"].as_u64().expect("an index") as usize);
            write_chain_lines(bundle, &lines);
        }
        "remove_chain_row_with_seq" => {
            let seq = edit["seq"].as_u64().expect("a seq");
            let lines: Vec<String> = chain_lines(bundle)
                .into_iter()
                .filter(|line| {
                    serde_json::from_str::<Value>(line).expect("a row")["seq"].as_u64() != Some(seq)
                })
                .collect();
            write_chain_lines(bundle, &lines);
        }
        "swap_chain_rows" => {
            let mut lines = chain_lines(bundle);
            lines.swap(
                edit["a"].as_u64().expect("an index") as usize,
                edit["b"].as_u64().expect("an index") as usize,
            );
            write_chain_lines(bundle, &lines);
        }
        "set_entry_seq" => {
            let path = bundle.join("manifest.json");
            let mut manifest = read_json(&path);
            let records = manifest["records"].as_array_mut().expect("records");
            let record = records
                .iter_mut()
                .find(|record| record["path"] == edit["path"])
                .expect("the record is listed");
            record["entry_seq"] = edit["seq"].clone();
            write_canonical(&path, &manifest);
        }
        "set_manifest_record_path" => {
            let path = bundle.join("manifest.json");
            let mut manifest = read_json(&path);
            manifest["records"][edit["index"].as_u64().expect("an index") as usize]["path"] =
                edit["value"].clone();
            write_canonical(&path, &manifest);
        }
        "add_file" => {
            let path = file();
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, text("text")).expect("the file writes");
        }
        "symlink" => {
            let path = file();
            std::fs::remove_file(&path).expect("the file is removed");
            std::os::unix::fs::symlink(text("target"), path).expect("the link is made");
        }
        "oversize" => {
            let size = edit["bytes"].as_u64().expect("a size") as usize;
            std::fs::write(file(), vec![b' '; size]).expect("the file writes");
        }
        "truncate" => {
            let mut bytes = std::fs::read(file()).expect("the file reads");
            bytes.truncate(edit["bytes"].as_u64().expect("a size") as usize);
            std::fs::write(file(), bytes).expect("the file writes");
        }
        "duplicate_member" => {
            // Appends a second `schema_version` member to the object in the file.
            let mut bytes = std::fs::read(file()).expect("the file reads");
            assert_eq!(bytes.pop(), Some(b'}'));
            bytes.extend_from_slice(b",\"schema_version\":\"1.0\"}");
            std::fs::write(file(), bytes).expect("the file writes");
        }
        "remove_file" => std::fs::remove_file(file()).expect("the file is removed"),
        "replace_text" => {
            let bytes = std::fs::read(file()).expect("the file reads");
            let text = String::from_utf8(bytes).expect("the file is text");
            assert!(
                text.contains(self::text_of(edit, "find")),
                "the text is in the file"
            );
            let new = text.replacen(
                self::text_of(edit, "find"),
                self::text_of(edit, "replace"),
                1,
            );
            std::fs::write(file(), new).expect("the file writes");
        }
        "add_member" => {
            let mut bytes = std::fs::read(file()).expect("the file reads");
            assert_eq!(bytes.pop(), Some(b'}'));
            let member = format!(",\"{}\":{}}}", text("member"), edit["value"]);
            bytes.extend_from_slice(member.as_bytes());
            std::fs::write(file(), bytes).expect("the file writes");
        }
        "seal_digest" => {
            // Recomputes only the manifest digest, so the listing keeps whatever it holds.
            let path = bundle.join("manifest.json");
            let manifest: BundleManifest =
                serde_json::from_slice(&std::fs::read(&path).expect("reads")).expect("parses");
            let sealed = manifest.sealed().expect("seals");
            std::fs::write(&path, sealed.to_bytes().expect("bytes")).expect("writes");
        }
        "set_listing" => {
            let path = bundle.join("manifest.json");
            let mut manifest = read_json(&path);
            let record = manifest["records"]
                .as_array_mut()
                .expect("records")
                .iter_mut()
                .find(|record| record["path"] == edit["path"])
                .expect("the record is listed");
            record[text("member")] = edit["value"].clone();
            write_canonical(&path, &manifest);
        }
        "rewrite_prev_hash" => {
            // Gives a row another `prev_hash` and the hash that goes with it, so only the link
            // to the row before it is wrong.
            let mut lines = chain_lines(bundle);
            let index = edit["index"].as_u64().expect("an index") as usize;
            let mut row: Value = serde_json::from_str(&lines[index]).expect("a row");
            let prev = EntryHash::parse(&format!("sha-256:{}", "9".repeat(64))).expect("a hash");
            let entry: task_runtime_store::EvidenceEntry =
                serde_json::from_value(row["entry"].clone()).expect("an entry");
            row["prev_hash"] = json!(prev.to_string());
            row["hash"] = json!(task_runtime_store::entry_hash(&prev, &entry)
                .expect("a hash")
                .to_string());
            lines[index] =
                String::from_utf8(canonical::bytes(&row).expect("canonical")).expect("text");
            write_chain_lines(bundle, &lines);
        }
        "rename_file" => {
            std::fs::rename(bundle.join(text("from")), bundle.join(text("to"))).expect("renames");
        }
        "swap_manifest_records" => {
            let path = bundle.join("manifest.json");
            let mut manifest = read_json(&path);
            manifest["records"].as_array_mut().expect("records").swap(
                edit["a"].as_u64().expect("an index") as usize,
                edit["b"].as_u64().expect("an index") as usize,
            );
            write_canonical(&path, &manifest);
        }
        other => panic!("an edit with the name {other} does not exist"),
    }
}

/// Resolves the anchor of a case against the committed bundles.
pub fn anchor_of(spec: &Value) -> Option<Anchor> {
    if spec.is_null() {
        return None;
    }
    let bundle = fixtures().join("bundles").join(
        spec["of"]
            .as_str()
            .expect("an anchor names a committed bundle"),
    );
    let rows = rows_of(&bundle);
    let (seq, hash) = match spec["pick"].as_str().expect("a pick") {
        "head" => rows.last().expect("a row").clone(),
        "row" => rows[spec["index"].as_u64().expect("an index") as usize].clone(),
        "before" => (
            rows[0]
                .0
                .checked_sub(1)
                .expect("the first row has a seq above zero"),
            format!("sha-256:{}", "f".repeat(64)),
        ),
        "gap" => {
            let seqs: Vec<u64> = rows.iter().map(|row| row.0).collect();
            let missing = (seqs[0]..*seqs.last().expect("a row"))
                .find(|seq| !seqs.contains(seq))
                .expect("the file holds a gap");
            (missing, format!("sha-256:{}", "f".repeat(64)))
        }
        other => panic!("a pick with the name {other} does not exist"),
    };
    let hash = if spec["wrong_hash"].as_bool() == Some(true) {
        format!("sha-256:{}", "a".repeat(64))
    } else {
        hash
    };
    Some(Anchor {
        seq,
        hash: EntryHash::parse(&hash).expect("a hash"),
    })
}

/// The files that one case names, as the inputs of a verification.
pub fn inputs_of(case: &Value, defaults: &Value, dir: &Path) -> VerifierInputs {
    let named = |key: &str, default: &str| -> Option<PathBuf> {
        match case["inputs"].get(key) {
            None => Some(fixtures().join("trust").join(default)),
            Some(Value::Null) => None,
            Some(name) => Some(
                fixtures()
                    .join("trust")
                    .join(name.as_str().expect("a name")),
            ),
        }
    };
    let mut policy = read_json(&fixtures().join("trust/verifier-policy.json"));
    if let Some(changes) = case["inputs"]["policy"].as_object() {
        for (key, value) in changes {
            policy[key] = value.clone();
        }
    }
    let policy_path = dir.join("verifier-policy.json");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).expect("policy")).expect("writes");
    VerifierInputs {
        evaluation_time: instant(
            case["inputs"]["at"]
                .as_str()
                .unwrap_or_else(|| defaults["at"].as_str().expect("an evaluation time")),
        ),
        trust_store: named("keys", "keys.toml"),
        status_history: named("history", "status-history.json"),
        verifier_policy: Some(policy_path),
        expected_head: anchor_of(&case["inputs"].get("anchor").cloned().unwrap_or(Value::Null)),
    }
}

fn text_of<'a>(edit: &'a Value, key: &str) -> &'a str {
    edit[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is text"))
}
