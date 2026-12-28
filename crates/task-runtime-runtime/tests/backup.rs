//! The backup manifest, the backup of a state directory, and the check of a backup.

mod support;

use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::*;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::state::TaskState;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::backup::{verify_backup, BackupManifest};
use task_runtime_store::{OpenOptions, Store};

fn golden() -> Value {
    serde_json::from_str(include_str!(
        "../../../fixtures/canonical/backup-manifest-v1.json"
    ))
    .expect("the fixture is JSON")
}

fn manifest_of(value: &Value, digest: &str) -> BackupManifest {
    let mut sealed = value.clone();
    sealed["manifest_digest"] = json!(digest);
    strict_json::from_slice(
        &serde_json::to_vec(&sealed).expect("the value serializes"),
        StrictMode::NoFloats,
    )
    .expect("the manifest reads")
}

#[test]
fn the_manifest_matches_independent_golden_bytes_and_digest() {
    let fixture = golden();
    assert_eq!(fixture["version"], json!(1));
    let cases = fixture["cases"].as_array().expect("the cases are a list");
    assert_eq!(cases.len(), 2);
    for case in cases {
        let name = case["name"].as_str().expect("a case has a name");
        let domain = case["domain"].as_str().expect("a case has a domain");
        assert_eq!(domain, "task-runtime.backup-manifest");
        let digest = case["digest"].as_str().expect("a case has a digest");
        let canonical_text = case["canonical"].as_str().expect("a case has its bytes");

        let mut preimage = case["value"].clone();
        preimage
            .as_object_mut()
            .expect("the value is an object")
            .insert("domain".to_owned(), json!(domain));
        assert_eq!(
            canonical::bytes(&preimage).expect("the preimage is canonical"),
            canonical_text.as_bytes(),
            "{name} bytes"
        );
        assert_eq!(
            Digest::sha256(canonical_text.as_bytes()).to_string(),
            digest,
            "{name} preimage digest"
        );

        let manifest = manifest_of(&case["value"], digest);
        assert_eq!(
            manifest.digest().expect("the digest computes").to_string(),
            digest,
            "{name} digest"
        );
        assert_eq!(manifest.manifest_digest.to_string(), digest);
        let mut sealed = case["value"].clone();
        sealed["manifest_digest"] = json!(digest);
        assert_eq!(
            serde_json::to_value(&manifest).expect("the manifest serializes"),
            sealed,
            "{name} reads back as written"
        );
    }
}

#[test]
fn the_digest_covers_every_member_but_its_own() {
    let fixture = golden();
    let case = &fixture["cases"][0];
    let digest = case["digest"].as_str().expect("a case has a digest");
    let other_digest = Digest::sha256(b"other").to_string();
    let changes = [
        ("schema_version", json!("1.1")),
        (
            "database_epoch",
            json!("db_00000000000000000000000000000009"),
        ),
        ("store_schema", json!(2)),
        ("taken_at", json!("2026-11-27T12:00:00.001+00:00")),
        ("software_version", json!("0.0.1")),
        (
            "database",
            json!({"path": "store.db", "sha256": other_digest, "bytes": 14}),
        ),
        ("files", json!([])),
        ("workflows", json!([])),
        ("adapters", json!([])),
        ("profiles", json!([])),
        ("trust_source", Value::Null),
        ("evidence_head", Value::Null),
    ];
    let members = case["value"].as_object().expect("the value is an object");
    assert_eq!(members.len(), changes.len(), "every member is tried");
    for (member, replacement) in changes {
        assert!(members.contains_key(member), "{member} is a member");
        let mut changed = case["value"].clone();
        changed[member] = replacement;
        let manifest = manifest_of(&changed, digest);
        assert_ne!(
            manifest.digest().expect("the digest computes").to_string(),
            digest,
            "a change to {member} must change the digest"
        );
    }
    let other = manifest_of(&case["value"], &other_digest);
    assert_eq!(
        other.digest().expect("the digest computes").to_string(),
        digest,
        "the stored digest is not part of its own preimage"
    );
}

/// Sends one request line and returns the answer line, parsed.
async fn ask(lane: &mut Lane, request: &Value) -> Value {
    lane.lines
        .send(serde_json::to_vec(request).expect("the request serializes"))
        .expect("the runtime reads the line");
    let answer = lane.answers.recv().await.expect("the runtime answers");
    serde_json::from_slice(&answer).expect("the answer is JSON")
}

/// A harness with three tasks: task 1 runs, task 2 has finished and holds an output, and task 3
/// is ready and has not started.
struct World {
    h: Harness,
    _lanes: Arc<LaneWorkspace>,
    _lane: Lane,
    _run: Run,
}

async fn world_of_three() -> World {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (lane, run) = started(&h, &lanes, 1).await;
    let (mut finishing, finished) = started(&h, &lanes, 2).await;
    let result = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 0,
        "host_time_units_used": 0,
    });
    let answer = ask(
        &mut finishing,
        &json!({"op": "finish", "id": "f1", "result": result}),
    )
    .await;
    assert_eq!(answer["ok"], json!(true));
    let ended = finished
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(ended.state, TaskState::Succeeded);
    h.runtime
        .create_task(&principal(ISSUER), create_request(3))
        .await
        .expect("the third task is created");
    World {
        h,
        _lanes: lanes,
        _lane: lane,
        _run: run,
    }
}

fn admin() -> task_runtime_runtime::runtime::Principal {
    principal(RUNTIME_ADMIN)
}

fn backups_dir(h: &Harness) -> PathBuf {
    let dir = h.dir.path().join("backups");
    std::fs::create_dir_all(&dir).expect("the backups directory");
    dir
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("the path exists")
        .permissions()
        .mode()
        & 0o777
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

/// Opens a copy of the database of a backup, so that the backup itself stays untouched.
fn open_copy(backup: &Path) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::copy(backup.join("store.db"), dir.path().join("store.db")).expect("the copy");
    let store = Store::open(
        &dir.path().join("store.db"),
        OpenOptions {
            busy_timeout_ms: 2_000,
            new_epoch: id("db_00000000000000000000000000000099"),
        },
    )
    .expect("the copy opens");
    (dir, store)
}

#[tokio::test]
async fn a_backup_of_tasks_in_several_states_verifies_and_lists_what_it_copied() {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("one");

    let manifest =
        w.h.runtime
            .backup(&admin(), &dest)
            .await
            .expect("the backup is taken");

    assert_eq!(verify_backup(&dest).expect("the backup verifies"), manifest);
    let paths: Vec<&str> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let expected: Vec<String> = [
        format!("inputs/{}.json", task_id(1).as_str()),
        format!("inputs/{}.json", task_id(2).as_str()),
        format!("inputs/{}.json", task_id(3).as_str()),
        format!("outputs/{}.json", task_id(2).as_str()),
    ]
    .to_vec();
    assert_eq!(paths, expected);
    for file in &manifest.files {
        let bytes = std::fs::read(dest.join(&file.path)).expect("the copied file reads");
        assert_eq!(file.sha256, Digest::sha256(&bytes));
        assert_eq!(file.bytes as usize, bytes.len());
        assert_eq!(
            bytes,
            std::fs::read(w.h.state_dir.join(&file.path)).expect("the source reads")
        );
    }
    assert_eq!(manifest.database_epoch, w.h.admin.database_epoch().unwrap());
    assert_eq!(manifest.store_schema, task_runtime_store::latest_schema());
    let head =
        w.h.admin
            .evidence_head()
            .expect("the head reads")
            .expect("a head");
    let recorded = manifest
        .evidence_head
        .as_ref()
        .expect("the manifest has a head");
    assert!(
        recorded.seq <= head.0,
        "the copy holds no row of the future"
    );
    assert_eq!(manifest.workflows.len(), 1);
    assert_eq!(manifest.workflows[0].workflow_id, "change-review");
    assert_eq!(manifest.adapters.len(), 1);
    assert_eq!(manifest.adapters[0].id, "merge_change");
    assert_eq!(manifest.profiles.len(), 1);
    assert_eq!(manifest.profiles[0].profile_id, id(PROFILE_ID));
    assert_eq!(
        manifest.profiles[0].profile_digest,
        w.h.profile.profile_digest
    );
    assert!(manifest.trust_source.is_some());
    let mut on_disk = names(&dest);
    on_disk.sort();
    assert_eq!(on_disk, ["inputs", "manifest.json", "outputs", "store.db"]);
}

#[tokio::test]
async fn the_manifest_file_holds_the_canonical_bytes_and_the_domain_digest() {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("one");
    let manifest = w.h.runtime.backup(&admin(), &dest).await.expect("backup");

    let on_disk = std::fs::read(dest.join("manifest.json")).expect("the manifest reads");

    assert_eq!(on_disk, canonical::bytes(&manifest).expect("canonical"));
    let mut preimage = serde_json::to_value(&manifest).expect("serializes");
    let object = preimage.as_object_mut().expect("an object");
    object.remove("manifest_digest");
    object.insert("domain".to_owned(), json!("task-runtime.backup-manifest"));
    assert_eq!(
        manifest.manifest_digest,
        Digest::sha256(&canonical::bytes(&preimage).expect("canonical"))
    );
}

#[tokio::test]
async fn every_file_of_a_backup_is_private_to_its_owner() {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("one");
    let manifest = w.h.runtime.backup(&admin(), &dest).await.expect("backup");

    assert_eq!(mode_of(&dest), 0o700);
    assert_eq!(mode_of(&dest.join("inputs")), 0o700);
    assert_eq!(mode_of(&dest.join("outputs")), 0o700);
    assert_eq!(mode_of(&dest.join("manifest.json")), 0o600);
    assert_eq!(mode_of(&dest.join("store.db")), 0o600);
    for file in &manifest.files {
        assert_eq!(mode_of(&dest.join(&file.path)), 0o600, "{}", file.path);
    }
}

#[tokio::test]
async fn a_missing_input_file_fails_the_backup_and_leaves_no_directory() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    std::fs::remove_file(w.h.input_path(&task_id(3))).expect("the file is removed");

    let refusal =
        w.h.runtime
            .backup(&admin(), &parent.join("one"))
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        refusal.message.contains(task_id(3).as_str()),
        "{}",
        refusal.message
    );
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
}

#[tokio::test]
async fn an_altered_input_file_fails_the_backup_and_leaves_no_directory() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    std::fs::write(w.h.input_path(&task_id(1)), b"{}").expect("the file is replaced");

    let refusal =
        w.h.runtime
            .backup(&admin(), &parent.join("one"))
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        refusal.message.contains(task_id(1).as_str()),
        "{}",
        refusal.message
    );
    assert!(names(&parent).is_empty());
}

#[tokio::test]
async fn a_missing_or_altered_output_file_fails_the_backup() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    let output =
        w.h.state_dir
            .join("outputs")
            .join(format!("{}.json", task_id(2).as_str()));
    let kept = std::fs::read(&output).expect("the output reads");

    std::fs::write(&output, b"{}").expect("altered");
    let altered =
        w.h.runtime
            .backup(&admin(), &parent.join("one"))
            .await
            .expect_err("refused");
    std::fs::remove_file(&output).expect("removed");
    let missing =
        w.h.runtime
            .backup(&admin(), &parent.join("two"))
            .await
            .expect_err("refused");

    for refusal in [altered, missing] {
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert!(
            refusal.message.contains(task_id(2).as_str()),
            "{}",
            refusal.message
        );
    }
    assert!(names(&parent).is_empty());
    std::fs::write(&output, kept).expect("restored");
    w.h.runtime
        .backup(&admin(), &parent.join("three"))
        .await
        .expect("a sound state backs up");
}

#[tokio::test]
async fn an_existing_destination_is_refused_and_kept() {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("one");
    std::fs::create_dir(&dest).expect("the destination exists");
    std::fs::write(dest.join("keep"), b"kept").expect("a file");

    let refusal =
        w.h.runtime
            .backup(&admin(), &dest)
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(names(&dest), ["keep"]);
}

#[tokio::test]
async fn a_backup_changes_no_stored_row_and_adds_no_evidence_entry() {
    let w = world_of_three().await;
    let before_chain = w.h.admin.evidence_walk(0).expect("the chain walks");
    let before_tasks: Vec<_> = (1..=3).map(|n| w.h.task(&task_id(n))).collect();

    w.h.runtime
        .backup(&admin(), &backups_dir(&w.h).join("one"))
        .await
        .expect("the backup is taken");

    assert_eq!(w.h.admin.evidence_walk(0).expect("walks"), before_chain);
    let after_tasks: Vec<_> = (1..=3).map(|n| w.h.task(&task_id(n))).collect();
    assert_eq!(after_tasks, before_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_created_during_a_backup_is_fully_in_it_or_not_in_it() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    let mut creators = Vec::new();
    for n in 10..22 {
        let runtime = w.h.runtime.clone();
        creators.push(tokio::spawn(async move {
            runtime
                .create_task(&principal(ISSUER), create_request(n))
                .await
                .expect("the task is created");
        }));
    }
    let mut manifests = Vec::new();
    for n in 0..3 {
        let dest = parent.join(format!("b{n}"));
        manifests.push((
            dest.clone(),
            w.h.runtime.backup(&admin(), &dest).await.expect("backup"),
        ));
    }
    for creator in creators {
        creator.await.expect("the creator ends");
    }

    for (dest, manifest) in manifests {
        verify_backup(&dest).expect("the backup verifies");
        let (_keep, copy) = open_copy(&dest);
        let stored: Vec<String> = copy
            .read(|tx| tx.list_tasks(&id(ORG)))
            .expect("the tasks read")
            .into_iter()
            .map(|task| format!("inputs/{}.json", task.task_id.as_str()))
            .collect();
        let mut listed: Vec<String> = manifest
            .files
            .iter()
            .filter(|file| file.path.starts_with("inputs/"))
            .map(|file| file.path.clone())
            .collect();
        let mut stored = stored;
        stored.sort();
        listed.sort();
        assert_eq!(
            stored, listed,
            "the tasks of the copy and its input files agree"
        );
    }
}

#[tokio::test]
async fn only_a_runtime_administrator_may_back_up() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    for (uid, code) in [
        (ISSUER, ReasonCode::AuthRoleDenied),
        (APPROVER, ReasonCode::AuthRoleDenied),
        (RECONCILER, ReasonCode::AuthRoleDenied),
        (UNMAPPED, ReasonCode::AuthPeerUnmapped),
    ] {
        let refusal =
            w.h.runtime
                .backup(&principal(uid), &parent.join("denied"))
                .await
                .expect_err("refused");
        assert_eq!(refusal.reason_code, code, "uid {uid}");
    }
    assert!(names(&parent).is_empty());
}

// The check of a backup.

/// Takes a backup of the three-task world and returns the world, the backup, and its manifest.
async fn sound_backup() -> (World, PathBuf, BackupManifest) {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("sound");
    let manifest = w.h.runtime.backup(&admin(), &dest).await.expect("backup");
    (w, dest, manifest)
}

/// Writes the manifest back with its digest recomputed.
fn rewrite_sealed(dest: &Path, change: impl FnOnce(&mut BackupManifest)) {
    let bytes = std::fs::read(dest.join("manifest.json")).expect("the manifest reads");
    let mut manifest: BackupManifest =
        strict_json::from_slice(&bytes, StrictMode::NoFloats).expect("the manifest reads");
    change(&mut manifest);
    let manifest = manifest.sealed().expect("the manifest seals");
    std::fs::write(
        dest.join("manifest.json"),
        manifest.to_bytes().expect("the manifest serializes"),
    )
    .expect("the manifest is written");
}

fn refused(dest: &Path) -> ReasonCode {
    verify_backup(dest)
        .expect_err("the backup is refused")
        .reason_code
}

#[tokio::test]
async fn a_backup_that_is_checked_stays_as_it_was() {
    let (_w, dest, _) = sound_backup().await;
    let snapshot = |dir: &Path| -> Vec<(String, Vec<u8>)> {
        let mut all = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(next) = stack.pop() {
            for entry in std::fs::read_dir(&next).expect("reads") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    all.push((
                        path.strip_prefix(dir)
                            .expect("inside")
                            .display()
                            .to_string(),
                        std::fs::read(&path).expect("reads"),
                    ));
                }
            }
        }
        all.sort();
        all
    };
    let before = snapshot(&dest);

    verify_backup(&dest).expect("the backup verifies");
    verify_backup(&dest).expect("and again");

    assert_eq!(snapshot(&dest), before);
}

#[tokio::test]
async fn a_changed_manifest_is_refused() {
    let (_w, dest, _) = sound_backup().await;
    let path = dest.join("manifest.json");
    let text = std::fs::read_to_string(&path).expect("reads");
    std::fs::write(
        &path,
        text.replace("\"taken_at\":\"2026", "\"taken_at\":\"2027"),
    )
    .expect("writes");

    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_missing_manifest_is_refused() {
    let (_w, dest, _) = sound_backup().await;
    std::fs::remove_file(dest.join("manifest.json")).expect("removed");

    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn an_unknown_manifest_member_is_refused() {
    let (_w, dest, manifest) = sound_backup().await;
    let mut value = serde_json::to_value(&manifest).expect("serializes");
    value["extra"] = json!(1);
    std::fs::write(
        dest.join("manifest.json"),
        canonical::bytes(&value).expect("canonical"),
    )
    .expect("writes");

    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_changed_database_is_refused() {
    let (_w, dest, _) = sound_backup().await;
    let mut bytes = std::fs::read(dest.join("store.db")).expect("reads");
    bytes.push(0);
    std::fs::write(dest.join("store.db"), bytes).expect("writes");

    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_changed_missing_or_extra_file_is_refused() {
    let (_w, dest, manifest) = sound_backup().await;
    let first = dest.join(&manifest.files[0].path);
    let kept = std::fs::read(&first).expect("reads");

    let mut altered = kept.clone();
    altered[0] ^= 1;
    std::fs::write(&first, altered).expect("writes");
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "changed bytes");
    let mut longer = kept.clone();
    longer.push(b' ');
    std::fs::write(&first, longer).expect("writes");
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "changed size");

    std::fs::remove_file(&first).expect("removed");
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "missing file");
    std::fs::write(&first, &kept).expect("restored");
    verify_backup(&dest).expect("the restored backup verifies");

    std::fs::write(dest.join("inputs").join("stray.json"), b"{}").expect("writes");
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "extra file");
    std::fs::remove_file(dest.join("inputs").join("stray.json")).expect("removed");
    std::fs::write(dest.join("notes.txt"), b"x").expect("writes");
    assert_eq!(
        refused(&dest),
        ReasonCode::InputAmbiguous,
        "extra top-level file"
    );
    std::fs::remove_file(dest.join("notes.txt")).expect("removed");
    std::fs::create_dir(dest.join("extra")).expect("created");
    assert_eq!(
        refused(&dest),
        ReasonCode::InputAmbiguous,
        "extra directory"
    );
}

#[tokio::test]
async fn a_file_path_outside_the_task_files_is_refused() {
    let (_w, dest, _) = sound_backup().await;
    rewrite_sealed(&dest, |manifest| {
        manifest.files[0].path = "../escape.json".to_owned();
    });

    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn a_newer_store_schema_is_unsupported() {
    let (_w, dest, _) = sound_backup().await;
    rewrite_sealed(&dest, |manifest| manifest.store_schema += 1);

    assert_eq!(refused(&dest), ReasonCode::SchemaUnsupported);
}

#[tokio::test]
async fn a_wrong_evidence_head_or_epoch_is_refused() {
    let (_w, dest, manifest) = sound_backup().await;
    let original = std::fs::read(dest.join("manifest.json")).expect("reads");

    rewrite_sealed(&dest, |manifest| {
        manifest.evidence_head.as_mut().expect("a head").hash = Digest::sha256(b"other");
    });
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "head hash");
    std::fs::write(dest.join("manifest.json"), &original).expect("restored");

    rewrite_sealed(&dest, |manifest| {
        manifest.evidence_head.as_mut().expect("a head").seq += 1;
    });
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "head seq");
    std::fs::write(dest.join("manifest.json"), &original).expect("restored");

    rewrite_sealed(&dest, |manifest| manifest.evidence_head = None);
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "head dropped");
    std::fs::write(dest.join("manifest.json"), &original).expect("restored");

    rewrite_sealed(&dest, |manifest| {
        manifest.database_epoch = id("db_00000000000000000000000000000077");
    });
    assert_eq!(refused(&dest), ReasonCode::InputAmbiguous, "epoch");
    assert_eq!(
        manifest.manifest_digest,
        verify_backup_after(&dest, &original)
    );
}

/// Puts the original manifest back and returns the digest that the check reports.
fn verify_backup_after(dest: &Path, original: &[u8]) -> Digest {
    std::fs::write(dest.join("manifest.json"), original).expect("restored");
    verify_backup(dest)
        .expect("the original verifies")
        .manifest_digest
}

#[tokio::test]
async fn a_backup_needs_an_absolute_destination() {
    let w = world_of_three().await;
    for name in [
        "relative-backup",
        "file:relative-backup",
        "./relative-backup",
    ] {
        let refusal =
            w.h.runtime
                .backup(&admin(), Path::new(name))
                .await
                .expect_err("refused");
        assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous, "{name}");
        assert!(!Path::new(name).exists(), "{name}");
    }
}

#[tokio::test]
async fn a_check_needs_an_absolute_directory() {
    let refusal = verify_backup(Path::new("relative-backup")).expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    let refusal = verify_backup(Path::new("file:relative-backup")).expect_err("refused");
    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn no_copy_of_the_database_is_made_outside_the_backup() {
    let (_w, dest, _) = sound_backup().await;
    verify_backup(&dest).expect("the backup verifies");
    let strays: Vec<String> = std::fs::read_dir(std::env::temp_dir())
        .expect("the temporary directory reads")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("task-runtime-check-"))
        .collect();
    assert!(strays.is_empty(), "{strays:?}");
}

#[tokio::test]
async fn a_profile_that_has_expired_does_not_block_a_backup() {
    let w = world_of_three().await;
    // Years later the profile of the workflow is outside its validity window.
    w.h.clock
        .set(at("2045-01-01T00:00:00.000+00:00"), 573393601000, 1);
    let dest = backups_dir(&w.h).join("late");

    let manifest =
        w.h.runtime
            .backup(&admin(), &dest)
            .await
            .expect("an expired profile does not block the backup");

    assert_eq!(manifest.profiles.len(), 1);
    assert_eq!(
        manifest.profiles[0].profile_digest,
        w.h.profile.profile_digest
    );
    verify_backup(&dest).expect("the backup verifies");
}

#[tokio::test]
async fn a_profile_whose_digest_does_not_match_its_content_blocks_a_backup() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    let path =
        w.h.dir
            .path()
            .join("profiles")
            .join(PROFILE_ID)
            .join("1.0.0.json");
    let mut value: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("the profile file reads"))
            .expect("the profile is JSON");
    assert_ne!(value["profile_digest"], json!(Digest::sha256(b"other")));
    value["profile_digest"] = json!(Digest::sha256(b"other").to_string());
    std::fs::write(&path, serde_json::to_vec(&value).expect("serializes")).expect("rewritten");

    let refusal =
        w.h.runtime
            .backup(&admin(), &parent.join("one"))
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::ProfileUntrusted);
    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
}

#[tokio::test]
async fn an_empty_directory_at_the_destination_is_refused_and_kept() {
    let w = world_of_three().await;
    let dest = backups_dir(&w.h).join("one");
    std::fs::create_dir(&dest).expect("an empty directory");

    let refusal =
        w.h.runtime
            .backup(&admin(), &dest)
            .await
            .expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(dest.is_dir());
    assert!(names(&dest).is_empty());
    assert_eq!(
        names(&backups_dir(&w.h)),
        ["one"],
        "no partial directory remains"
    );
}

#[tokio::test]
async fn a_failed_backup_leaves_neither_the_destination_nor_a_partial_directory() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    std::fs::remove_file(w.h.input_path(&task_id(1))).expect("the file is removed");

    w.h.runtime
        .backup(&admin(), &parent.join("one"))
        .await
        .expect_err("refused");

    assert!(names(&parent).is_empty(), "{:?}", names(&parent));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_destination_holds_nothing_until_the_backup_is_whole() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    let dest = parent.join("one");
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (dest, done) = (dest.clone(), Arc::clone(&done));
        std::thread::spawn(move || {
            let mut partial = false;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok(entries) = std::fs::read_dir(&dest) {
                    let held = entries.count();
                    // The manifest is the last file of a whole backup, and it comes by rename.
                    if held > 0 && !dest.join("manifest.json").exists() {
                        partial = true;
                    }
                }
            }
            partial
        })
    };
    w.h.runtime
        .backup(&admin(), &dest)
        .await
        .expect("the backup is taken");
    done.store(true, std::sync::atomic::Ordering::SeqCst);

    assert!(
        !watcher.join().expect("the watcher ends"),
        "the destination held a part of the backup"
    );
    verify_backup(&dest).expect("the backup verifies");
}

#[tokio::test]
async fn a_missing_input_file_and_a_changed_one_that_still_reads_fail_with_their_own_reason() {
    let w = world_of_three().await;
    let parent = backups_dir(&w.h);
    let path = w.h.input_path(&task_id(1));
    let kept = std::fs::read(&path).expect("reads");

    std::fs::remove_file(&path).expect("removed");
    let missing =
        w.h.runtime
            .backup(&admin(), &parent.join("a"))
            .await
            .expect_err("refused");
    assert_eq!(missing.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        missing.message.contains("is missing"),
        "{}",
        missing.message
    );

    // Another valid input of the same form: it reads, and its digest is not the one recorded.
    std::fs::write(&path, input_bytes(2)).expect("replaced");
    let changed =
        w.h.runtime
            .backup(&admin(), &parent.join("b"))
            .await
            .expect_err("refused");
    assert_eq!(changed.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        changed.message.contains("does not match its record"),
        "{}",
        changed.message
    );

    std::fs::write(&path, kept).expect("restored");
    w.h.runtime
        .backup(&admin(), &parent.join("c"))
        .await
        .expect("a sound state backs up");
}

/// Writes the manifest of a backup back, with `change` applied and the digest recomputed.
fn mutate_and_check(
    dest: &Path,
    original: &[u8],
    change: impl FnOnce(&mut BackupManifest),
    fragment: &str,
) {
    rewrite_sealed(dest, change);
    let refusal = verify_backup(dest).expect_err("refused");
    assert_eq!(
        refusal.reason_code,
        ReasonCode::InputAmbiguous,
        "{fragment}"
    );
    assert!(
        refusal.message.contains(fragment),
        "{fragment}: {}",
        refusal.message
    );
    std::fs::write(dest.join("manifest.json"), original).expect("restored");
}

#[tokio::test]
async fn the_check_of_a_backup_names_the_rule_that_refuses() {
    let (_w, dest, manifest) = sound_backup().await;
    let original = std::fs::read(dest.join("manifest.json")).expect("reads");
    let input = dest.join(&manifest.files[0].path);
    let input_kept = std::fs::read(&input).expect("reads");
    let database = dest.join("store.db");
    let database_kept = std::fs::read(&database).expect("reads");
    let expect = |fragment: &str| {
        let refusal = verify_backup(&dest).expect_err("refused");
        assert_eq!(
            refusal.reason_code,
            ReasonCode::InputAmbiguous,
            "{fragment}"
        );
        assert!(
            refusal.message.contains(fragment),
            "{fragment}: {}",
            refusal.message
        );
    };

    // The same size, other bytes.
    let mut same_size = database_kept.clone();
    let last = same_size.len() - 1;
    same_size[last] ^= 1;
    std::fs::write(&database, &same_size).expect("writes");
    expect("digest of store.db");
    std::fs::write(&database, &database_kept).expect("restored");
    // Another size.
    let mut longer = database_kept.clone();
    longer.push(0);
    std::fs::write(&database, longer).expect("writes");
    expect("size of store.db");
    std::fs::write(&database, &database_kept).expect("restored");

    let mut same_size = input_kept.clone();
    same_size[0] ^= 1;
    std::fs::write(&input, same_size).expect("writes");
    expect("digest of inputs/");
    let mut longer = input_kept.clone();
    longer.push(b' ');
    std::fs::write(&input, longer).expect("writes");
    expect("size of inputs/");
    std::fs::remove_file(&input).expect("removed");
    expect("is missing");
    std::fs::write(&input, &input_kept).expect("restored");

    std::fs::write(dest.join("inputs").join("stray.json"), b"{}").expect("writes");
    expect("does not list");
    std::fs::remove_file(dest.join("inputs").join("stray.json")).expect("removed");
    verify_backup(&dest).expect("the restored backup verifies");

    for shape in [
        "inputs/../x.json",
        "/abs/x.json",
        "workspaces/x.json",
        "inputs/x.json",
        "outputs/task_zz.json",
    ] {
        mutate_and_check(
            &dest,
            &original,
            |manifest| manifest.files[0].path = shape.to_owned(),
            "never holds",
        );
    }
    mutate_and_check(
        &dest,
        &original,
        |manifest| manifest.database.path = "other.db".to_owned(),
        "never holds",
    );
    mutate_and_check(
        &dest,
        &original,
        |manifest| manifest.files.reverse(),
        "out of order",
    );
    mutate_and_check(
        &dest,
        &original,
        |manifest| manifest.database_epoch = id("db_00000000000000000000000000000077"),
        "epoch, schema, or evidence head",
    );
}

#[tokio::test]
async fn a_relative_path_to_a_real_backup_is_refused_by_the_check() {
    let (_w, dest, _) = sound_backup().await;
    let here = std::env::current_dir().expect("the working directory");
    let depth = here.components().count() - 1;
    let relative =
        PathBuf::from("../".repeat(depth)).join(dest.strip_prefix("/").expect("absolute"));
    assert_eq!(
        std::fs::read(relative.join("manifest.json")).expect("the path reaches the backup"),
        std::fs::read(dest.join("manifest.json")).expect("reads")
    );

    let refusal = verify_backup(&relative).expect_err("refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert!(
        refusal.message.contains("not absolute"),
        "{}",
        refusal.message
    );
}
