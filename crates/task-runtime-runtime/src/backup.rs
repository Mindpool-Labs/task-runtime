//! The backup of a state directory: its manifest, the copy, and the check of a copy.
//!
//! A backup is a directory. `store.db` holds a consistent copy of the database, `inputs/` holds
//! the input file of every stored task, `outputs/` holds the output file of every task that
//! recorded one, and `manifest.json` lists them all with their digests. Workspaces and lease
//! files are not copied.

use crate::error::{error, from_reason, from_store};
use crate::ids;
use crate::runtime::{Principal, Runtime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::profile_digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::context_ref::ContextKind;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::workflow::{workflow_digest, ChangeReviewInputV1};
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::TaskState;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{database_identity, latest_schema, EntryHash};

/// The domain that separates the digest of a manifest from every other digest.
const MANIFEST_DOMAIN: &str = "task-runtime.backup-manifest";

/// One file of a backup: its path inside the backup, its digest, and its size.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    /// The path below the backup directory. It uses `/` and holds no `..`.
    pub path: String,
    /// The digest of the exact bytes of the file.
    pub sha256: Digest,
    /// The size of the file in bytes.
    pub bytes: u64,
}

/// A workflow contract that the runtime was configured with.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRef {
    /// The workflow identifier.
    pub workflow_id: String,
    /// The workflow version.
    pub workflow_version: u64,
    /// The digest that a task pins for this contract.
    pub workflow_digest: Digest,
}

/// An action adapter that the runtime was configured with.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterRef {
    /// The adapter identifier.
    pub id: String,
    /// The adapter version.
    pub version: String,
}

/// An execution profile that a configured workflow runs under.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile version.
    pub profile_version: String,
    /// The content digest of the profile.
    pub profile_digest: Digest,
}

/// The publisher trust source that the profile source gave at the time of the backup.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSourceRef {
    /// The trust-source identity.
    pub id: String,
    /// The trust-source version.
    pub version: u64,
    /// The digest of the exact bytes that the source loaded.
    pub digest: Digest,
}

/// The last row of the evidence chain of the copied database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceHeadRef {
    /// The position of the row.
    pub seq: u64,
    /// The hash of the row.
    pub hash: Digest,
}

/// The manifest of a backup. It is canonical JSON, and `manifest_digest` covers every other
/// member under the domain `task-runtime.backup-manifest`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    /// The version of this manifest form.
    pub schema_version: SchemaVersion,
    /// The epoch of the copied database.
    pub database_epoch: Id,
    /// The schema number of the copied database.
    pub store_schema: u32,
    /// The trusted time of the backup.
    pub taken_at: Instant,
    /// The version of the runtime that took the backup.
    pub software_version: String,
    /// The copied database.
    pub database: BackupFile,
    /// The copied task files, sorted by path.
    pub files: Vec<BackupFile>,
    /// The configured workflows, sorted.
    pub workflows: Vec<WorkflowRef>,
    /// The action adapters, sorted.
    pub adapters: Vec<AdapterRef>,
    /// The profiles of the configured workflows, sorted.
    pub profiles: Vec<ProfileRef>,
    /// The trust source, or `None` when no profile is configured.
    pub trust_source: Option<TrustSourceRef>,
    /// The head of the evidence chain, or `None` for an empty chain.
    pub evidence_head: Option<EvidenceHeadRef>,
    /// The digest of every other member.
    pub manifest_digest: Digest,
}

impl BackupManifest {
    /// Computes the digest of every member but `manifest_digest`: the SHA-256 of the canonical
    /// bytes of the manifest without that member and with the domain member added, as the other
    /// record digests are formed.
    pub fn digest(&self) -> Result<Digest, RuntimeError> {
        let mut value = serde_json::to_value(self).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "the manifest does not serialize",
            )
        })?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the manifest is not an object"))?;
        object.remove("manifest_digest");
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

const MANIFEST_FILE: &str = "manifest.json";
const DATABASE_FILE: &str = "store.db";

/// Every task state. The match below stops compiling when a state is added, so a backup never
/// skips tasks of a state that this list lacks.
const EVERY_STATE: [TaskState; 9] = [
    TaskState::Created,
    TaskState::Ready,
    TaskState::Running,
    TaskState::PausedApproval,
    TaskState::PausedDependency,
    TaskState::ReconcileNeeded,
    TaskState::Succeeded,
    TaskState::Failed,
    TaskState::Cancelled,
];

#[allow(dead_code)]
fn every_state_is_listed(state: TaskState) {
    match state {
        TaskState::Created
        | TaskState::Ready
        | TaskState::Running
        | TaskState::PausedApproval
        | TaskState::PausedDependency
        | TaskState::ReconcileNeeded
        | TaskState::Succeeded
        | TaskState::Failed
        | TaskState::Cancelled => {}
    }
}

pub(crate) fn unavailable(message: impl Into<String>) -> RuntimeError {
    error(ReasonCode::DependencyUnavailable, message)
}

pub(crate) fn ambiguous(message: impl Into<String>) -> RuntimeError {
    error(ReasonCode::InputAmbiguous, message)
}

/// Refuses a path that is not absolute. The directory arguments of this module and of the restore
/// are absolute, so no name is read against a working directory, and none can be read as a URI.
pub(crate) fn require_absolute(path: &Path) -> Result<(), RuntimeError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(ambiguous("the path is not absolute"))
    }
}

fn io_failure(what: &str) -> impl Fn(std::io::Error) -> RuntimeError + '_ {
    move |_| unavailable(what.to_owned())
}

/// Makes a directory with mode 0700. The parent must exist and the directory must not.
pub(crate) fn private_dir(path: &Path) -> Result<(), RuntimeError> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(io_failure("a directory cannot be created"))
}

/// Makes a file with mode 0600 that must not exist, writes the bytes, and syncs it.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io_failure("a file cannot be created"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io_failure("a file cannot be written"))
}

/// Syncs a directory, so the names in it survive a crash.
pub(crate) fn sync_dir(path: &Path) -> Result<(), RuntimeError> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(io_failure("a directory cannot be synced"))
}

/// Returns the digest and the size of a file, read in blocks.
pub(crate) fn hash_file(path: &Path) -> Result<(Digest, u64), RuntimeError> {
    let mut file = File::open(path).map_err(|_| ambiguous("a listed file cannot be read"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| ambiguous("a listed file cannot be read"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    let digest = Digest::parse(&format!("sha-256:{}", hex::encode(hasher.finalize())))
        .map_err(from_reason)?;
    Ok((digest, total))
}

/// What a database copy says about itself.
pub(crate) struct CopyIdentity {
    pub(crate) store_schema: u32,
    pub(crate) epoch: Id,
    pub(crate) head: Option<(u64, EntryHash)>,
}

/// Reads the schema, the epoch, and the evidence head of a database file, read-only. No copy is
/// made, nothing is written, and no migration runs.
pub(crate) fn identity_of(database: &Path) -> Result<CopyIdentity, RuntimeError> {
    let identity = database_identity(database).map_err(from_store)?;
    if identity.schema > latest_schema() {
        return Err(from_reason(ReasonCode::SchemaUnsupported));
    }
    Ok(CopyIdentity {
        store_schema: identity.schema,
        epoch: identity.database_epoch,
        head: identity.evidence_head,
    })
}

fn head_ref(head: &Option<(u64, EntryHash)>) -> Option<EvidenceHeadRef> {
    head.as_ref().map(|(seq, hash)| EvidenceHeadRef {
        seq: *seq,
        hash: hash.as_digest().clone(),
    })
}

/// Returns whether `path` is `inputs/<task id>.json` or `outputs/<task id>.json`.
fn is_task_file(path: &str) -> bool {
    let Some((folder, name)) = path.split_once('/') else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    (folder == "inputs" || folder == "outputs")
        && Id::parse(stem).is_ok_and(|id| id.prefix() == "task")
}

/// Lists the task files that a backup directory holds, and refuses anything else in it.
fn list_tree(dir: &Path) -> Result<BTreeSet<String>, RuntimeError> {
    let unexpected =
        || ambiguous("the backup directory holds a file that the manifest cannot list");
    let mut found = BTreeSet::new();
    let entries = std::fs::read_dir(dir).map_err(|_| ambiguous("the backup cannot be read"))?;
    for entry in entries {
        let entry = entry.map_err(|_| unexpected())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = std::fs::symlink_metadata(entry.path())
            .map_err(|_| unexpected())?
            .file_type();
        match name.as_str() {
            MANIFEST_FILE | DATABASE_FILE if kind.is_file() => {}
            "inputs" | "outputs" if kind.is_dir() => {
                let inner = std::fs::read_dir(entry.path()).map_err(|_| unexpected())?;
                for file in inner {
                    let file = file.map_err(|_| unexpected())?;
                    let file_kind = std::fs::symlink_metadata(file.path())
                        .map_err(|_| unexpected())?
                        .file_type();
                    if !file_kind.is_file() {
                        return Err(unexpected());
                    }
                    found.insert(format!("{name}/{}", file.file_name().to_string_lossy()));
                }
            }
            _ => return Err(unexpected()),
        }
    }
    Ok(found)
}

/// Checks a backup directory and returns its manifest. The check is offline and changes nothing.
///
/// The manifest must read strictly and carry the digest of its other members. The database and
/// every listed file must match their digest and size, and the directory must hold no other file.
/// A schema number above the one this build writes is `SCHEMA_UNSUPPORTED`. The epoch and the
/// evidence head of the copied database must be the ones that the manifest records. Any other
/// mismatch is `INPUT_AMBIGUOUS`.
pub fn verify_backup(dir: &Path) -> Result<BackupManifest, RuntimeError> {
    require_absolute(dir)?;
    let bytes = std::fs::read(dir.join(MANIFEST_FILE))
        .map_err(|_| ambiguous("the manifest cannot be read"))?;
    let manifest: BackupManifest = strict_json::from_slice(&bytes, StrictMode::NoFloats)
        .map_err(|_| ambiguous("the manifest does not read"))?;
    check_manifest(dir, &manifest)?;
    Ok(manifest)
}

/// Runs the checks of [`verify_backup`] on a manifest that has been read.
pub(crate) fn check_manifest(dir: &Path, manifest: &BackupManifest) -> Result<(), RuntimeError> {
    if manifest.schema_version.major != 1 {
        return Err(from_reason(ReasonCode::SchemaUnsupported));
    }
    if manifest.digest()? != manifest.manifest_digest {
        return Err(ambiguous("the manifest digest does not match"));
    }
    if manifest.store_schema > latest_schema() {
        return Err(from_reason(ReasonCode::SchemaUnsupported));
    }
    if manifest.database.path != DATABASE_FILE {
        return Err(ambiguous(
            "the manifest lists a path that a backup never holds: the database path",
        ));
    }
    if let Some(file) = manifest.files.iter().find(|file| !is_task_file(&file.path)) {
        return Err(ambiguous(format!(
            "the manifest lists a path that a backup never holds: {}",
            file.path
        )));
    }
    if !manifest
        .files
        .windows(2)
        .all(|pair| pair[0].path < pair[1].path)
    {
        return Err(ambiguous("the manifest lists its files out of order"));
    }
    for file in std::iter::once(&manifest.database).chain(&manifest.files) {
        match std::fs::symlink_metadata(dir.join(&file.path)) {
            Ok(found) if found.is_file() => {}
            _ => {
                return Err(ambiguous(format!(
                    "the listed file {} is missing",
                    file.path
                )))
            }
        }
    }
    let listed: BTreeSet<String> = manifest
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect();
    if let Some(extra) = list_tree(dir)?
        .into_iter()
        .find(|path| path.contains('/') && !listed.contains(path))
    {
        return Err(ambiguous(format!(
            "the backup holds a file that the manifest does not list: {extra}"
        )));
    }
    for file in std::iter::once(&manifest.database).chain(&manifest.files) {
        let (digest, size) = hash_file(&dir.join(&file.path))?;
        if size != file.bytes {
            return Err(ambiguous(format!(
                "the size of {} differs from the manifest",
                file.path
            )));
        }
        if digest != file.sha256 {
            return Err(ambiguous(format!(
                "the digest of {} differs from the manifest",
                file.path
            )));
        }
    }
    let identity = identity_of(&dir.join(DATABASE_FILE))?;
    if identity.store_schema != manifest.store_schema
        || identity.epoch != manifest.database_epoch
        || head_ref(&identity.head) != manifest.evidence_head
    {
        return Err(ambiguous(
            "the epoch, schema, or evidence head of the copied database differs from the manifest",
        ));
    }
    Ok(())
}

/// What the adapters said at the time of a backup.
struct AdapterReads {
    workflows: Vec<WorkflowRef>,
    adapters: Vec<AdapterRef>,
    profiles: Vec<ProfileRef>,
    trust_source: Option<TrustSourceRef>,
}

impl Runtime {
    /// Writes a backup of the state of this runtime to `dest`, and returns its manifest.
    ///
    /// The caller must be a runtime administrator. `dest` must not exist. The work happens in a
    /// sibling directory with mode 0700, which is renamed to `dest` as the last step. A failure
    /// removes it. The adapters give the profiles and the trust source first. The database copy and
    /// the task files then go in while the file lock is held, so no task file is created or
    /// replaced meanwhile. A task file that its record names, and that is missing or fails its
    /// recorded digest, is `DEPENDENCY_UNAVAILABLE` and names the task. The backup changes no
    /// stored row.
    pub async fn backup(
        &self,
        principal: &Principal,
        dest: &Path,
    ) -> Result<BackupManifest, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::RuntimeAdministrator).await?;
        require_absolute(dest)?;
        let name = dest
            .file_name()
            .ok_or_else(|| ambiguous("the backup destination has no name"))?
            .to_string_lossy()
            .into_owned();
        let parent = dest
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        // The destination is reserved first, so no other call can take the name. The backup is
        // built in a sibling directory and renamed onto the reserved one as the last step. A
        // failure removes both.
        DirBuilder::new()
            .mode(0o700)
            .create(dest)
            .map_err(|failure| {
                if failure.kind() == std::io::ErrorKind::AlreadyExists {
                    ambiguous("the backup destination exists")
                } else {
                    unavailable("the backup destination cannot be created")
                }
            })?;
        let partial = parent.join(format!("{name}.partial-{}", ids::nonce()));
        let built = self.build_and_place(&parent, &partial, dest).await;
        if built.is_err() {
            let _ = std::fs::remove_dir_all(&partial);
            let _ = std::fs::remove_dir_all(dest);
        }
        built
    }

    async fn build_and_place(
        &self,
        parent: &Path,
        partial: &Path,
        dest: &Path,
    ) -> Result<BackupManifest, RuntimeError> {
        let now = self.time()?.instant;
        let reads = self.read_adapters().await?;
        let manifest = self.write_backup(partial, now, reads)?;
        std::fs::rename(partial, dest).map_err(io_failure("the backup cannot be moved"))?;
        sync_dir(parent)?;
        Ok(manifest)
    }

    async fn read_adapters(&self) -> Result<AdapterReads, RuntimeError> {
        let mut workflows = Vec::new();
        for contract in &self.inner.config.workflows {
            workflows.push(WorkflowRef {
                workflow_id: contract.workflow_id.clone(),
                workflow_version: contract.workflow_version,
                workflow_digest: workflow_digest(contract).map_err(from_reason)?,
            });
        }
        workflows.sort_by(|a, b| {
            (&a.workflow_id, a.workflow_version).cmp(&(&b.workflow_id, b.workflow_version))
        });
        let mut adapters: Vec<AdapterRef> = self
            .inner
            .adapters
            .actions
            .values()
            .map(|adapter| AdapterRef {
                id: adapter.id().to_owned(),
                version: adapter.version().to_owned(),
            })
            .collect();
        adapters.sort_by(|a, b| (&a.id, &a.version).cmp(&(&b.id, &b.version)));
        let mut profiles = BTreeMap::new();
        for (profile_id, version) in self.inner.config.workflow_profiles.values() {
            let bytes = self
                .inner
                .adapters
                .profile_source
                .load(profile_id, version)
                .await
                .map_err(from_reason)?;
            // The reference names the profile by identity, version, and digest. The validity
            // window is not checked: a profile that has expired is still the one the runtime used.
            let profile: ExecutionAssuranceProfile =
                strict_json::from_slice(&bytes, StrictMode::NoFloats).map_err(from_reason)?;
            if profile_digest(&profile).map_err(from_reason)? != profile.profile_digest {
                return Err(from_reason(ReasonCode::ProfileUntrusted));
            }
            profiles.insert(
                (
                    profile.profile_id.to_string(),
                    profile.profile_version.clone(),
                ),
                ProfileRef {
                    profile_id: profile.profile_id,
                    profile_version: profile.profile_version,
                    profile_digest: profile.profile_digest,
                },
            );
        }
        let trust_source = if profiles.is_empty() {
            None
        } else {
            let source = self
                .inner
                .adapters
                .profile_source
                .trust_source()
                .await
                .map_err(from_reason)?;
            Some(TrustSourceRef {
                id: source.id,
                version: source.version,
                digest: source.digest,
            })
        };
        Ok(AdapterReads {
            workflows,
            adapters,
            profiles: profiles.into_values().collect(),
            trust_source,
        })
    }

    /// Builds the backup in `partial`. No await runs here, so the file lock is held only across
    /// synchronous work.
    fn write_backup(
        &self,
        partial: &Path,
        taken_at: Instant,
        reads: AdapterReads,
    ) -> Result<BackupManifest, RuntimeError> {
        private_dir(partial)?;
        private_dir(&partial.join("inputs"))?;
        private_dir(&partial.join("outputs"))?;
        let database = partial.join(DATABASE_FILE);
        let mut files = Vec::new();
        {
            let _claim = self.claim_files();
            self.inner
                .store
                .backup_into(&database)
                .map_err(from_store)?;
            let tasks = self.read(|tx| tx.list_tasks_in_states(&EVERY_STATE))?;
            for task in &tasks {
                self.copy_task_files(task, partial, &mut files)?;
            }
        }
        files.sort_by(|a: &BackupFile, b: &BackupFile| a.path.cmp(&b.path));
        let identity = identity_of(&database)?;
        let (digest, bytes) = hash_file(&database)?;
        let manifest = BackupManifest {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            database_epoch: identity.epoch,
            store_schema: identity.store_schema,
            taken_at,
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            database: BackupFile {
                path: DATABASE_FILE.to_owned(),
                sha256: digest,
                bytes,
            },
            files,
            workflows: reads.workflows,
            adapters: reads.adapters,
            profiles: reads.profiles,
            trust_source: reads.trust_source,
            evidence_head: head_ref(&identity.head),
            manifest_digest: Digest::sha256(b""),
        }
        .sealed()?;
        write_private(&partial.join(MANIFEST_FILE), &manifest.to_bytes()?)?;
        sync_dir(&partial.join("inputs"))?;
        sync_dir(&partial.join("outputs"))?;
        sync_dir(partial)?;
        check_manifest(partial, &manifest)?;
        Ok(manifest)
    }

    /// Copies the input file of a task, and its output file when the task recorded one. Each file
    /// must be there and must match the digest that the record holds.
    fn copy_task_files(
        &self,
        task: &TaskRun,
        partial: &Path,
        files: &mut Vec<BackupFile>,
    ) -> Result<(), RuntimeError> {
        let id = task.task_id.as_str();
        let state_dir = &self.inner.config.state_dir;
        let input = std::fs::read(state_dir.join("inputs").join(format!("{id}.json")))
            .map_err(|_| unavailable(format!("the input file of task {id} is missing")))?;
        let parsed = if task.workflow_id == task_runtime_core::motion::EDGE_OBSERVE_WORKFLOW {
            serde_json::json!(strict_json::from_slice::<
                task_runtime_core::motion::EdgeObserveInputV1,
            >(&input, StrictMode::NoFloats)
            .map_err(from_reason)?)
        } else if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW {
            serde_json::json!(strict_json::from_slice::<
                task_runtime_core::motion::EdgeMotionEnvelopeInputV1,
            >(&input, StrictMode::NoFloats)
            .map_err(from_reason)?)
        } else if task.workflow_id == task_runtime_core::mcp::WORKFLOW {
            // Check the stored input against its original digest. Only admission needs a live catalog.
            serde_json::json!(strict_json::from_slice::<crate::mcp::Input>(
                &input,
                StrictMode::NoFloats
            )
            .map_err(from_reason)?)
        } else {
            serde_json::json!(strict_json::from_slice::<ChangeReviewInputV1>(
                &input,
                StrictMode::NoFloats
            )
            .map_err(|_| unavailable(format!("the input file of task {id} does not read")))?)
        };
        if crate::tasks::input_digest(&parsed).map_err(from_reason)? != task.input_digest {
            return Err(unavailable(format!(
                "the input file of task {id} does not match its record"
            )));
        }
        self.put(partial, &format!("inputs/{id}.json"), &input, files)?;
        let outputs: Vec<_> = self
            .read(|tx| tx.list_context_refs(&task.task_id))?
            .into_iter()
            .filter(|reference| reference.kind == ContextKind::Output)
            .collect();
        if outputs.is_empty() {
            return Ok(());
        }
        let output = std::fs::read(state_dir.join("outputs").join(format!("{id}.json")))
            .map_err(|_| unavailable(format!("the output file of task {id} is missing")))?;
        let digest = Digest::sha256(&output);
        if outputs
            .iter()
            .any(|reference| reference.content_digest != digest)
        {
            return Err(unavailable(format!(
                "the output file of task {id} does not match its record"
            )));
        }
        self.put(partial, &format!("outputs/{id}.json"), &output, files)
    }

    fn put(
        &self,
        partial: &Path,
        path: &str,
        bytes: &[u8],
        files: &mut Vec<BackupFile>,
    ) -> Result<(), RuntimeError> {
        write_private(&partial.join(path), bytes)?;
        files.push(BackupFile {
            path: path.to_owned(),
            sha256: Digest::sha256(bytes),
            bytes: bytes.len() as u64,
        });
        Ok(())
    }
}
