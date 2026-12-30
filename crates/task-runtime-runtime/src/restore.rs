//! Restore of a state directory from a backup, the start of a restored runtime, and the schema
//! check of a state directory.
//!
//! A restore has two steps. [`restore_state`] runs offline, with no runtime on the directory: it
//! checks the backup, writes a pending marker, sets the old state aside, and copies the backup in.
//! [`Runtime::begin_restore`] runs at the next start: it quarantines every task that had not
//! ended, expires the approvals that were still usable, recovers, and last renames the marker.
//! While the marker exists, every call of the runtime that writes or starts work is refused.

use crate::actions::attempt_object;
use crate::backup::{private_dir, require_absolute, sync_dir, write_private, BackupManifest};
use crate::error::{error, from_reason, from_store};
use crate::ids::{self, mint};
use crate::recovery::{is_open, RecoveryReport};
use crate::runtime::{chain, principal_actor, task_object, Principal, Runtime};
use crate::statelock::StateDirLock;
use sha2::{Digest as _, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_core::state::{task_transition, TaskEvent, TaskState};
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{
    database_identity, evidence_verify, latest_schema, stored_schema, KeyPart, ObjectKind,
    ObjectRef, QuarantineRow, StoreError, Tx,
};

/// The name of the file that marks a restore that `begin_restore` has not finished.
pub(crate) const MARKER_FILE: &str = "restore-pending.json";

/// What a restore sets aside before it copies the backup in.
const REPLACED: [&str; 7] = [
    "store.db",
    "store.db-wal",
    "store.db-shm",
    "inputs",
    "outputs",
    "leases",
    "workspaces",
];

/// The task states that a restore quarantines: every state but the ended ones.
const NOT_ENDED: [TaskState; 6] = [
    TaskState::Created,
    TaskState::Ready,
    TaskState::Running,
    TaskState::PausedApproval,
    TaskState::PausedDependency,
    TaskState::ReconcileNeeded,
];

fn ambiguous(message: &str) -> RuntimeError {
    error(ReasonCode::InputAmbiguous, message)
}

fn unavailable(message: &str) -> RuntimeError {
    error(ReasonCode::DependencyUnavailable, message)
}

/// Reads a marker or manifest file and checks its digest.
fn read_manifest(path: &Path) -> Result<Option<BackupManifest>, RuntimeError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unavailable("the restore marker cannot be read")),
    };
    let manifest: BackupManifest = strict_json::from_slice(&bytes, StrictMode::NoFloats)
        .map_err(|_| ambiguous("the restore marker does not read"))?;
    if manifest.digest()? != manifest.manifest_digest {
        return Err(ambiguous("the restore marker digest does not match"));
    }
    Ok(Some(manifest))
}

/// Copies a file through a temporary name beside the target, checks its digest and size, and
/// renames it into place. The target has mode 0600 and is synced.
fn copy_verified(
    source: &Path,
    target: &Path,
    digest: &Digest,
    bytes: u64,
) -> Result<(), RuntimeError> {
    let name = target
        .file_name()
        .ok_or_else(|| ambiguous("a target has no name"))?
        .to_string_lossy()
        .into_owned();
    let temporary = target.with_file_name(format!("{name}.restoring-{}", ids::nonce()));
    let copied = (|| -> Result<(), RuntimeError> {
        let mut input =
            std::fs::File::open(source).map_err(|_| unavailable("a backup file cannot be read"))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| unavailable("a file cannot be created"))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = input
                .read(&mut buffer)
                .map_err(|_| unavailable("a backup file cannot be read"))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            total += read as u64;
            output
                .write_all(&buffer[..read])
                .map_err(|_| unavailable("a file cannot be written"))?;
        }
        output
            .sync_all()
            .map_err(|_| unavailable("a file cannot be synced"))?;
        let seen = Digest::parse(&format!("sha-256:{}", hex::encode(hasher.finalize())))
            .map_err(from_reason)?;
        if seen != *digest || total != bytes {
            return Err(ambiguous("a backup file changed while it was restored"));
        }
        std::fs::rename(&temporary, target).map_err(|_| unavailable("a file cannot be moved"))
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    copied
}

/// Restores a backup into a state directory, offline. The call needs no principal: the operator
/// runs it with file access, and the lock of the directory keeps a runtime out.
///
/// Both paths must be absolute. The steps are these. The lock of the state directory is taken, and
/// a held lock refuses the call. The backup is checked with [`crate::backup::verify_backup`]. The
/// marker `restore-pending.json`, a copy of the manifest, is written. What exists of `store.db`,
/// its `-wal` and `-shm` files, `inputs`, `outputs`, `leases`, and `workspaces` moves into
/// `replaced-<nonce>`, and nothing is deleted. The task files are copied in, and `store.db` goes
/// last, each file through a temporary name, with mode 0600, and synced.
///
/// A stop at any point leaves the marker, and a second call with the same backup finishes the
/// work. A call with another backup is refused while the marker names a different manifest.
pub fn restore_state(backup: &Path, state_dir: &Path) -> Result<BackupManifest, RuntimeError> {
    require_absolute(backup)?;
    require_absolute(state_dir)?;
    let lock = StateDirLock::acquire(state_dir)?;
    let root = lock.state_dir().to_path_buf();
    let manifest = crate::backup::verify_backup(backup)?;
    let marker = root.join(MARKER_FILE);
    match read_manifest(&marker)? {
        Some(pending) if pending.manifest_digest != manifest.manifest_digest => {
            return Err(ambiguous("another restore is pending in this directory"));
        }
        Some(_) => {}
        None => {
            let temporary = root.join(format!("{MARKER_FILE}.tmp-{}", ids::nonce()));
            let bytes = std::fs::read(backup.join("manifest.json"))
                .map_err(|_| unavailable("the manifest cannot be read"))?;
            write_private(&temporary, &bytes)?;
            std::fs::rename(&temporary, &marker)
                .map_err(|_| unavailable("the marker cannot be moved"))?;
            sync_dir(&root)?;
        }
    }
    let aside = root.join(format!("replaced-{}", ids::nonce()));
    let mut made = false;
    for name in REPLACED {
        let from = root.join(name);
        if std::fs::symlink_metadata(&from).is_err() {
            continue;
        }
        if !made {
            private_dir(&aside)?;
            made = true;
        }
        std::fs::rename(&from, aside.join(name))
            .map_err(|_| unavailable("the old state cannot be set aside"))?;
    }
    if made {
        sync_dir(&aside)?;
    }
    private_dir(&root.join("inputs"))?;
    private_dir(&root.join("outputs"))?;
    for file in &manifest.files {
        copy_verified(
            &backup.join(&file.path),
            &root.join(&file.path),
            &file.sha256,
            file.bytes,
        )?;
    }
    sync_dir(&root.join("inputs"))?;
    sync_dir(&root.join("outputs"))?;
    copy_verified(
        &backup.join(&manifest.database.path),
        &root.join(&manifest.database.path),
        &manifest.database.sha256,
        manifest.database.bytes,
    )?;
    sync_dir(&root)?;
    Ok(manifest)
}

/// What a restore found when the runtime began it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// The identifier of the restore epoch that this call began.
    pub restore_epoch: Id,
    /// The tasks that this call quarantined, because they had not ended in the backup.
    pub quarantined: Vec<Id>,
    /// The approvals that were usable in the backup and are expired now.
    pub expired_approvals: Vec<Id>,
    /// What the recovery that follows did.
    pub recovery: RecoveryReport,
}

/// The state of a state directory against the schema that this build writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaStatus {
    /// The directory holds no database.
    Empty,
    /// The database has the schema that this build writes.
    Current,
    /// The database has an older schema, and a migration is due.
    Older {
        /// The schema number of the database.
        stored: u32,
        /// The schema number that this build writes.
        latest: u32,
    },
}

/// Reads the schema number of the database in a state directory, and changes nothing.
///
/// The directory must be absolute. A newer schema than this build writes is `SCHEMA_UNSUPPORTED`.
pub fn check_schema(state_dir: &Path) -> Result<SchemaStatus, RuntimeError> {
    require_absolute(state_dir)?;
    let latest = latest_schema();
    match stored_schema(&state_dir.join("store.db")).map_err(from_store)? {
        None => Ok(SchemaStatus::Empty),
        Some(stored) if stored == latest => Ok(SchemaStatus::Current),
        Some(stored) if stored < latest => Ok(SchemaStatus::Older { stored, latest }),
        Some(_) => Err(from_reason(ReasonCode::SchemaUnsupported)),
    }
}

impl Runtime {
    /// Refuses the call while a restore marker sits in the state directory. Every public call that
    /// writes or starts work runs this check first, and it changes nothing.
    pub(crate) fn refuse_while_restoring(&self) -> Result<(), RuntimeError> {
        if std::fs::symlink_metadata(self.inner.config.state_dir.join(MARKER_FILE)).is_ok() {
            return Err(from_reason(ReasonCode::QuarantinedRestore));
        }
        Ok(())
    }

    /// Checks that the open database is the one that the marker names: the epoch is the same, the
    /// chain verifies and holds the head of the manifest at its position, and what follows that
    /// head is one of these. Nothing follows it, so the database is a fresh copy. Or a
    /// `restore.begun` entry follows it first and no `restore.finished` entry comes after, so the
    /// database holds an earlier `begin_restore` that stopped. Or the first `restore.finished` entry
    /// is the last entry of the chain, so a `begin_restore` finished and nothing ran after it. Anything else is
    /// refused: the database served after a restore, or holds other changes.
    ///
    /// It returns the restore epoch of the finished restore in the third case, and `None` in the
    /// other two.
    fn check_marker_database(&self, manifest: &BackupManifest) -> Result<Option<Id>, RuntimeError> {
        let same_epoch = self.read(|tx| tx.neuron_epoch())? == manifest.database_epoch.as_str();
        let rows = self.inner.store.evidence_walk(0).map_err(from_store)?;
        evidence_verify(&rows).map_err(|_| ambiguous("the evidence chain does not verify"))?;
        let after = match &manifest.evidence_head {
            Some(head) => {
                let at = rows
                    .iter()
                    .position(|row| row.seq == head.seq && row.hash.as_digest() == &head.hash)
                    .ok_or_else(|| {
                        ambiguous("the database does not hold the head of the restore marker")
                    })?;
                &rows[at + 1..]
            }
            None => &rows[..],
        };
        let is = |row: &task_runtime_store::EvidenceRow, kind: &str| {
            row.entry.object.kind == ObjectKind::RestoreEpochs && row.entry.kind == kind
        };
        let Some(first) = after.first() else {
            if !same_epoch {
                return Err(ambiguous("restore epoch mismatch"));
            }
            return Ok(None);
        };
        if !is(first, "restore.begun") {
            return Err(ambiguous(
                "the database holds changes made after the head of the restore marker",
            ));
        }
        let finished = after.iter().position(|row| is(row, "restore.finished"));
        if finished.is_some_and(|pos| pos + 1 != after.len()) {
            return Err(ambiguous(
                "the database holds a restore that finished after the head of the restore marker",
            ));
        }
        if !same_epoch
            && self.read(|tx| tx.restore_source())?.as_deref()
                != Some(manifest.database_epoch.as_str())
        {
            return Err(ambiguous(
                "the database does not have the epoch of the restore marker",
            ));
        }
        let Some(finished) = finished else {
            return Ok(None);
        };
        let Some(KeyPart::Text(epoch)) = after[finished].entry.object.key.first() else {
            return Err(ambiguous("the restore entry names no epoch"));
        };
        Id::parse(epoch).map(Some).map_err(from_reason)
    }

    /// Checks that the open store holds the file `store.db` of the state directory: the file has
    /// the epoch and the evidence head of the open store. A runtime over a file that a restore
    /// set aside is refused.
    fn check_open_database(&self) -> Result<(), RuntimeError> {
        let file =
            database_identity(&self.inner.config.state_dir.join("store.db")).map_err(from_store)?;
        let head = self.inner.store.evidence_head().map_err(from_store)?;
        if file.database_epoch.as_str() != self.read(|tx| tx.neuron_epoch())?
            || file.evidence_head != head
        {
            return Err(ambiguous(
                "the open database is not the file store.db of the state directory",
            ));
        }
        Ok(())
    }

    /// Begins the restore that `restore_state` prepared. The caller must be a runtime
    /// administrator.
    ///
    /// The restore marker must exist, and the database must be the one that it names. One
    /// transaction then records a new restore epoch, quarantines every task that had not ended
    /// with `QUARANTINED_RESTORE` at its run epoch, and expires every approval that was still
    /// usable. The recovery runs next. Then one chain entry `restore.finished` for the restore
    /// epoch is written in its own transaction, and last the marker is renamed to
    /// `restored-<epoch>.json`, a record for the operator only. The runtime serves again.
    ///
    /// A call that repeats after a stop before the finish entry begins another restore epoch, and
    /// the store supersedes the earlier restore quarantines. A call that repeats after a stop
    /// between the finish entry and the rename, with no work after the finish entry, changes
    /// nothing in the database: it renames the marker and returns that restore epoch with empty
    /// lists and an empty recovery report.
    pub async fn begin_restore(
        &self,
        principal: &Principal,
    ) -> Result<RestoreReport, RuntimeError> {
        self.map_peer(principal, Role::RuntimeAdministrator).await?;
        let marker = self.inner.config.state_dir.join(MARKER_FILE);
        let manifest = read_manifest(&marker)?.ok_or_else(|| ambiguous("no restore is pending"))?;
        self.check_open_database()?;
        if let Some(restore_epoch) = self.check_marker_database(&manifest)? {
            self.check_open_database()?;
            self.finish_marker(&marker, &restore_epoch)?;
            return Ok(RestoreReport {
                restore_epoch,
                quarantined: Vec::new(),
                expired_approvals: Vec::new(),
                recovery: RecoveryReport::default(),
            });
        }
        let now = self.time()?.instant;

        let restore_epoch = mint("rst").map_err(from_reason)?;
        let actor = principal_actor(principal);
        let lock = self.ledger_lock().await;
        let snapshot = if let Some(cfg) = self.strict() {
            let s = cfg.checkpoint_sink.restore_snapshot().await?;
            self.verify_snapshot(&s)?;
            Some((s, mint("db").map_err(from_reason)?))
        } else {
            None
        };
        let (quarantined, expired_approvals) = self.immediate(|tx| {
            self.reset_restored_feed(tx, now)?;
            tx.begin_restore_epoch(&restore_epoch, now)?;
            chain(
                tx,
                "restore.begun",
                ObjectRef::new(
                    ObjectKind::RestoreEpochs,
                    vec![KeyPart::Text(restore_epoch.as_str().to_owned())],
                )?,
                &actor,
                None,
                now,
                None,
            )?;
            let mut quarantined = Vec::new();
            for task in tx.list_tasks_in_states(&NOT_ENDED)? {
                let superseded: Vec<QuarantineRow> = tx
                    .open_quarantines(&task.task_id)?
                    .into_iter()
                    .filter(|row| row.reason == ReasonCode::QuarantinedRestore)
                    .collect();
                let quarantine_id = mint("quar").map_err(StoreError::Reason)?;
                tx.quarantine(&QuarantineRow {
                    quarantine_id: quarantine_id.clone(),
                    org_id: task.org_id.clone(),
                    task_id: task.task_id.clone(),
                    reason: ReasonCode::QuarantinedRestore,
                    restore_epoch: Some(restore_epoch.clone()),
                    run_epoch: task.run_epoch,
                    created_at: now,
                    cleared_at: None,
                    cleared_by: None,
                })?;
                for old in superseded {
                    chain(
                        tx,
                        "quarantine.cleared",
                        quarantine_object(&old.quarantine_id)?,
                        &actor,
                        None,
                        now,
                        None,
                    )?;
                }
                chain(
                    tx,
                    "quarantine.created",
                    quarantine_object(&quarantine_id)?,
                    &actor,
                    Some(&ReasonCode::QuarantinedRestore.to_string()),
                    now,
                    None,
                )?;
                restore_open_attempt(self, tx, &task, &actor, now)?;
                quarantined.push(task.task_id.clone());
            }
            let mut expired = Vec::new();
            for approval in tx.list_approvals_in_state(ApprovalState::Approved)? {
                let (stored, version) = tx
                    .get_approval_versioned(&approval.approval_id)?
                    .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
                let mut next = stored;
                next.state = ApprovalState::Expired;
                tx.update_approval(&next, version)?;
                chain(
                    tx,
                    "approval.expired",
                    ObjectRef::new(
                        ObjectKind::Approvals,
                        vec![KeyPart::Text(approval.approval_id.as_str().to_owned())],
                    )?,
                    &actor,
                    None,
                    now,
                    None,
                )?;
                expired.push(approval.approval_id.clone());
            }
            if let Some((s, epoch)) = &snapshot {
                tx.rotate_neuron_epoch(
                    epoch.as_str(),
                    manifest.database_epoch.as_str(),
                    &serde_json::to_vec(s).map_err(|_| ReasonCode::AuthorityDenied)?,
                    &s.live,
                    &s.counts,
                )?;
            } else {
                tx.rotate_database_epoch(mint("db")?.as_str(), manifest.database_epoch.as_str())?;
            }
            Ok((quarantined, expired))
        })?;
        drop(lock);
        let recovery = self.recover_restored().await?;
        let finished_at = self.time()?.instant;
        self.immediate(|tx| {
            chain(
                tx,
                "restore.finished",
                ObjectRef::new(
                    ObjectKind::RestoreEpochs,
                    vec![KeyPart::Text(restore_epoch.as_str().to_owned())],
                )?,
                &actor,
                None,
                finished_at,
                None,
            )
        })?;
        // Two fresh copies of one backup have one identity, so the first check cannot tell them
        // apart. After the writes above they differ, and a mismatch leaves the marker.
        self.check_open_database()?;
        self.finish_marker(&marker, &restore_epoch)?;
        Ok(RestoreReport {
            restore_epoch,
            quarantined,
            expired_approvals,
            recovery,
        })
    }

    /// Renames the marker to `restored-<restore_epoch>.json`, a record for the operator.
    fn finish_marker(&self, marker: &Path, restore_epoch: &Id) -> Result<(), RuntimeError> {
        let finished = self
            .inner
            .config
            .state_dir
            .join(format!("restored-{restore_epoch}.json"));
        std::fs::rename(marker, finished)
            .map_err(|_| unavailable("the restore marker cannot be renamed"))?;
        sync_dir(&self.inner.config.state_dir)
    }

    /// Clears the open restore quarantine of a task. The caller must be a reconciler of the
    /// organization of the task.
    ///
    /// The call is refused with `RECONCILIATION_REQUIRED` while the task holds any attempt that is
    /// not closed. The row records
    /// `reconciler:<subject>` as its clearer. The store keeps refusing work at the old run epoch,
    /// so only a resume, which raises the epoch, reopens the task.
    pub async fn clear_restore_quarantine(
        &self,
        principal: &Principal,
        task_id: &Id,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Reconciler).await?;
        let task = self.load_task(task_id)?;
        let person = self
            .authorize(principal, Role::Reconciler, &task.org_id)
            .await?;
        let now = self.time()?.instant;
        let actor = principal_actor(principal);
        let _guard = self.handoff(task_id).lock_owned().await;
        self.reconcile_revocations().await?;
        let cleared_by = format!("reconciler:{person}");
        self.immediate(|tx| {
            let held = tx
                .list_task_attempts(task_id)?
                .into_iter()
                .any(|attempt| is_open(attempt.state));
            if held {
                return Err(StoreError::Reason(ReasonCode::ReconciliationRequired));
            }
            let open: Vec<QuarantineRow> = tx
                .open_quarantines(task_id)?
                .into_iter()
                .filter(|row| row.reason == ReasonCode::QuarantinedRestore)
                .collect();
            if open.is_empty() {
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            }
            tx.reconcile_grants(task_id)?;
            for row in open {
                let (_, version) = tx
                    .get_quarantine(&row.quarantine_id)?
                    .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
                tx.clear_quarantine(&row.quarantine_id, now, &cleared_by, version)?;
                chain(
                    tx,
                    "quarantine.cleared",
                    quarantine_object(&row.quarantine_id)?,
                    &actor,
                    None,
                    now,
                    None,
                )?;
            }
            Ok(())
        })
    }
}

fn quarantine_object(quarantine_id: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::Quarantines,
        vec![KeyPart::Text(quarantine_id.as_str().to_owned())],
    )
}

/// Moves the open attempt of a restored task to reconciliation, and the task with it. Nothing
/// proves that the target did not act on the attempt after the backup, so the attempt gets an
/// unknown receipt and no local close. An attempt that may have been sent keeps its outcome
/// unknown, and any other open attempt takes the restore step, which the store allows only under
/// the restore quarantine that the caller has just opened.
fn restore_open_attempt(
    runtime: &Runtime,
    tx: &mut Tx<'_>,
    task: &TaskRun,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    let Some(open) = tx
        .list_task_attempts(&task.task_id)?
        .into_iter()
        .find(|attempt| is_open(attempt.state))
    else {
        return Ok(());
    };
    let (attempt, version) = tx
        .get_action_versioned(&open.action_id)?
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    // A snapshot can predate a later send. Keep an unresolved attempt as
    // an actuator hold until the receiver proves rest for the whole attempt.
    if attempt.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER
        && attempt.dispatch_started_at.is_none()
    {
        for owner in tx.list_actuator_locks()? {
            if owner.task_id == task.task_id && owner.attempt_id == attempt.attempt_id {
                tx.release_actuator_lock(&owner.actuator_id, &task.task_id, &attempt.attempt_id)?;
            }
        }
    }
    if attempt.state != ActionState::ReconcileNeeded {
        write_unknown_receipt(runtime, tx, &attempt, actor, now)?;
        let mut next = attempt.clone();
        next.state = ActionState::ReconcileNeeded;
        tx.update_action(&next, version)?;
        chain(
            tx,
            "action.reconcile-needed",
            attempt_object(&next.action_id, &next.attempt_id)?,
            actor,
            None,
            now,
            None,
        )?;
    }
    let mut current = tx
        .get_task(&task.task_id)?
        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
    let ambiguous = || StoreError::Reason(ReasonCode::InputAmbiguous);
    for event in [TaskEvent::ApprovalStored, TaskEvent::OutcomeAmbiguous] {
        let applies = match event {
            TaskEvent::ApprovalStored => current.state == TaskState::PausedApproval,
            _ => matches!(
                current.state,
                TaskState::Running | TaskState::PausedDependency
            ),
        };
        if !applies {
            continue;
        }
        let mut next = current.clone();
        next.state = task_transition(current.state, &event).map_err(StoreError::Reason)?;
        next.state_version = current.state_version + 1;
        next.updated_at = now;
        tx.update_task(&next, current.state_version)?;
        current = next;
    }
    if current.state != TaskState::ReconcileNeeded {
        return Err(ambiguous());
    }
    chain(
        tx,
        "task.updated",
        task_object(&current.task_id)?,
        actor,
        Some(&ReasonCode::QuarantinedRestore.to_string()),
        now,
        None,
    )
}

/// Records the receipt of an attempt whose outcome is unknown: a stored receipt keeps what it
/// holds and its reservation disposition becomes unknown, and an attempt with no receipt gets one
/// with an unknown acknowledgement and an unknown outcome.
fn write_unknown_receipt(
    runtime: &Runtime,
    tx: &mut Tx<'_>,
    attempt: &ActionIntent,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    let ambiguous = || StoreError::Reason(ReasonCode::InputAmbiguous);
    let (receipt, kind) = match tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id)? {
        Some((mut stored, version)) => {
            if matches!(
                stored.reservation_disposition,
                ReservationDisposition::Held | ReservationDisposition::Unknown
            ) {
                stored.reservation_disposition = ReservationDisposition::Unknown;
            }
            stored.observed_at = stored.observed_at.max(now);
            stored.durable_at = stored.durable_at.max(now);
            tx.update_receipt(&stored, version)?;
            (stored, "receipt.updated")
        }
        None => {
            let consumed = match &attempt.approval_ref {
                Some(reference) => tx.get_approval(&reference.id)?.is_some_and(|approval| {
                    approval.state == ApprovalState::Consumed
                        && approval.consumed_by_claim.as_ref() == Some(&attempt.claim_id)
                }),
                None => false,
            };
            let mut receipt = ActionReceipt {
                lineage: tx.receipt_lineage(attempt)?,
                schema_version: attempt.schema_version,
                receipt_id: mint("rcpt").map_err(StoreError::Reason)?,
                action_id: attempt.action_id.clone(),
                attempt_id: attempt.attempt_id.clone(),
                operation_id: attempt.operation_id.clone(),
                provider_id: None,
                provider_action_id: None,
                provider_idempotency_ref: None,
                acknowledgement_state: AckState::Unknown,
                outcome_state: OutcomeState::Unknown,
                status_query_ref: None,
                outcome_reason_code: None,
                // The claim reads retained so that a reconciliation can settle it either way.
                claim_disposition: AuthorityDisposition::Retained,
                approval_disposition: if consumed {
                    AuthorityDisposition::Consumed
                } else {
                    AuthorityDisposition::Released
                },
                response_digest: None,
                bounded_result: crate::motion::MotionOutcome::recovered(attempt)?,
                redaction_class: "default".to_owned(),
                usage_settlement: crate::broker::empty_values().map_err(|_| ambiguous())?,
                reservation_disposition: ReservationDisposition::Unknown,
                observed_at: now,
                durable_at: now,
                evidence_refs: Vec::new(),
            };
            tx.attach_mcp(&mut receipt)?;
            tx.insert_receipt(&receipt)?;
            tx.finish_projection(attempt, &receipt)?;
            (receipt, "receipt.recorded")
        }
    };
    if attempt.dispatch_started_at.is_some() {
        runtime.log_outcome(tx, &receipt, now)?;
    }
    chain(
        tx,
        kind,
        ObjectRef::new(
            ObjectKind::Receipts,
            vec![KeyPart::Text(receipt.receipt_id.as_str().to_owned())],
        )?,
        actor,
        receipt
            .outcome_reason_code
            .map(|reason| reason.to_string())
            .as_deref(),
        now,
        None,
    )
}
