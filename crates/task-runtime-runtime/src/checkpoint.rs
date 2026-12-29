//! Independent signed dispatch confirmations. The sink directory must survive SQLite restores.
use crate::{
    error::from_reason,
    wire::{self, LedgerEntry},
};
use neuronedge_os_crypto_fips::{FipsCsprng, FipsEd25519Signer, FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Csprng, Ed25519Signer, Ed25519Verifier, SecretBytes};
use neuronedge_os_receipts::*;
use neuronedge_os_types::{DatabaseEpoch, LedgerId};
use neuronedge_os_types::{Sha256Digest, TimestampMs};
use rustix::fs::{openat, renameat, unlinkat, AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use task_runtime_core::{ed25519::import_seed, error::RuntimeError, reason::ReasonCode};
use task_runtime_store::LiveAuthorization;
use tokio::sync::Mutex;

/// Independently retained state for a supported restore.
#[derive(Serialize, Deserialize)]
pub struct RestoreSnapshot {
    /// Latest authenticated external anchor.
    #[serde(with = "wire::ExternalCheckpointDef")]
    pub checkpoint: ExternalCheckpoint,
    /// Consumed nonces and quarantined reservations.
    pub live: Vec<LiveAuthorization>,
    /// Counter floor for each enrollment.
    pub counts: BTreeMap<String, u32>,
}
pub(crate) fn validate_path(path: &Path, state_dir: &Path) -> Result<PathBuf, RuntimeError> {
    let parent = path.parent().ok_or_else(denied)?;
    let state = state_dir.canonicalize().map_err(|_| unavailable())?;
    let m = fs::symlink_metadata(parent).map_err(|_| unavailable())?;
    let canonical = parent.canonicalize().map_err(|_| unavailable())?;
    if !path.is_absolute()
        || !state.is_dir()
        || !m.is_dir()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o022 != 0
        || canonical.starts_with(state)
        || fs::symlink_metadata(path).is_ok_and(|m| !m.is_file())
    {
        return Err(denied());
    }
    Ok(canonical)
}
// The provider's receipt checkpoint format starts at sequence one.
fn genesis_bytes(cp: &ExternalCheckpoint) -> Result<Vec<u8>, RuntimeError> {
    #[derive(Serialize)]
    struct Genesis(#[serde(with = "wire::ExternalCheckpointDef")] ExternalCheckpoint);
    let mut copy = cp.clone();
    copy.signature = [0; 64];
    let mut b = b"neuronedge-os.checkpoint-genesis.v1\0".to_vec();
    serde_json::to_writer(&mut b, &Genesis(copy)).map_err(|_| denied())?;
    Ok(b)
}
/// Check the separate sequence-zero signature and empty index commitments.
pub fn verify_genesis(cp: &ExternalCheckpoint, key: TrustedKey<'_>) -> Result<(), RuntimeError> {
    if cp.confirmed_seq != 0
        || cp.head_hash != Sha256Digest::from_bytes([0; 32])
        || cp.previous_confirmed.is_some()
        || cp.epoch_link.is_some()
        || cp.checkpoint_key_id != key.id
        || state_roots(&[], None, &FipsHasher)
            != (cp.consumed_approvals_digest, cp.active_reservations_digest)
    {
        return Err(denied());
    }
    FipsEd25519Verifier
        .verify(key.public_key, &genesis_bytes(cp)?, &cp.signature)
        .map_err(|_| denied())
}
const MAX: u64 = 4 * 1024 * 1024;
fn unavailable() -> RuntimeError {
    from_reason(ReasonCode::DependencyUnavailable)
}
pub(crate) fn denied() -> RuntimeError {
    from_reason(ReasonCode::AuthorityDenied)
}

/// Inputs for one newly committed dispatch. The sink checks the entire prefix.
pub struct Confirmation<'a> {
    /// Complete signed log through the marker.
    pub entries: &'a [LedgerReceiptEntry],
    /// Independent writer trust anchor.
    pub writer: TrustedKey<'a>,
    /// Previously observed sink head.
    pub expected_previous_head: Option<Sha256Digest>,
    /// Approval identity, when required.
    pub approval_id: Option<&'a str>,
    /// Original attempt identifier.
    pub attempt_id: &'a str,
    /// Independent live indexes and hardware watermarks.
    pub live: &'a [LiveAuthorization],
    /// Hardware watermarks in the marker transaction.
    pub counts: &'a BTreeMap<String, u32>,
    /// Fresh, single-use request challenge.
    pub challenge: [u8; 32],
    /// Trusted time at request creation.
    pub now: TimestampMs,
    /// Authenticated transition from the preceding database epoch.
    pub epoch_link: Option<EpochLink>,
    /// Closing state from a separately verified preceding epoch.
    pub carry_over: Option<&'a LiveStateIndex>,
}
/// Inputs for one committed defense event.
pub struct DefenseEventConfirmation<'a> {
    /// Complete signed log through the defense event.
    pub entries: &'a [LedgerReceiptEntry],
    /// Independent writer trust anchor.
    pub writer: TrustedKey<'a>,
    /// Previously observed sink head.
    pub expected_previous_head: Option<Sha256Digest>,
    /// Independent live indexes and hardware watermarks.
    pub live: &'a [LiveAuthorization],
    /// Hardware watermarks in the marker transaction.
    pub counts: &'a BTreeMap<String, u32>,
    /// Fresh, single-use request challenge.
    pub challenge: [u8; 32],
    /// Trusted time at request creation.
    pub now: TimestampMs,
    /// Authenticated transition from the preceding database epoch.
    pub epoch_link: Option<EpochLink>,
    /// Closing state from a separately verified preceding epoch.
    pub carry_over: Option<&'a LiveStateIndex>,
}
/// A checkpoint authority with independent, durable replay protection.
#[async_trait::async_trait]
pub trait ExternalCheckpointSink: Send + Sync + std::fmt::Debug {
    /// Local checkpoint location, if any.
    fn checkpoint_path(&self) -> Option<&Path> {
        None
    }
    /// Independent lower bound for new assertions after a local rollback.
    fn counter_floor(&self, _credential: &str) -> Result<u32, RuntimeError> {
        Ok(0)
    }
    /// Check bounded storage before committing a marker. Remote services can reserve space here.
    fn check_capacity(
        &self,
        _live: &[LiveAuthorization],
        _counts: &BTreeMap<String, u32>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
    /// Return independently verified closing state, or refuse unsupported restores.
    async fn restore_snapshot(&self) -> Result<RestoreSnapshot, RuntimeError> {
        Err(denied())
    }
    /// Return a locally provisioned key for startup validation when available.
    fn verifying_key(&self) -> Option<(&str, [u8; 32])> {
        None
    }
    /// Retrieve the last trusted anchor. An unavailable sink must return an error.
    async fn latest_confirmed(&self) -> Result<Option<ExternalCheckpoint>, RuntimeError>;
    /// Issue a fresh challenge for a single verification.
    fn challenge(&self) -> Result<[u8; 32], RuntimeError> {
        let mut b = [0; 32];
        FipsCsprng.fill_bytes(&mut b).map_err(|_| unavailable())?;
        Ok(b)
    }
    /// Confirm a defense event only when supported by this authority.
    async fn confirm_defense_event(
        &self,
        _request: DefenseEventConfirmation<'_>,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        Err(denied())
    }
    /// Persist the confirmation before returning the signed response.
    async fn confirm_pre_dispatch(
        &self,
        request: Confirmation<'_>,
    ) -> Result<ExternalCheckpoint, RuntimeError>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(with = "wire::ExternalCheckpointDef")]
    last_confirmed: ExternalCheckpoint,
    confirmed_attempt_ids: BTreeSet<String>,
    confirmed_approval_ids: BTreeSet<String>,
    receipt_log: Vec<LedgerEntry>,
    max_hw_sign_counts: BTreeMap<String, u32>,
    live: Vec<LiveAuthorization>,
    writer_key: [u8; 32],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedState {
    state: State,
    #[serde(with = "wire::signature")]
    signature: [u8; 64],
}
fn signing_bytes(state: &State) -> Result<Vec<u8>, RuntimeError> {
    let mut bytes = b"task-runtime.checkpoint-state.v1\0".to_vec();
    serde_json::to_writer(&mut bytes, state).map_err(|_| denied())?;
    Ok(bytes)
}
/// File-backed checkpoint service. All I/O is relative to an open directory descriptor.
#[derive(Debug)]
pub struct FileExternalCheckpointSink {
    path: PathBuf,
    dir: File,
    name: OsString,
    signer: FipsEd25519Signer,
    head: Mutex<Option<ExternalCheckpoint>>,
}
impl FileExternalCheckpointSink {
    /// Exclusively provision and sync a signed empty ledger.
    pub fn provision_new(
        path: PathBuf,
        state_dir: &Path,
        key_id: String,
        seed: SecretBytes,
        ledger_id: &str,
        database_epoch: &str,
    ) -> Result<Self, RuntimeError> {
        let mut sink = Self::build(path, state_dir, key_id, seed)?;
        let (consumed_approvals_digest, active_reservations_digest) =
            state_roots(&[], None, &FipsHasher);
        let mut cp = ExternalCheckpoint {
            ledger_id: LedgerId::parse(ledger_id).map_err(|_| denied())?,
            database_epoch: DatabaseEpoch::parse(database_epoch).map_err(|_| denied())?,
            confirmed_seq: 0,
            head_hash: Sha256Digest::from_bytes([0; 32]),
            previous_confirmed: None,
            consumed_approvals_digest,
            active_reservations_digest,
            checkpointed_at: TimestampMs::new(0).map_err(|_| denied())?,
            checkpoint_key_id: sink.signer.key_id().into(),
            sink_challenge: sink.challenge()?,
            epoch_link: None,
            signature: [0; 64],
        };
        cp.signature = sink
            .signer
            .sign(&genesis_bytes(&cp)?)
            .map_err(|_| unavailable())?;
        let state = State {
            last_confirmed: cp.clone(),
            confirmed_attempt_ids: BTreeSet::new(),
            confirmed_approval_ids: BTreeSet::new(),
            receipt_log: vec![],
            writer_key: [0; 32],
            max_hw_sign_counts: BTreeMap::new(),
            live: vec![],
        };
        let bytes = sink.encode(state)?;
        // Descriptor-relative create_new(true), with no symlink traversal.
        let mut file = File::from(
            openat(
                &sink.dir,
                &sink.name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| unavailable())?,
        );
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .and_then(|_| sink.dir.sync_all())
            .map_err(|_| unavailable())?;
        *sink.head.get_mut() = Some(cp);
        Ok(sink)
    }
    /// Open an existing checkpoint. Missing or invalid files are fatal.
    pub fn open_existing(
        path: PathBuf,
        state_dir: &Path,
        key_id: String,
        seed: SecretBytes,
    ) -> Result<Self, RuntimeError> {
        let mut sink = Self::build(path, state_dir, key_id, seed)?;
        *sink.head.get_mut() = Some(sink.read()?.last_confirmed);
        Ok(sink)
    }
    fn build(
        path: PathBuf,
        state_dir: &Path,
        key_id: String,
        seed: SecretBytes,
    ) -> Result<Self, RuntimeError> {
        let parent = validate_path(&path, state_dir)?;
        if key_id.trim().is_empty() || key_id.len() > 128 {
            return Err(denied());
        }
        let name = path.file_name().ok_or_else(denied)?.to_owned();
        let dir = File::from(
            rustix::fs::open(
                &parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable())?,
        );
        let sink = Self {
            path: parent.join(&name),
            dir,
            name,
            signer: import_seed(&key_id, seed.as_slice()).map_err(|_| denied())?,
            head: Mutex::new(None),
        };

        Ok(sink)
    }
    fn read(&self) -> Result<State, RuntimeError> {
        let fd = match openat(
            &self.dir,
            &self.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Err(_) => return Err(unavailable()),
            Ok(fd) => File::from(fd),
        };
        let metadata = fd.metadata().map_err(|_| unavailable())?;
        if !metadata.is_file() || metadata.len() > MAX {
            return Err(denied());
        }
        let mut bytes = Vec::new();
        fd.take(MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unavailable())?;
        if bytes.len() as u64 > MAX {
            return Err(denied());
        }
        let signed: SignedState = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        // Only accept the exact durable format written below. This also
        // rejects duplicate set members and trailing data in a modified file.
        if serde_json::to_vec(&signed).map_err(|_| denied())? != bytes {
            return Err(denied());
        }
        let state = signed.state;
        let pk = self.signer.public_key();
        FipsEd25519Verifier
            .verify(&pk, &signing_bytes(&state)?, &signed.signature)
            .map_err(|_| denied())?;
        if state.last_confirmed.confirmed_seq == 0 {
            verify_genesis(
                &state.last_confirmed,
                TrustedKey {
                    id: self.signer.key_id(),
                    public_key: &pk,
                },
            )?;
            return Ok(state);
        }
        let last = state.receipt_log.last().ok_or_else(denied)?;
        state
            .last_confirmed
            .verify_checkpoint(
                TrustedKey {
                    id: self.signer.key_id(),
                    public_key: &pk,
                },
                TrustedKey {
                    id: last.0.signer_key_id(),
                    public_key: &state.writer_key,
                },
                &FipsHasher,
                &FipsEd25519Verifier,
            )
            .map_err(|_| denied())?;
        if last.0.entry_hash() != state.last_confirmed.head_hash
            || last.0.seq() != state.last_confirmed.confirmed_seq
        {
            return Err(denied());
        }
        Ok(state)
    }
    fn encode(&self, state: State) -> Result<Vec<u8>, RuntimeError> {
        let signature = self
            .signer
            .sign(&signing_bytes(&state)?)
            .map_err(|_| unavailable())?;
        let bytes =
            serde_json::to_vec(&SignedState { state, signature }).map_err(|_| unavailable())?;
        if bytes.len() as u64 > MAX {
            return Err(unavailable());
        }
        Ok(bytes)
    }
    fn write(&self, mut state: State) -> Result<(), RuntimeError> {
        // A signed head commits to every prefix entry. Keep all replay indexes.
        if serde_json::to_vec(&state).map_err(|_| denied())?.len() as u64 > MAX * 3 / 4 {
            state.receipt_log = state.receipt_log.split_off(state.receipt_log.len() - 1);
        }
        let bytes = self.encode(state)?;
        let tmp = format!(".checkpoint-{}", crate::ids::nonce());
        let mut f = File::from(
            openat(
                &self.dir,
                &tmp,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| unavailable())?,
        );
        if f.write_all(&bytes).and_then(|_| f.sync_all()).is_err()
            || renameat(&self.dir, &tmp, &self.dir, &self.name).is_err()
        {
            let _ = unlinkat(&self.dir, &tmp, AtFlags::empty());
            return Err(unavailable());
        }
        self.dir.sync_all().map_err(|_| unavailable())
    }
    /// Read the latest durable checkpoint and detect changes since opening.
    pub async fn latest_confirmed(&self) -> Result<Option<ExternalCheckpoint>, RuntimeError> {
        <Self as ExternalCheckpointSink>::latest_confirmed(self).await
    }
    /// Return the retained signed entries. After compaction only the last entry remains.
    pub async fn export_receipts(
        &self,
    ) -> Result<(Vec<ReceiptEntry>, ExternalCheckpoint), RuntimeError> {
        let guard = self.head.lock().await;
        let s = self.read()?;
        if Some(&s.last_confirmed) != guard.as_ref() {
            return Err(denied());
        }
        Ok((
            crate::ledger::legacy(s.receipt_log.into_iter().map(|e| e.0))?,
            s.last_confirmed,
        ))
    }
}
pub(crate) fn anchor(c: &ExternalCheckpoint) -> CheckpointAnchor {
    CheckpointAnchor {
        seq: c.confirmed_seq,
        head_hash: c.head_hash,
    }
}
#[async_trait::async_trait]
impl ExternalCheckpointSink for FileExternalCheckpointSink {
    fn checkpoint_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
    fn counter_floor(&self, credential: &str) -> Result<u32, RuntimeError> {
        Ok(self
            .read()?
            .max_hw_sign_counts
            .get(credential)
            .copied()
            .unwrap_or(0))
    }
    fn check_capacity(
        &self,
        live: &[LiveAuthorization],
        counts: &BTreeMap<String, u32>,
    ) -> Result<(), RuntimeError> {
        let mut s = self.read()?;
        s.receipt_log.clear();
        s.live = live.to_vec();
        s.max_hw_sign_counts = counts.clone();
        // Reserve space for one bounded entry, two IDs, epoch link and signatures.
        if serde_json::to_vec(&s).map_err(|_| denied())?.len() as u64 + 16384 > MAX {
            return Err(unavailable());
        }
        Ok(())
    }
    async fn restore_snapshot(&self) -> Result<RestoreSnapshot, RuntimeError> {
        let head = self.head.lock().await;
        let s = self.read()?;
        if Some(&s.last_confirmed) != head.as_ref() {
            return Err(denied());
        }
        Ok(RestoreSnapshot {
            checkpoint: s.last_confirmed,
            live: s.live,
            counts: s.max_hw_sign_counts,
        })
    }
    fn verifying_key(&self) -> Option<(&str, [u8; 32])> {
        Some((self.signer.key_id(), self.signer.public_key()))
    }
    async fn latest_confirmed(&self) -> Result<Option<ExternalCheckpoint>, RuntimeError> {
        let head = self.head.lock().await;
        let disk = Some(self.read()?.last_confirmed);
        if disk != *head {
            return Err(denied());
        }
        Ok(disk)
    }
    async fn confirm_pre_dispatch(
        &self,
        r: Confirmation<'_>,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        let action = match r.entries.last() {
            Some(LedgerReceiptEntry::V1(e)) if e.kind == ReceiptKind::DispatchStarted => {
                &e.action_id
            }
            Some(LedgerReceiptEntry::V2(ReceiptEntryV2 {
                kind: ReceiptKindV2::DispatchStarted,
                subject: ReceiptSubject::Action { action_id },
                ..
            })) => action_id,
            _ => return Err(denied()),
        };
        if &crate::ledger::attempt_action(r.attempt_id).map_err(|_| denied())? != action
            || r.approval_id
                .is_some_and(|id| neuronedge_os_types::ApprovalId::parse(id).is_err())
        {
            return Err(denied());
        }
        self.confirm(
            DefenseEventConfirmation {
                entries: r.entries,
                writer: r.writer,
                expected_previous_head: r.expected_previous_head,
                live: r.live,
                counts: r.counts,
                challenge: r.challenge,
                now: r.now,
                epoch_link: r.epoch_link,
                carry_over: r.carry_over,
            },
            Some((r.attempt_id, r.approval_id)),
        )
        .await
    }
    async fn confirm_defense_event(
        &self,
        r: DefenseEventConfirmation<'_>,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        if !r.entries.iter().any(|entry| {
            matches!(
                entry,
                LedgerReceiptEntry::V2(ReceiptEntryV2 {
                    kind: ReceiptKindV2::DefenseEvent { .. },
                    ..
                })
            )
        }) {
            return Err(denied());
        }
        self.confirm(r, None).await
    }
}
impl FileExternalCheckpointSink {
    async fn confirm(
        &self,
        r: DefenseEventConfirmation<'_>,
        dispatch: Option<(&str, Option<&str>)>,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        let mut head = self.head.lock().await;
        // A second process opening this directory must not race the read/rename pair.
        let lock = File::from(
            openat(
                &self.dir,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable())?,
        );
        lock.try_lock().map_err(|_| unavailable())?;
        let old = self.read()?;
        if Some(&old.last_confirmed) != head.as_ref()
            || head.as_ref().map(|c| c.head_hash) != r.expected_previous_head
        {
            return Err(denied());
        }
        let last = r.entries.last().ok_or_else(denied)?;
        if r.challenge == [0; 32] || last.signer_key_id() != r.writer.id {
            return Err(denied());
        }
        let prior = &old.last_confirmed;
        if &prior.ledger_id != last.ledger_id()
            || prior.sink_challenge == r.challenge
            || (prior.confirmed_seq != 0 && old.writer_key != *r.writer.public_key)
            || old
                .max_hw_sign_counts
                .iter()
                .any(|(k, v)| r.counts.get(k) < Some(v))
        {
            return Err(denied());
        }
        let previous = if prior.confirmed_seq == 0 {
            if r.epoch_link.is_some() || r.carry_over.is_some() {
                return Err(denied());
            }
            None
        } else if &prior.database_epoch == last.database_epoch() {
            if last.seq() <= prior.confirmed_seq
                || prior.epoch_link != r.epoch_link
                || r.entries
                    .get(prior.confirmed_seq as usize - 1)
                    .map(LedgerReceiptEntry::entry_hash)
                    != Some(prior.head_hash)
                || state_roots_ledger(
                    &r.entries[..prior.confirmed_seq as usize],
                    r.carry_over,
                    &FipsHasher,
                ) != (
                    prior.consumed_approvals_digest,
                    prior.active_reservations_digest,
                )
            {
                return Err(denied());
            }
            Some(anchor(prior))
        } else {
            let carry = r.carry_over.ok_or_else(denied)?;
            if r.epoch_link != Some(epoch_link(prior))
                || live_state_roots(&carry.approvals, &carry.grants, &carry.holds, &FipsHasher)
                    != (
                        prior.consumed_approvals_digest,
                        prior.active_reservations_digest,
                    )
            {
                return Err(denied());
            }
            None
        };
        let mut actions = old.confirmed_attempt_ids;
        let mut approvals = old.confirmed_approval_ids;
        if let Some((attempt, approval)) = dispatch {
            if !actions.insert(attempt.into())
                || approval.is_some_and(|id| !approvals.insert(id.into()))
            {
                return Err(denied());
            }
        }
        let live = crate::ledger::index(r.live).map_err(|_| denied())?;
        if live_state_roots(&live.approvals, &live.grants, &live.holds, &FipsHasher)
            != state_roots_ledger(r.entries, r.carry_over, &FipsHasher)
        {
            return Err(denied());
        }
        let (consumed_approvals_digest, active_reservations_digest) =
            state_roots_ledger(r.entries, r.carry_over, &FipsHasher);
        let cp = ExternalCheckpoint {
            ledger_id: last.ledger_id().clone(),
            database_epoch: last.database_epoch().clone(),
            confirmed_seq: last.seq(),
            head_hash: last.entry_hash(),
            previous_confirmed: previous,
            consumed_approvals_digest,
            active_reservations_digest,
            checkpointed_at: r.now,
            checkpoint_key_id: String::new(),
            sink_challenge: r.challenge,
            epoch_link: r.epoch_link.clone(),
            signature: [0; 64],
        }
        .sign(previous, &FipsHasher, &self.signer)
        .map_err(|_| denied())?;
        let pk = self.signer.public_key();
        let keys = TrustKeys {
            writer: r.writer,
            checkpoint: TrustedKey {
                id: self.signer.key_id(),
                public_key: &pk,
            },
        };
        if verify_receipt_chain_ledger(
            r.entries,
            Some(&cp),
            last.ledger_id(),
            last.database_epoch(),
            previous.as_ref(),
            r.epoch_link.as_ref(),
            r.carry_over,
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .status
            != VerificationStatus::Verified
        {
            return Err(denied());
        }
        self.write(State {
            last_confirmed: cp.clone(),
            confirmed_attempt_ids: actions,
            confirmed_approval_ids: approvals,
            receipt_log: r.entries.iter().cloned().map(LedgerEntry).collect(),
            writer_key: *r.writer.public_key,
            live: r.live.to_vec(),
            max_hw_sign_counts: r.counts.clone(),
        })?;
        *head = Some(cp.clone());
        Ok(cp)
    }
}

pub(crate) fn epoch_link(cp: &ExternalCheckpoint) -> EpochLink {
    EpochLink {
        previous_epoch: cp.database_epoch.clone(),
        previous_confirmed_seq: cp.confirmed_seq,
        previous_head_hash: cp.head_hash,
    }
}
