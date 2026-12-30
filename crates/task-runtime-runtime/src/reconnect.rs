//! Imported authority is linearized at the first handoff. When both locks
//! are needed, take the store transaction first. Never hold either over await.
use crate::{error::from_reason, runtime::Runtime};
use neuronedge_os_crypto_traits::Ed25519Signer;
use neuronedge_os_types::{Sha256Digest, TenantId};
use std::{
    collections::BTreeSet,
    sync::atomic::Ordering,
    sync::{Arc, MutexGuard, TryLockError},
};
use subtle::ConstantTimeEq;
use task_runtime_adapters::traits::CoordinatorClient;
use task_runtime_core::{
    base64::url_decode,
    coordinator::*,
    digest::Digest,
    ed25519::{Signature, VerifyingKey},
    error::RuntimeError,
    ids::Id,
    profile::validate_public_key,
    reason::ReasonCode::{self, CoordinatorAuthRejected as AUTH, CoordinatorUnavailable as DOWN},
    records::task_run::TaskRun,
};
use task_runtime_store::{StoreError, Tx};

#[derive(Clone, Copy, PartialEq, Eq)]
struct AttemptId {
    boot: u64,
    connection: u64,
    number: u64,
}
struct Pending {
    id: AttemptId,
    nonce: String,
    sent: u64,
}
pub(crate) enum FenceError {
    Contended,
    Unavailable,
}

#[derive(Default)]
pub(crate) struct Fence {
    config: Option<Arc<ReconnectSyncConfig>>,
    open: bool,
    healthy_ms: Option<u64>,
    poll_health_limit_ms: Option<u64>,
    needs_poll: bool,
    generation: u64,
    number: u64,
    pending: Option<Pending>,
}
impl Fence {
    fn close(&mut self) {
        self.open = false;
        self.healthy_ms = None;
        self.pending = None;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("connection generation exhausted");
    }
    fn reset(
        &mut self,
        tx: &mut Tx<'_>,
        id: &str,
        now: task_runtime_core::instant::Instant,
    ) -> Result<(), StoreError> {
        if !self.required() {
            return Err(DOWN.into());
        }
        self.close();
        self.needs_poll = true;
        tx.quarantine_coordinator_history(id, now)
    }

    fn take_current(&mut self, id: AttemptId) -> Option<Pending> {
        if self.pending.as_ref()?.id != id || id.connection != self.generation {
            return None;
        }
        self.pending.take()
    }
    fn check_age(&mut self, now: Option<u64>) {
        if self.open
            && now
                .and_then(|ms| ms.checked_sub(self.healthy_ms?))
                .is_none_or(|age| age > self.poll_health_limit_ms.unwrap_or(30_000))
        {
            self.close();
        }
    }
    fn refresh(&mut self, received_ms: u64, poll_seconds: Option<u64>) {
        if self.healthy_ms.is_some_and(|last| received_ms < last) {
            return;
        }
        // A late response cannot silently bridge a gap in coordinator health.
        self.check_age(Some(received_ms));
        if self.open {
            self.healthy_ms = Some(received_ms);
        }
        // Apply the new interval only after checking the previous deadline.
        if let Some(seconds) = poll_seconds {
            self.poll_health_limit_ms = Some(
                seconds
                    .saturating_mul(2_000)
                    .saturating_add(5_000)
                    .clamp(15_000, 60_000),
            );
        }
    }
    fn required(&self) -> bool {
        self.config.is_some() && !self.open
    }
}

fn verify(
    config: &ReconnectSyncConfig,
    pending: &Pending,
    a: &SyncAttestation,
    sig: &str,
    now: u64,
) -> Result<(), ReasonCode> {
    let lifetime = a
        .valid_until_ms
        .checked_sub(a.completed_at_ms)
        .ok_or(AUTH)?;
    if lifetime > 60000
        || now.checked_sub(pending.sent).ok_or(AUTH)? > lifetime
        || a.alg != "ed25519"
        || a.tenant_id != config.tenant_id
        || a.installation_id != config.installation_id
        || !bool::from(a.reconnect_nonce.as_bytes().ct_eq(pending.nonce.as_bytes()))
        || config.revoked_sync_attestation_kids.contains(&a.kid)
    {
        return Err(AUTH);
    }
    let pin = config
        .coordinator_sync_attestation_keys
        .iter()
        .find(|k| k.kid == a.kid)
        .ok_or(AUTH)?;
    let signature = Signature::from_slice(&url_decode(sig).map_err(|_| AUTH)?).map_err(|_| AUTH)?;
    VerifyingKey::from_bytes(&pin.public_key)
        .map_err(|_| AUTH)?
        .verify_strict(&a.signing_bytes().map_err(|_| AUTH)?, &signature)
        .map_err(|_| AUTH)
}

fn missing(tx: &Tx<'_>, tenant: &str, digests: &[String]) -> Result<Vec<Sha256Digest>, StoreError> {
    if digests.len() > 100 {
        return Err(AUTH.into());
    }
    let tenant = TenantId::parse(tenant).map_err(|_| AUTH)?;
    let mut needed = Vec::new();
    for value in digests {
        let digest = Sha256Digest::parse_oags(value).map_err(|_| AUTH)?;
        if !tx
            .get_applied_revocation_directive(&tenant, &digest)?
            .is_some_and(|r| r.status == "applied")
        {
            needed.push(digest);
        }
    }
    Ok(needed)
}

fn check_credential(
    config: &ReconnectSyncConfig,
    credential: &task_runtime_store::CredentialRecord,
) -> Result<(), StoreError> {
    if config.coordinator_sync_attestation_keys.iter().any(|pin| {
        pin.kid == credential.credential_id || pin.public_key.as_slice() == credential.public_key
    }) {
        return Err(AUTH.into());
    }
    Ok(())
}

impl Runtime {
    pub(crate) fn check_sync_credential(
        &self,
        credential: &task_runtime_store::CredentialRecord,
    ) -> Result<(), StoreError> {
        if let Some(config) = &self.fence().config {
            check_credential(config, credential)?
        }
        Ok(())
    }
    fn fence(&self) -> MutexGuard<'_, Fence> {
        let mut state = self.inner.reconnect.lock().unwrap_or_else(|e| {
            let mut state = e.into_inner();
            state.close();
            state
        });
        self.check_disarmed(&mut state);
        state
    }
    pub(crate) fn disarm_fence(&self) {
        self.inner.disarmed.store(true, Ordering::Release);
    }
    fn check_disarmed(&self, state: &mut Fence) {
        if self.inner.disarmed.swap(false, Ordering::AcqRel) && state.config.is_some() {
            state.close();
        }
    }
    fn check_health(&self, state: &mut Fence) {
        if state.open {
            let now = self.time().ok().map(|r| r.monotonic_ms);
            self.check_disarmed(state);
            state.check_age(now);
        }
    }
    pub(crate) fn coordinator_healthy(&self, received_ms: u64) {
        let mut state = self.fence();
        state.refresh(received_ms, None);
    }
    /// Install immutable out-of-band trust before the first coordinator poll.
    pub fn enable_reconnect_sync(&self, config: ReconnectSyncConfig) -> Result<(), RuntimeError> {
        let invalid = || from_reason(ReasonCode::InputAmbiguous);
        let client = self.inner.coordinator.get().ok_or_else(invalid)?;
        if config.coordinator_sync_attestation_keys.is_empty()
            || !valid_reconnect_id(&config.installation_id)
            || TenantId::parse(&config.tenant_id).is_err()
        {
            return Err(invalid());
        }
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut add = |id: &str, key: [u8; 32]| -> Result<(), RuntimeError> {
            if id.trim().is_empty() || !ids.insert(id.to_owned()) || !keys.insert(key) {
                return Err(invalid());
            }
            validate_public_key(&hex::encode(key)).map_err(from_reason)?;
            Ok(())
        };
        let (kid, key) = client.request_key().ok_or_else(invalid)?;
        add(kid, key)?;
        for (id, actuator) in &self.inner.config.pinned_sim_actuators {
            add(id, actuator.receiver_pubkey_ed25519)?;
        }
        if let Some(cfg) = self.strict() {
            add(&cfg.receipt_signing_key_id, cfg.signer()?.public_key())?;
            add(
                &cfg.checkpoint_verifying_key_id,
                cfg.checkpoint_verifying_key,
            )?;
            for k in cfg.enrolled_keys.values() {
                if k.algorithm == crate::config::HardwareKeyAlgorithm::Ed25519 {
                    add(
                        &k.credential_id,
                        k.public_key.as_slice().try_into().map_err(|_| invalid())?,
                    )?;
                }
            }
        }
        for pin in config
            .other_role_keys
            .iter()
            .chain(&config.revocation_keys)
            .chain(&config.coordinator_sync_attestation_keys)
        {
            add(&pin.kid, pin.public_key)?;
        }
        self.immediate(|tx| {
            let mut state = self.fence();
            if state.config.is_some() {
                return Err(ReasonCode::InputAmbiguous.into());
            }
            for credential in tx.list_coordinator_credentials()? {
                check_credential(&config, &credential)?;
            }
            state.config = Some(Arc::new(config));
            state.close();
            Ok(())
        })
    }
    /// Host notification of disconnect or loss of trusted coordinator health.
    pub fn coordinator_disconnected(&self) {
        let mut state = self.fence();
        if state.config.is_some() {
            state.close()
        }
    }
    /// Report whether imported dispatch is waiting for signed completion.
    pub fn reconnect_fence_closed(&self) -> bool {
        let mut state = self.fence();
        self.check_health(&mut state);
        state.required()
    }

    pub(crate) fn connection_generation(&self) -> u64 {
        self.fence().generation
    }

    // A local action carries no generation and never waits for reconnect.
    pub(crate) fn dispatch_fence(
        &self,
        generation: Option<u64>,
    ) -> Result<Option<MutexGuard<'_, Fence>>, ReasonCode> {
        let Some(expected) = generation else {
            return Ok(None);
        };
        self.checked_dispatch(self.fence(), expected).map(Some)
    }
    pub(crate) fn try_dispatch_fence(
        &self,
        generation: Option<u64>,
    ) -> Result<Option<MutexGuard<'_, Fence>>, FenceError> {
        let Some(expected) = generation else {
            return Ok(None);
        };
        let state = self.inner.reconnect.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => FenceError::Contended,
            TryLockError::Poisoned(_) => FenceError::Unavailable,
        })?;
        self.checked_dispatch(state, expected)
            .map(Some)
            .map_err(|_| FenceError::Unavailable)
    }
    fn checked_dispatch<'a>(
        &self,
        mut state: MutexGuard<'a, Fence>,
        expected: u64,
    ) -> Result<MutexGuard<'a, Fence>, ReasonCode> {
        self.check_disarmed(&mut state);
        self.check_health(&mut state);
        if state.required() || state.generation != expected {
            return Err(DOWN);
        }
        Ok(state)
    }
    pub(crate) fn imported_generation(
        &self,
        task: &TaskRun,
        root: Option<&Id>,
        approval: Option<&Id>,
    ) -> Result<Option<u64>, RuntimeError> {
        self.read(|tx| {
            let mut imported = task
                .external_refs
                .iter()
                .any(|r| r.coordinator_id.is_some() || r.kind == "coordination");
            let roots = root.map(std::slice::from_ref).unwrap_or(&task.grant_ids);
            for root in roots {
                imported |= tx.grant_origin(root)?.is_some();
                if imported {
                    tx.require_current_import(root, approval)?;
                }
            }
            if !imported {
                return Ok(None);
            }
            let mut state = self.fence();
            self.check_health(&mut state);
            if state.required()
                || state
                    .config
                    .as_ref()
                    .is_some_and(|cfg| cfg.tenant_id != task.org_id.as_str())
            {
                return Err(DOWN.into());
            }
            Ok(Some(state.generation))
        })
    }

    pub(crate) fn reset_legacy_head(&self, id: &str) -> Result<(), RuntimeError> {
        if !self.reconnect_fence_closed() {
            return Ok(());
        }
        let (cursor, head) = self.read(|tx| tx.coordinator_head(id))?;
        if cursor == 0 || head != EMPTY_FEED_HEAD {
            return Ok(());
        }
        let now = self.time()?.instant;
        self.immediate(|tx| {
            let (cursor, head) = tx.coordinator_head(id)?;
            if cursor != 0 && head == EMPTY_FEED_HEAD {
                self.fence().reset(tx, id, now)?;
            }
            Ok(())
        })
    }
    pub(crate) fn reset_restored_feed(
        &self,
        tx: &mut Tx<'_>,
        now: task_runtime_core::instant::Instant,
    ) -> Result<(), StoreError> {
        let mut state = self.fence();
        if state.config.is_some() {
            if state.open {
                state.close();
            }
            state.reset(
                tx,
                self.inner.coordinator.get().ok_or(DOWN)?.coordinator_id(),
                now,
            )?;
        }
        Ok(())
    }
    /// Reset only the attached coordinator while its dispatch fence is closed.
    pub fn reset_coordinator_cursor_fenced(&self, id: &str) -> Result<(), RuntimeError> {
        if self.coordinator()?.coordinator_id() != id {
            return Err(from_reason(AUTH));
        }
        let now = self.time()?.instant;
        let _guard = self.immediate(|tx| {
            let mut state = self.fence();
            state.reset(tx, id, now)?;
            Ok(state)
        })?;
        Ok(())
    }

    // A response to a poll sent before a reset cannot satisfy the new drain.
    pub(crate) fn feed_polled(
        &self,
        generation: u64,
        client: &Arc<dyn CoordinatorClient>,
        received_ms: Option<u64>,
        poll_after_seconds: u64,
    ) -> Result<bool, RuntimeError> {
        let mut state = self.fence();
        if state.config.is_none() {
            return Ok(false);
        }
        if generation != state.generation
            || !self
                .inner
                .coordinator
                .get()
                .is_some_and(|attached| Arc::ptr_eq(attached, client))
        {
            return Err(from_reason(DOWN));
        }
        let received_ms = received_ms.ok_or_else(|| from_reason(DOWN))?;
        state.refresh(received_ms, Some(poll_after_seconds));
        state.needs_poll = false;
        Ok(state.required())
    }

    /// Send a fresh challenge. A subsequent call supersedes any in-flight attempt.
    pub async fn reconnect_sync(&self) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        // One immediate retry after durable application. Further work waits for the next poll.
        if let Some(previous) = self.reconnect_attempt(None).await? {
            self.reconnect_attempt(Some(previous)).await?;
        }
        Ok(())
    }

    async fn reconnect_attempt(
        &self,
        previous: Option<AttemptId>,
    ) -> Result<Option<AttemptId>, RuntimeError> {
        let client = self
            .inner
            .coordinator
            .get()
            .ok_or_else(|| from_reason(DOWN))?;
        let id = client.coordinator_id();
        self.reset_legacy_head(id)?;
        let sent = self.time()?;
        let boot = sent.boot_generation;
        let Some((config, attempt, request)) = self.read(|tx| {
            let (cursor, head) = tx.coordinator_head(id)?;
            let mut state = self.fence();
            if !state.required()
                || previous.is_some_and(|p| {
                    p.number != state.number || p.connection != state.generation || p.boot != boot
                })
            {
                return Ok(None);
            }
            if state.needs_poll {
                return Err(DOWN.into());
            }
            let config = state.config.clone().ok_or(DOWN)?;
            state.number = state.number.checked_add(1).ok_or(DOWN)?;
            let attempt = AttemptId {
                boot,
                connection: state.generation,
                number: state.number,
            };
            let nonce = hex::encode(rand::random::<[u8; 16]>());
            let request = ReconnectSyncRequest {
                schema_version: 1,
                installation_id: config.installation_id.clone(),
                reconnect_nonce: nonce.clone(),
                last_feed_cursor: cursor,
                last_feed_head_digest: head,
            };
            state.pending = Some(Pending {
                id: attempt,
                nonce,
                sent: sent.monotonic_ms,
            });
            Ok(Some((config, attempt, request)))
        })?
        else {
            return Ok(None);
        };
        let response = client.reconnect_sync(&request).await;
        if self.fence().pending.as_ref().map(|p| p.id) != Some(attempt) {
            return Ok(None);
        }
        let now = self.time()?;
        if now.boot_generation != boot {
            self.coordinator_disconnected();
            return Err(from_reason(DOWN));
        }
        let needed = {
            // The returned guard survives COMMIT. A failed commit cannot open the fence.
            let (mut state, open, needed) = self.immediate(|tx| {
                let mut state = self.fence();
                let Some(pending) = state.take_current(attempt) else {
                    return Ok((state, false, vec![]));
                };
                let (cursor, head) = tx.coordinator_head(id)?;
                if cursor != request.last_feed_cursor || head != request.last_feed_head_digest {
                    return Err(DOWN.into());
                }
                match response.map_err(|e| if e == AUTH { AUTH } else { DOWN })? {
                    ReconnectSyncReply::SyncRequired {
                        schema_version: 1,
                        required_feed_cursor,
                        required_feed_head_digest,
                        installation_id,
                        reconnect_nonce,
                        poll_after_seconds: _,
                    } => {
                        if installation_id != config.installation_id
                            || !bool::from(
                                reconnect_nonce.as_bytes().ct_eq(pending.nonce.as_bytes()),
                            )
                        {
                            return Err(AUTH.into());
                        }
                        Digest::parse(&required_feed_head_digest).map_err(|_| AUTH)?;
                        if required_feed_cursor < cursor
                            || (required_feed_cursor == cursor && required_feed_head_digest != head)
                        {
                            state.reset(tx, id, now.instant)?;
                        }
                        Ok((state, false, vec![]))
                    }
                    ReconnectSyncReply::Completed {
                        schema_version: 1,
                        attestation: a,
                        sig_b64url,
                    } => {
                        let checked = self.time().map_err(|_| DOWN)?;
                        if checked.boot_generation != boot {
                            return Err(DOWN.into());
                        }
                        verify(&config, &pending, &a, &sig_b64url, checked.monotonic_ms)?;
                        if a.feed_cursor != cursor
                            || a.feed_head_digest != head
                            || (cursor != 0 && head == EMPTY_FEED_HEAD)
                        {
                            return Err(AUTH.into());
                        }
                        let needed = missing(tx, &config.tenant_id, &a.active_directive_digests)?;
                        if needed.is_empty() {
                            tx.log_coordinator_fence_open(id, &pending.nonce, now.instant)?;
                        }
                        Ok((state, needed.is_empty(), needed))
                    }
                    _ => Err(AUTH.into()),
                }
            })?;
            if open {
                state.healthy_ms = Some(now.monotonic_ms);
                state.open = true;
            }
            needed
        };
        if !needed.is_empty() {
            if config.revocation_keys.is_empty() {
                // Host daemon owns full revocation containment (session, egress, vault, and worker teardown).
                // Keep the reconnect fence closed until the host marks every required digest `applied`.
                return Err(from_reason(DOWN));
            }
            self.drain_sync_directives(client.as_ref(), &config, needed)
                .await?;
            if !self.fence().needs_poll {
                return Ok(Some(attempt));
            }
        }
        Ok(None)
    }
}

impl Runtime {
    async fn drain_sync_directives(
        &self,
        client: &dyn CoordinatorClient,
        config: &ReconnectSyncConfig,
        mut needed: Vec<Sha256Digest>,
    ) -> Result<(), RuntimeError> {
        use neuronedge_os_types::{DefenseEventKind::*, RevocationScopeV1};
        use sha2::{Digest as _, Sha256};
        use task_runtime_store::{BeginRevocationDirective, RevocationBeginOutcome::*};
        let auth = || from_reason(AUTH);
        let mut after = 0;
        loop {
            let page = client
                .poll_revocation_directives(after, 20)
                .await
                .map_err(|_| from_reason(DOWN))?;
            for d in page.directives {
                let digest = d
                    .directive_digest(&|p| Sha256::digest(p).into())
                    .map_err(|_| auth())?;
                if !needed.contains(&digest) {
                    continue;
                }
                let key = config
                    .revocation_keys
                    .iter()
                    .find(|k| k.kid == d.authority_key_id)
                    .ok_or_else(auth)?;
                d.verify_signature(&key.public_key, &|pk, msg, sig| {
                    VerifyingKey::from_bytes(pk)?.verify_strict(msg, &Signature::from_bytes(sig))
                })
                .map_err(|_| auth())?;
                let now = self.time()?.instant.unix_ms();
                if d.tenant_id.as_str() != config.tenant_id
                    || d.target_installation_id
                        .as_ref()
                        .is_some_and(|s| s != &config.installation_id)
                    || !matches!(d.scope, RevocationScopeV1::TenantAllActiveSessions {})
                    || !(d.issued_at_ms..d.expires_at_ms).contains(&now)
                {
                    return Err(auth());
                }
                let ms = i64::try_from(now).map_err(|_| auth())?;
                let claim = self
                    .inner
                    .store
                    .begin_revocation_directive_and_quarantine(BeginRevocationDirective {
                        directive: &d,
                        directive_digest: digest,
                        source: "coordinator_relay",
                        cutoff_at_ms: ms,
                        applied_at_ms: ms,
                        boot_session_epoch: self.boot_session_epoch(),
                    })
                    .map_err(crate::error::from_store)?;
                let work = match claim {
                    Started {
                        affected_task_ids,
                        equivocation_detected,
                    } => Some((affected_task_ids, equivocation_detected)),
                    ResumeApplying {
                        record,
                        affected_task_ids,
                    } => Some((affected_task_ids, record.equivocation_detected)),
                    AlreadyApplied { .. } => None,
                };
                if let Some((tasks, collision)) = work {
                    self.revoke_active_grants_scoped(
                        &config.tenant_id,
                        &tasks,
                        d.reason_code.wire(),
                        "coordinator",
                    )
                    .await?;
                    if collision {
                        self.append_revocation_defense_receipt(
                            &d.tenant_id,
                            &digest,
                            RevocationEquivocation,
                            digest,
                        )
                        .await?;
                    }
                    self.append_revocation_defense_receipt(
                        &d.tenant_id,
                        &digest,
                        FleetRevocationApplied,
                        digest,
                    )
                    .await?;
                    self.inner
                        .store
                        .complete_revocation_directive(&d.tenant_id, &digest, ms)
                        .map_err(crate::error::from_store)?;
                }
                needed.retain(|n| *n != digest);
            }
            if needed.is_empty() {
                return Ok(());
            }
            after = page
                .max_page_epoch
                .filter(|n| page.has_more && *n > after)
                .ok_or_else(|| from_reason(DOWN))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use task_runtime_core::{
        base64::url_encode,
        ed25519::{Signer, SigningKey},
    };
    #[test]
    fn reconnect_older_health_reading_is_ignored() {
        let mut fence = Fence {
            open: true,
            healthy_ms: Some(10),
            ..Default::default()
        };
        fence.refresh(9, None);
        assert!(fence.open);
        assert_eq!(fence.healthy_ms, Some(10));
    }

    #[test]
    fn pending_identity_and_signed_lifetime_are_independent_checks() {
        let id = AttemptId {
            boot: 1,
            connection: 2,
            number: 3,
        };
        let sent = 100u64;
        let nonce = "a".repeat(32);
        let mut state = Fence {
            generation: 2,
            pending: Some(Pending {
                id,
                nonce: nonce.clone(),
                sent,
            }),
            ..Default::default()
        };
        for stale in [
            AttemptId { boot: 0, ..id },
            AttemptId {
                connection: 1,
                ..id
            },
            AttemptId { number: 2, ..id },
        ] {
            assert!(state.take_current(stale).is_none());
        }
        let pending = state.take_current(id).unwrap();
        assert!(state.take_current(id).is_none());
        let key = SigningKey::from_bytes(&[44; 32]);
        let cfg = ReconnectSyncConfig {
            tenant_id: "tenant".into(),
            installation_id: "node".into(),
            coordinator_sync_attestation_keys: vec![PinnedSyncAttestationKey {
                kid: "k".into(),
                public_key: key.verifying_key().to_bytes(),
            }],
            revoked_sync_attestation_kids: Default::default(),
            other_role_keys: vec![],
            revocation_keys: vec![],
        };
        let a = SyncAttestation {
            alg: "ed25519".into(),
            kid: "k".into(),
            tenant_id: cfg.tenant_id.clone(),
            installation_id: cfg.installation_id.clone(),
            reconnect_nonce: nonce,
            feed_cursor: 0,
            feed_head_digest: EMPTY_FEED_HEAD.into(),
            active_directive_digests: vec![],
            completed_at_ms: 100,
            valid_until_ms: 1100,
        };
        let sig = url_encode(&key.sign(&a.signing_bytes().unwrap()).to_bytes());
        let check = |ms| verify(&cfg, &pending, &a, &sig, sent + ms);
        assert_eq!(check(1000), Ok(()));
        assert_eq!(check(1001), Err(AUTH));
        assert_eq!(check(2000), Err(AUTH));
    }
}
