use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdmitRequest {
    peer_cert_thumbprint_hex: String,
    #[serde(default)]
    tenant_id: Option<String>,
    unit_id: String,
    workspace_task_id: String,
    target_host_id: String,
    content_commitment_sha256: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Admission {
    peer_cert_thumbprint_hex: String,
    tenant_id: String,
    unit_id: String,
    workspace_task_id: String,
    target_host_id: String,
    content_commitment_sha256: String,
}
impl Admission {
    fn allowed(&self, e: &Enrollment) -> bool {
        self.tenant_id == e.tenant_id
            && is_valid_sha256_hex(&self.peer_cert_thumbprint_hex)
            && is_valid_sha256_hex(&self.content_commitment_sha256)
            && [&self.unit_id, &self.target_host_id, &self.workspace_task_id]
                .iter()
                .all(|s| is_valid_id(s))
            && e.grants.iter().any(|g| {
                g.peer_cert_thumbprint_hex == self.peer_cert_thumbprint_hex
                    && g.unit_id == self.unit_id
                    && g.tasks.contains(self)
            })
    }
    fn same_key(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id && self.workspace_task_id == other.workspace_task_id
    }
    pub(super) fn aad_sha256(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"neuronedge:workspace:hpke:aad:v1\0");
        for field in [&self.tenant_id, &self.unit_id, &self.target_host_id] {
            hash.update(field.as_bytes());
            hash.update([0]);
        }
        hash.update(self.content_commitment_sha256.as_bytes());
        hex::encode(hash.finalize())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    unit_id: String,
    content_commitment_sha256: String,
    attachment_count: u64,
    target_host_id: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version: String,
    enc_base64: String,
    ciphertext_base64: String,
    aad_sha256: String,
    enclave_hpke_key_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SealedWorkspaceTaskV1 {
    class_m_dispatch: Dispatch,
    vpc_hpke_envelope: Envelope,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Commit {
    pub reservation_id: String,
    sealed_workspace_task: SealedWorkspaceTaskV1,
}
impl Commit {
    pub fn validate(&self) -> Result<()> {
        let env = &self.sealed_workspace_task.vpc_hpke_envelope;
        let dispatch = &self.sealed_workspace_task.class_m_dispatch;
        ensure(
            dispatch.attachment_count <= MAX_SAFE_JSON_INT
                && env.schema_version == "workspace.hpke-payload.v1"
                && is_valid_sha256_hex(&env.enclave_hpke_key_sha256)
                && env.enc_base64.len() == 44
                && standard_decode(&env.enc_base64).is_ok_and(|v| v.len() == 32)
                && env.ciphertext_base64.len() <= 8 * 1024 * 1024,
            BAD,
        )?;
        let n = standard_decode(&env.ciphertext_base64)
            .map_err(|_| BAD)?
            .len();
        // Bound decoded ciphertext to match the 8 MiB base64 cap (up to 4 MiB raw
        // attachments base64-encoded inside JSON plaintext + prompt + AES-GCM tag).
        ensure((16..=6 * 1024 * 1024).contains(&n), BAD)
    }
}
struct Reservation {
    task: Admission,
    relay: String,
    revision: u64,
    until: Instant,
}
impl Reservation {
    fn active(&self, p: &Policy, t: Instant) -> bool {
        t < self.until
            && p.relay(&self.relay)
                .is_ok_and(|e| e.policy_rev == self.revision && self.task.allowed(e))
    }
}
#[derive(Default)]
pub(super) struct Workspace {
    sending: Option<Admission>,
    pending: HashMap<String, Reservation>,
    early: VecDeque<(Reservation, Arc<SealedWorkspaceTaskV1>)>,
}
impl Workspace {
    pub fn owns(&self, id: &str, relay: &str) -> bool {
        self.pending.get(id).is_some_and(|r| r.relay == relay)
    }
    pub fn tick(&mut self, p: &Policy, t: Instant) {
        self.pending.retain(|_, r| r.active(p, t));
        self.early.retain(|(r, _)| r.active(p, t));
    }
    pub fn ready(&mut self, p: &Policy) -> Option<(Admission, Arc<SealedWorkspaceTaskV1>)> {
        let index = self.early.iter().position(|(r, _)| {
            r.active(p, Instant::now()) && p.workspace_task_dispatched.contains(&r.task)
        })?;
        self.early.rotate_left(index + 1);
        let (r, s) = self.early.back()?;
        Some((r.task.clone(), s.clone()))
    }
    // Pin the task key while the host can acknowledge a complete record.
    pub fn begin_delivery(
        &mut self,
        p: &Policy,
        task: &Admission,
        sealed: &Arc<SealedWorkspaceTaskV1>,
    ) -> bool {
        if self.sending.is_some()
            || !p.workspace_task_dispatched.contains(task)
            || !self.early.iter().any(|(r, s)| {
                Arc::ptr_eq(s, sealed) && r.task == *task && r.active(p, Instant::now())
            })
        {
            return false;
        }
        self.sending = Some(task.clone());
        true
    }
    pub fn finish_delivery(&mut self, acknowledged: bool, ledger: &AuthorityLedger) {
        if let Some(task) = self.sending.take() {
            if acknowledged
                && ledger
                    .commit(&task.tenant_id, &task.workspace_task_id)
                    .is_ok()
            {
                self.early.retain(|(r, _)| !r.task.same_key(&task));
            }
        }
    }
    pub fn admit(
        &mut self,
        e: &Enrollment,
        req: AdmitRequest,
        t: Instant,
        ledger: &AuthorityLedger,
    ) -> Result<Value> {
        if let Some(ref tenant) = req.tenant_id {
            ensure(tenant == &e.tenant_id, DENIED)?;
        }
        let a = Admission {
            peer_cert_thumbprint_hex: req.peer_cert_thumbprint_hex,
            tenant_id: e.tenant_id.clone(),
            unit_id: req.unit_id,
            workspace_task_id: req.workspace_task_id,
            target_host_id: req.target_host_id,
            content_commitment_sha256: req.content_commitment_sha256,
        };
        ensure(a.allowed(e), DENIED)?;
        ensure(
            !ledger
                .committed(&a.tenant_id, &a.workspace_task_id)
                .map_err(|_| BUSY)?
                && !self.pending.values().any(|r| r.task.same_key(&a))
                && !self.early.iter().any(|(r, _)| r.task.same_key(&a))
                && !self.sending.as_ref().is_some_and(|task| task.same_key(&a)),
            StatusCode::CONFLICT,
        )?;
        ensure(self.pending.len() < LIMIT, BUSY)?;
        let id = random_id()?;
        self.pending.insert(
            id.clone(),
            Reservation {
                task: a,
                relay: e.relay_cert_sha256.clone(),
                revision: e.policy_rev,
                until: t + Duration::from_secs(30),
            },
        );
        Ok(json!({"reservation_id":id,"expires_in_seconds":30}))
    }
    pub fn release(&mut self, id: &str, relay: &str) {
        if self.pending.get(id).is_some_and(|r| r.relay == relay) {
            self.pending.remove(id);
        }
    }
    pub fn commit(
        &mut self,
        p: &Policy,
        relay: &str,
        c: Commit,
        t: Instant,
        ledger: &AuthorityLedger,
    ) -> Result<Value> {
        let id = &c.reservation_id;
        let r = self
            .pending
            .get(id)
            .filter(|r| r.relay == relay)
            .ok_or(DENIED)?;
        let a = &r.task;
        let s = c.sealed_workspace_task;
        let d = &s.class_m_dispatch;
        let aad = a.aad_sha256();
        let valid = r.active(p, t)
            && d.unit_id == a.unit_id
            && d.target_host_id == a.target_host_id
            && d.content_commitment_sha256 == a.content_commitment_sha256
            && s.vpc_hpke_envelope.aad_sha256 == aad;
        let ready = p.workspace_task_dispatched.contains(a);
        let mut r = self.pending.remove(id).ok_or(DENIED)?;
        ensure(valid, DENIED)?;
        ensure(self.early.len() < 32, BUSY)?;

        ensure(
            !ledger
                .committed(&r.task.tenant_id, &r.task.workspace_task_id)
                .map_err(|_| BUSY)?,
            StatusCode::CONFLICT,
        )?;
        r.until = t + Duration::from_secs(120);
        self.early.push_back((r, Arc::new(s)));
        Ok(json!({"status":if ready{"committed"}else{"queued"}}))
    }
}
