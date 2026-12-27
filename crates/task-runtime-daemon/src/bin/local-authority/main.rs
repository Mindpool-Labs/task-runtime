//! Local mTLS authority. The trusted host atomically replaces a JSON policy snapshot.
//! Each relay certificate selects one tenant. Only active grants appear in the snapshot.
//! Remove a grant to revoke it, or increment policy_rev to invalidate live sessions.
//! The peer thumbprint identifies the operator seen by the enrolled relay.
//!
//! POST paths under /v1/local accept strict JSON. Redeem takes descriptor and
//! peer_cert_thumbprint_hex. Heartbeat and end take the returned unit_id, jti and
//! lease_generation. Commit takes reservation_id and sealed_workspace_task. Send
//! X-Reservation-Id with the same ID before the body so cancellation can release it.
//! HPKE v1 AAD uses the domain prefix and the admitted tenant, unit, host and
//! content commitment, separated by NUL bytes. The host deduplicates by tenant
//! and task ID across retries, including lost acknowledgements.
//!
//! Run one authority per private ledger and socket directory. Both host sockets
//! accept one JSON line per connection and answer OK followed by a newline after
//! durable, idempotent processing. Teardown sends a lease key. Task delivery sends
//! [admission, sealed_workspace_task]. Ignore incomplete lines. The host must also
//! stop access on loss of the authority or expiry of the heartbeat timeout.
#![forbid(unsafe_code)]
mod act;
#[cfg(test)]
mod tests;
mod transport;
mod workspace;

use clap::Parser;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use task_runtime_core::ed25519::{SigningKey, VerifyingKey};
use task_runtime_core::{base64::standard_decode, canonical, workspace_coord::*};
use task_runtime_store::local_authority::AuthorityLedger;
use workspace::{Admission, Workspace};

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const LIMIT: usize = 1024;

fn ensure(ok: bool, error: StatusCode) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}
fn digest(s: &str) -> Result<[u8; 32]> {
    ensure(is_valid_sha256_hex(s), BAD)?;
    let mut out = [0; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| BAD)?;
    Ok(out)
}
fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| BAD)
}
fn random_id() -> Result<String> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| BUSY)?;
    Ok(hex::encode(bytes))
}

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8444")]
    bind: String,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    client_ca: PathBuf,
    /// Raw 32-byte Ed25519 seed, mode 0400.
    #[arg(long)]
    signing_seed: PathBuf,
    #[arg(long)]
    policy: PathBuf,
    /// Absolute path to a persistent SQLite file in a private directory.
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    teardown_socket: PathBuf,
    #[arg(long)]
    task_socket: PathBuf,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Policy {
    relays: Vec<Enrollment>,
    workspace_task_dispatched: Vec<Admission>,
}
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    relay_cert_sha256: String,
    tenant_id: String,
    relay_origin: String,
    server_spki_sha256: String,
    policy_rev: u64,
    tee_policy_sha256: String,
    pinned_attested_key_sha256: String,
    takeover_public_key_hex: String,
    grants: Vec<Grant>,
}
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Grant {
    peer_cert_thumbprint_hex: String,
    principal_id: String,
    unit_id: String,
    enclave_id: String,
    approvals: Vec<String>,
    tasks: Vec<Admission>,
    takeover: bool,
}
impl Policy {
    fn relay(&self, id: &str) -> Result<&Enrollment> {
        let mut it = self.relays.iter().filter(|e| e.relay_cert_sha256 == id);
        let e = it.next().ok_or(DENIED)?;
        ensure(
            it.next().is_none()
                && is_valid_id(&e.tenant_id)
                && e.relay_origin.starts_with("https://")
                && e.policy_rev <= MAX_SAFE_JSON_INT,
            DENIED,
        )?;
        Ok(e)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redeem {
    descriptor: SignedTakeoverDescriptorV1,
    peer_cert_thumbprint_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    approval_id: String,
    peer_cert_thumbprint_hex: String,
}
#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct LeaseKey {
    unit_id: String,
    jti: String,
    lease_generation: u64,
}
struct Lease {
    key: LeaseKey,
    relay: String,
    revision: u64,
    issuer: String,
    descriptor: SignedTakeoverDescriptorV1,
    deadline: Instant,
    hard_deadline: Instant,
    expires_unix: u64,
    heartbeat_until: u64,
}
fn live(e: &Enrollment, d: &SignedTakeoverDescriptorV1) -> bool {
    e.tenant_id == d.tenant_id
        && e.relay_origin == d.relay_aud
        && e.grants.iter().any(|g| {
            g.takeover
                && g.principal_id == d.principal_id
                && g.peer_cert_thumbprint_hex == d.client_key_thumbprint
                && g.unit_id == d.unit_id
                && g.enclave_id == d.enclave_id
        })
}
struct State {
    key: SigningKey,
    ledger: AuthorityLedger,
    generation: u64,
    leases: HashMap<String, Lease>,
    rates: HashMap<String, VecDeque<Instant>>,
    workspace: Workspace,
    stopping: VecDeque<LeaseKey>,
    stop_requested: Arc<tokio::sync::Notify>,
    high_water: u64,
}
impl State {
    fn new(key: SigningKey, ledger: AuthorityLedger) -> std::io::Result<Self> {
        let (generation, high_water) = ledger.clock().map_err(std::io::Error::other)?;
        let stopping = ledger
            .outstanding()
            .map_err(std::io::Error::other)?
            .iter()
            .map(|v| serde_json::from_str(v))
            .collect::<serde_json::Result<_>>()?;
        Ok(Self {
            key,
            ledger,
            generation,
            high_water,
            stopping,
            stop_requested: Arc::default(),
            leases: HashMap::new(),
            rates: HashMap::new(),
            workspace: Workspace::default(),
        })
    }
    fn stop(&mut self, id: &str) {
        if let Some(l) = self.leases.remove(id) {
            self.stopping.push_back(l.key);
            self.stop_requested.notify_one();
        }
    }
    fn tick(&mut self, p: &Policy, now: u64, t: Instant) {
        self.high_water = self.high_water.max(now);
        let expired: Vec<_> = self
            .leases
            .iter()
            .filter(|(_, l)| {
                t >= l.deadline
                    || now >= l.expires_unix
                    || now >= l.heartbeat_until
                    || now < self.high_water
                    || !p.relay(&l.relay).is_ok_and(|e| {
                        e.policy_rev == l.revision
                            && live(e, &l.descriptor)
                            && e.takeover_public_key_hex == l.issuer
                    })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.stop(&id);
        }
        self.workspace.tick(p, t);
        self.rates.retain(|_, q| {
            while q
                .front()
                .is_some_and(|start| t.duration_since(*start) >= Duration::from_secs(60))
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
    fn request(
        &mut self,
        p: &Policy,
        relay: &str,
        path: &str,
        body: &[u8],
        now: u64,
        t: Instant,
    ) -> Result<Value> {
        self.tick(p, now, t);
        ensure(now >= self.high_water && now <= MAX_SAFE_JSON_INT, BUSY)?;
        if matches!(path, "takeover/heartbeat" | "takeover/end") {
            let k: LeaseKey = parse(body)?;
            ensure(k.lease_generation <= MAX_SAFE_JSON_INT, BAD)?;
            if let Some(l) = self
                .leases
                .get_mut(&k.jti)
                .filter(|l| l.key == k && l.relay == relay && t < l.deadline)
            {
                if path == "takeover/end" {
                    self.stop(&k.jti);
                } else {
                    l.deadline = (t + Duration::from_secs(10)).min(l.hard_deadline);
                    l.heartbeat_until = now + 10;
                    return Ok(json!({"status":"active"}));
                }
            }
            return Ok(json!({"status":"terminated"}));
        }
        if path == "approvals/authorize" {
            let a: Approval = parse(body).map_err(|_| MISSING)?;
            let e = p.relay(relay).map_err(|_| MISSING)?;
            ensure(
                is_valid_sha256_hex(&a.peer_cert_thumbprint_hex)
                    && is_valid_id(&a.approval_id)
                    && e.grants.iter().any(|g| {
                        g.peer_cert_thumbprint_hex == a.peer_cert_thumbprint_hex
                            && g.approvals.contains(&a.approval_id)
                    }),
                MISSING,
            )?;
            return Ok(json!({"authorized":true}));
        }
        let e = p.relay(relay)?;
        match path {
            "act/vouch" => {
                ensure(
                    self.rates.len() < LIMIT || self.rates.contains_key(relay),
                    StatusCode::TOO_MANY_REQUESTS,
                )?;
                let q = self.rates.entry(relay.into()).or_default();
                ensure(q.len() < 60, StatusCode::TOO_MANY_REQUESTS)?;
                q.push_back(t);
                act::vouch(parse(body)?, e, &self.key, now)
            }
            "takeover/redeem" => {
                let r: Redeem = parse(body)?;
                let d = r.descriptor;
                ensure(
                    live(e, &d) && r.peer_cert_thumbprint_hex == d.client_key_thumbprint,
                    DENIED,
                )?;
                ensure(
                    self.generation < MAX_SAFE_JSON_INT
                        && self.leases.len() + self.stopping.len() < LIMIT
                        && !self.leases.contains_key(&d.jti),
                    BUSY,
                )?;
                ensure(now <= MAX_SAFE_JSON_INT - 900, BUSY)?;
                let expires_unix = now + 900;
                let generation = self.generation + 1;
                // The core verifier consumes only a temporary guard. The durable
                // transaction below is the authority for cross-request replay.
                verify(e, &d, now, &mut TakeoverJtiGuard::new())?;
                let token = json!({
                    "unit_id": d.unit_id,
                    "jti": d.jti,
                    "lease_generation": generation,
                    "nonce": random_id()?,
                })
                .to_string();
                let key = LeaseKey {
                    unit_id: d.unit_id.clone(),
                    jti: d.jti.clone(),
                    lease_generation: generation,
                };
                ensure(
                    self.ledger
                        .redeem(
                            &d.jti,
                            d.exp_unix,
                            now,
                            generation,
                            &serde_json::to_string(&key).map_err(|_| BUSY)?,
                        )
                        .map_err(|_| BUSY)?,
                    DENIED,
                )?;
                self.generation = generation;
                let response = json!({
                    "enclave_id": d.enclave_id,
                    "unit_id": d.unit_id,
                    "jti": d.jti,
                    "lease_generation": generation,
                    "lease_token_json": token,
                    "exp_unix": expires_unix,
                    "heartbeat_interval_ms": 5000,
                    "heartbeat_timeout_ms": 10000,
                });
                self.leases.insert(
                    d.jti.clone(),
                    Lease {
                        key,
                        relay: relay.into(),
                        revision: e.policy_rev,
                        issuer: e.takeover_public_key_hex.clone(),
                        descriptor: d,
                        deadline: t + Duration::from_secs(10),
                        hard_deadline: t + Duration::from_secs(900),
                        expires_unix,
                        heartbeat_until: now + 10,
                    },
                );
                Ok(response)
            }
            "workspace/admit" => self.workspace.admit(e, parse(body)?, t, &self.ledger),
            _ => Err(MISSING),
        }
    }
}
fn verify(
    e: &Enrollment,
    d: &SignedTakeoverDescriptorV1,
    now: u64,
    guard: &mut TakeoverJtiGuard,
) -> Result<()> {
    let vk = VerifyingKey::from_bytes(&digest(&e.takeover_public_key_hex)?).map_err(|_| DENIED)?;
    let ctx = TakeoverVerificationContext {
        takeover_request_id: d.takeover_request_id.clone(),
        tenant_id: e.tenant_id.clone(),
        principal_id: d.principal_id.clone(),
        unit_id: d.unit_id.clone(),
        enclave_id: d.enclave_id.clone(),
        relay_aud: e.relay_origin.clone(),
        client_key_thumbprint: d.client_key_thumbprint.clone(),
        challenge: d.challenge.clone(),
        now_unix: now,
    };
    verify_takeover_descriptor(d, &vk, &ctx, guard).map_err(|_| DENIED)?;
    Ok(())
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    transport::serve(Args::parse()).await
}
