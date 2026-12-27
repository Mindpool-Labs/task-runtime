use super::*;
use subtle::ConstantTimeEq;
use task_runtime_core::base64::standard_encode;
use task_runtime_core::ed25519::Signer;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vouch {
    tls_exporter_cb_b64: String,
    client_nonce_b64: String,
    relay_origin: String,
    server_spki_sha256: String,
    peer_cert_thumbprint_hex: String,
}

#[derive(Serialize)]
struct ActAttestationPayloadV1 {
    #[serde(flatten)]
    request: Vouch,
    tier: &'static str,
    policy_rev: u64,
    tee_policy_sha256: String,
    pinned_attested_key_sha256: String,
    issued_at_unix: u64,
    expires_at_unix: u64,
    binding_digest_hex: String,
}

#[derive(Serialize)]
struct ActAttestationEnvelopeV1 {
    payload: ActAttestationPayloadV1,
    ed25519_signature_b64: String,
    hardware_evidence: (),
}

fn binding(p: &ActAttestationPayloadV1) -> Result<String> {
    let r = &p.request;
    let mut h = Sha256::new();
    h.update(b"neuronedge.act.v1.attest|");
    for text in [&r.tls_exporter_cb_b64, &r.client_nonce_b64] {
        let raw = standard_decode(text).map_err(|_| BAD)?;
        ensure(raw.len() == 32, BAD)?;
        h.update(raw);
    }
    for (text, a, b) in [
        (
            &*r.relay_origin,
            &r.server_spki_sha256,
            &r.peer_cert_thumbprint_hex,
        ),
        (p.tier, &p.tee_policy_sha256, &p.pinned_attested_key_sha256),
    ] {
        h.update(u16::try_from(text.len()).map_err(|_| BAD)?.to_be_bytes());
        h.update(text.as_bytes());
        h.update(digest(a)?);
        h.update(digest(b)?);
    }
    for n in [p.policy_rev, p.issued_at_unix, p.expires_at_unix] {
        ensure(n <= MAX_SAFE_JSON_INT, BAD)?;
        h.update(n.to_be_bytes());
    }
    Ok(hex::encode(h.finalize()))
}

pub(super) fn vouch(r: Vouch, e: &Enrollment, key: &SigningKey, now: u64) -> Result<Value> {
    let matches = digest(&r.server_spki_sha256)?.ct_eq(&digest(&e.server_spki_sha256)?)
        & Sha256::digest(&r.relay_origin)
            .as_slice()
            .ct_eq(&Sha256::digest(&e.relay_origin));
    ensure(matches.into(), DENIED)?;
    let mut payload = ActAttestationPayloadV1 {
        request: r,
        tier: "sovereign-local",
        policy_rev: e.policy_rev,
        tee_policy_sha256: e.tee_policy_sha256.clone(),
        pinned_attested_key_sha256: e.pinned_attested_key_sha256.clone(),
        issued_at_unix: now,
        expires_at_unix: now.checked_add(60).ok_or(BAD)?,
        binding_digest_hex: String::new(),
    };
    payload.binding_digest_hex = binding(&payload)?;
    let mut bytes = b"neuronedge.act.v1.sig|".to_vec();
    bytes.extend(canonical::bytes(&payload).map_err(|_| BAD)?);
    let signature = key.sign(&bytes);
    serde_json::to_value(ActAttestationEnvelopeV1 {
        payload,
        ed25519_signature_b64: standard_encode(&signature.to_bytes()),
        hardware_evidence: (),
    })
    .map_err(|_| BUSY)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_binding_vector() {
        let p = ActAttestationPayloadV1 {
            request: Vouch {
                tls_exporter_cb_b64: standard_encode(&[0x11; 32]),
                client_nonce_b64: standard_encode(&[0x22; 32]),
                relay_origin: "https://relay.example.internal".into(),
                server_spki_sha256: "33".repeat(32),
                peer_cert_thumbprint_hex: "44".repeat(32),
            },
            tier: "sovereign-local",
            tee_policy_sha256: "55".repeat(32),
            pinned_attested_key_sha256: "66".repeat(32),
            policy_rev: 42,
            issued_at_unix: 1766500000,
            expires_at_unix: 1766500060,
            binding_digest_hex: String::new(),
        };
        assert_eq!(
            binding(&p).unwrap(),
            "5848c0a8adb339434051d43dd304f862bd469a961b712e8764e0ac6ff3b29917"
        );
    }
}
