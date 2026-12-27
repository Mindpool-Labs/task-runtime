// SPDX-License-Identifier: Apache-2.0
//! Unmodified oags-browser-guard v0.1.0 vectors from spec/vectors.

use serde_json::Value;
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::{base64::standard_encode, browser_guard_v1::*, canonical};

const GRANT: &str = include_str!("oags_browser_v1/grant_v1.json");
const APPROVAL: &str = include_str!("oags_browser_v1/approval_v1.json");

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn hello() -> BrowserHello {
    BrowserHello::new(&key(2).verifying_key(), [1; 16])
}
fn vector(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap()
}
fn grant() -> BrowserGrantV1 {
    serde_json::from_value(vector(GRANT)["object"].clone()).unwrap()
}
fn approval() -> BrowserApprovalV1 {
    serde_json::from_value(vector(APPROVAL)["object"].clone()).unwrap()
}

#[test]
fn signed_bytes_match_v010() {
    let g = grant();
    let a = approval();
    assert_eq!(
        a.action_digest,
        Digest::sha256(&canonical::bytes(&vector(APPROVAL)["action"]).unwrap())
    );
    for (raw, preimage, bytes, digest) in [
        (
            GRANT,
            g.preimage().unwrap(),
            canonical::bytes(&g).unwrap(),
            g.digest().unwrap(),
        ),
        (
            APPROVAL,
            a.preimage().unwrap(),
            canonical::bytes(&a).unwrap(),
            a.digest().unwrap(),
        ),
    ] {
        let v = vector(raw);
        assert_eq!(standard_encode(&preimage), v["preimage_b64"]);
        assert_eq!(standard_encode(&bytes), v["canonical_b64"]);
        assert_eq!(digest.to_string(), v["digest"]);
        assert_eq!(
            standard_encode(&key(1).sign(&preimage).to_bytes()),
            v["object"]["signature_b64"]
        );
    }
    let mut log =
        IntentCheckpointLog::accept(g, &hello(), "issuer-1", key(1).verifying_key(), now(1010))
            .unwrap();
    assert_eq!(log.remaining_ms(now(1010)).unwrap(), 290_000);
    log.authorize(&a, "pause-1", &a.action_digest, now(1010))
        .unwrap();
}
fn now(t: u64) -> BrowserTime {
    BrowserTime {
        unix: t,
        monotonic_ms: t * 1000,
    }
}

use task_runtime_core::{
    browser_authority::{HardwareAssertionEnvelope, HardwareAssertionPurpose},
    digest::Digest,
    reason::ReasonCode,
};

fn policy() -> GrantPolicy {
    let g = grant();
    GrantPolicy {
        grant_id: g.grant_id,
        issuer_kid: g.issuer_kid,
        allowed_origins: g.allowed_origins,
        allowed_subresource_origins: g.allowed_subresource_origins,
        allowed_read_path_prefixes: g.allowed_read_path_prefixes,
        allowed_ip_cidrs: g.allowed_ip_cidrs,
        allowed_actions: g.allowed_actions,
        max_tool_calls: 4,
        max_navigations: 1,
        max_mutations: 1,
        max_snapshot_bytes: 65536,
        issued_at_unix: 1000,
        max_session_duration_secs: 300,
        allow_screenshots: false,
    }
}
fn accept(g: BrowserGrantV1, t: u64) -> Result<IntentCheckpointLog, ReasonCode> {
    IntentCheckpointLog::accept(g, &hello(), "issuer-1", key(1).verifying_key(), now(t))
}
fn authorize(
    log: &mut IntentCheckpointLog,
    a: &BrowserApprovalV1,
    t: u64,
) -> Result<(), ReasonCode> {
    log.authorize(a, "pause-1", &approval().action_digest, now(t))
}
#[test]
fn hardware_mint_matches_both_vectors() {
    let g = mint_browser_grant(&hello(), policy(), &key(1)).unwrap();
    assert_eq!(g, grant());
    let mut log = accept(g, 1010).unwrap();
    let draft = log
        .prepare(
            ApprovalRequest {
                approval_id: "a1".into(),
                nonce: "jti-1".into(),
                pause_handle: "pause-1".into(),
                action_digest: approval().action_digest,
                approved_at_unix: 1010,
                expires_at_unix: 1070,
            },
            now(1010),
        )
        .unwrap();
    let operator = Approver {
        principal_id: "alice".into(),
        key: key(3).verifying_key(),
    };
    let mut proof = HardwareAssertionEnvelope {
        purpose: HardwareAssertionPurpose::HeldMutationApproval,
        principal_id: "alice".into(),
        unit_id: "g1".into(),
        target_id: "pause-1".into(),
        challenge: draft.challenge().unwrap(),
        exp_unix: 1070,
        user_verified: true,
        signature_base64: String::new(),
    };
    proof.signature_base64 = standard_encode(&key(3).sign(&proof.signing_bytes()).to_bytes());
    let mut altered = draft.clone();
    altered.nonce.push('2');
    assert!(
        mint_browser_approval(&mut log, altered, &operator, &proof, &key(1), now(1010)).is_err()
    );
    let mut bad = proof.clone();
    bad.user_verified = false;
    bad.signature_base64 = standard_encode(&key(3).sign(&bad.signing_bytes()).to_bytes());
    assert!(
        mint_browser_approval(&mut log, draft.clone(), &operator, &bad, &key(1), now(1010))
            .is_err()
    );
    assert_eq!(
        mint_browser_approval(&mut log, draft, &operator, &proof, &key(1), now(1010)).unwrap(),
        approval()
    );
}
#[test]
fn rejects_ambiguous_wire_records() {
    for (raw, parse) in [
        (
            GRANT,
            (|b: &[u8]| BrowserGrantV1::parse(b).is_ok()) as fn(&[u8]) -> bool,
        ),
        (APPROVAL, |b: &[u8]| BrowserApprovalV1::parse(b).is_ok()),
    ] {
        let mut v = vector(raw)["object"].take();
        assert!(parse(v.to_string().as_bytes()));
        let array: Vec<_> = v.as_object().unwrap().values().collect();
        assert!(!parse(&serde_json::to_vec(&array).unwrap()));
        for (k, _) in v.as_object().unwrap() {
            let mut x = v.clone();
            x[k] = Value::Null;
            assert!(!parse(x.to_string().as_bytes()));
            x.as_object_mut().unwrap().remove(k);
            assert!(!parse(x.to_string().as_bytes()));
        }
        let text = v.to_string();
        for number in ["1.0", "1e2", "-0", "9007199254740992"] {
            assert!(!parse(
                text.replace(v["expires_at_unix"].to_string().as_str(), number)
                    .as_bytes()
            ));
        }
        assert!(!parse(
            text.replacen('{', r#"{"sch\u0065ma":"duplicate","#, 1)
                .as_bytes()
        ));
        v["extra"] = Value::Null;
        assert!(!parse(v.to_string().as_bytes()));
    }
}
fn wrong_domain(domain: &[u8], bytes: Vec<u8>) -> String {
    let (_, body) = bytes.split_at(bytes.iter().position(|b| *b == 0).unwrap());
    standard_encode(&key(1).sign(&[domain, body].concat()).to_bytes())
}
#[test]
fn rejects_tampering_wrong_domain_audience_and_expiry() {
    let mut g = grant();
    g.max_tool_calls += 1;
    assert!(accept(g, 1010).is_err());
    let mut g = grant();
    g.signature_b64 = wrong_domain(b"oags:browser-grant:v1", g.preimage().unwrap());
    assert!(accept(g, 1010).is_err());
    let mut h = hello();
    h.audience_sha256 = Digest::sha256(b"wrong");
    assert!(mint_browser_grant(&h, policy(), &key(1)).is_err());
    assert!(IntentCheckpointLog::accept(
        grant(),
        &BrowserHello::new(&key(4).verifying_key(), [1; 16]),
        "issuer-1",
        key(1).verifying_key(),
        now(1010)
    )
    .is_err());
    assert!(accept(grant(), 1300).is_err());
    assert!(accept(grant(), 969).is_err());
    let mut log = accept(grant(), 1010).unwrap();
    let mut a = approval();
    a.signature_b64 = wrong_domain(b"oags:browser-approval:v1", a.preimage().unwrap());
    assert!(authorize(&mut log, &a, 1010).is_err());
    let mut a = approval();
    a.nonce.push('2');
    assert!(authorize(&mut log, &a, 1010).is_err());
    assert!(log
        .authorize(&approval(), "pause-2", &a.action_digest, now(1010))
        .is_err());
    assert!(log
        .authorize(&approval(), "pause-1", &Digest::sha256(b"other"), now(1010))
        .is_err());
    assert!(authorize(&mut log, &approval(), 1070).is_err());
}
struct Store(bool, Vec<String>);
impl CheckpointStore for Store {
    fn append_and_sync(&mut self, r: &IntentCheckpointRecord) -> Result<(), ReasonCode> {
        if !self.0 {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.1.push(r.approval_nonce.clone());
        Ok(())
    }
}
const LEDGER: &str = include_str!("oags_browser_v1/ledger_chain_v1.json");

fn head() -> Digest {
    serde_json::from_value(vector(LEDGER)[1]["digest"].clone()).unwrap()
}

#[test]
fn checkpoint_pins_the_signed_intent_in_the_reference_chain() {
    let chain = vector(LEDGER);
    let records = chain.as_array().unwrap();
    assert_eq!(records.len(), 3);
    let genesis = &records[0]["object"];
    assert_eq!(genesis["session_pubkey_b64"], hello().session_pubkey_b64);
    assert_eq!(genesis["grant"], vector(GRANT)["object"]);
    assert_eq!(
        genesis["grant_sha256"],
        grant().digest().unwrap().to_string()
    );
    let intent = &records[1]["object"];
    assert_eq!(intent["outcome"], "intent");
    assert_eq!(intent["approval"], vector(APPROVAL)["object"]);
    assert_eq!(
        intent["action_digest"],
        approval().action_digest.to_string()
    );
    let executed = &records[2]["object"];
    assert_eq!(executed["outcome"], "executed");
    assert_eq!(executed["action_digest"], intent["action_digest"]);
    assert_eq!(executed["tool_call_id"], intent["tool_call_id"]);
    let mut previous = Value::Null;
    for (seq, wrapper) in records.iter().enumerate() {
        let mut object = wrapper["object"].clone();
        assert_eq!(object["seq"], seq);
        assert_eq!(object["prev_receipt_sha256"], previous);
        let bytes = canonical::bytes(&object).unwrap();
        assert_eq!(standard_encode(&bytes), wrapper["canonical_b64"]);
        assert_eq!(Digest::sha256(&bytes).to_string(), wrapper["digest"]);
        let signature = object
            .as_object_mut()
            .unwrap()
            .remove("signature_b64")
            .unwrap();
        let domain = if seq == 0 {
            "oags.browser.genesis.v1"
        } else {
            "oags.browser.receipt.v1"
        };
        let mut preimage = format!("{domain}\0").into_bytes();
        preimage.extend(canonical::bytes(&object).unwrap());
        assert_eq!(standard_encode(&preimage), wrapper["preimage_b64"]);
        assert_eq!(
            standard_encode(&key(2).sign(&preimage).to_bytes()),
            signature
        );
        previous = wrapper["digest"].clone();
    }
}

#[test]
fn requires_exactly_one_durable_checkpoint() {
    let mut log = accept(grant(), 1010).unwrap();
    let mut store = Store(true, vec![]);
    assert!(log
        .checkpoint(1, head(), &mut store, || Ok(now(1010)))
        .is_err());
    authorize(&mut log, &approval(), 1010).unwrap();
    let r = log
        .checkpoint(1, head(), &mut store, || Ok(now(1010)))
        .unwrap();
    assert_eq!(r.head_digest, head());
    assert_eq!(r.session_id, hello().session_nonce);
    assert_eq!(r.action_hash, approval().action_digest);
    assert_eq!(
        authorize(&mut log, &approval(), 1010),
        Err(ReasonCode::ApprovalConsumed)
    );
    assert!(log
        .checkpoint(1, head(), &mut store, || Ok(now(1010)))
        .is_err());
    assert_eq!(store.1, ["jti-1"]);
}
#[test]
fn sync_failure_or_expiry_during_sync_never_returns_an_ack() {
    for succeeds in [false, true] {
        let mut log = accept(grant(), 1010).unwrap();
        authorize(&mut log, &approval(), 1010).unwrap();
        let mut store = Store(succeeds, vec![]);
        let mut samples = [
            now(1010),
            BrowserTime {
                unix: 1011,
                monotonic_ms: 1070000,
            },
        ]
        .into_iter();
        let result = log.checkpoint(1, head(), &mut store, || Ok(samples.next().unwrap()));
        assert_eq!(
            result,
            Err(if succeeds {
                ReasonCode::ApprovalExpired
            } else {
                ReasonCode::DependencyUnavailable
            })
        );
        assert!(log
            .checkpoint(1, head(), &mut store, || Ok(now(1010)))
            .is_err());
    }
}
#[test]
fn validates_scope_before_signing() {
    for origin in [
        "http://example.org",
        "https://example.org/",
        "https://EXAMPLE.org",
        "https://example.org:443",
        "https://127.0.0.1",
        "https://[::1]",
        "https://10.2.0.1",
        "https://0x7f000001",
    ] {
        let mut p = policy();
        p.allowed_origins = vec![origin.into()];
        assert!(
            mint_browser_grant(&hello(), p, &key(1)).is_err(),
            "{origin}"
        );
    }
    for cidr in ["10.1.2.3/16", "0.0.0.0/0", "fc00::/6", "192.168.1.0/33"] {
        let mut p = policy();
        p.allowed_ip_cidrs = vec![cidr.into()];
        assert!(mint_browser_grant(&hello(), p, &key(1)).is_err());
    }
    let mut p = policy();
    p.allowed_origins = vec!["https://10.1.2.3".into()];
    p.allow_screenshots = true;
    assert!(mint_browser_grant(&hello(), p, &key(1))
        .unwrap()
        .allowed_actions
        .contains(&"browser.screenshot".into()));
}

#[test]
fn mapped_literals_use_url_serialization_and_ipv4_policy() {
    for (origin, allowed) in [
        ("https://[::ffff:808:808]", true),
        ("https://[::ffff:8.8.8.8]", false),
        ("https://[::ffff:7f00:1]", false),
        ("https://[::ffff:a01:203]", true),
        ("https://[::ffff:a02:203]", false),
    ] {
        let mut p = policy();
        p.allowed_origins = vec![origin.into()];
        assert_eq!(
            mint_browser_grant(&hello(), p, &key(1)).is_ok(),
            allowed,
            "{origin}"
        );
    }
}

#[test]
fn fresh_nonce_cannot_release_the_same_pause_twice() {
    let mut p = policy();
    p.max_mutations = 2;
    let g = mint_browser_grant(&hello(), p, &key(1)).unwrap();
    let mut a = approval();
    a.grant_sha256 = g.digest().unwrap();
    let mut log = accept(g, 1010).unwrap();
    let mut store = Store(true, vec![]);
    a.signature_b64 = standard_encode(&key(1).sign(&a.preimage().unwrap()).to_bytes());
    authorize(&mut log, &a, 1010).unwrap();
    log.checkpoint(1, head(), &mut store, || Ok(now(1010)))
        .unwrap();
    a.nonce = "fresh".into();
    a.signature_b64 = standard_encode(&key(1).sign(&a.preimage().unwrap()).to_bytes());
    assert_eq!(
        authorize(&mut log, &a, 1010),
        Err(ReasonCode::ApprovalConsumed)
    );
}
