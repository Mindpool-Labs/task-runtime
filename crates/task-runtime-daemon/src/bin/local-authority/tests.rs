use super::*;
use task_runtime_core::base64::standard_encode;
const NOW: u64 = 1766500000;
pub(super) fn task() -> Value {
    json!({"peer_cert_thumbprint_hex":"44".repeat(32),"unit_id":"unit","tenant_id":"tenant","target_host_id":"host","workspace_task_id":"task","content_commitment_sha256":"aa".repeat(32)})
}
pub(super) fn setup() -> (State, Policy) {
    let key = SigningKey::from_bytes(&[42; 32]);
    let p = serde_json::from_value(policy_json(&key)).unwrap();
    (
        State::new(
            key,
            AuthorityLedger::open(std::path::Path::new(":memory:")).unwrap(),
        )
        .unwrap(),
        p,
    )
}
pub(super) fn policy_json(key: &SigningKey) -> Value {
    json!({
        "relays": [{
            "relay_cert_sha256": "relay",
            "tenant_id": "tenant",
            "relay_origin": "https://relay.example.com",
            "server_spki_sha256": "33".repeat(32),
            "policy_rev": 42,
            "tee_policy_sha256": "55".repeat(32),
            "pinned_attested_key_sha256": "66".repeat(32),
            "takeover_public_key_hex": hex::encode(key.verifying_key().as_bytes()),
            "grants": [{
                "peer_cert_thumbprint_hex": "44".repeat(32),
                "principal_id": "person",
                "unit_id": "unit",
                "enclave_id": "enclave",
                "approvals": ["approval"],
                "tasks": [task()],
                "takeover": true
            }]
        }],
        "workspace_task_dispatched": []
    })
}
pub(super) fn redeem(s: &State) -> Value {
    redeem_at(s, NOW)
}
pub(super) fn redeem_at(s: &State, now: u64) -> Value {
    let d = sign_takeover_descriptor(
        &s.key,
        &TakeoverDescriptorPayloadV1 {
            schema_version: TAKEOVER_DESCRIPTOR_SCHEMA_VERSION.into(),
            takeover_request_id: "request".into(),
            tenant_id: "tenant".into(),
            principal_id: "person".into(),
            unit_id: "unit".into(),
            enclave_id: "enclave".into(),
            relay_aud: "https://relay.example.com".into(),
            client_key_thumbprint: "44".repeat(32),
            challenge: "a".repeat(20),
            issued_at_unix: now,
            exp_unix: now + 60,
            jti: "unique".into(),
        },
    )
    .unwrap();
    json!({"descriptor":d,"peer_cert_thumbprint_hex":"44".repeat(32)})
}
fn call(s: &mut State, p: &Policy, path: &str, v: &Value, t: Instant) -> Result<Value> {
    s.request(p, "relay", path, &serde_json::to_vec(v).unwrap(), NOW, t)
}
#[test]
fn vouch_signature_pins_strict_json_and_sliding_window() {
    let (mut s, p) = setup();
    let t = Instant::now();
    let r = json!({"tls_exporter_cb_b64":standard_encode(&[17;32]),"client_nonce_b64":standard_encode(&[34;32]),"relay_origin":"https://relay.example.com","server_spki_sha256":"33".repeat(32),"peer_cert_thumbprint_hex":"44".repeat(32)});
    let path = "act/vouch";
    let v = call(&mut s, &p, path, &r, t).unwrap();
    let mut signed = b"neuronedge.act.v1.sig|".to_vec();
    signed.extend(canonical::bytes(&v["payload"]).unwrap());
    let sig = standard_decode(v["ed25519_signature_b64"].as_str().unwrap()).unwrap();
    s.key
        .verifying_key()
        .verify_strict(
            &signed,
            &task_runtime_core::ed25519::Signature::from_slice(&sig).unwrap(),
        )
        .unwrap();
    assert_eq!(v["hardware_evidence"], Value::Null);
    for (field, value, code) in [
        ("relay_origin", "https://other.example".to_string(), DENIED),
        ("server_spki_sha256", "77".repeat(32), DENIED),
        ("binding_digest_hex", "00".repeat(32), BAD),
    ] {
        let mut bad = r.clone();
        bad[field] = json!(value);
        assert_eq!(call(&mut s, &p, path, &bad, t), Err(code));
    }
    for _ in 4..60 {
        assert_eq!(call(&mut s, &p, path, &Value::Null, t), Err(BAD));
    }
    assert_eq!(
        call(&mut s, &p, path, &r, t),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(call(&mut s, &p, path, &r, t + Duration::from_secs(60)).is_ok());
}
#[test]
fn invalid_descriptors_do_not_consume_and_race_has_one_winner() {
    let (mut s, mut p) = setup();
    let t = Instant::now();
    let v = redeem(&s);
    let path = "takeover/redeem";
    for field in ["signature_base64", "tenant_id", "enclave_id", "relay_aud"] {
        let mut bad = v.clone();
        bad["descriptor"][field] = json!("invalid");
        assert!(call(&mut s, &p, path, &bad, t).is_err());
    }
    p.relays[0].grants[0].takeover = false;
    assert!(call(&mut s, &p, path, &v, t).is_err());
    p.relays[0].grants[0].takeover = true;
    let shared = Mutex::new(s);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| call(&mut shared.lock().unwrap(), &p, path, &v, t).is_ok()))
            .collect();
        assert_eq!(
            threads
                .into_iter()
                .map(|h| h.join().unwrap() as usize)
                .sum::<usize>(),
            1
        );
    });
}
#[test]
fn silent_and_revoked_leases_stop_once() {
    for revoke in [false, true] {
        let (mut s, mut p) = setup();
        let t = Instant::now();
        let v = redeem(&s);
        call(&mut s, &p, "takeover/redeem", &v, t).unwrap();
        let mut k = json!({"unit_id":"unit","jti":"unique","lease_generation":2});
        assert_eq!(
            call(&mut s, &p, "takeover/end", &k, t).unwrap()["status"],
            "terminated"
        );
        assert_eq!(s.stopping.len(), 0);
        k["lease_generation"] = json!(1);
        let later = if revoke {
            p.relays.clear();
            t
        } else {
            t + Duration::from_secs(10)
        };
        s.tick(&p, NOW, later);
        assert_eq!(s.stopping.len(), 1);
        for path in ["takeover/heartbeat", "takeover/end", "takeover/end"] {
            assert_eq!(
                call(&mut s, &p, path, &k, later).unwrap()["status"],
                "terminated"
            );
        }
        assert_eq!(s.stopping.len(), 1);
    }
}
#[test]
fn approvals_hide_absent_foreign_and_unauthorized() {
    let (mut s, mut p) = setup();
    let t = Instant::now();
    let path = "approvals/authorize";
    let a = json!({"approval_id":"approval","peer_cert_thumbprint_hex":"44".repeat(32)});
    assert!(call(&mut s, &p, path, &a, t).is_ok());
    for (field, value) in [
        ("approval_id", "absent".to_owned()),
        ("peer_cert_thumbprint_hex", "ff".repeat(32)),
    ] {
        let mut bad = a.clone();
        bad[field] = json!(value);
        assert_eq!(call(&mut s, &p, path, &bad, t), Err(MISSING));
    }
    p.relays.clear();
    assert_eq!(call(&mut s, &p, path, &a, t), Err(MISSING));
}
fn upload(id: &str, a: &Value) -> Value {
    json!({"reservation_id":id,"sealed_workspace_task":{
    "class_m_dispatch":{"unit_id":a["unit_id"],"content_commitment_sha256":a["content_commitment_sha256"],"target_host_id":a["target_host_id"],"attachment_count":1},
    "vpc_hpke_envelope":{"schema_version":"workspace.hpke-payload.v1","enc_base64":standard_encode(&[7;32]),"ciphertext_base64":standard_encode(&[3;64]),"aad_sha256":"6d50620a30f4dfd48abb3e369ce5cca98d59f3b9d5b90f90e3fc7e1629d3313c","enclave_hpke_key_sha256":"66".repeat(32)}
    }})
}
fn commit(s: &mut State, p: &Policy, v: &Value, t: Instant) -> Result<Value> {
    let c: workspace::Commit = serde_json::from_value(v.clone()).map_err(|_| BAD)?;
    c.validate()?;
    s.workspace.commit(p, "relay", c, t, &s.ledger)
}
#[test]
fn workspace_rejects_mismatch_and_replay_and_waits_for_feed() {
    let (mut s, mut p) = setup();
    let t = Instant::now();
    let a = task();
    let path = "workspace/admit";
    let mut foreign = a.clone();
    foreign["tenant_id"] = json!("other");
    assert_eq!(call(&mut s, &p, path, &foreign, t), Err(DENIED));
    let r = call(&mut s, &p, path, &a, t).unwrap();
    assert_eq!(call(&mut s, &p, path, &a, t), Err(StatusCode::CONFLICT));
    let mut v = upload(r["reservation_id"].as_str().unwrap(), &a);
    v["sealed_workspace_task"]["vpc_hpke_envelope"]["aad_sha256"] = json!("00".repeat(32));
    assert_eq!(commit(&mut s, &p, &v, t), Err(DENIED));
    let r = call(&mut s, &p, path, &a, t).unwrap();
    let v = upload(r["reservation_id"].as_str().unwrap(), &a);
    assert_eq!(commit(&mut s, &p, &v, t).unwrap()["status"], "queued");
    assert!(commit(&mut s, &p, &v, t).is_err());
    assert!(s.workspace.ready(&p).is_none());
    p.workspace_task_dispatched
        .push(serde_json::from_value(a.clone()).unwrap());
    let (task, sealed) = s.workspace.ready(&p).unwrap();
    assert!(s.workspace.begin_delivery(&p, &task, &sealed));
    s.workspace.finish_delivery(true, &s.ledger);
    assert!(s.ledger.committed("tenant", "task").unwrap());
    s.tick(&p, NOW, t + Duration::from_secs(120));
    assert!(s.workspace.ready(&p).is_none());
    assert_eq!(call(&mut s, &p, path, &a, t), Err(StatusCode::CONFLICT));
}
#[test]
fn queue_capacity_and_strict_nested_upload() {
    let (mut s, mut p) = setup();
    let t = Instant::now();
    for i in 0..33 {
        let mut a = task();
        a["workspace_task_id"] = json!(format!("task-{i}"));
        p.relays[0].grants[0]
            .tasks
            .push(serde_json::from_value(a.clone()).unwrap());
        let r = call(&mut s, &p, "workspace/admit", &a, t).unwrap();
        let mut v = upload(r["reservation_id"].as_str().unwrap(), &a);
        if i == 32 {
            assert_eq!(commit(&mut s, &p, &v, t), Err(BUSY));
        } else {
            assert!(commit(&mut s, &p, &v, t).is_ok());
        }
        v["sealed_workspace_task"]["class_m_dispatch"]["attachment_count"] =
            json!(MAX_SAFE_JSON_INT + 1);
        assert_eq!(commit(&mut s, &p, &v, t), Err(BAD));
        v["sealed_workspace_task"]["vpc_hpke_envelope"]["extra"] = json!(true);
        assert!(serde_json::from_value::<workspace::Commit>(v).is_err());
    }
}
#[test]
fn reopening_preserves_replay_and_recovers_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().canonicalize().unwrap().join("ledger");
    let (mut s, p) = setup();
    s.ledger = AuthorityLedger::open(&db).unwrap();
    let v = redeem(&s);
    let t = Instant::now();
    call(&mut s, &p, "takeover/redeem", &v, t).unwrap();
    assert!(s.ledger.commit("tenant", "task").unwrap());
    drop(s);
    let mut s = State::new(
        SigningKey::from_bytes(&[42; 32]),
        AuthorityLedger::open(&db).unwrap(),
    )
    .unwrap();
    assert_eq!(s.generation, 1);
    assert_eq!(s.stopping.len(), 1);
    assert_eq!(call(&mut s, &p, "takeover/redeem", &v, t), Err(DENIED));
    assert_eq!(
        call(&mut s, &p, "workspace/admit", &task(), t),
        Err(StatusCode::CONFLICT)
    );
}

#[test]
fn concurrent_commit_selects_one_winner() {
    let (mut s, p) = setup();
    let t = Instant::now();
    let a = task();
    let r = call(&mut s, &p, "workspace/admit", &a, t).unwrap();
    let v = upload(r["reservation_id"].as_str().unwrap(), &a);
    let shared = Mutex::new(s);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| commit(&mut shared.lock().unwrap(), &p, &v, t).is_ok()))
            .collect();
        assert_eq!(
            threads
                .into_iter()
                .map(|h| h.join().unwrap() as usize)
                .sum::<usize>(),
            1
        );
    });
}
#[test]
fn expired_reservations_and_oversized_ciphertext_fail_closed() {
    let (mut s, p) = setup();
    let t = Instant::now();
    let a = task();
    let r = call(&mut s, &p, "workspace/admit", &a, t).unwrap();
    let mut v = upload(r["reservation_id"].as_str().unwrap(), &a);
    assert_eq!(
        commit(&mut s, &p, &v, t + Duration::from_secs(30)),
        Err(DENIED)
    );
    v["sealed_workspace_task"]["vpc_hpke_envelope"]["ciphertext_base64"] =
        json!("A".repeat(8 * 1024 * 1024 + 1));
    assert_eq!(commit(&mut s, &p, &v, t), Err(BAD));
}

#[test]
fn heartbeat_lease_runs_for_fifteen_minutes_from_redemption() {
    let (mut s, p) = setup();
    let t = Instant::now();
    let now = NOW + 30;
    let body = serde_json::to_vec(&redeem(&s)).unwrap();
    let reply = s
        .request(&p, "relay", "takeover/redeem", &body, now, t)
        .unwrap();
    let key = serde_json::to_vec(&s.leases["unique"].key).unwrap();
    for elapsed in (5..=900).step_by(5) {
        let v = s
            .request(
                &p,
                "relay",
                "takeover/heartbeat",
                &key,
                now + elapsed,
                t + Duration::from_secs(elapsed),
            )
            .unwrap();
        assert_eq!(
            v["status"],
            if elapsed < 900 {
                "active"
            } else {
                "terminated"
            },
            "elapsed {elapsed}"
        );
    }
    assert_eq!(reply["exp_unix"], now + 900);
    assert_eq!(s.stopping.len(), 1);
}

#[test]
fn undelivered_task_can_be_retried_after_expiry() {
    let (mut s, p) = setup();
    let t = Instant::now();
    let a = task();
    let r = call(&mut s, &p, "workspace/admit", &a, t).unwrap();
    let v = upload(r["reservation_id"].as_str().unwrap(), &a);
    commit(&mut s, &p, &v, t).unwrap();
    assert!(!s.ledger.committed("tenant", "task").unwrap());
    assert_eq!(
        call(&mut s, &p, "workspace/admit", &a, t),
        Err(StatusCode::CONFLICT)
    );
    let later = t + Duration::from_secs(120);
    let r = call(&mut s, &p, "workspace/admit", &a, later).unwrap();
    commit(
        &mut s,
        &p,
        &upload(r["reservation_id"].as_str().unwrap(), &a),
        later,
    )
    .unwrap();
}

#[test]
fn workspace_aad_golden_vector() {
    let a: Admission = serde_json::from_value(task()).unwrap();
    assert_eq!(
        a.aad_sha256(),
        "6d50620a30f4dfd48abb3e369ce5cca98d59f3b9d5b90f90e3fc7e1629d3313c"
    );
}

#[test]
fn policy_reload_and_restart_release_only_undelivered_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().canonicalize().unwrap().join("ledger");
    let (mut s, mut p) = setup();
    s.ledger = AuthorityLedger::open(&db).unwrap();
    let a = task();
    p.workspace_task_dispatched
        .push(serde_json::from_value(a.clone()).unwrap());
    let enqueue = |s: &mut State, p: &Policy| {
        let t = Instant::now();
        let r = call(s, p, "workspace/admit", &a, t).unwrap();
        commit(s, p, &upload(r["reservation_id"].as_str().unwrap(), &a), t).unwrap();
        s.workspace.ready(p).unwrap()
    };
    let (task, old) = enqueue(&mut s, &p);
    assert!(s.workspace.begin_delivery(&p, &task, &old));
    p.relays[0].policy_rev += 1;
    assert_eq!(
        call(&mut s, &p, "workspace/admit", &a, Instant::now()),
        Err(StatusCode::CONFLICT)
    );
    s.workspace.finish_delivery(false, &s.ledger);
    enqueue(&mut s, &p);
    assert!(!s.workspace.begin_delivery(&p, &task, &old));
    let key = s.key.clone();
    drop(s);
    let mut s = State::new(key, AuthorityLedger::open(&db).unwrap()).unwrap();
    let (task, sealed) = enqueue(&mut s, &p);
    assert!(s.workspace.begin_delivery(&p, &task, &sealed));
    s.workspace.finish_delivery(true, &s.ledger);
    drop(s);
    assert!(AuthorityLedger::open(&db)
        .unwrap()
        .committed("tenant", "task")
        .unwrap());
}
