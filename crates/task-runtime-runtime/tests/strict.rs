//! Live hardware authorization, dispatch and restore tests.
#[path = "support/hardware.rs"]
mod strict_support;
mod support;
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use neuronedge_os_receipts::*;
use serde_json::json;
use std::{fs, path::Path, sync::Arc};
use strict_support::*;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_core::{
    ed25519::{Signer, SigningKey},
    reason::ReasonCode,
    records::{action_intent::ActionIntent, action_receipt::OutcomeState},
};
use task_runtime_runtime::*;
const N: u32 = 401;
fn open(
    path: &Path,
    state: &Path,
) -> Result<FileExternalCheckpointSink, task_runtime_core::error::RuntimeError> {
    FileExternalCheckpointSink::open_existing(
        path.to_owned(),
        state,
        "checkpoint".into(),
        SecretBytes::new(vec![31; 32]),
    )
}
async fn ready(ec: bool, adapter: Option<Arc<ShiftingAdapter>>) -> (Fixture, ActionIntent) {
    let (h, lanes, issuer, approver) = setup(ec, adapter);
    let rt = &h.runtime;
    rt.create_task(&principal(ISSUER), create_request(N))
        .await
        .unwrap();
    let request = grant_request(N, N);
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let policy = h.parts.policy.current(&request.org_id).await.unwrap();
    let challenge =
        grant_hardware_challenge(&request, &policy.policy_digest, &ledger, &epoch, "first")
            .unwrap();
    assert_eq!(
        rt.issue_grant(&principal(SECOND), &task_id(N), request.clone())
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    assert_eq!(
        rt.issue_grant_with_hardware_key(
            &principal(ISSUER),
            request.clone(),
            "first",
            &Key::Ed(10).assertion("self", challenge, 1)
        )
        .await
        .unwrap_err()
        .reason_code,
        ReasonCode::AuthorityDenied
    );
    for count in [0, 1] {
        let result = rt
            .issue_grant_with_hardware_key(
                &principal(SECOND),
                request.clone(),
                "first",
                &issuer.assertion("issue", challenge, count),
            )
            .await;
        assert_eq!(result.is_ok(), count == 1, "{result:?}");
    }
    let mut replay = request.clone();
    replay.grant_version += 1;
    let proof = issuer.assertion(
        "issue",
        grant_hardware_challenge(&replay, &policy.policy_digest, &ledger, &epoch, "second")
            .unwrap(),
        1,
    );
    assert_eq!(
        rt.issue_grant_with_hardware_key(&principal(SECOND), replay, "second", &proof)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let run = rt
        .start_task(&principal(ISSUER), &task_id(N))
        .await
        .unwrap()
        .run;
    let lane = lanes.take_lane();
    let proposed = rt
        .propose_action(&task_id(N), 1, merge_action(42), "merge_change", "proposal")
        .await
        .unwrap();
    let id = actions::approval_id_for(&proposed.attempt_id);
    let who = principal(APPROVER);
    let view = rt.get_approval_request(&who, &id).await.unwrap();
    let expiry = at(NOW).plus_seconds(60);
    let c =
        approval_hardware_challenge(&view.core_digest, &id, &view.nonce, expiry, &ledger, &epoch)
            .unwrap();
    assert_eq!(
        rt.submit_approval(&who, &id, &view.nonce, "approve")
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let roles = fs::read_to_string(h.dir.path().join("role-map.toml")).unwrap();
    h.write_role_map(&roles.replace("local:operator-4", "local:operator-1"));
    let refused = rt
        .submit_approval_with_hardware_key(
            &who,
            &id,
            &view.nonce,
            "approve",
            expiry,
            &Key::Ed(10).assertion("self", c, 1),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.reason_code, ReasonCode::AuthorityDenied);
    h.write_role_map(&roles);
    let proof = approver.assertion("approve", c, 1);
    let mut bad = proof.clone();
    bad.authenticator_data[32] = 1;
    assert!(rt
        .submit_approval_with_hardware_key(&who, &id, &view.nonce, "approve", expiry, &bad)
        .await
        .is_err());
    rt.submit_approval_with_hardware_key(&who, &id, &view.nonce, "approve", expiry, &proof)
        .await
        .unwrap();
    assert!(rt
        .submit_approval_with_hardware_key(&who, &id, &view.nonce, "approve", expiry, &proof)
        .await
        .is_err());
    let a = h.attempt(&proposed.action_id);
    (
        Fixture {
            h,
            lanes,
            _lane: lane,
            _run: run,
            n: N,
        },
        a,
    )
}
#[tokio::test]
async fn both_algorithms_bind_each_role_and_export_an_unconfirmed_outcome() {
    for ec in [false, true] {
        let (f, a) = ready(ec, None).await;
        assert_eq!(
            f.dispatch(&a).await.unwrap().outcome_state,
            OutcomeState::Succeeded
        );
        let (entries, cp) = f.h.runtime.export_neuronedge_os_receipts().await.unwrap();
        let cp = cp.unwrap();
        let keys = TrustKeys {
            writer: TrustedKey {
                id: "writer",
                public_key: &public(30),
            },
            checkpoint: TrustedKey {
                id: "checkpoint",
                public_key: &public(31),
            },
        };
        let report = verify_receipt_chain(
            &entries,
            Some(&cp),
            &cp.ledger_id,
            &cp.database_epoch,
            None,
            None,
            None,
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        );
        assert_eq!(
            report.status,
            VerificationStatus::VerifiedWithUnconfirmedSuffix
        );
        assert_eq!(report.verified_head_seq, 6);
        assert_eq!(report.confirmed_checkpoint_seq, Some(5));
        assert_eq!(report.checkpoint_key_id.as_deref(), Some("checkpoint"));
        assert_eq!(report.unconfirmed_suffix_count, 1);
        let reopened = open(&f.h.dir.path().join("checkpoint"), &f.h.state_dir).unwrap();
        assert_eq!(
            reopened.export_receipts().await.unwrap(),
            (entries[..5].to_vec(), cp)
        );
    }
}
#[tokio::test]
async fn restore_live_sqlite_cannot_repeat_a_confirmed_write() {
    let (f, a) = ready(false, None).await;
    let backup = f.h.dir.path().join("before.db");
    f.h.admin.backup_into(&backup).unwrap();
    f.dispatch(&a).await.unwrap();
    let mut db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    db.restore(
        rusqlite::MAIN_DB,
        &backup,
        None::<fn(rusqlite::backup::Progress)>,
    )
    .unwrap();
    assert_eq!(f.h.attempt(&a.action_id).state, a.state);
    let err = f.dispatch(&a).await.unwrap_err();
    assert_eq!(err.reason_code, ReasonCode::AuthorityDenied);
    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.h.secrets.calls_for(CREDENTIAL).len(), 1);
    assert_eq!(
        f.h.receipt_of(&f.h.attempt(&a.action_id))
            .unwrap()
            .outcome_state,
        OutcomeState::KnownNoEffect
    );
}
#[tokio::test]
async fn unavailable_sink_stops_before_secret_resolution() {
    let (f, a) = ready(true, None).await;
    fs::remove_file(f.h.dir.path().join("checkpoint")).unwrap();
    fs::create_dir(f.h.dir.path().join("checkpoint")).unwrap();
    assert!(f.dispatch(&a).await.is_err());
    assert_eq!(f.h.target.sent(), 0);
    assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn last_unit_race_and_lost_response_retain_one_hold() {
    let (f, a) = ready(true, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let run = |rt: runtime::Runtime, a: ActionIntent| {
        tokio::spawn(async move { rt.dispatch(&a.task_id, &a.action_id).await })
    };
    let (first, second) = tokio::join!(
        run(f.h.runtime.clone(), a.clone()),
        run(f.h.runtime.clone(), a.clone())
    );
    let answers = [first.unwrap(), second.unwrap()];
    assert_eq!(
        answers.iter().filter(|r| r.is_ok()).count(),
        1,
        "{answers:?}"
    );
    assert_eq!(
        answers.into_iter().flatten().next().unwrap().outcome_state,
        OutcomeState::Unknown
    );
    assert!(f.dispatch(&a).await.is_err());
    assert_eq!(f.h.target.sent(), 1);
    assert_eq!(f.ledger(&a, "operations"), (1, 0));
    assert_eq!(
        f.h.runtime
            .export_neuronedge_os_receipts()
            .await
            .unwrap()
            .0
            .last()
            .unwrap()
            .kind,
        ReceiptKind::DispatchOutcomeUnknown
    );
}
#[tokio::test]
async fn changed_destination_payload_or_policy_prevents_send() {
    for shift in [Shift::Target, Shift::Parameters, Shift::None] {
        let adapter = ShiftingAdapter::new();
        let (f, a) = ready(false, Some(adapter.clone())).await;
        adapter.shift(shift);
        if shift == Shift::None {
            f.h.write_policy(|v| {
                v["rules"][0]["targets"] = json!(["https://changes.example.com/group/project/43"])
            });
        }
        assert!(f.dispatch(&a).await.is_err());
        assert_eq!(adapter.sends(), 0);
        assert!(f.h.secrets.calls_for(CREDENTIAL).is_empty());
    }
}
#[test]
fn sink_rejects_symlinks_state_paths_oversize_and_invalid_files() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    assert!(open(&state.join("cp"), &state).is_err());
    assert!(open(Path::new("relative"), &state).is_err());
    let path = root.join("cp");
    fs::write(&path, b"{}").unwrap();
    assert!(open(&path, &state).is_err());
    fs::File::create(&path)
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    assert!(open(&path, &state).is_err());
    let link = root.join("link");
    std::os::unix::fs::symlink(root, &link).unwrap();
    assert!(open(&link.join("absent"), &state).is_err());
    let leaf = root.join("leaf");
    std::os::unix::fs::symlink(root.join("absent"), &leaf).unwrap();
    assert!(open(&leaf, &state).is_err());
}

#[tokio::test]
async fn delayed_credential_cannot_use_an_expired_checkpoint() {
    let (f, a) = ready(false, None).await;
    let clock = f.h.clock.clone();
    f.h.secrets
        .resolve_hook
        .arm(1, move || clock.set(at(NOW).plus_seconds(31), 31_000, 1));
    let receipt = f.dispatch(&a).await.unwrap();
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::AuthorityDenied)
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[test]
fn invalid_configuration_and_shared_signers_are_refused_at_startup() {
    let (mut h, _, _, _) = setup(true, None);
    let AuthorityHardening::NeuronEdgeOsStrict(base) = h.config.authority_hardening.clone() else {
        unreachable!()
    };
    assert!(base.require_separation_from_initiator);
    for i in 0..9 {
        let mut cfg = base.clone();
        match i {
            0 => cfg.rp_id.clear(),
            1 => cfg.expected_origin = "http://runtime.example".into(),
            2 => cfg.enrolled_keys.clear(),
            3 => cfg
                .enrolled_keys
                .get_mut("approve")
                .unwrap()
                .public_key
                .clear(),
            4 => cfg.enrolled_keys.get_mut("issue").unwrap().public_key[0] = 2,
            5 => cfg.receipt_signing_seed = SecretBytes::new(vec![0; 31]),
            6 => cfg.checkpoint_verifying_key_id = cfg.receipt_signing_key_id.clone(),
            7 => cfg.checkpoint_verifying_key = public(30),
            _ => cfg.expected_origin = "https://runtime.example/".into(),
        }
        h.config.authority_hardening = AuthorityHardening::NeuronEdgeOsStrict(cfg);
        let e = h.try_restart_with_lock(h.lock.clone()).err().unwrap();
        assert_eq!(e.reason_code, ReasonCode::AuthorityDenied);
        if matches!(i, 6 | 7) {
            assert!(e.message.contains("KeySeparation"));
        }
    }
}

#[tokio::test]
async fn missing_checkpoint_refuses_restart_and_dispatch() {
    let (f, a) = ready(false, None).await;
    let path = f.h.dir.path().join("checkpoint");
    assert!(path.is_file());
    let backup = f.h.dir.path().join("pre-write.db");
    f.h.admin.backup_into(&backup).unwrap();
    f.dispatch(&a).await.unwrap();
    let mut db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    db.restore(
        rusqlite::MAIN_DB,
        &backup,
        None::<fn(rusqlite::backup::Progress)>,
    )
    .unwrap();
    fs::remove_file(&path).unwrap();
    assert!(open(&path, &f.h.state_dir).is_err());
    assert!(f.dispatch(&a).await.is_err());
    assert_eq!(f.h.target.sent(), 1);
}

use runtime::Runtime;
use task_runtime_core::local_api::OrgVote;

async fn approve(rt: &Runtime, key: &Key, a: &ActionIntent, count: u32) {
    let who = principal(APPROVER);
    let id = actions::approval_id_for(&a.attempt_id);
    let v = rt.get_approval_request(&who, &id).await.unwrap();
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let expiry = at(NOW).plus_seconds(300);
    let c = approval_hardware_challenge(&v.core_digest, &id, &v.nonce, expiry, &ledger, &epoch)
        .unwrap();
    rt.submit_approval_with_hardware_key(
        &who,
        &id,
        &v.nonce,
        &format!("decision-{id}"),
        expiry,
        &key.assertion("approve", c, count),
    )
    .await
    .unwrap();
}
fn without(h: &Harness, key: &str) -> Runtime {
    h.restart_with(|config| {
        let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut config.authority_hardening else {
            unreachable!()
        };
        cfg.enrolled_keys.remove(key);
    })
}
#[tokio::test]
async fn revoked_grant_or_approval_cannot_dispatch() {
    for revoked in ["issue", "approve", "control"] {
        let (h, lanes, _, key) = setup(false, None);
        issue(&h, &h.runtime, N, 1, None).await;
        let rt = without(&h, revoked);
        let (_run, _lane, a) = propose(&rt, &lanes, N).await;
        approve(&h.runtime, &key, &a, 1).await;
        let result = rt.dispatch(&a.task_id, &a.action_id).await;
        if revoked == "control" {
            assert_eq!(result.unwrap().outcome_state, OutcomeState::Succeeded)
        } else {
            assert_eq!(result.unwrap_err().reason_code, ReasonCode::AuthorityDenied);
            assert_eq!(h.target.sent(), 0);
            assert_eq!(
                rt.retry(&a.task_id, &a.action_id)
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::ApprovalRequired
            );
        }
    }
}
#[tokio::test]
async fn supported_restore_quarantines_replay_and_allows_fresh_work() {
    let (h, lanes, _, key) = setup(false, None);
    let admin = principal(RUNTIME_ADMIN);
    let backup = h.dir.path().join("backup");
    h.runtime.backup(&admin, &backup).await.unwrap();
    issue(&h, &h.runtime, N, 1, None).await;
    let (_run, _lane, a) = propose(&h.runtime, &lanes, N).await;
    approve(&h.runtime, &key, &a, 1).await;
    h.runtime.dispatch(&a.task_id, &a.action_id).await.unwrap();
    let old = h.runtime.hardware_identity().unwrap();
    let dir = h.dir.path().join("restored");
    restore::restore_state(&backup, &dir).unwrap();
    let (rt, reader) = h.runtime_over(&dir);
    rt.begin_restore(&admin).await.unwrap();
    let new = rt.hardware_identity().unwrap();
    assert_eq!(new.0, old.0);
    assert_ne!(new.1, old.1);
    assert_eq!(reader.database_epoch().unwrap().as_str(), new.1);
    assert_eq!(
        reader.read(|tx| tx.get_hw_sign_count("approve")).unwrap(),
        1
    );
    assert!(reader
        .read(|tx| tx.live_authorizations())
        .unwrap()
        .iter()
        .any(|v| v.reservation.is_some()));
    assert!(rt.dispatch(&a.task_id, &a.action_id).await.is_err());
    let snapshot = rt
        .export_neuronedge_os_ledger_with_head(&"12".repeat(32))
        .await
        .unwrap();
    assert!(snapshot.checkpoint.is_none());
    assert_eq!(snapshot.export_head.confirmed_seq, 0);
    assert_eq!(snapshot.epoch_link.unwrap().previous_epoch.as_str(), old.1);
    issue(&h, &rt, N + 1, 2, None).await;
    let pending = rt
        .export_neuronedge_os_ledger_with_head(&"34".repeat(32))
        .await
        .unwrap();
    assert!(!pending.entries.is_empty());
    assert!(pending.checkpoint.is_none());
    assert_eq!(pending.export_head.confirmed_seq, 0);
    assert_eq!(pending.export_head.epoch_link, pending.epoch_link);
    assert_eq!(pending.epoch_link.unwrap().previous_epoch.as_str(), old.1);
    let (_run2, _lane2, b) = propose(&rt, &lanes, N + 1).await;
    approve(&rt, &key, &b, 2).await;
    assert_eq!(
        rt.dispatch(&b.task_id, &b.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::Succeeded
    );
    let cp = rt.export_neuronedge_os_receipts().await.unwrap().1.unwrap();
    assert_eq!(cp.epoch_link.unwrap().previous_epoch.as_str(), old.1);
    assert_eq!(h.target.sent(), 2);
}
#[tokio::test]
async fn strict_retry_requires_signed_no_effect_and_new_approval() {
    let (h, lanes, _, key) = setup(false, None);
    issue(&h, &h.runtime, N, 1, None).await;
    let (_run, _lane, a) = propose(&h.runtime, &lanes, N).await;
    approve(&h.runtime, &key, &a, 1).await;
    let clock = h.clock.clone();
    h.secrets
        .resolve_hook
        .arm(1, move || clock.set(at(NOW).plus_seconds(31), 31000, 1));
    let rt = &h.runtime;
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::KnownNoEffect
    );
    assert_eq!(
        rt.retry(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::ApprovalRequired
    );
    let b = h.attempt(&a.action_id);
    assert_ne!(a.attempt_id, b.attempt_id);
    approve(rt, &key, &b, 2).await;
    assert_eq!(
        rt.dispatch(&b.task_id, &b.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::Succeeded
    );
    assert!(rt.retry(&b.task_id, &b.action_id).await.is_err());
    assert_eq!(h.target.sent(), 1);
    let (f, c) = ready(false, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    assert_eq!(
        f.dispatch(&c).await.unwrap().outcome_state,
        OutcomeState::Unknown
    );
    assert_eq!(
        f.h.runtime
            .retry(&c.task_id, &c.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::ReconciliationRequired
    );
    assert_eq!(f.h.attempt(&c.action_id).attempt_id, c.attempt_id);
}

#[tokio::test]
async fn strict_org_votes_require_current_hardware() {
    use task_runtime_core::org_policy::*;
    use task_runtime_store::{OpenOptions, Store};
    const UNIT: &str = "ou_00000000000000000000000000000001";
    for (revoked, tainted, drift, warned) in [
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
    ] {
        let adapter = warned.then(|| {
            let a = ShiftingAdapter::new();
            a.shift(Shift::Warning);
            a
        });
        let (h, lanes, _, approver) = setup(false, adapter);
        h.write_policy(not_required);
        issue(&h, &h.runtime, N, 1, Some(UNIT)).await;
        let key = SigningKey::from_bytes(&[42; 32]);
        let config = OrgConfig {
            org_id: id(ORG),
            min_policy_revision: 1,
            trust_roots: vec![OrgTrustRoot {
                key_id: "local".into(),
                purpose: "org_policy".into(),
                public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            }],
        };
        let writer = Store::open(
            &h.dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2000,
                new_epoch: h.admin.database_epoch().unwrap(),
            },
        )
        .unwrap()
        .with_org_config(vec![config])
        .unwrap();
        let raw=json!({
    "org_id":ORG,"schema_version":"1.0","policy_revision":1,
    "effective_at_unix":1,"expires_at_unix":2000000000,
    "org_units":[{"org_unit_id":UNIT,"status":"active","parent_unit_id":null}],
    "role_bindings":[
      {"org_unit_id":UNIT,"person_subject":"local:issuer","org_role":"unit_owner"},
      {"org_unit_id":UNIT,"person_subject":"local:operator-4","org_role":"risk_officer"}
    ],
    "budget_envelopes":[{"org_unit_id":UNIT,"period_id":"2026-10","unit":"operations","hard_cap":2}],
    "threshold_rules":[{"org_unit_id":UNIT,"threshold_id":"tr_00000000000000000000000000000001",
      "action_class":"merge","unit":"operations","min_amount":1,"required_approvals":1,
      "required_roles":["risk_officer"],"allow_ancestor_approval":false}]
 }).to_string();
        let (_, digest) = OrgPolicyBundle::parse(raw.as_bytes()).unwrap();
        let sig = OrgSignature {
            key_id: "local".into(),
            signature_hex: hex::encode(
                key.sign(format!("{DOMAIN}\n{digest}").as_bytes())
                    .to_bytes(),
            ),
        };
        writer
            .immediate(|tx| tx.apply_org_policy(&id(ORG), raw.as_bytes(), &sig, at(NOW)))
            .unwrap();

        let rt = without(&h, if revoked { "approve" } else { "control" });
        let tenant = neuronedge_os_types::TenantId::parse(ORG).unwrap();
        let task = neuronedge_os_types::TaskId::parse(task_id(N).as_str()).unwrap();
        let mark = || {
            rt.record_task_taint(
                &tenant,
                &task,
                neuronedge_os_types::TaintClass::UntrustedWeb,
                "source",
            )
        };
        if tainted {
            mark().await.unwrap();
        }
        let (_run, _lane, a) = propose(&rt, &lanes, N).await;
        let core = if tainted {
            a.approval_binding_digest.clone()
        } else {
            rt.rebuild_binding(&a.task_id, &a.action_id)
                .await
                .unwrap()
                .core()
                .digest()
                .unwrap()
        };
        let vote = || OrgVote {
            action_id: a.action_id.clone(),
            attempt_id: a.attempt_id.clone(),
            binding_core_digest: core.clone(),
        };
        let who = principal(APPROVER);
        assert_eq!(
            h.runtime
                .org_approve(&who, vote())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        let (ledger, epoch) = rt.hardware_identity().unwrap();
        let c = org_vote_hardware_challenge(&a.attempt_id, &core, &ledger, &epoch).unwrap();
        if warned {
            let standard =
                h.restart_with(|cfg| cfg.authority_hardening = AuthorityHardening::Standard);
            assert_eq!(
                standard
                    .org_approve(&who, vote())
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
            let report = h
                .admin
                .read(|tx| tx.action_inspection_binding(&a.action_id, &a.attempt_id))
                .unwrap()
                .unwrap();
            assert!(!report.warnings.is_empty());
            let digest = rt.task_taint_classes(&a.task_id).unwrap().1;
            let v2 = org_vote_hardware_challenge_with_taint(
                &a.attempt_id,
                &core,
                &ledger,
                &epoch,
                &digest,
            )
            .unwrap();
            for old in [c, v2] {
                assert_eq!(
                    rt.org_approve_with_hardware_key(
                        &who,
                        vote(),
                        &approver.assertion("approve", old, 1)
                    )
                    .await
                    .unwrap_err()
                    .reason_code,
                    ReasonCode::AuthorityDenied
                );
            }
            let v3 = org_vote_hardware_challenge_with_inspection(
                &a.attempt_id,
                &core,
                &ledger,
                &epoch,
                &digest,
                &report.inspection_digest,
                report.inspector_version,
            )
            .unwrap();
            rt.org_approve_with_hardware_key(&who, vote(), &approver.assertion("approve", v3, 1))
                .await
                .unwrap();
            assert_eq!(
                rt.dispatch(&a.task_id, &a.action_id)
                    .await
                    .unwrap()
                    .outcome_state,
                OutcomeState::Succeeded
            );
            continue;
        }
        if drift {
            mark().await.unwrap();
        }
        if tainted || drift {
            let err = h
                .runtime
                .org_approve_with_hardware_key(&who, vote(), &approver.assertion("approve", c, 1))
                .await
                .unwrap_err();
            assert_eq!(
                err.reason_code,
                if drift {
                    ReasonCode::StaleInspection
                } else {
                    ReasonCode::AuthorityDenied
                }
            );
            assert_eq!(
                h.admin.read(|tx| tx.get_hw_sign_count("approve")).unwrap(),
                0
            );
            if drift {
                continue;
            }
            let digest = rt.task_taint_classes(&a.task_id).unwrap().1;
            let bound = org_vote_hardware_challenge_with_taint(
                &a.attempt_id,
                &core,
                &ledger,
                &epoch,
                &digest,
            )
            .unwrap();
            h.runtime
                .org_approve_with_hardware_key(
                    &who,
                    vote(),
                    &approver.assertion("approve", bound, 1),
                )
                .await
                .unwrap();
            assert_eq!(
                h.admin.read(|tx| tx.get_hw_sign_count("approve")).unwrap(),
                1
            );
            continue;
        }
        h.runtime
            .org_approve_with_hardware_key(&who, vote(), &approver.assertion("approve", c, 1))
            .await
            .unwrap();
        let result = rt.dispatch(&a.task_id, &a.action_id).await;
        if revoked {
            assert_eq!(
                result.unwrap_err().reason_code,
                ReasonCode::OrgThresholdUnsatisfied
            );
            assert_eq!(h.target.sent(), 0)
        } else {
            assert_eq!(result.unwrap().outcome_state, OutcomeState::Succeeded)
        }
    }
}

#[derive(Debug)]
struct PausingSink {
    inner: Arc<dyn ExternalCheckpointSink>,
    lose_defense_reply: bool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    calls: std::sync::atomic::AtomicUsize,
}
#[async_trait::async_trait]
impl ExternalCheckpointSink for PausingSink {
    async fn latest_confirmed(
        &self,
    ) -> Result<Option<ExternalCheckpoint>, task_runtime_core::error::RuntimeError> {
        self.inner.latest_confirmed().await
    }
    async fn confirm_defense_event(
        &self,
        r: task_runtime_runtime::checkpoint::DefenseEventConfirmation<'_>,
    ) -> Result<ExternalCheckpoint, task_runtime_core::error::RuntimeError> {
        let cp = self.inner.confirm_defense_event(r).await?;
        if self.lose_defense_reply {
            self.entered.notify_one();
            std::future::pending().await
        } else {
            Ok(cp)
        }
    }
    async fn confirm_pre_dispatch(
        &self,
        r: task_runtime_runtime::checkpoint::Confirmation<'_>,
    ) -> Result<ExternalCheckpoint, task_runtime_core::error::RuntimeError> {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.confirm_pre_dispatch(r).await
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settlement_waits_for_concurrent_confirmation() {
    use std::time::Duration;
    let (mut h, lanes, _, key) = setup(false, None);
    let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut h.config.authority_hardening else {
        unreachable!()
    };
    let gate = Arc::new(PausingSink {
        inner: cfg.checkpoint_sink.clone(),
        lose_defense_reply: false,
        entered: Default::default(),
        release: Default::default(),
        calls: Default::default(),
    });
    cfg.checkpoint_sink = gate.clone();
    h.runtime = h.restart();
    let rt = &h.runtime;
    issue(&h, rt, N, 1, None).await;
    let (_run, _lane, a) = propose(rt, &lanes, N).await;
    approve(rt, &key, &a, 1).await;
    issue(&h, rt, N + 1, 2, None).await;
    let (_run2, _lane2, b) = propose(rt, &lanes, N + 1).await;
    approve(rt, &key, &b, 2).await;
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (go, receive) = std::sync::mpsc::channel();
    h.secrets.resolve_hook.arm(1, move || {
        entered.send(()).unwrap();
        receive.recv_timeout(Duration::from_secs(10)).unwrap()
    });
    let dispatch = |rt: Runtime, a: ActionIntent| {
        tokio::spawn(async move { rt.dispatch(&a.task_id, &a.action_id).await })
    };
    let mut first = dispatch(rt.clone(), a);
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    let second = dispatch(rt.clone(), b);
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    go.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while h.target.sent() == 0 {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut first)
        .await
        .is_err());
    let before = h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    let mut event = std::pin::pin!(defense(
        rt,
        neuronedge_os_types::DefenseEventKind::CanaryTripped
    ));
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut event)
        .await
        .is_err());
    assert_eq!(h.admin.read(|tx| tx.neuron_receipts()).unwrap(), before);
    gate.release.notify_one();
    let (entry, proof) = event.await.unwrap();
    assert_eq!(proof.unwrap().event_seq(), entry.seq);

    for task in [first, second] {
        assert_eq!(
            task.await.unwrap().unwrap().outcome_state,
            OutcomeState::Succeeded
        )
    }
    assert_eq!(h.target.sent(), 2);
}

#[tokio::test]
async fn invalid_stored_proof_closes_before_marker_and_fresh_retry_succeeds() {
    let (h, lanes, _, key) = setup(false, None);
    let rt = &h.runtime;
    issue(&h, rt, N, 1, None).await;
    let (_run, _lane, a) = propose(rt, &lanes, N).await;
    approve(rt, &key, &a, 1).await;
    let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
    let mut proof: serde_json::Value = serde_json::from_slice(
        &db.query_row(
            "SELECT proof FROM hardware_authorizations WHERE credential_id='approve'",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .unwrap(),
    )
    .unwrap();
    proof[0]["signature"][0] = json!(proof[0]["signature"][0].as_u64().unwrap() ^ 1);
    db.execute(
        "UPDATE hardware_authorizations SET proof=? WHERE credential_id='approve'",
        [serde_json::to_vec(&proof).unwrap()],
    )
    .unwrap();
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    assert_eq!(h.target.sent(), 0);
    assert_eq!(
        rt.retry(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::ApprovalRequired
    );
    let b = h.attempt(&a.action_id);
    approve(rt, &key, &b, 2).await;
    assert_eq!(
        rt.dispatch(&b.task_id, &b.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::Succeeded
    );
    assert_eq!(h.target.sent(), 1);
}

#[tokio::test]
async fn genesis_is_exclusive_authenticated_and_outside_state() {
    use std::os::unix::fs::PermissionsExt;
    let (mut h, _, _, _) = setup(false, None);
    let path = h.dir.path().join("checkpoint");
    let (ledger, epoch) = h.runtime.hardware_identity().unwrap();
    let provision = |p| {
        FileExternalCheckpointSink::provision_new(
            p,
            &h.state_dir,
            "checkpoint".into(),
            SecretBytes::new(vec![31; 32]),
            &ledger,
            &epoch,
        )
    };
    let cp = open(&path, &h.state_dir)
        .unwrap()
        .latest_confirmed()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cp.confirmed_seq, 0);
    task_runtime_runtime::checkpoint::verify_genesis(
        &cp,
        TrustedKey {
            id: "checkpoint",
            public_key: &public(31),
        },
    )
    .unwrap();
    assert!(provision(path.clone()).is_err());
    assert!(provision(h.state_dir.join("bad")).is_err());
    let public_dir = h.dir.path().join("public");
    fs::create_dir(&public_dir).unwrap();
    fs::set_permissions(&public_dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(provision(public_dir.join("bad")).is_err());
    let wrong = FileExternalCheckpointSink::provision_new(
        h.state_dir.join("separate"),
        &public_dir,
        "checkpoint".into(),
        SecretBytes::new(vec![31; 32]),
        &ledger,
        &epoch,
    )
    .unwrap();
    let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut h.config.authority_hardening else {
        unreachable!()
    };
    cfg.checkpoint_sink = Arc::new(wrong);
    assert_eq!(
        h.try_restart_with_lock(h.lock.clone())
            .err()
            .unwrap()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
}

#[tokio::test]
async fn marker_denial_commits_signed_settlement_with_the_closure() {
    let hook = Arc::new(Hook::default());
    let (h, lanes, _, key) = setup_with_hook(false, None, Some(hook.clone()));
    let rt = &h.runtime;
    issue(&h, rt, N, 1, None).await;
    let (_run, _lane, a) = propose(rt, &lanes, N).await;
    approve(rt, &key, &a, 1).await;
    hook.arm(2, h.withdrawer());
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::ProfileWithdrawn
    );
    let receipt = h.receipt_of(&h.attempt(&a.action_id)).unwrap();
    assert_eq!(receipt.outcome_state, OutcomeState::KnownNoEffect);
    assert!(h.task(&a.task_id).unwrap().active_action_id.is_none());
    let (entries, _) = rt.export_neuronedge_os_receipts().await.unwrap();
    let last = entries.last().unwrap();
    assert_eq!(last.kind, ReceiptKind::DispatchOutcomeKnown);
    assert_eq!(
        last.payload_digest.as_bytes(),
        &FipsHasher.sha256(&task_runtime_core::canonical::bytes(&receipt).unwrap())
    );
    last.verify(&public(30), &FipsHasher, &FipsEd25519Verifier)
        .unwrap();
    assert_eq!(h.target.sent(), 0);
}

#[tokio::test]
async fn checkpoint_compacts_and_refuses_exhaustion_before_intent() {
    let (f, a) = ready(false, None).await;
    // Simulate high-cardinality retained counter indexes without thousands of ceremonies.
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    let pad = |size| {
        db.execute(
            "INSERT INTO hardware_key_counters VALUES (?,1)",
            ["x".repeat(size)],
        )
        .unwrap()
    };
    pad(3 * 1024 * 1024);
    assert_eq!(
        f.dispatch(&a).await.unwrap().outcome_state,
        OutcomeState::Succeeded
    );
    let path = f.h.dir.path().join("checkpoint");
    let sink = open(&path, &f.h.state_dir).unwrap();
    let (log, cp) = sink.export_receipts().await.unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].entry_hash, cp.head_hash);
    assert_eq!(sink.counter_floor("approve").unwrap(), 1);
    let state: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(
        state["state"]["confirmed_attempt_ids"][0],
        a.attempt_id.as_str()
    );
    assert_eq!(
        state["state"]["confirmed_approval_ids"][0],
        a.approval_ref.unwrap().id.as_str()
    );

    let (f, a) = ready(true, None).await;
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    db.execute(
        "INSERT INTO hardware_key_counters VALUES (?,1)",
        ["x".repeat(4 * 1024 * 1024)],
    )
    .unwrap();
    assert!(f.dispatch(&a).await.is_err());
    assert_eq!(f.h.attempt(&a.action_id), a);
    assert!(f.reservation(&a).is_none());
    assert_eq!(f.h.target.sent(), 0);
}

async fn defense(
    rt: &Runtime,
    kind: neuronedge_os_types::DefenseEventKind,
) -> Result<
    (ReceiptEntryV2, Option<DefenseEventReceiptConfirmation>),
    task_runtime_core::error::RuntimeError,
> {
    use neuronedge_os_types::{DefenseSeverity, Sha256Digest, TaskId, TenantId};
    let tenant = TenantId::parse(ORG).unwrap();
    let task_id = TaskId::parse(task_id(N).as_str()).unwrap();
    let peer = principal(1005);
    let boot = rt.boot_session_epoch();
    let session = rt.open_session(&peer, &tenant, &task_id, boot).await?;
    rt.close_session_cleanly(&peer, &tenant, &session.session_id, boot)
        .await?;
    rt.record_and_confirm_defense_event(
        ReceiptSubject::Session {
            session_id: session.session_id,
            task_id,
        },
        kind,
        DefenseSeverity::High,
        Some("T1001".into()),
        Sha256Digest::from_bytes([8; 32]),
        Sha256Digest::from_bytes([9; 32]),
    )
    .await
}

#[tokio::test]
async fn mixed_receipts_survive_reopen_and_export_pins_the_unconfirmed_tail() {
    use neuronedge_os_types::DefenseEventKind::*;
    let (f, a) = ready(false, None).await;
    let rt = &f.h.runtime;
    let before = f.h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    assert!(!before.is_empty());
    let (event, proof) = defense(rt, SessionContained).await.unwrap();
    let proof = proof.unwrap();
    assert_eq!(event.schema_version, 2);
    assert_eq!(proof.entry_hash(), &event.entry_hash);
    assert_eq!(proof.subject(), &event.subject);
    assert_eq!(proof.kind(), SessionContained);
    assert_eq!(proof.confirmed_seq(), event.seq);
    let path = f.h.dir.path().join("checkpoint");
    let reopened = open(&path, &f.h.state_dir).unwrap();
    assert_eq!(
        reopened
            .latest_confirmed()
            .await
            .unwrap()
            .unwrap()
            .head_hash,
        event.entry_hash
    );
    assert_eq!(
        f.dispatch(&a).await.unwrap().outcome_state,
        OutcomeState::Succeeded
    );
    assert_eq!(
        defense(rt, DefensePolicyChanged)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let tenant = neuronedge_os_types::TenantId::parse(ORG).unwrap();
    let policy = neuronedge_os_types::DefensePolicyV1 {
        friction_freeze_threshold: 15,
        ..neuronedge_os_types::DefensePolicyV1::strict_default()
    };
    rt.tighten_defense_policy(&principal(RUNTIME_ADMIN), &tenant, policy)
        .await
        .unwrap();
    let seq = f.h.admin.read(|tx| tx.neuron_receipts()).unwrap().len() as u64;
    assert_eq!(
        rt.confirm_existing_defense_event(seq)
            .await
            .unwrap()
            .confirmed_seq,
        seq
    );
    for kind in [TaintEscalated, FrictionFreeze] {
        assert!(defense(rt, kind).await.unwrap().1.is_none());
    }
    let after = f.h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    assert_eq!(&after[..before.len()], before);
    let nonce = "ab".repeat(32);
    for bad in ["ab".repeat(31), "AB".repeat(32), "gg".repeat(32)] {
        assert!(rt
            .export_neuronedge_os_ledger_with_head(&bad)
            .await
            .is_err());
    }
    let snapshot = rt
        .export_neuronedge_os_ledger_with_head(&nonce)
        .await
        .unwrap();
    let head = &snapshot.export_head;
    let cp = snapshot.checkpoint.as_ref().unwrap();
    assert_eq!(head.last_seq, cp.confirmed_seq + 2);
    assert_eq!(head.total_entries, after.len() as u64);
    assert!(matches!(
        snapshot.entries.first(),
        Some(LedgerReceiptEntry::V1(_))
    ));
    assert!(snapshot.entries[before.len()..]
        .iter()
        .all(|e| matches!(e, LedgerReceiptEntry::V2(_))));
    let encoded = serde_json::to_vec(&SignedExportHead(head.clone())).unwrap();
    assert_eq!(
        serde_json::from_slice::<SignedExportHead>(&encoded)
            .unwrap()
            .0,
        *head
    );
    let verify = |entries: &[LedgerReceiptEntry], challenge: &str| {
        verify_receipt_export(
            head,
            entries,
            Some(cp),
            Some(challenge),
            &event.ledger_id,
            &event.database_epoch,
            cp.previous_confirmed.as_ref(),
            None,
            None,
            TrustKeys {
                writer: TrustedKey {
                    id: "writer",
                    public_key: &public(30),
                },
                checkpoint: TrustedKey {
                    id: "checkpoint",
                    public_key: &public(31),
                },
            },
            &FipsHasher,
            &FipsEd25519Verifier,
        )
    };
    assert!(verify(&snapshot.entries, &nonce).unwrap().nonce_verified);
    assert!(verify(&snapshot.entries[..snapshot.entries.len() - 1], &nonce).is_err());
    assert!(verify(&snapshot.entries, &"cd".repeat(32)).is_err());
    assert!(rt.export_neuronedge_os_receipts().await.is_err());
    assert_eq!(f.h.target.sent(), 1);
}
#[tokio::test]
async fn defense_event_survives_unavailable_checkpoint_without_a_confirmation() {
    let (h, _, _, _) = setup(false, None);
    h.runtime
        .create_task(&principal(ISSUER), create_request(N))
        .await
        .unwrap();
    std::fs::rename(
        h.dir.path().join("checkpoint"),
        h.dir.path().join("offline"),
    )
    .unwrap();
    assert_eq!(
        defense(
            &h.runtime,
            neuronedge_os_types::DefenseEventKind::CanaryTripped
        )
        .await
        .unwrap_err()
        .reason_code,
        ReasonCode::DependencyUnavailable
    );
    let rows = h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    assert_eq!(rows.len(), 1);
    fs::rename(
        h.dir.path().join("offline"),
        h.dir.path().join("checkpoint"),
    )
    .unwrap();
    assert_eq!(
        h.runtime
            .confirm_existing_defense_event(1)
            .await
            .unwrap()
            .confirmed_seq,
        1
    );
    assert_eq!(h.admin.read(|tx| tx.neuron_receipts()).unwrap(), rows);
}

#[tokio::test]
async fn export_refuses_a_different_signed_head_from_the_restore_epoch() {
    use neuronedge_os_types::DefenseEventKind::CanaryTripped;
    let (h, _, _, _) = setup(false, None);
    let admin = principal(RUNTIME_ADMIN);
    let backup = h.dir.path().join("backup");
    h.runtime.backup(&admin, &backup).await.unwrap();
    h.runtime
        .create_task(&principal(ISSUER), create_request(N))
        .await
        .unwrap();
    defense(&h.runtime, CanaryTripped).await.unwrap();
    let dir = h.dir.path().join("restored");
    restore::restore_state(&backup, &dir).unwrap();
    let (rt, _) = h.runtime_over(&dir);
    rt.begin_restore(&admin).await.unwrap();
    let nonce = "13".repeat(32);
    rt.export_neuronedge_os_ledger_with_head(&nonce)
        .await
        .unwrap();
    // The original writer advances its signed head after restore took its snapshot.
    defense(&h.runtime, CanaryTripped).await.unwrap();
    assert_eq!(
        rt.export_neuronedge_os_ledger_with_head(&nonce)
            .await
            .err()
            .unwrap()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
}

#[tokio::test]
async fn file_sink_rejects_invalid_defense_confirmations_without_advancing() {
    use neuronedge_os_types::{DefenseEventKind::*, Sha256Digest};
    use task_runtime_runtime::checkpoint::DefenseEventConfirmation;
    let (f, _) = ready(false, None).await;
    let rt = &f.h.runtime;
    let (ordinary, _) = rt.export_neuronedge_os_ledger().await.unwrap();
    defense(rt, CanaryTripped).await.unwrap();
    let (event, _) = defense(rt, TaintEscalated).await.unwrap();
    let (entries, cp) = rt.export_neuronedge_os_ledger().await.unwrap();
    let cp = cp.unwrap();
    let sink = open(&f.h.dir.path().join("checkpoint"), &f.h.state_dir).unwrap();
    let (live, counts) =
        f.h.admin
            .read(|tx| Ok((tx.live_authorizations()?, tx.hardware_counts()?)))
            .unwrap();
    let mut lower = counts.clone();
    let count = lower.get_mut("issue").unwrap();
    *count = count.checked_sub(1).unwrap();
    let writer = public(30);
    let wrong = public(32);
    let challenge = sink.challenge().unwrap();
    let valid = || DefenseEventConfirmation {
        entries: &entries,
        writer: TrustedKey {
            id: "writer",
            public_key: &writer,
        },
        expected_previous_head: Some(cp.head_hash),
        live: &live,
        counts: &counts,
        challenge,
        now: event.timestamp_ms,
        epoch_link: None,
        carry_over: None,
    };
    for request in [
        DefenseEventConfirmation {
            challenge: [0; 32],
            ..valid()
        },
        DefenseEventConfirmation {
            challenge: cp.sink_challenge,
            ..valid()
        },
        DefenseEventConfirmation {
            entries: &ordinary,
            ..valid()
        },
        DefenseEventConfirmation {
            expected_previous_head: Some(Sha256Digest::from_bytes([0; 32])),
            ..valid()
        },
        DefenseEventConfirmation {
            counts: &lower,
            ..valid()
        },
        DefenseEventConfirmation {
            writer: TrustedKey {
                id: "writer",
                public_key: &wrong,
            },
            ..valid()
        },
    ] {
        assert_eq!(
            sink.confirm_defense_event(request)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(sink.latest_confirmed().await.unwrap().as_ref(), Some(&cp));
    }
    let lock = fs::File::open(f.h.dir.path()).unwrap();
    lock.try_lock().unwrap();
    assert_eq!(
        sink.confirm_defense_event(valid())
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    drop(lock);
    assert_eq!(
        sink.confirm_defense_event(valid()).await.unwrap().head_hash,
        event.entry_hash
    );
}

#[tokio::test]
async fn defense_refuses_unknown_subjects_before_append() {
    use neuronedge_os_types::{
        ActionId, DefenseEventKind, DefenseSeverity, SessionId, Sha256Digest, TaskId,
    };
    let (h, _, _, _) = setup(false, None);
    let rt = &h.runtime;
    rt.create_task(&principal(ISSUER), create_request(N))
        .await
        .unwrap();
    let task = TaskId::parse(task_id(N).as_str()).unwrap();
    let tenant = neuronedge_os_types::TenantId::parse(ORG).unwrap();
    let session = rt
        .open_session(&principal(1005), &tenant, &task, rt.boot_session_epoch())
        .await
        .unwrap();
    for subject in [
        ReceiptSubject::Session {
            session_id: SessionId::parse("sess_00000000000000000000000000000011").unwrap(),
            task_id: task,
        },
        ReceiptSubject::Session {
            session_id: session.session_id,
            task_id: TaskId::parse(task_id(N + 1).as_str()).unwrap(),
        },
        ReceiptSubject::Action {
            action_id: ActionId::parse("act_00000000000000000000000000000011").unwrap(),
        },
    ] {
        assert_eq!(
            rt.record_and_confirm_defense_event(
                subject,
                DefenseEventKind::CanaryTripped,
                DefenseSeverity::High,
                None,
                Sha256Digest::from_bytes([1; 32]),
                Sha256Digest::from_bytes([2; 32])
            )
            .await
            .unwrap_err()
            .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
    assert!(h.admin.read(|tx| tx.neuron_receipts()).unwrap().is_empty());
}

#[tokio::test]
async fn retry_recovers_a_durable_checkpoint_after_a_lost_reply() {
    let (mut h, _, _, _) = setup(false, None);
    let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut h.config.authority_hardening else {
        unreachable!()
    };
    let gate = Arc::new(PausingSink {
        inner: cfg.checkpoint_sink.clone(),
        lose_defense_reply: true,
        entered: Default::default(),
        release: Default::default(),
        calls: Default::default(),
    });
    cfg.checkpoint_sink = gate.clone();
    h.runtime = h.restart();
    h.runtime
        .create_task(&principal(ISSUER), create_request(N))
        .await
        .unwrap();
    tokio::select! {
        _=gate.entered.notified()=>{},
        r=defense(&h.runtime,neuronedge_os_types::DefenseEventKind::CanaryTripped)=>panic!("unexpected response {r:?}"),
    }
    let stored = gate.latest_confirmed().await.unwrap().unwrap();
    assert_eq!(stored.confirmed_seq, 1);
    let rows = h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        h.runtime.confirm_existing_defense_event(1).await.unwrap(),
        stored
    );
    assert_eq!(gate.latest_confirmed().await.unwrap().unwrap(), stored);
    assert_eq!(h.admin.read(|tx| tx.neuron_receipts()).unwrap(), rows);
}

#[tokio::test]
async fn failed_clock_refuses_a_signed_export() {
    let (h, _, _, _) = setup(false, None);
    let nonce = "ab".repeat(32);
    h.runtime
        .export_neuronedge_os_ledger_with_head(&nonce)
        .await
        .unwrap();
    h.clock.set(at(NOW), 1, 2);
    assert_eq!(
        h.runtime
            .export_neuronedge_os_ledger_with_head(&nonce)
            .await
            .err()
            .unwrap()
            .reason_code,
        ReasonCode::TrustedTimeUncertain
    );
}

#[tokio::test]
async fn observation_events_require_external_confirmation() {
    use neuronedge_os_types::DefenseEventKind::{SinkholeClosed, SinkholeEngaged};
    for kind in [SinkholeEngaged, SinkholeClosed] {
        let (h, _, _, _) = setup(false, None);
        h.runtime
            .create_task(&principal(ISSUER), create_request(N))
            .await
            .unwrap();
        let (event, proof) = defense(&h.runtime, kind).await.unwrap();
        let proof = proof.unwrap();
        assert_eq!(proof.kind(), kind);
        assert_eq!(proof.entry_hash(), &event.entry_hash);
        assert_eq!(proof.confirmed_seq(), event.seq);
        fs::rename(
            h.dir.path().join("checkpoint"),
            h.dir.path().join("offline"),
        )
        .unwrap();
        assert_eq!(
            defense(&h.runtime, kind).await.unwrap_err().reason_code,
            ReasonCode::DependencyUnavailable
        );
        assert_eq!(h.admin.read(|tx| tx.neuron_receipts()).unwrap().len(), 2);
    }
}

mod anchoring {
    use super::*;
    use neuronedge_os_types::{DefenseEventKind, DefensePolicyV1, TenantId};
    use task_runtime_adapters::fakes::{coordinator::*, transport::ScriptedTransport};
    use task_runtime_core::coordinator::ExportHeadAnchorIntegrityStatus::*;
    use ExportHeadAnchorOutcome::*;

    fn assert_digest(value: &serde_json::Value) {
        let digest = value.as_str().unwrap().strip_prefix("sha-256:").unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
    fn tenant() -> TenantId {
        TenantId::parse(ORG).unwrap()
    }
    fn challenge(id: u64, prefix: Option<u64>) -> Response {
        challenge_until(id, prefix, 2_000_000_000_000)
    }
    fn challenge_until(id: u64, prefix: Option<u64>, expiry: u64) -> Response {
        success(
            json!({"schema_version":1,"challenge_id":format!("ehc_{id:032x}"),"auditor_nonce_hex":format!("{id:064x}"),"required_prefix_seq":prefix,"expires_at_ms":expiry}),
        )
    }
    fn accepted(status: &str) -> Response {
        success(json!({"schema_version":1,"integrity_status":status}))
    }
    fn attach(rt: &Runtime, script: Vec<Response>) -> Arc<ScriptedTransport> {
        let (client, http) = scripted_client(script).unwrap();
        rt.attach_coordinator(Arc::new(client)).unwrap();
        http
    }
    fn enable(rt: &Runtime, script: Vec<Response>) -> Arc<ScriptedTransport> {
        rt.enable_export_head_anchor_opt_in(Some(tenant())).unwrap();
        attach(rt, script)
    }
    fn body(http: &ScriptedTransport, index: usize) -> serde_json::Value {
        let request = &http.requests()[index];
        assert_eq!(request.path, "/v1/coordination/export-head-anchor");
        serde_json::from_slice(request.body.as_ref().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn consent_and_ownership_precede_http() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let http = attach(rt, vec![]);
        assert_eq!(rt.anchor_receipt_head(&tenant()).await.unwrap(), Disabled);
        assert!(rt.enable_export_head_anchor_opt_in(None).is_err());
        assert_eq!(rt.anchor_receipt_head(&tenant()).await.unwrap(), Disabled);
        assert!(rt.enable_export_head_anchor_opt_in(Some(tenant())).is_err());
        assert!(http.requests().is_empty());

        let rt = h.restart();
        let other = TenantId::parse(OTHER_ORG).unwrap();
        rt.enable_export_head_anchor_opt_in(Some(other.clone()))
            .unwrap();
        let http = attach(&rt, vec![]);
        assert_eq!(
            rt.anchor_receipt_head(&tenant())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        rt.tighten_defense_policy(
            &principal(RUNTIME_ADMIN),
            &tenant(),
            DefensePolicyV1 {
                friction_freeze_threshold: 15,
                ..DefensePolicyV1::strict_default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            rt.anchor_receipt_head(&other)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn foreign_task_grant_and_session_precede_http() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let other = TenantId::parse(OTHER_ORG).unwrap();
        rt.enable_export_head_anchor_opt_in(Some(other.clone()))
            .unwrap();
        let http = attach(rt, vec![]);
        issue(&h, rt, N, 1, None).await;
        defense(rt, DefenseEventKind::FrictionFreeze).await.unwrap();
        assert_eq!(
            rt.anchor_receipt_head(&other)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn each_foreign_owner_column_blocks_the_challenge() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let http = enable(rt, vec![]);
        issue(&h, rt, N, 1, None).await;
        defense(rt, DefenseEventKind::FrictionFreeze).await.unwrap();
        let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
        // Isolate each ownership check even when the other tables still match.
        db.pragma_update(None, "foreign_keys", false).unwrap();
        for (table, column) in [
            ("tasks", "org_id"),
            ("grants", "org_id"),
            ("sessions", "tenant_id"),
        ] {
            let sql = format!("UPDATE {table} SET {column}=?1");
            assert_eq!(db.execute(&sql, [OTHER_ORG]).unwrap(), 1);
            assert!(h.admin.read(|tx| tx.has_other_tenant_records(ORG)).unwrap());
            assert_eq!(
                rt.anchor_receipt_head(&tenant())
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
            assert_eq!(db.execute(&sql, [ORG]).unwrap(), 1);
            assert!(!h.admin.read(|tx| tx.has_other_tenant_records(ORG)).unwrap());
        }
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn foreign_fences_policy_and_provenance_block_challenges() {
        let (h, _, _, _) = setup(false, None);
        let http = enable(&h.runtime, vec![]);
        let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
        db.pragma_update(None, "foreign_keys", false).unwrap();
        for insert in [
            "INSERT INTO session_sinkholes VALUES('s',?1,'t','r','a',1,2,1,16384,'b',NULL,NULL,NULL)",
            "INSERT INTO task_quarantines VALUES('t',?1,'r',1,'b')",
            "INSERT INTO defense_policy_state VALUES(?1,'{}','d',1,'e',1)",
            "INSERT INTO workspace_provenance VALUES('w',?1,'e',1)",
        ] {
            db.execute(insert,[OTHER_ORG]).unwrap();
            assert_eq!(h.runtime.anchor_receipt_head(&tenant()).await.unwrap_err().reason_code,ReasonCode::AuthorityDenied);
            let table = insert.split_whitespace().nth(2).unwrap();
            db.execute(&format!("DELETE FROM {table}"),[]).unwrap();
        }
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn invalid_signing_identities_never_request_challenges() {
        for key in ["ledger_origin", "database_epoch", "signer_key_id"] {
            let (h, _, _, _) = setup(false, None);
            let rt = h.restart_with(|cfg| {
                if key == "signer_key_id" {
                    let AuthorityHardening::NeuronEdgeOsStrict(strict) =
                        &mut cfg.authority_hardening
                    else {
                        unreachable!()
                    };
                    strict.receipt_signing_key_id = "x".repeat(65);
                }
            });
            if key != "signer_key_id" {
                let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
                db.execute(
                    "INSERT OR REPLACE INTO meta(key,value) VALUES(?1,'db_bad')",
                    [key],
                )
                .unwrap();
            }
            let http = enable(&rt, vec![]);
            assert!(rt.anchor_receipt_head(&tenant()).await.is_err());
            assert!(http.requests().is_empty(), "{key}");
        }
    }

    #[tokio::test]
    async fn expired_challenges_never_submit() {
        let (h, _, _, _) = setup(false, None);
        let now = at(NOW).unix_ms();
        let http = enable(
            &h.runtime,
            vec![
                challenge_until(1, None, now - 1),
                challenge_until(2, None, now),
            ],
        );
        for _ in 0..2 {
            assert_eq!(
                h.runtime
                    .anchor_receipt_head(&tenant())
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::CoordinatorUnavailable
            );
        }
        assert_eq!(http.requests().len(), 2);
        assert!(http
            .requests()
            .iter()
            .all(|r| r.path.ends_with("challenge")));
    }

    struct PausedHttp {
        http: ScriptedTransport,
        pause_at: &'static str,
        entered: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl task_runtime_adapters::transport::HttpTransport for PausedHttp {
        async fn send(&self, request: task_runtime_adapters::transport::HttpRequest) -> Response {
            let pause = request.path().ends_with(self.pause_at);
            let response = self.http.send(request).await;
            if pause {
                self.entered.notify_one();
                self.resume.notified().await;
            }
            response
        }
    }

    fn pause_http(rt: &Runtime, pause_at: &'static str) -> Arc<PausedHttp> {
        use task_runtime_adapters::{
            reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
            transport::Origin,
        };
        let transport = Arc::new(PausedHttp {
            http: ScriptedTransport::new(vec![challenge(1, None), accepted("verified")]),
            pause_at,
            entered: Default::default(),
            resume: Default::default(),
        });
        let client = HttpCoordinatorClient::new(
            CoordinatorConfig {
                coordinator_id: "coordinator-1".into(),
                origin: Origin::parse("https://coordinator.example").unwrap(),
                keyid: "test-key".into(),
                timeout_ms: 5000,
            },
            &[11; 32],
            Some(transport.clone()),
        )
        .unwrap();
        rt.enable_export_head_anchor_opt_in(Some(tenant())).unwrap();
        rt.attach_coordinator(Arc::new(client)).unwrap();
        transport
    }

    #[tokio::test]
    async fn snapshot_rechecks_ownership_and_restore_marker_after_challenge() {
        for restoring in [false, true] {
            let (h, _, _, _) = setup(false, None);
            let rt = &h.runtime;
            let http = pause_http(rt, "challenge");
            let owner = tenant();
            let attempt = rt.anchor_receipt_head(&owner);
            tokio::pin!(attempt);
            tokio::select! {
                _ = http.entered.notified() => (),
                result = &mut attempt => panic!("{result:?}"),
            }
            let reason = if restoring {
                fs::write(h.state_dir.join("restore-pending.json"), "{}").unwrap();
                ReasonCode::QuarantinedRestore
            } else {
                let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
                db.execute(
                    "INSERT INTO workspace_provenance VALUES('w',?1,'e',1)",
                    [OTHER_ORG],
                )
                .unwrap();
                ReasonCode::AuthorityDenied
            };
            http.resume.notify_one();
            assert_eq!(attempt.await.unwrap_err().reason_code, reason);
            assert_eq!(
                rt.anchor_receipt_head(&owner)
                    .await
                    .unwrap_err()
                    .reason_code,
                reason
            );
            assert_eq!(http.http.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn submission_releases_confirmation_and_serializes_attempts() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let http = pause_http(rt, "anchor");
        let owner = tenant();
        let attempt = rt.anchor_receipt_head(&owner);
        tokio::pin!(attempt);
        tokio::select! {
            _ = http.entered.notified() => (),
            result = &mut attempt => panic!("{result:?}"),
        }
        assert!(h
            .admin
            .read(|tx| tx.get_meta("export_head_anchor_pending"))
            .unwrap()
            .is_some());
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            rt.export_neuronedge_os_ledger_with_head(&"ab".repeat(32)),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::select! {
            biased;
            result = rt.anchor_receipt_head(&owner) => panic!("{result:?}"),
            _ = std::future::ready(()) => (),
        }
        assert_eq!(http.http.requests().len(), 2);
        http.resume.notify_one();
        assert!(matches!(attempt.await.unwrap(), Anchored { .. }));
    }

    #[tokio::test]
    async fn baseline_growth_and_prefix() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let http = enable(
            rt,
            vec![
                challenge(1, None),
                accepted("verified_baseline"),
                challenge(2, None),
                accepted("verified"),
                challenge(3, Some(1)),
                accepted("verified"),
            ],
        );
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored {
                integrity_status: VerifiedBaseline,
                last_seq: 0,
                used_prefix_anchor: false,
                ..
            }
        ));
        rt.create_task(&principal(ISSUER), create_request(N))
            .await
            .unwrap();
        let (first, _) = defense(rt, DefenseEventKind::FrictionFreeze).await.unwrap();
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored {
                integrity_status: Verified,
                last_seq: 1,
                used_prefix_anchor: false,
                ..
            }
        ));
        defense(rt, DefenseEventKind::SinkholeEngaged)
            .await
            .unwrap();
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored {
                integrity_status: Verified,
                last_seq: 2,
                confirmed_seq: 2,
                used_prefix_anchor: true,
                ..
            }
        ));
        assert_eq!(http.requests().len(), 6);
        for i in [0, 2, 4] {
            let r = &http.requests()[i];
            assert_eq!(r.path, "/v1/coordination/export-head-challenge");
            assert_eq!(r.body.as_deref(), Some(b"{}".as_slice()));
        }
        for i in [1, 3] {
            assert!(body(&http, i).get("prefix_anchor_head").is_none());
        }
        let last = body(&http, 5);
        assert_eq!(last.as_object().unwrap().len(), 4);
        for key in ["export_head", "prefix_anchor_head"] {
            let head = &last[key];
            let keys = [
                "signer_key_id",
                "ledger_id",
                "database_epoch",
                "epoch_link",
                "first_seq",
                "last_seq",
                "head_hash",
                "total_entries",
                "confirmed_seq",
                "confirmed_head_hash",
                "checkpoint_digest",
                "exported_at_ms",
                "auditor_nonce_hex",
                "signature_hex",
            ];
            assert_eq!(head.as_object().unwrap().len(), keys.len());
            for field in keys {
                assert!(head.get(field).is_some(), "missing {field}");
            }
            assert!(head.get("signature").is_none());
            let signature = head["signature_hex"].as_str().unwrap();
            assert_eq!(signature.len(), 128);
            assert!(signature
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            assert_digest(&head["head_hash"]);
        }
        for key in ["confirmed_head_hash", "checkpoint_digest"] {
            assert_digest(&last["export_head"][key]);
        }
        let prefix = &last["prefix_anchor_head"];
        assert_eq!(prefix["head_hash"], first.entry_hash.to_oags_string());
        assert_eq!(prefix["confirmed_seq"], 0);
        assert_eq!(
            prefix["auditor_nonce_hex"],
            task_runtime_runtime::derive_prefix_anchor_nonce_hex(&format!("{:064x}", 3), 1)
        );
        assert_eq!(last["export_head"]["last_seq"], 2);
        assert_eq!(
            last["prefix_anchor_head"]["exported_at_ms"],
            last["export_head"]["exported_at_ms"]
        );
    }

    #[tokio::test]
    async fn retry_and_rejection_preserve_epoch() {
        let (h, _, _, _) = setup(false, None);
        let rt = &h.runtime;
        let epoch = || {
            h.admin
                .read(|tx| tx.get_meta("export_head_anchor_epoch"))
                .unwrap()
        };
        let http = enable(
            rt,
            vec![
                challenge(1, None),
                rejection(409, "LEDGER_CONTINUITY_VIOLATION"),
                rejection(404, "NOT_FOUND"),
                challenge(2, None),
                rejection(409, "CONFLICT"),
                challenge(3, None),
                accepted("verified"),
                challenge(4, None),
                rejection(409, "CONFLICT"),
                challenge(5, None),
                rejection(409, "CONFLICT"),
            ],
        );
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            ContinuityViolation { last_seq: 0, .. }
        ));
        assert_eq!(epoch(), None);
        assert_eq!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            UnsupportedByCoordinator
        );
        assert_eq!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            UnsupportedByCoordinator
        );
        assert_eq!(http.requests().len(), 3);
        h.clock.set(at(NOW).plus_seconds(60), 60000, 1);
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored { .. }
        ));
        assert_eq!(epoch(), Some(rt.hardware_identity().unwrap().1));
        assert_ne!(
            body(&http, 4)["challenge_id"],
            body(&http, 6)["challenge_id"]
        );
        assert_eq!(
            rt.anchor_receipt_head(&tenant())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::CoordinatorUnavailable
        );
        assert_eq!(http.requests().len(), 11);
    }

    #[tokio::test]
    async fn lost_baseline_reply_after_genesis_restore_survives_restart() {
        use task_runtime_adapters::transport::TransportError;
        for (last, old, new, recovered) in [
            (2, Some(1), Some(2), Some(true)),
            (2, Some(1), Some(1), Some(false)),
            (2, Some(2), Some(2), None),
            (0, None, None, None),
            (2, Some(1), Some(3), None),
        ] {
            let (h, _, _, _) = setup(false, None);
            let admin = principal(RUNTIME_ADMIN);
            let backup = h.dir.path().join("backup");
            let dir = h.dir.path().join("restored");
            h.runtime.backup(&admin, &backup).await.unwrap();
            restore::restore_state(&backup, &dir).unwrap();
            let (rt, store) = h.runtime_over(&dir);
            rt.begin_restore(&admin).await.unwrap();
            for i in 1..=last {
                issue(&h, &rt, N + i, i, None).await;
            }
            let http = enable(&rt, vec![challenge(1, old), Err(TransportError::Timeout)]);
            assert_eq!(
                rt.anchor_receipt_head(&tenant())
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::CoordinatorUnavailable
            );
            let first = body(&http, 1);
            assert!(first["export_head"]["epoch_link"].is_null());
            assert!(first.get("prefix_anchor_head").is_none());
            let pending = || {
                store
                    .read(|tx| tx.get_meta("export_head_anchor_pending"))
                    .unwrap()
            };
            let epoch = rt.hardware_identity().unwrap().1;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&pending().unwrap()).unwrap(),
                json!({"epoch":epoch,"challenge_required_prefix_seq":old,"submitted_last_seq":last})
            );
            drop(rt);
            let (rt, _) = h.runtime_over(&dir);
            issue(&h, &rt, N + last + 1, last + 1, None).await;
            let http = enable(&rt, vec![challenge(2, new), accepted("verified")]);
            let outcome = rt.anchor_receipt_head(&tenant()).await;
            if let Some(prefix) = recovered {
                assert!(
                    matches!(outcome.unwrap(),Anchored{used_prefix_anchor,..} if used_prefix_anchor == prefix)
                );
                let second = body(&http, 1);
                assert_eq!(second.get("prefix_anchor_head").is_some(), prefix);
                if prefix {
                    assert_eq!(second["prefix_anchor_head"]["last_seq"], last);
                }
                assert!(pending().is_none());
                assert_eq!(
                    store
                        .read(|tx| tx.get_meta("export_head_anchor_epoch"))
                        .unwrap(),
                    Some(epoch)
                );
            } else {
                assert_eq!(
                    outcome.unwrap_err().reason_code,
                    ReasonCode::CoordinatorUnavailable
                );
                assert_eq!(http.requests().len(), 1);
                assert!(pending().is_some());
                assert!(store
                    .read(|tx| tx.get_meta("export_head_anchor_epoch"))
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[tokio::test]
    async fn explicit_rejections_clear_pending_submissions() {
        for (status, code) in [
            (401, "SIGNATURE_INVALID"),
            (403, "FORBIDDEN"),
            (404, "NOT_FOUND"),
            (409, "LEDGER_CONTINUITY_VIOLATION"),
            (409, "CONFLICT"),
        ] {
            let (h, _, _, _) = setup(false, None);
            let http = enable(
                &h.runtime,
                vec![challenge(1, None), rejection(status, code)],
            );
            let _ = h.runtime.anchor_receipt_head(&tenant()).await;
            assert_eq!(
                http.requests().len(),
                if code == "CONFLICT" { 3 } else { 2 }
            );
            for key in ["export_head_anchor_epoch", "export_head_anchor_pending"] {
                assert!(h.admin.read(|tx| tx.get_meta(key)).unwrap().is_none());
            }
        }
    }

    #[tokio::test]
    async fn restored_epoch_requires_its_own_baseline_across_reopen() {
        let (h, _, _, _) = setup(false, None);
        let admin = principal(RUNTIME_ADMIN);
        let backup = h.dir.path().join("backup");
        h.runtime.backup(&admin, &backup).await.unwrap();
        h.runtime
            .create_task(&principal(ISSUER), create_request(N))
            .await
            .unwrap();
        defense(&h.runtime, DefenseEventKind::SinkholeEngaged)
            .await
            .unwrap();
        let dir = h.dir.path().join("restored");
        restore::restore_state(&backup, &dir).unwrap();
        let (rt, reader) = h.runtime_over(&dir);
        rt.begin_restore(&admin).await.unwrap();
        issue(&h, &rt, N + 1, 1, None).await;
        issue(&h, &rt, N + 2, 2, None).await;
        let http = enable(
            &rt,
            vec![challenge(1, Some(1)), accepted("epoch_linked_unproven_gap")],
        );
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored {
                integrity_status: EpochLinkedUnprovenGap,
                used_prefix_anchor: false,
                last_seq: 2,
                ..
            }
        ));
        assert!(body(&http, 1).get("prefix_anchor_head").is_none());
        assert_eq!(
            reader
                .read(|tx| tx.get_meta("export_head_anchor_epoch"))
                .unwrap(),
            Some(rt.hardware_identity().unwrap().1)
        );
        drop(rt);
        let (rt, _) = h.runtime_over(&dir);
        let http = enable(&rt, vec![challenge(2, Some(1)), accepted("verified")]);
        assert!(matches!(
            rt.anchor_receipt_head(&tenant()).await.unwrap(),
            Anchored {
                used_prefix_anchor: true,
                ..
            }
        ));
        assert_eq!(body(&http, 1)["prefix_anchor_head"]["last_seq"], 1);
        for key in ["export_head", "prefix_anchor_head"] {
            assert_digest(&body(&http, 1)[key]["epoch_link"]["previous_head_hash"]);
        }
    }
}
