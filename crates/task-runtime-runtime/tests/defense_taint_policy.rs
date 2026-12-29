//! Causal taint and tenant policy integration tests.
#[path = "support/hardware.rs"]
mod strict_support;
mod support;
use neuronedge_os_receipts::{LedgerReceiptEntry, ReceiptKindV2, ReceiptSubject};
use neuronedge_os_types::{
    DefenseEventKind, DefensePolicyV1, TaintClass, TaskId, TenantId, WorkspaceStorageId,
};
use std::sync::Arc;
use strict_support::*;
use support::*;
use task_runtime_core::{
    reason::ReasonCode,
    records::action_intent::{ActionIntent, ActionState},
    roles::Role,
    state::TaskState,
};
use task_runtime_runtime::*;

fn tenant() -> TenantId {
    TenantId::parse(ORG).unwrap()
}
fn task(n: u32) -> TaskId {
    TaskId::parse(task_id(n).as_str()).unwrap()
}
fn ws(n: u32) -> WorkspaceStorageId {
    WorkspaceStorageId::parse(&format!("ws_{n:032x}")).unwrap()
}
fn policy(threshold: u32) -> DefensePolicyV1 {
    DefensePolicyV1 {
        friction_freeze_threshold: threshold,
        ..DefensePolicyV1::strict_default()
    }
}
async fn mark(h: &Harness, n: u32, c: TaintClass) -> TaintMutationOutcome {
    h.runtime
        .record_task_taint(&tenant(), &task(n), c, "source")
        .await
        .unwrap()
}
fn classes(h: &Harness, n: u32) -> Vec<TaintClass> {
    h.runtime.task_taint_classes(&task_id(n)).unwrap().0
}
#[tokio::test]
async fn monotonic_across_lease_expiry_and_restart() {
    let f = plain(1).await;
    let h = &f.h;
    let first = mark(h, 1, TaintClass::UntrustedWeb).await;
    assert!(first.newly_marked);
    assert!(!mark(h, 1, TaintClass::UntrustedWeb).await.newly_marked);
    for bad in ["".to_owned(), "x".repeat(129)] {
        assert!(h
            .runtime
            .record_task_taint(&tenant(), &task(1), TaintClass::UntrustedToolOutput, &bad)
            .await
            .is_err());
    }
    h.clock.set(at(NOW).plus_seconds(901), 901000, 1);
    assert_eq!(
        h.runtime.lease_tick().unwrap().paused,
        vec![(task_id(1), ReasonCode::ExecutionLeaseExpired)]
    );
    assert_eq!(classes(h, 1), vec![TaintClass::UntrustedWeb]);
    let Fixture { h, _lane, _run, .. } = f;
    drop((_lane, _run));
    drop((h.runtime, h.admin));
    let store = task_runtime_store::Store::open(
        &h.dir.path().join("store.db"),
        task_runtime_store::OpenOptions {
            busy_timeout_ms: 2000,
            new_epoch: id("db_00000000000000000000000000000002"),
        },
    )
    .unwrap();
    let restart = runtime::Runtime::new(store, h.parts.adapters(), h.config, h.lock).unwrap();
    assert_eq!(
        restart.task_taint_classes(&task_id(1)).unwrap(),
        (first.task_taint_classes, first.task_taint_digest)
    );
}
async fn propose_merge(h: &Harness, n: u32, key: &str) -> ActionIntent {
    h.runtime
        .propose_action(&task_id(n), 1, merge_action(42), "merge_change", key)
        .await
        .unwrap()
}
#[tokio::test]
async fn workspace_propagation_and_ownership() {
    for before in [false, true] {
        let f = world(1, Setup::default(), Some(not_required), None).await;
        let h = &f.h;
        let rt = &h.runtime;
        for n in 2..=5 {
            rt.create_task(&principal(ISSUER), create_request(n))
                .await
                .unwrap();
        }
        let t = tenant();
        let w = ws(1);
        let class = if before {
            TaintClass::UntrustedWeb
        } else {
            TaintClass::UntrustedRepoContent
        };
        rt.register_clean_workspace(&t, &w).await.unwrap();
        assert!(rt
            .attach_workspace(&t, &task(1), &w, false)
            .await
            .unwrap()
            .task_taint_classes
            .is_empty());
        rt.register_clean_workspace(&t, &ws(2)).await.unwrap();
        rt.attach_workspace(&t, &task(1), &ws(2), true)
            .await
            .unwrap();
        rt.attach_workspace(&t, &task(3), &ws(2), false)
            .await
            .unwrap();
        if before {
            mark(h, 2, class).await;
        }
        let outcome = rt.attach_workspace(&t, &task(2), &w, true).await.unwrap();
        if before {
            assert!(outcome.escalated_task_ids.contains(&task(1)));
        } else {
            assert!(classes(h, 1).is_empty());
            rt.attach_workspace(&t, &task(2), &w, false).await.unwrap();
            let result = mark(h, 2, class).await;
            assert_eq!(result.affected_reader_tasks, vec![task(1), task(3)]);
        }
        for n in [1, 3] {
            assert_eq!(classes(h, n), vec![TaintClass::CrossSessionArtifact, class]);
        }
        assert_eq!(
            rt.attach_workspace(&t, &task(4), &w, true)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::TargetConflict
        );
        assert!(classes(h, 4).is_empty());
        let other = TenantId::parse(OTHER_ORG).unwrap();
        rt.register_clean_workspace(&other, &ws(3)).await.unwrap();
        assert_eq!(
            rt.attach_workspace(&t, &task(4), &ws(3), false)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        rt.detach_workspace(&t, &task(2), &w).await.unwrap();
        rt.detach_workspace(&t, &task(1), &w).await.unwrap();
        assert_eq!(
            rt.register_clean_workspace(&t, &w)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(
            rt.attach_workspace(&t, &task(4), &w, false)
                .await
                .unwrap()
                .task_taint_classes,
            classes(h, 1)
        );
        assert_eq!(
            rt.attach_workspace(&t, &task(5), &ws(4), false)
                .await
                .unwrap()
                .task_taint_classes,
            vec![TaintClass::CrossSessionArtifact]
        );
        rt.detach_workspace(&t, &task(5), &ws(4)).await.unwrap();
        assert!(rt.register_clean_workspace(&t, &ws(4)).await.is_err());
        assert_eq!(
            propose_merge(h, 1, "reader").await.state,
            ActionState::ApprovalPending
        );
    }
}
#[tokio::test]
async fn restore_fences_clean_provenance() {
    let h = Harness::build(Setup::default());
    let admin = principal(RUNTIME_ADMIN);
    h.runtime
        .register_clean_workspace(&tenant(), &ws(1))
        .await
        .unwrap();
    let backup = h.dir.path().join("backup");
    h.runtime.backup(&admin, &backup).await.unwrap();
    let dir = h.dir.path().join("restored");
    restore::restore_state(&backup, &dir).unwrap();
    let (rt, _reader) = h.runtime_over(&dir);
    rt.begin_restore(&admin).await.unwrap();
    rt.create_task(&principal(ISSUER), create_request(1))
        .await
        .unwrap();
    assert!(rt
        .register_clean_workspace(&tenant(), &ws(1))
        .await
        .is_err());
    assert_eq!(
        rt.attach_workspace(&tenant(), &task(1), &ws(1), false)
            .await
            .unwrap()
            .task_taint_classes,
        vec![TaintClass::CrossSessionArtifact]
    );
}
async fn decide(
    h: &Harness,
    key: &Key,
    a: &ActionIntent,
    v3: bool,
    drift: bool,
) -> Result<(), task_runtime_core::error::RuntimeError> {
    let rt = &h.runtime;
    let who = principal(APPROVER);
    let id = actions::approval_id_for(&a.attempt_id);
    let v = rt.get_approval_request(&who, &id).await.unwrap();
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let expiry = at(NOW).plus_seconds(60);
    let c = if v3 {
        approval_hardware_challenge_with_taint(
            &v.core_digest,
            &id,
            &v.nonce,
            expiry,
            &ledger,
            &epoch,
            &v.taint_set_digest,
        )
    } else {
        approval_hardware_challenge(&v.core_digest, &id, &v.nonce, expiry, &ledger, &epoch)
    }
    .unwrap();
    if drift {
        mark(h, 1, TaintClass::UntrustedRepoContent).await;
        let stale = rt.get_approval_request(&who, &id).await.unwrap();
        assert!(stale.stale_inspection);
        assert_eq!(stale.nonce, v.nonce);
    }
    rt.submit_approval_with_hardware_key(
        &who,
        &id,
        &v.nonce,
        "decision",
        expiry,
        &key.assertion("approve", c, 1),
    )
    .await
    .map(drop)
}
#[tokio::test]
async fn step_up_requires_v3_and_dispatches() {
    let (h, lanes, _, key) = setup(false, None);
    h.write_policy(not_required);
    h.runtime
        .create_task(&principal(ISSUER), create_request(1))
        .await
        .unwrap();
    let mut grant = grant_request(1, 1);
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
    grant.budget_limits = BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".into(),
            amount: 2,
        },
        BudgetValue {
            unit: "tokens".into(),
            amount: 1000,
        },
    ])
    .unwrap();
    issue_request(&h, &h.runtime, 1, 1, grant).await;
    let (_run, _lane, a) = propose(&h.runtime, &lanes, 1).await;
    assert_eq!(a.state, ActionState::Ready);
    h.runtime.dispatch(&a.task_id, &a.action_id).await.unwrap();
    mark(&h, 1, TaintClass::UntrustedWeb).await;
    let a = propose_merge(&h, 1, "tainted").await;
    assert_eq!(a.state, ActionState::ApprovalPending);
    assert_eq!(
        h.task(&task_id(1)).unwrap().state,
        TaskState::PausedApproval
    );
    assert_eq!(
        decide(&h, &key, &a, false, false)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    decide(&h, &key, &a, true, false).await.unwrap();
    let approval = actions::approval_id_for(&a.attempt_id);
    assert_eq!(
        h.admin
            .read(|tx| tx.approval_defense_binding(&approval))
            .unwrap()
            .1,
        3
    );
    h.runtime.dispatch(&a.task_id, &a.action_id).await.unwrap();
    assert_eq!(h.target.sent(), 2);
    assert!(!is_side_effecting_action(
        task_runtime_core::motion::EDGE_OBSERVE_ADAPTER
    ));
    assert!(is_side_effecting_action("unknown"));
}
#[tokio::test]
async fn stale_views_submissions_and_dispatch_never_send() {
    for (tainted, submission, policy_change) in [
        (true, true, false),
        (false, false, false),
        (true, false, false),
        (false, false, true),
    ] {
        let (h, lanes, _, key) = setup(false, None);
        issue(&h, &h.runtime, 1, 1, None).await;
        if tainted {
            mark(&h, 1, TaintClass::UntrustedWeb).await;
        }
        let (_run, _lane, a) = propose(&h.runtime, &lanes, 1).await;
        let result = decide(&h, &key, &a, true, submission).await;
        if submission {
            assert_eq!(result.unwrap_err().reason_code, ReasonCode::StaleInspection);
            let who = principal(APPROVER);
            let id = actions::approval_id_for(&a.attempt_id);
            let view = h.runtime.get_approval_request(&who, &id).await.unwrap();
            assert!(view.stale_inspection);
            assert_eq!(
                h.runtime
                    .submit_approval(&who, &id, &view.nonce, "stale")
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::StaleInspection
            );
            h.runtime
                .deny_approval(&who, &id, &view.nonce)
                .await
                .unwrap();
            assert_ne!(h.task(&a.task_id).unwrap().state, TaskState::PausedApproval);
        } else {
            result.unwrap();
            if policy_change {
                h.runtime
                    .tighten_defense_policy(&principal(RUNTIME_ADMIN), &tenant(), policy(15))
                    .await
                    .unwrap();
            } else {
                mark(&h, 1, TaintClass::UntrustedRepoContent).await;
            }
            expect_refusal(
                h.runtime.dispatch(&a.task_id, &a.action_id).await,
                ReasonCode::StaleInspection,
            );
            assert_eq!(h.attempt(&a.action_id).state, ActionState::KnownNoEffect);
            assert_eq!(
                h.receipt_of(&a).unwrap().outcome_reason_code,
                Some(ReasonCode::StaleInspection)
            );
        }
        assert_eq!(h.target.sent(), 0);
    }
}
#[tokio::test]
async fn drift_at_intent_or_marker_closes_without_send_and_retry_steps_up() {
    for call in [1, 2] {
        let hook = Arc::new(Hook::default());
        let f = world(
            1,
            Setup {
                lifecycle_hook: Some(hook.clone()),
                ..Setup::default()
            },
            Some(not_required),
            None,
        )
        .await;
        let a = ready_attempt(&f.h, 1, 42).await;
        let admin = f.h.admin.clone();
        hook.arm(call, move || {
            admin
                .immediate(|tx| {
                    tx.record_task_taint(&tenant(), &task(1), TaintClass::UntrustedWeb, "web", 1)
                })
                .unwrap();
        });
        expect_refusal(f.dispatch(&a).await, ReasonCode::StaleInspection);
        let closed = f.h.attempt(&a.action_id);
        assert_eq!(closed.state, ActionState::KnownNoEffect);
        assert!(closed.dispatch_started_at.is_none());
        assert_eq!(f.h.target.sent(), 0);
        expect_refusal(
            f.h.runtime.retry(&a.task_id, &a.action_id).await,
            ReasonCode::ApprovalRequired,
        );
        assert_eq!(
            f.h.attempt(&a.action_id).state,
            ActionState::ApprovalPending
        );
    }
}

fn admin_harness() -> Harness {
    let (mut h, _, _, _) = setup(false, None);
    let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut h.config.authority_hardening else {
        unreachable!()
    };
    for (seed, id, owner) in [
        (12, "admin", "local:operator-2"),
        (13, "other", "local:other"),
    ] {
        let (id, key) = Key::Ed(seed).enrollment(id, owner, Role::RuntimeAdministrator);
        cfg.enrolled_keys.insert(id, key);
    }
    let roles = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    h.write_role_map(&format!("{roles}\n[[entries]]\nuid = 2020\nroles = [\"runtime_administrator\"]\nperson_subject = \"local:other\"\norg_ids = [\"{OTHER_ORG}\"]\n"));
    h.runtime = h.restart();
    h
}
fn assertion(c: &DefenseRelaxationChallenge) -> HardwareKeySubmission {
    Key::Ed(12).assertion("admin", c.challenge_bytes, 1)
}
async fn assert_confirmed(h: &Harness, seq: u64) {
    let (log, cp) = h.runtime.export_neuronedge_os_ledger().await.unwrap();
    assert_eq!(log.len() as u64, seq);
    let bytes = h
        .admin
        .read(|tx| tx.last_neuron_receipt())
        .unwrap()
        .unwrap();
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        wire["subject"],
        serde_json::json!({"type":"tenant","tenant_id":ORG})
    );
    assert_eq!(cp.unwrap().confirmed_seq, seq);
    let LedgerReceiptEntry::V2(event) = log.last().unwrap() else {
        panic!("expected defense event")
    };
    assert_eq!(
        event.subject,
        ReceiptSubject::Tenant {
            tenant_id: tenant()
        }
    );
    assert!(matches!(
        event.kind,
        ReceiptKindV2::DefenseEvent {
            kind: DefenseEventKind::DefensePolicyChanged,
            ..
        }
    ));
    assert_eq!(
        event.payload_digest,
        *h.runtime
            .effective_defense_policy(&tenant())
            .unwrap()
            .effective_policy_digest
            .as_digest()
    );
}
#[tokio::test]
async fn tenant_policy_and_hardware_challenges() {
    let h = admin_harness();
    let rt = &h.runtime;
    let admin = principal(RUNTIME_ADMIN);
    let t = tenant();
    let other = TenantId::parse(OTHER_ORG).unwrap();
    let unrelated = rt
        .record_and_confirm_defense_event(
            ReceiptSubject::Tenant {
                tenant_id: t.clone(),
            },
            DefenseEventKind::CanaryTripped,
            neuronedge_os_types::DefenseSeverity::High,
            None,
            neuronedge_os_types::Sha256Digest::from_bytes([0; 32]),
            neuronedge_os_types::Sha256Digest::from_bytes([0; 32]),
        )
        .await;
    assert_eq!(
        unrelated.unwrap_err().reason_code,
        ReasonCode::AuthorityDenied
    );
    let zero = neuronedge_os_types::Sha256Digest::from_bytes([0; 32]);
    assert_eq!(
        rt.record_and_confirm_defense_event(
            ReceiptSubject::Tenant {
                tenant_id: t.clone()
            },
            DefenseEventKind::DefensePolicyChanged,
            neuronedge_os_types::DefenseSeverity::High,
            None,
            zero,
            zero
        )
        .await
        .unwrap_err()
        .reason_code,
        ReasonCode::AuthorityDenied
    );
    assert!(h.admin.read(|tx| tx.neuron_receipts()).unwrap().is_empty());
    let initial = rt.effective_defense_policy(&t).unwrap();
    assert_eq!(initial.policy, DefensePolicyV1::strict_default());
    assert_eq!(initial.policy_revision, 0);
    for p in [
        policy(25),
        policy(26),
        policy(9),
        DefensePolicyV1 {
            friction_engine_enabled: false,
            ..policy(15)
        },
    ] {
        assert_eq!(
            rt.tighten_defense_policy(&admin, &t, p)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
    for (threshold, ttl) in [(25, 1), (15, 1), (9, 1), (30, 0), (30, 900001)] {
        assert_eq!(
            rt.issue_defense_relaxation_challenge(&admin, &t, policy(threshold), ttl)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
    let old = rt
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 900000)
        .await
        .unwrap();
    let next = rt
        .tighten_defense_policy(&admin, &t, policy(15))
        .await
        .unwrap();
    assert_eq!((next.policy, next.policy_revision), (policy(15), 1));
    assert_confirmed(&h, 1).await;
    assert!(h
        .admin
        .read(|tx| tx.relaxation(&old.challenge_id))
        .unwrap()
        .unwrap()
        .consumed_at_ms
        .is_some());
    assert_eq!(
        rt.relax_defense_policy(&admin, &t, &old.challenge_id, policy(30), &assertion(&old))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let c = rt
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 10000)
        .await
        .unwrap();
    assert_eq!(c.nonce.len(), 64);
    assert_eq!(c.challenge_id.strip_prefix("drc_").unwrap().len(), 32);
    assert_eq!(
        c.challenge_bytes,
        defense_policy_relaxation_hardware_challenge(
            &t,
            &c.old_policy_digest,
            &c.new_policy_digest,
            1,
            &c.nonce,
            c.expires_at_ms,
            &c.ledger_id,
            &c.database_epoch
        )
        .unwrap()
    );
    let proof = assertion(&c);
    assert_eq!(
        rt.issue_defense_relaxation_challenge(&admin, &other, policy(30), 100)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let b = rt
        .issue_defense_relaxation_challenge(&principal(2020), &other, policy(30), 10000)
        .await
        .unwrap();
    let wrong_owner = assertion(&b);
    for (uid, scope, id, threshold, signature) in [
        (RUNTIME_ADMIN, &other, &c.challenge_id, 30, &proof),
        (2020, &other, &c.challenge_id, 30, &proof),
        (2020, &other, &b.challenge_id, 30, &wrong_owner),
        (RUNTIME_ADMIN, &t, &c.challenge_id, 31, &proof),
        (RUNTIME_ADMIN, &t, &c.challenge_id, 30, &wrong_owner),
    ] {
        assert_eq!(
            rt.relax_defense_policy(&principal(uid), scope, id, policy(threshold), signature)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
    assert_eq!(h.admin.read(|tx| tx.get_hw_sign_count("admin")).unwrap(), 0);
    let sibling = rt
        .issue_defense_relaxation_challenge(&admin, &t, policy(32), 10000)
        .await
        .unwrap();
    let relaxed = rt
        .relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &proof)
        .await
        .unwrap();
    assert_eq!((relaxed.policy, relaxed.policy_revision), (policy(30), 2));
    assert_confirmed(&h, 2).await;
    assert_eq!(h.admin.read(|tx| tx.get_hw_sign_count("admin")).unwrap(), 1);
    assert!(h
        .admin
        .read(|tx| tx.relaxation(&sibling.challenge_id))
        .unwrap()
        .unwrap()
        .consumed_at_ms
        .is_some());
    assert!(h
        .admin
        .read(|tx| tx.relaxation(&b.challenge_id))
        .unwrap()
        .unwrap()
        .consumed_at_ms
        .is_none());
    assert_eq!(
        rt.relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &proof)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    let untouched = rt.effective_defense_policy(&other).unwrap();
    assert_eq!(
        (untouched.policy, untouched.policy_revision),
        (policy(25), 0)
    );
    let reopened = h.restart();
    assert_eq!(
        reopened
            .effective_defense_policy(&t)
            .unwrap()
            .policy_revision,
        2
    );
    assert_eq!(
        reopened
            .confirm_existing_defense_event(2)
            .await
            .unwrap()
            .confirmed_seq,
        2
    );
}
#[tokio::test]
async fn expiry_and_missing_hardware_fail_closed() {
    let h = admin_harness();
    let admin = principal(RUNTIME_ADMIN);
    let t = tenant();
    let c = h
        .runtime
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 1000)
        .await
        .unwrap();
    let proof = assertion(&c);
    h.clock.set(at(NOW).plus_seconds(1), 1000, 1);
    let standard = Harness::build(Setup::default());
    for rt in [&standard.runtime, &h.runtime] {
        assert_eq!(
            rt.relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &proof)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(rt.effective_defense_policy(&t).unwrap().policy_revision, 0);
    }
    assert_eq!(
        standard
            .runtime
            .issue_defense_relaxation_challenge(&admin, &t, policy(30), 100)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
}
#[tokio::test]
async fn corrupted_policy_never_falls_back_to_defaults() {
    let h = Harness::build(Setup::default());
    h.runtime
        .tighten_defense_policy(&principal(RUNTIME_ADMIN), &tenant(), policy(15))
        .await
        .unwrap();
    let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
    for value in [
        "{}".to_string(),
        serde_json::to_string(&policy(30)).unwrap(),
    ] {
        db.execute("UPDATE defense_policy_state SET policy_json=?", [value])
            .unwrap();
        assert_eq!(
            h.runtime
                .effective_defense_policy(&tenant())
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
}
#[tokio::test]
async fn consumed_approval_cannot_cross_a_changed_inspection() {
    for change_policy in [false, true] {
        let f = world(
            1,
            Setup::default(),
            Some(|v| v["rules"][0]["retry_reuses_approval"] = serde_json::json!(true)),
            None,
        )
        .await;
        mark(&f.h, 1, TaintClass::UntrustedWeb).await;
        let a = f.approved().await;
        f.h.secrets.fail_resolves();
        f.dispatch(&a).await.unwrap();
        f.h.secrets.allow_resolves();
        if change_policy {
            f.h.runtime
                .tighten_defense_policy(&principal(RUNTIME_ADMIN), &tenant(), policy(15))
                .await
                .unwrap();
        } else {
            mark(&f.h, 1, TaintClass::UntrustedToolOutput).await;
        }
        expect_refusal(
            f.h.runtime.retry(&a.task_id, &a.action_id).await,
            ReasonCode::ApprovalRequired,
        );
        assert_eq!(
            f.h.attempt(&a.action_id).state,
            ActionState::ApprovalPending
        );
        assert_eq!(f.h.target.sent(), 0);
    }
}

#[derive(Debug)]
struct UnavailableSink {
    inner: Arc<dyn ExternalCheckpointSink>,
    full: bool,
}
#[async_trait::async_trait]
impl ExternalCheckpointSink for UnavailableSink {
    fn check_capacity(
        &self,
        _: &[task_runtime_store::LiveAuthorization],
        counts: &std::collections::BTreeMap<String, u32>,
    ) -> Result<(), task_runtime_core::error::RuntimeError> {
        assert_eq!(counts.get("admin"), Some(&1));
        if self.full {
            return Err(error::from_reason(ReasonCode::DependencyUnavailable));
        }
        Ok(())
    }
    async fn latest_confirmed(
        &self,
    ) -> Result<
        Option<neuronedge_os_receipts::ExternalCheckpoint>,
        task_runtime_core::error::RuntimeError,
    > {
        self.inner.latest_confirmed().await
    }
    async fn confirm_defense_event(
        &self,
        _: checkpoint::DefenseEventConfirmation<'_>,
    ) -> Result<neuronedge_os_receipts::ExternalCheckpoint, task_runtime_core::error::RuntimeError>
    {
        Err(error::from_reason(ReasonCode::DependencyUnavailable))
    }
    async fn confirm_pre_dispatch(
        &self,
        _: checkpoint::Confirmation<'_>,
    ) -> Result<neuronedge_os_receipts::ExternalCheckpoint, task_runtime_core::error::RuntimeError>
    {
        Err(error::from_reason(ReasonCode::DependencyUnavailable))
    }
}
fn offline_runtime(h: &Harness, full: bool) -> runtime::Runtime {
    h.restart_with(|config| {
        let AuthorityHardening::NeuronEdgeOsStrict(cfg) = &mut config.authority_hardening else {
            unreachable!()
        };
        cfg.checkpoint_sink = Arc::new(UnavailableSink {
            inner: cfg.checkpoint_sink.clone(),
            full,
        });
    })
}

#[tokio::test]
async fn tightening_and_restore_each_retire_a_pending_relaxation() {
    let h = admin_harness();
    let rt = offline_runtime(&h, false);
    let t = tenant();
    let admin = principal(RUNTIME_ADMIN);
    let c = rt
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 10000)
        .await
        .unwrap();
    assert_eq!(
        rt.relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &assertion(&c))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    h.runtime.confirm_existing_defense_event(1).await.unwrap();
    let backup = h.dir.path().join("backup");
    h.runtime.backup(&admin, &backup).await.unwrap();
    let tightened = h
        .runtime
        .tighten_defense_policy(&admin, &t, policy(15))
        .await
        .unwrap();
    assert!(h
        .runtime
        .finalize_pending_defense_policy(&t)
        .await
        .unwrap()
        .is_none());
    assert_eq!(h.runtime.effective_defense_policy(&t).unwrap(), tightened);
    let dir = h.dir.path().join("restored");
    restore::restore_state(&backup, &dir).unwrap();
    let (restored, _reader) = h.runtime_over(&dir);
    restored.begin_restore(&admin).await.unwrap();
    assert!(restored
        .finalize_pending_defense_policy(&t)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        restored.effective_defense_policy(&t).unwrap().policy,
        DefensePolicyV1::strict_default()
    );
}

#[tokio::test]
async fn recovery_checks_the_staged_receipt_below_a_later_unconfirmed_event() {
    let h = admin_harness();
    let rt = offline_runtime(&h, false);
    let t = tenant();
    let admin = principal(RUNTIME_ADMIN);
    let c = rt
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 10000)
        .await
        .unwrap();
    assert_eq!(
        rt.relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &assertion(&c))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    let other = TenantId::parse(OTHER_ORG).unwrap();
    assert_eq!(
        rt.tighten_defense_policy(&principal(2020), &other, policy(15))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    assert_eq!(
        rt.effective_defense_policy(&other).unwrap().policy,
        policy(15)
    );
    assert_eq!(rt.effective_defense_policy(&t).unwrap().policy_revision, 0);
    let recovered = h
        .runtime
        .finalize_pending_defense_policy(&t)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.policy, policy(30));
    assert_eq!(
        h.runtime
            .confirm_existing_defense_event(1)
            .await
            .unwrap()
            .confirmed_seq,
        2
    );
}

#[tokio::test]
async fn sink_capacity_rolls_back_and_lost_confirmation_is_recoverable() {
    let h = admin_harness();
    let t = tenant();
    let admin = principal(RUNTIME_ADMIN);
    let c = h
        .runtime
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 10000)
        .await
        .unwrap();
    for full in [true, false] {
        let rt = offline_runtime(&h, full);
        let err = rt
            .relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &assertion(&c))
            .await
            .unwrap_err();
        assert_eq!(err.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(rt.effective_defense_policy(&t).unwrap().policy_revision, 0);
        assert_eq!(
            h.admin.read(|tx| tx.get_hw_sign_count("admin")).unwrap(),
            u32::from(!full)
        );
        assert_eq!(
            h.admin
                .read(|tx| tx.relaxation(&c.challenge_id))
                .unwrap()
                .unwrap()
                .consumed_at_ms
                .is_some(),
            !full
        );
        assert_eq!(
            h.admin.read(|tx| tx.neuron_receipts()).unwrap().len(),
            usize::from(!full)
        );
        assert_eq!(
            rt.effective_defense_policy(&t).unwrap().policy,
            DefensePolicyV1::strict_default()
        );
        if !full {
            assert!(err.message.contains("receipt 1"));
        }
    }
    assert_eq!(
        h.runtime
            .confirm_existing_defense_event(1)
            .await
            .unwrap()
            .confirmed_seq,
        1
    );
    assert_eq!(
        h.runtime
            .effective_defense_policy(&t)
            .unwrap()
            .policy_revision,
        0
    );
    let recovered = h
        .runtime
        .finalize_pending_defense_policy(&t)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (recovered.policy, recovered.policy_revision),
        (policy(30), 1)
    );
    assert!(h
        .runtime
        .finalize_pending_defense_policy(&t)
        .await
        .unwrap()
        .is_none());
    assert_confirmed(&h, 1).await;
}

#[tokio::test]
async fn tainted_observation_stays_read_only_and_records_feed_exposure() {
    use serde_json::json;
    use task_runtime_core::{
        digest::Digest,
        motion::{EDGE_OBSERVE_ADAPTER, EDGE_OBSERVE_WORKFLOW},
        records::grant::{BudgetValue, BudgetValues},
    };
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let mut setup = lane_setup(&lanes);
    setup.profile_mutation = Some(|p| {
        let c = &mut p["eligible_task_classes"];
        c["consequence_classes"] = json!(["stationary-observation"]);
        c["task_classes"] = json!([EDGE_OBSERVE_WORKFLOW]);
        c["tools"] = json!([EDGE_OBSERVE_ADAPTER]);
        c["external_action_classes"] = c["tools"].clone();
        c["human_approval_classes"] = json!(["not-required"]);
    });
    let mut h = Harness::build(setup);
    h.parts.actions.insert(
        EDGE_OBSERVE_ADAPTER.into(),
        Arc::new(task_runtime_adapters::reference::EdgeObserveAdapter),
    );
    let mut contract: task_runtime_core::records::workflow::WorkflowContract =
        serde_json::from_str(include_str!(
            "../../../fixtures/workflows/edge-observe-1.json"
        ))
        .unwrap();
    contract.task_requirements.runtime = workflow().task_requirements.runtime;
    h.config.workflows.push(contract);
    h.config.workflow_profiles.insert(
        EDGE_OBSERVE_WORKFLOW.into(),
        h.config.workflow_profiles["change-review"].clone(),
    );
    h.runtime = h.restart();
    h.write_policy(|p| {
        p["rules"] = json!([{
        "rule_id":"observe","adapter_id":EDGE_OBSERVE_ADAPTER,
        "methods":["edge_observe.record_observation"],"targets":["observe://station/light"],
        "approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false
        }])
    });
    let mut req = create_request(1);
    req.workflow_id = EDGE_OBSERVE_WORKFLOW.into();
    req.input=serde_json::to_vec(&json!({"schema_version":"1.0","node_id":"station","sensor_channels":["light"],"max_records_per_epoch":1})).unwrap();
    let p = principal(ISSUER);
    let rt = &h.runtime;
    rt.create_task(&p, req).await.unwrap();
    let mut grant = grant_request(1, 1);
    grant.audience = EDGE_OBSERVE_ADAPTER.into();
    grant.actions = vec!["edge_observe.record_observation".into()];
    grant.targets = vec!["observe://station/light".into()];
    grant.required_approval_class = "none".into();
    grant.budget_limits = BudgetValues::new(
        ["operations", "observation_records"]
            .into_iter()
            .map(|unit| BudgetValue {
                unit: unit.into(),
                amount: 1,
            })
            .collect(),
    )
    .unwrap();
    rt.issue_grant(&p, &task_id(1), grant).await.unwrap();
    let _run = rt.start_task(&p, &task_id(1)).await.unwrap();
    mark(&h, 1, TaintClass::UntrustedWeb).await;
    let raw = json!({"node_id":"station","channel":"light","seq":1,"reading_digest":Digest::sha256(b"light")});
    let a = rt
        .propose_action(&task_id(1), 1, raw, EDGE_OBSERVE_ADAPTER, "sample")
        .await
        .unwrap();
    assert_eq!(a.state, ActionState::Ready);
    rt.dispatch(&task_id(1), &a.action_id).await.unwrap();
    assert!(classes(&h, 1).contains(&TaintClass::UntrustedExternalFeed));
}

#[tokio::test]
async fn propagation_rolls_back_if_a_reader_mark_cannot_commit() {
    let h = Harness::build(Setup::default());
    let rt = &h.runtime;
    let t = tenant();
    let w = ws(1);
    rt.register_clean_workspace(&t, &w).await.unwrap();
    for n in 1..=3 {
        rt.create_task(&principal(ISSUER), create_request(n))
            .await
            .unwrap();
        rt.attach_workspace(&t, &task(n), &w, n == 1).await.unwrap();
    }
    let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
    let second = db
        .execute(
            "UPDATE workspace_attachments SET mode='read_write' WHERE task_id=?",
            [task(2).as_str()],
        )
        .unwrap_err();
    assert_eq!(
        second.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    db.execute_batch(
        "CREATE TRIGGER refuse_last_reader BEFORE INSERT ON task_taint_marks
 WHEN NEW.task_id='task_00000000000000000000000000000003'
 BEGIN SELECT RAISE(ABORT,'reader unavailable'); END;",
    )
    .unwrap();
    assert!(rt
        .record_task_taint(&t, &task(1), TaintClass::UntrustedWeb, "source")
        .await
        .is_err());
    for n in 1..=3 {
        assert!(classes(&h, n).is_empty());
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM workspace_taint_marks", [], |row| row
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn restore_disables_a_relaxed_policy_and_retires_the_revision() {
    let h = admin_harness();
    let admin = principal(RUNTIME_ADMIN);
    let t = tenant();
    let c = h
        .runtime
        .issue_defense_relaxation_challenge(&admin, &t, policy(30), 10000)
        .await
        .unwrap();
    let old = h
        .runtime
        .relax_defense_policy(&admin, &t, &c.challenge_id, policy(30), &assertion(&c))
        .await
        .unwrap();
    assert_eq!(old.policy, policy(30));
    let backup = h.dir.path().join("backup");
    h.runtime.backup(&admin, &backup).await.unwrap();
    let dir = h.dir.path().join("restored");
    restore::restore_state(&backup, &dir).unwrap();
    let (rt, _reader) = h.runtime_over(&dir);
    rt.begin_restore(&admin).await.unwrap();
    let restored = rt.effective_defense_policy(&t).unwrap();
    assert_eq!(restored.policy, DefensePolicyV1::strict_default());
    assert!(restored.policy_revision > old.policy_revision);
}

#[tokio::test]
async fn workspace_marks_and_attachments_each_enforce_ownership() {
    let h = Harness::build(Setup::default());
    let rt = &h.runtime;
    rt.create_task(&principal(ISSUER), create_request(1))
        .await
        .unwrap();
    let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
    db.execute(
        "INSERT INTO workspace_taint_marks VALUES (?,?,'untrusted_web',NULL,'epoch',0)",
        [ws(1).as_str(), OTHER_ORG],
    )
    .unwrap();
    // Simulate an imported attachment without a provenance or marks row.
    db.pragma_update(None, "foreign_keys", false).unwrap();
    db.execute(
        "INSERT INTO workspace_attachments VALUES (?,?,?,'read_only',0)",
        [ws(2).as_str(), OTHER_ORG, task(2).as_str()],
    )
    .unwrap();
    for n in [1, 2] {
        assert_eq!(
            rt.attach_workspace(&tenant(), &task(1), &ws(n), false)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
    }
    assert!(classes(&h, 1).is_empty());
}

#[tokio::test]
async fn standard_approval_refuses_stale_inspection_but_allows_denial() {
    let f = plain(1).await;
    let a = propose_merge(&f.h, 1, "pending").await;
    let id = actions::approval_id_for(&a.attempt_id);
    let who = principal(APPROVER);
    let rt = &f.h.runtime;
    assert!(
        !rt.get_approval_request(&who, &id)
            .await
            .unwrap()
            .stale_inspection
    );
    mark(&f.h, 1, TaintClass::UntrustedWeb).await;
    let view = rt.get_approval_request(&who, &id).await.unwrap();
    assert!(view.stale_inspection);
    assert_eq!(
        rt.submit_approval(&who, &id, &view.nonce, "approval")
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::StaleInspection
    );
    rt.deny_approval(&who, &id, &view.nonce).await.unwrap();
    assert_eq!(f.h.task(&a.task_id).unwrap().state, TaskState::Running);
}

#[tokio::test]
async fn genuine_legacy_signature_cannot_authorize_a_tainted_marker() {
    let hook = Arc::new(Hook::default());
    let (h, lanes, _, key) = setup_with_hook(false, None, Some(hook.clone()));
    issue(&h, &h.runtime, 1, 1, None).await;
    let (_run, _lane, a) = propose(&h.runtime, &lanes, 1).await;
    decide(&h, &key, &a, false, false).await.unwrap();
    let approval = actions::approval_id_for(&a.attempt_id);
    assert_eq!(
        h.admin
            .read(|tx| tx.approval_defense_binding(&approval))
            .unwrap()
            .1,
        2
    );
    let admin = h.admin.clone();
    let path = h.dir.path().join("store.db");
    hook.arm(2, move || {
        let exposure = admin
            .immediate(|tx| {
                tx.record_task_taint(&tenant(), &task(1), TaintClass::UntrustedWeb, "web", 1)
            })
            .unwrap();
        // Align both stored digests to isolate the hardware version check.
        let db = rusqlite::Connection::open(path).unwrap();
        for table in ["action_defense_bindings", "approval_defense_bindings"] {
            assert_eq!(
                db.execute(
                    &format!("UPDATE {table} SET taint_set_digest=?"),
                    [exposure.task_taint_digest.to_oags_string()]
                )
                .unwrap(),
                1
            );
        }
    });
    expect_refusal(
        h.runtime.dispatch(&a.task_id, &a.action_id).await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(h.target.sent(), 0);
    assert!(h.attempt(&a.action_id).dispatch_started_at.is_none());
}

#[tokio::test]
async fn stored_legacy_approval_is_refused_at_marker_on_tainted_task() {
    let hook = Arc::new(Hook::default());
    let (h, lanes, _, key) = setup_with_hook(false, None, Some(hook.clone()));
    issue(&h, &h.runtime, 1, 1, None).await;
    mark(&h, 1, TaintClass::UntrustedWeb).await;
    let (_run, _lane, a) = propose(&h.runtime, &lanes, 1).await;
    decide(&h, &key, &a, true, false).await.unwrap();
    let approval = actions::approval_id_for(&a.attempt_id);
    let admin = h.admin.clone();
    hook.arm(2, move || {
        admin
            .immediate(|tx| tx.set_challenge_version(&approval, 2))
            .unwrap()
    });
    expect_refusal(
        h.runtime.dispatch(&a.task_id, &a.action_id).await,
        ReasonCode::AuthorityDenied,
    );
    assert_eq!(h.target.sent(), 0);
    assert!(h.attempt(&a.action_id).dispatch_started_at.is_none());
}

mod tool_output {
    include!("support/mcp.rs");
    #[tokio::test]
    async fn remote_result_marks_writer_and_reader_before_next_side_effect() {
        let f = setup("side_effect", false, true, false).await;
        let rt = &f.h.runtime;
        let t = super::tenant();
        let ws = super::ws(1);
        rt.register_clean_workspace(&t, &ws).await.unwrap();
        rt.attach_workspace(&t, &super::task(42), &ws, true)
            .await
            .unwrap();
        rt.create_task(&principal(ISSUER), create_request(2))
            .await
            .unwrap();
        rt.attach_workspace(&t, &super::task(2), &ws, false)
            .await
            .unwrap();
        let first = f.call().await;
        assert_eq!(first["outcome"], "succeeded");
        assert!(first["result"].is_object());
        for n in [42, 2] {
            assert!(super::classes(&f.h, n)
                .contains(&neuronedge_os_types::TaintClass::UntrustedToolOutput));
        }
        let args = br#"{"repo":"lib","owner":"org","value":"another"}"#;
        let next = rt
            .mcp_call(&principal(ISSUER), &f.handle, "forge", "edit", Some(args))
            .await
            .unwrap();
        assert_eq!(next["state"], "ApprovalPending");
        assert_eq!(f.adapter.requests.lock().unwrap().len(), 1);
        assert_eq!(
            f.h.attempt(&serde_json::from_value(first["action_id"].clone()).unwrap())
                .grant_ref
                .id,
            f.grant
        );
    }
}

mod motion_drift {
    include!("support/motion.rs");
    #[tokio::test]
    async fn exposure_or_tightening_stops_active_motion() {
        for mode in 0..4 {
            let (h, _) = harness();
            let (a, r) = opened(&h, 1).await;
            let rt = &h.runtime;
            let pose = SignedEnvelope::sign(pose(), &key()).unwrap();
            rt.evaluate_setpoint(&a.task_id, 100, 0, &pose).unwrap();
            match mode {
                0 => {
                    super::mark(&h, 1, neuronedge_os_types::TaintClass::UntrustedWeb).await;
                }
                1 => {
                    rt.tighten_defense_policy(
                        &principal(RUNTIME_ADMIN),
                        &super::tenant(),
                        super::policy(15),
                    )
                    .await
                    .unwrap();
                }
                2 => {
                    rt.attach_workspace(&super::tenant(), &super::task(1), &super::ws(1), false)
                        .await
                        .unwrap();
                }
                _ => {
                    h.admin
                        .immediate(|tx| {
                            tx.record_task_taint(
                                &super::tenant(),
                                &super::task(1),
                                neuronedge_os_types::TaintClass::UntrustedWeb,
                                "web",
                                1,
                            )
                        })
                        .unwrap();
                }
            }
            if mode < 3 {
                assert_eq!(r.stops.lock().unwrap().len(), 1);
            }
            let err = rt.evaluate_setpoint(&a.task_id, 100, 0, &pose).unwrap_err();
            if mode == 3 {
                assert_eq!(err.reason_code, ReasonCode::StaleInspection);
            }
            let stop = rt
                .request_stop_envelope(&a.task_id, StopReason::Cancelled)
                .unwrap();
            assert_eq!(stop.payload.stop_reason, Some(StopReason::Cancelled));
            rt.settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn revocation_receipts_commit_with_links_and_survive_checkpoint_outage() {
    use neuronedge_os_types::{
        DefenseSeverity, RevocationDirectiveV1, RevocationReasonCode, RevocationScopeV1,
        Sha256Digest,
    };
    use task_runtime_store::BeginRevocationDirective;
    let (h, _, _, _) = setup(false, None);
    let rt = offline_runtime(&h, false);
    let t = tenant();
    let d = RevocationDirectiveV1 {
        schema_version: 1,
        directive_id: format!("rdir_{:032x}", 1),
        tenant_id: t.clone(),
        revocation_epoch: 42,
        scope: RevocationScopeV1::TenantAllActiveSessions {},
        target_installation_id: None,
        issued_at_ms: 1700000000000,
        expires_at_ms: 1700003600000,
        reason_code: RevocationReasonCode::EmergencyFleetHalt,
        authority_key_id: "ops".into(),
        signature_hex: "00".repeat(64),
    };
    use sha2::{Digest, Sha256};
    let digest_of = |directive: &RevocationDirectiveV1| {
        Sha256Digest::from_bytes(Sha256::digest(directive.signing_payload().unwrap()).into())
    };
    let mut first = d.clone();
    first.directive_id = format!("rdir_{:032x}", 2);
    let digest = digest_of(&d);
    for directive in [&first, &d] {
        h.admin
            .begin_revocation_directive_and_quarantine(BeginRevocationDirective {
                directive,
                directive_digest: digest_of(directive),
                source: "coordinator_relay",
                cutoff_at_ms: 0,
                applied_at_ms: 1,
                boot_session_epoch: rt.boot_session_epoch(),
            })
            .unwrap();
    }
    let metadata = Sha256Digest::from_bytes([3; 32]);
    assert!(rt
        .append_revocation_defense_receipt(
            &t,
            &digest_of(&first),
            DefenseEventKind::RevocationEquivocation,
            metadata
        )
        .await
        .is_err());
    let append = |kind| rt.append_revocation_defense_receipt(&t, &digest, kind, metadata);
    let db = rusqlite::Connection::open(h.dir.path().join("store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_link BEFORE UPDATE OF receipt_seq ON applied_revocation_directives BEGIN SELECT RAISE(ABORT,'link failed'); END;").unwrap();
    assert!(append(DefenseEventKind::FleetRevocationApplied)
        .await
        .is_err());
    assert!(h.admin.read(|tx| tx.neuron_receipts()).unwrap().is_empty());
    db.execute_batch("DROP TRIGGER fail_link").unwrap();
    for (kind, seq) in [
        (DefenseEventKind::RevocationEquivocation, 1),
        (DefenseEventKind::FleetRevocationApplied, 2),
    ] {
        assert_eq!(
            rt.record_and_confirm_defense_event(
                ReceiptSubject::Tenant {
                    tenant_id: t.clone()
                },
                kind,
                DefenseSeverity::Critical,
                None,
                digest,
                metadata
            )
            .await
            .unwrap_err()
            .reason_code,
            ReasonCode::AuthorityDenied
        );
        let subject = ReceiptSubject::Session {
            task_id: task(1),
            session_id: neuronedge_os_types::SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
        };
        assert_eq!(
            rt.record_and_confirm_defense_event(
                subject,
                kind,
                DefenseSeverity::High,
                None,
                digest,
                metadata
            )
            .await
            .unwrap_err()
            .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(append(kind).await.unwrap(), seq);
        assert!(rt.confirm_latest_checkpoint().await.unwrap().is_err());
        assert_eq!(append(kind).await.unwrap(), seq);
        assert_eq!(
            h.admin.read(|tx| tx.neuron_receipts()).unwrap().len() as u64,
            seq
        );
    }
    let row = h
        .admin
        .get_applied_revocation_directive(&t, &digest)
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.equivocation_receipt_seq, row.receipt_seq),
        (Some(1), Some(2))
    );
    // A grant can reach the log while the sink is offline.
    issue(&h, &h.runtime, 1, 1, None).await;
    let cp = h
        .runtime
        .confirm_latest_checkpoint()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cp.confirmed_seq, 3);
    let (log, _) = h.runtime.export_neuronedge_os_ledger().await.unwrap();
    assert_eq!(log.len(), 3);
    assert!(
        matches!(log.last(), Some(LedgerReceiptEntry::V2(event)) if event.kind==ReceiptKindV2::GrantIssued)
    );
    for entry in log.into_iter().take(2) {
        let LedgerReceiptEntry::V2(event) = entry else {
            panic!()
        };
        assert_eq!(
            event.subject,
            ReceiptSubject::Tenant {
                tenant_id: t.clone()
            }
        );
        assert!(matches!(
            event.kind,
            ReceiptKindV2::DefenseEvent {
                severity: DefenseSeverity::Critical,
                ..
            }
        ));
        assert_eq!(event.payload_digest, digest);
    }
}
