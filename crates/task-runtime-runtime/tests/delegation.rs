//! Delegated authority through the production broker and SQLite writer.
mod support;
use serde_json::json;
use support::*;
use task_runtime_core::records::grant::*;
use task_runtime_runtime::delegation::{ChildRequest, GrantChannel};
fn budget(n: u64) -> BudgetValues {
    BudgetValues::new(vec![BudgetValue {
        unit: "operations".into(),
        amount: n,
    }])
    .unwrap()
}
fn limits(n: u8) -> Delegation {
    if n == 0 {
        Delegation::None
    } else {
        Delegation::Bounded {
            max_remaining_depth: n,
            max_direct_children: 16,
            max_tree_grants: 256,
        }
    }
}
fn child(depth: u8, n: u64) -> ChildRequest {
    ChildRequest {
        actions: vec!["merge".into()],
        targets: vec![TARGET.into()],
        context_limits: vec!["source".into(), "policy".into()],
        budget_limits: budget(n),
        approval: DelegatedApproval::None,
        not_before: at(NOW),
        expires_at: at(NOW).plus_seconds(900),
        delegation: limits(depth),
    }
}
async fn setup() -> (Harness, AuthorityGrant, GrantChannel) {
    setup_with(Setup::default()).await
}
async fn setup_with(options: Setup) -> (Harness, AuthorityGrant, GrantChannel) {
    let h = Harness::build(options);
    h.write_policy(|p| {
        p["allow_bounded_delegation"] = json!(true);
        p["rules"][0]["approval"] = json!("not_required");
        p["rules"][0]["budget_mode"] = json!("hard_cap");
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(42))
        .await
        .unwrap();
    let mut r = grant_request(42, 1);
    r.context_limits = vec!["source".into(), "policy".into()];
    r.required_approval_class = "none".into();
    r.delegation = limits(4);
    r.budget_limits = budget(256);
    let g = h
        .runtime
        .issue_grant(&principal(ISSUER), &task_id(42), r)
        .await
        .unwrap();
    let channel = h
        .runtime
        .root_channel(&principal(ISSUER), &g.grant_id)
        .await
        .unwrap();
    (h, g, channel)
}
fn free(h: &Harness, g: &AuthorityGrant) -> u64 {
    h.admin
        .read(|tx| tx.get_ledger_versioned(&g.org_id, &g.grant_id))
        .unwrap()
        .unwrap()
        .ledger
        .available("operations")
}
#[tokio::test]
async fn pinned_proposal_and_subtree_revocation() {
    let (h, g, c) = setup().await;
    let (leaf, channel) = h
        .runtime
        .spawn_child(&c, &child(0, 1), "leaf")
        .await
        .unwrap();
    let transfer = h
        .admin
        .read(|tx| tx.get_reservation(&leaf.grant_id))
        .unwrap()
        .unwrap();
    assert!(
        matches!(transfer.owner,task_runtime_store::ReservationOwner::ChildGrant{child_grant_id} if child_grant_id==leaf.grant_id)
    );
    let _run = h
        .runtime
        .start_task(&principal(ISSUER), &g.task_id)
        .await
        .unwrap();
    let action=h.runtime.propose_delegated(&channel,1,json!({"repository":"group/project","change_number":42,"head_revision":HEAD,"merge_method":"squash"}),"merge_change","leaf-request").await.unwrap();
    assert_eq!(action.grant_ref.id, leaf.grant_id);
    assert_eq!(action.subject, leaf.subject);
    assert!(h
        .runtime
        .revoke_descendant(&channel, &g.grant_id)
        .await
        .is_err());
    h.runtime
        .revoke_descendant(&c, &leaf.grant_id)
        .await
        .unwrap();
    assert!(h
        .runtime
        .dispatch(&g.task_id, &action.action_id)
        .await
        .is_err());
    let task = h.task(&g.task_id).unwrap();
    assert_eq!(task.grant_ids, vec![g.grant_id]);
    assert!(task.cancel_requested_at.is_none());
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 1);
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 0);
}
#[tokio::test]
async fn depth_ttl_and_bottom_up_retirement() {
    let (h, g, mut c) = setup().await;
    let mut too_long = child(0, 1);
    too_long.expires_at = at(NOW).plus_seconds(901);
    assert!(h.runtime.spawn_child(&c, &too_long, "long").await.is_err());
    let mut chain = vec![g.clone()];
    for depth in (0..4).rev() {
        let (grant, next) = h
            .runtime
            .spawn_child(&c, &child(depth, 10), "next")
            .await
            .unwrap();
        chain.push(grant);
        c = next;
    }
    verify_grant_chain(&chain).unwrap();
    assert!(h
        .runtime
        .spawn_child(&c, &child(0, 1), "too-deep")
        .await
        .is_err());
    h.runtime
        .revoke_grant(&principal(ISSUER), &g.task_id, &chain[1].grant_id)
        .await
        .unwrap();
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 4);
    assert_eq!(free(&h, &g), 246);
    assert!(chain.iter().skip(1).all(|x| free(&h, x) == 0));
}
#[tokio::test]
async fn concurrent_transfers_and_replay() {
    let (h, g, c) = setup().await;
    let barrier = std::sync::Barrier::new(8);
    let grants = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let runtime = &h.runtime;
                let c = &c;
                let start = &barrier;
                scope.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    start.wait();
                    rt.block_on(async {
                        let key = i.to_string();
                        let (a, _) = runtime.spawn_child(c, &child(0, 32), &key).await.unwrap();
                        let (b, _) = runtime.spawn_child(c, &child(0, 32), &key).await.unwrap();
                        assert_eq!(a, b);
                        a
                    })
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        free(&h, &g) + grants.iter().map(|x| free(&h, x)).sum::<u64>(),
        256
    );
    for x in &grants {
        h.runtime.revoke_descendant(&c, &x.grant_id).await.unwrap();
    }
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 8);
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 0);
    assert_eq!(free(&h, &g), 256);
}
#[tokio::test]
async fn lifetime_limit_counts_terminal_grants() {
    let (h, _, c) = setup().await;
    let mut parents = Vec::new();
    for i in 0..16 {
        parents.push(
            h.runtime
                .spawn_child(&c, &child(1, 16), &i.to_string())
                .await
                .unwrap()
                .1,
        );
    }
    for i in 0..239 {
        let (issued, _) = h
            .runtime
            .spawn_child(&parents[i / 16], &child(0, 1), &i.to_string())
            .await
            .unwrap();
        if i == 0 {
            h.runtime
                .revoke_descendant(&c, &issued.grant_id)
                .await
                .unwrap();
            assert_eq!(h.runtime.reclaim_expired(&issued.task_id).await.unwrap(), 1);
        }
    }
    assert!(h
        .runtime
        .spawn_child(&parents[15], &child(0, 1), "overflow")
        .await
        .is_err());
}
fn proposal() -> serde_json::Value {
    json!({"repository":"group/project","change_number":42,"head_revision":HEAD,"merge_method":"squash"})
}
#[tokio::test]
async fn replacement_rotates_identity_and_survives_restart() {
    let (h, g, c) = setup().await;
    let (old, stale) = h.runtime.spawn_child(&c, &child(1, 2), "a").await.unwrap();
    let (new, _) = h
        .runtime
        .reissue_child(&c, &old.grant_id, &child(1, 2), "b")
        .await
        .unwrap();
    assert_ne!(new.grant_id, old.grant_id);
    assert_ne!(new.subject, old.subject);
    assert!(h
        .runtime
        .spawn_child(&stale, &child(0, 1), "c")
        .await
        .is_err());
    let mut request = grant_request(42, 1);
    request.grant_version = 2;
    request.delegation = limits(4);
    request.required_approval_class = "none".into();
    request.context_limits = g.context_limits.clone();
    let next = h
        .runtime
        .issue_grant(&principal(ISSUER), &g.task_id, request)
        .await
        .unwrap();
    assert_ne!(g.grant_id, next.grant_id);
    assert_ne!(g.subject, next.subject);
    let rt = h.restart();
    rt.recover().await.unwrap();
    assert!(rt
        .root_channel(&principal(ISSUER), &g.grant_id)
        .await
        .is_err());
    assert!(rt
        .root_channel(&principal(ISSUER), &next.grant_id)
        .await
        .is_ok());
    assert!(h.admin.read(|tx| tx.check_lineage(&new)).is_err());
    let _run = rt.start_task(&principal(ISSUER), &g.task_id).await.unwrap();
    let attempt = rt
        .propose_action(&g.task_id, 1, proposal(), "merge_change", "after")
        .await
        .unwrap();
    assert_eq!(attempt.subject, next.subject);
    assert_eq!(attempt.grant_ref.id, next.grant_id);
    rt.dispatch(&g.task_id, &attempt.action_id).await.unwrap();
}
#[tokio::test]
async fn external_revocation_during_credential_resolution_prevents_send() {
    let (h, g, c) = setup().await;
    let (leaf, channel) = h.runtime.spawn_child(&c, &child(0, 1), "a").await.unwrap();
    let _run = h
        .runtime
        .start_task(&principal(ISSUER), &g.task_id)
        .await
        .unwrap();
    let a = h
        .runtime
        .propose_delegated(&channel, 1, proposal(), "merge_change", "a")
        .await
        .unwrap();
    let path = h.dir.path().join("revocation.json");
    h.secrets.resolve_hook.arm(1, move || {
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        v["revoked_grants"] = json!([g.grant_id]);
        std::fs::write(path, serde_json::to_vec(&v).unwrap()).unwrap()
    });
    let _ = h.runtime.dispatch(&g.task_id, &a.action_id).await;
    assert_eq!(h.target.sent(), 0);
    assert!(h.admin.read(|tx| tx.check_lineage(&leaf)).is_err());
}
#[tokio::test]
async fn dispatch_before_revocation_has_offline_evidence() {
    let (h, g, c) = setup().await;
    let (leaf, channel) = h.runtime.spawn_child(&c, &child(0, 1), "a").await.unwrap();
    let _run = h
        .runtime
        .start_task(&principal(ISSUER), &g.task_id)
        .await
        .unwrap();
    let a = h
        .runtime
        .propose_delegated(&channel, 1, proposal(), "merge_change", "a")
        .await
        .unwrap();
    let r = h.runtime.dispatch(&g.task_id, &a.action_id).await.unwrap();
    assert_eq!(h.target.sent(), 1);
    let meta = r.lineage.unwrap();
    let policy = h.parts.policy.current(&g.org_id).await.unwrap();
    let path = [g.clone(), leaf.clone()];
    assert_eq!(
        verify_delegated_receipt(&meta, &path, Some(&policy), &[at(NOW)], None),
        Ok(OfflineStatus::UnknownOffline)
    );
    assert_eq!(
        verify_delegated_receipt(&meta, &path[1..], Some(&policy), &[], None),
        Ok(OfflineStatus::AttenuationUnverified)
    );
    h.runtime
        .revoke_descendant(&c, &leaf.grant_id)
        .await
        .unwrap();
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 1);
    assert_eq!(free(&h, &g), 255);
    use task_runtime_runtime::export::{ExportOptions, RedactionClass};
    let bundle = h
        .runtime
        .export_evidence(
            &principal(1007),
            &g.task_id,
            "delegated",
            ExportOptions {
                redaction_class: RedactionClass::Default,
                sign_with: None,
            },
        )
        .await
        .unwrap();
    let chain = std::fs::read_to_string(bundle.path.join("chain.jsonl")).unwrap();
    assert_eq!(chain.matches("grant.revoked").count(), 1);
    use task_runtime_conformance::verifier::{verify, VerifierInputs};
    let report = verify(
        &bundle.path,
        &VerifierInputs {
            evaluation_time: at(NOW),
            trust_store: None,
            status_history: None,
            verifier_policy: None,
            expected_head: None,
        },
    );
    assert_eq!(
        report.chain.result,
        task_runtime_conformance::verifier::report::AxisResult::Valid,
        "{report:?}"
    );
    assert_eq!(h.target.sent(), 1);
}
#[tokio::test]
async fn restore_blocks_roots_children_and_refunds() {
    let (h, g, c) = setup().await;
    let (leaf, child_channel) = h.runtime.spawn_child(&c, &child(1, 2), "a").await.unwrap();
    h.admin
        .immediate(|tx| {
            tx.begin_restore_epoch(&id("rst_00000000000000000000000000000001"), at(NOW))
        })
        .unwrap();
    for channel in [&c, &child_channel] {
        assert!(h
            .runtime
            .spawn_child(channel, &child(0, 1), "b")
            .await
            .is_err());
    }
    assert!(h.runtime.reclaim_expired(&g.task_id).await.is_err());
    h.admin
        .immediate(|tx| tx.reconcile_grants(&g.task_id))
        .unwrap();
    h.admin.read(|tx| tx.check_lineage(&leaf)).unwrap();
    h.runtime
        .spawn_child(&child_channel, &child(0, 1), "b")
        .await
        .unwrap();
}
#[tokio::test]
async fn missing_context_cannot_fall_back_to_root() {
    let (h, g, c) = setup().await;
    let mut request = child(0, 1);
    request.context_limits.pop();
    let (_, channel) = h.runtime.spawn_child(&c, &request, "a").await.unwrap();
    let _run = h
        .runtime
        .start_task(&principal(ISSUER), &g.task_id)
        .await
        .unwrap();
    assert!(h
        .runtime
        .propose_delegated(&channel, 1, proposal(), "merge_change", "a")
        .await
        .is_err());
    assert!(h
        .runtime
        .propose_action(&g.task_id, 1, proposal(), "merge_change", "root")
        .await
        .is_ok());
}
#[tokio::test]
async fn coordinator_command_is_atomic_scoped_and_replayable() {
    use task_runtime_core::coordinator::SubtreeRevocation;
    use task_runtime_core::reason::ReasonCode;
    let (h, g, c) = setup().await;
    let (leaf, _) = h
        .runtime
        .spawn_child(&c, &child(0, 1), "leaf")
        .await
        .unwrap();
    let cmd = SubtreeRevocation {
        target_grant_id: leaf.grant_id.clone(),
        root_grant_request_id: "approved".into(),
        command_id: "command".into(),
        exp_unix: at(NOW).unix_seconds() + 1,
    };
    let apply = |tx: &mut task_runtime_store::Tx<'_>| {
        tx.apply_subtree_command("coordinator", &g.task_id, &cmd, "item", "digest", at(NOW))
    };
    assert!(!h.admin.immediate(apply).unwrap());
    h.admin
        .immediate(|tx| {
            tx.approve_root_import("coordinator", "approved", &g.task_id, None)?;
            tx.bind_root_import("coordinator", "approved", &g)
        })
        .unwrap();
    assert!(h
        .admin
        .immediate::<()>(|tx| {
            assert!(apply(tx)?);
            Err(ReasonCode::DependencyUnavailable.into())
        })
        .is_err());
    h.admin
        .read(|tx| {
            tx.check_lineage(&leaf)?;
            assert!(!tx.decision_consumed("coordinator", "grant_subtree_revocation", "command")?);
            Ok(())
        })
        .unwrap();
    for _ in 0..2 {
        assert!(h.admin.immediate(apply).unwrap())
    }
    h.admin
        .read(|tx| {
            assert_eq!(tx.lineage_sequence(&g.org_id)?, 1);
            assert!(tx.check_lineage(&leaf).is_err());
            tx.check_lineage(&g)?;
            assert!(tx.decision_consumed("coordinator", "grant_subtree_revocation", "command")?);
            assert!(tx.pending_cancellations()?.is_empty());
            Ok(())
        })
        .unwrap();
}
#[tokio::test]
async fn exact_cap_rejects_overruns_at_root_and_terminal_depth() {
    use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
    for hops in [0, 4] {
        let mut result = answer(AckState::Accepted, OutcomeState::Succeeded, None);
        result.usage = Some(budget(2));
        let adapter = ScriptedAdapter::new(Ok(result));
        let (h, g, mut channel) = setup_with(Setup {
            action_adapter: Some(adapter.clone()),
            ..Default::default()
        })
        .await;
        for i in (0..hops).rev() {
            channel = h
                .runtime
                .spawn_child(&channel, &child(i, 1), "next")
                .await
                .unwrap()
                .1;
        }
        let _run = h
            .runtime
            .start_task(&principal(ISSUER), &g.task_id)
            .await
            .unwrap();
        let a = h
            .runtime
            .propose_delegated(&channel, 1, proposal(), "merge_change", "act")
            .await
            .unwrap();
        let receipt = h.runtime.dispatch(&g.task_id, &a.action_id).await.unwrap();
        assert_eq!(adapter.sends(), 1);
        assert_eq!(receipt.outcome_state, OutcomeState::Unknown);
        let ledger = h
            .admin
            .read(|tx| tx.get_ledger_versioned(&g.org_id, &a.grant_ref.id))
            .unwrap()
            .unwrap()
            .ledger;
        assert_eq!(ledger.settled.get("operations"), 0);
        assert_eq!(ledger.reserved.get("operations"), 1);
        assert!(h
            .admin
            .immediate(|tx| tx.settle(
                &a.budget_reservation_id,
                &task_runtime_core::budget::Settlement::Known(budget(2)),
                at(NOW)
            ))
            .is_err());
    }
}
#[tokio::test]
async fn expiry_freezes_only_the_child() {
    let (h, g, c) = setup().await;
    let (leaf, channel) = h.runtime.spawn_child(&c, &child(1, 1), "a").await.unwrap();
    h.clock.set(at(NOW).plus_seconds(900), 900000, 1);
    assert!(h
        .runtime
        .spawn_child(&channel, &child(0, 1), "b")
        .await
        .is_err());
    assert_eq!(h.runtime.reclaim_expired(&g.task_id).await.unwrap(), 1);
    assert!(h.admin.read(|tx| tx.check_lineage(&leaf)).is_err());
    h.admin.read(|tx| tx.check_lineage(&g)).unwrap();
    assert_eq!(free(&h, &g), 256);
}

#[tokio::test]
async fn root_change_pauses_a_bounded_run_and_resumes_with_the_replacement() {
    use task_runtime_core::records::lease::DrainState;
    use task_runtime_core::state::TaskState;
    let (h, g, _) = setup().await;
    let issuer = principal(ISSUER);
    let started = h.runtime.start_task(&issuer, &g.task_id).await.unwrap();
    let mut request = grant_request(42, 1);
    request.grant_version = 2;
    request.delegation = limits(4);
    request.required_approval_class = "none".into();
    request.context_limits = g.context_limits.clone();
    let next = h
        .runtime
        .issue_grant(&issuer, &g.task_id, request)
        .await
        .unwrap();
    assert_eq!(
        h.task(&g.task_id).unwrap().state,
        TaskState::PausedDependency
    );
    assert_eq!(h.lease_of(&started.task).drain_state, DrainState::Stopped);
    tokio::time::timeout(std::time::Duration::from_secs(5), started.run)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resumed = h.runtime.resume_task(&issuer, &g.task_id).await.unwrap();
    assert_eq!(resumed.task.state, TaskState::Running);
    assert_eq!(resumed.task.run_epoch, started.task.run_epoch + 1);
    assert_eq!(resumed.task.grant_ids, vec![next.grant_id]);
}

#[tokio::test]
async fn scoped_revocation_covers_delegated_grants_missing_from_the_task_list() {
    let (h, root, channel) = setup().await;
    let (leaf, _) = h
        .runtime
        .spawn_child(&channel, &child(0, 1), "leaf")
        .await
        .unwrap();
    assert_eq!(
        h.task(&root.task_id).unwrap().grant_ids,
        vec![root.grant_id.clone()]
    );
    assert_eq!(
        h.runtime
            .revoke_active_grants_scoped(
                ORG,
                std::slice::from_ref(&root.task_id),
                "incident",
                "host"
            )
            .await
            .unwrap(),
        2
    );
    for id in [&root.grant_id, &leaf.grant_id] {
        assert!(h.admin.read(|tx| tx.is_tombstoned(id)).unwrap());
    }
}
