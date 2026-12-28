//! Signed policy application and operation accounting through dispatch.
mod common;
mod support;
use common::*;
use serde_json::{json, Value};
use support::*;
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::{ids::Id, org_policy::*, reason::ReasonCode as R};
use task_runtime_store::{evidence_verify, MarkerOutcome, Store, StoreError};

const ROOT: &str = "ou_00000000000000000000000000000001";
const LEAF: &str = "ou_00000000000000000000000000000002";
const OTHER: &str = "org_00000000000000000000000000000002";
fn org() -> Id {
    grant().org_id
}
fn config(org_id: Id) -> OrgConfig {
    OrgConfig {
        org_id,
        min_policy_revision: 0,
        trust_roots: vec![OrgTrustRoot {
            key_id: "local".into(),
            purpose: "org_policy".into(),
            public_key_hex: hex::encode(
                SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
            ),
        }],
    }
}
fn policy_json() -> Value {
    json!({"schema_version":"1.0","org_id":org(),"policy_revision":1,"effective_at_unix":now().unix_seconds()-60,"expires_at_unix":now().unix_seconds()+3600,
 "org_units":[{"org_unit_id":ROOT,"parent_unit_id":null,"status":"active"},{"org_unit_id":LEAF,"parent_unit_id":ROOT,"status":"active"}],
 "role_bindings":[{"org_unit_id":LEAF,"person_subject":"issuer","org_role":"unit_owner"},
 {"org_unit_id":LEAF,"person_subject":"local:a","org_role":"budget_approver"},
 {"org_unit_id":LEAF,"person_subject":"local:b","org_role":"budget_approver"},
 {"org_unit_id":LEAF,"person_subject":"local:c","org_role":"risk_officer"}],
 "budget_envelopes":[{"org_unit_id":ROOT,"period_id":"2026-09","unit":"operations","hard_cap":5},{"org_unit_id":LEAF,"period_id":"2026-09","unit":"operations","hard_cap":3}],
 "threshold_rules":[{"threshold_id":"tr_00000000000000000000000000000001","org_unit_id":ROOT,"unit":"operations","action_class":"*","min_amount":1,"required_approvals":1,"required_roles":["risk_officer"],"allow_ancestor_approval":false},
 {"threshold_id":"tr_00000000000000000000000000000002","org_unit_id":LEAF,"unit":"operations","action_class":"merge","min_amount":1,"required_approvals":2,"required_roles":["budget_approver"],"allow_ancestor_approval":false}]})
}
fn sign(p: &Value) -> OrgSignature {
    let mut v = p.clone();
    v["domain"] = json!("task-runtime.org-policy-bundle.v1");
    let d = task_runtime_core::digest::Digest::sha256(
        &task_runtime_core::canonical::bytes(&v).unwrap(),
    );
    let sig = SigningKey::from_bytes(&[7; 32])
        .sign(format!("task-runtime.org-policy-bundle.v1\n{d}").as_bytes());
    OrgSignature {
        key_id: "local".into(),
        signature_hex: hex::encode(sig.to_bytes()),
    }
}
fn apply(s: &Store, p: &Value) -> Result<Value, StoreError> {
    let org = id(p["org_id"].as_str().unwrap());
    s.immediate(|tx| tx.apply_org_policy(&org, p.to_string().as_bytes(), &sign(p), now()))
}
fn unstarted() -> (tempfile::TempDir, Store, World) {
    let (dir, s) = fresh();
    let s = s
        .with_org_config(vec![config(org()), config(id(OTHER))])
        .unwrap();
    let mut w = World::new();
    w.grant.org_unit_id = Some(LEAF.into());
    w.grant.grant_digest = w.grant.digest().unwrap();
    w.lease.grant_refs[0].digest = w.grant.grant_digest.clone();
    w.attempt.grant_ref.digest = w.grant.grant_digest.clone();
    (dir, s, w)
}
fn setup() -> (tempfile::TempDir, Store, World) {
    let (dir, s, w) = unstarted();
    let w = ready_from(&s, w);
    (dir, s, w)
}
fn vote(s: &Store, w: &World, person: &str) -> Result<(), StoreError> {
    s.immediate(|tx| {
        tx.approve_org_action(
            &w.attempt,
            person,
            &w.approval.binding.core().digest()?,
            now(),
        )
    })
}
fn ledger(s: &Store, org: &Id) -> Value {
    s.read(|tx| tx.org_budget_snapshot(org, None, None))
        .unwrap()["ledgers"]
        .clone()
}
#[test]
fn conjunctive_rules_and_exact_evidence() {
    let (_dir, s, mut w) = setup();
    let applied = apply(&s, &policy_json()).unwrap();
    for person in ["operator", "actor", "issuer"] {
        assert_eq!(reason(vote(&s, &w, person)), R::OrgThresholdUnsatisfied)
    }
    let mut wrong = w.attempt.clone();
    wrong.attempt_id = id("att_00000000000000000000000000000009");
    assert_eq!(
        reason(s.immediate(|tx| tx.approve_org_action(
            &wrong,
            "local:b",
            &w.approval.binding.core().digest()?,
            now()
        ))),
        R::ApprovalDigestMismatch
    );
    vote(&s, &w, "local:a").unwrap();
    assert_eq!(reason(vote(&s, &w, "local:a")), R::IdempotencyConflict);
    for person in ["local:b", "local:c"] {
        assert_eq!(
            reason(s.record_intent(&intent_request(&w))),
            R::OrgThresholdUnsatisfied
        );
        assert_eq!(ledger(&s, &org())[0]["reserved"], 0);
        vote(&s, &w, person).unwrap();
    }
    s.record_intent(&intent_request(&w)).unwrap();
    refresh(&s, &mut w);
    assert!(matches!(
        s.commit_marker(&marker_request(&w)).unwrap(),
        MarkerOutcome::Dispatching(_)
    ));
    let rows = s.read(|tx| tx.evidence_rows(1)).unwrap();
    evidence_verify(&rows).unwrap();
    for kind in ["action.intent-recorded", "action.dispatch-marked"] {
        let details = rows
            .iter()
            .find(|r| r.entry.kind == kind)
            .unwrap()
            .entry
            .details
            .as_ref()
            .unwrap()
            .as_value();
        assert_eq!(details["org_policy_digest"], applied["bundle_sha256"]);
        assert_eq!(details["org_policy_revision"], 1);
        assert_eq!(details["org_unit_id"], LEAF);
        assert_eq!(details["org_budget_ceiling"], 3);
        assert_eq!(
            details["approver_person_subjects"],
            json!(["local:a", "local:b", "local:c"])
        );
        assert_eq!(
            details["satisfied_threshold_ids"].as_array().unwrap().len(),
            2
        );
    }
    refresh(&s, &mut w);
    s.record_receipt(&success_request(&w)).unwrap();
    for row in ledger(&s, &org()).as_array().unwrap() {
        assert_eq!(row["reserved"], 0);
        assert_eq!(row["settled"], 1)
    }
}
#[test]
fn latch_expiry_and_isolation() {
    let (_dir, s, w) = setup();
    assert_eq!(
        reason(s.record_intent(&intent_request(&w))),
        R::OrgPolicyExpired
    );
    let mut p = policy_json();
    p["threshold_rules"] = json!([]);
    apply(&s, &p).unwrap();
    let mut req = intent_request(&w);
    req.now = req.now.plus_seconds(3600);
    assert_eq!(reason(s.record_intent(&req)), R::OrgPolicyExpired);
    p["org_id"] = json!(OTHER);
    apply(&s, &p).unwrap();
    s.record_intent(&intent_request(&w)).unwrap();
    for i in 0..2 {
        assert_eq!(ledger(&s, &org())[i]["reserved"], 1);
        assert_eq!(ledger(&s, &id(OTHER))[i]["reserved"], 0)
    }
    let (_d, plain) = fresh();
    let world = World::ready(&plain);
    plain.record_intent(&intent_request(&world)).unwrap();
    assert!(ledger(&plain, &org()).as_array().unwrap().is_empty());
}
#[test]
fn signed_revision_conflicts_and_restore() {
    let (_dir, s, w) = setup();
    let mut p = policy_json();
    let sig = sign(&p);
    p["policy_revision"] = json!(2);
    assert_eq!(
        reason(s.immediate(|tx| tx.apply_org_policy(
            &org(),
            p.to_string().as_bytes(),
            &sig,
            now()
        ))),
        R::OrgIssuerUnauthorized
    );
    assert_eq!(
        reason(s.immediate(|tx| tx.apply_org_policy(
            &id(OTHER),
            p.to_string().as_bytes(),
            &sign(&p),
            now()
        ))),
        R::OrgPolicyOrgMismatch
    );
    let first = apply(&s, &p).unwrap();
    assert_eq!(first, apply(&s, &p).unwrap());
    p["threshold_rules"] = json!([]);
    assert_eq!(reason(apply(&s, &p)), R::OrgPolicyConflict);
    let database = s.database_epoch().unwrap();
    let epoch = id("rst_00000000000000000000000000000003");
    s.immediate(|tx| tx.begin_restore_epoch(&epoch, now()))
        .unwrap();
    assert_eq!(
        reason(s.read(|tx| tx.check_org_grant(&w.grant, now()))),
        R::OrgRestoreFenceActive
    );
    assert_eq!(
        reason(s.immediate(|tx| tx.clear_org_fence(&org(), &database, 2, now()))),
        R::OrgRestoreFenceActive
    );
    p["policy_revision"] = json!(3);
    apply(&s, &p).unwrap();
    assert_eq!(
        reason(s.immediate(|tx| tx.clear_org_fence(&org(), &epoch, 3, now()))),
        R::OrgRestoreFenceActive
    );
    s.immediate(|tx| tx.clear_org_fence(&org(), &database, 3, now()))
        .unwrap();
    let rows = s.evidence_walk(1).unwrap();
    evidence_verify(&rows).unwrap();
    let events: Vec<_> = rows
        .iter()
        .filter(|r| r.entry.kind.starts_with("org_"))
        .map(|r| {
            (
                r.entry.kind.as_str(),
                r.entry.details.as_ref().unwrap().as_value()["org_policy_revision"]
                    .as_u64()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        events,
        [
            ("org_policy_applied", 2),
            ("org_policy_applied", 3),
            ("org_restore_fence_cleared", 3)
        ]
    );
    s.read(|tx| tx.check_org_grant(&w.grant, now())).unwrap();
    assert_eq!(
        reason(s.record_intent(&intent_request(&w))),
        R::GrantRevoked
    );
}
#[test]
fn tightening_preserves_holds_and_marker_rechecks_policy() {
    let (_dir, s, mut w) = setup();
    let mut p = policy_json();
    p["threshold_rules"] = json!([]);
    p["budget_envelopes"][1]["hard_cap"] = json!(0);
    apply(&s, &p).unwrap();
    assert_eq!(
        reason(s.record_intent(&intent_request(&w))),
        R::OrgBudgetExceeded
    );
    assert_eq!(ledger(&s, &org())[0]["reserved"], 0);
    p["policy_revision"] = json!(2);
    p["budget_envelopes"][1]["hard_cap"] = json!(1);
    apply(&s, &p).unwrap();
    s.record_intent(&intent_request(&w)).unwrap();
    refresh(&s, &mut w);
    p["policy_revision"] = json!(3);
    let mut changed = p.clone();
    changed["org_units"][0]["parent_unit_id"] = json!(LEAF);
    changed["org_units"][1]["parent_unit_id"] = Value::Null;
    changed["budget_envelopes"] = json!([]);
    assert_eq!(reason(apply(&s, &changed)), R::OrgPolicyOpenReservations);
    p["budget_envelopes"][1]["hard_cap"] = json!(0);
    p["org_units"][0]["status"] = json!("frozen");
    apply(&s, &p).unwrap();
    assert_eq!(ledger(&s, &org())[1]["reserved"], 1);
    assert_eq!(ledger(&s, &org())[1]["available"], 0);
    assert!(matches!(
        s.commit_marker(&marker_request(&w)).unwrap(),
        MarkerOutcome::Denied {
            reason: R::OrgUnitFrozen,
            ..
        }
    ));
}

#[test]
fn a_prior_vote_counts_once_when_the_person_also_approves() {
    let (_dir, s, mut w) = unstarted();
    apply(&s, &policy_json()).unwrap();
    w.attempt.approval_binding_digest = w.approval.binding.core().digest().unwrap();
    w.run(&s, |w, tx| {
        w.seed(tx)?;
        w.start(tx)?;
        w.propose(tx)?;
        w.request_approval(tx)
    })
    .unwrap();
    vote(&s, &w, "local:a").unwrap();
    w.run(&s, |w, tx| {
        tx.count_org_approval(&w.attempt, "local:a", now())?;
        w.approve(tx)
    })
    .unwrap();
    vote(&s, &w, "local:c").unwrap();
    assert_eq!(
        reason(s.record_intent(&intent_request(&w))),
        R::OrgThresholdUnsatisfied
    );
    vote(&s, &w, "local:b").unwrap();
    s.record_intent(&intent_request(&w)).unwrap();
    refresh(&s, &mut w);
    let mut close = no_effect_request(&w, R::PreDispatchInterrupted);
    close.settlement = task_runtime_core::budget::Settlement::Known(values("operations", 0));
    close.now = instant("2026-10-01T00:00:00.000+00:00");
    s.known_no_effect(&close).unwrap();
    for row in ledger(&s, &org()).as_array().unwrap() {
        assert_eq!(row["reserved"], 0);
        assert_eq!(row["settled"], 0)
    }
}
#[test]
fn policy_exempt_action_still_needs_exact_core_votes() {
    use task_runtime_core::records::{action_intent::ActionState, approval::ApprovalBindingV1};
    let (_dir, s, mut w) = unstarted();
    apply(&s, &policy_json()).unwrap();
    let mut v = json!(w.approval.binding);
    v["approval"] = json!({"required":false,"policy_rule_ref":format!("{}@{}#merge",w.approval.binding.policy.id,w.approval.binding.policy.version)});
    let binding: ApprovalBindingV1 = serde_json::from_value(v).unwrap();
    w.attempt.approval_binding_digest = binding.digest().unwrap();
    w.run(&s, |w, tx| {
        w.seed(tx)?;
        w.start(tx)?;
        w.propose(tx)?;
        tx.pin_org_binding(&w.attempt, &binding)?;
        w.update_attempt(tx, |a| a.state = ActionState::Ready)
    })
    .unwrap();
    assert_eq!(
        reason(s.immediate(|tx| tx.approve_org_action(
            &w.attempt,
            "local:a",
            &binding.digest()?,
            now()
        ))),
        R::ApprovalDigestMismatch
    );
    for person in ["local:a", "local:b", "local:c"] {
        vote(&s, &w, person).unwrap()
    }
    s.record_intent(&intent_request(&w)).unwrap();
}
#[test]
fn frozen_ancestor_blocks_child_issuance() {
    use task_runtime_core::records::grant::{Delegation, DelegationLineage};
    let (_dir, s, mut w) = unstarted();
    let mut p = policy_json();
    p["org_units"][0]["status"] = json!("frozen");
    apply(&s, &p).unwrap();
    w.policy.allow_bounded_delegation = true;
    w.policy.policy_digest = w.policy.digest().unwrap();
    let g = &mut w.grant;
    g.schema_version.major = 2;
    g.policy_digest = w.policy.policy_digest.clone();
    g.audience = "merge_change".into();
    g.context_limits = vec!["source".into()];
    g.required_approval_class = "none".into();
    g.delegation = Delegation::Bounded {
        max_remaining_depth: 1,
        max_direct_children: 2,
        max_tree_grants: 3,
    };
    g.grant_digest = g.digest().unwrap();
    let mut child = g.clone();
    child.grant_id = id("grant_00000000000000000000000000000009");
    child.delegation = Delegation::None;
    child.not_before = now();
    child.expires_at = now().plus_seconds(500);
    child.issuer_subject = g.subject.clone();
    child.subject = "worker".into();
    child.lineage = Some(DelegationLineage {
        depth: 1,
        root_grant_id: g.grant_id.clone(),
        parent_grant_id: g.grant_id.clone(),
        lineage_path: vec![g.grant_id.clone(), child.grant_id.clone()],
        grant_chain_sha256: g.grant_digest.clone(),
    });
    child.grant_digest = child.digest().unwrap();
    child.lineage.as_mut().unwrap().grant_chain_sha256 = child
        .chain_digest(Some(&g.chain_digest(None).unwrap()))
        .unwrap();
    g.check_child(&child, &w.policy, now()).unwrap();
    w.run(&s, |w, tx| w.seed(tx)).unwrap();
    assert_eq!(
        reason(s.immediate(|tx| tx.carve_child(
            &w.grant,
            &child,
            &w.policy,
            now(),
            "child",
            "request"
        ))),
        R::OrgUnitFrozen
    );
    assert!(s
        .read(|tx| tx.current_grant(&child.grant_id))
        .unwrap()
        .is_none());
}
#[test]
fn stored_revision_and_static_minimum_each_latch_governance() {
    let (dir, s, w) = setup();
    apply(&s, &policy_json()).unwrap();
    drop(s);
    let s = open_at(&dir.path().join("store.db"));
    assert!(s.read(|tx| tx.org_governed(&org())).unwrap());
    assert_eq!(
        reason(s.record_intent(&intent_request(&w))),
        R::OrgThresholdUnsatisfied
    );
    let (_d, blank) = fresh();
    let blank = blank
        .with_org_config(vec![OrgConfig {
            org_id: org(),
            min_policy_revision: 2,
            trust_roots: vec![],
        }])
        .unwrap();
    assert_eq!(
        reason(blank.read(|tx| tx.check_org_grant(&w.grant, now()))),
        R::OrgPolicyExpired
    );
}

#[test]
fn evidence_preserves_more_than_sixty_four_eligible_people() {
    let (_dir, s, w) = setup();
    let mut p = policy_json();
    p["threshold_rules"].as_array_mut().unwrap().pop();
    for i in 0..65 {
        p["role_bindings"].as_array_mut().unwrap().push(json!({"org_unit_id":LEAF,"person_subject":format!("local:{i}"),"org_role":"risk_officer"}));
    }
    apply(&s, &p).unwrap();
    s.immediate(|tx| {
        for i in 0..65 {
            tx.approve_org_action(
                &w.attempt,
                &format!("local:{i}"),
                &w.approval.binding.core().digest()?,
                now(),
            )?
        }
        Ok(())
    })
    .unwrap();
    s.record_intent(&intent_request(&w)).unwrap();
    let rows = s.evidence_walk(1).unwrap();
    let details = rows
        .last()
        .unwrap()
        .entry
        .details
        .as_ref()
        .unwrap()
        .as_value();
    assert_eq!(
        details["approver_person_subjects"]
            .as_array()
            .unwrap()
            .len(),
        65
    );
}

#[test]
fn future_revision_does_not_replace_active_policy() {
    let (_dir, s, _) = setup();
    let mut p = policy_json();
    let previous = apply(&s, &p).unwrap();
    p["policy_revision"] = json!(2);
    p["effective_at_unix"] = json!(now().unix_seconds() + 1);
    assert_eq!(reason(apply(&s, &p)), R::OrgPolicyExpired);
    assert_eq!(s.read(|tx| tx.org_policy_show(&org())).unwrap(), previous);
}

#[test]
fn root_rule_scopes_votes_from_the_action_unit() {
    for ancestors in [false, true] {
        let (_dir, s, w) = setup();
        let mut p = policy_json();
        p["threshold_rules"].as_array_mut().unwrap().pop();
        p["threshold_rules"][0]["allow_ancestor_approval"] = json!(ancestors);
        p["threshold_rules"][0]["required_approvals"] = json!(if ancestors { 2 } else { 1 });
        p["role_bindings"].as_array_mut().unwrap().push(
            json!({"org_unit_id":ROOT,"person_subject":"local:root","org_role":"risk_officer"}),
        );
        apply(&s, &p).unwrap();
        vote(&s, &w, "local:root").unwrap();
        assert_eq!(
            reason(s.record_intent(&intent_request(&w))),
            R::OrgThresholdUnsatisfied
        );
        vote(&s, &w, "local:c").unwrap();
        s.record_intent(&intent_request(&w)).unwrap();
    }
}

#[test]
fn reissue_cannot_move_or_remove_the_unit() {
    let (_dir, s, w) = setup();
    let mut p = policy_json();
    p["role_bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"org_unit_id":ROOT,"person_subject":"issuer","org_role":"unit_owner"}));
    apply(&s, &p).unwrap();
    for unit in [Some(ROOT.into()), None] {
        let mut next = w.grant.clone();
        next.grant_version += 1;
        next.org_unit_id = unit;
        next.grant_digest = next.digest().unwrap();
        assert_eq!(
            reason(s.immediate(|tx| tx.insert_grant(&next))),
            R::OrgUnitUnknown
        );
    }
}
