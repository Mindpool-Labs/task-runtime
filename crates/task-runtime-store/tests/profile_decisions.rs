//! Profile decisions: the role check, the version check, replay, and the evidence each decision
//! leaves.

mod common;

use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::task_run::record_reference_digest;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{
    entry_hash, evidence_verify, DecisionRequest, EntryHash, EvidenceEntry, EvidenceRow,
    IdempotencyScope, KeyPart, ObjectKind, ObjectRef, Peer, Role, Store, StoreError,
};

const ACCEPT: &str = "AcceptExecutionProfile";
const WITHDRAW: &str = "WithdrawExecutionProfile";

fn scope(method: &str, uid: u32) -> IdempotencyScope {
    IdempotencyScope {
        org_id: id("org_00000000000000000000000000000001"),
        method: method.to_owned(),
        principal: format!("uid:{uid}"),
    }
}

fn peer(role: Option<Role>, method: &str) -> Peer {
    Peer {
        uid: 1001,
        role,
        method: method.to_owned(),
    }
}

/// Returns a decision of the profile fixture with the given identifier, version, and kind.
fn decision(
    acceptance_id: &str,
    version: u64,
    kind: AcceptanceDecision,
) -> ExecutionProfileAcceptance {
    let mut decision = acceptance();
    decision.acceptance_id = id(acceptance_id);
    decision.acceptance_version = version;
    decision.decision = kind;
    decision.reason_code = match kind {
        AcceptanceDecision::Accepted => ReasonCode::Accepted,
        AcceptanceDecision::Withdrawn => ReasonCode::ProfileWithdrawn,
        AcceptanceDecision::Rejected => ReasonCode::ProfileExpired,
    };
    decision
}

fn request(
    method: &str,
    key: &str,
    next: ExecutionProfileAcceptance,
    expected: Option<u64>,
) -> DecisionRequest {
    DecisionRequest {
        profile: profile(),
        decision: next,
        expected_version: expected,
        scope: scope(method, 1001),
        key: key.to_owned(),
        request_digest: Digest::sha256(key.as_bytes()),
        peer: peer(Some(Role::ProfileAdministrator), method),
        actor: "uid:1001".to_owned(),
        now: instant("2026-09-16T12:00:00.000+00:00"),
    }
}

const KEY_1: &str = "idk_00000000000000000000000000000001";
const KEY_2: &str = "idk_00000000000000000000000000000002";
const KEY_3: &str = "idk_00000000000000000000000000000003";
const ACC_1: &str = "acc_00000000000000000000000000000001";
const ACC_2: &str = "acc_00000000000000000000000000000002";
const ACC_3: &str = "acc_00000000000000000000000000000003";

fn accepted(store: &Store) {
    store
        .accept_profile(&request(
            ACCEPT,
            KEY_1,
            decision(ACC_1, 1, AcceptanceDecision::Accepted),
            None,
        ))
        .unwrap();
}

fn chain(store: &Store) -> Vec<EvidenceRow> {
    store.evidence_walk(1).unwrap()
}

fn kinds(rows: &[EvidenceRow]) -> Vec<&str> {
    rows.iter().map(|row| row.entry.kind.as_str()).collect()
}

fn current(store: &Store) -> Option<ExecutionProfileAcceptance> {
    let profile = profile();
    store
        .read(|tx| tx.current_acceptance(&profile.profile_id, &profile.profile_version))
        .unwrap()
}

fn idempotency_rows(store: &Store, method: &str, key: &str) -> bool {
    store
        .read(|tx| tx.idempotency_lookup(&scope(method, 1001), key))
        .unwrap()
        .is_some()
}

fn details(row: &EvidenceRow) -> Value {
    row.entry.details.as_ref().unwrap().as_value().clone()
}

// ---------------------------------------------------------------------------------------------

#[test]
fn an_unmapped_or_wrong_role_peer_changes_nothing_but_the_audit_entry() {
    let (_dir, store) = fresh();
    let cases = [
        (None, ReasonCode::AuthPeerUnmapped, json!(null)),
        (
            Some(Role::RuntimeAdministrator),
            ReasonCode::AuthRoleDenied,
            json!("runtime_administrator"),
        ),
        (
            Some(Role::Issuer),
            ReasonCode::AuthRoleDenied,
            json!("issuer"),
        ),
        (
            Some(Role::Approver),
            ReasonCode::AuthRoleDenied,
            json!("approver"),
        ),
        (
            Some(Role::HarnessBridge),
            ReasonCode::AuthRoleDenied,
            json!("harness_bridge"),
        ),
        (
            Some(Role::Reconciler),
            ReasonCode::AuthRoleDenied,
            json!("reconciler"),
        ),
        (
            Some(Role::AuditConsumer),
            ReasonCode::AuthRoleDenied,
            json!("audit_consumer"),
        ),
    ];
    for (index, (role, expected, role_name)) in cases.iter().enumerate() {
        for (method, key) in [(ACCEPT, KEY_1), (WITHDRAW, KEY_2)] {
            let before = chain(&store).len();
            let mut refused = request(
                method,
                key,
                decision(ACC_1, 1, AcceptanceDecision::Accepted),
                None,
            );
            refused.peer = peer(*role, method);
            let result = if method == ACCEPT {
                store.accept_profile(&refused)
            } else {
                store.withdraw_profile(&refused)
            };
            assert_eq!(&reason(result), expected);
            let rows = chain(&store);
            assert_eq!(rows.len(), before + 1, "case {index}");
            let entry = &rows[before].entry;
            assert_eq!(entry.kind, "profile.request-denied");
            assert_eq!(entry.object.kind, ObjectKind::DeniedRequest);
            assert_eq!(
                entry.object.key,
                vec![
                    KeyPart::Text(method.to_owned()),
                    KeyPart::Text("uid:1001".to_owned()),
                    KeyPart::Text(key.to_owned()),
                ]
            );
            assert_eq!(entry.object_version, 0);
            assert_eq!(entry.object_digest, refused.request_digest);
            assert_eq!(entry.reason.as_deref(), Some(expected.to_string().as_str()));
            assert_eq!(
                details(&rows[before]),
                json!({"peer_uid": 1001, "role": role_name, "method": method})
            );
            assert!(current(&store).is_none());
            assert!(store
                .read(|tx| tx.get_profile(&profile().profile_id, &profile().profile_version))
                .unwrap()
                .is_none());
            assert!(!idempotency_rows(&store, method, key));
        }
    }
    let withdraw = {
        let mut refused = request(
            WITHDRAW,
            KEY_3,
            decision(ACC_2, 2, AcceptanceDecision::Withdrawn),
            Some(1),
        );
        refused.peer = peer(Some(Role::Issuer), WITHDRAW);
        refused
    };
    assert_eq!(
        reason(store.withdraw_profile(&withdraw)),
        ReasonCode::AuthRoleDenied
    );
    assert!(current(&store).is_none());
    evidence_verify(&chain(&store)).unwrap();
}

#[test]
fn an_accept_then_a_withdraw_advance_the_version() {
    let (_dir, store) = fresh();
    let first = store
        .accept_profile(&request(
            ACCEPT,
            KEY_1,
            decision(ACC_1, 1, AcceptanceDecision::Accepted),
            None,
        ))
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(first.acceptance.acceptance_version, 1);
    let second = store
        .withdraw_profile(&request(
            WITHDRAW,
            KEY_2,
            decision(ACC_2, 2, AcceptanceDecision::Withdrawn),
            Some(1),
        ))
        .unwrap();
    assert!(!second.replayed);
    assert_eq!(second.acceptance.decision, AcceptanceDecision::Withdrawn);
    let stored = current(&store).unwrap();
    assert_eq!(stored.acceptance_version, 2);
    assert_eq!(stored.decision, AcceptanceDecision::Withdrawn);

    let rows = chain(&store);
    assert_eq!(
        kinds(&rows),
        vec![
            "profile.inserted",
            "acceptance.accepted",
            "acceptance.withdrawn"
        ]
    );
    let accept = details(&rows[1]);
    assert_eq!(accept["peer_uid"], json!(1001));
    assert_eq!(accept["role"], json!("profile_administrator"));
    assert_eq!(accept["method"], json!(ACCEPT));
    assert_eq!(
        accept["request_digest"],
        json!(Digest::sha256(KEY_1.as_bytes()).to_string())
    );
    assert_eq!(accept["prior_acceptance_ref"], json!(null));
    assert_eq!(accept["decision"], json!("accepted"));
    assert_eq!(accept["reason_code"], json!("ACCEPTED"));
    assert_eq!(accept["trust_source_version"], json!(1));
    let first_ref = accept["new_acceptance_ref"].as_str().unwrap().to_owned();
    assert!(first_ref.starts_with("acc_00000000000000000000000000000001@1#"));
    let withdraw = details(&rows[2]);
    assert_eq!(withdraw["prior_acceptance_ref"], json!(first_ref));
    assert!(withdraw["new_acceptance_ref"]
        .as_str()
        .unwrap()
        .starts_with("acc_00000000000000000000000000000002@2#"));
    assert_eq!(withdraw["decision"], json!("withdrawn"));
    assert_eq!(rows[1].entry.reason.as_deref(), Some("ACCEPTED"));
    assert_eq!(rows[2].entry.reason.as_deref(), Some("PROFILE_WITHDRAWN"));
    assert_eq!(rows[0].entry.reason, None);
    assert_eq!(rows[0].entry.details, None);
    assert!(rows.iter().all(|row| row.entry.actor == "uid:1001"));
    evidence_verify(&rows).unwrap();
}

#[test]
fn the_same_key_and_digest_replay_the_first_result() {
    let (_dir, store) = fresh();
    let first_request = request(
        ACCEPT,
        KEY_1,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    let first = store.accept_profile(&first_request).unwrap();
    let rows_before = chain(&store).len();
    // The replay carries a different decision and version: a replay reads only the key.
    let mut again = first_request.clone();
    again.decision = decision(ACC_3, 9, AcceptanceDecision::Accepted);
    again.expected_version = Some(7);
    let replay = store.accept_profile(&again).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.acceptance, first.acceptance);
    assert_eq!(chain(&store).len(), rows_before);
    assert_eq!(
        store
            .read(|tx| tx.list_acceptances(&profile().profile_id, &profile().profile_version))
            .unwrap()
            .len(),
        1
    );
    let stored = store
        .read(|tx| tx.idempotency_lookup(&scope(ACCEPT, 1001), KEY_1))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.response_json,
        canonical::bytes(&first.acceptance).unwrap()
    );
}

#[test]
fn the_same_key_with_another_digest_conflicts_without_mutation() {
    let (_dir, store) = fresh();
    accepted(&store);
    let rows_before = chain(&store).len();
    let mut other = request(
        ACCEPT,
        KEY_1,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    other.request_digest = Digest::sha256(b"another request");
    assert_eq!(
        reason(store.accept_profile(&other)),
        ReasonCode::IdempotencyConflict
    );
    // Only the refusal is chained.
    assert_eq!(chain(&store).len(), rows_before + 1);
    assert_eq!(denials(&store).len(), 1);
    assert_eq!(current(&store).unwrap().acceptance_version, 1);
}

#[test]
fn two_concurrent_withdraws_for_one_version_give_one_commit_and_one_stale() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(open_at(&dir.path().join("store.db")));
    accepted(&store);
    let handles: Vec<_> = [(KEY_2, ACC_2), (KEY_3, ACC_3)]
        .into_iter()
        .map(|(key, acceptance_id)| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                store.withdraw_profile(&request(
                    WITHDRAW,
                    key,
                    decision(acceptance_id, 2, AcceptanceDecision::Withdrawn),
                    Some(1),
                ))
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let stale: Vec<_> = results.into_iter().filter_map(Result::err).collect();
    assert_eq!(stale.len(), 1);
    assert!(matches!(
        stale[0],
        StoreError::Reason(ReasonCode::StaleStateVersion)
    ));
    assert_eq!(current(&store).unwrap().acceptance_version, 2);
    assert_eq!(
        store
            .read(|tx| tx.list_acceptances(&profile().profile_id, &profile().profile_version))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_rejected_decision_is_chained_and_never_stored() {
    let (_dir, store) = fresh();
    let rejected = decision(ACC_1, 1, AcceptanceDecision::Rejected);
    let result = store
        .accept_profile(&request(ACCEPT, KEY_1, rejected.clone(), None))
        .unwrap();
    assert_eq!(result.acceptance, rejected);
    assert!(current(&store).is_none());
    assert!(store
        .read(|tx| tx.get_acceptance(&rejected.acceptance_id))
        .unwrap()
        .is_none());
    let rows = chain(&store);
    assert_eq!(kinds(&rows), vec!["acceptance.rejected"]);
    let profile = profile();
    assert!(store
        .read(|tx| tx.get_profile(&profile.profile_id, &profile.profile_version))
        .unwrap()
        .is_none());
    let entry = &rows[0].entry;
    assert_eq!(entry.object.kind, ObjectKind::RejectedAcceptance);
    assert_eq!(entry.object.key, vec![KeyPart::Text(ACC_1.to_owned())]);
    assert_eq!(entry.object_version, 1);
    assert_eq!(
        entry.object_digest,
        record_reference_digest(&rejected).unwrap()
    );
    assert_eq!(entry.reason.as_deref(), Some("PROFILE_EXPIRED"));
    assert_eq!(details(&rows[0])["decision"], json!("rejected"));
    evidence_verify(&rows).unwrap();
    // The reply is the rejected record: the same key replays it, and the identifier stays refused.
    let replay = store
        .accept_profile(&request(ACCEPT, KEY_1, rejected.clone(), None))
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.acceptance, rejected);
    let reuse = request(
        ACCEPT,
        KEY_2,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    assert_eq!(
        reason(store.accept_profile(&reuse)),
        ReasonCode::InputAmbiguous
    );
}

#[test]
fn a_profile_whose_digest_does_not_recompute_is_rejected_on_the_chain() {
    let (_dir, store) = fresh();
    let mut untrusted = profile();
    untrusted.profile_digest = Digest::sha256(b"another profile");
    let mut rejected = decision(ACC_1, 1, AcceptanceDecision::Rejected);
    rejected.reason_code = ReasonCode::ProfileUntrusted;
    rejected.execution_profile_ref.digest = untrusted.profile_digest.clone();
    let mut req = request(ACCEPT, KEY_1, rejected.clone(), None);
    req.profile = untrusted.clone();
    let result = store.accept_profile(&req).unwrap();
    assert_eq!(result.acceptance, rejected);
    assert!(store
        .read(|tx| tx.get_profile(&untrusted.profile_id, &untrusted.profile_version))
        .unwrap()
        .is_none());
    let rows = chain(&store);
    assert_eq!(kinds(&rows), vec!["acceptance.rejected"]);
    assert_eq!(rows[0].entry.reason.as_deref(), Some("PROFILE_UNTRUSTED"));
    evidence_verify(&rows).unwrap();
}

#[test]
fn a_withdraw_needs_a_current_accepted_acceptance() {
    let (_dir, store) = fresh();
    // None exists.
    assert_eq!(
        reason(store.withdraw_profile(&request(
            WITHDRAW,
            KEY_1,
            decision(ACC_1, 1, AcceptanceDecision::Withdrawn),
            None,
        ))),
        ReasonCode::InputAmbiguous
    );
    assert!(current(&store).is_none());
    accepted(&store);
    store
        .withdraw_profile(&request(
            WITHDRAW,
            KEY_2,
            decision(ACC_2, 2, AcceptanceDecision::Withdrawn),
            Some(1),
        ))
        .unwrap();
    // The current one is already withdrawn.
    assert_eq!(
        reason(store.withdraw_profile(&request(
            WITHDRAW,
            KEY_3,
            decision(ACC_3, 3, AcceptanceDecision::Withdrawn),
            Some(2),
        ))),
        ReasonCode::InputAmbiguous
    );
    // The method must fit the decision.
    assert_eq!(
        reason(store.withdraw_profile(&request(
            WITHDRAW,
            "idk_00000000000000000000000000000004",
            decision(
                "acc_00000000000000000000000000000004",
                3,
                AcceptanceDecision::Accepted
            ),
            Some(2),
        ))),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        reason(store.accept_profile(&request(
            ACCEPT,
            "idk_00000000000000000000000000000005",
            decision(
                "acc_00000000000000000000000000000005",
                3,
                AcceptanceDecision::Withdrawn
            ),
            Some(2),
        ))),
        ReasonCode::InputAmbiguous
    );
    // A stale expected version is refused before the fit check.
    assert_eq!(
        reason(store.accept_profile(&request(
            ACCEPT,
            "idk_00000000000000000000000000000006",
            decision(
                "acc_00000000000000000000000000000006",
                3,
                AcceptanceDecision::Accepted
            ),
            Some(1),
        ))),
        ReasonCode::StaleStateVersion
    );
    assert_eq!(current(&store).unwrap().acceptance_version, 2);
}

#[test]
fn the_denied_request_entry_matches_the_golden_vector() {
    assert_eq!(ObjectKind::DeniedRequest.as_str(), "denied_request");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/canonical/evidence-chain-v1.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let case = &fixture["chain"][3];
    let entry: EvidenceEntry = strict_json::from_slice(
        &serde_json::to_vec(&case["entry"]).unwrap(),
        StrictMode::NoFloats,
    )
    .unwrap();
    assert_eq!(entry.object.kind, ObjectKind::DeniedRequest);
    assert_eq!(
        canonical::bytes(&entry).unwrap(),
        case["entry_canonical"].as_str().unwrap().as_bytes()
    );
    let previous = EntryHash::parse(case["prev_hash"].as_str().unwrap()).unwrap();
    assert_eq!(
        entry_hash(&previous, &entry).unwrap().to_string(),
        case["hash"].as_str().unwrap()
    );
    // The store writes the same entry for the same refusal.
    let (_dir, store) = fresh();
    let mut refused = request(
        ACCEPT,
        KEY_1,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    refused.peer = peer(Some(Role::Issuer), ACCEPT);
    refused.request_digest = Digest::parse(&format!("sha-256:{}", "5".repeat(64))).unwrap();
    refused.now = instant("2026-09-16T12:00:03.000+00:00");
    assert_eq!(
        reason(store.accept_profile(&refused)),
        ReasonCode::AuthRoleDenied
    );
    let rows = chain(&store);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].entry, entry);
    let object = ObjectRef::new(
        ObjectKind::DeniedRequest,
        vec![
            KeyPart::Text(ACCEPT.to_owned()),
            KeyPart::Text("uid:1001".to_owned()),
            KeyPart::Text(KEY_1.to_owned()),
        ],
    )
    .unwrap();
    assert_eq!(rows[0].entry.object, object);
}

#[test]
fn a_decision_that_names_another_profile_changes_nothing() {
    let (_dir, store) = fresh();
    let mut other_version = decision(ACC_1, 1, AcceptanceDecision::Rejected);
    other_version.execution_profile_ref.version = "9.9.9".to_owned();
    let mut other_digest = decision(ACC_2, 1, AcceptanceDecision::Rejected);
    other_digest.execution_profile_ref.digest = Digest::sha256(b"another profile");
    for (key, next) in [(KEY_1, other_version), (KEY_2, other_digest)] {
        assert_eq!(
            reason(store.accept_profile(&request(ACCEPT, key, next, None))),
            ReasonCode::InputAmbiguous
        );
        assert!(!idempotency_rows(&store, ACCEPT, key));
    }
    assert!(current(&store).is_none());
    // Only the two refusals are chained.
    assert_eq!(chain(&store).len(), 2);
    assert_eq!(denials(&store).len(), 2);
    let profile = profile();
    assert!(store
        .read(|tx| tx.get_profile(&profile.profile_id, &profile.profile_version))
        .unwrap()
        .is_none());
}

/// The denied-request entries of the chain, as `(reason, key)`.
fn denials(store: &Store) -> Vec<(String, Vec<KeyPart>)> {
    chain(store)
        .into_iter()
        .filter(|row| row.entry.object.kind == ObjectKind::DeniedRequest)
        .map(|row| (row.entry.reason.clone().unwrap(), row.entry.object.key))
        .collect()
}

#[test]
fn the_scope_names_the_called_method_and_the_peer() {
    let (_dir, store) = fresh();
    accepted(&store);
    let before = chain(&store).len();
    // A withdrawal under the accept scope would replay the accept result.
    let withdraw_in_accept_scope = request(
        ACCEPT,
        KEY_1,
        decision(ACC_2, 2, AcceptanceDecision::Withdrawn),
        Some(1),
    );
    assert_eq!(
        reason(store.withdraw_profile(&withdraw_in_accept_scope)),
        ReasonCode::InputAmbiguous
    );
    let accept_in_withdraw_scope = request(
        WITHDRAW,
        KEY_2,
        decision(ACC_2, 2, AcceptanceDecision::Accepted),
        Some(1),
    );
    assert_eq!(
        reason(store.accept_profile(&accept_in_withdraw_scope)),
        ReasonCode::InputAmbiguous
    );
    // The peer method must be the called method, and the principal must be the peer's user.
    let mut other_method = request(
        ACCEPT,
        KEY_3,
        decision(ACC_2, 2, AcceptanceDecision::Accepted),
        Some(1),
    );
    other_method.peer.method = WITHDRAW.to_owned();
    let mut other_principal = request(
        ACCEPT,
        KEY_3,
        decision(ACC_2, 2, AcceptanceDecision::Accepted),
        Some(1),
    );
    other_principal.scope.principal = "uid:2002".to_owned();
    // A refused role does not chain a request whose scope names someone else.
    let mut other_role = other_principal.clone();
    other_role.peer.role = Some(Role::Issuer);
    for bad in [other_method, other_principal, other_role] {
        assert_eq!(
            reason(store.accept_profile(&bad)),
            ReasonCode::InputAmbiguous
        );
    }
    assert_eq!(chain(&store).len(), before);
    assert_eq!(current(&store).unwrap().acceptance_version, 1);
}

#[test]
fn every_refused_decision_is_chained_and_a_replay_is_not() {
    let (_dir, store) = fresh();
    accepted(&store);
    let key = |method: &str, key: &str| {
        vec![
            KeyPart::Text(method.to_owned()),
            KeyPart::Text("uid:1001".to_owned()),
            KeyPart::Text(key.to_owned()),
        ]
    };
    // A decision prepared against a version another decision has taken.
    let stale = request(
        ACCEPT,
        KEY_2,
        decision(ACC_2, 2, AcceptanceDecision::Accepted),
        None,
    );
    assert_eq!(
        reason(store.accept_profile(&stale)),
        ReasonCode::StaleStateVersion
    );
    // The same key with another digest.
    let mut conflict = request(
        ACCEPT,
        KEY_1,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    conflict.request_digest = Digest::sha256(b"another request");
    assert_eq!(
        reason(store.accept_profile(&conflict)),
        ReasonCode::IdempotencyConflict
    );
    // A decision that does not fit the method.
    let misfit = request(
        ACCEPT,
        KEY_3,
        decision(ACC_2, 2, AcceptanceDecision::Withdrawn),
        Some(1),
    );
    assert_eq!(
        reason(store.accept_profile(&misfit)),
        ReasonCode::InputAmbiguous
    );
    assert_eq!(
        denials(&store),
        vec![
            ("STALE_STATE_VERSION".to_owned(), key(ACCEPT, KEY_2)),
            ("IDEMPOTENCY_CONFLICT".to_owned(), key(ACCEPT, KEY_1)),
            ("INPUT_AMBIGUOUS".to_owned(), key(ACCEPT, KEY_3)),
        ]
    );
    let rows = chain(&store);
    let last = rows.last().unwrap();
    assert_eq!(
        details(last),
        json!({"peer_uid": 1001, "role": "profile_administrator", "method": ACCEPT})
    );
    assert_eq!(last.entry.object_digest, misfit.request_digest);
    assert!(!idempotency_rows(&store, ACCEPT, KEY_2));
    assert!(!idempotency_rows(&store, ACCEPT, KEY_3));
    // A replay answers from the stored reply and appends nothing.
    let before = chain(&store).len();
    let replay = store
        .accept_profile(&request(
            ACCEPT,
            KEY_1,
            decision(ACC_1, 1, AcceptanceDecision::Accepted),
            None,
        ))
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(chain(&store).len(), before);
    evidence_verify(&chain(&store)).unwrap();
}

#[test]
fn a_request_whose_refusal_entry_could_not_be_chained_is_refused_before_anything_else() {
    let (_dir, store) = fresh();
    let base = request(
        ACCEPT,
        KEY_1,
        decision(ACC_1, 1, AcceptanceDecision::Accepted),
        None,
    );
    let mut empty_actor = base.clone();
    empty_actor.actor = String::new();
    let mut long_actor = base.clone();
    long_actor.actor = "a".repeat(257);
    let mut empty_key = base.clone();
    empty_key.key = String::new();
    let mut long_key = base.clone();
    long_key.key = "k".repeat(257);
    // The same checks come before the role check, so a refused role is not chained either.
    for bad in [empty_actor, long_actor, empty_key, long_key] {
        for role in [Some(Role::ProfileAdministrator), Some(Role::Issuer), None] {
            let mut bad = bad.clone();
            bad.peer.role = role;
            assert_eq!(
                reason(store.accept_profile(&bad)),
                ReasonCode::InputAmbiguous
            );
        }
    }
    assert!(chain(&store).is_empty());
    assert!(current(&store).is_none());
    assert!(!idempotency_rows(&store, ACCEPT, KEY_1));
}
