//! Caller-scoped idempotency: a stored response replays for the same request, a different request
//! under the same key conflicts, and a record commits or rolls back with the mutation it guards.

mod common;

use common::*;
use rusqlite::Connection;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::{
    idempotency_check, IdempotencyDecision, IdempotencyScope, Store, StoreError,
};

fn scope() -> IdempotencyScope {
    IdempotencyScope {
        org_id: id("org_00000000000000000000000000000001"),
        method: "submit_task".to_owned(),
        principal: "user-1".to_owned(),
    }
}

fn digest(text: &str) -> Digest {
    Digest::sha256(text.as_bytes())
}

fn record(store: &Store, scope: &IdempotencyScope, key: &str, request: &str, response: &[u8]) {
    store
        .immediate(|tx| tx.idempotency_record(scope, key, &digest(request), response))
        .unwrap();
}

fn lookup(
    store: &Store,
    scope: &IdempotencyScope,
    key: &str,
) -> Option<task_runtime_store::IdempotencyRow> {
    store.read(|tx| tx.idempotency_lookup(scope, key)).unwrap()
}

#[test]
fn same_scope_key_and_digest_replays_the_stored_response() {
    let (_dir, store) = fresh();
    record(&store, &scope(), "key-1", "request", br#"{"task":"a"}"#);
    let row = lookup(&store, &scope(), "key-1").unwrap();
    assert_eq!(
        idempotency_check(Some(&row), &digest("request")),
        IdempotencyDecision::Replay(br#"{"task":"a"}"#.to_vec())
    );
}

#[test]
fn same_key_with_another_digest_is_a_conflict() {
    let (_dir, store) = fresh();
    record(&store, &scope(), "key-1", "request", b"{}");
    let row = lookup(&store, &scope(), "key-1").unwrap();
    assert_eq!(
        idempotency_check(Some(&row), &digest("another request")),
        IdempotencyDecision::Conflict
    );
}

#[test]
fn another_principal_with_the_same_key_is_new() {
    let (_dir, store) = fresh();
    record(&store, &scope(), "key-1", "request", b"{}");
    let mut other_principal = scope();
    other_principal.principal = "user-2".to_owned();
    let mut other_method = scope();
    other_method.method = "cancel_task".to_owned();
    let mut other_org = scope();
    other_org.org_id = id("org_00000000000000000000000000000002");
    for other in [other_principal, other_method, other_org] {
        let row = lookup(&store, &other, "key-1");
        assert!(row.is_none());
        assert_eq!(
            idempotency_check(row.as_ref(), &digest("request")),
            IdempotencyDecision::New
        );
        record(&store, &other, "key-1", "request", b"[]");
    }
    assert_eq!(
        lookup(&store, &scope(), "key-1").unwrap().response_json,
        b"{}"
    );
}

#[test]
fn recording_a_key_twice_is_a_conflict() {
    let (_dir, store) = fresh();
    record(&store, &scope(), "key-1", "request", b"{}");
    for request in ["request", "another request"] {
        let result =
            store.immediate(|tx| tx.idempotency_record(&scope(), "key-1", &digest(request), b"[]"));
        assert_eq!(reason(result), ReasonCode::IdempotencyConflict);
    }
    let row = lookup(&store, &scope(), "key-1").unwrap();
    assert_eq!(row.response_json, b"{}");
    assert_eq!(row.request_digest, digest("request"));
}

#[test]
fn a_record_in_a_failed_transaction_is_not_kept() {
    let (_dir, store) = fresh();
    let world = World::new();
    let result: Result<(), StoreError> = store.immediate(|tx| {
        World::new().seed(tx)?;
        tx.idempotency_record(&scope(), "key-1", &digest("request"), b"{}")?;
        Err(StoreError::Reason(ReasonCode::PolicyChanged))
    });
    assert_eq!(reason(result), ReasonCode::PolicyChanged);
    assert!(lookup(&store, &scope(), "key-1").is_none());
    assert!(store
        .read(|tx| tx.get_task(&world.task.task_id))
        .unwrap()
        .is_none());

    // A duplicate record fails the whole transaction, and the mutation with it.
    record(&store, &scope(), "key-1", "request", b"{}");
    let result = store.immediate(|tx| {
        World::new().seed(tx)?;
        tx.idempotency_record(&scope(), "key-1", &digest("request"), b"{}")
    });
    assert_eq!(reason(result), ReasonCode::IdempotencyConflict);
    assert!(store
        .read(|tx| tx.get_task(&world.task.task_id))
        .unwrap()
        .is_none());
}

#[test]
fn scope_members_and_key_are_bounded() {
    let (_dir, store) = fresh();
    let long = "k".repeat(257);
    let edge = "k".repeat(256);
    let with = |method: &str, principal: &str| IdempotencyScope {
        org_id: id("org_00000000000000000000000000000001"),
        method: method.to_owned(),
        principal: principal.to_owned(),
    };
    for (scope, key) in [
        (with("", "p"), "key"),
        (with(&long, "p"), "key"),
        (with("m", ""), "key"),
        (with("m", &long), "key"),
        (with("m", "p"), ""),
        (with("m", "p"), long.as_str()),
    ] {
        assert_eq!(
            reason(store.immediate(|tx| tx.idempotency_record(&scope, key, &digest("r"), b"{}"))),
            ReasonCode::InputAmbiguous
        );
        assert_eq!(
            reason(store.read(|tx| tx.idempotency_lookup(&scope, key))),
            ReasonCode::InputAmbiguous
        );
    }
    let scope = with(&edge, &edge);
    record(&store, &scope, &edge, "r", b"{}");
    assert!(lookup(&store, &scope, &edge).is_some());
}

#[test]
fn the_response_must_be_json_and_replays_byte_for_byte() {
    let (_dir, store) = fresh();
    for bad in [&b"not json"[..], b"", b"{\"a\":1,\"a\":2}", b"{\"a\":1} x"] {
        assert_eq!(
            reason(
                store.immediate(|tx| {
                    tx.idempotency_record(&scope(), "key-1", &digest("r"), bad)
                })
            ),
            ReasonCode::InputAmbiguous,
            "{bad:?}"
        );
    }
    assert!(lookup(&store, &scope(), "key-1").is_none());
    let spaced = b"{ \"a\" :   1.5 }\n";
    record(&store, &scope(), "key-1", "r", spaced);
    assert_eq!(
        lookup(&store, &scope(), "key-1").unwrap().response_json,
        spaced
    );
}

#[test]
fn idempotency_rows_refuse_update_and_delete() {
    let (dir, store) = fresh();
    record(&store, &scope(), "key-1", "request", b"{}");
    let connection = Connection::open(dir.path().join("store.db")).unwrap();
    for sql in [
        "UPDATE idempotency SET response_json = x'7b7d'",
        "DELETE FROM idempotency",
    ] {
        let error = connection.execute(sql, []).unwrap_err().to_string();
        assert!(
            error.contains("idempotency rows are kept"),
            "{sql}: {error}"
        );
    }
    assert!(lookup(&store, &scope(), "key-1").is_some());
}
