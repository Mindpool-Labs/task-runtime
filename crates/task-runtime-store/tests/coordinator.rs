//! The coordinator state: the cursor, the imported items, the credentials, and the outbox.

mod common;

use common::open_at;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::{
    CancelCause, CredentialRecord, CredentialState, ImportResult, ImportedItem, ImportedOutcome,
    KeyAlgorithm, StoreError, OUTBOX_MAX_BYTES, OUTBOX_MAX_ROWS,
};

fn at(text: &str) -> Instant {
    Instant::parse(text).unwrap()
}

fn reason(error: StoreError) -> ReasonCode {
    match error {
        StoreError::Reason(code) => code,
        other => panic!("expected a reason code, got {other}"),
    }
}

fn credential(id: &str, person: &str, accepted_by: &str) -> CredentialRecord {
    CredentialRecord {
        credential_id: id.to_owned(),
        identity_source: "identity-source-1".to_owned(),
        person_subject: person.to_owned(),
        accepted_by_subject: accepted_by.to_owned(),
        key_algorithm: KeyAlgorithm::Ed25519,
        public_key: vec![1u8; 32],
        rp_id: "relying-party.example".to_owned(),
        origin: "https://relying-party.example".to_owned(),
        sign_count: 0,
        state: CredentialState::Accepted,
        accepted_at: at("2026-12-06T10:00:00.000+00:00"),
        withdrawn_at: None,
    }
}

fn item(item_id: &str, digest: &str, credential_id: Option<&str>) -> ImportedItem {
    ImportedItem {
        coordinator_id: "coordinator-1".to_owned(),
        item_id: item_id.to_owned(),
        feed_seq: 1,
        item_type: "approval_decision".to_owned(),
        unit_id: "unit-1".to_owned(),
        payload_digest: digest.to_owned(),
        credential_id: credential_id.map(str::to_owned),
        outcome: ImportedOutcome::Applied,
        reason_code: None,
        imported_at: at("2026-12-06T10:00:01.000+00:00"),
    }
}

#[test]
fn the_cursor_starts_at_zero_and_only_rises() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:00.000+00:00");
    assert_eq!(
        store
            .immediate(|tx| tx.coordinator_cursor("coordinator-1"))
            .unwrap(),
        0
    );
    store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-1", &feed(7), now))
        .unwrap();
    assert_eq!(
        store
            .read(|tx| tx.coordinator_cursor("coordinator-1"))
            .unwrap(),
        7
    );
    let refused = store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-1", &feed(6), now))
        .unwrap_err();
    assert_eq!(reason(refused), ReasonCode::StaleStateVersion);
    assert_eq!(
        store
            .read(|tx| tx.coordinator_cursor("coordinator-1"))
            .unwrap(),
        7
    );
}

#[test]
fn each_coordinator_has_its_own_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:00.000+00:00");
    store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-1", &feed(7), now))
        .unwrap();
    store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-2", &feed(3), now))
        .unwrap();
    assert_eq!(
        store
            .read(|tx| tx.coordinator_cursor("coordinator-1"))
            .unwrap(),
        7
    );
    assert_eq!(
        store
            .read(|tx| tx.coordinator_cursor("coordinator-2"))
            .unwrap(),
        3
    );
    let lower = store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-2", &feed(2), now))
        .unwrap_err();
    assert_eq!(reason(lower), ReasonCode::StaleStateVersion);
}

#[test]
fn a_feed_position_is_used_by_one_item_per_coordinator() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", None)))
        .unwrap();
    let mut second = item("item-2", "sha-256:bb", None);
    second.feed_seq = 1;
    let clash = store
        .immediate(|tx| tx.record_imported_item(&second))
        .unwrap_err();
    assert_eq!(reason(clash), ReasonCode::IdempotencyConflict);
    let now = at("2026-12-06T10:00:00.000+00:00");
    store
        .immediate(|tx| tx.advance_coordinator_cursor("coordinator-1", &feed(1), now))
        .unwrap();
    let behind = store
        .immediate(|tx| tx.record_imported_item(&second))
        .unwrap_err();
    assert_eq!(reason(behind), ReasonCode::IdempotencyConflict);
    second.feed_seq = 2;
    store
        .immediate(|tx| tx.record_imported_item(&second))
        .unwrap();
    let mut other = item("item-3", "sha-256:cc", None);
    other.coordinator_id = "coordinator-2".to_owned();
    store
        .immediate(|tx| tx.record_imported_item(&other))
        .unwrap();
}

#[test]
fn an_imported_item_is_recorded_once_and_a_changed_payload_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let first = store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", None)))
        .unwrap();
    assert_eq!(first, ImportResult::Recorded);
    let again = store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", None)))
        .unwrap();
    assert_eq!(again, ImportResult::AlreadyRecorded);
    let conflict = store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:bb", None)))
        .unwrap_err();
    assert_eq!(reason(conflict), ReasonCode::IdempotencyConflict);
}

#[test]
fn a_replayed_identifier_must_match_type_unit_and_feed_position_too() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", None)))
        .unwrap();
    let mut other_type = item("item-1", "sha-256:aa", None);
    other_type.item_type = "grant_decision".to_owned();
    let mut other_unit = item("item-1", "sha-256:aa", None);
    other_unit.unit_id = "unit-2".to_owned();
    let mut other_seq = item("item-1", "sha-256:aa", None);
    other_seq.feed_seq = 9;
    for changed in [other_type, other_unit, other_seq] {
        let conflict = store
            .immediate(|tx| tx.record_imported_item(&changed))
            .unwrap_err();
        assert_eq!(reason(conflict), ReasonCode::IdempotencyConflict);
    }
    let mut other_coordinator = item("item-1", "sha-256:bb", None);
    other_coordinator.coordinator_id = "coordinator-2".to_owned();
    let recorded = store
        .immediate(|tx| tx.record_imported_item(&other_coordinator))
        .unwrap();
    assert_eq!(recorded, ImportResult::Recorded);
    let found = store
        .read(|tx| tx.find_imported_item("coordinator-1", "item-1"))
        .unwrap()
        .expect("the item is stored");
    assert_eq!(found.payload_digest, "sha-256:aa");
}

#[test]
fn a_decision_is_consumed_once_for_its_statement_kind() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:05.000+00:00");
    let first = store
        .immediate(|tx| {
            tx.consume_decision(
                "coordinator-1",
                "ApprovalStatementV1",
                "appr-1",
                "item-1",
                now,
            )
        })
        .unwrap();
    assert!(first);
    let replay = store
        .immediate(|tx| {
            tx.consume_decision(
                "coordinator-1",
                "ApprovalStatementV1",
                "appr-1",
                "item-2",
                now,
            )
        })
        .unwrap();
    assert!(!replay);
    let other_kind = store
        .immediate(|tx| {
            tx.consume_decision(
                "coordinator-1",
                "GrantDecisionStatementV1",
                "appr-1",
                "item-3",
                now,
            )
        })
        .unwrap();
    assert!(other_kind);
    assert!(store
        .read(|tx| tx.decision_consumed("coordinator-1", "ApprovalStatementV1", "appr-1"))
        .unwrap());
}

#[test]
fn a_pending_cancellation_keeps_its_first_record_until_it_is_completed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:06.000+00:00");
    let task = Id::parse("task_00000000000000000000000000000007").unwrap();
    store
        .immediate(|tx| {
            tx.enqueue_pending_cancellation(
                "coordinator-1",
                &task,
                CancelCause::CoordinatorRefused,
                "coordinator",
                now,
            )
        })
        .unwrap();
    store
        .immediate(|tx| {
            tx.enqueue_pending_cancellation(
                "coordinator-1",
                &task,
                CancelCause::CancelRequest,
                "coordinator",
                now,
            )
        })
        .unwrap();
    let pending = store.read(|tx| tx.pending_cancellations()).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].cause, "coordinator_refused");
    assert_eq!(pending[0].actor, "coordinator");
    store
        .immediate(|tx| tx.complete_pending_cancellation(task.as_str()))
        .unwrap();
    assert!(store
        .read(|tx| tx.pending_cancellations())
        .unwrap()
        .is_empty());
}

#[test]
fn a_self_accepted_credential_is_refused_and_a_withdrawal_is_final() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:02.000+00:00");
    let refused = store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "person-1"))
        })
        .unwrap_err();
    assert_eq!(reason(refused), ReasonCode::CredentialUnaccepted);
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "admin-1"))
        })
        .unwrap();
    let withdrawn = store
        .immediate(|tx| tx.withdraw_coordinator_credential("cred-1", now))
        .unwrap();
    assert_eq!(withdrawn.state, CredentialState::Withdrawn);
    assert_eq!(withdrawn.withdrawn_at, Some(now));
    let again = store
        .immediate(|tx| {
            tx.withdraw_coordinator_credential("cred-1", at("2026-12-06T11:00:00.000+00:00"))
        })
        .unwrap();
    assert_eq!(again.withdrawn_at, Some(now));
    let stored = store.read(|tx| tx.list_coordinator_credentials()).unwrap();
    assert_eq!(stored.len(), 1);
}

#[test]
fn the_sign_count_must_rise_and_a_withdrawn_credential_takes_no_count() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "admin-1"))
        })
        .unwrap();
    store
        .immediate(|tx| tx.record_coordinator_sign_count("cred-1", 3))
        .unwrap();
    let same = store
        .immediate(|tx| tx.record_coordinator_sign_count("cred-1", 3))
        .unwrap_err();
    assert_eq!(reason(same), ReasonCode::StaleStateVersion);
    store
        .immediate(|tx| {
            tx.withdraw_coordinator_credential("cred-1", at("2026-12-06T10:00:03.000+00:00"))
        })
        .unwrap();
    let after = store
        .immediate(|tx| tx.record_coordinator_sign_count("cred-1", 4))
        .unwrap_err();
    assert_eq!(reason(after), ReasonCode::StaleStateVersion);
}

#[test]
fn units_backed_by_a_credential_come_from_its_applied_items() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "admin-1"))
        })
        .unwrap();
    store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", Some("cred-1"))))
        .unwrap();
    let mut rejected = item("item-2", "sha-256:bb", Some("cred-1"));
    rejected.unit_id = "unit-2".to_owned();
    rejected.feed_seq = 2;
    rejected.outcome = ImportedOutcome::Rejected;
    store
        .immediate(|tx| tx.record_imported_item(&rejected))
        .unwrap();
    let units = store
        .read(|tx| tx.units_backed_by_credential("cred-1"))
        .unwrap();
    assert_eq!(
        units,
        vec![("coordinator-1".to_owned(), "unit-1".to_owned())]
    );
}

#[test]
fn a_withdrawn_units_keep_the_coordinator_that_published_each_item() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "admin-1"))
        })
        .unwrap();
    store
        .immediate(|tx| tx.record_imported_item(&item("item-1", "sha-256:aa", Some("cred-1"))))
        .unwrap();
    let mut other = item("item-2", "sha-256:bb", Some("cred-1"));
    other.coordinator_id = "coordinator-2".to_owned();
    other.unit_id = "unit-1".to_owned();
    other.feed_seq = 1;
    store
        .immediate(|tx| tx.record_imported_item(&other))
        .unwrap();
    let pairs = store
        .read(|tx| tx.units_backed_by_credential("cred-1"))
        .unwrap();
    assert_eq!(
        pairs,
        vec![
            ("coordinator-1".to_owned(), "unit-1".to_owned()),
            ("coordinator-2".to_owned(), "unit-1".to_owned()),
        ]
    );
}

#[test]
fn a_zero_counter_holds_only_while_the_stored_counter_is_still_zero() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-1", "person-1", "admin-1"))
        })
        .unwrap();
    assert!(store
        .read(|tx| tx.credential_counter_is_zero("cred-1"))
        .unwrap());
    store
        .immediate(|tx| tx.record_coordinator_sign_count("cred-1", 2))
        .unwrap();
    assert!(!store
        .read(|tx| tx.credential_counter_is_zero("cred-1"))
        .unwrap());
    store
        .immediate(|tx| {
            tx.insert_coordinator_credential(&credential("cred-2", "person-1", "admin-1"))
        })
        .unwrap();
    store
        .immediate(|tx| {
            tx.withdraw_coordinator_credential("cred-2", at("2026-12-06T10:00:09.000+00:00"))
        })
        .unwrap();
    assert!(!store
        .read(|tx| tx.credential_counter_is_zero("cred-2"))
        .unwrap());
    assert!(!store
        .read(|tx| tx.credential_counter_is_zero("unknown"))
        .unwrap());
}

#[test]
fn the_outbox_dedupes_by_event_and_deletes_events_the_coordinator_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:04.000+00:00");
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "event-1", "unit-1", b"{\"a\":1}", now)
        })
        .unwrap();
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "event-1", "unit-1", b"{\"a\":1}", now)
        })
        .unwrap();
    let changed = store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "event-1", "unit-1", b"{\"a\":2}", now)
        })
        .unwrap_err();
    assert_eq!(reason(changed), ReasonCode::IdempotencyConflict);
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "event-2", "unit-1", b"{\"b\":1}", now)
        })
        .unwrap();
    let queued = store
        .read(|tx| tx.queued_projection_events("coordinator-1", 10))
        .unwrap();
    assert_eq!(queued.len(), 2);
    let seqs: Vec<u64> = queued.iter().map(|row| row.outbox_seq).collect();
    store
        .immediate(|tx| tx.remove_sent_projection_events("coordinator-1", &seqs[..1]))
        .unwrap();
    let left = store
        .read(|tx| tx.queued_projection_events("coordinator-1", 10))
        .unwrap();
    assert_eq!(left.len(), 1);
    let repeated = store
        .immediate(|tx| tx.remove_sent_projection_events("coordinator-1", &seqs[..1]))
        .unwrap_err();
    assert_eq!(reason(repeated), ReasonCode::StaleStateVersion);
}

#[test]
fn the_outbox_of_one_coordinator_is_invisible_to_another() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:04.000+00:00");
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "event-1", "unit-1", b"{\"a\":1}", now)
        })
        .unwrap();
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-2", "event-1", "unit-9", b"{\"z\":9}", now)
        })
        .unwrap();
    let first = store
        .read(|tx| tx.queued_projection_events("coordinator-1", 10))
        .unwrap();
    let second = store
        .read(|tx| tx.queued_projection_events("coordinator-2", 10))
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert_eq!(first[0].unit_id, "unit-1");
    assert_eq!(second[0].unit_id, "unit-9");
    let foreign = store
        .immediate(|tx| tx.remove_sent_projection_events("coordinator-1", &[second[0].outbox_seq]))
        .unwrap_err();
    assert_eq!(reason(foreign), ReasonCode::StaleStateVersion);
    assert_eq!(
        store
            .read(|tx| tx.queued_projection_events("coordinator-2", 10))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_outbox_refuses_an_event_past_its_row_or_byte_cap() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let now = at("2026-12-06T10:00:07.000+00:00");
    for index in 0..OUTBOX_MAX_ROWS {
        store
            .immediate(|tx| {
                tx.enqueue_projection_event(
                    "coordinator-1",
                    &format!("row-{index}"),
                    "unit-1",
                    b"{}",
                    now,
                )
            })
            .unwrap();
    }
    let full = store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-1", "row-over", "unit-1", b"{}", now)
        })
        .unwrap_err();
    assert_eq!(reason(full), ReasonCode::CoordinatorUnavailable);
    let existing = store.immediate(|tx| {
        tx.enqueue_projection_event("coordinator-1", "row-0", "unit-1", b"{}", now)
    });
    assert!(existing.is_ok(), "a queued event is still accepted once");
    store
        .immediate(|tx| {
            tx.enqueue_projection_event("coordinator-2", "row-over", "unit-1", b"{}", now)
        })
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("state.db"));
    let big = vec![b'x'; usize::try_from(OUTBOX_MAX_BYTES).unwrap() - 1];
    store
        .immediate(|tx| tx.enqueue_projection_event("coordinator-1", "big-1", "unit-1", &big, now))
        .unwrap();
    let too_big = store
        .immediate(|tx| tx.enqueue_projection_event("coordinator-1", "big-2", "unit-1", b"{}", now))
        .unwrap_err();
    assert_eq!(reason(too_big), ReasonCode::CoordinatorUnavailable);
}

fn feed(feed_seq: u64) -> task_runtime_core::coordinator::CoordinatorFeedItem {
    use task_runtime_core::coordinator::*;
    CoordinatorFeedItem {
        feed_seq,
        item_id: format!("id-{feed_seq}"),
        unit_id: "unit".into(),
        payload: serde_json::json!({}),
        item_type: FeedItemType::PolicyRevision,
        created_at: 1,
    }
}

#[test]
fn fence_history_keeps_latest_thousand_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let store = open_at(&path);
    let now = at("2026-12-06T10:00:00.000+00:00");
    store
        .immediate(|tx| {
            for n in 0..1002 {
                tx.log_coordinator_fence_open("node", &format!("{n:032x}"), now)?;
            }
            Ok(())
        })
        .unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    let rows:(i64,String,String)=db.query_row(
        "SELECT count(*),min(reconnect_nonce),max(reconnect_nonce) FROM coordinator_fence_open_events",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).unwrap();
    assert_eq!(
        rows,
        (1000, format!("{:032x}", 2), format!("{:032x}", 1001))
    );
}
