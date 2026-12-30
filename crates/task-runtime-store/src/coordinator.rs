//! The coordinator state: the feed cursor, the imported items, the credentials, the consumed
//! decisions, the pending cancellations, and the projection outbox.
//!
//! Each write runs in the caller's transaction. A credential is withdrawn by a state change, and an
//! imported item is never changed. A pending cancellation and an outbox row are deleted once the
//! runtime has applied them.

use crate::writer::Tx;
use crate::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::webauthn::check_self_acceptance;

/// The most projection events that may wait in the outbox at one time.
pub const OUTBOX_MAX_ROWS: u64 = 1_000;
/// The most bytes of projection events that may wait in the outbox at one time: 4 MiB.
pub const OUTBOX_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The signature algorithm of a stored credential key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// Ed25519, with a 32-byte key.
    Ed25519,
    /// ES256, with a P-256 SEC1 point.
    Es256,
}

impl KeyAlgorithm {
    /// Returns the stored name of the algorithm.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Es256 => "es256",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "ed25519" => Ok(Self::Ed25519),
            "es256" => Ok(Self::Es256),
            _ => Err(ambiguous()),
        }
    }
}

/// The state of a stored credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialState {
    /// The credential may sign statements.
    Accepted,
    /// The credential was withdrawn and may sign nothing.
    Withdrawn,
}

impl CredentialState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Withdrawn => "withdrawn",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "accepted" => Ok(Self::Accepted),
            "withdrawn" => Ok(Self::Withdrawn),
            _ => Err(ambiguous()),
        }
    }
}

/// One stored credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    /// The credential identifier, as the authenticator reports it.
    pub credential_id: String,
    /// The identity source that the person comes from.
    pub identity_source: String,
    /// The subject of the person that owns the credential.
    pub person_subject: String,
    /// The subject that accepted the credential. It is never the person subject.
    pub accepted_by_subject: String,
    /// The signature algorithm of the key.
    pub key_algorithm: KeyAlgorithm,
    /// The public key bytes.
    pub public_key: Vec<u8>,
    /// The relying party identifier of the ceremony.
    pub rp_id: String,
    /// The origin of the ceremony.
    pub origin: String,
    /// The sign counter that the credential last reported.
    pub sign_count: u32,
    /// The state of the credential.
    pub state: CredentialState,
    /// When the credential was accepted.
    pub accepted_at: Instant,
    /// When the credential was withdrawn, once it is.
    pub withdrawn_at: Option<Instant>,
}

/// Whether an imported item was applied or refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportedOutcome {
    /// The item changed the runtime state.
    Applied,
    /// The item was read and refused. The reason code says why.
    Rejected,
}

impl ImportedOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Rejected => "rejected",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "applied" => Ok(Self::Applied),
            "rejected" => Ok(Self::Rejected),
            _ => Err(ambiguous()),
        }
    }
}

/// One stored imported item, as its columns read.
type ImportedItemRow = (
    i64,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
);

/// The reason that a pending cancellation was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelCause {
    /// The coordinator asked for the cancellation of the unit.
    CancelRequest,
    /// The coordinator refused its tenant, so the work of the coordinator stops.
    CoordinatorRefused,
    /// A credential that backed the work was withdrawn.
    CredentialWithdrawn,
    /// A preflight check refused the authority for the task.
    PreflightRefused,
}

impl CancelCause {
    /// Returns the stored name of the cause.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CancelRequest => "cancel_request",
            Self::CoordinatorRefused => "coordinator_refused",
            Self::CredentialWithdrawn => "credential_withdrawn",
            Self::PreflightRefused => "preflight_refused",
        }
    }
}

/// One cancellation that the runtime has not yet applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCancellation {
    /// The task to cancel.
    pub task_id: String,
    /// The coordinator that asked for the cancellation.
    pub coordinator_id: String,
    /// Why the cancellation is pending.
    pub cause: String,
    /// The actor that the evidence names for the cancellation.
    pub actor: String,
}

/// One feed item that the runtime has read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedItem {
    /// The coordinator that published the item.
    pub coordinator_id: String,
    /// The item identifier.
    pub item_id: String,
    /// The feed position of the item.
    pub feed_seq: u64,
    /// The item kind, as the feed names it.
    pub item_type: String,
    /// The unit of work that the item concerns.
    pub unit_id: String,
    /// The SHA-256 digest of the canonical payload, in the `sha-256:` form.
    pub payload_digest: String,
    /// The credential that backed the item, when one did.
    pub credential_id: Option<String>,
    /// Whether the item was applied or refused.
    pub outcome: ImportedOutcome,
    /// The reason that a refusal gives.
    pub reason_code: Option<String>,
    /// When the runtime read the item.
    pub imported_at: Instant,
}

/// The result of recording one imported item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportResult {
    /// The item is new and was recorded.
    Recorded,
    /// The same item with the same payload was recorded before. Nothing changed.
    AlreadyRecorded,
}

/// One projection event that waits for the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxRow {
    /// The position in the outbox. It rises for each event.
    pub outbox_seq: u64,
    /// A freeze must be delivered independently of display events.
    pub freeze: bool,
    /// The event identifier.
    pub event_id: String,
    /// The unit of work of the event.
    pub unit_id: String,
    /// The canonical JSON bytes of the event.
    pub event_json: Vec<u8>,
}

/// Returns the feed position, kind, unit, and digest of a row. A replayed item must match all four.
fn same_identity(stored: &ImportedItem, item: &ImportedItem) -> bool {
    stored.feed_seq == item.feed_seq
        && stored.item_type == item.item_type
        && stored.unit_id == item.unit_id
        && stored.payload_digest == item.payload_digest
}

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

fn to_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| ambiguous())
}

fn from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| ambiguous())
}

impl Tx<'_> {
    /// Record an acknowledged approval submission for this coordinator.
    pub fn record_approval_submission(
        &mut self,
        coordinator: &str,
        approval: &str,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO coordinator_approval_submissions VALUES (?,?) ON CONFLICT DO NOTHING",
            params![coordinator, approval],
        )?;
        Ok(())
    }
    /// Only acknowledged requests can be queried by approval ID.
    pub fn approval_submitted(
        &self,
        coordinator: &str,
        approval: &str,
        unit: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM coordinator_approval_submissions
             JOIN approval_requests USING (approval_id)
             WHERE coordinator_id=? AND approval_id=? AND task_id=?)",
            params![coordinator, approval, unit],
            |r| r.get(0),
        )?)
    }

    /// Returns the feed position that the runtime has read from one coordinator. It is zero before
    /// the first read.
    pub fn coordinator_cursor(&self, coordinator_id: &str) -> Result<u64, StoreError> {
        cursor(self.connection, coordinator_id)
    }

    /// Stores a new feed position for one coordinator. A position at or below the stored
    /// one is refused with `STALE_STATE_VERSION`.
    pub fn advance_coordinator_cursor(
        &mut self,
        coordinator_id: &str,
        item: &task_runtime_core::coordinator::CoordinatorFeedItem,
        now: Instant,
    ) -> Result<(), StoreError> {
        let current = cursor(self.connection, coordinator_id)?;
        let feed_seq = item.feed_seq;
        if feed_seq <= current {
            return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
        }
        self.writable()?.execute(
            "INSERT INTO coordinator_cursors (coordinator_id, feed_seq, updated_at,last_feed_head_digest) \
             VALUES (?1, ?2, ?3,?4) \
             ON CONFLICT (coordinator_id) DO UPDATE SET feed_seq = excluded.feed_seq, \
             updated_at = excluded.updated_at,last_feed_head_digest=excluded.last_feed_head_digest",
            params![coordinator_id, to_i64(feed_seq)?, now.to_string(),task_runtime_core::coordinator::feed_item_digest(item)],
        )?;
        Ok(())
    }

    /// Returns the stored item with this coordinator and identifier, when one exists.
    pub fn find_imported_item(
        &self,
        coordinator_id: &str,
        item_id: &str,
    ) -> Result<Option<ImportedItem>, StoreError> {
        let row: Option<ImportedItemRow> = self
            .connection
            .query_row(
                "SELECT feed_seq, item_type, unit_id, payload_digest, credential_id, outcome, \
                 reason_code, imported_at FROM coordinator_imported_items \
                 WHERE coordinator_id = ?1 AND item_id = ?2",
                params![coordinator_id, item_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((seq, kind, unit, digest, credential, outcome, reason, imported)) = row else {
            return Ok(None);
        };
        Ok(Some(ImportedItem {
            coordinator_id: coordinator_id.to_owned(),
            item_id: item_id.to_owned(),
            feed_seq: from_i64(seq)?,
            item_type: kind,
            unit_id: unit,
            payload_digest: digest,
            credential_id: credential,
            outcome: ImportedOutcome::parse(&outcome)?,
            reason_code: reason,
            imported_at: Instant::parse(&imported).map_err(|_| ambiguous())?,
        }))
    }

    /// Records one imported item.
    ///
    /// A new identifier is inserted. An item with the same coordinator, identifier, feed position,
    /// kind, unit, and payload digest returns `AlreadyRecorded`. Any other stored item under the
    /// same identifier is `IDEMPOTENCY_CONFLICT`, and nothing is written.
    ///
    /// A new item must sit above the stored feed position of its coordinator, and no other item of
    /// that coordinator may hold its feed position. Either breach is `IDEMPOTENCY_CONFLICT`.
    pub fn record_imported_item(
        &mut self,
        item: &ImportedItem,
    ) -> Result<ImportResult, StoreError> {
        if let Some(stored) = self.find_imported_item(&item.coordinator_id, &item.item_id)? {
            return if same_identity(&stored, item) {
                Ok(ImportResult::AlreadyRecorded)
            } else {
                Err(StoreError::Reason(ReasonCode::IdempotencyConflict))
            };
        }
        if item.feed_seq <= cursor(self.connection, &item.coordinator_id)? {
            return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
        }
        self.writable()?.execute(
            "INSERT INTO coordinator_imported_items (coordinator_id, item_id, feed_seq, item_type, \
             unit_id, payload_digest, credential_id, outcome, reason_code, imported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.coordinator_id,
                item.item_id,
                to_i64(item.feed_seq)?,
                item.item_type,
                item.unit_id,
                item.payload_digest,
                item.credential_id,
                item.outcome.as_str(),
                item.reason_code,
                item.imported_at.to_string(),
            ],
        )
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(failure, _)
                if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                    || failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                StoreError::Reason(ReasonCode::IdempotencyConflict)
            }
            other => StoreError::Sqlite(other),
        })?;
        Ok(ImportResult::Recorded)
    }

    /// Returns true when a signed statement of this kind has already settled this decision.
    pub fn decision_consumed(
        &self,
        coordinator_id: &str,
        statement_kind: &str,
        decision_id: &str,
    ) -> Result<bool, StoreError> {
        let found: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM coordinator_consumed_decisions \
                 WHERE coordinator_id = ?1 AND statement_kind = ?2 AND decision_id = ?3",
                params![coordinator_id, statement_kind, decision_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Marks a decision as settled by one item. Returns false, and writes nothing, when the
    /// decision was already settled.
    pub fn consume_decision(
        &mut self,
        coordinator_id: &str,
        statement_kind: &str,
        decision_id: &str,
        item_id: &str,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let changed = self.writable()?.execute(
            "INSERT INTO coordinator_consumed_decisions (coordinator_id, statement_kind, \
             decision_id, item_id, consumed_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (coordinator_id, statement_kind, decision_id) DO NOTHING",
            params![
                coordinator_id,
                statement_kind,
                decision_id,
                item_id,
                now.to_string()
            ],
        )?;
        Ok(changed == 1)
    }

    /// Stores a newly accepted credential.
    ///
    /// The accepting subject must differ from the person subject. A second row with the same
    /// identifier is `IDEMPOTENCY_CONFLICT`.
    pub fn insert_coordinator_credential(
        &mut self,
        credential: &CredentialRecord,
    ) -> Result<(), StoreError> {
        check_self_acceptance(&credential.person_subject, &credential.accepted_by_subject)?;
        if credential.state != CredentialState::Accepted || credential.withdrawn_at.is_some() {
            return Err(ambiguous());
        }
        let sign_count = i64::from(credential.sign_count);
        self.writable()?
            .execute(
                "INSERT INTO coordinator_credentials (credential_id, identity_source, \
                 person_subject, accepted_by_subject, key_algorithm, public_key, rp_id, origin, \
                 sign_count, state, accepted_at, withdrawn_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)",
                params![
                    credential.credential_id,
                    credential.identity_source,
                    credential.person_subject,
                    credential.accepted_by_subject,
                    credential.key_algorithm.as_str(),
                    credential.public_key,
                    credential.rp_id,
                    credential.origin,
                    sign_count,
                    credential.state.as_str(),
                    credential.accepted_at.to_string(),
                ],
            )
            .map_err(|error| match error {
                rusqlite::Error::SqliteFailure(failure, _)
                    if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
                {
                    StoreError::Reason(ReasonCode::IdempotencyConflict)
                }
                other => StoreError::Sqlite(other),
            })?;
        Ok(())
    }

    /// Withdraws an accepted credential and returns its stored record.
    ///
    /// The state changes at once. A withdrawn credential that is withdrawn again returns its
    /// stored record and changes nothing. An unknown credential is `INPUT_AMBIGUOUS`.
    pub fn withdraw_coordinator_credential(
        &mut self,
        credential_id: &str,
        now: Instant,
    ) -> Result<CredentialRecord, StoreError> {
        let current = credential(self.connection, credential_id)?.ok_or_else(ambiguous)?;
        if current.state == CredentialState::Withdrawn {
            return Ok(current);
        }
        self.writable()?.execute(
            "UPDATE coordinator_credentials SET state = 'withdrawn', withdrawn_at = ?2 \
             WHERE credential_id = ?1 AND state = 'accepted'",
            params![credential_id, now.to_string()],
        )?;
        credential(self.connection, credential_id)?.ok_or_else(ambiguous)
    }

    /// Returns true when the credential is accepted and its stored sign counter is still zero. A
    /// zero-counter statement settles only while this holds, inside the same transaction.
    pub fn credential_counter_is_zero(&self, credential_id: &str) -> Result<bool, StoreError> {
        let found: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM coordinator_credentials \
                 WHERE credential_id = ?1 AND state = 'accepted' AND sign_count = 0",
                [credential_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Stores the sign counter of an accepted credential. The counter must rise. A counter that
    /// does not rise, or a withdrawn credential, is `STALE_STATE_VERSION`.
    pub fn record_coordinator_sign_count(
        &mut self,
        credential_id: &str,
        sign_count: u32,
    ) -> Result<(), StoreError> {
        let changed = self.writable()?.execute(
            "UPDATE coordinator_credentials SET sign_count = ?2 \
             WHERE credential_id = ?1 AND state = 'accepted' AND sign_count < ?2",
            params![credential_id, i64::from(sign_count)],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Reason(ReasonCode::StaleStateVersion))
        }
    }

    /// Queues one projection event for one coordinator. The same identifier with the same bytes
    /// is accepted once. The same identifier with other bytes is `IDEMPOTENCY_CONFLICT`.
    ///
    /// The outbox of each coordinator holds at most [`OUTBOX_MAX_ROWS`] rows and
    /// [`OUTBOX_MAX_BYTES`] bytes. An event that would pass either limit is
    /// `COORDINATOR_UNAVAILABLE`, and nothing is written.
    pub fn enqueue_projection_event(
        &mut self,
        coordinator_id: &str,
        event_id: &str,
        unit_id: &str,
        event_json: &[u8],
        now: Instant,
    ) -> Result<(), StoreError> {
        let existing: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT event_json FROM coordinator_projection_outbox \
                 WHERE coordinator_id = ?1 AND event_id = ?2",
                params![coordinator_id, event_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(bytes) = existing {
            return if bytes == event_json {
                Ok(())
            } else {
                Err(StoreError::Reason(ReasonCode::IdempotencyConflict))
            };
        }
        let (rows, bytes): (i64, i64) = self.connection.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(event_json)), 0) \
             FROM coordinator_projection_outbox WHERE coordinator_id = ?1 AND freeze=0",
            [coordinator_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let added = u64::try_from(event_json.len()).map_err(|_| ambiguous())?;
        let rows = from_i64(rows)?;
        let bytes = from_i64(bytes)?;
        let freeze =
            serde_json::from_slice::<task_runtime_core::coordinator::ProjectionEvent>(event_json)
                .is_ok_and(|e| {
                    e.reconciliation_state.as_deref() == Some("ReconcileNeeded")
                        || e.event_type == "action_uncertain"
                });
        if if freeze {
            added > 16384 || self.freeze_slots(coordinator_id)? >= 256
        } else {
            rows + 1 > OUTBOX_MAX_ROWS || bytes.saturating_add(added) > OUTBOX_MAX_BYTES
        } {
            return Err(StoreError::Reason(ReasonCode::CoordinatorUnavailable));
        }
        self.writable()?.execute(
            "INSERT INTO coordinator_projection_outbox (coordinator_id, event_id, unit_id, \
             event_json, enqueued_at,freeze) VALUES (?1, ?2, ?3, ?4, ?5,?6)",
            params![
                coordinator_id,
                event_id,
                unit_id,
                event_json,
                now.to_string(),
                freeze
            ],
        )?;
        Ok(())
    }

    /// Returns up to `limit` events that wait for one coordinator, oldest first.
    pub fn queued_projection_events(
        &self,
        coordinator_id: &str,
        limit: u32,
    ) -> Result<Vec<OutboxRow>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT outbox_seq, event_id, unit_id, event_json,freeze FROM coordinator_projection_outbox \
             WHERE coordinator_id = ?1 ORDER BY freeze DESC,outbox_seq LIMIT ?2",
        )?;
        let rows = statement.query_map(params![coordinator_id, i64::from(limit)], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, bool>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, event_id, unit_id, event_json, freeze) = row?;
            out.push(OutboxRow {
                freeze,
                outbox_seq: from_i64(seq)?,
                event_id,
                unit_id,
                event_json,
            });
        }
        Ok(out)
    }

    /// Deletes events that one coordinator has accepted. Every listed row must belong to that
    /// coordinator and exist, or the call is `STALE_STATE_VERSION` and nothing is deleted.
    pub fn remove_sent_projection_events(
        &mut self,
        coordinator_id: &str,
        outbox_seqs: &[u64],
    ) -> Result<(), StoreError> {
        let connection = self.writable()?;
        for seq in outbox_seqs {
            let changed = connection.execute(
                "DELETE FROM coordinator_projection_outbox \
                 WHERE coordinator_id = ?1 AND outbox_seq = ?2",
                params![coordinator_id, to_i64(*seq)?],
            )?;
            if changed != 1 {
                return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
            }
        }
        Ok(())
    }

    /// Records one cancellation that the runtime must still apply. A task that already has a
    /// pending cancellation keeps its first record.
    pub fn enqueue_pending_cancellation(
        &mut self,
        coordinator_id: &str,
        task_id: &Id,
        cause: CancelCause,
        actor: &str,
        now: Instant,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO coordinator_pending_cancellations (task_id, coordinator_id, cause, actor, \
             created_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (task_id) DO NOTHING",
            params![
                task_id.as_str(),
                coordinator_id,
                cause.as_str(),
                actor,
                now.to_string()
            ],
        )?;
        Ok(())
    }

    /// Returns every pending cancellation, in task identifier order.
    pub fn pending_cancellations(&self) -> Result<Vec<PendingCancellation>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT task_id, coordinator_id, cause, actor FROM coordinator_pending_cancellations \
             ORDER BY task_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(PendingCancellation {
                task_id: row.get(0)?,
                coordinator_id: row.get(1)?,
                cause: row.get(2)?,
                actor: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Removes a pending cancellation after the runtime has applied it.
    pub fn complete_pending_cancellation(&mut self, task_id: &str) -> Result<(), StoreError> {
        self.writable()?.execute(
            "DELETE FROM coordinator_pending_cancellations WHERE task_id = ?1",
            [task_id],
        )?;
        Ok(())
    }

    /// Returns the `(coordinator_id, unit_id)` pairs whose authority an applied item of the
    /// credential backs. A withdrawn credential cancels the non-terminal work of these units, and
    /// each pair keeps the coordinator that published the item.
    pub fn units_backed_by_credential(
        &self,
        credential_id: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT coordinator_id, unit_id FROM coordinator_imported_items \
             WHERE credential_id = ?1 AND outcome = 'applied' ORDER BY coordinator_id, unit_id",
        )?;
        let rows = statement.query_map([credential_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Returns the stored credential with this identifier, when one exists.
    pub fn get_coordinator_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        credential(self.connection, credential_id)
    }

    /// Returns every stored credential, in identifier order.
    pub fn list_coordinator_credentials(&self) -> Result<Vec<CredentialRecord>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT credential_id FROM coordinator_credentials ORDER BY credential_id")?;
        let ids = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(record) = credential(self.connection, &id?)? {
                out.push(record);
            }
        }
        Ok(out)
    }
}

fn cursor(connection: &Connection, coordinator_id: &str) -> Result<u64, StoreError> {
    let value: Option<i64> = connection
        .query_row(
            "SELECT feed_seq FROM coordinator_cursors WHERE coordinator_id = ?1",
            [coordinator_id],
            |row| row.get(0),
        )
        .optional()?;
    value.map_or(Ok(0), from_i64)
}

fn credential(
    connection: &Connection,
    credential_id: &str,
) -> Result<Option<CredentialRecord>, StoreError> {
    type Row = (
        String,
        String,
        String,
        String,
        String,
        Vec<u8>,
        String,
        String,
        i64,
        String,
        String,
        Option<String>,
    );
    let row: Option<Row> = connection
        .query_row(
            "SELECT credential_id, identity_source, person_subject, accepted_by_subject, \
             key_algorithm, public_key, rp_id, origin, sign_count, state, accepted_at, \
             withdrawn_at FROM coordinator_credentials WHERE credential_id = ?1",
            [credential_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                ))
            },
        )
        .optional()?;
    let Some((
        id,
        source,
        person,
        accepted_by,
        algorithm,
        key,
        rp_id,
        origin,
        count,
        state,
        accepted,
        withdrawn,
    )) = row
    else {
        return Ok(None);
    };
    let accepted_at = Instant::parse(&accepted).map_err(|_| ambiguous())?;
    let withdrawn_at = withdrawn
        .as_deref()
        .map(Instant::parse)
        .transpose()
        .map_err(|_| ambiguous())?;
    let sign_count = u32::try_from(count).map_err(|_| ambiguous())?;
    if id != credential_id || accepted_at.to_string() != accepted {
        return Err(ambiguous());
    }
    Ok(Some(CredentialRecord {
        credential_id: id,
        identity_source: source,
        person_subject: person,
        accepted_by_subject: accepted_by,
        key_algorithm: KeyAlgorithm::parse(&algorithm)?,
        public_key: key,
        rp_id,
        origin,
        sign_count,
        state: CredentialState::parse(&state)?,
        accepted_at,
        withdrawn_at,
    }))
}

impl Tx<'_> {
    /// Remember a verified affirmative decision for a later local import.
    pub fn approve_root_import(
        &mut self,
        coordinator: &str,
        request: &str,
        task: &Id,
        until: Option<i64>,
    ) -> Result<(), StoreError> {
        let changed = self.writable()?.execute(
            "INSERT INTO \
                 coordinator_grant_origins(coordinator_id,grant_request_id,task_id,valid_until) \
                 VALUES(?,?,?,?) ON CONFLICT(coordinator_id,grant_request_id) DO UPDATE SET quarantined=0
                 WHERE quarantined=1 AND task_id=excluded.task_id AND valid_until IS excluded.valid_until",
            params![coordinator, request, task.as_str(), until],
        )?;
        if changed != 1 {
            return Err(ReasonCode::IdempotencyConflict.into());
        }
        Ok(())
    }
    /// Bind a fresh root once, in its issuance transaction.
    pub fn bind_root_import(
        &mut self,
        coordinator: &str,
        request: &str,
        g: &task_runtime_core::records::grant::AuthorityGrant,
    ) -> Result<(), StoreError> {
        if g.lineage.is_some()
            || !g.bounded_tree()
            || self.writable()?.execute(
                "UPDATE coordinator_grant_origins SET root_grant_id=? WHERE coordinator_id=? \
                 AND grant_request_id=? AND task_id=? AND quarantined=0 AND root_grant_id IS NULL AND \
                 (valid_until IS NULL OR valid_until>=?)",
                params![
                    g.grant_id.as_str(),
                    coordinator,
                    request,
                    g.task_id.as_str(),
                    g.expires_at.unix_seconds()
                        + i64::from(!g.expires_at.unix_ms().is_multiple_of(1000))
                ],
            )? != 1
        {
            return Err(ReasonCode::CoordinatorDenied.into());
        }
        Ok(())
    }
    /// Check import provenance and settle a command under the feed transaction.
    pub fn apply_subtree_command(
        &mut self,
        coordinator: &str,
        task: &Id,
        command: &task_runtime_core::coordinator::SubtreeRevocation,
        item: &str,
        digest: &str,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let db = self.writable()?;
        if let Some((unit, hash)) = db
            .query_row(
                "SELECT task_id,payload_digest FROM subtree_command_results WHERE \
                 coordinator_id=? AND command_id=?",
                [coordinator, &command.command_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
        {
            return Ok(unit == task.as_str() && hash == digest);
        }
        let Some(g) = self.current_grant(&command.target_grant_id)? else {
            return Ok(false);
        };
        if command.command_id.is_empty()
            || command.command_id.len() > 256
            || g.task_id != *task
            || !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM coordinator_grant_origins WHERE coordinator_id=? \
                 AND grant_request_id=? AND task_id=? AND root_grant_id=?)",
                [
                    coordinator,
                    &command.root_grant_request_id,
                    task.as_str(),
                    g.root_id().as_str(),
                ],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(false);
        }
        if !self.consume_decision(
            coordinator,
            "grant_subtree_revocation",
            &command.command_id,
            item,
            now,
        )? {
            return Ok(false);
        }
        let seq = self.revoke_lineage(&g.grant_id, coordinator, now)?;
        db.execute(
            "INSERT INTO subtree_command_results VALUES(?,?,?,?,?)",
            params![coordinator, command.command_id, task.as_str(), digest, seq],
        )?;
        if g.lineage.is_none() && self.get_task(task)?.is_some_and(|t| !t.state.is_terminal()) {
            self.enqueue_pending_cancellation(
                coordinator,
                task,
                CancelCause::CancelRequest,
                coordinator,
                now,
            )?;
        }
        Ok(true)
    }
}

impl Tx<'_> {
    /// Read the cursor and its digest in one snapshot.
    pub fn coordinator_head(&self, id: &str) -> Result<(u64, String), StoreError> {
        let row: Option<(i64, String)> = self
            .connection
            .query_row(
                "SELECT feed_seq, last_feed_head_digest FROM coordinator_cursors
             WHERE coordinator_id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((seq, digest)) => Ok((from_i64(seq)?, digest)),
            None => Ok((0, task_runtime_core::coordinator::EMPTY_FEED_HEAD.into())),
        }
    }
    /// Only a byte-identical, previously applied assertion may reuse a counter.
    pub fn resync_assertion(
        &self,
        id: &str,
        item: &str,
        digest: &str,
        credential: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM coordinator_resync_assertions
        WHERE coordinator_id=? AND item_id=? AND payload_digest=? AND credential_id=?)",
            [id, item, digest, credential],
            |r| r.get(0),
        )?)
    }
    /// Persist an unresolved revocation until a full history drain.
    pub fn block_failed_revocation(
        &mut self,
        id: &str,
        request: Option<&str>,
        target: Option<&Id>,
    ) -> Result<bool, StoreError> {
        let target_root = target.map(|g| self.current_grant(g)).transpose()?.flatten();
        let known: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM coordinator_grant_origins
             WHERE coordinator_id=? AND root_grant_id IS NOT NULL
             AND (grant_request_id=? OR root_grant_id=?))",
            params![
                id,
                request,
                target_root.as_ref().map(|g| g.root_id().as_str())
            ],
            |r| r.get(0),
        )?;
        if known {
            self.writable()?.execute(
                "INSERT OR IGNORE INTO coordinator_failed_revocations VALUES(?)",
                [id],
            )?;
        }
        Ok(known)
    }
    /// Invalidate prior authority under the runtime's closed reconnect fence.
    pub fn quarantine_coordinator_history(
        &mut self,
        id: &str,
        now: Instant,
    ) -> Result<(), StoreError> {
        let db = self.writable()?;
        db.execute(
            "UPDATE coordinator_grant_origins SET quarantined=1 WHERE coordinator_id=?",
            [id],
        )?;
        db.execute(
            "INSERT OR IGNORE INTO coordinator_quarantined_approvals
            SELECT coordinator_id,decision_id FROM coordinator_consumed_decisions
            WHERE coordinator_id=? AND statement_kind='ApprovalStatementV1'",
            [id],
        )?;
        db.execute("INSERT OR IGNORE INTO coordinator_resync_assertions
            SELECT coordinator_id,item_id,payload_digest,credential_id FROM coordinator_imported_items
            WHERE coordinator_id=? AND outcome='applied' AND credential_id IS NOT NULL",[id])?;
        db.execute(
            "DELETE FROM coordinator_failed_revocations WHERE coordinator_id=?",
            [id],
        )?;
        db.execute(
            "DELETE FROM coordinator_imported_items WHERE coordinator_id=?",
            [id],
        )?;
        db.execute(
            "DELETE FROM coordinator_consumed_decisions WHERE coordinator_id=?",
            [id],
        )?;
        db.execute("UPDATE coordinator_cursors SET feed_seq=0,last_feed_head_digest=?,updated_at=? WHERE coordinator_id=?",
            params![task_runtime_core::coordinator::EMPTY_FEED_HEAD,now.to_string(),id])?;
        Ok(())
    }
    /// Release only the exact revalidated approval.
    pub fn revalidate_imported_approval(
        &mut self,
        id: &str,
        approval: &str,
    ) -> Result<(), StoreError> {
        self.writable()?.execute("DELETE FROM coordinator_quarantined_approvals WHERE coordinator_id=? AND approval_id=?",[id,approval])?;
        Ok(())
    }
    /// A grant's children share its root's provenance.
    pub fn require_current_import(
        &self,
        root: &Id,
        approval: Option<&Id>,
    ) -> Result<(), StoreError> {
        let quarantined = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM coordinator_grant_origins
                WHERE root_grant_id=? AND quarantined=1)
             OR EXISTS(SELECT 1 FROM coordinator_quarantined_approvals WHERE approval_id=?)",
            params![root.as_str(), approval.map(Id::as_str)],
            |r| r.get::<_, bool>(0),
        )?;
        if quarantined {
            return Err(ReasonCode::CoordinatorUnavailable.into());
        }
        Ok(())
    }
    /// Record a local transition outside all receipt chains.
    pub fn log_coordinator_fence_open(
        &mut self,
        id: &str,
        nonce: &str,
        now: Instant,
    ) -> Result<(), StoreError> {
        if self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM coordinator_failed_revocations WHERE coordinator_id=?)",
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(ReasonCode::CoordinatorUnavailable.into());
        }
        let (cursor, digest) = self.coordinator_head(id)?;
        self.writable()?.execute(
            "INSERT INTO coordinator_fence_open_events VALUES(?,?,?,?,?)",
            params![id, nonce, to_i64(cursor)?, digest, now.to_string()],
        )?;
        self.writable()?.execute(
            "DELETE FROM coordinator_fence_open_events WHERE rowid IN
        (SELECT rowid FROM coordinator_fence_open_events ORDER BY rowid DESC LIMIT -1 OFFSET 1000)",
            [],
        )?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_names_round_trip() {
        for algorithm in [KeyAlgorithm::Ed25519, KeyAlgorithm::Es256] {
            assert_eq!(KeyAlgorithm::parse(algorithm.as_str()).unwrap(), algorithm);
        }
        for state in [CredentialState::Accepted, CredentialState::Withdrawn] {
            assert_eq!(CredentialState::parse(state.as_str()).unwrap(), state);
        }
        assert!(KeyAlgorithm::parse("rsa").is_err());
        assert!(CredentialState::parse("deleted").is_err());
    }
}
