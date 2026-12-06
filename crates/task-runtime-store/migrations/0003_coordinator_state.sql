-- The position of each coordinator feed that the runtime has read. There is one row per
-- coordinator, and the position only rises.
CREATE TABLE coordinator_cursors (
    coordinator_id TEXT PRIMARY KEY,
    feed_seq INTEGER NOT NULL CHECK (feed_seq >= 0),
    updated_at TEXT NOT NULL
);

-- The credentials that sign statements for one identity source. A credential is accepted by a
-- subject other than the person it belongs to, and it is withdrawn, never deleted.
CREATE TABLE coordinator_credentials (
    credential_id TEXT PRIMARY KEY,
    identity_source TEXT NOT NULL,
    person_subject TEXT NOT NULL,
    accepted_by_subject TEXT NOT NULL,
    key_algorithm TEXT NOT NULL CHECK (key_algorithm IN ('ed25519', 'es256')),
    public_key BLOB NOT NULL,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    state TEXT NOT NULL CHECK (state IN ('accepted', 'withdrawn')),
    accepted_at TEXT NOT NULL,
    withdrawn_at TEXT,
    CHECK ((state = 'withdrawn') = (withdrawn_at IS NOT NULL)),
    CHECK (accepted_by_subject <> person_subject)
);

-- The feed items that the runtime has read, keyed by the coordinator and the item identifier. A
-- row keeps the feed position, the kind, the unit, and the digest of the canonical payload, so a
-- replayed item is recognized, and a changed item under the same identifier is a conflict. The
-- feed position is unique per coordinator, so two items cannot share one position. The credential
-- column names the credential that backed the item, when one did.
CREATE TABLE coordinator_imported_items (
    coordinator_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    feed_seq INTEGER NOT NULL CHECK (feed_seq >= 0),
    item_type TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    credential_id TEXT REFERENCES coordinator_credentials (credential_id),
    outcome TEXT NOT NULL CHECK (outcome IN ('applied', 'rejected')),
    reason_code TEXT,
    imported_at TEXT NOT NULL,
    PRIMARY KEY (coordinator_id, item_id),
    UNIQUE (coordinator_id, feed_seq)
);

CREATE INDEX coordinator_items_by_credential ON coordinator_imported_items (credential_id, unit_id);

-- The decisions that a signed statement has consumed. One signed statement settles one decision
-- once, so the same statement cannot be replayed under a fresh feed item.
CREATE TABLE coordinator_consumed_decisions (
    coordinator_id TEXT NOT NULL,
    statement_kind TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL,
    PRIMARY KEY (coordinator_id, statement_kind, decision_id)
);

-- The cancellations that the coordinator asked for and the runtime has not yet applied. A row is
-- written in the same transaction as the fact that requires it, and it leaves the table only
-- after the cancellation is applied, so a crash between the two steps is repaired by the next
-- drain.
CREATE TABLE coordinator_pending_cancellations (
    task_id TEXT PRIMARY KEY,
    coordinator_id TEXT NOT NULL,
    cause TEXT NOT NULL CHECK (cause IN (
        'cancel_request', 'coordinator_refused', 'credential_withdrawn', 'preflight_refused'
    )),
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- The projection events that wait for each coordinator. An event leaves the outbox once that
-- coordinator accepts its batch, and the row is then deleted. Every query names the coordinator.
CREATE TABLE coordinator_projection_outbox (
    outbox_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    coordinator_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    event_json BLOB NOT NULL,
    enqueued_at TEXT NOT NULL,
    UNIQUE (coordinator_id, event_id)
);

CREATE INDEX coordinator_outbox_by_coordinator ON coordinator_projection_outbox (coordinator_id, outbox_seq);
