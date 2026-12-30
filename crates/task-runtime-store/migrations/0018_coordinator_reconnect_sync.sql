ALTER TABLE coordinator_cursors ADD COLUMN last_feed_head_digest TEXT NOT NULL
  DEFAULT 'sha-256:0000000000000000000000000000000000000000000000000000000000000000';
ALTER TABLE coordinator_grant_origins ADD COLUMN quarantined INTEGER NOT NULL
  DEFAULT 0 CHECK (quarantined IN (0,1));
CREATE TABLE coordinator_fence_open_events (
    coordinator_id TEXT NOT NULL,
    reconnect_nonce TEXT NOT NULL,
    feed_seq INTEGER NOT NULL,
    feed_head_digest TEXT NOT NULL,
    opened_at TEXT NOT NULL,
    PRIMARY KEY (coordinator_id, reconnect_nonce)
) STRICT;
CREATE TABLE coordinator_quarantined_approvals (
    coordinator_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    PRIMARY KEY (coordinator_id, approval_id)
) STRICT;
CREATE TABLE coordinator_resync_assertions (
    coordinator_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    PRIMARY KEY (coordinator_id, item_id, payload_digest, credential_id)
) STRICT;
CREATE TABLE coordinator_failed_revocations (
    coordinator_id TEXT PRIMARY KEY
) STRICT;
