CREATE TABLE mcp_ephemeral_args (
 attempt_id TEXT PRIMARY KEY, args_sha256 TEXT NOT NULL, ciphertext BLOB NOT NULL,
 evidence BLOB NOT NULL, UNIQUE(attempt_id,args_sha256)
) STRICT;
CREATE TABLE freeze_reservations (
 attempt_id TEXT NOT NULL, coordinator_id TEXT NOT NULL,
 PRIMARY KEY(attempt_id,coordinator_id)
) STRICT;
ALTER TABLE coordinator_projection_outbox ADD COLUMN freeze INTEGER NOT NULL DEFAULT 0;
UPDATE coordinator_projection_outbox SET freeze=1 WHERE CASE WHEN json_valid(CAST(event_json AS TEXT))
 THEN json_extract(CAST(event_json AS TEXT),'$.reconciliation_state') IS NOT NULL
 OR json_extract(CAST(event_json AS TEXT),'$.event_type') LIKE '%uncertain%' ELSE 0 END;
CREATE TABLE projection_dead_letters (
 seq INTEGER PRIMARY KEY, coordinator_id TEXT NOT NULL, event_id TEXT NOT NULL, event_json BLOB NOT NULL
) STRICT;
