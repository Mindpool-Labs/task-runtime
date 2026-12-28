ALTER TABLE tasks ADD COLUMN created_database_epoch TEXT;
UPDATE tasks SET created_database_epoch = (SELECT value FROM meta WHERE key = 'database_epoch')
WHERE created_database_epoch IS NULL
  AND (NOT EXISTS (SELECT 1 FROM restore_epochs)
       OR state IN ('completed', 'failed', 'cancelled', 'denied'));

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    peer_uid INTEGER NOT NULL,
    database_epoch TEXT NOT NULL,
    boot_session_epoch TEXT NOT NULL,
    opened_at_ms INTEGER NOT NULL,
    closed_cleanly_at_ms INTEGER,
    contained_at_ms INTEGER,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE UNIQUE INDEX sessions_one_active_per_task ON sessions (task_id)
    WHERE closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL;
CREATE INDEX sessions_by_task ON sessions (task_id, opened_at_ms);

CREATE TABLE session_tombstones (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('draining', 'contained')),
    contained_by TEXT NOT NULL,
    contained_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX session_tombstones_by_task ON session_tombstones (tenant_id, task_id);
CREATE INDEX session_tombstones_by_disposition ON session_tombstones (disposition);

CREATE TABLE task_quarantines (
    task_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    quarantined_at_ms INTEGER NOT NULL,
    boot_session_epoch TEXT NOT NULL,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
