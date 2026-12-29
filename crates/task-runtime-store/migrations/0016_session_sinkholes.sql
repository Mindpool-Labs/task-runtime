CREATE TABLE session_sinkholes (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    engaged_by TEXT NOT NULL,
    engaged_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    max_requests INTEGER NOT NULL CHECK (max_requests BETWEEN 1 AND 64),
    max_capture_bytes INTEGER NOT NULL CHECK (max_capture_bytes BETWEEN 16384 AND 1048576),
    boot_session_epoch TEXT NOT NULL,
    escalated_at_ms INTEGER,
    close_reason TEXT,
    capture_manifest_digest TEXT,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX session_sinkholes_by_task ON session_sinkholes (tenant_id, task_id);
CREATE INDEX session_sinkholes_active ON session_sinkholes (escalated_at_ms) WHERE escalated_at_ms IS NULL;
