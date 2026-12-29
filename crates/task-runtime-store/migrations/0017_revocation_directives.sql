ALTER TABLE tasks ADD COLUMN created_at_ms INTEGER;

CREATE TABLE IF NOT EXISTS applied_revocation_directives (
  tenant_id TEXT NOT NULL,
  directive_digest TEXT NOT NULL,
  directive_id TEXT NOT NULL,
  revocation_epoch INTEGER NOT NULL CHECK (revocation_epoch >= 1),
  authority_key_id TEXT NOT NULL,
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('session', 'task', 'tenant_all_active_sessions')),
  target_task_id TEXT,
  target_session_id TEXT,
  cutoff_at_ms INTEGER NOT NULL,
  reason_code TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('coordinator_relay', 'local_offline_import')),
  status TEXT NOT NULL CHECK (status IN ('applying', 'applied')),
  equivocation_detected INTEGER NOT NULL DEFAULT 0 CHECK (equivocation_detected IN (0, 1)),
  receipt_seq INTEGER,
  equivocation_receipt_seq INTEGER,
  applied_at_ms INTEGER NOT NULL,
  completed_at_ms INTEGER,
  PRIMARY KEY (tenant_id, directive_digest)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_applied_revocation_directives_status
  ON applied_revocation_directives (status, tenant_id, applied_at_ms);

CREATE INDEX IF NOT EXISTS idx_applied_revocation_directives_epoch
  ON applied_revocation_directives (tenant_id, revocation_epoch);

CREATE INDEX IF NOT EXISTS idx_applied_revocation_directives_id
  ON applied_revocation_directives (tenant_id, directive_id);

CREATE INDEX IF NOT EXISTS idx_tasks_org_created_at_ms
  ON tasks (org_id, created_at_ms);
