CREATE TABLE task_taint_marks (
    task_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    taint_class TEXT NOT NULL CHECK (taint_class IN ('untrusted_web', 'untrusted_repo_content', 'untrusted_external_feed', 'untrusted_tool_output', 'cross_session_artifact')),
    provenance_run_epoch INTEGER NOT NULL,
    source_ref_digest TEXT NOT NULL,
    marked_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, taint_class),
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX task_marks_by_tenant ON task_taint_marks (tenant_id, task_id);

CREATE TABLE workspace_provenance (
    workspace_storage_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    database_epoch TEXT NOT NULL,
    registered_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX provenance_by_tenant ON workspace_provenance (tenant_id, workspace_storage_id);

CREATE TABLE workspace_taint_marks (
    workspace_storage_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    taint_class TEXT NOT NULL CHECK (taint_class IN ('untrusted_web', 'untrusted_repo_content', 'untrusted_external_feed', 'untrusted_tool_output', 'cross_session_artifact')),
    source_task_id TEXT,
    database_epoch TEXT NOT NULL,
    marked_at_ms INTEGER NOT NULL,
    PRIMARY KEY (workspace_storage_id, taint_class)
) STRICT;
CREATE INDEX workspace_marks_by_tenant ON workspace_taint_marks (tenant_id, workspace_storage_id);

CREATE TABLE workspace_attachments (
    workspace_storage_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('read_only', 'read_write')),
    attached_at_ms INTEGER NOT NULL,
    PRIMARY KEY (workspace_storage_id, task_id),
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE UNIQUE INDEX workspace_one_writer ON workspace_attachments (workspace_storage_id) WHERE mode = 'read_write';
CREATE INDEX writable_by_task ON workspace_attachments (task_id) WHERE mode = 'read_write';

CREATE TABLE action_defense_bindings (
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    taint_set_digest TEXT NOT NULL,
    defense_policy_digest TEXT NOT NULL,
    PRIMARY KEY (action_id, attempt_id)
) STRICT;
CREATE TABLE approval_defense_bindings (
    approval_id TEXT PRIMARY KEY,
    taint_set_digest TEXT NOT NULL,
    defense_policy_digest TEXT NOT NULL,
    challenge_version INTEGER NOT NULL DEFAULT 2 CHECK (challenge_version IN (2, 3)),
    FOREIGN KEY (approval_id) REFERENCES approval_requests (approval_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE defense_policy_state (
    tenant_id TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL,
    effective_policy_digest TEXT NOT NULL,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    database_epoch TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE pending_defense_policy_changes (
    tenant_id TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    database_epoch TEXT NOT NULL,
    receipt_seq INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE defense_relaxation_challenges (
    challenge_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    old_policy_digest TEXT NOT NULL,
    new_policy_digest TEXT NOT NULL,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    nonce TEXT NOT NULL UNIQUE,
    ledger_id TEXT NOT NULL,
    database_epoch TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER
) STRICT;
CREATE INDEX challenges_by_revision ON defense_relaxation_challenges (tenant_id, policy_revision);
