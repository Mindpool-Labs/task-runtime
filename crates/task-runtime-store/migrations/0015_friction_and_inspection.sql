CREATE TABLE task_friction_counters (
    task_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    cumulative_score INTEGER NOT NULL CHECK (cumulative_score >= 0),
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (task_id, tenant_id) REFERENCES tasks(task_id, org_id)
) STRICT;
CREATE INDEX friction_by_tenant ON task_friction_counters(tenant_id);

CREATE TABLE approval_inspection_bindings (
    approval_id TEXT PRIMARY KEY REFERENCES approval_requests(approval_id) DEFERRABLE INITIALLY DEFERRED,
    inspection_digest TEXT NOT NULL,
    inspector_version INTEGER NOT NULL CHECK (inspector_version >= 1),
    payload_truncated INTEGER NOT NULL CHECK (payload_truncated IN (0, 1)),
    warnings_json TEXT NOT NULL,
    entropy_milli_bits INTEGER NOT NULL CHECK (entropy_milli_bits >= 0),
    cloud_display_safe INTEGER NOT NULL CHECK (cloud_display_safe IN (0, 1))
) STRICT;
CREATE TABLE action_inspection_bindings (
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    inspection_digest TEXT NOT NULL,
    inspector_version INTEGER NOT NULL CHECK (inspector_version >= 1),
    payload_truncated INTEGER NOT NULL CHECK (payload_truncated IN (0, 1)),
    warnings_json TEXT NOT NULL,
    entropy_milli_bits INTEGER NOT NULL CHECK (entropy_milli_bits >= 0),
    cloud_display_safe INTEGER NOT NULL CHECK (cloud_display_safe IN (0, 1)),
    PRIMARY KEY (action_id, attempt_id)
) STRICT;

ALTER TABLE approval_defense_bindings RENAME TO prior_approval_defense_bindings;
CREATE TABLE approval_defense_bindings (
    approval_id TEXT PRIMARY KEY REFERENCES approval_requests(approval_id) DEFERRABLE INITIALLY DEFERRED,
    taint_set_digest TEXT NOT NULL,
    defense_policy_digest TEXT NOT NULL,
    challenge_version INTEGER NOT NULL DEFAULT 2 CHECK (challenge_version IN (2, 3, 4))
) STRICT;
INSERT INTO approval_defense_bindings
    SELECT approval_id, taint_set_digest, defense_policy_digest, challenge_version
    FROM prior_approval_defense_bindings;
DROP TABLE prior_approval_defense_bindings;

CREATE TABLE coordinator_approval_submissions (
    coordinator_id TEXT NOT NULL,
    approval_id TEXT NOT NULL REFERENCES approval_requests(approval_id),
    PRIMARY KEY (coordinator_id, approval_id)
) STRICT;
