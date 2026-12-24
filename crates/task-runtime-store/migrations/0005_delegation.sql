CREATE TABLE new_reservations (
    reservation_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    action_id TEXT,
    attempt_id TEXT,
    inference_id TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('hard_cap', 'estimate')),
    label TEXT NOT NULL CHECK (label IN ('maximum', 'provisional')),
    amounts TEXT NOT NULL,
    held TEXT NOT NULL,
    settled TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    child_grant_id TEXT UNIQUE,
    owner_kind TEXT GENERATED ALWAYS AS (CASE WHEN child_grant_id IS NOT NULL THEN 'child_grant'
        WHEN action_id IS NOT NULL THEN 'action' ELSE 'inference' END) STORED,
    CHECK ((mode = 'hard_cap') = (label = 'maximum')),
    CHECK (child_grant_id IS NULL OR mode = 'hard_cap'),
    CHECK ((action_id IS NULL) = (attempt_id IS NULL)
        AND (action_id IS NOT NULL) + (inference_id IS NOT NULL) + (child_grant_id IS NOT NULL) = 1),
    FOREIGN KEY (action_id, attempt_id, org_id, grant_id, reservation_id)
        REFERENCES actions (action_id, attempt_id, org_id, grant_id, budget_reservation_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (inference_id, org_id, grant_id, reservation_id)
        REFERENCES inference_requests (inference_id, org_id, grant_id, reservation_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (org_id, grant_id) REFERENCES ledgers (org_id, grant_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
INSERT INTO new_reservations SELECT *, NULL FROM reservations;
DROP TABLE reservations;
ALTER TABLE new_reservations RENAME TO reservations;
CREATE INDEX reservations_by_attempt ON reservations (action_id, attempt_id);
CREATE INDEX reservations_by_ledger ON reservations (org_id, grant_id);

ALTER TABLE grants ADD COLUMN root_grant_id TEXT;
ALTER TABLE grants ADD COLUMN parent_grant_id TEXT;
ALTER TABLE grants ADD COLUMN frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0,1));
ALTER TABLE grants ADD COLUMN restore_fenced INTEGER NOT NULL DEFAULT 0 CHECK(restore_fenced IN (0,1));
UPDATE grants SET root_grant_id = grant_id;
CREATE INDEX grants_by_root ON grants(org_id,root_grant_id);
CREATE INDEX grants_by_parent ON grants(org_id,parent_grant_id);

CREATE TABLE lineage_counters (
    org_id TEXT PRIMARY KEY,
    lineage_revocation_seq INTEGER NOT NULL
) STRICT;
CREATE TABLE revoked_grant_ancestors (
    org_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    root_grant_id TEXT NOT NULL,
    lineage_revocation_seq INTEGER NOT NULL,
    revoked_at_unix INTEGER NOT NULL,
    reason_code TEXT NOT NULL,
    revoked_by_subject TEXT NOT NULL,
    PRIMARY KEY(org_id,grant_id)
) STRICT;
CREATE TABLE budget_reclamations (
    reclamation_op_id TEXT PRIMARY KEY,
    child_grant_id TEXT NOT NULL UNIQUE,
    parent_grant_id TEXT NOT NULL,
    settled_at_unix INTEGER NOT NULL,
    retired TEXT NOT NULL DEFAULT '[]'
) STRICT;
CREATE TABLE child_issuance (
    org_id TEXT NOT NULL,
    parent_grant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    child_grant_id TEXT NOT NULL UNIQUE,
    PRIMARY KEY(org_id,parent_grant_id,idempotency_key)
) STRICT;
CREATE TRIGGER fence_restored_grants AFTER INSERT ON restore_epochs
BEGIN UPDATE grants SET restore_fenced=1; END;

-- Only a signed approval can supply the provenance of a coordinator root.
CREATE TABLE coordinator_grant_origins (
    coordinator_id TEXT NOT NULL,
    grant_request_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    valid_until INTEGER,
    root_grant_id TEXT UNIQUE,
    PRIMARY KEY(coordinator_id,grant_request_id)
) STRICT;
CREATE TABLE subtree_command_results (
    coordinator_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    lineage_revocation_seq INTEGER NOT NULL,
    PRIMARY KEY(coordinator_id,command_id)
) STRICT;

-- A rotated root has a fresh channel subject. Only the original task actor
-- may use the replacement through the task's existing harness.
CREATE TABLE rotated_root_channels (
    grant_id TEXT PRIMARY KEY,
    initiator_subject TEXT NOT NULL
) STRICT;
