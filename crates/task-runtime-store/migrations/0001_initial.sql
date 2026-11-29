-- Initial schema for the Task Runtime store.
--
-- Each record table holds the record's key columns, the columns that indexes and foreign keys
-- use, a concurrency token, `fixed_digest`, a `seq` column that gives list order, and `record`,
-- the RFC 8785 canonical bytes of the record. The store writes every derived column from the
-- record's own fields in the same statement that writes `record`.
--
-- `fixed_digest` is `sha-256:` and the hexadecimal SHA-256 of the canonical record with the
-- table's mutable members removed. An update must match it, so a change to any member that is not
-- listed as mutable is refused. A `state` column follows the record's state on every update;
-- every other derived column is fixed after insert.
--
-- The token is the record's `state_version` for tasks and `acceptance_version` for acceptances.
-- Every other record table carries `row_version`, which the store owns: it is 0 on insert and
-- grows by one on each update.
--
-- Every foreign key is deferred to commit, so a transaction may write a child row before its
-- parent. A transaction that commits a child without its parent fails as a whole.

-- Holds `database_epoch`, written once when the database is created.
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE tasks (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    state TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    state_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (task_id, org_id)
) STRICT;
CREATE INDEX tasks_by_org ON tasks (org_id, seq);
CREATE INDEX tasks_by_state ON tasks (state, seq);

-- A grant row never changes. A reissued grant is a new row with the next `grant_version`, in the
-- same organization and task as every other version.
CREATE TABLE grants (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    grant_id TEXT NOT NULL,
    grant_version INTEGER NOT NULL,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (grant_id, grant_version),
    UNIQUE (grant_id, grant_version, org_id),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

-- A pending approval request for one attempt: the nonce an approver must echo. Rows are
-- inserted once and never updated; the complete approval is stored in `approvals`.
CREATE TABLE approval_requests (
    approval_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (action_id, attempt_id, task_id, org_id)
        REFERENCES actions (action_id, attempt_id, task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX approval_requests_by_attempt
    ON approval_requests (action_id, attempt_id, task_id, org_id);

-- `org_id`, `task_id`, `action_id` and `operation_id` are the binding's scope. Every approval
-- answers a stored request.
CREATE TABLE approvals (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    FOREIGN KEY (approval_id) REFERENCES approval_requests (approval_id)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX approvals_by_state ON approvals (state, seq);

-- One row per attempt. The current attempt of an action is its row with the greatest `seq`.
-- `grant_id` is the record's `grant_ref.id`.
CREATE TABLE actions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    budget_reservation_id TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (action_id, attempt_id),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX actions_by_action ON actions (action_id, seq);
CREATE INDEX actions_by_task ON actions (task_id, state, seq);
CREATE INDEX actions_by_state ON actions (state, seq);
CREATE INDEX actions_by_claim ON actions (claim_id, action_id);
-- Parent keys for receipts, which name their attempt's operation, and for reservations, which
-- name their attempt's organization, grant, and reservation.
CREATE UNIQUE INDEX actions_by_attempt_operation ON actions (action_id, attempt_id, operation_id);
CREATE UNIQUE INDEX actions_by_attempt_reservation
    ON actions (action_id, attempt_id, org_id, grant_id, budget_reservation_id);
-- Parent key for approval requests, which name their attempt's task and organization.
CREATE UNIQUE INDEX actions_by_attempt_task ON actions (action_id, attempt_id, task_id, org_id);

-- One receipt per attempt.
CREATE TABLE receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT NOT NULL UNIQUE,
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (action_id, attempt_id),
    FOREIGN KEY (action_id, attempt_id, operation_id)
        REFERENCES actions (action_id, attempt_id, operation_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

-- Context references are append-only: each content version is a new row of the same task.
CREATE TABLE context_refs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    context_ref_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    task_id TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (context_ref_id, version),
    FOREIGN KEY (task_id) REFERENCES tasks (task_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX context_refs_by_task ON context_refs (task_id, seq);

CREATE TABLE placements (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    placement_ref_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    action_or_inference_id TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL
) STRICT;

-- A profile's identity is its identifier and its semantic version together. `profile_digest` is
-- recomputed from the record, and a record that carries another digest is refused.
CREATE TABLE profiles (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    profile_version TEXT NOT NULL,
    profile_digest TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (profile_id, profile_version),
    UNIQUE (profile_id, profile_version, profile_digest)
) STRICT;

-- `profile_id`, `profile_version` and `profile_digest` are the record's `execution_profile_ref.id`,
-- `.version` and `.digest`, so an acceptance names one stored profile and its exact content.
-- Acceptances are insert-only: every decision is a new row under a new `acceptance_id`, and each
-- takes the next `acceptance_version` of its profile version.
CREATE TABLE acceptances (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    acceptance_id TEXT NOT NULL UNIQUE,
    profile_id TEXT NOT NULL,
    profile_version TEXT NOT NULL,
    profile_digest TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    acceptance_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (profile_id, profile_version, acceptance_version),
    FOREIGN KEY (profile_id, profile_version, profile_digest)
        REFERENCES profiles (profile_id, profile_version, profile_digest)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;

-- A task holds at most one admission and one lease in each run epoch.
CREATE TABLE admission_evidence (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    admission_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    run_epoch INTEGER NOT NULL,
    admission_result TEXT NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (task_id, run_epoch),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE leases (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    lease_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    run_epoch INTEGER NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (task_id, run_epoch),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE policies (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    fixed_digest TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE (policy_id, policy_version)
) STRICT;

-- One claim per scope. A second claim for the same scope fails on the unique constraint.
CREATE TABLE claims (
    claim_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    UNIQUE (org_id, task_id, operation_id),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

-- A budget ledger per organization and grant. Each budget column holds the canonical JSON array
-- of its budget values, in entry order. `limits` are the `budget_limits` of the stored grant
-- version `grant_version`; they change only when a greater stored version reissues the grant.
CREATE TABLE ledgers (
    org_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    grant_version INTEGER NOT NULL,
    limits TEXT NOT NULL,
    reserved TEXT NOT NULL,
    settled TEXT NOT NULL,
    row_version INTEGER NOT NULL,
    PRIMARY KEY (org_id, grant_id),
    FOREIGN KEY (grant_id, grant_version, org_id)
        REFERENCES grants (grant_id, grant_version, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;

-- A model request made for a task, with the reservation that bounds its cost. `state` is
-- `reserved` until the request settles; recovery marks an unsettled request `unknown`, which
-- keeps its reservation held until an authoritative settlement.
CREATE TABLE inference_requests (
    inference_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    run_epoch INTEGER NOT NULL,
    subject TEXT NOT NULL,
    placement_ref_id TEXT NOT NULL,
    model_ref TEXT NOT NULL,
    endpoint_ref TEXT NOT NULL,
    context_digest TEXT NOT NULL,
    max_units INTEGER NOT NULL CHECK (max_units > 0),
    grant_id TEXT NOT NULL,
    grant_version INTEGER NOT NULL,
    reservation_id TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'unknown', 'settled')),
    created_at TEXT NOT NULL,
    settled_at TEXT,
    row_version INTEGER NOT NULL,
    CHECK ((state = 'settled') = (settled_at IS NOT NULL)),
    UNIQUE (inference_id, org_id, grant_id, reservation_id),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (placement_ref_id) REFERENCES placements (placement_ref_id)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX inference_by_state ON inference_requests (state, created_at);

-- One reservation per storage identifier. It belongs to exactly one owner: an attempt that names
-- it as its budget reservation, or an inference request. It is charged to the ledger of the
-- owner's organization and grant. The label follows the mode: `maximum` for a hard cap,
-- `provisional` for an estimate. `amounts` is fixed after insert; `held` is the part still
-- reserved and only shrinks; `settled` is the usage settled against the reservation, one entry
-- per unit, and only grows. Each holds a canonical JSON array of budget values.
CREATE TABLE reservations (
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
    CHECK ((mode = 'hard_cap') = (label = 'maximum')),
    CHECK ((action_id IS NULL) = (attempt_id IS NULL)
        AND (action_id IS NULL) <> (inference_id IS NULL)),
    FOREIGN KEY (action_id, attempt_id, org_id, grant_id, reservation_id)
        REFERENCES actions (action_id, attempt_id, org_id, grant_id, budget_reservation_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (inference_id, org_id, grant_id, reservation_id)
        REFERENCES inference_requests (inference_id, org_id, grant_id, reservation_id)
        DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (org_id, grant_id) REFERENCES ledgers (org_id, grant_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX reservations_by_attempt ON reservations (action_id, attempt_id);
CREATE INDEX reservations_by_ledger ON reservations (org_id, grant_id);

-- A task's quarantine: no intent, marker, or inference while one is open. A restore quarantine
-- names the restore epoch that created it and the task's run epoch at that time.
CREATE TABLE quarantines (
    quarantine_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('QUARANTINED_INFLIGHT', 'QUARANTINED_RESTORE')),
    restore_epoch TEXT,
    run_epoch INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    cleared_at TEXT,
    cleared_by TEXT,
    row_version INTEGER NOT NULL,
    CHECK ((reason = 'QUARANTINED_RESTORE') = (restore_epoch IS NOT NULL)),
    CHECK ((cleared_at IS NULL) = (cleared_by IS NULL)),
    FOREIGN KEY (task_id, org_id) REFERENCES tasks (task_id, org_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE UNIQUE INDEX quarantines_open ON quarantines (task_id, reason) WHERE cleared_at IS NULL;
CREATE INDEX quarantines_by_task ON quarantines (task_id, reason, run_epoch);

-- One row per restore. The current restore epoch is the row with the greatest `seq`.
CREATE TABLE restore_epochs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    restore_epoch TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
) STRICT;

-- Caller-scoped idempotency. A row is kept for the life of the database.
CREATE TABLE idempotency (
    org_id TEXT NOT NULL,
    method TEXT NOT NULL,
    principal TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    response_json BLOB NOT NULL,
    PRIMARY KEY (org_id, method, principal, idempotency_key)
) STRICT;

CREATE TRIGGER idempotency_kept_update BEFORE UPDATE ON idempotency
BEGIN SELECT RAISE(ABORT, 'idempotency rows are kept'); END;
CREATE TRIGGER idempotency_kept_delete BEFORE DELETE ON idempotency
BEGIN SELECT RAISE(ABORT, 'idempotency rows are kept'); END;

-- One hash chain for the database, ordered by `seq`. `entry` holds the canonical bytes of the
-- entry; `prev_hash` and `hash` hold the digest wire form.
CREATE TABLE evidence (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entry BLOB NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE
) STRICT;

-- Evidence rows are never changed or removed.
CREATE TRIGGER evidence_append_only_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only'); END;
CREATE TRIGGER evidence_append_only_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only'); END;

-- The id of each refused acceptance decision. An id is used once, by a refusal or by a stored
-- acceptance, never by both.
CREATE TABLE rejected_acceptances (
    acceptance_id TEXT PRIMARY KEY
) STRICT;

CREATE TRIGGER rejected_acceptances_kept_update BEFORE UPDATE ON rejected_acceptances
BEGIN SELECT RAISE(ABORT, 'rejected acceptance ids are kept'); END;
CREATE TRIGGER rejected_acceptances_kept_delete BEFORE DELETE ON rejected_acceptances
BEGIN SELECT RAISE(ABORT, 'rejected acceptance ids are kept'); END;
