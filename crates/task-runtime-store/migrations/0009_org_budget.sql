CREATE TABLE org_policy_revisions (
    org_id TEXT NOT NULL, policy_revision INTEGER NOT NULL,
    bundle_sha256 TEXT NOT NULL, key_id TEXT NOT NULL,
    effective_at_unix INTEGER NOT NULL, expires_at_unix INTEGER NOT NULL,
    bundle_json TEXT NOT NULL, applied_at_unix INTEGER NOT NULL,
    PRIMARY KEY (org_id, policy_revision)
) STRICT;

CREATE TABLE org_units (
    org_id TEXT NOT NULL, org_unit_id TEXT NOT NULL, parent_unit_id TEXT,
    status TEXT NOT NULL, depth INTEGER NOT NULL CHECK (depth BETWEEN 0 AND 8),
    PRIMARY KEY (org_id, org_unit_id)
) STRICT;

CREATE TABLE org_role_bindings (
    org_id TEXT NOT NULL, person_subject TEXT NOT NULL,
    org_unit_id TEXT NOT NULL, org_role TEXT NOT NULL,
    PRIMARY KEY (org_id, person_subject, org_unit_id, org_role)
) STRICT;

CREATE TABLE org_budget_ledgers (
    org_id TEXT NOT NULL, org_unit_id TEXT NOT NULL, period_id TEXT NOT NULL,
    unit TEXT NOT NULL CHECK (unit = 'operations'),
    hard_cap INTEGER NOT NULL CHECK (hard_cap >= 0),
    reserved INTEGER NOT NULL CHECK (reserved >= 0),
    settled INTEGER NOT NULL CHECK (settled >= 0),
    PRIMARY KEY (org_id, org_unit_id, period_id, unit)
) STRICT;

CREATE TABLE org_threshold_rules (
    org_id TEXT NOT NULL, threshold_id TEXT NOT NULL, org_unit_id TEXT NOT NULL,
    action_class TEXT NOT NULL, unit TEXT NOT NULL, min_amount INTEGER NOT NULL,
    required_approvals INTEGER NOT NULL, required_roles_json TEXT NOT NULL,
    allow_ancestor_approval INTEGER NOT NULL,
    PRIMARY KEY (org_id, threshold_id)
) STRICT;

CREATE TABLE org_action_approvals (
    org_id TEXT NOT NULL, attempt_id TEXT NOT NULL, approver_person_subject TEXT NOT NULL,
    binding_core_digest TEXT NOT NULL, approved_at_unix INTEGER NOT NULL,
    PRIMARY KEY (org_id, attempt_id, approver_person_subject)
) STRICT;

CREATE TABLE org_restore_fence (
    org_id TEXT PRIMARY KEY, restored_epoch TEXT NOT NULL,
    min_required_revision INTEGER NOT NULL, cleared_at_unix INTEGER
) STRICT;

ALTER TABLE actions ADD COLUMN org_binding_core_digest TEXT;
ALTER TABLE reservations ADD COLUMN org_unit_id TEXT;
ALTER TABLE reservations ADD COLUMN org_period_id TEXT;
ALTER TABLE reservations ADD COLUMN org_charged_path_json TEXT;
