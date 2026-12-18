CREATE TABLE governed_runs (
 task_id TEXT NOT NULL,
 epoch INTEGER NOT NULL,
 state BLOB NOT NULL,
 PRIMARY KEY(task_id,epoch)
) STRICT;
CREATE TABLE operation_bindings (
 operation_id TEXT PRIMARY KEY,
 canonical_request_digest TEXT NOT NULL,
 target_id TEXT NOT NULL,
 claim_id TEXT NOT NULL
) STRICT;
