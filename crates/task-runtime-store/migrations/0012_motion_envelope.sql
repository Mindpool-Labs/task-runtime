CREATE TABLE actuator_locks (
    actuator_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    receiver_session_id TEXT,
    receiver_nonce_hex TEXT,
    envelope_id TEXT,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE edge_observations (
    task_id TEXT NOT NULL,
    run_epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    node_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    reading_digest TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (task_id, run_epoch, seq)
) STRICT;
