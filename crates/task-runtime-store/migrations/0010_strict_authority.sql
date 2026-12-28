CREATE TABLE IF NOT EXISTS hardware_key_counters (
    credential_id TEXT PRIMARY KEY,
    sign_count INTEGER NOT NULL CHECK (sign_count >= 0)
);
CREATE TABLE IF NOT EXISTS neuronedge_os_receipts (
    seq INTEGER PRIMARY KEY CHECK (seq > 0),
    entry BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS hardware_authorizations (
    digest TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL REFERENCES hardware_key_counters(credential_id),
    sign_count INTEGER NOT NULL CHECK (sign_count > 0),
    UNIQUE (credential_id, sign_count)
);
CREATE TABLE IF NOT EXISTS neuron_live_state (
    action_id TEXT PRIMARY KEY,
    grant_issuance INTEGER NOT NULL,
    digest BLOB NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    reservation BLOB
);
