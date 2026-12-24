CREATE TABLE revocation_work (
    target_id TEXT NOT NULL,
    run_epoch INTEGER NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN ('push','subtree','run')),
    PRIMARY KEY(target_id,run_epoch,operation)
) STRICT;

INSERT INTO revocation_work SELECT grant_id,0,'push' FROM revoked_grant_ancestors;

CREATE TABLE root_rotations (
    previous_id TEXT PRIMARY KEY,
    replacement_id TEXT NOT NULL UNIQUE,
    request_digest TEXT NOT NULL
) STRICT;
