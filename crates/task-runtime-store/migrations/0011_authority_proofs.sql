-- Old digest-only rows cannot authorize new strict dispatches.
ALTER TABLE hardware_authorizations ADD COLUMN proof BLOB;
ALTER TABLE hardware_authorizations ADD COLUMN request_nonce TEXT;
CREATE UNIQUE INDEX hardware_request_nonce ON hardware_authorizations(request_nonce);
ALTER TABLE org_action_approvals ADD COLUMN credential_id TEXT;
ALTER TABLE org_action_approvals ADD COLUMN sign_count INTEGER;
ALTER TABLE org_action_approvals ADD COLUMN proof BLOB;
CREATE TABLE neuron_epoch_base (epoch TEXT PRIMARY KEY, snapshot BLOB NOT NULL);
CREATE TABLE neuron_receipt_archive(epoch TEXT, seq INTEGER, entry BLOB, PRIMARY KEY(epoch,seq));
CREATE TABLE action_hardware_provenance(attempt_id TEXT PRIMARY KEY, grant_digest TEXT NOT NULL, approval_digest TEXT);
CREATE TABLE hardware_no_send_closures(attempt_id TEXT PRIMARY KEY, signature BLOB NOT NULL);
