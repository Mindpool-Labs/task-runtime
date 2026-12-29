//! The SQLite store: schema, one writer, claims, markers, receipts, and the evidence chain.
//!
//! [`Store::open`] opens a database with write-ahead logging, full synchronous commits, foreign
//! keys, and a busy timeout, then applies the schema. Every write runs inside
//! [`Store::immediate`], which holds the single writer connection for one `BEGIN IMMEDIATE`
//! transaction. Records are stored as their RFC 8785 canonical bytes and read back through the
//! strict JSON reader, so stored bytes are checked the same way as input from the wire.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod approval_requests;
mod backup;
mod budget;
mod coordinator;
pub mod defense;
pub use defense::*;
mod dispatch;
mod evidence;
mod fault;
mod hardware;
mod idempotency;
mod inference;
pub mod local_authority;
mod mcp;
mod migrations;
mod open;
mod org_budget;
mod profile_decisions;
mod quarantine;
mod records;
mod revocations;
pub use revocations::*;
mod rules;
pub mod sessions;
pub use sessions::{
    SessionRecord, SessionSinkholeRecord, SessionTombstoneRecord, SinkholeQuotaLimits,
    TaskQuarantineRecord,
};
mod writer;

pub use approval_requests::ApprovalRequest;
pub use backup::{database_identity, latest_schema, stored_schema, DatabaseIdentity};
pub use budget::{ReservationOwner, RevocationWork, StoredLedger, StoredReservation};
pub use coordinator::{
    CancelCause, CredentialRecord, CredentialState, ImportResult, ImportedItem, ImportedOutcome,
    KeyAlgorithm, OutboxRow, PendingCancellation, OUTBOX_MAX_BYTES, OUTBOX_MAX_ROWS,
};
pub use dispatch::{
    ApprovalUse, IntentOutcome, IntentRequest, MarkerOutcome, MarkerRequest, NoEffectRequest,
    ReceiptRequest, RecoveryDisposition, RecoveryItem, Reply, TaskUpdate,
};
pub use evidence::row_digest;
pub use evidence::{
    entry_hash, evidence_verify, evidence_verify_from, ChainBreak, EntryHash, EvidenceEntry,
    EvidenceRow, KeyPart, ObjectKind, ObjectRef, ObjectState,
};
pub use fault::FaultPoint;
pub use hardware::{LiveAuthorization, StoredProof};
pub use idempotency::{idempotency_check, IdempotencyDecision, IdempotencyRow, IdempotencyScope};
pub use inference::{InferenceRequestRow, InferenceState};
pub use open::OpenOptions;
pub use profile_decisions::{DecisionRequest, DecisionResult, Peer, Role};
pub use quarantine::QuarantineRow;
pub use records::lease_mutable_members;
pub use writer::{Store, Tx};

use task_runtime_core::reason::ReasonCode;

/// An error returned by the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The target belongs to another tenant or session owner.
    #[error("revocation target ownership mismatch")]
    OwnershipMismatch,
    /// The operation was refused with a stable reason code.
    #[error("{0}")]
    Reason(ReasonCode),
    /// The SQLite library returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The evidence chain does not verify at a row.
    #[error("{0}")]
    Chain(ChainBreak),
    /// A file operation failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A test set a fault point and the transaction reached it.
    #[error("injected fault at {0:?}")]
    InjectedFault(FaultPoint),
}

impl From<ReasonCode> for StoreError {
    fn from(reason: ReasonCode) -> Self {
        Self::Reason(reason)
    }
}
pub mod motion;
