//! Authority evaluation, profile admission, task lifecycle, brokered dispatch, recovery, and export.
//!
//! The runtime composes the core records, the store, and the adapters. Every call takes a
//! [`runtime::Principal`], reads the role map for that call, and writes its rows in one store
//! transaction, with an evidence entry for each row it changes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod actions;
pub mod admission;
pub mod approvals;
pub mod authority;
pub mod backup;
mod bridge;
mod broker;
pub mod config;
pub mod containment;
pub use containment::{
    SessionRecord, SessionSinkholeRecord, SessionTombstoneRecord, SinkholeEscalationOutcome,
    SinkholeQuotaLimits, TaskQuarantineRecord,
};
pub mod coordinator;
mod reconnect;
pub use coordinator::DefenseTelemetryDelivery;
pub mod defense;
pub use defense::*;
pub mod delegation;
pub mod error;
pub mod export;
pub mod files;
pub mod governance;
pub mod ids;
pub mod inference;
pub mod inspect;
pub mod lease;
pub mod lifecycle;
mod mcp;
pub mod motion;
mod org_policy;
pub mod profiles;
pub mod reconcile;
pub mod recovery;
pub mod restore;
pub mod runtime;
pub mod statelock;
pub mod tasks;

pub mod checkpoint;
pub mod hardware;
mod ledger;
pub use checkpoint::{ExternalCheckpointSink, FileExternalCheckpointSink};
pub use hardware::{
    approval_hardware_challenge, approval_hardware_challenge_with_inspection,
    approval_hardware_challenge_with_taint, grant_hardware_challenge, org_vote_hardware_challenge,
    org_vote_hardware_challenge_with_inspection, org_vote_hardware_challenge_with_taint,
    AuthorityHardening, EnrolledHardwareKey, HardwareKeyAlgorithm, HardwareKeySubmission,
    NeuronEdgeOsStrictConfig,
};
mod wire;
pub use ledger::anchoring::{derive_prefix_anchor_nonce_hex, ExportHeadAnchorOutcome};
pub use ledger::{LedgerExportSnapshot, SignedExportHead};

#[cfg(test)]
extern crate self as task_runtime_runtime;
#[cfg(test)]
mod containment_races;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
