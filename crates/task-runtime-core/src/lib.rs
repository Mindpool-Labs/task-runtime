//! Pure records, canonical bytes, state machines, budgets, and profile logic. No input or output.
//!
//! The crate is a scaffold. Its modules arrive with the tasks that own them.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Strict base64 for the standard and URL-safe alphabets.
pub mod base64;
/// Customer-local browser mutation authority, FIDO2 challenge binding, and takeover state machine.
pub mod browser_authority;
pub mod browser_guard_v1;
/// Integer budget reservation and settlement arithmetic.
pub mod budget;
/// RFC 8785 canonical JSON for typed runtime values.
pub mod canonical;
/// Wire forms of the optional external coordinator.
pub mod coordinator;
/// SHA-256 digest parsing and formatting.
pub mod digest;
pub mod ed25519;
/// Safe runtime error records.
pub mod error;
/// Validated runtime identifiers.
pub mod ids;
/// Canonical UTC instants.
pub mod instant;
pub mod interrupt;
/// The wire form of the local API of the daemon.
pub mod local_api;
pub mod mcp;
pub mod motion;
pub mod org_policy;
/// Execution assurance profile parsing, acceptance, admission, leases, and dispatch checks.
pub mod profile;
/// Stable reason codes and retry rules.
pub mod reason;
/// Versioned runtime record contracts.
pub mod records;
/// RFC 9421 HTTP message signatures for the coordinator request profile.
pub mod rfc9421;
/// The roles of an authenticated local peer.
pub mod roles;
/// Schema version compatibility.
pub mod schema;
/// Pure task and action state transitions.
pub mod state;
/// Strict JSON reading and plain JSON writing.
pub mod strict_json;
/// Offline verification of WebAuthn assertions over canonical statements.
pub mod webauthn;
/// Workspace coordination feed, takeover descriptors, direct HPKE ingress, and inference receipts.
pub mod workspace_coord;
