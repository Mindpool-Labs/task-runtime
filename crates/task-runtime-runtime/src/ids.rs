//! Identifiers and nonces minted by the runtime.

use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;

/// Mints an identifier with the given prefix: `<prefix>_<32 lowercase hex characters>`.
///
/// The hex part is the simple form of a version 7 UUID, so identifiers sort by creation time.
pub fn mint(prefix: &str) -> Result<Id, ReasonCode> {
    Id::parse(&format!("{prefix}_{}", uuid::Uuid::now_v7().simple()))
}

/// Returns a nonce of 32 random bytes, as 64 lowercase hex characters.
pub fn nonce() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}
