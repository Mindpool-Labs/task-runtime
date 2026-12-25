//! The offline verifier, the conformance runner, the fake servers, and the expected result codes.
//!
//! The verifier checks an exported evidence bundle from files alone. The runner executes the core
//! conformance cases against the runtime crates and the committed fixtures. The fake servers are
//! loopback stand-ins for the reference change target and the chat-completion endpoint.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod fake_inference;
pub mod fake_target;
pub mod http;
pub mod ocsf;
pub mod runner;
pub mod standin;
pub mod transport;
pub mod verifier;
