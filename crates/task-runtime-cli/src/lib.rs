//! The operator, issuer, approver, reconciler, and audit command line.
//!
//! [`args`] holds the command line. [`client`] sends one local API call over the daemon socket.
//! [`commands`] runs a parsed command line: it sends the call of a subcommand, or it runs the
//! offline evidence verifier, the offline backup check, or the offline restore preparation.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod args;
pub mod client;
pub mod commands;
