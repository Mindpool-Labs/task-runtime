//! Adapter traits, the outbound HTTP contract, and the reference adapters and fakes.
//!
//! The outbound adapters build requests and map responses as pure code. The caller supplies the
//! transport that performs each exchange. An adapter built without a transport declares fewer
//! capabilities, and a call that needs a missing capability sends nothing.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod capabilities;
pub mod config;
pub mod fakes;
pub mod reference;
pub mod traits;
pub mod transport;
