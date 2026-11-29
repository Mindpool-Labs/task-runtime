//! The offline verifier, the fixture runner, the fake servers, and the expected result codes.
//!
//! The verifier checks an exported evidence bundle from files alone. The other parts of the crate
//! arrive with the tasks that own them.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod verifier;
