//! The local daemon: a Unix-socket API authenticated by kernel peer credentials.
//!
//! [`server`] binds the socket and serves newline-ended JSON frames. [`dispatch`] maps each call
//! of the local API to the runtime. [`config`] reads the daemon configuration file and builds the
//! runtime from the reference adapters. [`guard`] is the profile guard program, which outlives
//! the daemon on purpose.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod dispatch;
pub mod guard;
pub mod server;
