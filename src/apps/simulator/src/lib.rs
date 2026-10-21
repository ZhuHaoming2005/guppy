//! Deterministic, protocol-opaque single-engine simulation host.
//!
//! This crate deliberately has no Tokio, socket, database, or protocol-crate
//! dependency. Protocol crates test their real timestamped engines through
//! this host using test-only dependency edges.

#![forbid(unsafe_code)]

mod host;

pub use host::*;
