//! Deterministic virtual network and global safety oracle.
//!
//! This crate deliberately has no Tokio, socket, database, or protocol-crate
//! dependency. Its tests exercise the generic host, virtual network and safety
//! oracle; the protocol crates do not currently integrate this simulator.

#![forbid(unsafe_code)]

use std::{cmp::Ordering, collections::BTreeSet};
use thiserror::Error;
use types::{
    BlockId, ChainId, ConsensusPosition, ConsensusPositionKind, DecisionValue, Epoch, Hash32,
    NodeId, ProtocolId, VerifiedDecisionCore,
};

mod error;
mod host;
mod oracle;
mod runtime;

pub use error::*;
pub use host::*;
pub use oracle::*;
pub use runtime::*;

#[cfg(test)]
mod tests;
