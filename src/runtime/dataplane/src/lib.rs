#![forbid(unsafe_code)]
#![doc = "Bounded batch admission, commit, and gossip for GUPPY's core data plane."]
//!
//! Run modes select store policy and metrics export, never a different
//! validation or batching path.

pub mod config;
pub mod peers;
#[cfg(feature = "performance")]
pub mod performance;
pub mod runtime;

mod adapter;
mod admission;
mod content;
mod gossip;
mod ledger;
mod restart;
mod snapshots;
mod speculative;

pub(crate) use adapter::TransactionVerifier;
#[cfg(test)]
pub(crate) use admission::{AdmissionBatchOutcome, PreparedBatch};
pub(crate) use admission::{
    AdmissionError, AdmissionLimits, AdmissionPool, AdmissionStatus, BatchLimits,
};
pub(crate) use content::{BoundedContentCache, ContentInsertError, content_byte_bound};
pub(crate) use gossip::{
    GossipBatch, GossipCoalescer, GossipConfig, GossipDisposition, GossipError, GossipRetryCursor,
};
pub(crate) use ledger::{
    LedgerBlockingError, LedgerHandle, LedgerReadResponse, LedgerSubmitError, LedgerWorker,
};
pub(crate) use restart::{RestartBlocks, RestartReferences};
pub(crate) use speculative::{
    RetainedBlock, reclaim_executed_branches, retain_executed_descendants,
};

#[cfg(test)]
mod tests;

// Test-only fixture projection shared with the node CLI; not a runtime dependency.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../apps/bin/node/src/genesis.rs"]
mod genesis;
