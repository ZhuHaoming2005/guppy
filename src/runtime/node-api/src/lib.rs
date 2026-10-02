#![forbid(unsafe_code)]
#![doc = "Lightweight HTTP API for GUPPY's core batch data plane."]

mod error;
mod model;
mod router;

pub use error::ServiceError;
pub use model::{
    AccountSnapshot, AdmissionOutcome, CompactTransaction, DecisionEvidenceSnapshot,
    FinalizedBlock, FinalizedChain, LifecycleCommand, LifecycleSnapshot, NodeHealth, NodeSummary,
    ReplicaReceiptSnapshot, ResolvedReceiptSetSnapshot, TransactionSnapshot, TransactionState,
};
pub use router::{ApiLimits, NodeService, admin_router, public_router};

#[cfg(test)]
mod tests;
