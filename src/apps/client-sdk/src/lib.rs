//! Trust-anchored client primitives shared by `guppy-client` and applications.

#![forbid(unsafe_code)]

use ::crypto::ValidatedDecisionEvidence;
pub use ::crypto::{
    CryptoError, decision_evidence_id, receipt_match_digest, validate_decision_evidence,
    validate_genesis_context, validate_replica_receipt,
};
pub use consensus_api::ProtocolVerifierBundle;
pub use types::{
    Committee, DecisionEvidence, DecisionEvidenceId, GenesisContext, Hash32, Member, NodeId,
    ProtocolSemantics, ReplicaFinalizedReceipt, ResolvedReceiptSet,
};

/// Client-facing canonical domain types. Re-exporting them keeps the CLI's
/// project dependency edge pointed only at this SDK, as required by the frozen
/// workspace DAG.
pub mod domain {
    pub use types::*;
}

/// Client-facing signing and canonical projection operations.
pub mod crypto {
    pub use ::crypto::{
        Ed25519KeyPair, X25519Secret, address_from_public_key, ancestry_path_digest, block_id,
        decision_evidence_id, decision_identity, delivery_id, receipt_match_digest,
        receipt_signature_digest, transaction_id,
    };
}
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

mod acceptance;
mod trust;

pub use acceptance::*;
pub use trust::*;

#[cfg(test)]
mod tests;
