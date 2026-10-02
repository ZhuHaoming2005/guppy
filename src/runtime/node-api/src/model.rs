/// Current process and data-plane readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeHealth {
    pub live: bool,
    pub ready: bool,
}

/// Compact protocol-neutral node status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSummary {
    pub node_id: u32,
    pub mode: String,
    pub lifecycle: String,
    pub ready: bool,
    pub chain_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub membership_hash: [u8; 32],
    pub protocol_id: u16,
    pub epoch: u64,
    pub current_view: Option<u64>,
    pub finalized_height: Option<u64>,
    pub snapshot_accounts: u64,
}

/// Minimal node lifecycle projection used by sleepy-protocol demonstrations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    pub state: String,
    pub generation: u64,
    pub ready: bool,
}

/// Administrative lifecycle transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleCommand {
    Sleep,
    Wake,
    Shutdown,
}

/// Result of one item in a batch admission request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Admitted { tx_id: [u8; 32] },
    Duplicate { tx_id: [u8; 32] },
    Rejected { code: String, message: String },
}

/// Public lifecycle state of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionState {
    Admitted,
    Pending,
    Finalized,
    Expired,
    Conflicted,
}

impl TransactionState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Pending => "PENDING",
            Self::Finalized => "FINALIZED",
            Self::Expired => "EXPIRED",
            Self::Conflicted => "CONFLICTED",
        }
    }
}

/// Minimal transaction lookup projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionSnapshot {
    pub tx_id: [u8; 32],
    pub state: TransactionState,
    pub finalized_height: Option<u64>,
    pub resolved_receipt_set: ResolvedReceiptSetSnapshot,
}

/// JSON-neutral projection of receipts resolved for one transaction lookup.
///
/// Encodes opaque Borsh bytes as deterministic JSON; the node composition root
/// owns receipt construction and cryptographic validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedReceiptSetSnapshot {
    pub receipts: Vec<ReplicaReceiptSnapshot>,
    pub decision_evidence_objects: Vec<DecisionEvidenceSnapshot>,
}

/// One locally signed, on-demand replica receipt projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaReceiptSnapshot {
    pub match_core_borsh: Vec<u8>,
    pub receipt_match_digest: [u8; 32],
    pub finality_reference_borsh: Vec<u8>,
    pub signer: u32,
    pub signature: [u8; 64],
    pub evidence_bundle_borsh: Vec<u8>,
    pub diagnostic_ledger_revision: u64,
}

/// One de-duplicated decision-evidence object used by the returned receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionEvidenceSnapshot {
    pub decision_evidence_id: [u8; 32],
    pub canonical_borsh: Vec<u8>,
}

/// Latest finalized account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub address: [u8; 32],
    pub balance: u128,
    pub next_nonce: u64,
    pub updated_height: u64,
}

/// Transaction fields needed by chain demonstration scripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactTransaction {
    pub tx_id: [u8; 32],
    pub sender: [u8; 32],
    pub nonce: u64,
}

/// One block in the contiguous finalized-chain projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedBlock {
    pub block_id: [u8; 32],
    pub parent_block_id: Option<[u8; 32]>,
    pub height: u64,
    pub spends: Vec<CompactTransaction>,
}

/// Revision-consistent suffix of one node's contiguous finalized chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedChain {
    pub node_id: u32,
    pub finalized_height: u64,
    pub finalized_block_id: [u8; 32],
    pub blocks: Vec<FinalizedBlock>,
}
