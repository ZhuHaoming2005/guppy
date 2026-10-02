//! Local file formats and compact HTTP response projections.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CanonicalBundleFile {
    pub(super) canonical_borsh: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountKeyFile {
    pub(super) kind: String,
    pub(super) seed_hex: String,
    pub(super) public_key: String,
    pub(super) address: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeKeyFile {
    pub(super) kind: String,
    pub(super) node_id: u32,
    pub(super) ed25519_seed_hex: String,
    pub(super) ed25519_public_key: String,
    pub(super) x25519_seed_hex: String,
    pub(super) x25519_public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CanonicalObjectFile {
    pub(super) kind: String,
    pub(super) canonical_borsh: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) object_id: Option<String>,
}

/// Exact `GET /node` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeResponse {
    pub(super) request_id: String,
    pub(super) node_id: u32,
    pub(super) mode: String,
    pub(super) chain_id: String,
    pub(super) genesis_hash: String,
    pub(super) membership_hash: String,
    pub(super) protocol_id: u16,
    pub(super) epoch: String,
    pub(super) lifecycle: String,
    pub(super) ready: bool,
    pub(super) current_view: Option<String>,
    pub(super) finalized_height: Option<String>,
    pub(super) snapshot_accounts: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ChainResponse {
    pub(super) node_id: u32,
    pub(super) finalized_height: String,
    pub(super) finalized_block_id: String,
    pub(super) blocks: Vec<ChainBlock>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ChainBlock {
    pub(super) block_id: String,
    pub(super) parent_block_id: Option<String>,
    pub(super) height: String,
    pub(super) finalized: bool,
    pub(super) spends: Vec<ChainSpend>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ChainSpend {
    pub(super) tx_id: String,
    pub(super) sender: String,
    pub(super) nonce: String,
}

/// On-demand receipt material embedded in a transaction lookup response.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolvedReceiptJson {
    pub(super) receipts: Vec<ReceiptJson>,
    pub(super) decision_evidence_objects: Vec<EvidenceJson>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReceiptJson {
    pub(super) match_core_borsh: String,
    pub(super) receipt_match_digest: String,
    pub(super) finality_reference_borsh: String,
    pub(super) signer: u32,
    pub(super) signature: String,
    pub(super) evidence_bundle_borsh: String,
    pub(super) diagnostic_ledger_revision: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EvidenceJson {
    pub(super) decision_evidence_id: String,
    pub(super) canonical_borsh: String,
}
