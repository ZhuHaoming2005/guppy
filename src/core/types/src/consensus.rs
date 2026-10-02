use crate::{
    BlockHeader, BlockId, ChainId, DecisionEvidenceId, DeliveryBatchId, DeliveryId,
    Ed25519Signature, Epoch, Hash32, MessageId, NodeId, ProtocolId, TxId, ValidationError,
    strict::{Validate, ensure_non_empty},
};
use borsh::{BorshDeserialize, BorshSerialize};
use std::sync::Arc;

/// Encoded `DecisionEvidence` bytes excluding ancestry headers and native proof bytes.
pub const DECISION_EVIDENCE_NATIVE_PROOF_FIXED_BYTES: u64 = 240;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ConsensusPositionKind {
    Slot = 1,
    Chain = 2,
    Control = 3,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ConsensusPosition {
    pub position_kind: ConsensusPositionKind,
    pub instance: u64,
    pub index: u64,
}

impl Validate for ConsensusPosition {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.instance != 0 {
            return Err(ValidationError::Invalid {
                field: "ConsensusPosition.instance",
                reason: "the current consensus protocol permits only instance zero",
            });
        }
        match self.position_kind {
            ConsensusPositionKind::Slot if self.index == 0 => Err(ValidationError::Zero {
                field: "SLOT position index",
            }),
            ConsensusPositionKind::Chain | ConsensusPositionKind::Control if self.index != 0 => {
                Err(ValidationError::Invalid {
                    field: "ConsensusPosition.index",
                    reason: "CHAIN and CONTROL positions use index zero",
                })
            }
            _ => Ok(()),
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum AuthKind {
    Ed25519 = 1,
    PairwiseHmacSha256 = 2,
    /// Authentication is supplied by the point-to-point channel itself.
    /// The protocol message carries no cryptographic authenticator.
    AuthenticatedChannel = 3,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolMessageCore {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub consensus_position: ConsensusPosition,
    pub sender: NodeId,
    pub recipient: Option<NodeId>,
    pub payload_kind: u16,
    pub auth_kind: AuthKind,
    pub payload_hash: Hash32,
}

impl Validate for ProtocolMessageCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_id.0 == 0 {
            return Err(ValidationError::Zero {
                field: "protocol_id",
            });
        }
        self.consensus_position.validate()?;
        if self.payload_kind == 0 {
            return Err(ValidationError::Zero {
                field: "payload kind",
            });
        }
        match (self.auth_kind, self.recipient) {
            (AuthKind::Ed25519, None)
            | (AuthKind::PairwiseHmacSha256 | AuthKind::AuthenticatedChannel, Some(_)) => Ok(()),
            _ => Err(ValidationError::Invalid {
                field: "ProtocolMessageCore.recipient",
                reason: "Ed25519 messages are transferable and point-to-point messages bind a recipient",
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlockValue {
    pub block_id: BlockId,
    pub parent_block_id: BlockId,
    pub height: u64,
}

impl Validate for BlockValue {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.height == 0 {
            return Err(ValidationError::Zero {
                field: "BlockValue.height",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Noop {
    pub slot: u64,
}

impl Validate for Noop {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.slot == 0 {
            return Err(ValidationError::Zero { field: "Noop.slot" });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DecisionValue {
    Block(BlockValue) = 1,
    Noop(Noop) = 2,
}

impl Validate for DecisionValue {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Block(value) => value.validate(),
            Self::Noop(value) => value.validate(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct VerifiedDecisionCore {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub consensus_position: ConsensusPosition,
    pub decision_value: DecisionValue,
}

impl Validate for VerifiedDecisionCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_id.0 == 0 {
            return Err(ValidationError::Invalid {
                field: "VerifiedDecisionCore.protocol_id",
                reason: "zero protocol ID",
            });
        }
        self.consensus_position.validate()?;
        self.decision_value.validate()?;
        match (&self.consensus_position.position_kind, &self.decision_value) {
            (ConsensusPositionKind::Slot, DecisionValue::Noop(noop))
                if noop.slot != self.consensus_position.index =>
            {
                Err(ValidationError::ProjectionMismatch { field: "Noop.slot" })
            }
            (ConsensusPositionKind::Slot, _)
            | (ConsensusPositionKind::Chain, DecisionValue::Block(_)) => Ok(()),
            _ => Err(ValidationError::Invalid {
                field: "VerifiedDecisionCore decision/position",
                reason: "Noop requires a SLOT position and CHAIN positions require a block",
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NativeProofRef {
    pub native_proof_kind: u16,
    pub native_proof_digest: Hash32,
}

impl Validate for NativeProofRef {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.native_proof_kind == 0 {
            Err(ValidationError::Zero {
                field: "native_proof_kind",
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NativeProofEvidence {
    pub native_proof_kind: u16,
    pub native_proof_digest: Hash32,
    pub canonical_proof_bytes: Option<Vec<u8>>,
}

impl Validate for NativeProofEvidence {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.native_proof_kind == 0 {
            return Err(ValidationError::Zero {
                field: "native_proof_kind",
            });
        }
        if let Some(bytes) = &self.canonical_proof_bytes {
            ensure_non_empty(bytes, "canonical_proof_bytes")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DecisionEvidence {
    pub verified_decision_core: VerifiedDecisionCore,
    pub logical_ancestry_headers: Vec<BlockHeader>,
    pub native_proof_evidence: Option<NativeProofEvidence>,
}

impl Validate for DecisionEvidence {
    fn validate(&self) -> Result<(), ValidationError> {
        self.verified_decision_core.validate()?;
        if let Some(proof) = &self.native_proof_evidence {
            proof.validate()?;
        }
        match &self.verified_decision_core.decision_value {
            DecisionValue::Noop(_) if self.logical_ancestry_headers.is_empty() => Ok(()),
            DecisionValue::Noop(_) => Err(ValidationError::Invalid {
                field: "DecisionEvidence.logical_ancestry_headers",
                reason: "Noop evidence has empty ancestry",
            }),
            DecisionValue::Block(head) => {
                let Some(last) = self.logical_ancestry_headers.last() else {
                    return Err(ValidationError::Required {
                        field: "DecisionEvidence.logical_ancestry_headers",
                    });
                };
                if last.height != head.height || last.parent_block_id != head.parent_block_id {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "DecisionEvidence decision head",
                    });
                }
                for pair in self.logical_ancestry_headers.windows(2) {
                    let expected = pair[0].height.checked_add(1).ok_or(
                        ValidationError::ArithmeticOverflow {
                            field: "logical ancestry height",
                        },
                    )?;
                    if pair[1].height != expected {
                        return Err(ValidationError::Invalid {
                            field: "DecisionEvidence.logical_ancestry_headers",
                            reason: "heights must be contiguous and ascending",
                        });
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DeliveryCore {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub consensus_position: ConsensusPosition,
    pub decision_identity: Hash32,
    pub decision_offset: u32,
    pub delivered_value: DecisionValue,
}

impl Validate for DeliveryCore {
    fn validate(&self) -> Result<(), ValidationError> {
        self.consensus_position.validate()?;
        self.delivered_value.validate()?;
        if matches!(self.delivered_value, DecisionValue::Noop(_)) && self.decision_offset != 0 {
            return Err(ValidationError::Invalid {
                field: "DeliveryCore.decision_offset",
                reason: "Noop offset is zero",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FinalityEvidenceBundle {
    pub delivery_core: DeliveryCore,
    pub decision_evidence_id: DecisionEvidenceId,
    pub delivery_ancestry_index: Option<u32>,
}

impl Validate for FinalityEvidenceBundle {
    fn validate(&self) -> Result<(), ValidationError> {
        self.delivery_core.validate()?;
        match (
            &self.delivery_core.delivered_value,
            self.delivery_ancestry_index,
        ) {
            (DecisionValue::Block(_), Some(_)) | (DecisionValue::Noop(_), None) => Ok(()),
            _ => Err(ValidationError::Invalid {
                field: "FinalityEvidenceBundle.delivery_ancestry_index",
                reason: "Block requires an index and Noop forbids one",
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DeliveryBatchCore {
    pub deliveries: Vec<DeliveryCore>,
}

impl Validate for DeliveryBatchCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.deliveries.is_empty() {
            return Err(ValidationError::Required {
                field: "DeliveryBatchCore.deliveries",
            });
        }
        for delivery in &self.deliveries {
            delivery.validate()?;
        }
        let first = &self.deliveries[0];
        for delivery in &self.deliveries[1..] {
            if delivery.chain_id != first.chain_id
                || delivery.genesis_hash != first.genesis_hash
                || delivery.protocol_id != first.protocol_id
                || delivery.epoch != first.epoch
                || delivery.membership_hash != first.membership_hash
                || delivery.consensus_position != first.consensus_position
                || delivery.decision_identity != first.decision_identity
            {
                return Err(ValidationError::ProjectionMismatch {
                    field: "DeliveryBatchCore common decision domain",
                });
            }
        }
        let noop_count = self
            .deliveries
            .iter()
            .filter(|delivery| matches!(delivery.delivered_value, DecisionValue::Noop(_)))
            .count();
        if noop_count != 0 && (noop_count != 1 || self.deliveries.len() != 1) {
            return Err(ValidationError::Invalid {
                field: "DeliveryBatchCore.deliveries",
                reason: "Noop is a singleton and cannot mix with blocks",
            });
        }
        for pair in self.deliveries.windows(2) {
            let (DecisionValue::Block(left), DecisionValue::Block(right)) =
                (&pair[0].delivered_value, &pair[1].delivered_value)
            else {
                continue;
            };
            let next_height =
                left.height
                    .checked_add(1)
                    .ok_or(ValidationError::ArithmeticOverflow {
                        field: "DeliveryBatchCore block height",
                    })?;
            let previous_offset = pair[1].decision_offset.checked_add(1).ok_or(
                ValidationError::ArithmeticOverflow {
                    field: "DeliveryBatchCore decision offset",
                },
            )?;
            if right.height != next_height || pair[0].decision_offset != previous_offset {
                return Err(ValidationError::Invalid {
                    field: "DeliveryBatchCore.deliveries",
                    reason: "block height ascends while decision offset descends by one",
                });
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DeliveryBatchEvidence {
    pub delivery_batch_id: DeliveryBatchId,
    pub decision_evidence_id: DecisionEvidenceId,
    pub evidence_bundles: Vec<FinalityEvidenceBundle>,
}

impl Validate for DeliveryBatchEvidence {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.evidence_bundles.is_empty() {
            return Err(ValidationError::Required {
                field: "DeliveryBatchEvidence.evidence_bundles",
            });
        }
        for bundle in &self.evidence_bundles {
            bundle.validate()?;
            if bundle.decision_evidence_id != self.decision_evidence_id {
                return Err(ValidationError::ProjectionMismatch {
                    field: "DeliveryBatchEvidence.decision_evidence_id",
                });
            }
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum FinalityReferenceKind {
    Direct = 1,
    Prefix = 2,
    AdapterOnly = 3,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FinalityReferenceCore {
    pub reference_kind: FinalityReferenceKind,
    pub consensus_position: ConsensusPosition,
    pub decision_identity: Hash32,
    pub delivery_id: DeliveryId,
    pub decision_evidence_id: DecisionEvidenceId,
    pub ancestry_path_digest: Hash32,
    pub native_proof: Option<NativeProofRef>,
}

impl Validate for FinalityReferenceCore {
    fn validate(&self) -> Result<(), ValidationError> {
        self.consensus_position.validate()?;
        if let Some(proof) = &self.native_proof {
            proof.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ReceiptMatchCore {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub membership_hash: Hash32,
    pub tx_id: TxId,
    pub block_id: BlockId,
    pub block_height: u64,
    pub tx_index: u32,
    pub execution_result_code: u8,
    pub execution_result_digest: Hash32,
    pub state_root: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
}

impl Validate for ReceiptMatchCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.block_height == 0 {
            return Err(ValidationError::Zero {
                field: "ReceiptMatchCore.block_height",
            });
        }
        if self.execution_result_code != 0 {
            return Err(ValidationError::UnknownDiscriminant {
                field: "ReceiptMatchCore.execution_result_code",
                value: u64::from(self.execution_result_code),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ReplicaFinalizedReceipt {
    pub match_core: ReceiptMatchCore,
    pub finality_reference: FinalityReferenceCore,
    pub signer: NodeId,
    pub signature: Ed25519Signature,
    pub evidence_bundle: FinalityEvidenceBundle,
    pub diagnostic_ledger_revision: u64,
}

impl Validate for ReplicaFinalizedReceipt {
    fn validate(&self) -> Result<(), ValidationError> {
        self.match_core.validate()?;
        self.finality_reference.validate()?;
        self.evidence_bundle.validate()?;
        if self.finality_reference.consensus_position
            != self.evidence_bundle.delivery_core.consensus_position
            || self.finality_reference.decision_identity
                != self.evidence_bundle.delivery_core.decision_identity
            || self.finality_reference.decision_evidence_id
                != self.evidence_bundle.decision_evidence_id
        {
            return Err(ValidationError::ProjectionMismatch {
                field: "ReplicaFinalizedReceipt finality reference",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ResolvedReceiptSet {
    pub receipts: Vec<ReplicaFinalizedReceipt>,
    pub decision_evidence_objects: Vec<DecisionEvidence>,
}

impl Validate for ResolvedReceiptSet {
    fn validate(&self) -> Result<(), ValidationError> {
        for receipt in &self.receipts {
            receipt.validate()?;
        }
        for evidence in &self.decision_evidence_objects {
            evidence.validate()?;
        }
        // Exact canonical ordering is by a derived receipt-match digest.  It is
        // enforced by crypto, where that digest can be recomputed without
        // introducing a dependency cycle into this foundational crate.
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PayloadDescriptor {
    pub kind: u16,
    pub max_bytes: u32,
    pub max_nesting: u16,
    pub auth_kind: AuthKind,
    pub quorum_countable: bool,
    pub object_ref_extractor_kind: u8,
}

impl Validate for PayloadDescriptor {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.kind == 0 || self.max_bytes == 0 || self.max_nesting == 0 {
            return Err(ValidationError::Zero {
                field: "PayloadDescriptor non-zero fields",
            });
        }
        if self.object_ref_extractor_kind > 1 {
            return Err(ValidationError::UnknownDiscriminant {
                field: "object_ref_extractor_kind",
                value: u64::from(self.object_ref_extractor_kind),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NativeProofDescriptor {
    pub native_proof_kind: u16,
    pub max_proof_bytes: u32,
    pub max_nesting: u16,
}

impl Validate for NativeProofDescriptor {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.native_proof_kind == 0 || self.max_proof_bytes == 0 || self.max_nesting == 0 {
            Err(ValidationError::Zero {
                field: "NativeProofDescriptor fields",
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolMessage {
    pub message_id: MessageId,
    pub core: ProtocolMessageCore,
    pub payload_borsh: Arc<[u8]>,
    pub auth_tag: Vec<u8>,
}

impl Validate for ProtocolMessage {
    fn validate(&self) -> Result<(), ValidationError> {
        self.core.validate()?;
        ensure_non_empty(&self.payload_borsh, "ProtocolMessage.payload_borsh")?;
        let expected = match self.core.auth_kind {
            AuthKind::Ed25519 => 64,
            AuthKind::PairwiseHmacSha256 => 32,
            AuthKind::AuthenticatedChannel => 0,
        };
        if self.auth_tag.len() != expected {
            return Err(ValidationError::Invalid {
                field: "ProtocolMessage.auth_tag",
                reason: "authentication tag has the wrong fixed length",
            });
        }
        Ok(())
    }
}
