//! On-demand receipts over finalized store projections.

use super::{
    BlockFinalityRecord, BlockValue, ClientNativeProofPolicy, DecisionEvidence, DecisionValue,
    DeliveryBatchCore, DeliveryCore, FinalityEvidenceBundle, FinalityReferenceCore,
    FinalityReferenceKind, FinalizedCursor, Head, NativeProofRef, NodeId, NonZeroU64,
    ReceiptMatchCore, ReplicaFinalizedReceipt, Result,
};

pub(in crate::runtime) fn delivered_slots(
    core: &DeliveryBatchCore,
    expected: FinalizedCursor,
    new_head: Head,
) -> Result<NonZeroU64, String> {
    let first = core
        .deliveries
        .first()
        .ok_or_else(|| "empty delivery batch".to_owned())?;
    let candidate = match &first.delivered_value {
        DecisionValue::Noop(noop) => noop.slot,
        DecisionValue::Block(_) => first.consensus_position.index.max(new_head.height),
    };
    let target = candidate.max(
        expected
            .last_contiguous_slot
            .checked_add(1)
            .ok_or_else(|| "delivery slot overflow".to_owned())?,
    );
    NonZeroU64::new(
        target
            .checked_sub(expected.last_contiguous_slot)
            .ok_or_else(|| "delivery slot moved backwards".to_owned())?,
    )
    .ok_or_else(|| "delivery finalized zero slots".to_owned())
}

pub(in crate::runtime) struct ReceiptSigningContext<'a> {
    pub(in crate::runtime) node_id: NodeId,
    pub(in crate::runtime) signing_key: &'a crypto::Ed25519KeyPair,
    pub(in crate::runtime) native_proof_policy: ClientNativeProofPolicy,
}

pub(super) struct PreparedReceiptBlock {
    pub(super) block: store::StoredFinalizedBlock,
    pub(super) native_proof_policy: ClientNativeProofPolicy,
    evidence: DecisionEvidence,
    bundle: FinalityEvidenceBundle,
    reference: FinalityReferenceCore,
    tx_count: u32,
    pub(super) permit: Option<super::BytePermit>,
}

impl PreparedReceiptBlock {
    pub(super) fn new(
        block: store::StoredFinalizedBlock,
        native_proof_policy: ClientNativeProofPolicy,
    ) -> Result<Self, String> {
        let encoded_record = block
            .certificate
            .as_deref()
            .ok_or_else(|| "finalized block has no finality record".to_owned())?;
        let record = BlockFinalityRecord::decode(encoded_record)?;
        let validated_evidence = crypto::ValidatedDecisionEvidence::new(&record.decision_evidence)
            .map_err(|error| error.to_string())?;
        if record.evidence_bundle.decision_evidence_id != validated_evidence.id() {
            return Err("certificate decision evidence ID does not match its bundle".to_owned());
        }
        validated_evidence
            .validate_delivery(
                &record.evidence_bundle.delivery_core,
                record.evidence_bundle.delivery_ancestry_index,
            )
            .map_err(|error| error.to_string())?;
        let decision = &record.decision_evidence.verified_decision_core;
        let DecisionValue::Block(_) = &decision.decision_value else {
            return Err("block finality record points to a no-op decision".to_owned());
        };
        let mut ancestry_ids =
            Vec::with_capacity(record.decision_evidence.logical_ancestry_headers.len());
        let mut ancestry_index = None;
        for (index, header) in record
            .decision_evidence
            .logical_ancestry_headers
            .iter()
            .enumerate()
        {
            let ancestry_block_id = crypto::block_id(header).map_err(|error| error.to_string())?;
            if ancestry_block_id == block.block_id {
                ancestry_index = Some(index);
            }
            ancestry_ids.push(ancestry_block_id);
        }
        let ancestry_index = ancestry_index
            .ok_or_else(|| "stored block is outside the finality ancestry".to_owned())?;
        let ancestry_header = &record.decision_evidence.logical_ancestry_headers[ancestry_index];
        if ancestry_header.height != block.height
            || ancestry_header.parent_block_id != block.parent_block_id
            || ancestry_header.state_root != block.state_root
        {
            return Err(
                "certificate ancestry header differs from the compact block/transaction projection"
                    .to_owned(),
            );
        }
        let suffix_ids = ancestry_ids
            .get(ancestry_index..)
            .ok_or_else(|| "delivery ancestry index is outside decision evidence".to_owned())?;
        // Single-block evidence naturally has offset zero; ancestry evidence uses
        // distance from its decision head. The validated evidence fixes the shape.
        let expected_offset = u32::try_from(suffix_ids.len() - 1)
            .map_err(|_| "certificate ancestry suffix exceeds u32".to_owned())?;
        let delivery = DeliveryCore {
            chain_id: decision.chain_id,
            genesis_hash: decision.genesis_hash,
            protocol_id: decision.protocol_id,
            epoch: decision.epoch,
            membership_hash: decision.membership_hash,
            consensus_position: decision.consensus_position.clone(),
            decision_identity: crypto::decision_identity(decision)
                .map_err(|error| error.to_string())?,
            decision_offset: expected_offset,
            delivered_value: DecisionValue::Block(BlockValue {
                block_id: block.block_id,
                parent_block_id: block.parent_block_id,
                height: block.height,
            }),
        };
        let delivery_ancestry_index = Some(
            u32::try_from(ancestry_index)
                .map_err(|_| "delivery ancestry index exceeds u32".to_owned())?,
        );
        validated_evidence
            .validate_delivery(&delivery, delivery_ancestry_index)
            .map_err(|error| error.to_string())?;
        let evidence_bundle = FinalityEvidenceBundle {
            delivery_core: delivery,
            decision_evidence_id: validated_evidence.id(),
            delivery_ancestry_index,
        };
        let delivery = &evidence_bundle.delivery_core;
        let reference_kind = if native_proof_policy == ClientNativeProofPolicy::None {
            FinalityReferenceKind::AdapterOnly
        } else if suffix_ids.len() == 1 {
            FinalityReferenceKind::Direct
        } else {
            FinalityReferenceKind::Prefix
        };
        let decision_evidence_id = validated_evidence.id();
        let finality_reference =
            FinalityReferenceCore {
                reference_kind,
                consensus_position: delivery.consensus_position.clone(),
                decision_identity: delivery.decision_identity,
                delivery_id: crypto::delivery_id(delivery).map_err(|error| error.to_string())?,
                decision_evidence_id,
                ancestry_path_digest: crypto::ancestry_path_digest(suffix_ids)
                    .map_err(|error| error.to_string())?,
                native_proof: record.decision_evidence.native_proof_evidence.as_ref().map(
                    |proof| NativeProofRef {
                        native_proof_kind: proof.native_proof_kind,
                        native_proof_digest: proof.native_proof_digest,
                    },
                ),
            };
        let tx_count = ancestry_header.tx_count;
        Ok(Self {
            block,
            native_proof_policy,
            evidence: record.decision_evidence,
            bundle: evidence_bundle,
            reference: finality_reference,
            tx_count,
            permit: None,
        })
    }

    pub(super) fn retained_cache_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(2 * std::mem::size_of::<usize>())
            .saturating_add(self.block.certificate.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                self.evidence
                    .logical_ancestry_headers
                    .capacity()
                    .saturating_mul(std::mem::size_of::<types::BlockHeader>()),
            )
            .saturating_add(
                self.evidence
                    .native_proof_evidence
                    .as_ref()
                    .and_then(|proof| proof.canonical_proof_bytes.as_ref())
                    .map_or(0, Vec::capacity),
            )
    }

    pub(super) fn build(
        &self,
        context: &ReceiptSigningContext<'_>,
        transaction: &store::StoredTransaction,
        ledger_revision: u64,
    ) -> Result<(ReplicaFinalizedReceipt, DecisionEvidence), String> {
        let block = &self.block;
        if transaction.block_id != block.block_id
            || transaction.block_height != block.height
            || transaction.position >= self.tx_count
            || context.native_proof_policy != self.native_proof_policy
        {
            return Err(
                "stored transaction projection does not match its compact block".to_owned(),
            );
        }
        let delivery = &self.bundle.delivery_core;
        let match_core = ReceiptMatchCore {
            chain_id: delivery.chain_id,
            genesis_hash: delivery.genesis_hash,
            membership_hash: delivery.membership_hash,
            tx_id: transaction.tx_id,
            block_id: block.block_id,
            block_height: block.height,
            tx_index: transaction.position,
            execution_result_code: transaction.execution_result_code,
            execution_result_digest: transaction.execution_result_digest,
            state_root: block.state_root,
            protocol_id: delivery.protocol_id,
            epoch: delivery.epoch,
        };
        let match_digest =
            crypto::receipt_match_digest(&match_core).map_err(|error| error.to_string())?;
        let signature_digest = crypto::receipt_signature_digest(match_digest, &self.reference)
            .map_err(|error| error.to_string())?;
        let receipt = ReplicaFinalizedReceipt {
            match_core,
            finality_reference: self.reference.clone(),
            signer: context.node_id,
            signature: context.signing_key.sign(signature_digest.as_bytes()),
            evidence_bundle: self.bundle.clone(),
            diagnostic_ledger_revision: ledger_revision,
        };
        Ok((receipt, self.evidence.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_receipts_recheck_transaction_and_use_current_signer_and_revision() {
        let first = types::BlockHeader {
            chain_id: types::ChainId([1; 32]),
            genesis_hash: types::Hash32([2; 32]),
            epoch: 0,
            height: 1,
            parent_block_id: types::BlockId([3; 32]),
            tx_count: 2,
            tx_root: types::Hash32([4; 32]),
            state_root: types::Hash32([5; 32]),
            body_bytes: 4,
        };
        let first_id = crypto::block_id(&first).unwrap();
        let head = types::BlockHeader {
            height: 2,
            parent_block_id: first_id,
            ..first.clone()
        };
        let decision = types::VerifiedDecisionCore {
            chain_id: first.chain_id,
            genesis_hash: first.genesis_hash,
            protocol_id: types::ProtocolId(1),
            epoch: types::Epoch(0),
            membership_hash: types::Hash32([6; 32]),
            consensus_position: types::ConsensusPosition {
                position_kind: types::ConsensusPositionKind::Slot,
                instance: 0,
                index: 2,
            },
            decision_value: DecisionValue::Block(BlockValue {
                block_id: crypto::block_id(&head).unwrap(),
                parent_block_id: first_id,
                height: 2,
            }),
        };
        let evidence = DecisionEvidence {
            verified_decision_core: decision.clone(),
            logical_ancestry_headers: vec![first.clone(), head],
            native_proof_evidence: None,
        };
        let delivery = DeliveryCore {
            chain_id: decision.chain_id,
            genesis_hash: decision.genesis_hash,
            protocol_id: decision.protocol_id,
            epoch: decision.epoch,
            membership_hash: decision.membership_hash,
            consensus_position: decision.consensus_position.clone(),
            decision_identity: crypto::decision_identity(&decision).unwrap(),
            decision_offset: 1,
            delivered_value: DecisionValue::Block(BlockValue {
                block_id: first_id,
                parent_block_id: first.parent_block_id,
                height: 1,
            }),
        };
        let record = BlockFinalityRecord::for_delivery(
            crypto::ValidatedDecisionEvidence::new(&evidence).unwrap(),
            &delivery,
        )
        .unwrap();
        let block = store::StoredFinalizedBlock {
            block_id: first_id,
            height: 1,
            parent_block_id: first.parent_block_id,
            state_root: first.state_root,
            certificate: Some(record.encode().unwrap()),
        };
        let prepared =
            PreparedReceiptBlock::new(block.clone(), ClientNativeProofPolicy::None).unwrap();
        let transaction = store::StoredTransaction {
            tx_id: types::TxId([7; 32]),
            block_id: first_id,
            block_height: 1,
            position: 0,
            execution_result_code: types::EXECUTION_SUCCESS,
            execution_result_digest: types::Hash32([8; 32]),
        };
        for (seed, revision) in [(9, 11), (10, 12)] {
            let key = crypto::Ed25519KeyPair::from_seed([seed; 32]).unwrap();
            let context = ReceiptSigningContext {
                node_id: NodeId(u32::from(seed)),
                signing_key: &key,
                native_proof_policy: ClientNativeProofPolicy::None,
            };
            let (receipt, returned) = prepared.build(&context, &transaction, revision).unwrap();
            assert_eq!(receipt.signer, context.node_id);
            assert_eq!(receipt.diagnostic_ledger_revision, revision);
            assert_eq!(returned, evidence);
            assert_eq!(receipt.evidence_bundle.delivery_core, delivery);
            let digest = crypto::receipt_signature_digest(
                crypto::receipt_match_digest(&receipt.match_core).unwrap(),
                &receipt.finality_reference,
            )
            .unwrap();
            assert_eq!(receipt.signature, key.sign(digest.as_bytes()));
            assert!(
                prepared
                    .build(
                        &context,
                        &store::StoredTransaction {
                            position: first.tx_count,
                            ..transaction.clone()
                        },
                        revision
                    )
                    .is_err()
            );
            assert!(
                prepared
                    .build(
                        &context,
                        &store::StoredTransaction {
                            block_height: 2,
                            ..transaction.clone()
                        },
                        revision
                    )
                    .is_err()
            );
        }
        assert!(
            PreparedReceiptBlock::new(
                store::StoredFinalizedBlock {
                    state_root: types::Hash32([0; 32]),
                    ..block
                },
                ClientNativeProofPolicy::None
            )
            .is_err()
        );
    }
}
