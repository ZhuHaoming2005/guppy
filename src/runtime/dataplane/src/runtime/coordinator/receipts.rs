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

pub(in crate::runtime) fn build_on_demand_receipt(
    context: &ReceiptSigningContext<'_>,
    transaction: &store::StoredTransaction,
    block: &store::StoredFinalizedBlock,
    ledger_revision: u64,
) -> Result<(ReplicaFinalizedReceipt, DecisionEvidence), String> {
    let encoded_record = block
        .certificate
        .as_deref()
        .ok_or_else(|| "finalized block has no finality record".to_owned())?;
    let record = BlockFinalityRecord::decode(encoded_record)?;
    if transaction.block_id != block.block_id || transaction.block_height != block.height {
        return Err("stored transaction projection does not match its compact block".to_owned());
    }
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
    let ancestry_index =
        ancestry_index.ok_or_else(|| "stored block is outside the finality ancestry".to_owned())?;
    let ancestry_header = &record.decision_evidence.logical_ancestry_headers[ancestry_index];
    if ancestry_header.height != block.height
        || ancestry_header.parent_block_id != block.parent_block_id
        || ancestry_header.state_root != block.state_root
        || transaction.position >= ancestry_header.tx_count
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
    let reference_kind = if context.native_proof_policy == ClientNativeProofPolicy::None {
        FinalityReferenceKind::AdapterOnly
    } else if suffix_ids.len() == 1 {
        FinalityReferenceKind::Direct
    } else {
        FinalityReferenceKind::Prefix
    };
    let decision_evidence_id = validated_evidence.id();
    let finality_reference = FinalityReferenceCore {
        reference_kind,
        consensus_position: delivery.consensus_position.clone(),
        decision_identity: delivery.decision_identity,
        delivery_id: crypto::delivery_id(delivery).map_err(|error| error.to_string())?,
        decision_evidence_id,
        ancestry_path_digest: crypto::ancestry_path_digest(suffix_ids)
            .map_err(|error| error.to_string())?,
        native_proof: record
            .decision_evidence
            .native_proof_evidence
            .as_ref()
            .map(|proof| NativeProofRef {
                native_proof_kind: proof.native_proof_kind,
                native_proof_digest: proof.native_proof_digest,
            }),
    };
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
    let signature_digest = crypto::receipt_signature_digest(match_digest, &finality_reference)
        .map_err(|error| error.to_string())?;
    let receipt = ReplicaFinalizedReceipt {
        match_core,
        finality_reference,
        signer: context.node_id,
        signature: context.signing_key.sign(signature_digest.as_bytes()),
        evidence_bundle,
        diagnostic_ledger_revision: ledger_revision,
    };
    Ok((receipt, record.decision_evidence))
}
