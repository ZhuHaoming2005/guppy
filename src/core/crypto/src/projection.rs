use crate::{
    CryptoError, PairwiseMacKey, ancestry_path_digest, block_id, decision_evidence_id,
    decision_identity, delivery_id, execution_result_digest, handshake_step_digest,
    membership_hash, native_proof_digest, p2p_session_id, protocol_manifest_hash,
    receipt_match_digest, receipt_signature_digest, sparse_state_root, transaction_id, tx_root,
    validate_x25519_public_key, verify_ed25519, verify_transaction_signature,
};
use std::collections::{BTreeMap, BTreeSet};
use types::{
    AcceptHelloCore, AuthKind, BlockId, Committee, DecisionEvidence, DecisionEvidenceId,
    DecisionValue, DeliveryCore, DeliveryId, DialHelloCore, Ed25519PublicKey, Ed25519Signature,
    ExecutionResultCore, FinalityEvidenceBundle, FinalityReferenceKind, FinishCore, FullBlock,
    GenesisContext, HandshakeCore, Hash32, Member, MessageId, ReceiptMatchCore,
    ReplicaFinalizedReceipt, ResolvedReceiptSet, SessionAckCore, SessionId, Validate,
    VerifiedDecisionCore,
};

pub fn validate_genesis_context(context: &GenesisContext) -> Result<Hash32, CryptoError> {
    context.validate()?;
    for member in &context.committee.members {
        validate_x25519_public_key(&member.x25519_public_key)?;
    }
    if membership_hash(&context.committee)? != context.genesis.membership_hash
        || protocol_manifest_hash(&context.manifest)? != context.genesis.protocol_manifest_hash
        || sparse_state_root(&context.genesis.initial_accounts)?
            != context.genesis.initial_state_root
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    crate::genesis_hash(&context.genesis)
}

pub fn validate_full_block(block: &FullBlock) -> Result<BlockId, CryptoError> {
    block.validate()?;
    let mut transaction_ids = Vec::with_capacity(block.body.0.len());
    let mut unique_ids = BTreeSet::new();
    for transaction in &block.body.0 {
        if transaction.unsigned.chain_id != block.header.chain_id {
            return Err(CryptoError::ProjectionMismatch);
        }
        verify_transaction_signature(transaction)?;
        let id = transaction_id(transaction)?;
        if !unique_ids.insert(id) {
            return Err(CryptoError::DuplicateTransaction);
        }
        transaction_ids.push(id);
    }
    if tx_root(&transaction_ids)? != block.header.tx_root {
        return Err(CryptoError::ProjectionMismatch);
    }
    block_id(&block.header)
}

/// A full block which has passed structural, transaction-signature, root and
/// block-ID validation and can be reused for multiple receipt projections.
///
/// The borrowed block cannot be mutated while this capability is alive, so a
/// caller may validate every transaction projection without repeating the
/// expensive whole-block checks.
#[derive(Debug)]
pub struct ValidatedReceiptBlock<'a> {
    block: &'a FullBlock,
    block_id: BlockId,
}

impl<'a> ValidatedReceiptBlock<'a> {
    /// Validates a block once and returns a receipt-projection capability.
    pub fn new(block: &'a FullBlock) -> Result<Self, CryptoError> {
        Ok(Self {
            block,
            block_id: validate_full_block(block)?,
        })
    }

    #[must_use]
    pub const fn block_id(&self) -> BlockId {
        self.block_id
    }

    /// Checks one transaction/result projection against the already validated
    /// immutable block.
    pub fn validate_transaction(
        &self,
        match_core: &ReceiptMatchCore,
        result: &ExecutionResultCore,
    ) -> Result<(), CryptoError> {
        validate_receipt_transaction_projection(match_core, self.block, self.block_id, result)
    }
}

pub fn validate_decision_evidence(
    evidence: &DecisionEvidence,
) -> Result<DecisionEvidenceId, CryptoError> {
    validate_decision_evidence_inner(evidence, true, |_| {})
}

/// Immutable capability proving that one decision-evidence object has already
/// passed the authoritative validation path.
#[derive(Clone)]
pub struct ValidatedDecisionEvidence<'a> {
    evidence: &'a DecisionEvidence,
    id: DecisionEvidenceId,
    ancestry_ids: Vec<BlockId>,
}

impl<'a> ValidatedDecisionEvidence<'a> {
    /// Validates the evidence once and binds the resulting content ID to the
    /// borrowed immutable object.
    pub fn new(evidence: &'a DecisionEvidence) -> Result<Self, CryptoError> {
        let mut ancestry_ids = Vec::with_capacity(evidence.logical_ancestry_headers.len());
        let id = validate_decision_evidence_inner(evidence, true, |id| ancestry_ids.push(id))?;
        Ok(Self {
            evidence,
            id,
            ancestry_ids,
        })
    }

    /// Returns the validated content ID without rehashing the evidence.
    #[must_use]
    pub const fn id(&self) -> DecisionEvidenceId {
        self.id
    }

    /// Borrows the validated evidence object.
    #[must_use]
    pub const fn evidence(&self) -> &'a DecisionEvidence {
        self.evidence
    }

    /// Block IDs computed while validating the immutable ancestry, oldest first.
    #[must_use]
    pub fn ancestry_ids(&self) -> &[BlockId] {
        &self.ancestry_ids
    }

    /// Checks one delivery projection against the already-validated decision
    /// without rescanning or rehashing the shared evidence object.
    pub fn validate_delivery(
        &self,
        delivery: &DeliveryCore,
        ancestry_index: Option<u32>,
    ) -> Result<DeliveryId, CryptoError> {
        validate_delivery_projection(delivery, self.evidence, &self.ancestry_ids, ancestry_index)
    }

    /// Checks one replica signature and all receipt bindings without
    /// revalidating the immutable evidence shared by the receipt set.
    pub fn validate_receipt(
        &self,
        receipt: &ReplicaFinalizedReceipt,
        signer: &Member,
    ) -> Result<Hash32, CryptoError> {
        validate_replica_receipt_projection(
            receipt,
            self.evidence,
            self.id,
            &self.ancestry_ids,
            signer,
        )
    }
}

/// Immutable evidence whose common structure and content ID have been checked.
///
/// This is not authoritative native-proof validation. Receipt clients must
/// still apply their native-proof policy; ledger and recovery code must use
/// [`ValidatedDecisionEvidence`] instead.
#[derive(Clone)]
pub struct ValidatedDecisionEvidenceStructure<'a> {
    evidence: &'a DecisionEvidence,
    id: DecisionEvidenceId,
    ancestry_ids: Vec<BlockId>,
}

impl<'a> ValidatedDecisionEvidenceStructure<'a> {
    pub fn new(evidence: &'a DecisionEvidence) -> Result<Self, CryptoError> {
        let mut ancestry_ids = Vec::with_capacity(evidence.logical_ancestry_headers.len());
        let id = validate_decision_evidence_inner(evidence, false, |id| ancestry_ids.push(id))?;
        Ok(Self {
            evidence,
            id,
            ancestry_ids,
        })
    }

    #[must_use]
    pub const fn id(&self) -> DecisionEvidenceId {
        self.id
    }

    #[must_use]
    pub const fn evidence(&self) -> &'a DecisionEvidence {
        self.evidence
    }

    /// Verifies the signature and every per-receipt binding, including native
    /// proof references, against the already checked common evidence.
    pub fn validate_receipt(
        &self,
        receipt: &ReplicaFinalizedReceipt,
        signer: &Member,
    ) -> Result<Hash32, CryptoError> {
        validate_replica_receipt_projection(
            receipt,
            self.evidence,
            self.id,
            &self.ancestry_ids,
            signer,
        )
    }
}

/// Validates the common decision/evidence projection without treating native
/// proof bytes as authoritative.
///
/// This is the client-side structural layer for protocols whose native proof
/// policy is `OPTIONAL_VERIFY`. It still content-addresses the complete
/// evidence object, including the claimed proof kind, digest, and bytes. The
/// caller must evaluate those proof fields independently and apply the active
/// client proof policy. Authoritative ledger and recovery paths must continue
/// to use [`validate_decision_evidence`].
pub fn validate_decision_evidence_structure(
    evidence: &DecisionEvidence,
) -> Result<DecisionEvidenceId, CryptoError> {
    validate_decision_evidence_inner(evidence, false, |_| {})
}

fn validate_decision_evidence_inner(
    evidence: &DecisionEvidence,
    verify_native_proof_digest: bool,
    mut record_block: impl FnMut(BlockId),
) -> Result<DecisionEvidenceId, CryptoError> {
    evidence.validate()?;
    let decision = &evidence.verified_decision_core;
    match &decision.decision_value {
        DecisionValue::Noop(_) => {}
        DecisionValue::Block(head) => {
            let mut previous_id = None;
            for header in &evidence.logical_ancestry_headers {
                if header.chain_id != decision.chain_id
                    || header.genesis_hash != decision.genesis_hash
                    || header.epoch != decision.epoch.0
                {
                    return Err(CryptoError::ProjectionMismatch);
                }
                let current_id = block_id(header)?;
                if let Some(parent_id) = previous_id
                    && header.parent_block_id != parent_id
                {
                    return Err(CryptoError::ProjectionMismatch);
                }
                previous_id = Some(current_id);
                record_block(current_id);
            }
            if previous_id != Some(head.block_id) {
                return Err(CryptoError::ProjectionMismatch);
            }
        }
    }
    if verify_native_proof_digest
        && let Some(proof) = &evidence.native_proof_evidence
        && let Some(bytes) = &proof.canonical_proof_bytes
    {
        let computed = native_proof_digest(
            decision.protocol_id,
            decision.epoch,
            proof.native_proof_kind,
            bytes,
        )?;
        if computed != proof.native_proof_digest {
            return Err(CryptoError::ProjectionMismatch);
        }
    }
    decision_evidence_id(evidence)
}

fn validate_delivery_projection(
    delivery: &DeliveryCore,
    evidence: &DecisionEvidence,
    ancestry_ids: &[BlockId],
    ancestry_index: Option<u32>,
) -> Result<DeliveryId, CryptoError> {
    delivery.validate()?;
    let decision = &evidence.verified_decision_core;
    if !same_decision_domain(delivery, decision)
        || delivery.decision_identity != decision_identity(decision)?
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    match (&delivery.delivered_value, &decision.decision_value) {
        (DecisionValue::Noop(delivered), DecisionValue::Noop(decided)) => {
            if delivered != decided || ancestry_index.is_some() || delivery.decision_offset != 0 {
                return Err(CryptoError::ProjectionMismatch);
            }
        }
        (DecisionValue::Block(delivered), DecisionValue::Block(head)) => {
            let index = usize::try_from(ancestry_index.ok_or(CryptoError::ProjectionMismatch)?)
                .map_err(|_| CryptoError::ArithmeticOverflow("delivery ancestry index"))?;
            let header = evidence
                .logical_ancestry_headers
                .get(index)
                .ok_or(CryptoError::ProjectionMismatch)?;
            if ancestry_ids.get(index) != Some(&delivered.block_id)
                || delivered.parent_block_id != header.parent_block_id
                || delivered.height != header.height
            {
                return Err(CryptoError::ProjectionMismatch);
            }
            let expected_offset = u32::try_from(
                head.height
                    .checked_sub(delivered.height)
                    .ok_or(CryptoError::ProjectionMismatch)?,
            )
            .map_err(|_| CryptoError::ArithmeticOverflow("decision offset"))?;
            if delivery.decision_offset != expected_offset {
                return Err(CryptoError::ProjectionMismatch);
            }
        }
        _ => return Err(CryptoError::ProjectionMismatch),
    }
    delivery_id(delivery)
}

fn validate_finality_evidence_projection(
    bundle: &FinalityEvidenceBundle,
    evidence: &DecisionEvidence,
    evidence_id: DecisionEvidenceId,
    ancestry_ids: &[BlockId],
) -> Result<DeliveryId, CryptoError> {
    bundle.validate()?;
    if bundle.decision_evidence_id != evidence_id {
        return Err(CryptoError::ProjectionMismatch);
    }
    validate_delivery_projection(
        &bundle.delivery_core,
        evidence,
        ancestry_ids,
        bundle.delivery_ancestry_index,
    )
}

pub fn validate_replica_receipt(
    receipt: &ReplicaFinalizedReceipt,
    evidence: &DecisionEvidence,
    signer: &Member,
) -> Result<Hash32, CryptoError> {
    ValidatedDecisionEvidence::new(evidence)?.validate_receipt(receipt, signer)
}

/// Validates a post-finalization receipt's common evidence projection and
/// replica signature without making native proof bytes acceptance-critical.
///
/// Proof references must still be absent on both sides or match exactly. The
/// proof bytes, digest, canonical encoding, and protocol certificate are left
/// to the caller's independent native-proof diagnostic. Authoritative ledger
/// and recovery paths must use [`validate_replica_receipt`].
pub fn validate_replica_receipt_structure(
    receipt: &ReplicaFinalizedReceipt,
    evidence: &DecisionEvidence,
    signer: &Member,
) -> Result<Hash32, CryptoError> {
    ValidatedDecisionEvidenceStructure::new(evidence)?.validate_receipt(receipt, signer)
}

fn validate_replica_receipt_projection(
    receipt: &ReplicaFinalizedReceipt,
    evidence: &DecisionEvidence,
    evidence_id: DecisionEvidenceId,
    ancestry_ids: &[BlockId],
    signer: &Member,
) -> Result<Hash32, CryptoError> {
    receipt.validate()?;
    if signer.node_id != receipt.signer {
        return Err(CryptoError::UnknownSigner(receipt.signer));
    }
    let delivery_id = validate_finality_evidence_projection(
        &receipt.evidence_bundle,
        evidence,
        evidence_id,
        ancestry_ids,
    )?;
    if receipt.finality_reference.delivery_id != delivery_id
        || receipt.finality_reference.decision_evidence_id != evidence_id
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    validate_receipt_domain(receipt, evidence)?;

    let index = usize::try_from(
        receipt
            .evidence_bundle
            .delivery_ancestry_index
            .ok_or(CryptoError::ProjectionMismatch)?,
    )
    .map_err(|_| CryptoError::ArithmeticOverflow("receipt ancestry index"))?;
    let suffix_ids = ancestry_ids
        .get(index..)
        .ok_or(CryptoError::ProjectionMismatch)?;
    if suffix_ids.is_empty()
        || ancestry_path_digest(suffix_ids)? != receipt.finality_reference.ancestry_path_digest
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    match receipt.finality_reference.reference_kind {
        FinalityReferenceKind::Direct if suffix_ids.len() != 1 => {
            return Err(CryptoError::ProjectionMismatch);
        }
        FinalityReferenceKind::Prefix if suffix_ids.is_empty() => {
            return Err(CryptoError::ProjectionMismatch);
        }
        _ => {}
    }
    let proof_ref = receipt.finality_reference.native_proof.as_ref();
    let proof_evidence = evidence.native_proof_evidence.as_ref();
    match (proof_ref, proof_evidence) {
        (None, None) => {}
        (Some(reference), Some(proof))
            if reference.native_proof_kind == proof.native_proof_kind
                && reference.native_proof_digest == proof.native_proof_digest => {}
        _ => return Err(CryptoError::ProjectionMismatch),
    }
    if matches!(
        receipt.finality_reference.reference_kind,
        FinalityReferenceKind::AdapterOnly
    ) && proof_ref.is_some()
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    let match_digest = receipt_match_digest(&receipt.match_core)?;
    let signature_digest = receipt_signature_digest(match_digest, &receipt.finality_reference)?;
    verify_ed25519(
        &signer.ed25519_public_key,
        signature_digest.as_bytes(),
        &receipt.signature,
    )?;
    Ok(match_digest)
}

pub fn validate_resolved_receipt_set(
    resolved: &ResolvedReceiptSet,
    committee: &Committee,
) -> Result<(), CryptoError> {
    resolved.validate()?;
    committee.validate()?;
    let members: BTreeMap<_, _> = committee
        .members
        .iter()
        .map(|member| (member.node_id, member))
        .collect();
    let expected_membership_hash = membership_hash(committee)?;
    let mut evidence_by_id = BTreeMap::new();
    let mut previous_evidence_id = None;
    for evidence in &resolved.decision_evidence_objects {
        if evidence.verified_decision_core.chain_id != committee.chain_id
            || evidence.verified_decision_core.epoch != committee.epoch
            || evidence.verified_decision_core.membership_hash != expected_membership_hash
        {
            return Err(CryptoError::ProjectionMismatch);
        }
        let validated = ValidatedDecisionEvidence::new(evidence)?;
        let id = validated.id();
        if previous_evidence_id.is_some_and(|previous| previous >= id)
            || evidence_by_id.insert(id, validated).is_some()
        {
            return Err(CryptoError::ProjectionMismatch);
        }
        previous_evidence_id = Some(id);
    }
    let mut previous_receipt_key = None;
    for receipt in &resolved.receipts {
        let evidence = evidence_by_id
            .get(&receipt.evidence_bundle.decision_evidence_id)
            .ok_or(CryptoError::ProjectionMismatch)?;
        let signer = members
            .get(&receipt.signer)
            .ok_or(CryptoError::UnknownSigner(receipt.signer))?;
        let digest = evidence.validate_receipt(receipt, signer)?;
        let key = (digest, receipt.signer);
        if previous_receipt_key.is_some_and(|previous| previous >= key) {
            return Err(CryptoError::ProjectionMismatch);
        }
        previous_receipt_key = Some(key);
    }
    Ok(())
}

fn validate_receipt_transaction_projection(
    match_core: &ReceiptMatchCore,
    block: &FullBlock,
    computed_block_id: BlockId,
    result: &ExecutionResultCore,
) -> Result<(), CryptoError> {
    let transaction = block
        .body
        .0
        .get(match_core.tx_index as usize)
        .ok_or(CryptoError::ProjectionMismatch)?;
    if computed_block_id != match_core.block_id
        || block.header.height != match_core.block_height
        || block.header.state_root != match_core.state_root
        || transaction_id(transaction)? != match_core.tx_id
        || result.tx_id != match_core.tx_id
        || result.result_code != match_core.execution_result_code
        || execution_result_digest(result)? != match_core.execution_result_digest
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    Ok(())
}

pub fn validate_handshake_transcript(
    dial: &DialHelloCore,
    accept: &AcceptHelloCore,
    finish: &FinishCore,
    acknowledgement: &SessionAckCore,
) -> Result<SessionId, CryptoError> {
    dial.validate()?;
    accept.validate()?;
    finish.validate()?;
    acknowledgement.validate()?;
    let dial_digest = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
    let accept_digest = handshake_step_digest(&HandshakeCore::AcceptHello(accept.clone()))?;
    let session_id = p2p_session_id(dial_digest, accept_digest)?;
    if accept.acceptor_node_id != dial.expected_acceptor_node_id
        || accept.dial_hello_digest != dial_digest
        || finish.dial_hello_digest != dial_digest
        || finish.accept_hello_digest != accept_digest
        || finish.session_id != session_id
        || acknowledgement.session_id != session_id
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    let finish_digest = handshake_step_digest(&HandshakeCore::Finish(finish.clone()))?;
    if acknowledgement.finish_digest != finish_digest {
        return Err(CryptoError::ProjectionMismatch);
    }
    Ok(session_id)
}

pub enum MessageAuthenticator<'a> {
    Ed25519(&'a Ed25519PublicKey),
    Pairwise(&'a PairwiseMacKey),
    AuthenticatedChannel,
}

/// A successful transferable signature check, bound to the exact key, message
/// ID and tag. Only the authentication verifier can construct this capability.
#[derive(Clone, Debug)]
pub struct VerifiedProtocolSignature {
    public_key: Ed25519PublicKey,
    message_id: MessageId,
    signature: Ed25519Signature,
}

impl VerifiedProtocolSignature {
    #[must_use]
    pub fn matches(&self, key: &Ed25519PublicKey, id: MessageId, tag: &[u8]) -> bool {
        self.public_key == *key && self.message_id == id && self.signature.as_bytes() == tag
    }
}

/// Verifies a protocol authentication tag against an already validated and
/// hashed message core.
///
/// This is the transport fast path: the signed message ID authenticates the
/// declared payload hash before the receiver allocates or decodes the private
/// protocol payload. Callers must still compare that declared hash with the
/// received payload bytes and run the protocol codec afterwards. Only Ed25519
/// returns a transferable capability; pairwise/session authentication returns None.
pub fn verify_protocol_authentication(
    auth_kind: AuthKind,
    computed_message_id: MessageId,
    auth_tag: &[u8],
    authenticator: MessageAuthenticator<'_>,
) -> Result<Option<VerifiedProtocolSignature>, CryptoError> {
    match (auth_kind, authenticator) {
        (AuthKind::Ed25519, MessageAuthenticator::Ed25519(public_key)) => {
            let signature = Ed25519Signature(
                auth_tag
                    .try_into()
                    .map_err(|_| CryptoError::ProjectionMismatch)?,
            );
            verify_ed25519(public_key, computed_message_id.as_bytes(), &signature)?;
            Ok(Some(VerifiedProtocolSignature {
                public_key: *public_key,
                message_id: computed_message_id,
                signature,
            }))
        }
        (AuthKind::PairwiseHmacSha256, MessageAuthenticator::Pairwise(key)) => {
            key.verify(&computed_message_id, auth_tag).map(|()| None)
        }
        (AuthKind::AuthenticatedChannel, MessageAuthenticator::AuthenticatedChannel)
            if auth_tag.is_empty() =>
        {
            Ok(None)
        }
        _ => Err(CryptoError::ProjectionMismatch),
    }
}

fn same_decision_domain(delivery: &DeliveryCore, decision: &VerifiedDecisionCore) -> bool {
    delivery.chain_id == decision.chain_id
        && delivery.genesis_hash == decision.genesis_hash
        && delivery.protocol_id == decision.protocol_id
        && delivery.epoch == decision.epoch
        && delivery.membership_hash == decision.membership_hash
        && delivery.consensus_position == decision.consensus_position
}

fn validate_receipt_domain(
    receipt: &ReplicaFinalizedReceipt,
    evidence: &DecisionEvidence,
) -> Result<(), CryptoError> {
    let match_core = &receipt.match_core;
    let delivery = &receipt.evidence_bundle.delivery_core;
    let decision = &evidence.verified_decision_core;
    let DecisionValue::Block(delivered_block) = &delivery.delivered_value else {
        return Err(CryptoError::ProjectionMismatch);
    };
    if match_core.chain_id != decision.chain_id
        || match_core.genesis_hash != decision.genesis_hash
        || match_core.membership_hash != decision.membership_hash
        || match_core.protocol_id != decision.protocol_id
        || match_core.epoch != decision.epoch
        || match_core.block_id != delivered_block.block_id
        || match_core.block_height != delivered_block.height
        || receipt.finality_reference.consensus_position != decision.consensus_position
        || receipt.finality_reference.decision_identity != decision_identity(decision)?
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    let index = receipt
        .evidence_bundle
        .delivery_ancestry_index
        .ok_or(CryptoError::ProjectionMismatch)? as usize;
    if evidence
        .logical_ancestry_headers
        .get(index)
        .is_none_or(|header| {
            header.state_root != match_core.state_root || match_core.tx_index >= header.tx_count
        })
    {
        return Err(CryptoError::ProjectionMismatch);
    }
    Ok(())
}
