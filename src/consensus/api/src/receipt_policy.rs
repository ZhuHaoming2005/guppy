use types::{
    ConsensusPositionKind, DecisionEvidence, DecisionValue, GenesisContext, Hash32,
    ProtocolSemantics,
};

/// Checks the trusted domain and sequential slot-block shape of decision
/// evidence after common cryptographic validation. Set-level acceptance
/// remains the caller's responsibility.
///
/// # Errors
/// Returns an error for a mismatched trusted domain or decision shape.
pub fn validate_receipt_protocol_context(
    evidence: &DecisionEvidence,
    context: &GenesisContext,
    genesis_hash: Hash32,
    semantics: ProtocolSemantics,
) -> Result<(), crypto::CryptoError> {
    let decision = &evidence.verified_decision_core;
    if decision.protocol_id != context.manifest.protocol_id
        || decision.protocol_id != semantics.protocol_id
        || decision.chain_id != context.genesis.chain_id
        || decision.genesis_hash != genesis_hash
        || decision.epoch != context.manifest.epoch
        || decision.membership_hash != context.genesis.membership_hash
    {
        return Err(crypto::CryptoError::ProjectionMismatch);
    }
    let DecisionValue::Block(head) = &decision.decision_value else {
        return Err(crypto::CryptoError::ProjectionMismatch);
    };
    if decision.consensus_position.position_kind != ConsensusPositionKind::Slot
        || decision.consensus_position.instance != 0
        || decision.consensus_position.index != head.height
    {
        return Err(crypto::CryptoError::ProjectionMismatch);
    }
    Ok(())
}
