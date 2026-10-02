use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::{ClientAcceptancePolicy, ClientAcceptanceResult};
use types::{
    Committee, ConsensusPositionKind, DecisionEvidence, DecisionEvidenceId, DecisionModel,
    DecisionValue, FinalityReferenceKind, GenesisContext, Hash32, ProtocolSemantics,
    ReplicaFinalizedReceipt, ResolvedReceiptSet, Validate,
};

/// Checks trusted domain and declared receipt shape after common cryptographic
/// validation. Native-proof verification and set-level acceptance remain the
/// caller's responsibility.
///
/// # Errors
/// Returns an error for a mismatched trusted domain or protocol receipt shape.
pub fn validate_receipt_protocol_context(
    receipt: &ReplicaFinalizedReceipt,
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
        || (semantics.adapter_only_finality
            && (receipt.finality_reference.reference_kind != FinalityReferenceKind::AdapterOnly
                || receipt.finality_reference.native_proof.is_some()
                || evidence.native_proof_evidence.is_some()))
    {
        return Err(crypto::CryptoError::ProjectionMismatch);
    }
    if semantics.capability.decision_model == DecisionModel::SequentialSlotBlock {
        let DecisionValue::Block(head) = &decision.decision_value else {
            return Err(crypto::CryptoError::ProjectionMismatch);
        };
        if decision.consensus_position.position_kind != ConsensusPositionKind::Slot
            || decision.consensus_position.instance != 0
            || decision.consensus_position.index != head.height
        {
            return Err(crypto::CryptoError::ProjectionMismatch);
        }
    }
    Ok(())
}

/// Slot-block clients accept `f+1` matching post-finalization Ed25519 receipts.
/// This adapter is deliberately distinct from a native consensus proof:
/// decision evidence and finality references must both omit native proofs.
#[derive(Clone, Debug)]
pub struct MatchingBlockReceiptPolicy {
    context: Arc<types::GenesisContext>,
    genesis_hash: Hash32,
    semantics: ProtocolSemantics,
    protocol_name: &'static str,
}

impl MatchingBlockReceiptPolicy {
    #[must_use]
    /// The caller supplies its validated, catalog-bound genesis context and
    /// the selected registration's trusted protocol semantics.
    pub fn new(
        context: Arc<types::GenesisContext>,
        genesis_hash: Hash32,
        semantics: ProtocolSemantics,
        protocol_name: &'static str,
    ) -> Self {
        Self {
            context,
            genesis_hash,
            semantics,
            protocol_name,
        }
    }

    fn validate_committee(&self, committee: &Committee) -> Result<(), crypto::CryptoError> {
        let expected_membership = crypto::membership_hash(committee)?;
        if committee.chain_id != self.context.genesis.chain_id
            || committee.epoch != self.context.manifest.epoch
            || expected_membership != self.context.genesis.membership_hash
            || !committee
                .members
                .iter()
                .map(|member| member.node_id)
                .eq(self
                    .context
                    .committee
                    .members
                    .iter()
                    .map(|member| member.node_id))
        {
            return Err(crypto::CryptoError::ProjectionMismatch);
        }
        Ok(())
    }

    fn index_evidence(
        set: &ResolvedReceiptSet,
    ) -> Result<
        BTreeMap<DecisionEvidenceId, Option<crypto::ValidatedDecisionEvidenceStructure<'_>>>,
        crypto::CryptoError,
    > {
        let mut index = BTreeMap::new();
        for evidence in &set.decision_evidence_objects {
            let validated = crypto::ValidatedDecisionEvidenceStructure::new(evidence);
            let id = match &validated {
                Ok(evidence) => evidence.id(),
                Err(_) => crypto::decision_evidence_id(evidence)?,
            };
            // Invalid or duplicate evidence poisons only receipts that reference it.
            index
                .entry(id)
                .and_modify(|entry| *entry = None)
                .or_insert(validated.ok());
        }
        Ok(index)
    }

    fn validate_receipt(
        &self,
        committee: &Committee,
        evidence: &BTreeMap<
            DecisionEvidenceId,
            Option<crypto::ValidatedDecisionEvidenceStructure<'_>>,
        >,
        receipt: &ReplicaFinalizedReceipt,
    ) -> Result<Hash32, crypto::CryptoError> {
        let member = committee
            .members
            .binary_search_by_key(&receipt.signer, |member| member.node_id)
            .map_err(|_| crypto::CryptoError::UnknownSigner(receipt.signer))?;
        let validated = evidence
            .get(&receipt.finality_reference.decision_evidence_id)
            .copied()
            .flatten()
            .ok_or(crypto::CryptoError::ProjectionMismatch)?;
        validate_receipt_protocol_context(
            receipt,
            validated.evidence(),
            &self.context,
            self.genesis_hash,
            self.semantics,
        )?;
        validated.validate_receipt(receipt, &committee.members[member])
    }
}

impl ClientAcceptancePolicy for MatchingBlockReceiptPolicy {
    fn evaluate(
        &self,
        committee: &Committee,
        receipts: &ResolvedReceiptSet,
    ) -> ClientAcceptanceResult {
        let required = self.context.manifest.fault_bound_f.saturating_add(1);
        if committee.validate().is_err()
            || receipts.validate().is_err()
            || self.validate_committee(committee).is_err()
        {
            return ClientAcceptanceResult::Rejected {
                reason: format!(
                    "committee or receipt set is invalid for the {} domain",
                    self.protocol_name
                ),
            };
        }

        let evidence = Self::index_evidence(receipts);
        let mut groups = BTreeMap::<Hash32, BTreeSet<types::NodeId>>::new();
        let mut invalid_count = 0_u32;
        for receipt in &receipts.receipts {
            match evidence
                .as_ref()
                .ok()
                .and_then(|evidence| self.validate_receipt(committee, evidence, receipt).ok())
            {
                Some(digest) => {
                    groups.entry(digest).or_default().insert(receipt.signer);
                }
                None => invalid_count = invalid_count.saturating_add(1),
            }
        }

        let mut qualifying = groups.iter().filter_map(|(digest, signers)| {
            let count = u32::try_from(signers.len()).unwrap_or(u32::MAX);
            (count >= required).then_some((*digest, count))
        });
        if let Some((digest, count)) = qualifying.next() {
            if qualifying.next().is_some() {
                return ClientAcceptanceResult::Rejected {
                    reason: format!(
                        "multiple conflicting {} receipt groups each satisfy f+1",
                        self.protocol_name
                    ),
                };
            }
            return ClientAcceptanceResult::Accepted {
                receipt_match_digest: digest,
                distinct_signers: count,
            };
        }

        let best = groups
            .values()
            .map(BTreeSet::len)
            .max()
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or(0);
        if best == 0 && invalid_count != 0 {
            ClientAcceptanceResult::Rejected {
                reason: format!("no valid {} post-finalization receipt", self.protocol_name),
            }
        } else {
            ClientAcceptanceResult::Pending {
                distinct_valid_signers: best,
                required,
            }
        }
    }
}
