use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use consensus_api::{
    ClientAcceptancePolicy, ClientAcceptanceResult, FinalityVerifier, ProofVerificationError,
};
use types::{
    Committee, ConsensusPositionKind, DecisionEvidence, DecisionValue, FinalityReferenceKind,
    Hash32, ReplicaFinalizedReceipt, ResolvedReceiptSet, Validate, VerifiedDecisionCore,
};

use crate::Codec;

/// Goldfish has no transferable native proof. This verifier
/// exists so the registry has one uniform constructor surface and rejects
/// every proof kind.
#[derive(Clone, Debug, Default)]
pub struct Finality;

impl FinalityVerifier for Finality {
    fn verify(
        &self,
        _committee: &Committee,
        _decision: &VerifiedDecisionCore,
        _proof_kind: u16,
        _canonical_proof_bytes: &[u8],
    ) -> Result<VerifiedDecisionCore, ProofVerificationError> {
        Err(ProofVerificationError::NonCanonical(
            "Goldfish has no native proof catalog".to_owned(),
        ))
    }
}

/// Goldfish clients accept `f+1` matching post-finalization Ed25519 receipts.
/// This adapter is deliberately distinct from a native consensus proof:
/// decision evidence and finality references must both omit native proofs.
#[derive(Clone, Debug)]
pub struct ClientPolicy {
    codec: Arc<Codec>,
}

impl ClientPolicy {
    #[must_use]
    pub fn new(codec: Arc<Codec>) -> Self {
        Self { codec }
    }

    fn validate_committee(&self, committee: &Committee) -> Result<(), String> {
        let domain = self.codec.domain();
        let expected_membership =
            crypto::membership_hash(committee).map_err(|error| error.to_string())?;
        let committee_members = committee
            .members
            .iter()
            .map(|member| member.node_id)
            .collect::<Vec<_>>();
        if committee.chain_id != domain.chain_id
            || committee.epoch != domain.epoch
            || expected_membership != domain.membership_hash
            || committee_members != domain.members
        {
            return Err("client committee does not match the Goldfish domain".to_owned());
        }
        Ok(())
    }

    fn find_evidence<'a>(
        set: &'a ResolvedReceiptSet,
        receipt: &ReplicaFinalizedReceipt,
    ) -> Result<&'a DecisionEvidence, String> {
        let mut result = None;
        for evidence in &set.decision_evidence_objects {
            let id = crypto::decision_evidence_id(evidence).map_err(|error| error.to_string())?;
            if id == receipt.finality_reference.decision_evidence_id {
                if result.is_some() {
                    return Err("duplicate resolved DecisionEvidence ID".to_owned());
                }
                result = Some(evidence);
            }
        }
        result.ok_or_else(|| "referenced DecisionEvidence is unresolved".to_owned())
    }

    fn validate_evidence_projection(
        &self,
        committee: &Committee,
        receipt: &ReplicaFinalizedReceipt,
        evidence: &DecisionEvidence,
    ) -> Result<(), String> {
        let reference = &receipt.finality_reference;
        let delivery = &receipt.evidence_bundle.delivery_core;
        let decision = &evidence.verified_decision_core;
        let domain = self.codec.domain();
        if reference.reference_kind != FinalityReferenceKind::AdapterOnly
            || reference.native_proof.is_some()
            || evidence.native_proof_evidence.is_some()
            || decision.protocol_id != crate::PROTOCOL_ID
            || decision.chain_id != domain.chain_id
            || decision.genesis_hash != domain.genesis_hash
            || decision.epoch != domain.epoch
            || decision.membership_hash != domain.membership_hash
            || decision.consensus_position.position_kind != ConsensusPositionKind::Slot
            || decision.consensus_position.instance != 0
            || delivery.chain_id != decision.chain_id
            || delivery.genesis_hash != decision.genesis_hash
            || delivery.protocol_id != decision.protocol_id
            || delivery.epoch != decision.epoch
            || delivery.membership_hash != decision.membership_hash
            || delivery.consensus_position != decision.consensus_position
        {
            return Err("receipt evidence has a Goldfish domain/value mismatch".to_owned());
        }

        let decision_identity =
            crypto::decision_identity(decision).map_err(|error| error.to_string())?;
        let delivery_id = crypto::delivery_id(delivery).map_err(|error| error.to_string())?;
        if delivery.decision_identity != decision_identity
            || reference.decision_identity != decision_identity
            || reference.delivery_id != delivery_id
            || reference.consensus_position != decision.consensus_position
            || receipt.evidence_bundle.decision_evidence_id != reference.decision_evidence_id
        {
            return Err("receipt finality reference does not bind its evidence".to_owned());
        }

        let DecisionValue::Block(head) = &decision.decision_value else {
            return Err("Goldfish does not decide Noop values".to_owned());
        };
        let DecisionValue::Block(delivered) = &delivery.delivered_value else {
            return Err("Goldfish receipt must deliver a block".to_owned());
        };
        if decision.consensus_position.index != head.height
            || receipt.match_core.chain_id != domain.chain_id
            || receipt.match_core.genesis_hash != domain.genesis_hash
            || receipt.match_core.membership_hash != domain.membership_hash
            || receipt.match_core.protocol_id != crate::PROTOCOL_ID
            || receipt.match_core.epoch != domain.epoch
            || committee.chain_id != domain.chain_id
            || committee.epoch != domain.epoch
            || evidence.logical_ancestry_headers.is_empty()
        {
            return Err("receipt match core does not bind the Goldfish block".to_owned());
        }
        let mut ids = Vec::with_capacity(evidence.logical_ancestry_headers.len());
        for header in &evidence.logical_ancestry_headers {
            if header.chain_id != domain.chain_id
                || header.genesis_hash != domain.genesis_hash
                || header.epoch != domain.epoch.0
            {
                return Err("Goldfish ancestry header has a domain mismatch".to_owned());
            }
            ids.push(crypto::block_id(header).map_err(|error| error.to_string())?);
        }
        for (headers, pair) in evidence
            .logical_ancestry_headers
            .windows(2)
            .zip(ids.windows(2))
        {
            if headers[1].parent_block_id != pair[0]
                || headers[1].height != headers[0].height.saturating_add(1)
            {
                return Err("Goldfish ancestry is not a contiguous parent chain".to_owned());
            }
        }
        if ids.last().copied() != Some(head.block_id) {
            return Err("Goldfish ancestry does not end at the decision head".to_owned());
        }
        let index = usize::try_from(
            receipt
                .evidence_bundle
                .delivery_ancestry_index
                .ok_or_else(|| "Goldfish delivery has no ancestry index".to_owned())?,
        )
        .map_err(|_| "Goldfish ancestry index does not fit usize".to_owned())?;
        let header = evidence
            .logical_ancestry_headers
            .get(index)
            .ok_or_else(|| "Goldfish ancestry index is out of range".to_owned())?;
        let header_id = ids[index];
        if header_id != delivered.block_id
            || header.parent_block_id != delivered.parent_block_id
            || header.height != delivered.height
            || receipt.match_core.block_id != delivered.block_id
            || receipt.match_core.block_height != delivered.height
            || receipt.match_core.state_root != header.state_root
            || receipt.match_core.tx_index >= header.tx_count
        {
            return Err("Goldfish receipt does not bind its delivered ancestry block".to_owned());
        }
        let expected_offset = head
            .height
            .checked_sub(delivered.height)
            .and_then(|offset| u32::try_from(offset).ok())
            .ok_or_else(|| "Goldfish decision offset overflow".to_owned())?;
        if delivery.decision_offset != expected_offset {
            return Err("Goldfish decision offset mismatch".to_owned());
        }
        let suffix = &ids[index..];
        let path_digest =
            crypto::ancestry_path_digest(suffix).map_err(|error| error.to_string())?;
        if reference.ancestry_path_digest != path_digest {
            return Err("Goldfish receipt ancestry path digest mismatch".to_owned());
        }
        Ok(())
    }

    fn validate_receipt(
        &self,
        committee: &Committee,
        set: &ResolvedReceiptSet,
        receipt: &ReplicaFinalizedReceipt,
    ) -> Result<Hash32, String> {
        receipt.validate().map_err(|error| error.to_string())?;
        self.validate_committee(committee)?;
        let member = committee
            .members
            .binary_search_by_key(&receipt.signer, |member| member.node_id)
            .map_err(|_| "receipt signer is not a committee member".to_owned())?;
        let evidence = Self::find_evidence(set, receipt)?;
        self.validate_evidence_projection(committee, receipt, evidence)?;
        let match_digest =
            crypto::receipt_match_digest(&receipt.match_core).map_err(|error| error.to_string())?;
        let signature_digest =
            crypto::receipt_signature_digest(match_digest, &receipt.finality_reference)
                .map_err(|error| error.to_string())?;
        crypto::verify_ed25519(
            &committee.members[member].ed25519_public_key,
            signature_digest.as_bytes(),
            &receipt.signature,
        )
        .map_err(|error| error.to_string())?;
        Ok(match_digest)
    }
}

impl ClientAcceptancePolicy for ClientPolicy {
    fn evaluate(
        &self,
        committee: &Committee,
        receipts: &ResolvedReceiptSet,
    ) -> ClientAcceptanceResult {
        let required = self.codec.fault_bound_f().saturating_add(1);
        if committee.validate().is_err()
            || receipts.validate().is_err()
            || self.validate_committee(committee).is_err()
        {
            return ClientAcceptanceResult::Rejected {
                reason: "committee or receipt set is invalid for the Goldfish domain".to_owned(),
            };
        }

        let mut groups = BTreeMap::<Hash32, BTreeSet<types::NodeId>>::new();
        let mut invalid_count = 0_u32;
        for receipt in &receipts.receipts {
            match self.validate_receipt(committee, receipts, receipt) {
                Ok(digest) => {
                    groups.entry(digest).or_default().insert(receipt.signer);
                }
                Err(_) => invalid_count = invalid_count.saturating_add(1),
            }
        }

        let mut qualifying = groups.iter().filter_map(|(digest, signers)| {
            let count = u32::try_from(signers.len()).unwrap_or(u32::MAX);
            (count >= required).then_some((*digest, count))
        });
        if let Some((digest, count)) = qualifying.next() {
            if qualifying.next().is_some() {
                return ClientAcceptanceResult::Rejected {
                    reason: "multiple conflicting Goldfish receipt groups each satisfy f+1"
                        .to_owned(),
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
                reason: "no valid Goldfish post-finalization receipt".to_owned(),
            }
        } else {
            ClientAcceptanceResult::Pending {
                distinct_valid_signers: best,
                required,
            }
        }
    }
}
