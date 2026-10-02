use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::{ClientAcceptancePolicy, ClientAcceptanceResult};
use types::{
    Committee, ConsensusPositionKind, DecisionEvidence, DecisionEvidenceId, DecisionValue,
    FinalityReferenceKind, Hash32, ReplicaFinalizedReceipt, ResolvedReceiptSet, Validate,
};

/// Slot-block clients accept `f+1` matching post-finalization Ed25519 receipts.
/// This adapter is deliberately distinct from a native consensus proof:
/// decision evidence and finality references must both omit native proofs.
#[derive(Clone, Debug)]
pub struct MatchingBlockReceiptPolicy {
    context: Arc<types::GenesisContext>,
    genesis_hash: Hash32,
    protocol_name: &'static str,
}

impl MatchingBlockReceiptPolicy {
    #[must_use]
    /// The caller supplies its validated, catalog-bound genesis context.
    pub fn new(
        context: Arc<types::GenesisContext>,
        genesis_hash: Hash32,
        protocol_name: &'static str,
    ) -> Self {
        Self {
            context,
            genesis_hash,
            protocol_name,
        }
    }

    fn validate_committee(&self, committee: &Committee) -> Result<(), String> {
        let expected_membership =
            crypto::membership_hash(committee).map_err(|error| error.to_string())?;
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
            return Err(format!(
                "client committee does not match the {} domain",
                self.protocol_name
            ));
        }
        Ok(())
    }

    fn index_evidence(
        set: &ResolvedReceiptSet,
    ) -> Result<BTreeMap<DecisionEvidenceId, Option<&DecisionEvidence>>, String> {
        let mut index = BTreeMap::new();
        for evidence in &set.decision_evidence_objects {
            let id = crypto::decision_evidence_id(evidence).map_err(|error| error.to_string())?;
            index
                .entry(id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(evidence));
        }
        Ok(index)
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
        if reference.reference_kind != FinalityReferenceKind::AdapterOnly
            || reference.native_proof.is_some()
            || evidence.native_proof_evidence.is_some()
            || decision.protocol_id != self.context.manifest.protocol_id
            || decision.chain_id != self.context.genesis.chain_id
            || decision.genesis_hash != self.genesis_hash
            || decision.epoch != self.context.manifest.epoch
            || decision.membership_hash != self.context.genesis.membership_hash
            || decision.consensus_position.position_kind != ConsensusPositionKind::Slot
            || decision.consensus_position.instance != 0
            || delivery.chain_id != decision.chain_id
            || delivery.genesis_hash != decision.genesis_hash
            || delivery.protocol_id != decision.protocol_id
            || delivery.epoch != decision.epoch
            || delivery.membership_hash != decision.membership_hash
            || delivery.consensus_position != decision.consensus_position
        {
            return Err(format!(
                "receipt evidence has a {} domain/value mismatch",
                self.protocol_name
            ));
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
            return Err(format!(
                "{} does not decide Noop values",
                self.protocol_name
            ));
        };
        let DecisionValue::Block(delivered) = &delivery.delivered_value else {
            return Err(format!(
                "{} receipt must deliver a block",
                self.protocol_name
            ));
        };
        if decision.consensus_position.index != head.height
            || receipt.match_core.chain_id != self.context.genesis.chain_id
            || receipt.match_core.genesis_hash != self.genesis_hash
            || receipt.match_core.membership_hash != self.context.genesis.membership_hash
            || receipt.match_core.protocol_id != self.context.manifest.protocol_id
            || receipt.match_core.epoch != self.context.manifest.epoch
            || committee.chain_id != self.context.genesis.chain_id
            || committee.epoch != self.context.manifest.epoch
            || evidence.logical_ancestry_headers.is_empty()
        {
            return Err(format!(
                "receipt match core does not bind the {} block",
                self.protocol_name
            ));
        }
        let mut ids = Vec::with_capacity(evidence.logical_ancestry_headers.len());
        for header in &evidence.logical_ancestry_headers {
            if header.chain_id != self.context.genesis.chain_id
                || header.genesis_hash != self.genesis_hash
                || header.epoch != self.context.manifest.epoch.0
            {
                return Err(format!(
                    "{} ancestry header has a domain mismatch",
                    self.protocol_name
                ));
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
                return Err(format!(
                    "{} ancestry is not a contiguous parent chain",
                    self.protocol_name
                ));
            }
        }
        if ids.last().copied() != Some(head.block_id) {
            return Err(format!(
                "{} ancestry does not end at the decision head",
                self.protocol_name
            ));
        }
        let index = usize::try_from(
            receipt
                .evidence_bundle
                .delivery_ancestry_index
                .ok_or_else(|| format!("{} delivery has no ancestry index", self.protocol_name))?,
        )
        .map_err(|_| format!("{} ancestry index does not fit usize", self.protocol_name))?;
        let header = evidence
            .logical_ancestry_headers
            .get(index)
            .ok_or_else(|| format!("{} ancestry index is out of range", self.protocol_name))?;
        let header_id = ids[index];
        if header_id != delivered.block_id
            || header.parent_block_id != delivered.parent_block_id
            || header.height != delivered.height
            || receipt.match_core.block_id != delivered.block_id
            || receipt.match_core.block_height != delivered.height
            || receipt.match_core.state_root != header.state_root
            || receipt.match_core.tx_index >= header.tx_count
        {
            return Err(format!(
                "{} receipt does not bind its delivered ancestry block",
                self.protocol_name
            ));
        }
        let expected_offset = head
            .height
            .checked_sub(delivered.height)
            .and_then(|offset| u32::try_from(offset).ok())
            .ok_or_else(|| format!("{} decision offset overflow", self.protocol_name))?;
        if delivery.decision_offset != expected_offset {
            return Err(format!("{} decision offset mismatch", self.protocol_name));
        }
        let suffix = &ids[index..];
        let path_digest =
            crypto::ancestry_path_digest(suffix).map_err(|error| error.to_string())?;
        if reference.ancestry_path_digest != path_digest {
            return Err(format!(
                "{} receipt ancestry path digest mismatch",
                self.protocol_name
            ));
        }
        Ok(())
    }

    fn validate_receipt(
        &self,
        committee: &Committee,
        evidence: &BTreeMap<DecisionEvidenceId, Option<&DecisionEvidence>>,
        receipt: &ReplicaFinalizedReceipt,
    ) -> Result<Hash32, String> {
        receipt.validate().map_err(|error| error.to_string())?;
        let member = committee
            .members
            .binary_search_by_key(&receipt.signer, |member| member.node_id)
            .map_err(|_| "receipt signer is not a committee member".to_owned())?;
        let evidence = evidence
            .get(&receipt.finality_reference.decision_evidence_id)
            .ok_or_else(|| "referenced DecisionEvidence is unresolved".to_owned())?
            .ok_or_else(|| "duplicate resolved DecisionEvidence ID".to_owned())?;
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
                .map_err(Clone::clone)
                .and_then(|evidence| self.validate_receipt(committee, evidence, receipt))
            {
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
