//! Post-finalization receipt acceptance policy.

use super::{
    BTreeMap, BTreeSet, ClientError, ClientSafetyMode, DecisionEvidence, Hash32, Member, NodeId,
    ProtocolSemantics, ProtocolVerifierBundle, ReplicaFinalizedReceipt, ResolvedReceiptSet,
    TrustedGenesis, ValidatedDecisionEvidence, receipt_match_digest,
};
use consensus_api::validate_receipt_protocol_context;
use types::Validate;

/// Client acceptance outcome for one resolved receipt set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAcceptanceResult {
    Pending {
        distinct_valid_signers: u32,
        required: u32,
    },
    Accepted {
        receipt_match_digest: Hash32,
        distinct_signers: u32,
    },
    Rejected {
        reason: String,
    },
}

/// Diagnostics retained while Byzantine or malformed receipts are ignored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptAcceptanceReport {
    pub result: ClientAcceptanceResult,
    pub invalid_receipts: u32,
    pub valid_receipts: u32,
    pub strongest_match_digest: Option<Hash32>,
}

/// Protocol-independent `f+1` post-finalization receipt policy.
pub struct TrustedReceiptPolicy {
    trust: TrustedGenesis,
    mode: ClientSafetyMode,
    semantics: ProtocolSemantics,
}

impl TrustedReceiptPolicy {
    /// Binds receipt acceptance to the exact verifier selected for the trusted
    /// genesis bundle.
    ///
    /// # Errors
    ///
    /// Returns an error when the verifier belongs to another genesis or
    /// exposes invalid protocol semantics.
    pub fn new(
        trust: TrustedGenesis,
        mode: ClientSafetyMode,
        verifier: &dyn ProtocolVerifierBundle,
    ) -> Result<Self, ClientError> {
        if verifier.genesis_context() != trust.context() {
            return Err(ClientError::ProtocolSemanticsMismatch);
        }
        Self::from_semantics(trust, mode, verifier.descriptor().semantics)
    }

    fn from_semantics(
        trust: TrustedGenesis,
        mode: ClientSafetyMode,
        semantics: ProtocolSemantics,
    ) -> Result<Self, ClientError> {
        if semantics.validate().is_err()
            || semantics.protocol_id != trust.context().manifest.protocol_id
        {
            return Err(ClientError::ProtocolSemanticsMismatch);
        }
        Ok(Self {
            trust,
            mode,
            semantics,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_with_semantics(
        trust: TrustedGenesis,
        mode: ClientSafetyMode,
        semantics: ProtocolSemantics,
    ) -> Result<Self, ClientError> {
        Self::from_semantics(trust, mode, semantics)
    }

    /// Validates canonical evidence/receipt ordering, ignores individually
    /// invalid Byzantine receipts, and evaluates the configured signer
    /// threshold without trusting a server-provided committee.
    ///
    /// # Errors
    ///
    /// Returns an error for non-canonical sets, invalid common projections,
    /// arithmetic overflow, or two independently threshold-qualified results.
    pub fn evaluate_detailed(
        &self,
        receipts: &ResolvedReceiptSet,
    ) -> Result<ReceiptAcceptanceReport, ClientError> {
        self.evaluate_candidate_groups(
            receipts.receipts.iter().map(std::slice::from_ref),
            receipts.decision_evidence_objects.iter(),
        )
    }

    /// Evaluates aggregated copies of receipts without verifying the selected
    /// candidate twice. Groups must have distinct, increasing match-digest /
    /// signer keys. Candidates within one group share that key and are tried
    /// in caller-supplied preference order; only the first structurally and
    /// cryptographically valid candidate is evaluated.
    /// A group with no acceptable candidate counts as one invalid receipt.
    ///
    /// Evidence and validation results are borrowed only for this evaluation.
    /// The signer threshold is identical to the strict receipt-set entry point,
    /// which supplies one candidate per group.
    ///
    /// # Errors
    ///
    /// Returns the same errors as `evaluate_detailed`, including
    /// empty groups, mixed keys within a group, and duplicate keys across groups.
    pub fn evaluate_candidate_groups<'a>(
        &self,
        receipt_groups: impl IntoIterator<Item = &'a [ReplicaFinalizedReceipt]>,
        decision_evidence_objects: impl IntoIterator<Item = &'a DecisionEvidence>,
    ) -> Result<ReceiptAcceptanceReport, ClientError> {
        let receipt_groups = receipt_groups.into_iter().collect::<Vec<_>>();
        let committee = self.trust.committee();
        let members: BTreeMap<NodeId, &Member> = committee
            .members
            .iter()
            .map(|member| (member.node_id, member))
            .collect();

        // Evidence is content addressed. Reject ambiguous ordering at the set
        // boundary before resolving receipt references.
        let mut evidence_by_id = BTreeMap::new();
        let mut previous_evidence_id = None;
        for evidence in decision_evidence_objects {
            let validated = ValidatedDecisionEvidence::new(evidence)?;
            let evidence_id = validated.id();
            if previous_evidence_id.is_some_and(|previous| previous >= evidence_id)
                || evidence_by_id.insert(evidence_id, validated).is_some()
            {
                return Err(ClientError::NonCanonicalReceiptSet);
            }
            previous_evidence_id = Some(evidence_id);
        }

        // Canonical receipt ordering is independent of signature validity, so
        // one Byzantine signature cannot make another valid group ambiguous.
        let mut previous_receipt_key = None;
        for candidates in &receipt_groups {
            let receipt = candidates
                .first()
                .ok_or(ClientError::NonCanonicalReceiptSet)?;
            let key = (receipt_match_digest(&receipt.match_core)?, receipt.signer);
            if previous_receipt_key.is_some_and(|previous| previous >= key) {
                return Err(ClientError::NonCanonicalReceiptSet);
            }
            for candidate in candidates.iter().skip(1) {
                if (
                    receipt_match_digest(&candidate.match_core)?,
                    candidate.signer,
                ) != key
                {
                    return Err(ClientError::NonCanonicalReceiptSet);
                }
            }
            previous_receipt_key = Some(key);
        }

        let mut signers_by_digest: BTreeMap<Hash32, BTreeSet<NodeId>> = BTreeMap::new();
        let mut invalid_receipts = 0_u32;
        let mut valid_receipts = 0_u32;

        for candidates in receipt_groups {
            let selected = candidates.iter().find_map(|receipt| {
                let evidence = evidence_by_id.get(&receipt.evidence_bundle.decision_evidence_id)?;
                let member = members.get(&receipt.signer)?;
                let digest = evidence.validate_receipt(receipt, member).ok()?;
                Some((receipt, evidence, digest))
            });
            let Some((receipt, evidence, digest)) = selected else {
                invalid_receipts = invalid_receipts.saturating_add(1);
                continue;
            };
            if validate_receipt_protocol_context(
                evidence.evidence(),
                self.trust.context(),
                self.trust.genesis_hash(),
                self.semantics,
            )
            .is_err()
            {
                invalid_receipts = invalid_receipts.saturating_add(1);
                continue;
            }
            if signers_by_digest
                .entry(digest)
                .or_default()
                .insert(receipt.signer)
            {
                valid_receipts = valid_receipts.saturating_add(1);
            }
        }

        let required = match self.mode {
            ClientSafetyMode::Verified => self
                .trust
                .fault_bound()
                .checked_add(1)
                .ok_or(ClientError::ThresholdOverflow)?,
            ClientSafetyMode::UnsafeSingleNode => 1,
        };
        let mut qualifying = signers_by_digest
            .iter()
            .filter(|(_, signers)| signers.len() >= required as usize);
        let accepted = qualifying.next();
        if accepted.is_some() && qualifying.next().is_some() {
            return Err(ClientError::ConflictingAcceptedReceiptGroups);
        }

        let strongest = signers_by_digest
            .iter()
            .max_by_key(|(digest, signers)| (signers.len(), *digest));
        let result = if let Some((digest, signers)) = accepted {
            ClientAcceptanceResult::Accepted {
                receipt_match_digest: *digest,
                distinct_signers: u32::try_from(signers.len())
                    .map_err(|_| ClientError::ThresholdOverflow)?,
            }
        } else {
            ClientAcceptanceResult::Pending {
                distinct_valid_signers: strongest.map_or(0, |(_, signers)| {
                    u32::try_from(signers.len()).unwrap_or(u32::MAX)
                }),
                required,
            }
        };

        Ok(ReceiptAcceptanceReport {
            result,
            invalid_receipts,
            valid_receipts,
            strongest_match_digest: strongest.map(|(digest, _)| *digest),
        })
    }
}
