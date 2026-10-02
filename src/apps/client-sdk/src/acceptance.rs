//! Receipt and optional native-proof acceptance policy.

use super::{
    BTreeMap, BTreeSet, ClientAcceptancePolicy, ClientAcceptanceResult, ClientError,
    ClientNativeProofPolicy, ClientSafetyMode, Committee, DecisionEvidence, DecisionEvidenceId,
    Hash32, Member, NodeId, ProtocolSemantics, ProtocolVerifierBundle, ReplicaFinalizedReceipt,
    ResolvedReceiptSet, TrustedGenesis, ValidatedDecisionEvidenceStructure, native_proof_digest,
    receipt_match_digest,
};
use types::Validate;

/// Independent diagnostic status for protocol-native decision proof bytes.
/// Base post-finalization receipt verification remains separately reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProofStatus {
    /// Evidence/reference does not include proof bytes.
    NotProvided,
    /// Proof bytes exist but the corresponding verifier is not compiled.
    Unverified,
    /// Bytes/digest/codec/signature/quorum/decision verification failed.
    Invalid,
    /// The installed protocol verifier accepted the exact expected decision.
    Valid,
}

impl NativeProofStatus {
    /// Frozen user-facing label.
    #[must_use]
    pub const fn diagnostic_label(self) -> &'static str {
        match self {
            Self::NotProvided => "NOT_PROVIDED",
            Self::Unverified => "UNVERIFIED",
            Self::Invalid => "INVALID",
            Self::Valid => "VALID",
        }
    }
}

/// Native-proof diagnostic for one content-addressed decision evidence object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeProofDiagnostic {
    /// Resolved evidence object ID.
    pub decision_evidence_id: DecisionEvidenceId,
    /// Independent verification status.
    pub status: NativeProofStatus,
    /// Stable human-readable reason for INVALID/UNVERIFIED, when applicable.
    pub reason: Option<String>,
}

/// Diagnostics retained while Byzantine or malformed receipts are ignored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptAcceptanceReport {
    pub result: ClientAcceptanceResult,
    pub invalid_receipts: u32,
    pub valid_receipts: u32,
    pub strongest_match_digest: Option<Hash32>,
    /// One entry per resolved decision evidence object, in evidence-ID order.
    pub native_proofs: Vec<NativeProofDiagnostic>,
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

    #[must_use]
    pub const fn trust(&self) -> &TrustedGenesis {
        &self.trust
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
        self.evaluate_detailed_with_verifier(receipts, None)
    }

    /// Evaluates receipts and, when supplied, independently verifies native
    /// proof bytes through the exact installed engine-free verifier bundle.
    ///
    /// # Errors
    ///
    /// Returns the same canonical-set/threshold errors as `evaluate_detailed`.
    /// Individual native proof failures become diagnostics; they affect receipt
    /// acceptance only for `NONE` (proof forbidden) or `REQUIRED_VERIFY`.
    pub fn evaluate_detailed_with_verifier(
        &self,
        receipts: &ResolvedReceiptSet,
        verifier: Option<&dyn ProtocolVerifierBundle>,
    ) -> Result<ReceiptAcceptanceReport, ClientError> {
        self.evaluate_candidate_groups_with_verifier(
            receipts.receipts.iter().map(std::slice::from_ref),
            receipts.decision_evidence_objects.iter(),
            verifier,
        )
    }

    /// Evaluates aggregated copies of receipts without verifying the selected
    /// candidate twice. Groups must have distinct, increasing match-digest /
    /// signer keys. Candidates within one group share that key and are tried
    /// in caller-supplied preference order; only the first structurally and
    /// cryptographically valid candidate is evaluated against the proof policy.
    /// A group with no acceptable candidate counts as one invalid receipt.
    ///
    /// Evidence and validation results are borrowed only for this evaluation.
    /// The signer threshold and native-proof policy are identical to the strict
    /// receipt-set entry point, which supplies one candidate per group.
    ///
    /// # Errors
    ///
    /// Returns the same errors as `evaluate_detailed_with_verifier`, including
    /// empty groups, mixed keys within a group, and duplicate keys across groups.
    pub fn evaluate_candidate_groups_with_verifier<'a>(
        &self,
        receipt_groups: impl IntoIterator<Item = &'a [ReplicaFinalizedReceipt]>,
        decision_evidence_objects: impl IntoIterator<Item = &'a DecisionEvidence>,
        verifier: Option<&dyn ProtocolVerifierBundle>,
    ) -> Result<ReceiptAcceptanceReport, ClientError> {
        if verifier.is_some_and(|verifier| {
            verifier.genesis_context() != self.trust.context()
                || verifier.descriptor().semantics != self.semantics
        }) {
            return Err(ClientError::ProtocolSemanticsMismatch);
        }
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
            let validated = ValidatedDecisionEvidenceStructure::new(evidence)?;
            let evidence_id = validated.id();
            if previous_evidence_id.is_some_and(|previous| previous >= evidence_id)
                || evidence_by_id.insert(evidence_id, validated).is_some()
            {
                return Err(ClientError::NonCanonicalReceiptSet);
            }
            previous_evidence_id = Some(evidence_id);
        }

        let native_proofs: Vec<NativeProofDiagnostic> = evidence_by_id
            .iter()
            .map(|(evidence_id, evidence)| {
                self.evaluate_native_proof(*evidence_id, evidence.evidence(), verifier)
            })
            .collect();
        let proof_status_by_id: BTreeMap<DecisionEvidenceId, NativeProofStatus> = native_proofs
            .iter()
            .map(|diagnostic| (diagnostic.decision_evidence_id, diagnostic.status))
            .collect();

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
            if !self.receipt_matches_trust(receipt)
                || !self.native_policy_accepts(
                    evidence.evidence(),
                    proof_status_by_id
                        .get(&receipt.evidence_bundle.decision_evidence_id)
                        .copied()
                        .unwrap_or(NativeProofStatus::Invalid),
                )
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
            native_proofs,
        })
    }

    fn receipt_matches_trust(&self, receipt: &ReplicaFinalizedReceipt) -> bool {
        let core = &receipt.match_core;
        let manifest = &self.trust.context().manifest;
        core.chain_id == self.trust.context().genesis.chain_id
            && core.genesis_hash == self.trust.genesis_hash()
            && core.membership_hash == self.trust.context().genesis.membership_hash
            && core.protocol_id == manifest.protocol_id
            && core.epoch == manifest.epoch
    }

    fn native_policy_accepts(
        &self,
        evidence: &DecisionEvidence,
        status: NativeProofStatus,
    ) -> bool {
        match self.semantics.capability.client_native_proof_policy {
            ClientNativeProofPolicy::None => evidence.native_proof_evidence.is_none(),
            ClientNativeProofPolicy::OptionalVerify => true,
            ClientNativeProofPolicy::RequiredVerify => status == NativeProofStatus::Valid,
        }
    }

    fn evaluate_native_proof(
        &self,
        evidence_id: DecisionEvidenceId,
        evidence: &DecisionEvidence,
        verifier: Option<&dyn ProtocolVerifierBundle>,
    ) -> NativeProofDiagnostic {
        let policy = self.semantics.capability.client_native_proof_policy;
        let Some(proof) = evidence.native_proof_evidence.as_ref() else {
            return NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::NotProvided,
                reason: None,
            };
        };
        if matches!(policy, ClientNativeProofPolicy::None) {
            return NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::Invalid,
                reason: Some("native proof is forbidden by this protocol".to_owned()),
            };
        }
        let Some(bytes) = proof.canonical_proof_bytes.as_deref() else {
            return NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::NotProvided,
                reason: None,
            };
        };
        let computed_digest = match native_proof_digest(
            self.trust.context().manifest.protocol_id,
            self.trust.context().manifest.epoch,
            proof.native_proof_kind,
            bytes,
        ) {
            Ok(digest) => digest,
            Err(error) => {
                return NativeProofDiagnostic {
                    decision_evidence_id: evidence_id,
                    status: NativeProofStatus::Invalid,
                    reason: Some(error.to_string()),
                };
            }
        };
        if computed_digest != proof.native_proof_digest {
            return NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::Invalid,
                reason: Some("native proof digest mismatch".to_owned()),
            };
        }
        let Some(verifier) = verifier else {
            return NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::Unverified,
                reason: Some("protocol native-proof verifier is not compiled".to_owned()),
            };
        };
        let verification = (|| {
            verifier
                .codec()
                .native_proof_descriptors()
                .iter()
                .find(|descriptor| descriptor.native_proof_kind == proof.native_proof_kind)
                .ok_or_else(|| "native proof kind is not in the frozen catalog".to_owned())?;
            let decision = verifier
                .finality_verifier()
                .verify(
                    self.trust.committee(),
                    &evidence.verified_decision_core,
                    proof.native_proof_kind,
                    bytes,
                )
                .map_err(|error| error.to_string())?;
            if decision != evidence.verified_decision_core {
                return Err("native proof returned another decision".to_owned());
            }
            Ok(())
        })();
        match verification {
            Ok(()) => NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::Valid,
                reason: None,
            },
            Err(reason) => NativeProofDiagnostic {
                decision_evidence_id: evidence_id,
                status: NativeProofStatus::Invalid,
                reason: Some(reason),
            },
        }
    }
}

impl ClientAcceptancePolicy for TrustedReceiptPolicy {
    fn evaluate(
        &self,
        committee: &Committee,
        receipts: &ResolvedReceiptSet,
    ) -> ClientAcceptanceResult {
        if committee != self.trust.committee() {
            return ClientAcceptanceResult::Rejected {
                reason: "committee differs from the trusted genesis bundle".to_owned(),
            };
        }
        self.evaluate_detailed(receipts).map_or_else(
            |error| ClientAcceptanceResult::Rejected {
                reason: error.to_string(),
            },
            |report| report.result,
        )
    }
}
