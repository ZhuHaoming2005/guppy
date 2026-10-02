use std::sync::Arc;

use borsh::{BorshDeserialize, BorshSerialize};
use thiserror::Error;
use types::{
    ChainId, Committee, ConsensusPosition, Epoch, GenesisContext, Hash32, NodeId, ProtocolId,
    ResolvedReceiptSet, Validate, ValidationError, VerifiedDecisionCore, ensure_limit,
    ensure_non_empty, ensure_strictly_sorted_by,
};

use crate::{
    ConsensusEngine, EngineBootstrap, EngineRuntimeContext, ProtocolCodec, ProtocolDescriptor,
    RestartStateCodec,
};

/// Hard ABI ceiling for one complete canonical safety-evidence envelope.
///
/// A protocol verifier must additionally enforce the smaller, genesis-bound
/// consensus-object limit and its own exact certificate bounds.
pub const MAX_PROTOCOL_SAFETY_EVIDENCE_BYTES: usize = 64 * 1024 * 1024;
/// ABI ceiling for either signer projection in a verified summary. Protocol
/// verifiers impose the much smaller trusted committee bound.
pub const MAX_PROTOCOL_SAFETY_EVIDENCE_SIGNERS_PER_BRANCH: usize = 1 << 20;
/// Borsh envelope bytes excluding the length-prefixed protocol payload.
pub const PROTOCOL_SAFETY_EVIDENCE_ENVELOPE_OVERHEAD: usize = 112;
/// Frozen hash domain for the identity returned in a verified summary.
pub const PROTOCOL_SAFETY_EVIDENCE_HASH_DOMAIN: &str = "consensus/protocol-safety-evidence";

/// A bounded canonical carrier for protocol-private safety evidence.
///
/// Verifiers derive its ID from the complete canonical encoding under
/// [`PROTOCOL_SAFETY_EVIDENCE_HASH_DOMAIN`]; callers supply no ID.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolSafetyEvidence {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub evidence_kind: u16,
    pub canonical_evidence_bytes: Vec<u8>,
}

impl Validate for ProtocolSafetyEvidence {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.chain_id.is_zero()
            || self.genesis_hash.is_zero()
            || self.protocol_id == ProtocolId::ZERO
            || self.membership_hash.is_zero()
            || self.evidence_kind == 0
        {
            return Err(ValidationError::Zero {
                field: "ProtocolSafetyEvidence domain/kind",
            });
        }
        ensure_non_empty(
            &self.canonical_evidence_bytes,
            "ProtocolSafetyEvidence.canonical_evidence_bytes",
        )?;
        let maximum_payload = MAX_PROTOCOL_SAFETY_EVIDENCE_BYTES
            .checked_sub(PROTOCOL_SAFETY_EVIDENCE_ENVELOPE_OVERHEAD)
            .ok_or(ValidationError::ArithmeticOverflow {
                field: "ProtocolSafetyEvidence maximum payload",
            })?;
        ensure_limit(
            self.canonical_evidence_bytes.len(),
            maximum_payload,
            "ProtocolSafetyEvidence.canonical_evidence_bytes",
        )
    }
}

/// Read-only result of independently verifying one protocol safety proof.
///
/// `evidence_digest` is never trusted from the engine: it is recomputed from
/// the complete canonical [`ProtocolSafetyEvidence`] bytes. Branch ordering
/// is an encoding rule only and grants neither branch protocol preference.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolSafetyEvidenceSummary {
    pub evidence_digest: Hash32,
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub evidence_kind: u16,
    pub consensus_position: ConsensusPosition,
    pub first_view: Option<u64>,
    pub second_view: Option<u64>,
    pub first_value_digest: Hash32,
    pub second_value_digest: Hash32,
    /// Empty when a threshold certificate does not disclose its contributors.
    pub first_signers: Vec<NodeId>,
    /// Empty when a threshold certificate does not disclose its contributors.
    pub second_signers: Vec<NodeId>,
}

impl Validate for ProtocolSafetyEvidenceSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.evidence_digest.is_zero()
            || self.chain_id.is_zero()
            || self.genesis_hash.is_zero()
            || self.protocol_id == ProtocolId::ZERO
            || self.membership_hash.is_zero()
            || self.evidence_kind == 0
            || self.first_value_digest.is_zero()
            || self.second_value_digest.is_zero()
        {
            return Err(ValidationError::Zero {
                field: "ProtocolSafetyEvidenceSummary required fields",
            });
        }
        if self.first_value_digest > self.second_value_digest {
            return Err(ValidationError::Invalid {
                field: "ProtocolSafetyEvidenceSummary branch order",
                reason: "branches must be ordered by value digest",
            });
        }
        self.consensus_position.validate()?;
        ensure_limit(
            self.first_signers.len(),
            MAX_PROTOCOL_SAFETY_EVIDENCE_SIGNERS_PER_BRANCH,
            "ProtocolSafetyEvidenceSummary.first_signers",
        )?;
        ensure_limit(
            self.second_signers.len(),
            MAX_PROTOCOL_SAFETY_EVIDENCE_SIGNERS_PER_BRANCH,
            "ProtocolSafetyEvidenceSummary.second_signers",
        )?;
        ensure_strictly_sorted_by(
            &self.first_signers,
            "ProtocolSafetyEvidenceSummary.first_signers",
            |signer| *signer,
        )?;
        ensure_strictly_sorted_by(
            &self.second_signers,
            "ProtocolSafetyEvidenceSummary.second_signers",
            |signer| *signer,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SafetyEvidenceVerificationError {
    #[error("protocol safety evidence is unsupported")]
    Unsupported,
    #[error("protocol safety evidence is not canonical: {0}")]
    NonCanonical(String),
    #[error("protocol safety evidence length {actual} exceeds maximum {maximum}")]
    TooLarge { actual: u64, maximum: u64 },
    #[error("protocol safety evidence domain/projection does not match")]
    ProjectionMismatch,
    #[error("protocol safety evidence contains an invalid certificate: {0}")]
    InvalidCertificate(String),
    #[error("protocol safety evidence does not contain two conflicting values")]
    NotConflicting,
    #[error("protocol safety evidence digest could not be derived: {0}")]
    Digest(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FactoryError {
    #[error("manifest/configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("bootstrap projection is invalid: {0}")]
    InvalidBootstrap(String),
    #[error("protocol state restore failed: {0}")]
    Restore(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProofVerificationError {
    #[error("native proof is not canonical: {0}")]
    NonCanonical(String),
    #[error("native proof contains a non-member signer")]
    NonMemberSigner,
    #[error("native proof contains a duplicate signer")]
    DuplicateSigner,
    #[error("native proof does not meet quorum")]
    InsufficientQuorum,
    #[error("native proof signature is invalid")]
    InvalidSignature,
    #[error("native proof domain/decision projection does not match")]
    ProjectionMismatch,
    #[error("native proof proves a conflicting decision")]
    ConflictingDecision,
}

pub trait FinalityVerifier: Send + Sync {
    /// Verifies a canonical native proof against one expected decision.
    ///
    /// # Errors
    ///
    /// Returns [`ProofVerificationError`] when canonical decoding, membership,
    /// quorum, signature, domain, or decision binding fails.
    fn verify(
        &self,
        committee: &Committee,
        decision: &VerifiedDecisionCore,
        proof_kind: u16,
        canonical_proof_bytes: &[u8],
    ) -> Result<VerifiedDecisionCore, ProofVerificationError>;
}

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

pub trait ClientAcceptancePolicy: Send + Sync {
    fn evaluate(
        &self,
        committee: &Committee,
        receipts: &ResolvedReceiptSet,
    ) -> ClientAcceptanceResult;
}

/// Genesis-bound verification for clients, observers and recovery readers.
/// Excludes engine construction and local validator identity; isolated
/// verifier-only builds omit voting and state-machine code.
pub trait ProtocolVerifierBundle: Send + Sync {
    /// Returns the exact trusted genesis context against which this bundle was
    /// constructed and whose catalogs were validated.
    fn genesis_context(&self) -> &GenesisContext;

    fn descriptor(&self) -> &ProtocolDescriptor;

    fn codec(&self) -> &dyn ProtocolCodec;

    /// Returns the optional engine restart-state codec. Isolated verifier-only
    /// builds return `None` and link only the wire codec.
    fn restart_state_codec(&self) -> Option<&dyn RestartStateCodec> {
        None
    }

    fn finality_verifier(&self) -> &dyn FinalityVerifier;

    fn client_acceptance_policy(&self) -> &dyn ClientAcceptancePolicy;

    /// Independently verifies a complete protocol safety proof.
    ///
    /// Implementations must recompute every summary field, including the digest.
    ///
    /// # Errors
    ///
    /// Returns [`SafetyEvidenceVerificationError::Unsupported`] by default, or
    /// a protocol-specific verification error from overriding bundles.
    fn verify_protocol_safety_evidence(
        &self,
        _evidence: &ProtocolSafetyEvidence,
    ) -> Result<ProtocolSafetyEvidenceSummary, SafetyEvidenceVerificationError> {
        Err(SafetyEvidenceVerificationError::Unsupported)
    }
}

pub trait ProtocolFactory: Send + Sync {
    /// Retains the live engine and its queued ingress during protocol sleep.
    /// This is suspension of one process, never a durable restart projection.
    fn preserves_engine_on_sleep(&self) -> bool {
        false
    }
    /// Validates required process-local identity material before storage opens.
    /// # Errors
    /// Rejects a missing or mismatched local identity key.
    fn validate_local_identity(&self) -> Result<(), FactoryError> {
        Ok(())
    }

    /// Binds local identity key material, excluded from consensus restart state.
    /// # Errors
    /// Rejects unsupported or mismatched shares.
    fn bind_threshold_share(
        &mut self,
        _share: crypto::ThresholdSecretShare,
    ) -> Result<(), FactoryError> {
        Err(FactoryError::InvalidConfig(
            "protocol does not use threshold shares".into(),
        ))
    }

    /// Returns the validator identity bound to every engine from this factory.
    fn local_node_id(&self) -> NodeId;

    /// Returns the genesis-bound read-only surface shared with the engine.
    fn verifier_bundle(&self) -> Arc<dyn ProtocolVerifierBundle>;

    /// Sizes host SEND/SYNC fan-out capacity from validated protocol parameters.
    /// This is a scheduling hint, not a limit on legal protocol transitions;
    /// the host must admit actual output against its bounded resources.
    fn host_action_burst_hint(&self) -> Option<usize> {
        None
    }

    /// Whether protocol SENDs use the Control consensus position and therefore
    /// need per-peer queue headroom beside ordinary messages.
    fn uses_control_send_position(&self) -> bool {
        true
    }

    /// Restores or creates an engine from the current process-local runtime
    /// context and declared bootstrap projection.
    ///
    /// # Errors
    ///
    /// Returns [`FactoryError`] when the runtime context or bootstrap
    /// projection is invalid, or protocol-private stable state cannot be
    /// restored safely.
    fn create(
        &self,
        runtime_context: EngineRuntimeContext,
        bootstrap: EngineBootstrap,
    ) -> Result<Box<dyn ConsensusEngine>, FactoryError>;
}

#[cfg(test)]
mod tests {
    use borsh::to_vec;
    use types::{
        ChainId, ConsensusPosition, ConsensusPositionKind, Epoch, Hash32, NodeId, ProtocolId,
        Validate,
    };

    use super::{
        FactoryError, PROTOCOL_SAFETY_EVIDENCE_ENVELOPE_OVERHEAD, ProtocolFactory,
        ProtocolSafetyEvidence, ProtocolSafetyEvidenceSummary,
    };

    struct DefaultControlPositionFactory;

    impl ProtocolFactory for DefaultControlPositionFactory {
        fn local_node_id(&self) -> NodeId {
            NodeId(1)
        }

        fn verifier_bundle(&self) -> std::sync::Arc<dyn super::ProtocolVerifierBundle> {
            unreachable!()
        }

        fn create(
            &self,
            _runtime_context: crate::EngineRuntimeContext,
            _bootstrap: crate::EngineBootstrap,
        ) -> Result<Box<dyn crate::ConsensusEngine>, FactoryError> {
            unreachable!()
        }
    }

    fn safety_evidence_summary() -> ProtocolSafetyEvidenceSummary {
        ProtocolSafetyEvidenceSummary {
            evidence_digest: Hash32([1; 32]),
            chain_id: ChainId([2; 32]),
            genesis_hash: Hash32([3; 32]),
            protocol_id: ProtocolId(4),
            epoch: Epoch(0),
            membership_hash: Hash32([4; 32]),
            evidence_kind: 3,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Chain,
                instance: 0,
                index: 0,
            },
            first_view: None,
            second_view: Some(1),
            first_value_digest: Hash32([5; 32]),
            second_value_digest: Hash32([6; 32]),
            // A role-typed protocol may project a genesis anchor as one
            // evidence branch. It has no certificate signers; threshold
            // semantics therefore remain the protocol verifier's job.
            first_signers: Vec::new(),
            second_signers: vec![NodeId(1)],
        }
    }

    #[test]
    fn factories_use_control_send_positions_by_default() {
        assert!(DefaultControlPositionFactory.uses_control_send_position());
    }

    #[test]
    fn safety_evidence_envelope_overhead_is_frozen_to_exact_borsh_bytes() {
        let empty_payload = ProtocolSafetyEvidence {
            chain_id: ChainId([1; 32]),
            genesis_hash: Hash32([2; 32]),
            protocol_id: ProtocolId(1),
            epoch: Epoch(0),
            membership_hash: Hash32([3; 32]),
            evidence_kind: 1,
            canonical_evidence_bytes: Vec::new(),
        };
        assert_eq!(
            to_vec(&empty_payload).expect("Borsh envelope").len(),
            PROTOCOL_SAFETY_EVIDENCE_ENVELOPE_OVERHEAD
        );
    }

    #[test]
    fn safety_evidence_summary_requires_canonical_value_digest_order() {
        safety_evidence_summary()
            .validate()
            .expect("canonical role-typed summary");

        let mut reversed = safety_evidence_summary();
        reversed.first_value_digest = Hash32([7; 32]);
        assert!(reversed.validate().is_err());

        let mut equal = safety_evidence_summary();
        equal.second_value_digest = equal.first_value_digest;
        equal
            .validate()
            .expect("role-typed branches may share one value digest");
    }
}
