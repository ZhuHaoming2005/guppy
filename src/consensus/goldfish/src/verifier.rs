use consensus_api::{FinalityVerifier, ProofVerificationError};
use types::{Committee, VerifiedDecisionCore};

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
