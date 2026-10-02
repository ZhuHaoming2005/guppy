use crate::{Codec, Finality};
use consensus_api::{
    ClientAcceptancePolicy, FactoryError, FinalityVerifier, MatchingBlockReceiptPolicy,
    ProtocolCodec, ProtocolDescriptor, ProtocolStateRetention, ProtocolVerifierBundle,
};
use std::sync::Arc;
use types::{BlockId, GenesisContext, Hash32, Validate};

#[derive(Clone, Debug)]
pub struct VerifierBundle {
    pub(crate) codec: Arc<Codec>,
    descriptor: ProtocolDescriptor,
    client: MatchingBlockReceiptPolicy,
}
impl VerifierBundle {
    /// # Errors
    /// Rejects mismatched genesis, capabilities, key commitments or catalogs.
    pub fn new(context: GenesisContext) -> Result<Self, FactoryError> {
        let (hash, block) = consensus_api::validate_protocol_genesis(&context, crate::PROTOCOL_ID)?;
        let codec = Arc::new(
            Codec::new(context, hash, block)
                .map_err(|e| FactoryError::InvalidConfig(e.to_string()))?,
        );
        consensus_api::validate_manifest_catalogs(&codec.context, codec.as_ref())?;
        let descriptor = ProtocolDescriptor {
            semantics: crate::SEMANTICS,
            state_retention: ProtocolStateRetention::None,
            allow_empty_proposals: true,
            report_finalized_cursor: false,
            execution_snapshots: false,
            payload_catalog: codec.payload_descriptors().to_vec(),
            native_proof_catalog: Vec::new(),
        };
        descriptor
            .validate()
            .map_err(|e| FactoryError::InvalidConfig(e.to_string()))?;
        Ok(Self {
            client: MatchingBlockReceiptPolicy::new(
                codec.context.clone(),
                hash,
                descriptor.semantics,
                "Goldfish",
            ),
            codec,
            descriptor,
        })
    }
    /// # Errors
    /// Rejects invalid parameters or codec bounds before genesis is sealed.
    pub fn derive_manifest_catalog_hashes(
        context: &GenesisContext,
    ) -> Result<(Hash32, Hash32), FactoryError> {
        Codec::new(context.clone(), Hash32([0xff; 32]), BlockId([0xff; 32]))
            .and_then(|c| c.manifest_catalog_hashes())
            .map_err(|e| FactoryError::InvalidConfig(e.to_string()))
    }
    #[must_use]
    pub fn codec(&self) -> &Codec {
        &self.codec
    }
}
impl ProtocolVerifierBundle for VerifierBundle {
    fn genesis_context(&self) -> &GenesisContext {
        &self.codec.context
    }
    fn descriptor(&self) -> &ProtocolDescriptor {
        &self.descriptor
    }
    fn codec(&self) -> &dyn ProtocolCodec {
        self.codec.as_ref()
    }
    fn finality_verifier(&self) -> &dyn FinalityVerifier {
        &Finality
    }
    fn client_acceptance_policy(&self) -> &dyn ClientAcceptancePolicy {
        &self.client
    }
}
