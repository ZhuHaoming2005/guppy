use crate::Codec;
use consensus_api::{FactoryError, ProtocolCodec, ProtocolDescriptor, ProtocolVerifierBundle};
use std::sync::Arc;
use types::{BlockId, GenesisContext, Hash32, Validate};

#[derive(Clone, Debug)]
pub struct VerifierBundle {
    pub(crate) codec: Arc<Codec>,
    descriptor: ProtocolDescriptor,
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
        consensus_api::validate_manifest_catalog(&codec.context, codec.as_ref())?;
        let descriptor = ProtocolDescriptor {
            semantics: crate::SEMANTICS,
            payload_catalog: codec.payload_descriptors().to_vec(),
        };
        descriptor
            .validate()
            .map_err(|e| FactoryError::InvalidConfig(e.to_string()))?;
        Ok(Self { codec, descriptor })
    }
    /// # Errors
    /// Rejects invalid parameters or codec bounds before genesis is sealed.
    pub fn derive_manifest_catalog_hash(context: &GenesisContext) -> Result<Hash32, FactoryError> {
        Codec::new(context.clone(), Hash32([0xff; 32]), BlockId([0xff; 32]))
            .and_then(|c| c.manifest_catalog_hash())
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
}
