use std::sync::Arc;

use thiserror::Error;
use types::{GenesisContext, NodeId};

use crate::{
    ConsensusEngine, EngineBootstrap, EngineRuntimeContext, ProtocolCodec, ProtocolDescriptor,
};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FactoryError {
    #[error("manifest/configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("bootstrap projection is invalid: {0}")]
    InvalidBootstrap(String),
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
}

pub trait ProtocolFactory: Send + Sync {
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

    /// Creates an engine from the current process-local runtime context and
    /// the genesis bootstrap projection.
    ///
    /// # Errors
    ///
    /// Returns [`FactoryError`] when the runtime context or bootstrap
    /// projection is invalid.
    fn create(
        &self,
        runtime_context: EngineRuntimeContext,
        bootstrap: EngineBootstrap,
    ) -> Result<Box<dyn ConsensusEngine>, FactoryError>;
}
