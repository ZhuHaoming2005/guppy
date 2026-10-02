//! Trusted genesis identity and client error boundary.

use super::{Committee, CryptoError, Error, GenesisContext, Hash32, validate_genesis_context};

/// Whether receipt acceptance enforces the normal cross-replica threshold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientSafetyMode {
    /// Verify the trusted genesis bundle and at least `f+1` matching receipts.
    Verified,
    /// Development-only, explicitly unsafe single-node acceptance.
    UnsafeSingleNode,
}

impl ClientSafetyMode {
    /// Stable diagnostic label required in CLI and API output.
    #[must_use]
    pub const fn diagnostic_label(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED_F_PLUS_ONE",
            Self::UnsafeSingleNode => "UNSAFE_SINGLE_NODE",
        }
    }
}

/// A locally trusted, cross-object-validated genesis bundle.
///
/// The server can be compared with this value but can never create one on the
/// client's behalf. This prevents a node response from self-authorizing its own
/// committee keys or fault bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedGenesis {
    context: GenesisContext,
    genesis_hash: Hash32,
}

impl TrustedGenesis {
    /// Validates all structural and cryptographic projections in the bundle.
    ///
    /// # Errors
    ///
    /// Returns an error when genesis, membership, manifest, state-root, or key
    /// projections are invalid.
    pub fn new(context: GenesisContext) -> Result<Self, ClientError> {
        let genesis_hash = validate_genesis_context(&context)?;
        Ok(Self {
            context,
            genesis_hash,
        })
    }

    #[must_use]
    pub const fn context(&self) -> &GenesisContext {
        &self.context
    }

    #[must_use]
    pub const fn genesis_hash(&self) -> Hash32 {
        self.genesis_hash
    }

    #[must_use]
    pub const fn committee(&self) -> &Committee {
        &self.context.committee
    }

    #[must_use]
    pub const fn fault_bound(&self) -> u32 {
        self.context.manifest.fault_bound_f
    }

    /// Checks a node's public identity against the out-of-band trust anchor.
    ///
    /// # Errors
    ///
    /// Returns an error when any public chain/protocol identity field differs
    /// from the trusted bundle.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_remote_identity(
        &self,
        chain_id: types::ChainId,
        genesis_hash: Hash32,
        membership_hash: Hash32,
        protocol_id: types::ProtocolId,
        epoch: types::Epoch,
    ) -> Result<(), ClientError> {
        let manifest = &self.context.manifest;
        let genesis = &self.context.genesis;
        if chain_id != genesis.chain_id
            || genesis_hash != self.genesis_hash
            || membership_hash != genesis.membership_hash
            || protocol_id != manifest.protocol_id
            || epoch != manifest.epoch
        {
            return Err(ClientError::RemoteIdentityMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("cryptographic or canonical domain verification failed: {0}")]
    CryptographicVerification(#[from] CryptoError),
    #[error("remote node identity does not match the trusted genesis bundle")]
    RemoteIdentityMismatch,
    #[error("protocol verifier does not match the trusted genesis bundle")]
    ProtocolSemanticsMismatch,
    #[error("receipt set is not in canonical order or contains duplicate content")]
    NonCanonicalReceiptSet,
    #[error("receipt set contains two independently accepted match digests")]
    ConflictingAcceptedReceiptGroups,
    #[error("receipt threshold arithmetic overflow")]
    ThresholdOverflow,
}
