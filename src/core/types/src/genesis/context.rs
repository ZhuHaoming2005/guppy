use super::{
    BlockId, BorshDeserialize, BorshSerialize, Committee, ConsensusManifest, GenesisCore, Hash32,
    PayloadDescriptor, Validate, ValidationError, ensure_strictly_sorted_by,
};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FinalizedExecutionAnchor {
    pub genesis_hash: Hash32,
    pub block_id: BlockId,
    pub height: u64,
    pub state_root: Hash32,
}

impl Validate for FinalizedExecutionAnchor {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct GenesisContext {
    pub genesis: GenesisCore,
    pub committee: Committee,
    pub manifest: ConsensusManifest,
}

impl Validate for GenesisContext {
    fn validate(&self) -> Result<(), ValidationError> {
        self.genesis.validate()?;
        self.committee.validate()?;
        self.manifest.validate()?;
        if self.genesis.chain_id != self.committee.chain_id
            || self.committee.epoch != self.manifest.epoch
            || self.manifest.expected_n as usize != self.committee.members.len()
        {
            return Err(ValidationError::ProjectionMismatch {
                field: "GenesisContext cross-object domain",
            });
        }
        if self
            .genesis
            .consensus_critical_limits
            .max_certificate_signers
            != self.manifest.expected_n
        {
            return Err(ValidationError::ProjectionMismatch {
                field: "max_certificate_signers/expected_n",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Catalog {
    pub payloads: Vec<PayloadDescriptor>,
}

impl Validate for Catalog {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.payloads.is_empty() {
            return Err(ValidationError::Required {
                field: "Catalog.payloads",
            });
        }
        ensure_strictly_sorted_by(&self.payloads, "Catalog.payloads", |entry| entry.kind)?;
        for descriptor in &self.payloads {
            descriptor.validate()?;
        }
        Ok(())
    }
}
