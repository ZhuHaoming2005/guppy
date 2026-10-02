use super::{
    BlockId, BorshDeserialize, BorshSerialize, Committee, ConsensusManifest, GenesisCore, Hash32,
    NativeProofDescriptor, PayloadDescriptor, Validate, ValidationError, ensure_strictly_sorted_by,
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
pub struct FinalizedDeliveryCursor {
    pub last_contiguous_slot: u64,
    pub anchor: FinalizedExecutionAnchor,
}

impl Validate for FinalizedDeliveryCursor {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.last_contiguous_slot < self.anchor.height {
            return Err(ValidationError::Invalid {
                field: "FinalizedDeliveryCursor.last_contiguous_slot",
                reason: "slot cursor cannot trail the execution anchor height",
            });
        }
        self.anchor.validate()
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
    pub native_proofs: Vec<NativeProofDescriptor>,
}

impl Validate for Catalog {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.payloads.is_empty() {
            return Err(ValidationError::Required {
                field: "Catalog.payloads",
            });
        }
        ensure_strictly_sorted_by(&self.payloads, "Catalog.payloads", |entry| entry.kind)?;
        ensure_strictly_sorted_by(&self.native_proofs, "Catalog.native_proofs", |entry| {
            entry.native_proof_kind
        })?;
        for descriptor in &self.payloads {
            descriptor.validate()?;
        }
        for descriptor in &self.native_proofs {
            descriptor.validate()?;
        }
        Ok(())
    }
}
