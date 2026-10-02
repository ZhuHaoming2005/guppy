use super::{
    Address32, Balance, BorshDeserialize, BorshSerialize, ChainId, Hash32, Nonce, Validate,
    ValidationError, ensure_strictly_sorted_by,
};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct InitialAccount {
    pub address: Address32,
    pub balance: Balance,
    pub next_nonce: Nonce,
}

impl Validate for InitialAccount {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ConsensusCriticalLimits {
    pub max_tx_bytes: u32,
    pub max_memo_bytes: u32,
    pub max_transactions_per_block: u32,
    pub max_block_bytes: u32,
    pub max_tx_lifetime_blocks: u64,
    pub max_certificate_signers: u32,
    pub max_protocol_payload_bytes: u32,
    pub max_sync_object_bytes: u64,
    pub max_sync_session_bytes: u64,
    pub max_sync_chunk_bytes: u32,
    pub max_recovery_manifest_entries: u32,
}

impl Validate for ConsensusCriticalLimits {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.max_tx_bytes == 0
            || self.max_transactions_per_block == 0
            || self.max_block_bytes == 0
            || self.max_tx_lifetime_blocks == 0
            || self.max_certificate_signers == 0
            || self.max_protocol_payload_bytes == 0
            || self.max_sync_object_bytes == 0
            || self.max_sync_session_bytes == 0
            || self.max_sync_chunk_bytes == 0
        {
            return Err(ValidationError::Zero {
                field: "ConsensusCriticalLimits positive limits",
            });
        }
        if self.max_sync_session_bytes < self.max_sync_object_bytes {
            return Err(ValidationError::Invalid {
                field: "max_sync_session_bytes",
                reason: "session budget must contain one maximum object",
            });
        }
        if u64::from(self.max_sync_chunk_bytes) > self.max_sync_object_bytes {
            return Err(ValidationError::Invalid {
                field: "max_sync_chunk_bytes",
                reason: "chunk budget cannot exceed object budget",
            });
        }
        if self.max_recovery_manifest_entries < 4 {
            return Err(ValidationError::Invalid {
                field: "max_recovery_manifest_entries",
                reason: "recovery manifests require at least four entries",
            });
        }
        // The fixed-width SignedTransfer prefix is 196 bytes; the memo bytes
        // follow its u32 vector length.  A configured maximum memo must
        // therefore be representable by max_tx_bytes, and every maximum-sized
        // accepted transaction must fit a singleton block (header plus a
        // four-byte body-vector length).
        let maximum_transfer_bytes = 196_u64.checked_add(u64::from(self.max_memo_bytes)).ok_or(
            ValidationError::ArithmeticOverflow {
                field: "max transaction encoding",
            },
        )?;
        if u64::from(self.max_tx_bytes) < maximum_transfer_bytes {
            return Err(ValidationError::Invalid {
                field: "max_tx_bytes/max_memo_bytes",
                reason: "the maximum memo must fit one canonical signed transfer",
            });
        }
        let singleton_block_bytes = crate::CANONICAL_BLOCK_HEADER_BYTES
            .checked_add(4)
            .and_then(|value| value.checked_add(u64::from(self.max_tx_bytes)))
            .ok_or(ValidationError::ArithmeticOverflow {
                field: "singleton block encoding",
            })?;
        if u64::from(self.max_block_bytes) < singleton_block_bytes {
            return Err(ValidationError::Invalid {
                field: "max_block_bytes/max_tx_bytes",
                reason: "one maximum canonical transaction must fit a block",
            });
        }
        let full_block_object_bytes = u64::from(self.max_block_bytes);
        if self.max_sync_object_bytes < full_block_object_bytes {
            return Err(ValidationError::Invalid {
                field: "max_sync_object_bytes/max_block_bytes",
                reason: "one maximum FullBlock must fit a sync object",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct GenesisCore {
    pub chain_id: ChainId,
    pub membership_hash: Hash32,
    pub protocol_manifest_hash: Hash32,
    pub initial_accounts: Vec<InitialAccount>,
    pub initial_state_root: Hash32,
    pub consensus_critical_limits: ConsensusCriticalLimits,
}

impl Validate for GenesisCore {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_strictly_sorted_by(
            &self.initial_accounts,
            "GenesisCore.initial_accounts",
            |account| account.address,
        )?;
        for account in &self.initial_accounts {
            account.validate()?;
        }
        self.consensus_critical_limits.validate()
    }
}
