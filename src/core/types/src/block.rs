use crate::{BlockId, ChainId, Hash32, SignedTransfer, ValidationError, strict::Validate};
use borsh::{BorshDeserialize, BorshSerialize, object_length};

pub const GENESIS_BLOCK_RECORD: u8 = 1;
pub const REGULAR_BLOCK_RECORD: u8 = 2;
pub const CANONICAL_BLOCK_HEADER_BYTES: u64 = 184;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlockHeader {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub epoch: u64,
    pub height: u64,
    pub parent_block_id: BlockId,
    pub tx_count: u32,
    pub tx_root: Hash32,
    pub state_root: Hash32,
    pub body_bytes: u32,
}

impl Validate for BlockHeader {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.height == 0 {
            return Err(ValidationError::Invalid {
                field: "BlockHeader.height",
                reason: "regular blocks start at height one",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[repr(transparent)]
pub struct BlockBody(pub Vec<SignedTransfer>);

impl Validate for BlockBody {
    fn validate(&self) -> Result<(), ValidationError> {
        for transaction in &self.0 {
            transaction.validate()?;
        }
        Ok(())
    }
}

impl BlockBody {
    #[must_use]
    pub fn transactions(&self) -> &[SignedTransfer] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct GenesisBlockCore {
    pub genesis_hash: Hash32,
    pub initial_state_root: Hash32,
}

impl Validate for GenesisBlockCore {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FullBlock {
    pub header: BlockHeader,
    pub body: BlockBody,
}

impl Validate for FullBlock {
    fn validate(&self) -> Result<(), ValidationError> {
        self.header.validate()?;
        self.body.validate()?;
        let tx_count =
            u32::try_from(self.body.0.len()).map_err(|_| ValidationError::ArithmeticOverflow {
                field: "BlockBody transaction count",
            })?;
        if tx_count != self.header.tx_count {
            return Err(ValidationError::ProjectionMismatch {
                field: "BlockHeader.tx_count",
            });
        }
        let body_len = object_length(&self.body).map_err(|_| ValidationError::Invalid {
            field: "BlockBody",
            reason: "failed to encode canonical Borsh bytes",
        })?;
        let body_bytes =
            u32::try_from(body_len).map_err(|_| ValidationError::ArithmeticOverflow {
                field: "BlockHeader.body_bytes",
            })?;
        if body_bytes != self.header.body_bytes {
            return Err(ValidationError::ProjectionMismatch {
                field: "BlockHeader.body_bytes",
            });
        }
        Ok(())
    }
}
