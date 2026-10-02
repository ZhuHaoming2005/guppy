use crate::{BlockId, Hash32, ValidationError, strict::Validate};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum WorkClass {
    Normal = 1,
    Finalization = 2,
    Recovery = 3,
    StateTransfer = 4,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum WorkSubject {
    Block {
        block_id: BlockId,
    } = 1,
    Snapshot {
        anchor_block_id: BlockId,
        snapshot_id: Hash32,
    } = 2,
    /// Protocol-defined work that is correlated solely by a canonical object.
    Object {
        object_id: Hash32,
    } = 3,
}

impl WorkSubject {
    /// Returns a public block that the host must retain while this work is live.
    #[must_use]
    pub const fn block_cache_root(&self) -> Option<BlockId> {
        match self {
            Self::Block { block_id } => Some(*block_id),
            Self::Snapshot {
                anchor_block_id, ..
            } => Some(*anchor_block_id),
            Self::Object { .. } => None,
        }
    }
}

impl Validate for WorkSubject {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Block { block_id } if block_id.is_zero() => Err(ValidationError::Zero {
                field: "WorkSubject block identity",
            }),
            Self::Snapshot { snapshot_id, .. } if snapshot_id.is_zero() => {
                Err(ValidationError::Zero {
                    field: "WorkSubject snapshot identity",
                })
            }
            Self::Object { object_id } if object_id.is_zero() => Err(ValidationError::Zero {
                field: "WorkSubject object identity",
            }),
            _ => Ok(()),
        }
    }
}
