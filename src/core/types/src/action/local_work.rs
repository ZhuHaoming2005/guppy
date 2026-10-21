use super::{WorkClass, WorkSubject};
use crate::{BlockId, Hash32, ValidationError, strict::Validate};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum LocalWorkBody {
    BuildProposal {
        parent_block_id: BlockId,
        target_height: u64,
        max_tx_count: u32,
        max_block_bytes: u32,
    } = 1,
    ValidateBlock {
        block_id: BlockId,
        parent_block_id: BlockId,
        height: u64,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
    } = 2,
}

impl Validate for LocalWorkBody {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::BuildProposal {
                target_height,
                max_tx_count,
                max_block_bytes,
                ..
            } => {
                if *target_height == 0 || *max_tx_count == 0 || *max_block_bytes == 0 {
                    Err(ValidationError::Zero {
                        field: "BUILD_PROPOSAL height/limits",
                    })
                } else {
                    Ok(())
                }
            }
            Self::ValidateBlock {
                height,
                subject,
                authorization_digest,
                ..
            } => {
                if *height == 0 || authorization_digest.is_zero() {
                    return Err(ValidationError::Zero {
                        field: "VALIDATE_BLOCK height/authorization",
                    });
                }
                subject.validate()
            }
        }
    }
}
