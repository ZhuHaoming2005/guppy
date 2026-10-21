use crate::{
    ActionObjectRef, Address32, Balance, BlockId, ChainId, Hash32, NodeId, Nonce, ProtocolId,
    ValidationError, WorkClass, WorkSubject,
    strict::{Validate, ensure_non_empty},
};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncScope {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: u64,
    pub membership_hash: Hash32,
    pub requester: NodeId,
    pub responder: NodeId,
    pub sync_request_id: Hash32,
    pub sync_session_id: Hash32,
}

impl Validate for SyncScope {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_id.0 == 0 {
            return Err(ValidationError::Invalid {
                field: "SyncScope.protocol_id",
                reason: "zero protocol ID",
            });
        }
        if self.requester == self.responder {
            return Err(ValidationError::Invalid {
                field: "SyncScope requester/responder",
                reason: "sync peers must be distinct",
            });
        }
        if self.sync_request_id.is_zero() || self.sync_session_id.is_zero() {
            return Err(ValidationError::Zero {
                field: "SyncScope request/session ID",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SyncObjectSelector {
    Block {
        block_id: BlockId,
    } = 1,
    ProtocolObject {
        protocol_object_kind: u16,
        object_id: Hash32,
    } = 4,
}

impl Validate for SyncObjectSelector {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::ProtocolObject {
                protocol_object_kind,
                ..
            } if *protocol_object_kind == 0 => Err(ValidationError::Zero {
                field: "protocol object kind",
            }),
            Self::Block { .. } | Self::ProtocolObject { .. } => Ok(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncRequestCore {
    pub scope: SyncScope,
    pub selector: SyncObjectSelector,
    pub class: WorkClass,
    pub subject: WorkSubject,
    pub authorization_digest: Hash32,
}

impl Validate for SyncRequestCore {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        self.selector.validate()?;
        self.subject.validate()?;
        if self.authorization_digest.is_zero() {
            return Err(ValidationError::Zero {
                field: "SyncRequestCore.authorization_digest",
            });
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SyncManifestObjectKind {
    Block = 1,
    ProtocolObject = 3,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncObjectManifestEntry {
    pub ordinal: u32,
    pub object_kind: SyncManifestObjectKind,
    pub object_id: Hash32,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub full_hash: Hash32,
}

impl Validate for SyncObjectManifestEntry {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.total_bytes == 0 || self.chunk_size == 0 || self.chunk_count == 0 {
            return Err(ValidationError::Zero {
                field: "SyncObjectManifestEntry lengths",
            });
        }
        let expected = self
            .total_bytes
            .checked_add(u64::from(self.chunk_size) - 1)
            .and_then(|value| value.checked_div(u64::from(self.chunk_size)))
            .ok_or(ValidationError::ArithmeticOverflow {
                field: "sync chunk count",
            })?;
        if expected != u64::from(self.chunk_count) {
            return Err(ValidationError::ProjectionMismatch {
                field: "SyncObjectManifestEntry.chunk_count",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncManifestCore {
    pub scope: SyncScope,
    pub selector: SyncObjectSelector,
    pub entries: Vec<SyncObjectManifestEntry>,
}

impl Validate for SyncManifestCore {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        self.selector.validate()?;
        if self.entries.is_empty() {
            return Err(ValidationError::Required {
                field: "SyncManifestCore.entries",
            });
        }
        for (index, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if entry.ordinal as usize != index {
                return Err(ValidationError::ProjectionMismatch {
                    field: "SyncObjectManifestEntry.ordinal",
                });
            }
        }
        if self.entries.len() != 1 {
            return Err(ValidationError::Invalid {
                field: "SyncManifestCore.entries",
                reason: "every selector returns exactly one object",
            });
        }
        Ok(())
    }
}

impl SyncManifestCore {
    /// Validates the manifest and its configured entry, object, session, and chunk budgets.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when the manifest is invalid, a budget is
    /// exceeded, or total-byte arithmetic overflows.
    pub fn validate_budgets(
        &self,
        max_entries: u32,
        max_object_bytes: u64,
        max_session_bytes: u64,
        max_chunk_bytes: u32,
    ) -> Result<(), ValidationError> {
        self.validate()?;
        if self.entries.len() > max_entries as usize {
            return Err(ValidationError::LimitExceeded {
                field: "SyncManifestCore.entries",
                actual: self.entries.len() as u64,
                maximum: u64::from(max_entries),
            });
        }
        let mut total = 0_u64;
        for entry in &self.entries {
            if entry.total_bytes > max_object_bytes || entry.chunk_size > max_chunk_bytes {
                return Err(ValidationError::LimitExceeded {
                    field: "sync object/chunk budget",
                    actual: entry.total_bytes,
                    maximum: max_object_bytes,
                });
            }
            total = total.checked_add(entry.total_bytes).ok_or(
                ValidationError::ArithmeticOverflow {
                    field: "sync session total bytes",
                },
            )?;
        }
        if total > max_session_bytes {
            return Err(ValidationError::LimitExceeded {
                field: "sync session total bytes",
                actual: total,
                maximum: max_session_bytes,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncChunk {
    pub scope: SyncScope,
    pub manifest_id: Hash32,
    pub object_id: Hash32,
    pub chunk_index: u32,
    pub chunk_hash: Hash32,
    pub chunk_bytes: Vec<u8>,
}

impl Validate for SyncChunk {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        ensure_non_empty(&self.chunk_bytes, "SyncChunk.chunk_bytes")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncComplete {
    pub scope: SyncScope,
    pub manifest_id: Hash32,
    pub verified_object_ids: Vec<Hash32>,
}

impl Validate for SyncComplete {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        if self.verified_object_ids.is_empty() {
            Err(ValidationError::Required {
                field: "SyncComplete.verified_object_ids",
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncCancel {
    pub scope: SyncScope,
    pub reason_code: u16,
}

impl Validate for SyncCancel {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        if (1..=4).contains(&self.reason_code) {
            Ok(())
        } else {
            Err(ValidationError::UnknownDiscriminant {
                field: "SyncCancel.reason_code",
                value: u64::from(self.reason_code),
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SyncError {
    pub scope: SyncScope,
    pub error_code: u16,
    pub retryable: bool,
}

impl Validate for SyncError {
    fn validate(&self) -> Result<(), ValidationError> {
        self.scope.validate()?;
        if !(1..=7).contains(&self.error_code) {
            return Err(ValidationError::UnknownDiscriminant {
                field: "SyncError.error_code",
                value: u64::from(self.error_code),
            });
        }
        if self.retryable && !matches!(self.error_code, 6 | 7) {
            return Err(ValidationError::Invalid {
                field: "SyncError.retryable",
                reason: "only INTERNAL_UNAVAILABLE and OVERLOADED are retryable",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StateSnapshotAccount {
    pub address: Address32,
    pub balance: Balance,
    pub next_nonce: Nonce,
}

impl Validate for StateSnapshotAccount {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AvailableObject {
    pub object_ref: ActionObjectRef,
    pub canonical_bytes: Vec<u8>,
}

impl Validate for AvailableObject {
    fn validate(&self) -> Result<(), ValidationError> {
        self.object_ref.validate()?;
        ensure_non_empty(&self.canonical_bytes, "AvailableObject.canonical_bytes")
    }
}
