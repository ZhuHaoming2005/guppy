use crate::{
    ActionObjectRef, Address32, Balance, BlockId, ChainId, FinalizedExecutionAnchor, Hash32,
    NodeId, Nonce, ProtocolId, ValidationError, WorkClass, WorkSubject,
    strict::{Validate, ensure_non_empty, ensure_strictly_sorted_by},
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
    BlockAncestry {
        head_block_id: BlockId,
        stop_block_id_exclusive: Option<BlockId>,
        max_blocks: u32,
    } = 2,
    ExecutionSnapshot {
        anchor_block_id: BlockId,
        height: u64,
        state_root: Hash32,
    } = 3,
    ProtocolObject {
        protocol_object_kind: u16,
        object_id: Hash32,
    } = 4,
    ContentObject {
        content_object_kind: u8,
        object_id: Hash32,
    } = 5,
}

impl Validate for SyncObjectSelector {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::BlockAncestry { max_blocks, .. } if *max_blocks == 0 => {
                Err(ValidationError::Zero {
                    field: "SyncObjectSelector.max_blocks",
                })
            }
            Self::ProtocolObject {
                protocol_object_kind,
                ..
            } if *protocol_object_kind == 0 => Err(ValidationError::Zero {
                field: "protocol object kind",
            }),
            Self::ContentObject {
                content_object_kind,
                ..
            } => {
                if matches!(*content_object_kind, 3 | 4 | 7 | 8 | 9) {
                    Ok(())
                } else {
                    Err(ValidationError::Invalid {
                        field: "content object kind",
                        reason: "CONTENT_OBJECT permits decision/finality/batch objects and snapshot pages",
                    })
                }
            }
            Self::Block { .. }
            | Self::BlockAncestry { .. }
            | Self::ExecutionSnapshot { .. }
            | Self::ProtocolObject { .. } => Ok(()),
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
    ExecutionSnapshot = 2,
    ProtocolObject = 3,
    ContentObject = 4,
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
        if !matches!(self.selector, SyncObjectSelector::BlockAncestry { .. })
            && self.entries.len() != 1
        {
            return Err(ValidationError::Invalid {
                field: "SyncManifestCore.entries",
                reason: "non-ancestry selectors return exactly one object",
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

/// Maximum number of accounts carried by one canonical snapshot page.
pub const SNAPSHOT_PAGE_ACCOUNTS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ExecutionSnapshotManifest {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub anchor_block_id: BlockId,
    pub height: u64,
    pub state_root: Hash32,
    pub account_count: u64,
    pub page_accounts: u16,
    pub first_page: Option<Hash32>,
}

impl Validate for ExecutionSnapshotManifest {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.page_accounts == 0 || usize::from(self.page_accounts) > SNAPSHOT_PAGE_ACCOUNTS {
            return Err(ValidationError::Invalid {
                field: "ExecutionSnapshotManifest.page_accounts",
                reason: "invalid page capacity",
            });
        }
        if (self.account_count == 0) != self.first_page.is_none()
            || self.first_page.is_some_and(|id| id.is_zero())
        {
            return Err(ValidationError::Invalid {
                field: "snapshot manifest",
                reason: "account count and first page disagree",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ExecutionSnapshotPage {
    pub next_page: Option<Hash32>,
    pub accounts: Vec<StateSnapshotAccount>,
}

impl Validate for ExecutionSnapshotPage {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.accounts.is_empty()
            || self.accounts.len() > SNAPSHOT_PAGE_ACCOUNTS
            || self.next_page.is_some_and(|id| id.is_zero())
        {
            return Err(ValidationError::Invalid {
                field: "snapshot page",
                reason: "invalid page size or successor",
            });
        }
        ensure_strictly_sorted_by(&self.accounts, "snapshot page accounts", |account| {
            account.address
        })
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum HistoricalOrderKind {
    Slot = 1,
    BlockHeight = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HistoricalLedgerRange {
    pub order_kind: HistoricalOrderKind,
    pub start_exclusive: u64,
    pub end_inclusive: u64,
    pub start_anchor: FinalizedExecutionAnchor,
    pub end_anchor: FinalizedExecutionAnchor,
}

/// Compact SLOT cursor projection used by the final checkpoint-install gate.
///
/// The corresponding recovery-request digest binds the full
/// [`HistoricalLedgerRange`], while the snapshot reference binds the end
/// execution anchor. Keeping only the cursors here avoids duplicating both
/// anchors in every durable completion action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HistoricalSlotRange {
    pub start_exclusive: u64,
    pub end_inclusive: u64,
}

impl Validate for HistoricalSlotRange {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.start_exclusive >= self.end_inclusive {
            return Err(ValidationError::Invalid {
                field: "HistoricalSlotRange range",
                reason: "checkpoint install requires a non-empty SLOT suffix",
            });
        }
        Ok(())
    }
}

impl Validate for HistoricalLedgerRange {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.end_inclusive < self.start_exclusive {
            return Err(ValidationError::Invalid {
                field: "HistoricalLedgerRange range",
                reason: "end cannot precede start",
            });
        }
        if self.start_anchor.genesis_hash != self.end_anchor.genesis_hash {
            return Err(ValidationError::ProjectionMismatch {
                field: "HistoricalLedgerRange anchor genesis",
            });
        }
        match self.order_kind {
            HistoricalOrderKind::Slot => {
                if self.start_anchor.height > self.start_exclusive
                    || self.end_anchor.height > self.end_inclusive
                {
                    return Err(ValidationError::Invalid {
                        field: "HistoricalLedgerRange SLOT anchors",
                        reason: "anchor height cannot exceed its slot cursor",
                    });
                }
            }
            HistoricalOrderKind::BlockHeight => {
                if self.start_anchor.height != self.start_exclusive
                    || self.end_anchor.height != self.end_inclusive
                {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "HistoricalLedgerRange HEIGHT anchors",
                    });
                }
            }
        }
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
