use super::{ActionObjectKind, ActionObjectRef, WorkClass, WorkSubject};
use crate::{
    BlockId, Hash32, NodeId, ValidationError,
    strict::Validate,
    sync::{HistoricalLedgerRange, HistoricalOrderKind},
};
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
    /// Materialize one execution snapshot for transfer or local retention.
    ExportSnapshot {
        requester: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
        range: HistoricalLedgerRange,
        expected_snapshot_id: Option<Hash32>,
    } = 3,
    /// Verify and atomically install one downloaded execution snapshot.
    InstallSnapshot {
        source: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
        snapshot_ref: ActionObjectRef,
        last_contiguous_slot: u64,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
    } = 4,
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
            Self::ExportSnapshot {
                requester,
                operation_id,
                request_digest,
                range,
                expected_snapshot_id,
            } => {
                if requester.get() == 0
                    || operation_id.is_zero()
                    || request_digest.is_zero()
                    || expected_snapshot_id.is_some_and(|id| id.is_zero())
                {
                    return Err(ValidationError::Zero {
                        field: "EXPORT_SNAPSHOT identity",
                    });
                }
                range.validate()?;
                if range.order_kind != HistoricalOrderKind::Slot {
                    return Err(ValidationError::Invalid {
                        field: "EXPORT_SNAPSHOT range",
                        reason: "snapshot history is SLOT ordered",
                    });
                }
                Ok(())
            }
            Self::InstallSnapshot {
                source,
                operation_id,
                request_digest,
                snapshot_ref,
                last_contiguous_slot,
                class,
                subject,
                authorization_digest,
            } => {
                if source.get() == 0
                    || operation_id.is_zero()
                    || request_digest.is_zero()
                    || *last_contiguous_slot == 0
                    || authorization_digest.is_zero()
                {
                    return Err(ValidationError::Zero {
                        field: "INSTALL_SNAPSHOT identity",
                    });
                }
                snapshot_ref.validate()?;
                if snapshot_ref.object_kind != ActionObjectKind::ExecutionSnapshot
                    || snapshot_ref.object_id.is_zero()
                {
                    return Err(ValidationError::Invalid {
                        field: "INSTALL_SNAPSHOT snapshot_ref",
                        reason: "must name a canonical ExecutionSnapshotManifest",
                    });
                }
                if *class != WorkClass::StateTransfer {
                    return Err(ValidationError::Invalid {
                        field: "INSTALL_SNAPSHOT class",
                        reason: "must be STATE_TRANSFER",
                    });
                }
                subject.validate()?;
                let WorkSubject::Snapshot { snapshot_id, .. } = subject else {
                    return Err(ValidationError::Invalid {
                        field: "INSTALL_SNAPSHOT subject",
                        reason: "must be a SNAPSHOT subject",
                    });
                };
                if *snapshot_id != snapshot_ref.object_id {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "INSTALL_SNAPSHOT subject/snapshot",
                    });
                }
                Ok(())
            }
        }
    }
}
