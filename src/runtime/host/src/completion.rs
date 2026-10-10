use std::sync::Arc;

use consensus_api::AvailableObject;
use types::{
    ActionObjectRef, AuthorityOperationId, BlockValue, DeliveryBatchId, FinalizedDeliveryCursor,
    FinalizedExecutionAnchor, RecoverySessionId,
};

use crate::{ActionTicket, CompletionDisposition, HostError, HostHandle};

impl HostHandle {
    /// Whether unavailable validation attempts return to the engine for retry.
    #[must_use]
    pub const fn defers_unavailable_validation(&self) -> bool {
        self.observes_validation_availability
    }

    /// Reports readiness without completing or replacing the validation ticket.
    /// Engines without a timed available-work barrier incur no extra turns.
    ///
    /// # Errors
    /// Returns non-retryable correlation, closed-host or engine errors.
    pub async fn validation_availability(
        &self,
        ticket: ActionTicket,
        available: bool,
    ) -> Result<CompletionDisposition, HostError> {
        if !self.observes_validation_availability {
            return Ok(CompletionDisposition::Applied);
        }
        self.complete_with_backpressure(ActionCompletion::ValidationAvailability {
            ticket,
            available,
        })
        .await
    }

    /// Retries bounded lane pressure without changing the action ticket or
    /// treating a retired completion as an engine failure.
    ///
    /// # Errors
    /// Returns non-retryable correlation, closed-host or engine errors.
    pub async fn complete_with_backpressure(
        &self,
        completion: ActionCompletion,
    ) -> Result<CompletionDisposition, HostError> {
        let ingress = matches!(&completion, ActionCompletion::Sync { .. })
            .then(|| self.begin_ingress())
            .transpose()?;
        loop {
            let capacity_changed = self.capacity_changed();
            match self
                .complete_registered(completion.clone(), ingress.as_ref())
                .await
            {
                Ok(disposition) => return Ok(disposition),
                Err(
                    HostError::Backpressured { .. }
                    | HostError::PendingBackpressured { .. }
                    | HostError::AttachmentBackpressured { .. },
                ) => {
                    capacity_changed.await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportOutcome(u8);

impl TransportOutcome {
    /// Creates a transport outcome from the frozen consensus ABI code.
    ///
    /// # Errors
    ///
    /// Returns the rejected code when it is outside `1..=4`.
    pub fn new(value: u8) -> Result<Self, u8> {
        if matches!(value, 1..=4) {
            Ok(Self(value))
        } else {
            Err(value)
        }
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Debug)]
pub enum ProposalCompletion {
    Ready {
        block_value: BlockValue,
        block_ref: ActionObjectRef,
    },
    Unavailable,
}

#[derive(Clone, Debug)]
pub enum ValidationCompletion {
    Valid {
        block_value: Option<BlockValue>,
    },
    Invalid,
    /// Retires this attempt without an invalid-block verdict. Opt-in only.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSource {
    FreshPeerRecovery(RecoverySessionId),
    DeclaredLocalStable,
    PublicLedger,
}

impl DataSource {
    pub(crate) const fn event_fields(self) -> (u8, Option<RecoverySessionId>) {
        match self {
            Self::FreshPeerRecovery(session) => (1, Some(session)),
            Self::DeclaredLocalStable => (2, None),
            Self::PublicLedger => (3, None),
        }
    }
}

#[derive(Clone, Debug)]
pub enum SnapshotExportCompletion {
    Ready { snapshot_ref: ActionObjectRef },
    SourceUnavailable,
    Overloaded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotInstallCompletion {
    Valid,
    Invalid,
}

#[derive(Clone, Debug)]
pub enum ActionCompletion {
    SendPeer {
        ticket: ActionTicket,
        outcome: TransportOutcome,
    },
    Proposal {
        ticket: ActionTicket,
        completion: ProposalCompletion,
    },
    Validation {
        ticket: ActionTicket,
        completion: ValidationCompletion,
    },
    ValidationAvailability {
        ticket: ActionTicket,
        available: bool,
    },
    Sync {
        ticket: ActionTicket,
        source: DataSource,
        objects: Arc<[AvailableObject]>,
    },
    TimerFired {
        ticket: ActionTicket,
    },
    SnapshotExport {
        ticket: ActionTicket,
        completion: SnapshotExportCompletion,
    },
    SnapshotInstall {
        ticket: ActionTicket,
        completion: SnapshotInstallCompletion,
    },
    DeliveryFinalized {
        ticket: ActionTicket,
        authority_operation_id: AuthorityOperationId,
        delivery_batch_id: DeliveryBatchId,
        ledger_revision: u64,
        anchor: FinalizedExecutionAnchor,
        delivery_cursor: Option<FinalizedDeliveryCursor>,
    },
}

impl ActionCompletion {
    #[must_use]
    pub const fn ticket(&self) -> ActionTicket {
        match self {
            Self::SendPeer { ticket, .. }
            | Self::Proposal { ticket, .. }
            | Self::Validation { ticket, .. }
            | Self::ValidationAvailability { ticket, .. }
            | Self::Sync { ticket, .. }
            | Self::TimerFired { ticket }
            | Self::SnapshotExport { ticket, .. }
            | Self::SnapshotInstall { ticket, .. }
            | Self::DeliveryFinalized { ticket, .. } => *ticket,
        }
    }
}
