//! Bounded coordinator requests and CPU work outside the owner thread.

use super::{
    ActionObjectRef, Address32, AdmissionFailure, AdmissionInstallResult, AdmissionJob,
    AdmissionReply, AdmissionReservation, Arc, AvailableObject, BTreeMap, BlockId,
    BlockSyncResolvePlan, BlockValidationCapture, BlockValidationResult, BlockValue, BytePermit,
    COMPACT_CHAIN_RESPONSE_BASE_BYTES, COORDINATOR_SNAPSHOT_TIMEOUT, CompactChainBlock,
    CoordinatorCommand, CoordinatorHandle, DeliveryIntent, DeliveryResult, Duration, ExecutedBlock,
    ExecutionError, FinalizationPlan, FinalizationUpdate, FinalizedBatch, GenerationAdvance,
    GossipRescanPage, HOST_BACKPRESSURE_RETRY_DELAY, HostHandle, ImportedSyncObjects, Lifecycle,
    Nonce, Ordering, P2pHandle, ParentStamp, ParentState, PeerBlockPlan, PreparedFinalization,
    ProposalFollowup, ProposalPlan, ProposalResult, Reply, Result, RuntimeSnapshot,
    SPECULATIVE_CACHE_FULL, SharedContentAttachment, SyncObjectSelector, SyncResolvePlan, TxId,
    VecDeque, admission_input_charge, anyhow, bail, ensure, materialize_block_sync_objects,
    peer_input_charge, prepare_finalization, prepare_peer_blocks,
};
#[cfg(feature = "benchmark")]
use super::{CommittedBlockMeasurement, Instant};
use super::{ParentReplayCapture, ParentReplayResult, block_value};

mod admission;
pub(super) mod content;
mod content_leases;
mod delivery;
mod proposal;
mod queries;
mod sync;
mod validation;

impl CoordinatorHandle {
    pub(in crate::runtime) fn lifecycle(&self) -> Lifecycle {
        Lifecycle::from_u8(self.lifecycle.load(Ordering::Acquire))
    }

    pub(in crate::runtime) fn set_lifecycle(&self, lifecycle: Lifecycle) -> bool {
        // All publishers, including fail-stop outside the transition mutex,
        // share this terminal-state fence.
        self.lifecycle
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current != Lifecycle::ShuttingDown as u8 || lifecycle == Lifecycle::ShuttingDown)
                    .then_some(lifecycle as u8)
            })
            .is_ok()
    }

    pub(in crate::runtime) async fn advance_generation(&self) -> Result<u64> {
        loop {
            let outcome = self
                .call_async(false, |reply| CoordinatorCommand::AdvanceGeneration {
                    reply,
                })
                .await?;
            match outcome {
                GenerationAdvance::Advanced(generation) => return Ok(generation),
                GenerationAdvance::DurableCommitPending => {
                    tokio::time::sleep(HOST_BACKPRESSURE_RETRY_DELAY).await;
                }
            }
        }
    }

    pub(in crate::runtime) async fn next_pending(&self) -> Result<Option<TxId>> {
        self.call_async(false, |reply| CoordinatorCommand::NextPending { reply })
            .await
    }

    #[cfg(feature = "benchmark")]
    pub(in crate::runtime) fn pending_transactions(&self) -> usize {
        self.pending_count.load(Ordering::Relaxed)
    }

    pub(in crate::runtime) fn call<T>(
        &self,
        reject_when_full: bool,
        command: impl FnOnce(Reply<T>) -> CoordinatorCommand,
    ) -> Result<T> {
        let (reply, response) = tokio::sync::oneshot::channel();
        let command = command(reply);
        if reject_when_full {
            self.sender.try_send(command).map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    anyhow!("data-plane coordinator is full")
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    anyhow!("data-plane coordinator is closed")
                }
            })?;
        } else {
            self.sender
                .blocking_send(command)
                .map_err(|_| anyhow!("data-plane coordinator is closed"))?;
        }
        response
            .blocking_recv()
            .map_err(|_| anyhow!("data-plane coordinator dropped its response"))?
            .map_err(anyhow::Error::msg)
    }

    async fn call_async<T>(
        &self,
        reject_when_full: bool,
        command: impl FnOnce(Reply<T>) -> CoordinatorCommand,
    ) -> Result<T> {
        let (reply, response) = tokio::sync::oneshot::channel();
        let command = command(reply);
        if reject_when_full {
            self.sender.try_send(command).map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    anyhow!("data-plane coordinator is full")
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    anyhow!("data-plane coordinator is closed")
                }
            })?;
        } else {
            self.sender
                .send(command)
                .await
                .map_err(|_| anyhow!("data-plane coordinator is closed"))?;
        }
        response
            .await
            .map_err(|_| anyhow!("data-plane coordinator dropped its response"))?
            .map_err(anyhow::Error::msg)
    }

    async fn call_bounded_async<T>(
        &self,
        timeout: Duration,
        command: impl FnOnce(Reply<T>) -> CoordinatorCommand,
    ) -> Result<T> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.sender
            .try_send(command(reply))
            .map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    anyhow!("data-plane coordinator is busy")
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    anyhow!("data-plane coordinator is closed")
                }
            })?;
        tokio::time::timeout(timeout, response)
            .await
            .map_err(|error| anyhow!("data-plane coordinator snapshot failed: {error}"))?
            .map_err(|error| anyhow!("data-plane coordinator snapshot failed: {error}"))?
            .map_err(anyhow::Error::msg)
    }
}

struct LedgerFinalization {
    batch: FinalizedBatch,
    update: FinalizationUpdate,
    #[cfg(feature = "benchmark")]
    measured_blocks: Vec<CommittedBlockMeasurement>,
}

enum ProposalExecution {
    Ready {
        plan: Arc<ProposalPlan>,
        executed: Arc<ExecutedBlock>,
    },
    Complete(Box<ProposalResult>),
}
