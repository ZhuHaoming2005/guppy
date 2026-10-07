//! Single-owner admission, execution cache, and finalized-ledger coordination.

#[cfg(feature = "performance")]
use super::CommittedBlockMeasurement;
#[cfg(feature = "performance")]
use super::Instant;
#[cfg(feature = "performance")]
use super::PerformanceMetrics;
use super::{
    ADMISSION_QUEUE_CAPACITY, ActionObjectKind, ActionObjectRef, Address32, AdmissionError,
    AdmissionFailure, AdmissionLimits, AdmissionPool, AdmissionReply, AdmissionResult,
    AdmissionStatus, Arc, AtomicU8, AtomicUsize, AvailableObject, BTreeMap, BTreeSet, BatchLimits,
    BlockId, BlockValue, BorshDeserialize, BorshSerialize, BoundedContentCache,
    COMPACT_CHAIN_RESPONSE_BASE_BYTES, COORDINATOR_QUEUE_CAPACITY, COORDINATOR_SNAPSHOT_TIMEOUT,
    ChainId, ChangedAccount, CheckpointSnapshotRecord, CheckpointStateInstall,
    ClientNativeProofPolicy, CompactChainBlock, ContentInsertError, DecisionEvidence,
    DecisionValue, DeliveryBatchCore, DeliveryCore, DeliveryIntent, Duration, ExecutedBlock,
    ExecutionConfig, ExecutionError, ExecutionPool, FatalOnDrop, FinalityEvidenceBundle,
    FinalityRecord, FinalityReferenceCore, FinalityReferenceKind, FinalizedBatch, FinalizedCursor,
    FinalizedDeliveryCursor, FinalizedExecutionAnchor, FullBlock, GenesisBlockCore, GenesisContext,
    GossipRescanPage, HOST_BACKPRESSURE_RETRY_DELAY, Hash32, Head, HistoricalLedgerRange,
    HostHandle, INFLIGHT_BYTE_MULTIPLIER, InitialState, LedgerHandle, LedgerWorker, Lifecycle,
    MAX_TRANSACTION_BATCH_ITEMS, NativeProofRef, NodeId, NodeRunMode, NonZeroU64, Nonce, Ordering,
    P2pHandle, ParentState, ProtocolStateMutation, ReceiptMatchCore, ReplicaFinalizedReceipt,
    ResourceLimits, RestartBlocks, RestartReferences, Result, RuntimeFailure, RuntimeSnapshot,
    SPECULATIVE_CACHE_FULL, STARTUP_GENERATION, SharedContentAttachment, StableStateEntry,
    StateSnapshot, Store, StoreDomain, StoreMode, SyncObjectSelector, TransactionVerifier,
    TransactionWakeup, TxId, Validate, ValidationError, VecDeque, VerificationCache,
    VerificationCacheLimits, VerifiedTransaction, WorkSubject, anyhow, bail, block_value,
    content_byte_bound, ensure, execution_config, finalized_anchor, regular_block_ref, size_of,
    thread,
};
use crate::RetainedBlock;
use anyhow::Context;
use std::sync::Mutex;

mod handle;
mod owner;
mod receipts;
mod state;
use handle::content::PreparedBlockCache;
pub(super) use owner::run_coordinator;
use receipts::PreparedReceiptBlock;
pub(super) use receipts::ReceiptSigningContext;
use receipts::delivered_slots;

#[derive(Debug)]
pub(super) struct ByteBudget {
    pub(super) capacity: usize,
    pub(super) used: AtomicUsize,
}

impl ByteBudget {
    fn new(capacity: usize) -> Result<Self> {
        ensure!(capacity > 0, "in-flight byte budget must be positive");
        Ok(Self {
            capacity,
            used: AtomicUsize::new(0),
        })
    }

    fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<BytePermit> {
        let charge = bytes.max(1);
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(charge)
                    .filter(|next| *next <= self.capacity)
            })
            .ok()?;
        Some(BytePermit {
            budget: Arc::clone(self),
            charge,
        })
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub(super) struct BytePermit {
    pub(super) budget: Arc<ByteBudget>,
    pub(super) charge: usize,
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        let previous = self.budget.used.fetch_sub(self.charge, Ordering::AcqRel);
        debug_assert!(previous >= self.charge);
    }
}

const ADMISSION_SHARED_ITEM_BYTES: usize =
    2 * size_of::<Arc<[u8]>>() + 2 * size_of::<AtomicUsize>();

fn admission_retained_charge(
    canonical_bytes: usize,
    item_count: usize,
) -> std::result::Result<usize, AdmissionFailure> {
    canonical_bytes
        .checked_add(
            item_count
                .checked_mul(ADMISSION_SHARED_ITEM_BYTES)
                .ok_or_else(|| {
                    AdmissionFailure::Rejected(
                        "admission batch metadata charge overflow".to_owned(),
                    )
                })?,
        )
        .ok_or_else(|| {
            AdmissionFailure::Rejected("admission batch total charge overflow".to_owned())
        })
}

pub(super) fn admission_input_charge<T: AsRef<[u8]>>(
    transactions: &[T],
    limits: AdmissionLimits,
) -> std::result::Result<usize, AdmissionFailure> {
    let canonical_bytes = transactions
        .iter()
        .try_fold(0_usize, |total, transaction| {
            total
                .checked_add(transaction.as_ref().len())
                .ok_or_else(|| {
                    AdmissionFailure::Rejected("admission batch byte charge overflow".to_owned())
                })
        })?;
    if transactions.len() > limits.max_batch_items || canonical_bytes > limits.max_batch_bytes {
        return Err(AdmissionFailure::Rejected(
            AdmissionError::BatchTooLarge.to_string(),
        ));
    }
    // The remote path retains a shallow Arc vector while the dispatch job is
    // in flight. Count both pointer arrays and the shared allocation header.
    admission_retained_charge(canonical_bytes, transactions.len())
}

pub(super) fn peer_input_charge(objects: &[AvailableObject]) -> Result<usize> {
    let canonical_bytes = objects.iter().try_fold(0_usize, |total, object| {
        total
            .checked_add(object.canonical_bytes.len())
            .context("peer block response byte charge overflow")
    })?;
    canonical_bytes
        .checked_add(
            objects
                .len()
                .checked_mul(size_of::<AvailableObject>())
                .context("peer block response metadata charge overflow")?,
        )
        .context("peer block response total charge overflow")
}

pub(super) fn prepare_peer_blocks(
    genesis_block_id: BlockId,
    selector: SyncObjectSelector,
    objects: Vec<AvailableObject>,
    byte_permit: BytePermit,
) -> Result<PreparedPeerBlocks> {
    ensure!(!objects.is_empty(), "peer sync returned no objects");
    let mut decoded_head_first = Vec::with_capacity(objects.len());
    let mut seen = BTreeSet::new();
    for object in &objects {
        object.object_ref.validate()?;
        ensure!(
            object.object_ref.object_kind == ActionObjectKind::RegularBlock,
            "peer sync returned a non-block ancestry object"
        );
        let block: FullBlock =
            types::strict_decode(&object.canonical_bytes, object.canonical_bytes.len())?;
        let claimed_block_id = BlockId(object.object_ref.object_id.0);
        ensure!(
            seen.insert(claimed_block_id),
            "peer sync block identity is duplicated"
        );
        decoded_head_first.push((claimed_block_id, block));
    }
    match &selector {
        SyncObjectSelector::Block { block_id } => ensure!(
            decoded_head_first.len() == 1 && decoded_head_first[0].0 == *block_id,
            "peer BLOCK sync differs from its selector"
        ),
        SyncObjectSelector::BlockAncestry {
            head_block_id,
            stop_block_id_exclusive,
            max_blocks,
        } => {
            ensure!(
                decoded_head_first.len() <= *max_blocks as usize
                    && decoded_head_first[0].0 == *head_block_id,
                "peer ancestry count/head differs from its selector"
            );
            let mut expected = *head_block_id;
            for (block_id, block) in &decoded_head_first {
                ensure!(
                    *block_id == expected && Some(*block_id) != *stop_block_id_exclusive,
                    "peer ancestry is not head-to-parent contiguous"
                );
                expected = block.header.parent_block_id;
            }
            ensure!(
                decoded_head_first.windows(2).all(|pair| {
                    pair[1].1.header.height.checked_add(1) == Some(pair[0].1.header.height)
                }),
                "peer ancestry heights are not contiguous"
            );
            let reached_boundary = stop_block_id_exclusive
                .map_or(expected == genesis_block_id, |stop| expected == stop);
            ensure!(
                reached_boundary || decoded_head_first.len() == *max_blocks as usize,
                "peer ancestry stopped before a trusted boundary"
            );
        }
        _ => bail!("peer block preparation has a non-block selector"),
    }
    Ok(PreparedPeerBlocks {
        selector,
        objects,
        decoded_head_first,
        byte_permit,
    })
}

pub(super) fn materialize_block_sync_objects(
    selector: &SyncObjectSelector,
    captured_head_first: &[RetainedBlock],
    stored_head_first: &[store::StoredBlock],
    max_object_bytes: usize,
    max_session_bytes: usize,
) -> Result<Vec<AvailableObject>, String> {
    let (head_block_id, stop_block_id_exclusive, max_blocks) = match selector {
        SyncObjectSelector::Block { block_id } => (*block_id, None, 1_usize),
        SyncObjectSelector::BlockAncestry {
            head_block_id,
            stop_block_id_exclusive,
            max_blocks,
        } => (
            *head_block_id,
            *stop_block_id_exclusive,
            usize::try_from(*max_blocks).map_err(|error| error.to_string())?,
        ),
        _ => return Err("block sync materialization has a non-block selector".to_owned()),
    };
    if captured_head_first
        .len()
        .checked_add(stored_head_first.len())
        .is_none_or(|count| count > max_blocks)
    {
        return Err("block sync materialization exceeded its object bound".to_owned());
    }
    let mut objects = Vec::with_capacity(
        captured_head_first
            .len()
            .saturating_add(stored_head_first.len()),
    );
    let mut expected_block_id = head_block_id;
    let mut newer_height = None;
    let mut session_bytes = 0_usize;
    let mut append = |value: BlockValue, canonical_bytes: Vec<u8>| -> Result<(), String> {
        if Some(value.block_id) == stop_block_id_exclusive
            || value.block_id != expected_block_id
            || newer_height.is_some_and(|height| value.height.checked_add(1) != Some(height))
        {
            return Err("block sync ancestry is not selector-contiguous".to_owned());
        }
        if canonical_bytes.is_empty() || canonical_bytes.len() > max_object_bytes {
            return Err("block sync object exceeds max_sync_object_bytes".to_owned());
        }
        session_bytes = session_bytes
            .checked_add(canonical_bytes.len())
            .ok_or_else(|| "block sync session byte charge overflowed".to_owned())?;
        if session_bytes > max_session_bytes {
            return Err("block sync response exceeds max_sync_session_bytes".to_owned());
        }
        objects.push(AvailableObject {
            object_ref: regular_block_ref(value.block_id),
            canonical_bytes,
        });
        expected_block_id = value.parent_block_id;
        newer_height = Some(value.height);
        Ok(())
    };
    for block in captured_head_first {
        append(block.value.clone(), block.canonical_bytes.to_vec())?;
    }
    for stored in stored_head_first {
        if stored.parent_block_id != stored.block.header.parent_block_id
            || stored.height != stored.block.header.height
            || stored.state_root != stored.block.header.state_root
        {
            return Err("stored block sync projection differs from its block".to_owned());
        }
        if crypto::block_id(&stored.block.header).map_err(|error| error.to_string())?
            != stored.block_id
        {
            return Err("block sync object ID differs from its block".to_owned());
        }
        append(
            BlockValue {
                block_id: stored.block_id,
                parent_block_id: stored.parent_block_id,
                height: stored.height,
            },
            types::strict_encode(&stored.block).map_err(|error| error.to_string())?,
        )?;
    }
    Ok(objects)
}

/// One block-shared finality object. No per-transaction signature is created
/// or persisted on the commit path.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub(super) struct BlockFinalityRecord {
    pub(super) decision_evidence: DecisionEvidence,
    pub(super) evidence_bundle: FinalityEvidenceBundle,
}

impl Validate for BlockFinalityRecord {
    fn validate(&self) -> Result<(), ValidationError> {
        self.decision_evidence.validate()?;
        self.evidence_bundle.validate()
    }
}

impl BlockFinalityRecord {
    fn delivery_ancestry_index(
        decision_evidence: &DecisionEvidence,
        delivery: &DeliveryCore,
    ) -> Result<Option<u32>, String> {
        match &delivery.delivered_value {
            DecisionValue::Block(_) => {
                let reverse_index = usize::try_from(delivery.decision_offset)
                    .map_err(|_| "delivery decision offset exceeds usize".to_owned())?;
                let index = decision_evidence
                    .logical_ancestry_headers
                    .len()
                    .checked_sub(
                        reverse_index
                            .checked_add(1)
                            .ok_or_else(|| "delivery ancestry index overflow".to_owned())?,
                    )
                    .ok_or_else(|| "delivery ancestry index is outside the decision".to_owned())?;
                Ok(Some(u32::try_from(index).map_err(|_| {
                    "delivery ancestry index exceeds u32".to_owned()
                })?))
            }
            DecisionValue::Noop(_) => Ok(None),
        }
    }

    fn for_delivery(
        validated_evidence: &crypto::ValidatedDecisionEvidence<'_>,
        delivery: &DeliveryCore,
    ) -> Result<Self, String> {
        let decision_evidence = validated_evidence.evidence();
        let delivery_ancestry_index = Self::delivery_ancestry_index(decision_evidence, delivery)?;
        let evidence_bundle = FinalityEvidenceBundle {
            delivery_core: delivery.clone(),
            decision_evidence_id: validated_evidence.id(),
            delivery_ancestry_index,
        };
        validated_evidence
            .validate_delivery(delivery, delivery_ancestry_index)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            decision_evidence: decision_evidence.clone(),
            evidence_bundle,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        borsh::to_vec(self).map_err(|error| error.to_string())
    }

    fn decode(encoded: &[u8]) -> Result<Self, String> {
        types::strict_decode(encoded, encoded.len()).map_err(|error| error.to_string())
    }
}

pub(super) fn prepare_finalization(
    authority_operation_id: types::AuthorityOperationId,
    intent: DeliveryIntent,
) -> Result<PreparedFinalization, String> {
    intent.validate().map_err(|error| error.to_string())?;
    let core = DeliveryBatchCore {
        deliveries: intent.logical_deliveries,
    };
    let delivery_batch_id = crypto::delivery_batch_id(&core).map_err(|error| error.to_string())?;
    let validated_evidence = crypto::ValidatedDecisionEvidence::new(&intent.decision_evidence)
        .map_err(|error| error.to_string())?;
    let certificates = if matches!(&core.deliveries[0].delivered_value, DecisionValue::Noop(_)) {
        vec![None; core.deliveries.len()]
    } else {
        let anchor_delivery = core
            .deliveries
            .last()
            .ok_or_else(|| "empty delivery batch".to_owned())?;
        let DecisionValue::Block(anchor) = &anchor_delivery.delivered_value else {
            return Err("block delivery batch has a no-op anchor".to_owned());
        };
        let anchor_record =
            BlockFinalityRecord::for_delivery(&validated_evidence, anchor_delivery)?.encode()?;
        let mut certificates = Vec::with_capacity(core.deliveries.len());
        for delivery in &core.deliveries[..core.deliveries.len() - 1] {
            let ancestry_index = BlockFinalityRecord::delivery_ancestry_index(
                validated_evidence.evidence(),
                delivery,
            )?;
            validated_evidence
                .validate_delivery(delivery, ancestry_index)
                .map_err(|error| error.to_string())?;
            certificates.push(Some(FinalityRecord::Covering {
                anchor_height: anchor.height,
                anchor_block_id: anchor.block_id,
            }));
        }
        certificates.push(Some(FinalityRecord::Inline(anchor_record)));
        certificates
    };
    Ok(PreparedFinalization {
        authority_operation_id,
        delivery_batch_id,
        core,
        certificates,
        protocol_objects: intent.protocol_objects,
    })
}

#[derive(Clone, Debug)]
pub(super) enum ProposalResult {
    Ready {
        execution: Arc<ExecutedBlock>,
        block_value: BlockValue,
        block_ref: ActionObjectRef,
        followup: ProposalFollowup,
    },
    Unavailable(ProposalFollowup),
    Retry,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ParentStamp {
    pub(super) block_id: BlockId,
    pub(super) height: u64,
    pub(super) state_root: Hash32,
}

impl ParentStamp {
    fn from_parent(parent: &ParentState) -> Self {
        Self {
            block_id: parent.block_id,
            height: parent.height,
            state_root: parent.state.root(),
        }
    }

    fn matches(self, parent: &ParentState) -> bool {
        self.block_id == parent.block_id
            && self.height == parent.height
            && self.state_root == parent.state.root()
    }
}

pub(super) enum ParentReplayCapture {
    Ready(Option<Arc<ExecutedBlock>>),
    Retry,
    Unavailable,
    Replay(ParentReplayPlan),
}

pub(super) enum ParentReplayResult {
    Ready(Option<Arc<ExecutedBlock>>),
    Retry,
    Unavailable,
}

pub(super) struct ParentReplayPlan {
    pub(super) lifecycle_generation: u64,
    pub(super) cursor: FinalizedCursor,
    pub(super) parent: ParentState,
    pub(super) _parent_execution: Option<Arc<ExecutedBlock>>,
    pub(super) blocks: Vec<RetainedBlock>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProposalSweepKey {
    pub(super) lifecycle_generation: u64,
    pub(super) parent_stamp: ParentStamp,
    pub(super) target_height: u64,
    pub(super) max_tx_count: u32,
    pub(super) max_block_bytes: u32,
    pub(super) finalized_cursor: FinalizedCursor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProposalSweep {
    pub(super) id: u64,
    pub(super) key: ProposalSweepKey,
    pub(super) admission_epoch: u64,
    pub(super) remaining: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProposalFollowup {
    pub(super) sweep_id: u64,
    pub(super) key: ProposalSweepKey,
    pub(super) admission_epoch: u64,
    pub(super) continue_sweep: bool,
    pub(super) more_resident_after_ready: bool,
}

pub(super) struct ProposalPlan {
    pub(super) _parent_execution: Option<Arc<ExecutedBlock>>,
    pub(super) node_id: NodeId,
    pub(super) lifecycle_generation: u64,
    pub(super) parent_stamp: ParentStamp,
    pub(super) parent: ParentState,
    pub(super) target_height: u64,
    pub(super) max_tx_count: u32,
    pub(super) max_block_bytes: u32,
    pub(super) allow_empty: bool,
    pub(super) execution: ExecutionConfig,
    pub(super) candidates: Vec<Arc<VerifiedTransaction>>,
    pub(super) candidate_index: execution::ProposalIndex,
    pub(super) followup: ProposalFollowup,
    pub(super) captured_pool_len: usize,
    #[cfg(feature = "performance")]
    pub(super) pending_transactions: u64,
    #[cfg(feature = "performance")]
    pub(super) started_at: Instant,
}

pub(super) struct PreparedPeerBlocks {
    pub(super) selector: SyncObjectSelector,
    pub(super) objects: Vec<AvailableObject>,
    pub(super) decoded_head_first: Vec<(BlockId, FullBlock)>,
    pub(super) byte_permit: BytePermit,
}

#[derive(Debug)]
pub(super) struct ImportedSyncObjects {
    pub(super) objects: Vec<AvailableObject>,
    // Pins the imported head state and its body ancestry until exact completion.
    // Dropping a cancelled response releases it without an async unpin command.
    pub(super) execution: Option<Arc<ExecutedBlock>>,
}

#[derive(Debug)]
pub(super) enum BlockValidationResult {
    Valid {
        block_value: BlockValue,
        execution: Option<Arc<ExecutedBlock>>,
    },
    Invalid,
    MissingContent,
    Unavailable,
    Retired,
}

pub(super) enum BlockValidationCapture {
    Complete(BlockValidationResult),
    Execute {
        parent: ParentState,
        parent_execution: Option<Arc<ExecutedBlock>>,
        canonical_bytes: Option<Arc<[u8]>>,
    },
}

pub(super) struct PeerBlockPlan {
    pub(super) _parent_execution: Option<Arc<ExecutedBlock>>,
    pub(super) lifecycle_generation: u64,
    pub(super) base_stamp: ParentStamp,
    pub(super) base_parent: ParentState,
    pub(super) selector: SyncObjectSelector,
    pub(super) objects: Vec<AvailableObject>,
    pub(super) pending_block_ids: Vec<BlockId>,
    pub(super) decoded_parent_first: Vec<(BlockId, FullBlock)>,
    pub(super) _byte_permit: BytePermit,
}

pub(super) struct BlockSyncResolvePlan {
    pub(super) selector: SyncObjectSelector,
    pub(super) captured_head_first: Vec<RetainedBlock>,
    pub(super) durable_head: Option<BlockId>,
    pub(super) durable_max_blocks: usize,
}

#[derive(Clone)]
pub(super) struct SnapshotCodec {
    pub(super) chain_id: ChainId,
    pub(super) genesis_hash: Hash32,
    pub(super) archive: Arc<crate::snapshots::SnapshotArchive>,
    pub(super) storage: Option<Arc<execution::StateStorage>>,
    pub(super) max_object_bytes: usize,
}

pub(super) struct ExecutionSnapshotResolvePlan {
    pub(super) codec: SnapshotCodec,
    pub(super) anchor_block_id: BlockId,
    pub(super) height: u64,
    pub(super) state_root: Hash32,
    pub(super) captured_state: Option<StateSnapshot>,
    pub(super) max_retained_snapshots: usize,
}

pub(super) struct SnapshotExportPlan {
    pub(super) lifecycle_generation: u64,
    pub(super) range: HistoricalLedgerRange,
    pub(super) expected_snapshot_id: Option<Hash32>,
    pub(super) codec: SnapshotCodec,
    pub(super) captured_state: Option<StateSnapshot>,
    pub(super) max_retained_snapshots: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SnapshotInstallStamp {
    pub(super) lifecycle_generation: u64,
    pub(super) cursor: FinalizedCursor,
}

pub(super) struct SnapshotInstallPlan {
    pub(super) stamp: SnapshotInstallStamp,
    pub(super) snapshot_ref: ActionObjectRef,
    pub(super) last_contiguous_slot: u64,
    pub(super) anchor_block_id: BlockId,
    pub(super) codec: SnapshotCodec,
    pub(super) cached_bytes: Option<Arc<[u8]>>,
    pub(super) max_retained_snapshots: usize,
}

pub(super) struct MaterializedSnapshotInstall {
    pub(super) stamp: SnapshotInstallStamp,
    pub(super) snapshot_id: Hash32,
    pub(super) target: Head,
    pub(super) last_contiguous_slot: u64,
    pub(super) canonical_bytes: Arc<[u8]>,
    pub(super) state: StateSnapshot,
    pub(super) install: CheckpointStateInstall,
    pub(super) archive_lease: crate::snapshots::SnapshotLease,
    pub(super) read_guard: Option<crate::LedgerReadResponse<()>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SnapshotInstallAuthorization {
    pub(super) id: u64,
    pub(super) stamp: SnapshotInstallStamp,
    pub(super) snapshot_id: Hash32,
    pub(super) target: Head,
    pub(super) last_contiguous_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FinalizationAuthorization {
    pub(super) id: u64,
    pub(super) lifecycle_generation: u64,
    pub(super) expected: FinalizedCursor,
    pub(super) target_head: Head,
    pub(super) target_last_contiguous_slot: u64,
    pub(super) delivery_batch_id: types::DeliveryBatchId,
}

pub(super) struct PreparedFinalization {
    pub(super) authority_operation_id: types::AuthorityOperationId,
    pub(super) delivery_batch_id: types::DeliveryBatchId,
    pub(super) core: DeliveryBatchCore,
    pub(super) certificates: Vec<Option<FinalityRecord>>,
    pub(super) protocol_objects: Vec<types::ContentAttachment>,
}

pub(super) struct FinalizationPlan {
    pub(super) authorization: FinalizationAuthorization,
    pub(super) authority_operation_id: types::AuthorityOperationId,
    pub(super) expected: FinalizedCursor,
    pub(super) delivered_slots: NonZeroU64,
    pub(super) finalized_parent: ParentState,
    pub(super) max_cached_states: usize,
    pub(super) blocks: Vec<FinalizationBlock>,
    pub(super) protocol_objects: Vec<types::ContentAttachment>,
}

pub(super) struct FinalizationBlock {
    pub(super) block: crate::RetainedBlock,
    pub(super) execution: Option<Arc<ExecutedBlock>>,
    pub(super) certificate: Option<FinalityRecord>,
}

pub(super) struct FinalizationUpdate {
    pub(super) authorization: FinalizationAuthorization,
    pub(super) authority_operation_id: types::AuthorityOperationId,
    pub(super) delivery_batch_id: types::DeliveryBatchId,
    pub(super) finalized_ids: Vec<TxId>,
    pub(super) consumed_senders: Vec<(Address32, Nonce)>,
    pub(super) finalized_states: Vec<(BlockId, u64, Hash32, StateSnapshot)>,
    pub(super) next_finalized_parent: Option<ParentState>,
}

pub(super) enum SyncResolvePlan {
    Immediate(Vec<AvailableObject>),
    Blocks(BlockSyncResolvePlan),
    ExecutionSnapshot(ExecutionSnapshotResolvePlan),
}

pub(super) enum ContentAcquisition {
    Acquired(Vec<ActionObjectRef>),
    Backpressured,
    MissingSnapshots {
        codec: SnapshotCodec,
        refs: Vec<ActionObjectRef>,
    },
}

impl SnapshotCodec {
    pub(super) fn materialize_snapshot_record(
        &self,
        anchor_block_id: BlockId,
        height: u64,
        state: &StateSnapshot,
    ) -> Result<crate::snapshots::ArchivedSnapshot, String> {
        self.archive
            .materialize(
                self.chain_id,
                self.genesis_hash,
                anchor_block_id,
                height,
                state,
                self.max_object_bytes,
            )
            .map_err(|error| error.to_string())
    }

    fn validate_snapshot_record(
        &self,
        record: CheckpointSnapshotRecord,
    ) -> Result<AvailableObject, String> {
        let (anchor, height, root) = (record.anchor_block_id, record.height, record.state_root);
        let object = checkpoint_snapshot_object(record);
        self.validate_snapshot_object(&object, anchor, height, root)?;
        Ok(object)
    }

    fn validate_snapshot_object(
        &self,
        object: &AvailableObject,
        anchor_block_id: BlockId,
        height: u64,
        state_root: Hash32,
    ) -> Result<types::ExecutionSnapshotManifest, String> {
        let manifest = crate::snapshots::decode_manifest(
            &object.object_ref,
            &object.canonical_bytes,
            self.chain_id,
            self.genesis_hash,
            self.max_object_bytes,
        )
        .map_err(|error| error.to_string())?;
        self.archive
            .validate_capacity(&manifest)
            .map_err(|error| error.to_string())?;
        if manifest.anchor_block_id != anchor_block_id
            || manifest.height != height
            || manifest.state_root != state_root
        {
            return Err("execution snapshot does not match its requested anchor".to_owned());
        }
        Ok(manifest)
    }

    fn decode_snapshot_bytes(
        &self,
        object_ref: &ActionObjectRef,
        canonical_bytes: &[u8],
    ) -> Result<(types::ExecutionSnapshotManifest, StateSnapshot), String> {
        let manifest = crate::snapshots::decode_manifest(
            object_ref,
            canonical_bytes,
            self.chain_id,
            self.genesis_hash,
            self.max_object_bytes,
        )
        .map_err(|error| error.to_string())?;
        let state = self
            .archive
            .reconstruct(&manifest, self.max_object_bytes, self.storage.clone())
            .map_err(|error| error.to_string())?;
        Ok((manifest, state))
    }
}

fn checkpoint_snapshot_object(record: CheckpointSnapshotRecord) -> AvailableObject {
    AvailableObject {
        object_ref: ActionObjectRef {
            object_kind: ActionObjectKind::ExecutionSnapshot,
            object_id: record.snapshot_id,
        },
        canonical_bytes: record.canonical_bytes,
    }
}

pub(super) struct AdmissionJob {
    pub(super) transactions: Vec<Arc<[u8]>>,
    pub(super) reply: AdmissionCommandReply,
    pub(super) byte_permit: BytePermit,
}

pub(super) struct AdmissionReservation {
    pub(super) queue_permit: tokio::sync::mpsc::OwnedPermit<AdmissionJob>,
    pub(super) byte_permit: BytePermit,
}

#[derive(Debug)]
pub(super) struct AdmissionStateCheck {
    cursor: FinalizedCursor,
    consumed: BTreeSet<TxId>,
}

#[derive(Debug)]
pub(super) enum AdmissionInstallResult {
    Complete(AdmissionReply),
    Recheck {
        prepared: Vec<Arc<VerifiedTransaction>>,
        finalized: BTreeSet<TxId>,
        cursor: FinalizedCursor,
        state: StateSnapshot,
        tx_ids: Vec<TxId>,
        byte_permit: BytePermit,
    },
}

#[derive(Clone, Debug)]
pub(super) struct DeliveryResult {
    pub(super) delivery_batch_id: types::DeliveryBatchId,
    pub(super) authority_operation_id: types::AuthorityOperationId,
    pub(super) cursor: FinalizedCursor,
    pub(super) anchor: FinalizedExecutionAnchor,
    pub(super) delivery_cursor: Option<FinalizedDeliveryCursor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SnapshotExportResult {
    Ready(ActionObjectRef),
    SourceUnavailable,
    Overloaded,
}

pub(super) enum MaterializedSnapshotExport {
    Ready {
        lifecycle_generation: u64,
        object: AvailableObject,
        read_guard: Option<crate::LedgerReadResponse<()>>,
        archive_lease: crate::snapshots::SnapshotLease,
    },
    SourceUnavailable,
    Overloaded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GenerationAdvance {
    Advanced(u64),
    DurableCommitPending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProtocolWriteAuthorization {
    id: u64,
    lifecycle_generation: u64,
}

pub(super) struct ProtocolWritePlan {
    authorization: ProtocolWriteAuthorization,
    mutations: Vec<ProtocolStateMutation>,
    references: RestartReferences,
    blocks: store::ProtocolBlockUpdate,
}

pub(super) struct PendingProtocolWrite {
    authorization: ProtocolWriteAuthorization,
    roots: BTreeSet<BlockId>,
}

pub(super) type Reply<T> = tokio::sync::oneshot::Sender<Result<T, String>>;
pub(super) type AdmissionCommandReply =
    tokio::sync::oneshot::Sender<Result<AdmissionInstallResult, AdmissionFailure>>;

pub(super) enum CoordinatorCommand {
    InstallAdmission {
        prepared: Vec<Arc<VerifiedTransaction>>,
        finalized: BTreeSet<TxId>,
        checked_cursor: Option<AdmissionStateCheck>,
        reply: AdmissionCommandReply,
        byte_permit: BytePermit,
    },
    GossipRescan {
        peer: types::NodeId,
        first_transaction_id: TxId,
        max_items: usize,
        max_bytes: usize,
        reply: Reply<Option<GossipRescanPage>>,
    },
    CaptureProposal {
        lifecycle_generation: u64,
        parent_block_id: BlockId,
        target_height: u64,
        max_tx_count: u32,
        max_block_bytes: u32,
        reply: Reply<Option<ProposalPlan>>,
    },
    InstallProposal {
        plan: Arc<ProposalPlan>,
        executed: Arc<ExecutedBlock>,
        reply: Reply<(ProposalResult, Option<ProtocolWritePlan>)>,
    },
    ReclaimSpeculative {
        lifecycle_generation: u64,
        roots: BTreeSet<BlockId>,
        required: usize,
        reply: Reply<usize>,
    },
    CaptureParentReplay {
        lifecycle_generation: u64,
        block_id: BlockId,
        reply: Reply<ParentReplayCapture>,
    },
    InstallParentReplay {
        lifecycle_generation: u64,
        cursor: FinalizedCursor,
        executed: Arc<ExecutedBlock>,
        reply: Reply<bool>,
    },
    ProposalFollowup {
        followup: ProposalFollowup,
        reply: Reply<Option<TxId>>,
    },
    CaptureBlockValidation {
        lifecycle_generation: u64,
        value: BlockValue,
        reply: Reply<BlockValidationCapture>,
    },
    CaptureSync {
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        reply: Reply<SyncResolvePlan>,
    },
    ImportPeerObject {
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        objects: Vec<AvailableObject>,
        reply: Reply<Vec<AvailableObject>>,
    },
    CapturePeerBlocks {
        lifecycle_generation: u64,
        prepared: PreparedPeerBlocks,
        reply: Reply<PeerBlockPlan>,
    },
    CachePeerBlockContent {
        lifecycle_generation: u64,
        prepared: Vec<execution::PreparedBlock>,
        reply: Reply<()>,
    },
    InstallPeerBlocks {
        plan: Arc<PeerBlockPlan>,
        staged_parent_first: Vec<Arc<ExecutedBlock>>,
        reply: Reply<(Option<Arc<ExecutedBlock>>, Option<ProtocolWritePlan>)>,
    },
    IngestContent {
        lifecycle_generation: u64,
        attachments: Arc<[SharedContentAttachment]>,
        declared_refs: Arc<[ActionObjectRef]>,
        reply: Reply<ContentAcquisition>,
    },
    CachedBlockContent {
        lifecycle_generation: u64,
        block_id: BlockId,
        reply: Reply<Option<Arc<[u8]>>>,
    },
    CacheBlockContent {
        lifecycle_generation: u64,
        prepared: execution::PreparedBlock,
        reply: Reply<bool>,
    },
    ReleaseContent {
        lifecycle_generation: u64,
        leased_refs: Vec<ActionObjectRef>,
    },
    CaptureSnapshotExport {
        lifecycle_generation: u64,
        range: HistoricalLedgerRange,
        expected_snapshot_id: Option<Hash32>,
        reply: Reply<SnapshotExportPlan>,
    },
    PublishSnapshotExport {
        lifecycle_generation: u64,
        object: AvailableObject,
        reply: Reply<SnapshotExportResult>,
    },
    CaptureSnapshotInstall {
        lifecycle_generation: u64,
        snapshot_ref: ActionObjectRef,
        last_contiguous_slot: u64,
        subject: WorkSubject,
        reply: Reply<Option<SnapshotInstallPlan>>,
    },
    AuthorizeSnapshotInstall {
        stamp: SnapshotInstallStamp,
        snapshot_id: Hash32,
        target: Head,
        last_contiguous_slot: u64,
        canonical_bytes: Arc<[u8]>,
        reply: Reply<Option<SnapshotInstallAuthorization>>,
    },
    CompleteSnapshotInstall {
        authorization: SnapshotInstallAuthorization,
        cursor: FinalizedCursor,
        state: StateSnapshot,
        reply: Reply<bool>,
    },
    CancelSnapshotInstall {
        authorization: SnapshotInstallAuthorization,
        reply: Reply<()>,
    },
    CaptureFinalization {
        lifecycle_generation: u64,
        prepared: Box<PreparedFinalization>,
        reply: Reply<FinalizationPlan>,
    },
    CompleteFinalization {
        update: Box<FinalizationUpdate>,
        cursor: FinalizedCursor,
        reply: Reply<DeliveryResult>,
    },
    CancelFinalization {
        authorization: FinalizationAuthorization,
        reply: Reply<()>,
    },
    Snapshot {
        reply: Reply<RuntimeSnapshot>,
    },
    PendingTransaction {
        tx_id: TxId,
        reply: Reply<bool>,
    },
    CaptureProtocolWrite {
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        references: RestartReferences,
        reply: Reply<ProtocolWritePlan>,
    },
    CompleteProtocolWrite {
        plan: ProtocolWritePlan,
        stored: Result<(), String>,
        reply: Reply<()>,
    },
    AdvanceGeneration {
        reply: Reply<GenerationAdvance>,
    },
    NextPending {
        reply: Reply<Option<TxId>>,
    },
}

#[derive(Clone)]
pub(super) struct CoordinatorHandle {
    pub(super) protocol_bundle: Arc<dyn consensus_api::ProtocolVerifierBundle>,
    pub(super) sender: tokio::sync::mpsc::Sender<CoordinatorCommand>,
    pub(super) admission_sender: tokio::sync::mpsc::Sender<AdmissionJob>,
    pub(super) admission_install_sender: tokio::sync::mpsc::Sender<CoordinatorCommand>,
    pub(super) lifecycle: Arc<AtomicU8>,
    pub(super) transaction_wakeup: Arc<Mutex<TransactionWakeup>>,
    pub(super) ledger: LedgerHandle,
    pub(super) snapshot_archive: Option<Arc<crate::snapshots::SnapshotArchive>>,
    pub(super) protocol_writes: Arc<tokio::sync::Mutex<()>>,
    pub(super) admission_limits: AdmissionLimits,
    pub(super) admission_budget: Arc<ByteBudget>,
    pub(super) peer_budget: Arc<ByteBudget>,
    pub(super) sidecar_workers: Arc<tokio::sync::Semaphore>,
    pub(super) read_cache_budget: Arc<ByteBudget>,
    prepared_block: Arc<Mutex<PreparedBlockCache>>,
    receipt_block: Arc<Mutex<Option<Arc<PreparedReceiptBlock>>>>,
    pub(super) peer_max_object_bytes: usize,
    pub(super) peer_max_canonical_bytes: usize,
    pub(super) max_chain_response_bytes: usize,
    pub(super) max_chain_page_bytes: usize,
    pub(super) consensus_verifier: TransactionVerifier,
    pub(super) genesis_block_id: BlockId,
    #[cfg(feature = "performance")]
    pub(super) pending_count: Arc<AtomicUsize>,
    #[cfg(feature = "performance")]
    pub(super) performance_metrics: Arc<PerformanceMetrics>,
}

pub(super) struct CoordinatorState {
    node_id: NodeId,
    chain_id: ChainId,
    genesis_hash: Hash32,
    allow_empty_proposals: bool,
    report_finalized_cursor: bool,
    execution: ExecutionConfig,
    snapshot_archive: Option<Arc<crate::snapshots::SnapshotArchive>>,
    state_storage: Option<Arc<execution::StateStorage>>,
    consensus_verifier: TransactionVerifier,
    pool: AdmissionPool,
    cursor: FinalizedCursor,
    finalized_parent: ParentState,
    genesis_parent: ParentState,
    accepted_admission_epoch: u64,
    next_proposal_sweep_id: u64,
    proposal_sweep: Option<ProposalSweep>,
    speculative: BTreeMap<BlockId, Arc<ExecutedBlock>>,
    retained_blocks: BTreeMap<BlockId, RetainedBlock>,
    restart_blocks: RestartBlocks,
    retain_protocol_state: bool,
    next_protocol_write_authorization: u64,
    protocol_write: Option<PendingProtocolWrite>,
    recent_finalized_states: BTreeMap<(BlockId, u64, Hash32), StateSnapshot>,
    recent_finalized_order: VecDeque<(BlockId, u64, Hash32)>,
    content: BoundedContentCache,
    max_speculative_blocks: usize,
    max_retained_snapshots: usize,
    lifecycle_generation: u64,
    next_snapshot_install_authorization: u64,
    snapshot_install_authorization: Option<SnapshotInstallAuthorization>,
    next_finalization_authorization: u64,
    finalization_authorization: Option<FinalizationAuthorization>,
    #[cfg(feature = "performance")]
    performance_metrics: Arc<PerformanceMetrics>,
}

pub(super) fn execution_worker_pools(available_workers: usize) -> (ExecutionPool, ExecutionPool) {
    let available_workers = available_workers.max(1);
    if available_workers == 1 {
        return (ExecutionPool::new(1), ExecutionPool::new(1));
    }
    let ingress_workers = (available_workers / 3).max(1);
    let consensus_workers = available_workers.saturating_sub(ingress_workers).max(1);
    (
        ExecutionPool::new(ingress_workers),
        ExecutionPool::new(consensus_workers),
    )
}

pub(super) fn run_admission_dispatcher(
    receiver: &Mutex<tokio::sync::mpsc::Receiver<AdmissionJob>>,
    coordinator: &tokio::sync::mpsc::Sender<CoordinatorCommand>,
    lifecycle: &AtomicU8,
    verifier: &TransactionVerifier,
    limits: AdmissionLimits,
) {
    loop {
        let Some(job) = receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .blocking_recv()
        else {
            break;
        };
        let AdmissionJob {
            transactions,
            reply,
            byte_permit,
        } = job;
        if Lifecycle::from_u8(lifecycle.load(Ordering::Acquire)) != Lifecycle::Awake {
            let _ = reply.send(Err(AdmissionFailure::Unavailable(
                "node lifecycle is not awake".to_owned(),
            )));
            continue;
        }
        let prepared = match verifier.prepare_shared_canonical_batch_with_limits(
            transactions,
            limits.max_batch_items,
            limits.max_batch_bytes,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                let failure = AdmissionFailure::from_pool(&AdmissionError::Validation(error));
                let _ = reply.send(Err(failure));
                continue;
            }
        };
        if let Err(error) = coordinator.blocking_send(CoordinatorCommand::InstallAdmission {
            prepared,
            // The first owner reply captures the state/cursor. Check the
            // ledger once against that capture, then recheck the cursor.
            finalized: BTreeSet::new(),
            checked_cursor: None,
            reply,
            byte_permit,
        }) {
            let CoordinatorCommand::InstallAdmission {
                reply: failure_reply,
                ..
            } = error.0
            else {
                unreachable!("admission dispatcher only submits admission")
            };
            let _ = failure_reply.send(Err(AdmissionFailure::Unavailable(
                "data-plane coordinator is closed".to_owned(),
            )));
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_coordinator_with_fatal(
    node_id: NodeId,
    mode: NodeRunMode,
    genesis: &GenesisContext,
    genesis_hash: Hash32,
    data_dir: &std::path::Path,
    resources: &ResourceLimits,
    fatal: Arc<RuntimeFailure>,
    #[cfg(feature = "performance")] performance_metrics: Arc<PerformanceMetrics>,
    protocol_bundle: Arc<dyn consensus_api::ProtocolVerifierBundle>,
) -> Result<CoordinatorHandle> {
    let limits = &genesis.genesis.consensus_critical_limits;
    let retain_protocol_state = protocol_bundle
        .descriptor()
        .retains_protocol_state(!mode.memory_only());
    let execution = execution_config(genesis, genesis_hash);
    let max_pool_items = usize::try_from(resources.max_pending_transactions)?;
    let max_tx_bytes = usize::try_from(limits.max_tx_bytes)?;
    let max_pool_bytes = max_pool_items
        .checked_mul(max_tx_bytes)
        .context("mempool byte bound overflow")?;
    let max_batch_items = usize::try_from(MAX_TRANSACTION_BATCH_ITEMS)?
        .min(max_pool_items)
        .max(1);
    let max_batch_bytes = max_batch_items
        .checked_mul(max_tx_bytes)
        .context("admission batch byte bound overflow")?
        .min(max_pool_bytes)
        .max(max_tx_bytes);
    let admission_limits = AdmissionLimits::new(
        max_pool_items,
        max_pool_bytes,
        max_batch_items,
        max_batch_bytes,
        usize::try_from(resources.max_candidates_per_spend_key)?,
    )?;
    let available_workers = thread::available_parallelism().map_or(1, usize::from);
    ensure!(
        resources
            .execution_workers
            .is_none_or(|workers| workers.get() >= 2),
        "execution_workers must reserve at least one ingress and one consensus worker"
    );
    let worker_budget = resources
        .execution_workers
        .map_or(available_workers, |workers| {
            workers.get().min(available_workers.max(2))
        });
    let (ingress_pool, consensus_pool) = execution_worker_pools(worker_budget);
    let ingress_cache = VerificationCache::new(VerificationCacheLimits::new(
        max_batch_items,
        max_batch_bytes,
    ));
    let consensus_cache =
        VerificationCache::new(VerificationCacheLimits::new(max_pool_items, max_pool_bytes));
    let ingress_verifier =
        TransactionVerifier::with_shared_cache(execution, ingress_pool, ingress_cache)?;
    let consensus_verifier =
        TransactionVerifier::with_shared_cache(execution, consensus_pool, consensus_cache)?;
    let pool = AdmissionPool::new(execution, admission_limits)?;
    #[cfg(feature = "performance")]
    let pending_count = pool.pending_count();
    let max_admission_charge = admission_retained_charge(max_batch_bytes, max_batch_items)
        .map_err(|error| anyhow!(error.to_string()))?;
    let admission_budget = Arc::new(ByteBudget::new(
        max_admission_charge
            .checked_mul(INFLIGHT_BYTE_MULTIPLIER)
            .context("admission in-flight byte budget overflow")?,
    )?);
    let store_mode = match mode {
        NodeRunMode::Default => {
            std::fs::create_dir_all(data_dir)?;
            StoreMode::default_at(data_dir.join("ledger.sqlite3"))
        }
        #[cfg(not(feature = "performance"))]
        NodeRunMode::Debug => StoreMode::Debug,
        #[cfg(feature = "performance")]
        NodeRunMode::Performance => StoreMode::Performance,
    };
    let mut store = Store::open(store_mode)?;
    let genesis_block_id = crypto::genesis_block_id(&GenesisBlockCore {
        genesis_hash,
        initial_state_root: genesis.genesis.initial_state_root,
    })?;
    let domain = StoreDomain {
        genesis_hash,
        genesis_block_id,
    };
    if store.load_finalized_cursor()?.is_none() {
        let accounts = genesis
            .genesis
            .initial_accounts
            .iter()
            .map(|account| ChangedAccount {
                address: account.address,
                balance: account.balance,
                next_nonce: account.next_nonce,
            })
            .collect();
        store.initialize(&InitialState {
            domain,
            head: Head {
                height: 0,
                block_id: genesis_block_id,
                state_root: genesis.genesis.initial_state_root,
            },
            accounts,
        })?;
    }
    store.verify_domain(domain)?;
    let cursor = store
        .load_finalized_cursor()?
        .context("store finalized cursor missing after initialization")?;
    let snapshot_archive = if protocol_bundle.descriptor().execution_snapshots {
        let archive = crate::snapshots::SnapshotArchive::open(
            &data_dir.join("snapshots.sqlite3"),
            mode.memory_only(),
            resources.state_storage.max_snapshot_archive_bytes,
        )?;
        archive.refresh_catalog(|| Ok(store.load_checkpoint_snapshot_ids()?))?;
        Some(archive)
    } else {
        None
    };
    let state_storage = if mode.memory_only() {
        None
    } else {
        Some(execution::StateStorage::temporary(
            data_dir,
            resources.state_storage.max_cache_nodes,
            resources.state_storage.max_database_bytes,
        )?)
    };
    let mut state = StateSnapshot::empty();
    if let Some(storage) = &state_storage {
        state = state.backed_by(Arc::clone(storage))?;
    }
    let mut after = None;
    loop {
        let page = store.load_account_page(after, 512)?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(last.address);
        state = state.apply_batch(page.into_iter().map(|account| {
            (
                account.address,
                execution::AccountState {
                    balance: account.balance,
                    next_nonce: account.next_nonce,
                },
            )
        }))?;
    }
    ensure!(
        state.root() == cursor.head.state_root,
        "stored accounts do not match the finalized state root"
    );
    let startup_protocol_state = store.load_protocol_state()?;
    let mut restart_references = RestartReferences::new();
    if let Some(projection) = &startup_protocol_state {
        let restart_codec = protocol_bundle
            .restart_state_codec()
            .context("protocol restart-state codec is unavailable")?;
        for (key, value) in &projection.entries {
            let entry = StableStateEntry {
                key: key.clone(),
                value: value.clone(),
            };
            restart_references.insert(
                key.clone(),
                Some(restart_codec.stable_state_block_refs(&entry)?),
            );
        }
    }
    let restart_bodies = store.load_protocol_blocks()?;
    let persisted = restart_bodies.iter().map(|block| block.block_id).collect();
    let finalized_parent = ParentState {
        block_id: cursor.head.block_id,
        height: cursor.head.height,
        state,
    };
    let mut genesis_state = StateSnapshot::from_accounts(&genesis.genesis.initial_accounts)?;
    if let Some(storage) = &state_storage {
        genesis_state = genesis_state.backed_by(Arc::clone(storage))?;
    }
    ensure!(
        genesis_state.root() == genesis.genesis.initial_state_root,
        "genesis accounts do not match the initial state root"
    );
    let genesis_parent = ParentState {
        block_id: genesis_block_id,
        height: 0,
        state: genesis_state,
    };
    let mut retained_blocks = BTreeMap::<BlockId, RetainedBlock>::new();
    for retained in restart_bodies {
        if retained.height <= cursor.head.height {
            continue;
        }
        let block: FullBlock = types::strict_decode(
            &retained.canonical_bytes,
            usize::try_from(limits.max_sync_object_bytes)?,
        )?;
        let parent_height = if block.header.parent_block_id == finalized_parent.block_id {
            finalized_parent.height
        } else if let Some(parent) = retained_blocks.get(&block.header.parent_block_id) {
            parent.value.height
        } else {
            // Finality may have advanced since this projection was written.
            continue;
        };
        ensure!(
            block.header.height == retained.height
                && parent_height.checked_add(1) == Some(retained.height),
            "retained restart block height differs from its parent"
        );
        let value = BlockValue {
            block_id: retained.block_id,
            parent_block_id: block.header.parent_block_id,
            height: retained.height,
        };
        let state_root = block.header.state_root;
        consensus_verifier.prepare_block_content(retained.block_id, block)?;
        // The persisted safety projection references public bodies, not one
        // resident StateSnapshot per ancestor. Replay a requested parent only
        // when a worker needs it, against the captured finalized cursor.
        retained_blocks.insert(
            retained.block_id,
            RetainedBlock {
                value,
                state_root,
                canonical_bytes: retained.canonical_bytes,
            },
        );
    }
    let lifecycle_generation =
        startup_protocol_state
            .as_ref()
            .map_or(Ok(STARTUP_GENERATION), |projection| {
                projection
                    .lifecycle_generation
                    .checked_add(1)
                    .context("lifecycle generation overflow")
            })?;
    let ledger_capacity = usize::try_from(resources.max_delivery_items_per_batch)?.max(8);
    let ledger_bytes = ledger_capacity.saturating_mul(crate::ledger::DEFAULT_LEDGER_BYTES_PER_SLOT);
    // An empty read lane must admit a complete legal SYNC response. Its byte
    // budget cannot be inferred only from the unrelated delivery item count.
    let ledger_read_bytes = ledger_bytes.max(usize::try_from(limits.max_sync_session_bytes)?);
    let ledger_owner = LedgerWorker::spawn_with_byte_limits(
        store,
        ledger_capacity,
        ledger_capacity,
        ledger_bytes,
        ledger_read_bytes,
    )?;
    let ledger = ledger_owner.handle();
    let max_recovery_manifest_entries = usize::try_from(limits.max_recovery_manifest_entries)?;
    let max_speculative_blocks = max_recovery_manifest_entries
        .checked_mul(2)
        .context("speculative block bound overflow")?;
    let max_content_items = max_speculative_blocks
        .checked_mul(4)
        .context("content item bound overflow")?;
    // This is a resident-cache budget with insertion-order eviction, not a
    // cumulative chain-length limit. Finalized blocks and checkpoint snapshots
    // are resolved from their dedicated stores on demand.
    let max_content_bytes = usize::try_from(limits.max_sync_session_bytes)?;
    let max_content_cohort_bytes =
        content_byte_bound(max_content_bytes, max_recovery_manifest_entries)
            .context("content cache cohort byte budget overflow")?;
    let max_content_resident_bytes = max_content_cohort_bytes
        .checked_mul(INFLIGHT_BYTE_MULTIPLIER)
        .context("content cache resident byte budget overflow")?;
    let max_content_object_bytes = usize::try_from(limits.max_sync_object_bytes)?;
    let max_chain_page_bytes =
        store::recent_chain_block_charge(usize::try_from(limits.max_transactions_per_block)?)?;
    let max_retained_snapshots = max_recovery_manifest_entries;
    let max_peer_charge = max_content_bytes
        .checked_add(
            max_retained_snapshots
                .checked_mul(size_of::<AvailableObject>())
                .context("peer response metadata byte bound overflow")?,
        )
        .context("peer response in-flight byte bound overflow")?;
    let peer_budget = Arc::new(ByteBudget::new(
        max_peer_charge
            .checked_mul(INFLIGHT_BYTE_MULTIPLIER)
            .context("peer response in-flight byte budget overflow")?,
    )?);
    let lifecycle = Arc::new(AtomicU8::new(Lifecycle::Awake as u8));
    let (sender, mut receiver) = tokio::sync::mpsc::channel(COORDINATOR_QUEUE_CAPACITY);
    let (admission_install_sender, mut admission_installs) =
        tokio::sync::mpsc::channel(ADMISSION_QUEUE_CAPACITY);
    let owner_runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let state = CoordinatorState {
        node_id,
        chain_id: genesis.genesis.chain_id,
        genesis_hash,
        allow_empty_proposals: protocol_bundle.descriptor().allow_empty_proposals,
        report_finalized_cursor: protocol_bundle.descriptor().report_finalized_cursor,
        execution,
        snapshot_archive: snapshot_archive.clone(),
        state_storage,
        consensus_verifier: consensus_verifier.clone(),
        pool,
        cursor,
        finalized_parent,
        genesis_parent,
        accepted_admission_epoch: 0,
        next_proposal_sweep_id: 1,
        proposal_sweep: None,
        speculative: BTreeMap::new(),
        retained_blocks,
        restart_blocks: RestartBlocks::new(restart_references, persisted),
        retain_protocol_state,
        next_protocol_write_authorization: 1,
        protocol_write: None,
        recent_finalized_states: BTreeMap::new(),
        recent_finalized_order: VecDeque::new(),
        content: BoundedContentCache::new(
            max_content_items,
            max_content_resident_bytes,
            max_content_object_bytes,
        ),
        max_speculative_blocks,
        max_retained_snapshots,
        lifecycle_generation,
        next_snapshot_install_authorization: 1,
        snapshot_install_authorization: None,
        next_finalization_authorization: 1,
        finalization_authorization: None,
        #[cfg(feature = "performance")]
        performance_metrics: Arc::clone(&performance_metrics),
    };
    let owner_lifecycle = Arc::clone(&lifecycle);
    let coordinator_fatal = Arc::clone(&fatal);
    thread::Builder::new()
        .name("guppy-data-plane".to_owned())
        .spawn(move || {
            let _fatal_on_exit = FatalOnDrop(coordinator_fatal);
            owner_runtime.block_on(run_coordinator(
                &mut receiver,
                &mut admission_installs,
                state,
                owner_lifecycle.as_ref(),
                ledger_owner,
            ));
        })?;
    let (admission_sender, admission_receiver) =
        tokio::sync::mpsc::channel::<AdmissionJob>(ADMISSION_QUEUE_CAPACITY);
    let admission_receiver = Arc::new(Mutex::new(admission_receiver));
    // Two bounded preparation slots overlap parsing with the existing ingress
    // pool's verification. They do not create additional signature workers.
    for (worker, admission_fatal) in [Arc::clone(&fatal), fatal].into_iter().enumerate() {
        let admission_receiver = Arc::clone(&admission_receiver);
        let ingress_verifier = ingress_verifier.clone();
        let admission_coordinator = admission_install_sender.clone();
        let admission_lifecycle = Arc::clone(&lifecycle);
        thread::Builder::new()
            .name(format!("guppy-admission-prepare-{worker}"))
            .spawn(move || {
                let _fatal_on_exit = FatalOnDrop(admission_fatal);
                run_admission_dispatcher(
                    &admission_receiver,
                    &admission_coordinator,
                    admission_lifecycle.as_ref(),
                    &ingress_verifier,
                    admission_limits,
                );
            })?;
    }
    Ok(CoordinatorHandle {
        protocol_bundle,
        sender,
        admission_sender,
        admission_install_sender,
        lifecycle,
        transaction_wakeup: Arc::new(Mutex::new(TransactionWakeup::new())),
        ledger,
        protocol_writes: Arc::new(tokio::sync::Mutex::new(())),
        admission_limits,
        admission_budget,
        peer_budget,
        snapshot_archive,
        sidecar_workers: Arc::new(tokio::sync::Semaphore::new(4)),
        read_cache_budget: Arc::new(ByteBudget::new(max_content_resident_bytes)?),
        prepared_block: Arc::new(Mutex::new(PreparedBlockCache::default())),
        receipt_block: Arc::new(Mutex::new(None)),
        peer_max_object_bytes: max_content_object_bytes,
        peer_max_canonical_bytes: max_content_bytes,
        max_chain_response_bytes: max_content_bytes,
        max_chain_page_bytes,
        consensus_verifier,
        genesis_block_id,
        #[cfg(feature = "performance")]
        pending_count,
        #[cfg(feature = "performance")]
        performance_metrics,
    })
}

#[cfg(test)]
mod tests;
