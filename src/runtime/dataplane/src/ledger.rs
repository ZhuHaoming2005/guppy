//! Prioritized bounded commands for the thread that exclusively owns the `SQLite` store.

mod handle;
mod owner;

use owner::run_store_owner;

use std::{
    collections::BTreeSet,
    io,
    mem::size_of,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use store::{
    CheckpointSnapshotRecord, CheckpointStateInstall, FinalizedBatch, FinalizedCursor,
    ProtocolBlockUpdate, ProtocolStateMutation, RecentChainPage, Store, StoreError, StoredAccount,
    StoredBlock, StoredFinalizedTransaction, StoredProtocolState,
};
use thiserror::Error;
use types::{Address32, BlockId, TxId};

type StoreResult<T> = Result<T, StoreError>;
type Reply<T> = tokio::sync::oneshot::Sender<StoreResult<T>>;
type Response<T> = tokio::sync::oneshot::Receiver<StoreResult<T>>;
pub(crate) const DEFAULT_LEDGER_BYTES_PER_SLOT: usize = 1024 * 1024;
const COMMAND_ALLOCATION_METADATA_BYTES: usize = size_of::<usize>() * 4;

#[derive(Debug)]
struct ByteBudget {
    capacity: usize,
    used: Mutex<usize>,
    available: Condvar,
    async_available: tokio::sync::Notify,
}

impl ByteBudget {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            used: Mutex::new(0),
            available: Condvar::new(),
            async_available: tokio::sync::Notify::new(),
        })
    }

    fn try_acquire(self: &Arc<Self>, estimated_bytes: usize) -> Option<BytePermit> {
        if estimated_bytes > self.capacity {
            return None;
        }
        let charge = estimated_bytes;
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if used
            .checked_add(charge)
            .is_none_or(|next| next > self.capacity)
        {
            return None;
        }
        *used += charge;
        Some(BytePermit {
            budget: Arc::clone(self),
            charge,
        })
    }

    async fn acquire_async(self: &Arc<Self>, estimated_bytes: usize) -> BytePermit {
        loop {
            let notified = self.async_available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire(estimated_bytes.min(self.capacity)) {
                return permit;
            }
            notified.await;
        }
    }

    fn acquire(self: &Arc<Self>, estimated_bytes: usize) -> BytePermit {
        let charge = estimated_bytes.min(self.capacity);
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while used
            .checked_add(charge)
            .is_none_or(|next| next > self.capacity)
        {
            used = self
                .available
                .wait(used)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *used += charge;
        BytePermit {
            budget: Arc::clone(self),
            charge,
        }
    }
}

#[derive(Debug)]
struct BytePermit {
    budget: Arc<ByteBudget>,
    charge: usize,
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        let mut used = self
            .budget
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *used = used.saturating_sub(self.charge);
        self.budget.available.notify_all();
        self.budget.async_available.notify_waiters();
    }
}

/// A response that retains its read-lane byte reservation while the caller
/// owns and consumes the potentially large payload.
///
/// The permit is released when this wrapper is dropped, not when the store
/// owner merely sends the response into the reply channel.
#[derive(Debug)]
pub struct LedgerReadResponse<T> {
    value: T,
    _permit: BytePermit,
}

impl<T> LedgerReadResponse<T> {
    /// Transforms the owned payload without releasing its response reservation.
    #[must_use]
    pub fn map<U>(self, transform: impl FnOnce(T) -> U) -> LedgerReadResponse<U> {
        let Self {
            value,
            _permit: permit,
        } = self;
        LedgerReadResponse {
            value: transform(value),
            _permit: permit,
        }
    }
}

impl<T> std::ops::Deref for LedgerReadResponse<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> std::ops::DerefMut for LedgerReadResponse<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

#[derive(Debug)]
struct WeightedCommand<C> {
    command: C,
    _permit: BytePermit,
}

/// Reserves response bytes before a snapshot reader takes the archive lock.
/// Enqueue/response waits then depend only on the ledger owner, never another
/// consumer releasing a read response while it needs that archive lock.
pub(crate) struct ReservedSnapshotRead {
    handle: LedgerHandle,
    command: WeightedCommand<ReadCommand>,
    response: Response<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>,
}

impl ReservedSnapshotRead {
    pub(crate) fn read(
        self,
    ) -> Result<LedgerReadResponse<Option<CheckpointSnapshotRecord>>, LedgerBlockingError> {
        self.handle
            .read_sender
            .send(self.command)
            .map_err(|_| LedgerBlockingError::Closed)?;
        self.handle.wake_owner();
        self.response
            .blocking_recv()
            .map_err(|_| LedgerBlockingError::Closed)?
            .map_err(LedgerBlockingError::from)
    }
}

enum HighPriorityCommand {
    CommitFinalized {
        batch: Box<FinalizedBatch>,
        reply: Reply<FinalizedCursor>,
    },
    InstallCheckpoint {
        install: Box<CheckpointStateInstall>,
        reply: Reply<FinalizedCursor>,
    },
    StoreCheckpointSnapshot {
        snapshot: Box<CheckpointSnapshotRecord>,
        max_retained_snapshots: usize,
        reply: Reply<CheckpointSnapshotRecord>,
    },
    LoadSnapshotIds {
        reply: Reply<Vec<types::Hash32>>,
    },
    LoadProtocolState {
        reply: Reply<Option<StoredProtocolState>>,
    },
    ApplyProtocolState {
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        blocks: ProtocolBlockUpdate,
        reply: Reply<()>,
    },
    Shutdown {
        reply: SyncSender<()>,
    },
}

enum ReadCommand {
    Shutdown,
    PublicProtocolObject {
        object_id: types::Hash32,
        max_response_bytes: usize,
        reply: Reply<LedgerReadResponse<Option<Vec<u8>>>>,
    },
    Account {
        address: Address32,
        reply: Reply<Option<StoredAccount>>,
    },
    BlockAncestry {
        head_block_id: BlockId,
        stop_block_id_exclusive: Option<BlockId>,
        max_blocks: usize,
        max_response_bytes: usize,
        reply: Reply<LedgerReadResponse<Vec<StoredBlock>>>,
    },
    FinalizedTransaction {
        tx_id: TxId,
        reply: Reply<Option<StoredFinalizedTransaction>>,
    },
    ExistingTransactions {
        tx_ids: Vec<TxId>,
        reply: Reply<BTreeSet<TxId>>,
    },
    RecentChainPage {
        upper_height: u64,
        before_height: Option<u64>,
        max_blocks: usize,
        max_response_bytes: usize,
        reply: Reply<LedgerReadResponse<RecentChainPage>>,
    },
    CheckpointSnapshot {
        snapshot_id: types::Hash32,
        max_response_bytes: usize,
        reply: Reply<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>,
    },
    CheckpointSnapshotByAnchor {
        anchor_block_id: BlockId,
        height: u64,
        state_root: types::Hash32,
        max_response_bytes: usize,
        reply: Reply<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>,
    },
}

fn allocation_bytes<T>(capacity: usize) -> usize {
    capacity.saturating_mul(size_of::<T>())
}

fn signed_transfer_heap_bytes(transaction: &types::SignedTransfer) -> usize {
    transaction.unsigned.memo.capacity()
}

fn full_block_heap_bytes(block: &types::FullBlock) -> usize {
    size_of::<types::FullBlock>()
        .saturating_add(allocation_bytes::<types::SignedTransfer>(
            block.body.0.capacity(),
        ))
        .saturating_add(
            block
                .body
                .0
                .iter()
                .map(signed_transfer_heap_bytes)
                .fold(0, usize::saturating_add),
        )
}

fn commit_batch_heap_bytes(batch: &store::CommitBatch) -> usize {
    full_block_heap_bytes(batch.block())
        // Strong and weak counters for each of the four Arc allocations.
        .saturating_add(allocation_bytes::<usize>(8))
        .saturating_add(batch.canonical_block_bytes().len())
        .saturating_add(batch.protocol_objects().iter().fold(
            allocation_bytes::<types::ContentAttachment>(batch.protocol_objects().len()),
            |total, object| total.saturating_add(object.canonical_bytes.capacity()),
        ))
        .saturating_add(batch.certificate().map_or(0, |record| match record {
            store::FinalityRecord::Inline(certificate) => certificate.capacity(),
            store::FinalityRecord::Covering { .. } => 0,
        }))
        .saturating_add(allocation_bytes::<types::ChangedAccount>(
            batch.account_updates().len(),
        ))
        .saturating_add(allocation_bytes::<execution::ExecutedTransaction>(
            batch.transaction_metadata().len(),
        ))
}

fn finalized_batch_heap_bytes(batch: &FinalizedBatch) -> usize {
    size_of::<FinalizedBatch>()
        .saturating_add(allocation_bytes::<store::CommitBatch>(
            batch.blocks.capacity(),
        ))
        .saturating_add(
            batch
                .blocks
                .iter()
                .map(commit_batch_heap_bytes)
                .fold(0, usize::saturating_add),
        )
}

fn snapshot_heap_bytes(snapshot: &CheckpointSnapshotRecord) -> usize {
    size_of::<CheckpointSnapshotRecord>().saturating_add(snapshot.canonical_bytes.capacity())
}

fn checkpoint_install_heap_bytes(install: &CheckpointStateInstall) -> usize {
    size_of::<CheckpointStateInstall>().saturating_add(snapshot_heap_bytes(&install.snapshot))
}

fn protocol_mutations_heap_bytes(mutations: &[ProtocolStateMutation], capacity: usize) -> usize {
    allocation_bytes::<ProtocolStateMutation>(capacity).saturating_add(
        mutations
            .iter()
            .map(|mutation| match mutation {
                ProtocolStateMutation::Put { key, value } => {
                    key.capacity().saturating_add(value.capacity())
                }
                ProtocolStateMutation::Delete { key } => key.capacity(),
            })
            .fold(0, usize::saturating_add),
    )
}

fn high_command_weight(command: &HighPriorityCommand) -> usize {
    let heap_bytes = match command {
        HighPriorityCommand::CommitFinalized { batch, .. } => finalized_batch_heap_bytes(batch),
        HighPriorityCommand::InstallCheckpoint { install, .. } => {
            checkpoint_install_heap_bytes(install)
        }
        HighPriorityCommand::StoreCheckpointSnapshot { snapshot, .. } => {
            snapshot_heap_bytes(snapshot)
        }
        HighPriorityCommand::ApplyProtocolState {
            mutations, blocks, ..
        } => protocol_mutations_heap_bytes(mutations, mutations.capacity())
            .saturating_add(allocation_bytes::<store::ProtocolBlock>(
                blocks.inserted.capacity(),
            ))
            .saturating_add(allocation_bytes::<BlockId>(blocks.removed.capacity()))
            .saturating_add(
                blocks
                    .inserted
                    .iter()
                    .map(|block| block.canonical_bytes.len())
                    .fold(0, usize::saturating_add),
            ),
        HighPriorityCommand::LoadProtocolState { .. }
        | HighPriorityCommand::LoadSnapshotIds { .. }
        | HighPriorityCommand::Shutdown { .. } => 0,
    };
    size_of::<HighPriorityCommand>()
        .saturating_add(COMMAND_ALLOCATION_METADATA_BYTES)
        .saturating_add(heap_bytes)
}

fn read_command_weight(command: &ReadCommand) -> usize {
    let fixed_bytes = size_of::<ReadCommand>().saturating_add(COMMAND_ALLOCATION_METADATA_BYTES);
    match command {
        ReadCommand::ExistingTransactions { tx_ids, .. } => {
            fixed_bytes.saturating_add(allocation_bytes::<TxId>(tx_ids.capacity()))
        }
        ReadCommand::BlockAncestry {
            max_response_bytes, ..
        }
        | ReadCommand::PublicProtocolObject {
            max_response_bytes, ..
        }
        | ReadCommand::RecentChainPage {
            max_response_bytes, ..
        }
        | ReadCommand::CheckpointSnapshot {
            max_response_bytes, ..
        }
        | ReadCommand::CheckpointSnapshotByAnchor {
            max_response_bytes, ..
        } => fixed_bytes.max(*max_response_bytes),
        _ => fixed_bytes,
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LedgerSubmitError {
    #[error("the selected ledger lane has no item or byte capacity available")]
    Overloaded,
    #[error("the ledger worker is closed")]
    Closed,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LedgerResponseError {
    #[error("the ledger worker closed before returning a response")]
    Closed,
}

#[derive(Debug, Error)]
pub enum LedgerBlockingError {
    #[error("the ledger worker is closed")]
    Closed,
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, Error)]
pub enum LedgerWorkerError {
    #[error("ledger item and byte capacities for both lanes must be positive")]
    InvalidCapacity,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("failed to spawn ledger worker: {0}")]
    Spawn(#[from] io::Error),
    #[error("the ledger worker closed before shutdown completed")]
    Closed,
    #[error("ledger worker panicked")]
    Panicked,
}

/// One response slot for a successfully enqueued ledger command.
pub struct LedgerTicket<T> {
    receiver: Response<T>,
}

impl<T> LedgerTicket<T> {
    /// Waits for the owner thread to execute the command.
    ///
    /// # Errors
    /// Returns [`LedgerResponseError::Closed`] if the worker exits before replying.
    pub fn wait(self) -> Result<StoreResult<T>, LedgerResponseError> {
        self.receiver
            .blocking_recv()
            .map_err(|_| LedgerResponseError::Closed)
    }

    /// Waits without occupying a blocking executor thread.
    /// # Errors
    /// Returns `Closed` if the owner exits before replying.
    pub async fn wait_async(self) -> Result<StoreResult<T>, LedgerResponseError> {
        self.receiver.await.map_err(|_| LedgerResponseError::Closed)
    }
}

/// Cloneable bounded command handle. It never exposes or locks the underlying store.
///
/// Both lanes enforce independent item and conservative retained-byte budgets.
/// `try_*` calls reject immediately when either budget is full or a command is
/// itself oversized; blocking calls wait for both. A single oversized blocking
/// command monopolizes that lane's byte budget so accepted work cannot wait
/// forever.
#[derive(Clone)]
pub struct LedgerHandle {
    high_sender: SyncSender<WeightedCommand<HighPriorityCommand>>,
    read_sender: SyncSender<WeightedCommand<ReadCommand>>,
    wakeup: SyncSender<()>,
    high_byte_budget: Arc<ByteBudget>,
    read_byte_budget: Arc<ByteBudget>,
    stop_storage_retries: Arc<AtomicBool>,
}

/// Owning lifecycle guard for the single store thread.
pub struct LedgerWorker {
    handle: LedgerHandle,
    join: JoinHandle<Store>,
    retry_lifecycle: StorageRetryLifecycle,
}

pub(crate) struct StorageRetryLifecycle(Arc<AtomicBool>);

impl Drop for StorageRetryLifecycle {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl LedgerWorker {
    /// Starts a single store owner with separate bounded priority lanes.
    ///
    /// # Errors
    /// Returns an error for a zero capacity or thread creation failure.
    #[cfg(test)]
    pub fn spawn(
        store: Store,
        high_capacity: usize,
        read_capacity: usize,
    ) -> Result<Self, LedgerWorkerError> {
        Self::spawn_with_byte_limits(
            store,
            high_capacity,
            read_capacity,
            high_capacity.saturating_mul(DEFAULT_LEDGER_BYTES_PER_SLOT),
            read_capacity.saturating_mul(DEFAULT_LEDGER_BYTES_PER_SLOT),
        )
    }

    /// Starts a store owner with independent item and estimated-byte limits for
    /// each lane.
    ///
    /// A command whose conservative weight exceeds its lane limit consumes the
    /// whole byte budget and therefore runs exclusively. This avoids deadlocking
    /// accepted blocking work while still bounding aggregate queued ownership by
    /// the configured budget or one oversized command, whichever is greater.
    ///
    /// # Errors
    /// Returns an error for any zero item/byte capacity or thread creation failure.
    pub fn spawn_with_byte_limits(
        store: Store,
        high_capacity: usize,
        read_capacity: usize,
        high_byte_capacity: usize,
        read_byte_capacity: usize,
    ) -> Result<Self, LedgerWorkerError> {
        if high_capacity == 0
            || read_capacity == 0
            || high_byte_capacity == 0
            || read_byte_capacity == 0
        {
            return Err(LedgerWorkerError::InvalidCapacity);
        }
        let reader = store.open_reader()?;
        let (high_sender, high_receiver) = mpsc::sync_channel(high_capacity);
        let (read_sender, read_receiver) = mpsc::sync_channel(read_capacity);
        let (wakeup, wakeup_receiver) = mpsc::sync_channel(1);
        let high_byte_budget = ByteBudget::new(high_byte_capacity);
        let read_byte_budget = ByteBudget::new(read_byte_capacity);
        let stop_storage_retries = Arc::new(AtomicBool::new(false));
        let owner_stop = Arc::clone(&stop_storage_retries);
        let (owner_reads, reader_join, reader_shutdown) = if let Some(reader) = reader {
            let join = thread::Builder::new()
                .name("guppy-ledger-reader".to_owned())
                .spawn(move || owner::run_read_owner(&reader, &read_receiver))?;
            // The writer keeps its existing fair loop for volatile stores. A
            // disconnected lane removes read work from that loop in Default.
            let (_, empty) = mpsc::sync_channel(1);
            (empty, Some(join), Some(read_sender.clone()))
        } else {
            (read_receiver, None, None)
        };
        let join = thread::Builder::new()
            .name("guppy-ledger".to_owned())
            .spawn(move || {
                let store = run_store_owner(
                    store,
                    &high_receiver,
                    &owner_reads,
                    &wakeup_receiver,
                    &owner_stop,
                );
                if let Some(sender) = reader_shutdown {
                    let _ = sender.send(WeightedCommand {
                        command: ReadCommand::Shutdown,
                        _permit: ByteBudget::new(1).acquire(0),
                    });
                }
                if let Some(join) = reader_join {
                    join.join().expect("ledger reader panicked");
                }
                store
            })?;
        Ok(Self {
            handle: LedgerHandle {
                high_sender,
                read_sender,
                wakeup,
                high_byte_budget,
                read_byte_budget,
                stop_storage_retries: Arc::clone(&stop_storage_retries),
            },
            join,
            retry_lifecycle: StorageRetryLifecycle(stop_storage_retries),
        })
    }

    /// Returns an independently cloneable bounded command handle.
    #[must_use]
    pub fn handle(&self) -> LedgerHandle {
        self.handle.clone()
    }

    /// Explicitly stops the owner even when cloned handles still exist.
    ///
    /// Accepted high-priority work ahead of the shutdown marker is completed,
    /// with bounded retries for temporary store contention.
    /// Work queued behind that marker receives a closed response.
    ///
    /// # Errors
    /// Returns an error if the owner has already closed or panicked.
    pub fn shutdown(self) -> Result<Store, LedgerWorkerError> {
        let Self {
            handle,
            join,
            retry_lifecycle,
        } = self;
        drop(retry_lifecycle);
        let (reply, receiver) = mpsc::sync_channel(1);
        let command = HighPriorityCommand::Shutdown { reply };
        let permit = handle
            .high_byte_budget
            .acquire(high_command_weight(&command));
        handle
            .high_sender
            .send(WeightedCommand {
                command,
                _permit: permit,
            })
            .map_err(|_| LedgerWorkerError::Closed)?;
        handle.wake_owner();
        receiver.recv().map_err(|_| LedgerWorkerError::Closed)?;
        drop(handle);
        join.join().map_err(|_| LedgerWorkerError::Panicked)
    }
}

#[cfg(test)]
mod blocking_tests {
    use std::{
        num::NonZeroU64,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    use store::{
        CheckpointSnapshotRecord, CheckpointStateInstall, FinalizedBatch, FinalizedCursor, Head,
        InitialState, StoreDomain, StoreMode,
    };
    use types::{BlockId, Hash32};

    use super::*;

    trait ResponseTimeout<T> {
        fn recv_timeout(&mut self, duration: Duration) -> Result<T, mpsc::RecvTimeoutError>;
    }
    impl<T> ResponseTimeout<T> for tokio::sync::oneshot::Receiver<T> {
        fn recv_timeout(&mut self, duration: Duration) -> Result<T, mpsc::RecvTimeoutError> {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async { tokio::time::timeout(duration, self).await })
                .map_err(|_| mpsc::RecvTimeoutError::Timeout)?
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        }
    }

    #[test]
    fn either_lane_notifies_the_same_coalesced_wakeup() {
        let (mut handle, _high_receiver, _read_receiver) = stopped_handle(
            4,
            4,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
        );
        let (wakeup, notifications) = mpsc::sync_channel(1);
        handle.wakeup = wakeup;

        let _read = handle
            .try_load_account(Address32::ZERO)
            .expect("enqueue read");
        let _write = handle
            .try_store_checkpoint_snapshot(checkpoint_snapshot(1), 1)
            .expect("enqueue write");
        let _second_read = handle
            .try_load_account(Address32::ZERO)
            .expect("enqueue second read");
        notifications.try_recv().expect("both lanes notify owner");
        assert_eq!(notifications.try_recv(), Err(TryRecvError::Empty));

        let _read_after_rescan = handle
            .try_load_account(Address32::ZERO)
            .expect("enqueue after rescan");
        notifications.try_recv().expect("read wakes idle owner");
        let _write_after_rescan = handle
            .try_store_checkpoint_snapshot(checkpoint_snapshot(1), 1)
            .expect("enqueue write after rescan");
        notifications.try_recv().expect("write wakes idle owner");
        assert_eq!(notifications.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn owner_serves_both_lanes_then_drains_when_all_handles_drop() {
        let (store, _) = initialized_store();
        let worker = LedgerWorker::spawn(store, 2, 2).expect("start owner");
        let handle = worker.handle();
        for _ in 0..3 {
            let mut read = handle
                .try_load_account(Address32::ZERO)
                .expect("enqueue read");
            assert_eq!(
                read.receiver
                    .recv_timeout(Duration::from_secs(3))
                    .expect("read wakes the owner")
                    .expect("account read"),
                None,
            );
        }
        let mut write = handle
            .try_store_checkpoint_snapshot(checkpoint_snapshot(1), 1)
            .expect("enqueue write");
        write
            .receiver
            .recv_timeout(Duration::from_secs(3))
            .expect("write wakes the owner")
            .expect("snapshot write");

        let last_read = handle
            .try_load_account(Address32::ZERO)
            .expect("enqueue final read");
        let LedgerWorker {
            handle: owner_handle,
            join,
            retry_lifecycle,
        } = worker;
        drop(handle);
        drop(owner_handle);
        drop(retry_lifecycle);
        let (finished, completion) = mpsc::sync_channel(1);
        thread::spawn(move || finished.send(join.join().is_ok()).expect("notify join"));
        assert!(
            completion
                .recv_timeout(Duration::from_secs(3))
                .expect("last sender drop wakes and stops owner"),
        );
        assert_eq!(
            last_read
                .wait()
                .expect("final response")
                .expect("account read"),
            None,
        );
    }

    #[test]
    fn blocking_finalization_waits_for_a_full_lane_then_commits() {
        let (store, initial) = initialized_store();
        let result = run_after_full_lane_drains(store, move |handle| {
            handle.commit_finalized_blocking(FinalizedBatch {
                expected: initial,
                delivered_slots: NonZeroU64::new(1).expect("one delivery slot"),
                blocks: Vec::new(),
            })
        })
        .expect("blocking finalization eventually commits");

        assert_eq!(result.head, initial.head);
        assert_eq!(result.ledger_revision, 1);
        assert_eq!(result.last_contiguous_slot, 1);
    }

    #[test]
    fn blocking_checkpoint_install_waits_for_a_full_lane_then_installs() {
        let (store, initial) = initialized_store();
        let target = Head {
            height: 1,
            block_id: BlockId::new([0x41; 32]),
            state_root: Hash32::new([0x42; 32]),
        };
        let result = run_after_full_lane_drains(store, move |handle| {
            handle.install_checkpoint_blocking(CheckpointStateInstall {
                expected: initial,
                target,
                last_contiguous_slot: 1,
                state: execution::StateSnapshot::empty(),
                snapshot: CheckpointSnapshotRecord {
                    snapshot_id: Hash32::new([0x43; 32]),
                    anchor_block_id: target.block_id,
                    height: target.height,
                    state_root: target.state_root,
                    canonical_bytes: vec![0x44],
                },
                max_retained_snapshots: 1,
            })
        })
        .expect("blocking checkpoint install eventually commits");

        assert_eq!(result.head, target);
        assert_eq!(result.ledger_revision, 1);
        assert_eq!(result.last_contiguous_slot, 1);
    }

    #[test]
    fn byte_limits_overload_each_lane_without_cross_lane_interference() {
        let snapshot = checkpoint_snapshot(256);
        let high_limit = checkpoint_snapshot_command_weight(&snapshot);
        let tx_ids = vec![TxId::new([0x51; 32]); 8];
        let read_limit = existing_transactions_command_weight(&tx_ids);
        let (handle, high_receiver, read_receiver) = stopped_handle(4, 4, high_limit, read_limit);

        let queued_snapshot = snapshot.clone();
        let queued_high_bytes = checkpoint_snapshot_command_weight(&queued_snapshot);
        let _high_ticket = handle
            .try_store_checkpoint_snapshot(queued_snapshot, 1)
            .expect("first high command fills only its byte lane");
        let _read_ticket = handle
            .try_load_existing_transaction_ids(tx_ids.clone())
            .expect("read lane remains independent");
        assert!(matches!(
            handle.try_store_checkpoint_snapshot(snapshot, 1),
            Err(LedgerSubmitError::Overloaded)
        ));
        assert!(matches!(
            handle.try_load_existing_transaction_ids(tx_ids),
            Err(LedgerSubmitError::Overloaded)
        ));
        assert_eq!(
            *handle.high_byte_budget.used.lock().expect("high budget"),
            queued_high_bytes
        );
        assert_eq!(
            *handle.read_byte_budget.used.lock().expect("read budget"),
            read_limit
        );
        assert_eq!(high_receiver.try_iter().count(), 1);
        assert_eq!(read_receiver.try_iter().count(), 1);
    }

    #[test]
    fn concurrent_chain_pages_reserve_their_response_budget_before_enqueue() {
        const PAGE_BYTES: usize = 256 * 1024;
        const RESIDENT_PAGES: usize = 4;
        const ATTEMPTS: usize = 64;
        let (reply, _receiver) = tokio::sync::oneshot::channel();
        let page_weight = read_command_weight(&ReadCommand::RecentChainPage {
            upper_height: 64,
            before_height: None,
            max_blocks: store::RECENT_CHAIN_PAGE_SIZE,
            max_response_bytes: PAGE_BYTES,
            reply,
        });
        let (handle, _high_receiver, read_receiver) = stopped_handle(
            1,
            ATTEMPTS,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
            page_weight * RESIDENT_PAGES,
        );

        let mut tickets = Vec::new();
        let mut overloaded = 0;
        for _ in 0..ATTEMPTS {
            match handle.try_load_recent_chain_page(
                64,
                None,
                store::RECENT_CHAIN_PAGE_SIZE,
                PAGE_BYTES,
            ) {
                Ok(ticket) => tickets.push(ticket),
                Err(LedgerSubmitError::Overloaded) => overloaded += 1,
                Err(error) => panic!("unexpected ledger submission error: {error}"),
            }
        }

        assert_eq!(tickets.len(), RESIDENT_PAGES);
        assert_eq!(overloaded, ATTEMPTS - RESIDENT_PAGES);
        assert_eq!(read_receiver.try_iter().count(), RESIDENT_PAGES);
    }

    #[test]
    fn checkpoint_snapshot_try_read_rejects_an_oversized_response_budget() {
        const READ_LIMIT: usize = 64 * 1024;
        let (handle, _high_receiver, read_receiver) =
            stopped_handle(1, 2, DEFAULT_LEDGER_BYTES_PER_SLOT, READ_LIMIT);
        let snapshot_id = Hash32::new([0x61; 32]);

        assert!(matches!(
            handle.try_load_checkpoint_snapshot(snapshot_id, READ_LIMIT + 1),
            Err(LedgerSubmitError::Overloaded)
        ));
        let _ticket = handle
            .try_load_checkpoint_snapshot(snapshot_id, READ_LIMIT)
            .expect("oversized rejection leaves the byte budget available");
        assert_eq!(read_receiver.try_iter().count(), 1);
    }

    #[test]
    fn checkpoint_snapshot_reads_reserve_response_capacity_before_enqueue() {
        const RESPONSE_BYTES: usize = 64 * 1024;
        const RESIDENT_RESPONSES: usize = 2;
        let (reply, _receiver) = tokio::sync::oneshot::channel();
        let command_weight = read_command_weight(&ReadCommand::CheckpointSnapshot {
            snapshot_id: Hash32::new([0x62; 32]),
            max_response_bytes: RESPONSE_BYTES,
            reply,
        });
        let (handle, _high_receiver, read_receiver) = stopped_handle(
            1,
            4,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
            command_weight * RESIDENT_RESPONSES,
        );

        let _by_id = handle
            .try_load_checkpoint_snapshot(Hash32::new([0x63; 32]), RESPONSE_BYTES)
            .expect("first snapshot response fits");
        let _by_anchor = handle
            .try_load_checkpoint_snapshot_by_anchor(
                BlockId::new([0x64; 32]),
                1,
                Hash32::new([0x65; 32]),
                RESPONSE_BYTES,
            )
            .expect("second snapshot response fits");
        assert!(matches!(
            handle.try_load_checkpoint_snapshot(Hash32::new([0x66; 32]), RESPONSE_BYTES),
            Err(LedgerSubmitError::Overloaded)
        ));
        assert_eq!(read_receiver.try_iter().count(), RESIDENT_RESPONSES);
    }

    #[test]
    fn checkpoint_snapshot_response_keeps_its_byte_permit_until_drop() {
        const RESPONSE_BYTES: usize = 64 * 1024;
        let (mut store, _initial) = initialized_store();
        let snapshot = checkpoint_snapshot(256);
        store
            .store_checkpoint_snapshot(&snapshot, 1)
            .expect("store checkpoint snapshot");
        let worker = LedgerWorker::spawn_with_byte_limits(
            store,
            1,
            4,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
            RESPONSE_BYTES,
        )
        .expect("spawn byte-bounded ledger owner");
        let handle = worker.handle();

        let response = handle
            .try_load_checkpoint_snapshot(snapshot.snapshot_id, RESPONSE_BYTES)
            .expect("enqueue snapshot lookup")
            .wait()
            .expect("snapshot response channel")
            .expect("snapshot store response");
        assert!(response.is_some());
        let response =
            response.map(|record| record.map(|record| Arc::<[u8]>::from(record.canonical_bytes)));
        assert_eq!(response.as_ref().map(|bytes| bytes.len()), Some(1));
        assert!(matches!(
            handle.try_load_checkpoint_snapshot_by_anchor(
                snapshot.anchor_block_id,
                snapshot.height,
                snapshot.state_root,
                RESPONSE_BYTES,
            ),
            Err(LedgerSubmitError::Overloaded)
        ));

        drop(response);
        let released = handle
            .try_load_checkpoint_snapshot_by_anchor(
                snapshot.anchor_block_id,
                snapshot.height,
                snapshot.state_root,
                RESPONSE_BYTES,
            )
            .expect("released response permit admits another lookup")
            .wait()
            .expect("anchor response channel")
            .expect("anchor store response");
        assert!(released.is_some());
        drop(released);
        drop(handle);
        worker.shutdown().expect("stop ledger owner");
    }

    #[test]
    fn read_response_keeps_its_byte_permit_until_the_caller_drops_it() {
        const RESPONSE_BYTES: usize = 64 * 1024;
        let (store, _initial) = initialized_store();
        let worker = LedgerWorker::spawn_with_byte_limits(
            store,
            1,
            4,
            DEFAULT_LEDGER_BYTES_PER_SLOT,
            RESPONSE_BYTES,
        )
        .expect("spawn byte-bounded ledger owner");
        let handle = worker.handle();

        let response = handle
            .try_load_recent_chain_page(0, None, store::RECENT_CHAIN_PAGE_SIZE, RESPONSE_BYTES)
            .expect("enqueue first response")
            .wait()
            .expect("first response channel")
            .expect("first store response");
        assert!(response.is_empty());
        assert!(matches!(
            handle.try_load_recent_chain_page(
                0,
                None,
                store::RECENT_CHAIN_PAGE_SIZE,
                RESPONSE_BYTES,
            ),
            Err(LedgerSubmitError::Overloaded)
        ));

        drop(response);
        let released = handle
            .try_load_recent_chain_page(0, None, store::RECENT_CHAIN_PAGE_SIZE, RESPONSE_BYTES)
            .expect("released response permit admits another query")
            .wait()
            .expect("second response channel")
            .expect("second store response");
        drop(released);
        drop(handle);
        worker.shutdown().expect("stop ledger owner");
    }

    #[test]
    fn try_submission_rejects_one_oversized_command_without_spending_budget() {
        let oversized = checkpoint_snapshot(256);
        let fitting = oversized.clone();
        let high_limit = checkpoint_snapshot_command_weight(&fitting);
        assert!(checkpoint_snapshot_command_weight(&oversized) > high_limit);
        let (handle, high_receiver, _read_receiver) =
            stopped_handle(2, 1, high_limit, DEFAULT_LEDGER_BYTES_PER_SLOT);

        assert!(matches!(
            handle.try_store_checkpoint_snapshot(oversized, 1),
            Err(LedgerSubmitError::Overloaded)
        ));
        let _ticket = handle
            .try_store_checkpoint_snapshot(fitting, 1)
            .expect("oversized rejection does not consume a permit");
        assert_eq!(high_receiver.try_iter().count(), 1);
    }

    #[test]
    fn blocking_submission_waits_until_byte_permit_is_released() {
        let snapshot = checkpoint_snapshot(256);
        let high_limit = checkpoint_snapshot_command_weight(&snapshot);
        let (handle, high_receiver, _read_receiver) =
            stopped_handle(4, 1, high_limit, DEFAULT_LEDGER_BYTES_PER_SLOT);
        let _first_ticket = handle
            .try_store_checkpoint_snapshot(snapshot.clone(), 1)
            .expect("first command owns the byte permit");

        let blocked_handle = handle.clone();
        let (started, started_receiver) = mpsc::sync_channel(1);
        let (finished, finished_receiver) = mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            started.send(()).expect("writer start");
            let result = blocked_handle.store_checkpoint_snapshot_blocking(snapshot, 1);
            finished.send(result).expect("writer result");
        });
        started_receiver.recv().expect("writer started");
        let first = high_receiver.recv().expect("first queued command");
        // Removing a command from the queue does not release its byte permit.
        // The waiting writer must remain blocked while that command is held.
        assert!(matches!(
            high_receiver.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(matches!(
            finished_receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        drop(first);
        let WeightedCommand {
            command,
            _permit: permit,
        } = high_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("blocked command acquires the released permit");
        match command {
            HighPriorityCommand::StoreCheckpointSnapshot {
                snapshot, reply, ..
            } => {
                reply.send(Ok(*snapshot)).expect("complete blocked command");
            }
            _ => panic!("unexpected high-priority command"),
        }
        drop(permit);
        assert!(
            finished_receiver
                .recv_timeout(Duration::from_secs(1))
                .expect("blocking submission result")
                .is_ok()
        );
        writer.join().expect("blocking writer");
    }

    fn initialized_store() -> (Store, FinalizedCursor) {
        initialized_store_in_mode(StoreMode::Debug)
    }

    #[test]
    fn default_read_snapshot_pins_revision_while_writer_advances() {
        let directory = tempfile::tempdir().unwrap();
        let (mut writer, initial) = initialized_store_in_mode(StoreMode::default_at(
            directory.path().join("reader.sqlite3"),
        ));
        let reader = writer.open_reader().unwrap().unwrap();
        reader
            .read_snapshot(|reader| {
                assert_eq!(reader.load_finalized_cursor()?, Some(initial));
                writer.commit_finalized_batch(&FinalizedBatch {
                    expected: initial,
                    delivered_slots: NonZeroU64::new(1).unwrap(),
                    blocks: Vec::new(),
                })?;
                assert_eq!(reader.load_finalized_cursor()?, Some(initial));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            reader
                .load_finalized_cursor()
                .unwrap()
                .unwrap()
                .ledger_revision,
            1
        );
    }

    #[tokio::test]
    async fn async_reads_progress_while_default_writer_is_locked() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("async.sqlite3");
        let (store, initial) = initialized_store_in_mode(StoreMode::default_at(&path));
        let worker = LedgerWorker::spawn(store, 1, 1).unwrap();
        let handle = worker.handle();
        let external = rusqlite::Connection::open(path).unwrap();
        external.execute_batch("BEGIN IMMEDIATE").unwrap();
        let writer = handle.clone();
        let pending = tokio::spawn(async move {
            writer
                .commit_finalized(FinalizedBatch {
                    expected: initial,
                    delivered_slots: NonZeroU64::new(1).unwrap(),
                    blocks: Vec::new(),
                })
                .await
        });
        while *handle.high_byte_budget.used.lock().unwrap() == 0 {
            tokio::task::yield_now().await;
        }
        let read = tokio::time::timeout(
            Duration::from_millis(500),
            handle
                .try_load_account(Address32::ZERO)
                .unwrap()
                .wait_async(),
        )
        .await;
        // Always release the external lock before checking progress.
        external.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            read.expect("read must not queue behind the writer")
                .unwrap()
                .unwrap(),
            None
        );
        assert_eq!(pending.await.unwrap().unwrap().ledger_revision, 1);
        tokio::task::spawn_blocking(move || worker.shutdown())
            .await
            .unwrap()
            .unwrap();
    }

    fn initialized_store_in_mode(mode: StoreMode) -> (Store, FinalizedCursor) {
        let domain = StoreDomain {
            genesis_hash: Hash32::new([0x11; 32]),
            genesis_block_id: BlockId::new([0x12; 32]),
        };
        let initial = FinalizedCursor {
            head: Head {
                height: 0,
                block_id: domain.genesis_block_id,
                state_root: Hash32::new([0x13; 32]),
            },
            ledger_revision: 0,
            last_contiguous_slot: 0,
        };
        let mut store = Store::open(mode).expect("open test store");
        store
            .initialize(&InitialState {
                domain,
                head: initial.head,
                accounts: Vec::new(),
            })
            .expect("initialize test store");
        (store, initial)
    }

    #[test]
    fn finalization_waits_past_sqlite_busy_timeout_and_commits_once() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ledger.sqlite3");
        let (store, initial) = initialized_store_in_mode(StoreMode::default_at(&path));
        let worker = LedgerWorker::spawn(store, 1, 1).unwrap();
        let handle = worker.handle();
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut ticket = handle
            .try_commit_finalized(FinalizedBatch {
                expected: initial,
                delivered_slots: NonZeroU64::new(1).unwrap(),
                blocks: Vec::new(),
            })
            .unwrap();
        let retained_bytes = *handle.high_byte_budget.used.lock().unwrap();
        let waiting = ticket.receiver.recv_timeout(Duration::from_millis(2_250));
        let waiting_bytes = *handle.high_byte_budget.used.lock().unwrap();
        // Release the external writer before assertions, including on regression.
        writer.execute_batch("ROLLBACK").unwrap();
        assert!(matches!(waiting, Err(mpsc::RecvTimeoutError::Timeout)));
        assert!(retained_bytes > 0);
        assert_eq!(waiting_bytes, retained_bytes);
        let finalized = ticket
            .receiver
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        assert_eq!(finalized.ledger_revision, 1);
        assert_eq!(finalized.last_contiguous_slot, 1);
        let store = worker.shutdown().unwrap();
        assert_eq!(store.load_finalized_cursor().unwrap(), Some(finalized));
        assert_eq!(*handle.high_byte_budget.used.lock().unwrap(), 0);
    }

    #[test]
    fn shutdown_cancels_contention_retry_without_releasing_the_external_lock() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ledger.sqlite3");
        let (store, initial) = initialized_store_in_mode(StoreMode::default_at(&path));
        let worker = LedgerWorker::spawn(store, 1, 1).unwrap();
        let handle = worker.handle();
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut ticket = handle
            .try_commit_finalized(FinalizedBatch {
                expected: initial,
                delivered_slots: NonZeroU64::new(1).unwrap(),
                blocks: Vec::new(),
            })
            .unwrap();
        let waiting = ticket.receiver.recv_timeout(Duration::from_millis(2_250));
        let (stopped, shutdown) = mpsc::sync_channel(1);
        let join = thread::spawn(move || {
            let _ = stopped.send(worker.shutdown());
        });
        let result = shutdown.recv_timeout(Duration::from_secs(3));
        writer.execute_batch("ROLLBACK").unwrap();
        assert!(matches!(waiting, Err(mpsc::RecvTimeoutError::Timeout)));
        let store = result
            .expect("shutdown must not wait for the external lock")
            .unwrap();
        let error = ticket.receiver.blocking_recv().unwrap().unwrap_err();
        assert!(
            store.can_retry(&error),
            "shutdown returns the original contention error"
        );
        assert_eq!(store.load_finalized_cursor().unwrap(), Some(initial));
        assert_eq!(*handle.high_byte_budget.used.lock().unwrap(), 0);
        join.join().unwrap();
    }

    #[test]
    fn dropping_the_owner_stops_retries_but_dropping_a_handle_does_not() {
        let (store, _) = initialized_store();
        let worker = LedgerWorker::spawn(store, 1, 1).unwrap();
        let handle = worker.handle();
        drop(handle.clone());
        assert!(!handle.stop_storage_retries.load(Ordering::Acquire));
        drop(worker);
        assert!(handle.stop_storage_retries.load(Ordering::Acquire));
    }

    fn checkpoint_snapshot(canonical_capacity: usize) -> CheckpointSnapshotRecord {
        let mut canonical_bytes = Vec::with_capacity(canonical_capacity);
        canonical_bytes.push(0x44);
        CheckpointSnapshotRecord {
            snapshot_id: Hash32::new([0x43; 32]),
            anchor_block_id: BlockId::new([0x41; 32]),
            height: 1,
            state_root: Hash32::new([0x42; 32]),
            canonical_bytes,
        }
    }

    fn checkpoint_snapshot_command_weight(snapshot: &CheckpointSnapshotRecord) -> usize {
        size_of::<HighPriorityCommand>()
            .saturating_add(COMMAND_ALLOCATION_METADATA_BYTES)
            .saturating_add(snapshot_heap_bytes(snapshot))
    }

    fn existing_transactions_command_weight(tx_ids: &[TxId]) -> usize {
        let (reply, _receiver) = tokio::sync::oneshot::channel();
        read_command_weight(&ReadCommand::ExistingTransactions {
            tx_ids: tx_ids.to_vec(),
            reply,
        })
    }

    fn stopped_handle(
        high_capacity: usize,
        read_capacity: usize,
        high_byte_capacity: usize,
        read_byte_capacity: usize,
    ) -> (
        LedgerHandle,
        Receiver<WeightedCommand<HighPriorityCommand>>,
        Receiver<WeightedCommand<ReadCommand>>,
    ) {
        let (high_sender, high_receiver) = mpsc::sync_channel(high_capacity);
        let (read_sender, read_receiver) = mpsc::sync_channel(read_capacity);
        (
            LedgerHandle {
                high_sender,
                read_sender,
                wakeup: mpsc::sync_channel(1).0,
                high_byte_budget: ByteBudget::new(high_byte_capacity),
                read_byte_budget: ByteBudget::new(read_byte_capacity),
                stop_storage_retries: Arc::new(AtomicBool::new(false)),
            },
            high_receiver,
            read_receiver,
        )
    }

    fn run_after_full_lane_drains<F>(
        store: Store,
        operation: F,
    ) -> Result<FinalizedCursor, LedgerBlockingError>
    where
        F: FnOnce(LedgerHandle) -> Result<FinalizedCursor, LedgerBlockingError> + Send + 'static,
    {
        let (high_sender, high_receiver) = mpsc::sync_channel(1);
        let (read_sender, read_receiver) = mpsc::sync_channel(1);
        let (wakeup, wakeup_receiver) = mpsc::sync_channel(1);
        let handle = LedgerHandle {
            high_sender,
            read_sender,
            wakeup,
            high_byte_budget: ByteBudget::new(DEFAULT_LEDGER_BYTES_PER_SLOT),
            read_byte_budget: ByteBudget::new(DEFAULT_LEDGER_BYTES_PER_SLOT),
            stop_storage_retries: Arc::new(AtomicBool::new(false)),
        };

        let (filler_reply, filler_receiver) = tokio::sync::oneshot::channel();
        let filler = handle
            .try_enqueue_high(
                HighPriorityCommand::LoadProtocolState {
                    reply: filler_reply,
                },
                filler_receiver,
            )
            .expect("fill the stopped owner's high lane");

        let high_budget = Arc::clone(&handle.high_byte_budget);
        let filler_bytes = *high_budget.used.lock().expect("filler byte permit");
        let blocked_handle = handle.clone();
        let (finished, finished_receiver) = mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            finished
                .send(operation(blocked_handle))
                .expect("writer result");
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while *high_budget.used.lock().expect("writer byte permit") <= filler_bytes {
            assert!(
                matches!(finished_receiver.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "blocking writer returned before the full queue drained"
            );
            assert!(
                Instant::now() < deadline,
                "blocking writer did not reach the full queue"
            );
            thread::yield_now();
        }
        assert!(
            matches!(
                finished_receiver.recv_timeout(Duration::from_millis(20)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "blocking writer must wait for the full queue to drain"
        );

        let owner_stop = Arc::clone(&handle.stop_storage_retries);
        let owner = thread::spawn(move || {
            run_store_owner(
                store,
                &high_receiver,
                &read_receiver,
                &wakeup_receiver,
                &owner_stop,
            )
        });
        assert_eq!(
            filler
                .wait()
                .expect("filler response channel")
                .expect("filler store read"),
            None
        );
        let result = finished_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("blocking writer completes after owner starts");
        writer.join().expect("blocking writer thread");

        let (shutdown_reply, shutdown_receiver) = mpsc::sync_channel(1);
        let command = HighPriorityCommand::Shutdown {
            reply: shutdown_reply,
        };
        let permit = handle
            .high_byte_budget
            .acquire(high_command_weight(&command));
        assert!(
            handle
                .high_sender
                .send(WeightedCommand {
                    command,
                    _permit: permit,
                })
                .is_ok(),
            "owner accepts shutdown"
        );
        handle.wake_owner();
        shutdown_receiver.recv().expect("shutdown response");
        drop(handle);
        owner.join().expect("owner thread");
        assert_eq!(*high_budget.used.lock().expect("released byte permits"), 0);
        result
    }
}
