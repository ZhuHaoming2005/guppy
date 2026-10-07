use super::{
    Address32, Arc, BTreeSet, BlockId, CheckpointSnapshotRecord, CheckpointStateInstall,
    FinalizedBatch, FinalizedCursor, HighPriorityCommand, LedgerBlockingError, LedgerHandle,
    LedgerReadResponse, LedgerSubmitError, LedgerTicket, Ordering, ProtocolBlockUpdate,
    ProtocolStateMutation, ReadCommand, RecentChainPage, Response, StorageRetryLifecycle,
    StoredAccount, StoredBlock, StoredFinalizedTransaction, StoredProtocolState, TrySendError,
    TxId, WeightedCommand, high_command_weight, read_command_weight,
};

impl LedgerHandle {
    pub(crate) fn try_load_public_protocol_object(
        &self,
        object_id: types::Hash32,
        max_response_bytes: usize,
    ) -> Result<LedgerTicket<LedgerReadResponse<Option<Vec<u8>>>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::PublicProtocolObject {
                object_id,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    pub(crate) fn checkpoint_snapshot_ids(
        &self,
    ) -> Result<Vec<types::Hash32>, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(HighPriorityCommand::LoadSnapshotIds { reply }, receiver)
    }

    /// Allows an already waiting store operation to finish with its contention
    /// error during permanent shutdown. Sleep and host rebuild must not use this.
    pub(crate) fn stop_storage_retries(&self) {
        self.stop_storage_retries.store(true, Ordering::Release);
    }

    /// Binds retries to a resource owner's lifetime, not to each cloned handle.
    #[must_use = "dropping this guard stops storage retries"]
    pub(crate) fn storage_retry_lifecycle(&self) -> StorageRetryLifecycle {
        StorageRetryLifecycle(Arc::clone(&self.stop_storage_retries))
    }

    /// Enqueues one atomic logical finalization without waiting for it.
    ///
    /// # Errors
    /// Returns [`LedgerSubmitError::Overloaded`] instead of growing the high-priority queue.
    #[cfg(test)]
    pub fn try_commit_finalized(
        &self,
        batch: FinalizedBatch,
    ) -> Result<LedgerTicket<FinalizedCursor>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_high(
            HighPriorityCommand::CommitFinalized {
                batch: Box::new(batch),
                reply,
            },
            receiver,
        )
    }

    /// Commits one accepted finalization after waiting for bounded
    /// high-priority-lane space and its store result.
    ///
    /// This preserves the bounded queue while ensuring that transient queue
    /// pressure cannot discard consensus work that the host already accepted.
    ///
    /// # Errors
    /// Returns the exact storage error, or [`LedgerBlockingError::Closed`] when
    /// the owner cannot accept or complete the command.
    #[cfg(test)]
    pub fn commit_finalized_blocking(
        &self,
        batch: FinalizedBatch,
    ) -> Result<FinalizedCursor, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(
            HighPriorityCommand::CommitFinalized {
                batch: Box::new(batch),
                reply,
            },
            receiver,
        )
    }

    /// Commits accepted work with bounded async submission and response waits.
    /// # Errors
    /// Returns a closed-lane or exact storage error.
    pub async fn commit_finalized(
        &self,
        batch: FinalizedBatch,
    ) -> Result<FinalizedCursor, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_async(
            HighPriorityCommand::CommitFinalized {
                batch: Box::new(batch),
                reply,
            },
            receiver,
        )
        .await
    }

    /// Persists a declared restart projection before the caller publishes actions.
    /// # Errors
    /// Returns a closed-lane or exact storage error.
    pub async fn apply_protocol_state(
        &self,
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        blocks: ProtocolBlockUpdate,
    ) -> Result<(), LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_async(
            HighPriorityCommand::ApplyProtocolState {
                lifecycle_generation,
                mutations,
                blocks,
                reply,
            },
            receiver,
        )
        .await
    }

    /// Installs one accepted checkpoint after waiting for bounded
    /// high-priority-lane space and its store result.
    ///
    /// # Errors
    /// Returns the exact storage error, or [`LedgerBlockingError::Closed`] when
    /// the owner cannot accept or complete the command.
    pub fn install_checkpoint_blocking(
        &self,
        install: CheckpointStateInstall,
    ) -> Result<FinalizedCursor, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(
            HighPriorityCommand::InstallCheckpoint {
                install: Box::new(install),
                reply,
            },
            receiver,
        )
    }

    /// Enqueues one canonical public checkpoint snapshot for bounded retention.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    #[cfg(test)]
    pub fn try_store_checkpoint_snapshot(
        &self,
        snapshot: CheckpointSnapshotRecord,
        max_retained_snapshots: usize,
    ) -> Result<LedgerTicket<CheckpointSnapshotRecord>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_high(
            HighPriorityCommand::StoreCheckpointSnapshot {
                snapshot: Box::new(snapshot),
                max_retained_snapshots,
                reply,
            },
            receiver,
        )
    }

    /// Stores one checkpoint snapshot after waiting for bounded priority-lane space.
    ///
    /// Accepted sync/install work and startup reconstruction use this form so
    /// transient queue pressure backpressures the caller instead of turning a
    /// valid snapshot into a fail-stop worker error.
    ///
    /// # Errors
    /// Returns a storage error or [`LedgerBlockingError::Closed`].
    pub fn store_checkpoint_snapshot_blocking(
        &self,
        snapshot: CheckpointSnapshotRecord,
        max_retained_snapshots: usize,
    ) -> Result<CheckpointSnapshotRecord, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(
            HighPriorityCommand::StoreCheckpointSnapshot {
                snapshot: Box::new(snapshot),
                max_retained_snapshots,
                reply,
            },
            receiver,
        )
    }

    /// Loads the protocol projection through the high-priority owner lane.
    ///
    /// This waits for bounded queue space; startup cannot silently lose the read
    /// because an ordinary `try_*` queue was full.
    ///
    /// # Errors
    /// Returns a store error or [`LedgerBlockingError::Closed`].
    pub fn load_protocol_state_blocking(
        &self,
    ) -> Result<Option<StoredProtocolState>, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(HighPriorityCommand::LoadProtocolState { reply }, receiver)
    }

    /// Applies one protocol-state delta through the high-priority owner lane.
    ///
    /// This intentionally blocks for bounded queue space and completion. Once an
    /// engine transition accepts a delta, ordinary queue overload cannot drop it.
    ///
    /// # Errors
    /// Returns a domain/storage error or [`LedgerBlockingError::Closed`].
    #[cfg(test)]
    pub fn apply_protocol_state_blocking(
        &self,
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        blocks: ProtocolBlockUpdate,
    ) -> Result<(), LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_high_blocking(
            HighPriorityCommand::ApplyProtocolState {
                lifecycle_generation,
                mutations,
                blocks,
                reply,
            },
            receiver,
        )
    }

    /// Enqueues an account lookup on the bounded read lane.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    pub fn try_load_account(
        &self,
        address: Address32,
    ) -> Result<LedgerTicket<Option<StoredAccount>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(ReadCommand::Account { address, reply }, receiver)
    }

    /// Enqueues one bounded finalized ancestry lookup on the read lane.
    ///
    /// The response is newest-first, excludes `stop_block_id_exclusive`, and
    /// ends early when the store does not retain the next parent or the next
    /// canonical block would cross `max_response_bytes`. Its byte reservation
    /// remains held by the returned response wrapper while the caller consumes
    /// the decoded blocks.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    pub fn try_load_block_ancestry(
        &self,
        head_block_id: BlockId,
        stop_block_id_exclusive: Option<BlockId>,
        max_blocks: usize,
        max_response_bytes: usize,
    ) -> Result<LedgerTicket<LedgerReadResponse<Vec<StoredBlock>>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::BlockAncestry {
                head_block_id,
                stop_block_id_exclusive,
                max_blocks,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    /// Enqueues one strict transaction/block/revision projection query on the
    /// bounded read lane.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    pub fn try_load_finalized_transaction(
        &self,
        tx_id: TxId,
    ) -> Result<LedgerTicket<Option<StoredFinalizedTransaction>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(ReadCommand::FinalizedTransaction { tx_id, reply }, receiver)
    }

    /// Enqueues one batched finalized-transaction presence lookup on the
    /// bounded read lane.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    #[cfg(test)]
    pub fn try_load_existing_transaction_ids(
        &self,
        tx_ids: Vec<TxId>,
    ) -> Result<LedgerTicket<BTreeSet<TxId>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::ExistingTransactions { tx_ids, reply },
            receiver,
        )
    }

    /// Loads one batched finalized-transaction presence set after waiting for
    /// bounded read-lane space.
    ///
    /// Admission uses this before mutating its resident pool. Temporary ledger
    /// pressure therefore backpressures the request instead of admitting rows
    /// whose finalized-ID check never ran.
    ///
    /// # Errors
    /// Returns the exact storage error, or [`LedgerBlockingError::Closed`] when
    /// the owner cannot accept or complete the command.
    pub async fn load_existing_transaction_ids(
        &self,
        tx_ids: Vec<TxId>,
    ) -> Result<BTreeSet<TxId>, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        let command = ReadCommand::ExistingTransactions { tx_ids, reply };
        self.enqueue_async(
            &self.read_sender,
            &self.read_byte_budget,
            read_command_weight(&command),
            command,
            receiver,
        )
        .await
    }

    #[cfg(test)]
    pub fn load_existing_transaction_ids_blocking(
        &self,
        tx_ids: Vec<TxId>,
    ) -> Result<BTreeSet<TxId>, LedgerBlockingError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.enqueue_read_blocking(
            ReadCommand::ExistingTransactions { tx_ids, reply },
            receiver,
        )
    }

    /// Enqueues one recent-chain page on the bounded read lane.
    ///
    /// The inclusive `upper_height` must remain fixed across a caller's pages.
    /// Each response contains at most
    /// `max_blocks.min(store::RECENT_CHAIN_PAGE_SIZE)` compact blocks in
    /// ascending order. The caller's page byte budget is reserved on the read
    /// lane before enqueue and enforced again while the store projects rows.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    pub fn try_load_recent_chain_page(
        &self,
        upper_height: u64,
        before_height: Option<u64>,
        max_blocks: usize,
        max_response_bytes: usize,
    ) -> Result<LedgerTicket<LedgerReadResponse<RecentChainPage>>, LedgerSubmitError> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::RecentChainPage {
                upper_height,
                before_height,
                max_blocks,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    /// Enqueues an execution-snapshot lookup by canonical content ID.
    ///
    /// `max_response_bytes` is the trusted snapshot bound. The read lane
    /// reserves it before enqueue and the returned wrapper retains that
    /// reservation until the caller drops the response.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    #[cfg(test)]
    pub fn try_load_checkpoint_snapshot(
        &self,
        snapshot_id: types::Hash32,
        max_response_bytes: usize,
    ) -> Result<LedgerTicket<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>, LedgerSubmitError>
    {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::CheckpointSnapshot {
                snapshot_id,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    /// Enqueues an exact execution-snapshot lookup by public anchor.
    ///
    /// `max_response_bytes` is the trusted snapshot bound. The read lane
    /// reserves it before enqueue and the returned wrapper retains that
    /// reservation until the caller drops the response.
    ///
    /// # Errors
    /// Returns a bounded-queue error.
    #[cfg(test)]
    pub fn try_load_checkpoint_snapshot_by_anchor(
        &self,
        anchor_block_id: BlockId,
        height: u64,
        state_root: types::Hash32,
        max_response_bytes: usize,
    ) -> Result<LedgerTicket<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>, LedgerSubmitError>
    {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.try_enqueue_read(
            ReadCommand::CheckpointSnapshotByAnchor {
                anchor_block_id,
                height,
                state_root,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    /// Waits for response bytes without holding the snapshot archive lock.
    pub(crate) fn reserve_checkpoint_snapshot_read(
        &self,
        snapshot_id: types::Hash32,
        max_response_bytes: usize,
    ) -> super::ReservedSnapshotRead {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.reserve_snapshot_read(
            ReadCommand::CheckpointSnapshot {
                snapshot_id,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    /// Reserves response bytes for a lookup whose snapshot ID is not yet known.
    pub(crate) fn reserve_checkpoint_snapshot_read_by_anchor(
        &self,
        anchor_block_id: BlockId,
        height: u64,
        state_root: types::Hash32,
        max_response_bytes: usize,
    ) -> super::ReservedSnapshotRead {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        self.reserve_snapshot_read(
            ReadCommand::CheckpointSnapshotByAnchor {
                anchor_block_id,
                height,
                state_root,
                max_response_bytes,
                reply,
            },
            receiver,
        )
    }

    fn reserve_snapshot_read(
        &self,
        command: ReadCommand,
        response: Response<LedgerReadResponse<Option<CheckpointSnapshotRecord>>>,
    ) -> super::ReservedSnapshotRead {
        let permit = self.read_byte_budget.acquire(read_command_weight(&command));
        super::ReservedSnapshotRead {
            handle: self.clone(),
            command: WeightedCommand {
                command,
                _permit: permit,
            },
            response,
        }
    }

    #[cfg(test)]
    pub(super) fn try_enqueue_high<T>(
        &self,
        command: HighPriorityCommand,
        receiver: Response<T>,
    ) -> Result<LedgerTicket<T>, LedgerSubmitError> {
        let Some(permit) = self
            .high_byte_budget
            .try_acquire(high_command_weight(&command))
        else {
            return Err(LedgerSubmitError::Overloaded);
        };
        match self.high_sender.try_send(WeightedCommand {
            command,
            _permit: permit,
        }) {
            Ok(()) => {
                self.wake_owner();
                Ok(LedgerTicket { receiver })
            }
            Err(TrySendError::Full(_)) => Err(LedgerSubmitError::Overloaded),
            Err(TrySendError::Disconnected(_)) => Err(LedgerSubmitError::Closed),
        }
    }

    fn try_enqueue_read<T>(
        &self,
        command: ReadCommand,
        receiver: Response<T>,
    ) -> Result<LedgerTicket<T>, LedgerSubmitError> {
        let Some(permit) = self
            .read_byte_budget
            .try_acquire(read_command_weight(&command))
        else {
            return Err(LedgerSubmitError::Overloaded);
        };
        match self.read_sender.try_send(WeightedCommand {
            command,
            _permit: permit,
        }) {
            Ok(()) => {
                self.wake_owner();
                Ok(LedgerTicket { receiver })
            }
            Err(TrySendError::Full(_)) => Err(LedgerSubmitError::Overloaded),
            Err(TrySendError::Disconnected(_)) => Err(LedgerSubmitError::Closed),
        }
    }

    async fn enqueue_high_async<T>(
        &self,
        command: HighPriorityCommand,
        receiver: Response<T>,
    ) -> Result<T, LedgerBlockingError> {
        self.enqueue_async(
            &self.high_sender,
            &self.high_byte_budget,
            high_command_weight(&command),
            command,
            receiver,
        )
        .await
    }

    async fn enqueue_async<T, C>(
        &self,
        sender: &super::SyncSender<WeightedCommand<C>>,
        budget: &Arc<super::ByteBudget>,
        weight: usize,
        command: C,
        receiver: Response<T>,
    ) -> Result<T, LedgerBlockingError> {
        let permit = budget.acquire_async(weight).await;
        let mut weighted = WeightedCommand {
            command,
            _permit: permit,
        };
        loop {
            let notified = budget.async_available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match sender.try_send(weighted) {
                Ok(()) => break,
                Err(TrySendError::Full(command)) => weighted = command,
                Err(TrySendError::Disconnected(_)) => return Err(LedgerBlockingError::Closed),
            }
            // The completing owner releases its command permit and wakes both
            // byte and item waiters. No accepted command is dropped on pressure.
            notified.await;
        }
        self.wake_owner();
        receiver
            .await
            .map_err(|_| LedgerBlockingError::Closed)?
            .map_err(LedgerBlockingError::from)
    }

    fn enqueue_high_blocking<T>(
        &self,
        command: HighPriorityCommand,
        receiver: Response<T>,
    ) -> Result<T, LedgerBlockingError> {
        let permit = self.high_byte_budget.acquire(high_command_weight(&command));
        self.high_sender
            .send(WeightedCommand {
                command,
                _permit: permit,
            })
            .map_err(|_| LedgerBlockingError::Closed)?;
        self.wake_owner();
        receiver
            .blocking_recv()
            .map_err(|_| LedgerBlockingError::Closed)?
            .map_err(LedgerBlockingError::from)
    }

    #[cfg(test)]
    fn enqueue_read_blocking<T>(
        &self,
        command: ReadCommand,
        receiver: Response<T>,
    ) -> Result<T, LedgerBlockingError> {
        let permit = self.read_byte_budget.acquire(read_command_weight(&command));
        self.read_sender
            .send(WeightedCommand {
                command,
                _permit: permit,
            })
            .map_err(|_| LedgerBlockingError::Closed)?;
        self.wake_owner();
        receiver
            .blocking_recv()
            .map_err(|_| LedgerBlockingError::Closed)?
            .map_err(LedgerBlockingError::from)
    }

    pub(super) fn wake_owner(&self) {
        // One queued notification covers both bounded lanes. A full wakeup
        // channel already guarantees a rescan; no periodic idle polling is needed.
        let _ = self.wakeup.try_send(());
    }
}
