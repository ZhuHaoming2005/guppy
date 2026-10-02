use super::{
    AtomicBool, BytePermit, Duration, HighPriorityCommand, LedgerReadResponse, Ordering,
    ReadCommand, Receiver, Reply, Store, StoreResult, TryRecvError, WeightedCommand, thread,
};

enum OwnerControl {
    Continue,
    Shutdown,
}

pub(super) fn run_store_owner(
    mut store: Store,
    high_receiver: &Receiver<WeightedCommand<HighPriorityCommand>>,
    read_receiver: &Receiver<WeightedCommand<ReadCommand>>,
    wakeup_receiver: &Receiver<()>,
    stop_storage_retries: &AtomicBool,
) -> Store {
    const MAX_HIGH_PRIORITY_STREAK: usize = 32;

    let mut high_connected = true;
    let mut read_connected = true;
    let mut high_priority_streak = 0_usize;
    loop {
        if high_connected && (high_priority_streak < MAX_HIGH_PRIORITY_STREAK || !read_connected) {
            match high_receiver.try_recv() {
                Ok(command) => {
                    if matches!(
                        execute_high(command, &mut store, stop_storage_retries),
                        OwnerControl::Shutdown
                    ) {
                        drain_abandoned(high_receiver, read_receiver);
                        break;
                    }
                    high_priority_streak = high_priority_streak.saturating_add(1);
                    continue;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => high_connected = false,
            }
        }

        if read_connected {
            match read_receiver.try_recv() {
                Ok(command) => {
                    execute_read(command, &store);
                    high_priority_streak = 0;
                    continue;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => read_connected = false,
            }
        }

        if !high_connected && !read_connected {
            break;
        }
        if high_connected && high_priority_streak >= MAX_HIGH_PRIORITY_STREAK {
            // No read was ready during its bounded fairness turn. Continue
            // draining the priority lane without imposing an idle wait.
            high_priority_streak = 0;
            continue;
        }
        // Either lane can wake an idle owner. The owner retains no sender, so
        // dropping all handles also wakes it to drain/disconnect both lanes.
        let _ = wakeup_receiver.recv();
    }
    store
}

fn execute_high(
    weighted: WeightedCommand<HighPriorityCommand>,
    store: &mut Store,
    stop_storage_retries: &AtomicBool,
) -> OwnerControl {
    let WeightedCommand {
        command,
        _permit: permit,
    } = weighted;
    let control = match command {
        HighPriorityCommand::CommitFinalized { batch, reply } => {
            let result = retry_store(store, stop_storage_retries, |store| {
                store.commit_finalized_batch(&batch)
            });
            let _send_result = reply.send(result);
            OwnerControl::Continue
        }
        HighPriorityCommand::InstallCheckpoint { install, reply } => {
            let result = retry_store(store, stop_storage_retries, |store| {
                store.install_checkpoint_state(&install)
            });
            let _send_result = reply.send(result);
            OwnerControl::Continue
        }
        HighPriorityCommand::StoreCheckpointSnapshot {
            snapshot,
            max_retained_snapshots,
            reply,
        } => {
            let result = retry_store(store, stop_storage_retries, |store| {
                store.store_checkpoint_snapshot(&snapshot, max_retained_snapshots)
            })
            .map(|()| *snapshot);
            let _send_result = reply.send(result);
            OwnerControl::Continue
        }
        HighPriorityCommand::LoadSnapshotIds { reply } => {
            let _ = reply.send(store.load_checkpoint_snapshot_ids());
            OwnerControl::Continue
        }
        HighPriorityCommand::LoadProtocolState { reply } => {
            let result = retry_store(store, stop_storage_retries, |store| {
                store.load_protocol_state()
            });
            let _send_result = reply.send(result);
            OwnerControl::Continue
        }
        HighPriorityCommand::ApplyProtocolState {
            lifecycle_generation,
            mutations,
            blocks,
            reply,
        } => {
            let result = retry_store(store, stop_storage_retries, |store| {
                store.apply_protocol_state(lifecycle_generation, &mutations, &blocks)
            });
            let _send_result = reply.send(result);
            OwnerControl::Continue
        }
        HighPriorityCommand::Shutdown { reply } => {
            let _send_result = reply.send(());
            OwnerControl::Shutdown
        }
    };
    drop(permit);
    control
}

fn retry_store<T>(
    store: &mut Store,
    stop_storage_retries: &AtomicBool,
    mut operation: impl FnMut(&mut Store) -> StoreResult<T>,
) -> StoreResult<T> {
    loop {
        let result = operation(store);
        if result.as_ref().is_err_and(|error| store.can_retry(error))
            && !stop_storage_retries.load(Ordering::Acquire)
        {
            // Keep this command, byte permit and caller authorization in place.
            // LOCKED may return without SQLite's busy timeout, so do not spin.
            thread::sleep(Duration::from_millis(10));
        } else {
            return result;
        }
    }
}

pub(super) fn run_read_owner(store: &Store, receiver: &Receiver<WeightedCommand<ReadCommand>>) {
    while let Ok(command) = receiver.recv() {
        if matches!(command.command, ReadCommand::Shutdown) {
            break;
        }
        execute_read(command, store);
    }
    while receiver.try_recv().is_ok() {}
}

fn execute_read(weighted: WeightedCommand<ReadCommand>, store: &Store) {
    let WeightedCommand {
        command,
        _permit: permit,
    } = weighted;
    match command {
        ReadCommand::Shutdown => {}
        ReadCommand::PublicProtocolObject {
            object_id,
            max_response_bytes,
            reply,
        } => {
            send_budgeted_read_response(
                reply,
                store.read_snapshot(|store| {
                    store.load_public_protocol_object(object_id, max_response_bytes)
                }),
                permit,
            );
            return;
        }
        ReadCommand::Account { address, reply } => {
            let _send_result = reply.send(store.read_snapshot(|store| store.load_account(address)));
        }
        ReadCommand::BlockAncestry {
            head_block_id,
            stop_block_id_exclusive,
            max_blocks,
            max_response_bytes,
            reply,
        } => {
            send_budgeted_read_response(
                reply,
                store.read_snapshot(|store| {
                    store.load_block_ancestry(
                        head_block_id,
                        stop_block_id_exclusive,
                        max_blocks,
                        max_response_bytes,
                    )
                }),
                permit,
            );
            return;
        }
        ReadCommand::FinalizedTransaction { tx_id, reply } => {
            let _send_result =
                reply.send(store.read_snapshot(|store| store.load_finalized_transaction(tx_id)));
        }
        ReadCommand::ExistingTransactions { tx_ids, reply } => {
            let _send_result = reply
                .send(store.read_snapshot(|store| store.load_existing_transaction_ids(&tx_ids)));
        }
        ReadCommand::RecentChainPage {
            upper_height,
            before_height,
            max_blocks,
            max_response_bytes,
            reply,
        } => {
            send_budgeted_read_response(
                reply,
                store.read_snapshot(|store| {
                    store.load_recent_chain_page(
                        upper_height,
                        before_height,
                        max_blocks,
                        max_response_bytes,
                    )
                }),
                permit,
            );
            return;
        }
        ReadCommand::CheckpointSnapshot {
            snapshot_id,
            max_response_bytes: _,
            reply,
        } => {
            send_budgeted_read_response(
                reply,
                store.read_snapshot(|store| store.load_checkpoint_snapshot(snapshot_id)),
                permit,
            );
            return;
        }
        ReadCommand::CheckpointSnapshotByAnchor {
            anchor_block_id,
            height,
            state_root,
            max_response_bytes: _,
            reply,
        } => {
            send_budgeted_read_response(
                reply,
                store.read_snapshot(|store| {
                    store.load_checkpoint_snapshot_by_anchor(anchor_block_id, height, state_root)
                }),
                permit,
            );
            return;
        }
    }
    drop(permit);
}

fn send_budgeted_read_response<T>(
    reply: Reply<LedgerReadResponse<T>>,
    result: StoreResult<T>,
    permit: BytePermit,
) {
    let response = result.map(|value| LedgerReadResponse {
        value,
        _permit: permit,
    });
    let _send_result = reply.send(response);
}

fn drain_abandoned(
    high_receiver: &Receiver<WeightedCommand<HighPriorityCommand>>,
    read_receiver: &Receiver<WeightedCommand<ReadCommand>>,
) {
    while high_receiver.try_recv().is_ok() {}
    while read_receiver.try_recv().is_ok() {}
}
