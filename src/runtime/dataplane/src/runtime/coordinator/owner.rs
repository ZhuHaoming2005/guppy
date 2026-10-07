use super::{
    AtomicU8, ContentAcquisition, CoordinatorCommand, CoordinatorState, LedgerWorker, Lifecycle,
    Ordering, Reply, Result,
};

pub(crate) async fn run_coordinator(
    receiver: &mut tokio::sync::mpsc::Receiver<CoordinatorCommand>,
    admissions: &mut tokio::sync::mpsc::Receiver<CoordinatorCommand>,
    mut state: CoordinatorState,
    lifecycle: &AtomicU8,
    ledger_owner: LedgerWorker,
) {
    let mut priority_budget = 8;
    while let Some(command) = next_command(receiver, admissions, &mut priority_budget).await {
        match command {
            CoordinatorCommand::InstallAdmission {
                prepared,
                finalized,
                checked_cursor,
                reply,
                byte_permit,
            } => {
                let result = state.install_admission(
                    prepared,
                    finalized,
                    checked_cursor,
                    byte_permit,
                    lifecycle,
                );
                let _ = reply.send(result);
            }
            CoordinatorCommand::GossipRescan {
                peer,
                first_transaction_id,
                max_items,
                max_bytes,
                reply,
            } => respond(
                reply,
                Ok(state.gossip_rescan(
                    peer,
                    first_transaction_id,
                    max_items,
                    max_bytes,
                    lifecycle,
                )),
            ),
            CoordinatorCommand::CaptureProposal {
                lifecycle_generation,
                parent_block_id,
                target_height,
                max_tx_count,
                max_block_bytes,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| {
                        state.capture_proposal(
                            lifecycle_generation,
                            parent_block_id,
                            target_height,
                            max_tx_count,
                            max_block_bytes,
                        )
                    });
                respond(reply, result);
            }
            CoordinatorCommand::InstallProposal {
                plan,
                executed,
                reply,
            } => respond(
                reply,
                state.install_proposal_and_capture_write(&plan, executed),
            ),
            CoordinatorCommand::ReclaimSpeculative {
                lifecycle_generation,
                roots,
                required,
                reply,
            } => respond(
                reply,
                state.reclaim_speculative(lifecycle_generation, roots, required),
            ),
            CoordinatorCommand::CaptureParentReplay {
                lifecycle_generation,
                block_id,
                reply,
            } => {
                respond(
                    reply,
                    state.capture_parent_replay(lifecycle_generation, block_id),
                );
            }
            CoordinatorCommand::InstallParentReplay {
                lifecycle_generation,
                cursor,
                executed,
                reply,
            } => {
                respond(
                    reply,
                    state.install_parent_replay(lifecycle_generation, cursor, executed),
                );
            }
            CoordinatorCommand::ProposalFollowup { followup, reply } => {
                let trigger = (Lifecycle::from_u8(lifecycle.load(Ordering::Acquire))
                    == Lifecycle::Awake)
                    .then(|| state.proposal_followup(followup))
                    .flatten();
                respond(reply, Ok(trigger));
            }
            CoordinatorCommand::CaptureBlockValidation {
                lifecycle_generation,
                value,
                reply,
            } => respond(
                reply,
                Ok(state.capture_block_validation(lifecycle_generation, &value)),
            ),
            CoordinatorCommand::CaptureSync {
                lifecycle_generation,
                selector,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.capture_sync_plan(selector));
                respond(reply, result);
            }
            CoordinatorCommand::ImportPeerObject {
                lifecycle_generation,
                selector,
                objects,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.import_peer_object(&selector, objects));
                respond(reply, result);
            }
            CoordinatorCommand::CapturePeerBlocks {
                lifecycle_generation,
                prepared,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.capture_peer_blocks(lifecycle_generation, prepared));
                respond(reply, result);
            }
            CoordinatorCommand::CachePeerBlockContent {
                lifecycle_generation,
                prepared,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.cache_peer_block_content(prepared));
                respond(reply, result);
            }
            CoordinatorCommand::InstallPeerBlocks {
                plan,
                staged_parent_first,
                reply,
            } => respond(
                reply,
                state.install_peer_blocks_and_capture_write(&plan, staged_parent_first),
            ),
            CoordinatorCommand::IngestContent {
                lifecycle_generation,
                attachments,
                declared_refs,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.acquire_content(&attachments, &declared_refs));
                if let Err(Ok(ContentAcquisition::Acquired(leased_refs))) = reply.send(result) {
                    // The async caller may be cancelled after the coordinator
                    // accepts its request. Roll the pins back when no receiver
                    // can take ownership of the lease.
                    state.release_acquired_content(&leased_refs);
                }
            }
            CoordinatorCommand::ReleaseContent {
                lifecycle_generation,
                leased_refs,
            } => state.release_content(lifecycle_generation, &leased_refs),
            CoordinatorCommand::CachedBlockContent {
                lifecycle_generation,
                block_id,
                reply,
            } => respond(
                reply,
                state.cached_block_content(lifecycle_generation, block_id),
            ),
            CoordinatorCommand::CacheBlockContent {
                lifecycle_generation,
                prepared,
                reply,
            } => respond(
                reply,
                state.cache_block_content(lifecycle_generation, &prepared),
            ),
            CoordinatorCommand::CaptureSnapshotExport {
                lifecycle_generation,
                range,
                expected_snapshot_id,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| {
                        state.capture_snapshot_export_plan(
                            lifecycle_generation,
                            range,
                            expected_snapshot_id,
                        )
                    });
                respond(reply, result);
            }
            CoordinatorCommand::PublishSnapshotExport {
                lifecycle_generation,
                object,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.publish_snapshot_export(object));
                respond(reply, result);
            }
            CoordinatorCommand::CaptureSnapshotInstall {
                lifecycle_generation,
                snapshot_ref,
                last_contiguous_slot,
                subject,
                reply,
            } => {
                let result = state.ensure_generation(lifecycle_generation).map(|()| {
                    state.capture_snapshot_install_plan(
                        lifecycle_generation,
                        &snapshot_ref,
                        last_contiguous_slot,
                        &subject,
                    )
                });
                respond(reply, result);
            }
            CoordinatorCommand::AuthorizeSnapshotInstall {
                stamp,
                snapshot_id,
                target,
                last_contiguous_slot,
                canonical_bytes,
                reply,
            } => {
                let result = state.authorize_snapshot_install(
                    stamp,
                    snapshot_id,
                    target,
                    last_contiguous_slot,
                    canonical_bytes,
                );
                respond(reply, result);
            }
            CoordinatorCommand::CompleteSnapshotInstall {
                authorization,
                cursor,
                state: checkpoint_state,
                reply,
            } => {
                let result =
                    state.complete_snapshot_install(authorization, cursor, checkpoint_state);
                respond(reply, result);
            }
            CoordinatorCommand::CancelSnapshotInstall {
                authorization,
                reply,
            } => {
                state.cancel_snapshot_install(authorization);
                respond(reply, Ok(()));
            }
            CoordinatorCommand::CaptureFinalization {
                lifecycle_generation,
                prepared,
                reply,
            } => {
                let result = state
                    .ensure_generation(lifecycle_generation)
                    .and_then(|()| state.capture_finalization(lifecycle_generation, *prepared));
                respond(reply, result);
            }
            CoordinatorCommand::CompleteFinalization {
                update,
                cursor,
                reply,
            } => {
                let result = state.complete_finalization(*update, cursor);
                respond(reply, result);
            }
            CoordinatorCommand::CancelFinalization {
                authorization,
                reply,
            } => {
                state.cancel_finalization(authorization);
                respond(reply, Ok(()));
            }
            CoordinatorCommand::Snapshot { reply } => respond(
                reply,
                Ok(state.runtime_snapshot(Lifecycle::from_u8(lifecycle.load(Ordering::Acquire)))),
            ),
            CoordinatorCommand::PendingTransaction { tx_id, reply } => {
                respond(reply, Ok(state.pending_transaction(tx_id)));
            }
            CoordinatorCommand::CaptureProtocolWrite {
                lifecycle_generation,
                mutations,
                references,
                reply,
            } => respond(
                reply,
                state.capture_protocol_write(lifecycle_generation, mutations, references),
            ),
            CoordinatorCommand::CompleteProtocolWrite {
                plan,
                stored,
                reply,
            } => {
                respond(reply, state.complete_protocol_write(plan, stored));
            }
            CoordinatorCommand::AdvanceGeneration { reply } => {
                respond(reply, state.advance_generation());
            }
            CoordinatorCommand::NextPending { reply } => {
                respond(reply, Ok(state.next_pending()));
            }
        }
    }
    drop(state);
    let _ = ledger_owner.shutdown();
}

async fn next_command<T>(
    priority: &mut tokio::sync::mpsc::Receiver<T>,
    admissions: &mut tokio::sync::mpsc::Receiver<T>,
    budget: &mut usize,
) -> Option<T> {
    loop {
        if priority.is_closed() && priority.is_empty() {
            return admissions.recv().await;
        }
        if admissions.is_closed() && admissions.is_empty() {
            return priority.recv().await;
        }
        let (admission, command) = if *budget == 0 {
            tokio::select! { biased;
                value = admissions.recv() => (true, value),
                value = priority.recv() => (false, value),
            }
        } else {
            tokio::select! { biased;
                value = priority.recv() => (false, value),
                value = admissions.recv() => (true, value),
            }
        };
        if let Some(command) = command {
            *budget = if admission {
                8
            } else {
                budget.saturating_sub(1)
            };
            return Some(command);
        }
    }
}

pub(crate) fn respond<T>(reply: Reply<T>, result: Result<T, String>) {
    let _ = reply.send(result);
}

#[cfg(test)]
mod scheduling_tests {
    #[tokio::test]
    async fn priority_bypasses_admission_backlog_without_starving_it_and_drains_closed_lanes() {
        let (priority, mut commands) = tokio::sync::mpsc::channel(12);
        let (admission, mut admissions) = tokio::sync::mpsc::channel(2);
        for value in 0..12 {
            priority.send(value).await.unwrap();
        }
        admission.send(99).await.unwrap();
        let mut budget = 8;
        for value in 0..8 {
            assert_eq!(
                super::next_command(&mut commands, &mut admissions, &mut budget).await,
                Some(value)
            );
        }
        assert_eq!(
            super::next_command(&mut commands, &mut admissions, &mut budget).await,
            Some(99)
        );
        drop(priority);
        drop(admission);
        for value in 8..12 {
            assert_eq!(
                super::next_command(&mut commands, &mut admissions, &mut budget).await,
                Some(value)
            );
        }
        assert_eq!(
            super::next_command(&mut commands, &mut admissions, &mut budget).await,
            None
        );
    }
}
