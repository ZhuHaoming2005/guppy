//! Independent proposal, validation, and checkpoint workers.

use super::coordinator::BlockValidationResult;
use super::sync::fetch_validation_block;
use super::{
    ActionCompletion, ActionObjectRef, Arc, CompletionDisposition, ConsensusFailureContext,
    HostError, LocalWorkBody, LocalWorkTask, ProposalCompletion, ProposalResult, Result,
    RuntimeTask, SnapshotExportCompletion, SnapshotExportResult, SnapshotInstallCompletion,
    TransactionWakeup, ValidationCompletion, VecDeque, anyhow, request_fresh_transaction_wakeup,
    supervised,
};
use super::{SYNC_INITIAL_RETRY_DELAY, SYNC_MAX_RETRY_DELAY, SyncWorkerContext};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LocalWorkClass {
    Proposal,
    Validation,
    Snapshot,
}

pub(super) fn local_work_class(work: &LocalWorkBody) -> LocalWorkClass {
    match work {
        LocalWorkBody::BuildProposal { .. } => LocalWorkClass::Proposal,
        LocalWorkBody::ValidateBlock { .. } => LocalWorkClass::Validation,
        LocalWorkBody::ExportSnapshot { .. } | LocalWorkBody::InstallSnapshot { .. } => {
            LocalWorkClass::Snapshot
        }
    }
}

pub(super) fn spawn_local_work_workers(
    receiver: tokio::sync::mpsc::Receiver<LocalWorkTask>,
    context: &SyncWorkerContext,
    failure: &ConsensusFailureContext,
    capacity: usize,
    max_pending_actions: usize,
    durable_commit_gate: &Arc<tokio::sync::Mutex<()>>,
    transaction_wakeup: &TransactionWakeup,
) -> Vec<RuntimeTask> {
    let capacity = capacity.max(1);
    let class_capacity = capacity.div_ceil(3).max(1);
    let (proposal_sender, proposal_receiver) = tokio::sync::mpsc::channel(class_capacity);
    let (validation_sender, validation_receiver) = tokio::sync::mpsc::channel(class_capacity);
    let (checkpoint_sender, checkpoint_receiver) = tokio::sync::mpsc::channel(class_capacity);
    let proposal_receiver = Arc::new(tokio::sync::Mutex::new(proposal_receiver));
    let validation_receiver = Arc::new(tokio::sync::Mutex::new(validation_receiver));
    let checkpoint_receiver = Arc::new(tokio::sync::Mutex::new(checkpoint_receiver));
    // Each validation executes on the configured consensus pool; size the
    // concurrent validation lanes from that budget rather than host CPUs.
    let validation_workers = context.coordinator.consensus_verifier.workers().clamp(1, 4);
    let mut tasks = vec![
        supervised(
            "local-work-dispatch",
            failure.clone(),
            local_work_dispatch_loop(
                receiver,
                proposal_sender,
                validation_sender,
                checkpoint_sender,
                capacity,
            ),
        ),
        supervised(
            "local-work-proposal",
            failure.clone(),
            local_work_loop(
                proposal_receiver,
                context.clone(),
                Arc::clone(durable_commit_gate),
                transaction_wakeup.clone(),
                max_pending_actions,
            ),
        ),
        supervised(
            "local-work-validation",
            failure.clone(),
            local_work_loop(
                Arc::clone(&validation_receiver),
                context.clone(),
                Arc::clone(durable_commit_gate),
                transaction_wakeup.clone(),
                max_pending_actions,
            ),
        ),
        supervised(
            "local-work-checkpoint",
            failure.clone(),
            local_work_loop(
                checkpoint_receiver,
                context.clone(),
                Arc::clone(durable_commit_gate),
                transaction_wakeup.clone(),
                max_pending_actions,
            ),
        ),
    ];
    for _ in 1..validation_workers {
        tasks.push(supervised(
            "local-work-validation",
            failure.clone(),
            local_work_loop(
                Arc::clone(&validation_receiver),
                context.clone(),
                Arc::clone(durable_commit_gate),
                transaction_wakeup.clone(),
                max_pending_actions,
            ),
        ));
    }
    tasks
}

pub(super) async fn local_work_dispatch_loop(
    mut receiver: tokio::sync::mpsc::Receiver<LocalWorkTask>,
    proposal: tokio::sync::mpsc::Sender<LocalWorkTask>,
    validation: tokio::sync::mpsc::Sender<LocalWorkTask>,
    checkpoint: tokio::sync::mpsc::Sender<LocalWorkTask>,
    max_pending: usize,
) -> Result<()> {
    let mut proposal_pending = VecDeque::new();
    let mut validation_pending = VecDeque::new();
    let mut snapshot_pending = VecDeque::new();
    let mut source_closed = false;
    loop {
        let pending = proposal_pending.len() + validation_pending.len() + snapshot_pending.len();
        if source_closed && pending == 0 {
            return Ok(());
        }
        tokio::select! {
            permit = proposal.reserve(), if !proposal_pending.is_empty() => {
                permit
                    .map_err(|_| anyhow!("proposal local-work queue is closed"))?
                    .send(proposal_pending.pop_front().expect("proposal pending item exists"));
            }
            permit = validation.reserve(), if !validation_pending.is_empty() => {
                permit
                    .map_err(|_| anyhow!("validation local-work queue is closed"))?
                    .send(validation_pending.pop_front().expect("validation pending item exists"));
            }
            permit = checkpoint.reserve(), if !snapshot_pending.is_empty() => {
                permit
                    .map_err(|_| anyhow!("checkpoint local-work queue is closed"))?
                    .send(snapshot_pending.pop_front().expect("checkpoint pending item exists"));
            }
            task = receiver.recv(), if !source_closed && pending < max_pending => {
                match task {
                    Some(task) => match local_work_class(&task.work) {
                        LocalWorkClass::Proposal => proposal_pending.push_back(task),
                        LocalWorkClass::Validation => validation_pending.push_back(task),
                        LocalWorkClass::Snapshot => snapshot_pending.push_back(task),
                    },
                    None => source_closed = true,
                }
            }
        }
    }
}

struct PendingLocalWork {
    task: LocalWorkTask,
    attempt: u32,
    retry_delay: std::time::Duration,
    ready_at: tokio::time::Instant,
}

async fn next_local_work(
    receiver: &Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<LocalWorkTask>>>,
    waiting: &mut VecDeque<PendingLocalWork>,
    capacity: usize,
    source_closed: &mut bool,
    prefer_retry: &mut bool,
) -> Option<PendingLocalWork> {
    loop {
        if *source_closed && waiting.is_empty() {
            return None;
        }
        let now = tokio::time::Instant::now();
        if (*prefer_retry || *source_closed || waiting.len() >= capacity)
            && let Some(index) = waiting.iter().position(|pending| pending.ready_at <= now)
        {
            *prefer_retry = false;
            return waiting.remove(index);
        }
        let deadline = waiting.iter().map(|pending| pending.ready_at).min();
        tokio::select! {
            task = async { receiver.lock().await.recv().await },
                if !*source_closed && waiting.len() < capacity => {
                if let Some(task) = task {
                    *prefer_retry = true;
                    return Some(PendingLocalWork {
                        task,
                        attempt: 1,
                        retry_delay: SYNC_INITIAL_RETRY_DELAY,
                        ready_at: now,
                    });
                }
                *source_closed = true;
            }
            () = tokio::time::sleep_until(deadline.unwrap_or(now)), if deadline.is_some() => {
                *prefer_retry = true;
            }
        }
    }
}

pub(super) async fn local_work_loop(
    receiver: Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<LocalWorkTask>>>,
    context: SyncWorkerContext,
    durable_commit_gate: Arc<tokio::sync::Mutex<()>>,
    transaction_wakeup: TransactionWakeup,
    max_pending_actions: usize,
) -> Result<()> {
    let host = &context.host;
    let coordinator = &context.coordinator;
    // Live tickets across all workers are already bounded by the host. A
    // smaller per-lane retry cap could strand a ready ticket behind live but
    // unavailable work; allow every admitted ticket into this waiting set.
    let mut waiting = VecDeque::new();
    let mut source_closed = false;
    let mut prefer_retry = true;
    'tasks: loop {
        let Some(PendingLocalWork {
            task,
            attempt,
            retry_delay,
            ..
        }) = next_local_work(
            &receiver,
            &mut waiting,
            max_pending_actions.max(1),
            &mut source_closed,
            &mut prefer_retry,
        )
        .await
        else {
            return Ok(());
        };
        if attempt > 1 && !host.validation_is_live(task.context.ticket).await? {
            continue;
        }
        let checkpoint_request = match &task.work {
            LocalWorkBody::InstallSnapshot {
                snapshot_ref,
                last_contiguous_slot,
                subject,
                ..
            } => Some((snapshot_ref.clone(), *last_contiguous_slot, subject.clone())),
            _ => None,
        };
        let deferred_checkpoint_ref = match &task.work {
            LocalWorkBody::InstallSnapshot { snapshot_ref, .. } => Some(snapshot_ref),
            _ => None,
        };
        let supplied_checkpoint_bytes = deferred_checkpoint_ref.and_then(|snapshot_ref| {
            task.context
                .content_attachments
                .iter()
                .find_map(|attachment| {
                    (attachment.object_kind == snapshot_ref.object_kind
                        && attachment.object_id == snapshot_ref.object_id)
                        .then(|| Arc::clone(&attachment.canonical_bytes))
                })
        });
        // A supplied snapshot is inserted as the same shared Arc, so the
        // content cache takes over its byte accounting without copying it. If
        // no attachment was supplied, exclude only that declaration here and
        // let the dedicated bounded checkpoint-read stage load it outside the
        // coordinator actor.
        let content_attachments = Arc::clone(&task.context.content_attachments);
        let declared_object_refs = content_refs_for_acquisition(
            &task.context.declared_object_refs,
            deferred_checkpoint_ref,
            supplied_checkpoint_bytes.is_some(),
        );
        let leased_refs = coordinator
            .acquire_content(
                task.context.ticket.lifecycle_generation,
                content_attachments,
                declared_object_refs,
            )
            .await?;
        task.context.mark_attachments_transferred();
        let mut durable_commit_guard = None;
        let mut snapshot_install_result = None;
        if let Some((snapshot_ref, last_contiguous_slot, subject)) = checkpoint_request {
            loop {
                // The process-local gate serializes checkpoint and finalization
                // cursor changes. Materialization stays outside the host claim
                // so ordinary engine turns are frozen only for the final CAS,
                // durable install, and correlated completion.
                let guard = Arc::clone(&durable_commit_gate).lock_owned().await;
                let materialized = coordinator
                    .materialize_snapshot_install(
                        task.context.ticket.lifecycle_generation,
                        snapshot_ref.clone(),
                        last_contiguous_slot,
                        subject.clone(),
                        supplied_checkpoint_bytes.clone(),
                    )
                    .await?;
                let capacity_changed = host.capacity_changed();
                match host.claim_durable_action(task.context.ticket).await {
                    Ok(CompletionDisposition::Applied) => {
                        snapshot_install_result = Some(match materialized {
                            Some(materialized) => {
                                coordinator.commit_snapshot_install(materialized).await?
                            }
                            None => false,
                        });
                        durable_commit_guard = Some(guard);
                        break;
                    }
                    Ok(CompletionDisposition::StaleGeneration | CompletionDisposition::Retired) => {
                        drop(guard);
                        coordinator
                            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
                            .await?;
                        continue 'tasks;
                    }
                    Err(HostError::Backpressured {
                        lane: "durable-commit",
                        ..
                    }) => {
                        // Another lane owns, or an earlier durable action must
                        // own, the exact commit turn. Release the gate before
                        // retrying so that earlier worker can make progress,
                        // then recapture the checkpoint stamp from scratch.
                        drop(guard);
                        tokio::task::yield_now().await;
                        capacity_changed.await;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let mut proposal_followup = None;
        let mut retry_proposal = false;
        let mut held_execution = None;
        let mut snapshot_installed = false;
        let completion = match task.work {
            LocalWorkBody::BuildProposal {
                parent_block_id,
                target_height,
                max_tx_count,
                max_block_bytes,
            } => match coordinator
                .build_proposal(
                    Some(host.clone()),
                    task.context.ticket.lifecycle_generation,
                    parent_block_id,
                    target_height,
                    max_tx_count,
                    max_block_bytes,
                )
                .await?
            {
                ProposalResult::Ready {
                    execution,
                    block_value,
                    block_ref,
                    followup,
                } => {
                    held_execution = Some(execution);
                    proposal_followup = Some(followup);
                    ActionCompletion::Proposal {
                        ticket: task.context.ticket,
                        completion: ProposalCompletion::Ready {
                            block_value,
                            block_ref,
                        },
                    }
                }
                ProposalResult::Unavailable(followup) => {
                    proposal_followup = Some(followup);
                    ActionCompletion::Proposal {
                        ticket: task.context.ticket,
                        completion: ProposalCompletion::Unavailable,
                    }
                }
                ProposalResult::Retry => {
                    retry_proposal = true;
                    ActionCompletion::Proposal {
                        ticket: task.context.ticket,
                        completion: ProposalCompletion::Unavailable,
                    }
                }
                ProposalResult::Retired => ActionCompletion::Proposal {
                    ticket: task.context.ticket,
                    completion: ProposalCompletion::Unavailable,
                },
            },
            LocalWorkBody::ValidateBlock {
                block_id,
                parent_block_id,
                height,
                ..
            } => {
                let value = super::BlockValue {
                    block_id,
                    parent_block_id,
                    height,
                };
                let mut result = coordinator
                    .execute_block_validation(
                        host.clone(),
                        task.context.ticket,
                        value.clone(),
                        None,
                        attempt == 1,
                    )
                    .await?;
                if matches!(result, BlockValidationResult::MissingContent) {
                    result = if let Some(bytes) =
                        fetch_validation_block(&task, attempt, &context).await?
                    {
                        coordinator
                            .execute_block_validation(
                                host.clone(),
                                task.context.ticket,
                                value,
                                Some(bytes),
                                false,
                            )
                            .await?
                    } else {
                        BlockValidationResult::Unavailable
                    };
                }
                let completion = match result {
                    BlockValidationResult::Valid {
                        block_value,
                        execution,
                    } => {
                        held_execution = execution;
                        ValidationCompletion::Valid {
                            block_value: Some(block_value),
                        }
                    }
                    BlockValidationResult::Invalid => ValidationCompletion::Invalid,
                    BlockValidationResult::Retired => {
                        coordinator
                            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
                            .await?;
                        continue 'tasks;
                    }
                    BlockValidationResult::MissingContent | BlockValidationResult::Unavailable
                        if host.defers_unavailable_validation() =>
                    {
                        ValidationCompletion::Unavailable
                    }
                    BlockValidationResult::MissingContent | BlockValidationResult::Unavailable => {
                        coordinator
                            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
                            .await?;
                        if host.validation_is_live(task.context.ticket).await? {
                            waiting.push_back(PendingLocalWork {
                                task,
                                attempt: attempt
                                    .checked_add(1)
                                    .ok_or_else(|| anyhow!("validation retry counter exhausted"))?,
                                retry_delay: retry_delay
                                    .saturating_mul(2)
                                    .min(SYNC_MAX_RETRY_DELAY),
                                ready_at: tokio::time::Instant::now() + retry_delay,
                            });
                        }
                        continue 'tasks;
                    }
                };
                ActionCompletion::Validation {
                    ticket: task.context.ticket,
                    completion,
                }
            }
            LocalWorkBody::ExportSnapshot {
                range,
                expected_snapshot_id,
                ..
            } => {
                let completion = match coordinator
                    .export_snapshot(
                        task.context.ticket.lifecycle_generation,
                        range,
                        expected_snapshot_id,
                    )
                    .await?
                {
                    SnapshotExportResult::Ready(snapshot_ref) => {
                        SnapshotExportCompletion::Ready { snapshot_ref }
                    }
                    SnapshotExportResult::SourceUnavailable => {
                        SnapshotExportCompletion::SourceUnavailable
                    }
                    SnapshotExportResult::Overloaded => SnapshotExportCompletion::Overloaded,
                };
                ActionCompletion::SnapshotExport {
                    ticket: task.context.ticket,
                    completion,
                }
            }
            LocalWorkBody::InstallSnapshot { .. } => {
                let valid = snapshot_install_result
                    .expect("checkpoint installation was prepared before completion");
                snapshot_installed = valid;
                ActionCompletion::SnapshotInstall {
                    ticket: task.context.ticket,
                    completion: if valid {
                        SnapshotInstallCompletion::Valid
                    } else {
                        SnapshotInstallCompletion::Invalid
                    },
                }
            }
        };
        let completion_disposition = host.complete_with_backpressure(completion).await?;
        drop(held_execution);
        // Exact completion releases the host claim and fully correlates the
        // durable cursor change. Do not serialize cache release or the
        // level-triggered wake behind the process-local durable gate.
        drop(durable_commit_guard);
        coordinator
            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
            .await?;
        if completion_disposition == CompletionDisposition::Applied
            && (snapshot_installed || retry_proposal)
        {
            request_fresh_transaction_wakeup(coordinator, &transaction_wakeup).await?;
        }
        if completion_disposition == CompletionDisposition::Applied
            && let Some(followup) = proposal_followup
            && let Some(tx_id) = coordinator.proposal_followup(followup).await?
        {
            transaction_wakeup.request(tx_id);
        }
    }
}

fn content_refs_for_acquisition(
    declared_refs: &Arc<[ActionObjectRef]>,
    checkpoint_ref: Option<&ActionObjectRef>,
    supplied_checkpoint: bool,
) -> Arc<[ActionObjectRef]> {
    match (checkpoint_ref, supplied_checkpoint) {
        (Some(snapshot_ref), false) => declared_refs
            .iter()
            .filter(|object_ref| snapshot_ref != *object_ref)
            .cloned()
            .collect::<Vec<_>>()
            .into(),
        _ => Arc::clone(declared_refs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{ActionObjectKind, Hash32};

    #[test]
    fn content_refs_are_shared_unless_a_missing_checkpoint_must_be_deferred() {
        let block_ref = ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32([1; 32]),
        };
        let snapshot_ref = ActionObjectRef {
            object_kind: ActionObjectKind::ExecutionSnapshot,
            object_id: Hash32([2; 32]),
        };
        let declared_refs: Arc<[ActionObjectRef]> =
            vec![block_ref.clone(), snapshot_ref.clone()].into();

        for (checkpoint, supplied) in [(None, false), (Some(&snapshot_ref), true)] {
            let refs = content_refs_for_acquisition(&declared_refs, checkpoint, supplied);
            assert!(Arc::ptr_eq(&refs, &declared_refs));
        }
        let refs = content_refs_for_acquisition(&declared_refs, Some(&snapshot_ref), false);
        assert_eq!(refs.as_ref(), [block_ref]);
        assert_eq!(
            declared_refs.len(),
            2,
            "the shared declarations stay unchanged"
        );
    }
}
