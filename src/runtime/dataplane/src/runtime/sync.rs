//! Bounded SYNC attempts and transfer completion.

use super::{
    ActionCompletion, ActionId, ActionObjectRef, Arc, BTreeMap, BTreeSet, CompletionDisposition,
    CoordinatorHandle, DataSource, Duration, GenesisContext, Hash32, HostHandle, LocalWorkBody,
    LocalWorkTask, NodeId, P2pHandle, Result, SYNC_INITIAL_RETRY_DELAY, SYNC_MAX_RETRY_DELAY,
    SyncRequestCore, SyncScope, SyncTask, VecDeque, anyhow, ensure,
};
use anyhow::Context;

#[derive(Clone)]
pub(super) struct SyncWorkerContext {
    pub(super) host: HostHandle,
    pub(super) coordinator: CoordinatorHandle,
    pub(super) p2p: P2pHandle,
    pub(super) genesis: Arc<GenesisContext>,
    pub(super) boot_id: types::BootId,
    pub(super) local_node_id: NodeId,
}

fn peer_sync_request(
    task: &SyncTask,
    context: &SyncWorkerContext,
    genesis_hash: Hash32,
    attempt: u32,
) -> Result<SyncRequestCore> {
    let request_id = crypto::sync_request_id(
        task.context.ticket.action_id,
        task.recipient,
        &task.selector,
    )?;
    let session_id = crypto::sync_session_id(
        context.local_node_id,
        context.boot_id,
        task.context.ticket.lifecycle_generation,
        request_id,
        attempt,
    )?;
    Ok(SyncRequestCore {
        scope: SyncScope {
            chain_id: context.genesis.genesis.chain_id,
            genesis_hash,
            protocol_id: context.genesis.manifest.protocol_id,
            epoch: context.genesis.manifest.epoch.0,
            membership_hash: context.genesis.genesis.membership_hash,
            requester: context.local_node_id,
            responder: task.recipient,
            sync_request_id: Hash32(request_id.0),
            sync_session_id: Hash32(session_id.0),
        },
        selector: task.selector.clone(),
        class: task.class,
        subject: task.subject.clone(),
        authorization_digest: task.authorization_digest,
    })
}

async fn wait_for_validation_retirement(
    host: &HostHandle,
    ticket: runtime_host::ActionTicket,
) -> Result<()> {
    while host.validation_is_live(ticket).await? {
        tokio::time::sleep(SYNC_INITIAL_RETRY_DELAY).await;
    }
    Ok(())
}

/// One bounded public-data attempt for a still-live validation whose raw page
/// was evicted. This never completes a SYNC action or creates recovery evidence.
pub(super) async fn fetch_validation_block(
    task: &LocalWorkTask,
    attempt: u32,
    context: &SyncWorkerContext,
) -> Result<Option<Arc<[u8]>>> {
    let LocalWorkBody::ValidateBlock { block_id, .. } = &task.work else {
        return Err(anyhow!("block refetch requires a ValidateBlock task"));
    };
    if !context.host.validation_is_live(task.context.ticket).await? {
        return Ok(None);
    }
    // Different protocol candidates can name the same application block.
    let generation = task.context.ticket.lifecycle_generation;
    let lock = context
        .coordinator
        .validation_fetch_lock(generation, *block_id);
    let _fetch = tokio::select! {
        retired = wait_for_validation_retirement(&context.host, task.context.ticket) => {
            retired?;
            return Ok(None);
        }
        guard = lock.lock() => guard,
    };
    if let Some(bytes) = context
        .coordinator
        .cached_block_content(generation, *block_id)
        .await?
    {
        return Ok(Some(bytes));
    }
    let peers = context
        .genesis
        .committee
        .members
        .iter()
        .filter(|member| member.node_id != context.local_node_id)
        .map(|member| member.node_id)
        .collect::<Vec<_>>();
    if peers.is_empty() {
        return Ok(None);
    }
    // A deferred validation gets a new ticket on retry. Visit every peer once
    // before retiring it so that resetting the ticket cannot pin refetches to
    // the same unavailable peer. Requests remain sequential and bounded.
    let count = if context.host.defers_unavailable_validation() {
        peers.len()
    } else {
        1
    };
    for offset in 0..count {
        if let Some(bytes) = fetch_validation_from_peer(
            task,
            attempt,
            context,
            peers[(attempt as usize - 1 + offset) % peers.len()],
        )
        .await?
        {
            context.coordinator.start_sidecar(
                generation,
                runtime_transport::ProtocolContentSidecar {
                    object_ref: types::ActionObjectRef {
                        object_kind: types::ActionObjectKind::RegularBlock,
                        object_id: Hash32(block_id.0),
                    },
                    canonical_bytes: Arc::clone(&bytes),
                },
                None,
            );
            context
                .coordinator
                .wait_for_sidecar(generation, *block_id)
                .await;
            return Ok(Some(bytes));
        }
        if !context.host.validation_is_live(task.context.ticket).await? {
            break;
        }
    }
    Ok(None)
}

async fn fetch_validation_from_peer(
    task: &LocalWorkTask,
    attempt: u32,
    context: &SyncWorkerContext,
    recipient: NodeId,
) -> Result<Option<Arc<[u8]>>> {
    let LocalWorkBody::ValidateBlock {
        block_id,
        class,
        subject,
        authorization_digest,
        ..
    } = &task.work
    else {
        return Err(anyhow!("block refetch requires a ValidateBlock task"));
    };
    let sync_task = SyncTask {
        context: task.context.clone(),
        work_request_id: task.work_request_id,
        recipient,
        selector: types::SyncObjectSelector::Block {
            block_id: *block_id,
        },
        class: *class,
        subject: subject.clone(),
        authorization_digest: *authorization_digest,
        recovery_session_id: None,
    };
    let genesis_hash = crypto::genesis_hash(&context.genesis.genesis)?;
    let request = peer_sync_request(&sync_task, context, genesis_hash, attempt)?;
    let response = tokio::select! {
        response = context.p2p.request_sync(recipient, request) => response,
        retired = wait_for_validation_retirement(&context.host, task.context.ticket) => {
            retired?;
            return Ok(None);
        }
    };
    let Ok(response) = response else {
        return Ok(None);
    };
    let response_scope = response.scope.clone();
    match context
        .coordinator
        .import_block_content(
            task.context.ticket.lifecycle_generation,
            sync_task.selector,
            response.objects,
        )
        .await
    {
        Ok(mut objects) => {
            let object = objects
                .pop()
                .expect("a validated BLOCK response has one object");
            let _ = context.p2p.try_complete_sync(
                recipient,
                response_scope,
                response.manifest_id,
                vec![object.object_ref.object_id],
            );
            Ok(Some(object.canonical_bytes.into()))
        }
        Err(error) => {
            let _ = context.p2p.try_cancel_sync(recipient, response_scope, 2);
            tracing::debug!(target: "dataplane::runtime", peer = recipient.0, attempt, %error,
                "validation block response rejected; yielding the worker before retry");
            Ok(None)
        }
    }
}

pub(super) fn sync_completed_cache_capacity(max_in_flight: usize) -> Result<usize> {
    max_in_flight
        .checked_mul(5)
        .context("SYNC completed-key cache capacity overflowed")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SyncDispatchSource {
    Fresh,
    Retry,
}

pub(super) fn sync_dispatch_order(prefer_fresh: bool) -> [SyncDispatchSource; 2] {
    if prefer_fresh {
        [SyncDispatchSource::Fresh, SyncDispatchSource::Retry]
    } else {
        [SyncDispatchSource::Retry, SyncDispatchSource::Fresh]
    }
}

pub(super) async fn sync_loop(
    mut receiver: tokio::sync::mpsc::Receiver<SyncTask>,
    context: SyncWorkerContext,
    max_in_flight: usize,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    ensure!(max_in_flight > 0, "zero SYNC worker bound");
    let max_attempts = max_in_flight
        .checked_mul(2)
        .context("SYNC fresh/retry attempt capacity overflowed")?;
    let genesis_hash = crypto::validate_genesis_context(&context.genesis)?;
    let completed_cache_capacity = sync_completed_cache_capacity(max_in_flight)?;
    let mut in_flight = tokio::task::JoinSet::new();
    let mut retry_waiting = VecDeque::<PendingSyncAttempt>::new();
    let mut groups = BTreeMap::<Hash32, BTreeMap<ActionId, ActiveSyncAttempt>>::new();
    // The host lane is twice this worker bound. A late sibling can still reside
    // there (2m), in the independent fresh-input spool (m), in retry state (m),
    // or in flight (m), so 5m covers the complete bounded topology.
    let mut satisfied = SatisfiedSyncGroups::new(completed_cache_capacity);
    let mut prefer_fresh = true;
    let mut live_sync = context.host.sync_actions();
    let mut graceful_shutdown = false;
    let result = async {
        loop {
            {
                let live = live_sync.borrow_and_update();
                retry_waiting.retain(|attempt| live.contains(&attempt.task.context.ticket));
                if live.is_empty() {
                    satisfied.clear();
                }
            }
            while in_flight.len() < max_in_flight {
                let mut scheduled = false;
                for source in sync_dispatch_order(prefer_fresh) {
                    match source {
                        SyncDispatchSource::Fresh
                            if in_flight.len() + retry_waiting.len() < max_attempts =>
                        {
                            match receiver.try_recv() {
                                Ok(task) => {
                                    if let Some(attempt) =
                                        prepare_sync_attempt(task, &context, &satisfied).await?
                                    {
                                        spawn_sync_attempt(
                                            attempt,
                                            &context,
                                            genesis_hash,
                                            &mut in_flight,
                                            &mut groups,
                                        )?;
                                        prefer_fresh = false;
                                        scheduled = true;
                                    }
                                }
                                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                                    if !in_flight.is_empty() {
                                        let _ = context.host.shutdown().await;
                                        graceful_shutdown = true;
                                    }
                                    return Ok(());
                                }
                            }
                        }
                        SyncDispatchSource::Retry => {
                            if let Some(index) = retry_waiting
                                .iter()
                                .position(|attempt| attempt.ready_at <= tokio::time::Instant::now())
                            {
                                let attempt = retry_waiting
                                    .remove(index)
                                    .expect("ready SYNC retry index exists");
                                let attempt = acquire_sync_attempt_lease(attempt, &context).await?;
                                spawn_sync_attempt(
                                    attempt,
                                    &context,
                                    genesis_hash,
                                    &mut in_flight,
                                    &mut groups,
                                )?;
                                prefer_fresh = true;
                                scheduled = true;
                            }
                        }
                        SyncDispatchSource::Fresh => {}
                    }
                    if scheduled {
                        break;
                    }
                }
                if !scheduled {
                    break;
                }
            }

            let retry_deadline = retry_waiting.iter().map(|attempt| attempt.ready_at).min();
            let retry_sleep_deadline = retry_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
            tokio::select! {
                biased;
            _ = &mut shutdown => {
                graceful_shutdown = true;
                return Ok(());
            }
            changed = live_sync.changed() => {
                if changed.is_err() {
                    graceful_shutdown = true;
                    return Ok(());
                }
            }
                finished = in_flight.join_next(), if !in_flight.is_empty() => {
                    let finished = finished.context("SYNC worker set became empty")?;
                    apply_sync_worker_result(
                        finished,
                        &context.host,
                        &mut groups,
                        &mut retry_waiting,
                        &mut satisfied,
                    ).await?;
                }
                task = receiver.recv(), if in_flight.len() < max_in_flight
                && in_flight.len() + retry_waiting.len() < max_attempts => {
                let Some(task) = task else {
                    if !in_flight.is_empty() {
                        let _ = context.host.shutdown().await;
                        graceful_shutdown = true;
                    }
                    return Ok(());
                };
                    if let Some(attempt) = prepare_sync_attempt(task, &context, &satisfied).await? {
                        spawn_sync_attempt(
                            attempt,
                            &context,
                            genesis_hash,
                            &mut in_flight,
                            &mut groups,
                        )?;
                        prefer_fresh = false;
                    }
                }
                () = tokio::time::sleep_until(retry_sleep_deadline),
                    if retry_deadline.is_some() && in_flight.len() < max_in_flight => {}
            }
        }
    }
    .await;
    if graceful_shutdown {
        // Host shutdown retires every live SYNC action before this signal. Let
        // each attempt observe retirement and explicitly release its content
        // lease and pending P2P session before the generation barrier returns.
        while in_flight.join_next().await.is_some() {}
    } else {
        in_flight.shutdown().await;
    }
    result
}

pub(super) fn spawn_sync_attempt(
    attempt: PendingSyncAttempt,
    context: &SyncWorkerContext,
    genesis_hash: Hash32,
    in_flight: &mut tokio::task::JoinSet<SyncWorkerResult>,
    groups: &mut BTreeMap<Hash32, BTreeMap<ActionId, ActiveSyncAttempt>>,
) -> Result<()> {
    let key = attempt.key;
    let ticket = attempt.task.context.ticket;
    let worker_context = context.clone();
    let handle = in_flight.spawn(async move {
        SyncWorkerResult {
            key,
            ticket,
            outcome: handle_sync_attempt(attempt, worker_context, genesis_hash).await,
        }
    });
    ensure!(
        groups
            .entry(key)
            .or_default()
            .insert(ticket.action_id, ActiveSyncAttempt { ticket, handle })
            .is_none(),
        "duplicate SYNC action entered the worker pool"
    );
    Ok(())
}

pub(super) struct PendingSyncAttempt {
    pub(super) key: Hash32,
    pub(super) task: SyncTask,
    pub(super) lease: Option<SyncContentLease>,
    pub(super) attempt: u32,
    pub(super) retry_delay: Duration,
    pub(super) ready_at: tokio::time::Instant,
}

pub(super) enum SyncAttemptOutcome {
    Completed(CompletionDisposition),
    Retry(Box<PendingSyncAttempt>),
}

pub(super) struct SyncWorkerResult {
    pub(super) key: Hash32,
    pub(super) ticket: runtime_host::ActionTicket,
    pub(super) outcome: Result<SyncAttemptOutcome>,
}

pub(super) struct ActiveSyncAttempt {
    pub(super) ticket: runtime_host::ActionTicket,
    pub(super) handle: tokio::task::AbortHandle,
}

pub(super) struct SatisfiedSyncGroups {
    pub(super) capacity: usize,
    pub(super) order: VecDeque<Hash32>,
    pub(super) keys: BTreeSet<Hash32>,
}

impl SatisfiedSyncGroups {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity),
            keys: BTreeSet::new(),
        }
    }

    pub(super) fn contains(&self, key: &Hash32) -> bool {
        self.keys.contains(key)
    }

    pub(super) fn insert(&mut self, key: Hash32) {
        if !self.keys.insert(key) {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > self.capacity {
            if let Some(expired) = self.order.pop_front() {
                self.keys.remove(&expired);
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.order.clear();
        self.keys.clear();
    }
}

pub(super) struct SyncContentLease {
    pub(super) coordinator: CoordinatorHandle,
    pub(super) lifecycle_generation: u64,
    pub(super) leased_refs: Option<Vec<ActionObjectRef>>,
}

impl SyncContentLease {
    pub(super) async fn release(mut self) -> Result<()> {
        let leased_refs = self.leased_refs.take().unwrap_or_default();
        self.coordinator
            .release_content(self.lifecycle_generation, leased_refs)
            .await
    }
}

impl Drop for SyncContentLease {
    fn drop(&mut self) {
        let Some(leased_refs) = self.leased_refs.take() else {
            return;
        };
        let coordinator = self.coordinator.clone();
        let lifecycle_generation = self.lifecycle_generation;
        tokio::spawn(async move {
            if let Err(error) = coordinator
                .release_content(lifecycle_generation, leased_refs)
                .await
            {
                tracing::debug!(target: "dataplane::runtime", %error, "cancelled SYNC could not release content lease");
            }
        });
    }
}

pub(super) fn sync_fanout_key(task: &SyncTask) -> Result<Hash32> {
    // `work_request_id` is deliberately excluded: the host derives a distinct
    // exact-completion ID for every recipient action. `turn_sequence` keeps
    // identical authorizations from different engine turns independent; the
    // remaining fields let interchangeable recipients within that one turn
    // share a satisfied fan-out key.
    Ok(crypto::hash_borsh(
        "runtime/sync-fanout",
        &(
            task.context.ticket.lifecycle_generation,
            task.context.turn_sequence,
            &task.selector,
            task.class,
            &task.subject,
            task.authorization_digest,
            task.recovery_session_id,
        ),
    )?)
}

pub(super) async fn prepare_sync_attempt(
    task: SyncTask,
    context: &SyncWorkerContext,
    satisfied: &SatisfiedSyncGroups,
) -> Result<Option<PendingSyncAttempt>> {
    if !context
        .host
        .sync_actions()
        .borrow()
        .contains(&task.context.ticket)
    {
        return Ok(None);
    }
    let key = sync_fanout_key(&task)?;
    if satisfied.contains(&key) {
        let disposition = context.host.retire_sync(task.context.ticket).await?;
        tracing::debug!(target: "dataplane::runtime",
            action_id = ?task.context.ticket.action_id,
            ?disposition,
            "retired sibling SYNC after its authorization was satisfied"
        );
        return Ok(None);
    }
    // Acquire before the attempt enters an abortable JoinSet task. Once the
    // coordinator pins content, the lease object exists in non-abortable owner
    // state and every success, retry, sibling retirement or task abort releases it.
    let leased_refs = context
        .coordinator
        .acquire_content(
            task.context.ticket.lifecycle_generation,
            Arc::clone(&task.context.content_attachments),
            Arc::clone(&task.context.declared_object_refs),
        )
        .await?;
    task.context.mark_attachments_transferred();
    Ok(Some(PendingSyncAttempt {
        key,
        lease: Some(SyncContentLease {
            coordinator: context.coordinator.clone(),
            lifecycle_generation: task.context.ticket.lifecycle_generation,
            leased_refs: Some(leased_refs),
        }),
        task,
        attempt: 1,
        retry_delay: SYNC_INITIAL_RETRY_DELAY,
        ready_at: tokio::time::Instant::now(),
    }))
}

async fn wait_for_sync_retirement(host: &HostHandle, ticket: runtime_host::ActionTicket) {
    let mut live = host.sync_actions();
    loop {
        if !live.borrow_and_update().contains(&ticket) {
            return;
        }
        if live.changed().await.is_err() {
            return;
        }
    }
}

pub(super) async fn acquire_sync_attempt_lease(
    mut attempt: PendingSyncAttempt,
    context: &SyncWorkerContext,
) -> Result<PendingSyncAttempt> {
    ensure!(
        attempt.lease.is_none(),
        "waiting SYNC retry retained a content lease"
    );
    let leased_refs = context
        .coordinator
        .acquire_content(
            attempt.task.context.ticket.lifecycle_generation,
            Arc::clone(&attempt.task.context.content_attachments),
            Arc::clone(&attempt.task.context.declared_object_refs),
        )
        .await?;
    attempt.task.context.mark_attachments_transferred();
    attempt.lease = Some(SyncContentLease {
        coordinator: context.coordinator.clone(),
        lifecycle_generation: attempt.task.context.ticket.lifecycle_generation,
        leased_refs: Some(leased_refs),
    });
    Ok(attempt)
}

pub(super) async fn apply_sync_worker_result(
    finished: std::result::Result<SyncWorkerResult, tokio::task::JoinError>,
    host: &HostHandle,
    groups: &mut BTreeMap<Hash32, BTreeMap<ActionId, ActiveSyncAttempt>>,
    waiting: &mut VecDeque<PendingSyncAttempt>,
    satisfied: &mut SatisfiedSyncGroups,
) -> Result<()> {
    let finished = match finished {
        Ok(finished) => finished,
        Err(error) if error.is_cancelled() => return Ok(()),
        Err(error) => return Err(anyhow!("SYNC worker panicked: {error}")),
    };
    let empty = if let Some(group) = groups.get_mut(&finished.key) {
        group.remove(&finished.ticket.action_id);
        group.is_empty()
    } else {
        false
    };
    if empty {
        groups.remove(&finished.key);
    }
    match finished.outcome {
        Ok(SyncAttemptOutcome::Completed(completion_disposition)) => {
            let mut sibling_tickets = Vec::new();
            let mut sibling_handles = Vec::new();
            if let Some(active) = groups.remove(&finished.key) {
                for attempt in active.into_values() {
                    sibling_tickets.push(attempt.ticket);
                    sibling_handles.push(attempt.handle);
                }
            }
            let mut retained = VecDeque::with_capacity(waiting.len());
            while let Some(attempt) = waiting.pop_front() {
                if attempt.key == finished.key {
                    sibling_tickets.push(attempt.task.context.ticket);
                } else {
                    retained.push_back(attempt);
                }
            }
            *waiting = retained;
            for ticket in sibling_tickets {
                let disposition = host.retire_sync(ticket).await?;
                tracing::debug!(target: "dataplane::runtime",
                    action_id = ?ticket.action_id,
                    ?completion_disposition,
                    ?disposition,
                    "retired satisfied SYNC fan-out sibling"
                );
            }
            for handle in sibling_handles {
                handle.abort();
            }
            satisfied.insert(finished.key);
            Ok(())
        }
        Ok(SyncAttemptOutcome::Retry(attempt)) => {
            if satisfied.contains(&finished.key) {
                host.retire_sync(finished.ticket).await?;
            } else if host.sync_actions().borrow().contains(&finished.ticket) {
                waiting.push_back(*attempt);
            }
            Ok(())
        }
        Err(error)
            if (satisfied.contains(&finished.key)
                || !host.sync_actions().borrow().contains(&finished.ticket))
                && (matches!(
                    error.downcast_ref::<runtime_host::HostError>(),
                    Some(
                        runtime_host::HostError::EngineRejected(_)
                            | runtime_host::HostError::CompletionMismatch(_)
                    )
                ) || error.downcast_ref::<crate::LedgerSubmitError>()
                    == Some(&crate::LedgerSubmitError::Overloaded)) =>
        {
            // Retired work cannot revive its authorization. Unknown failures,
            // store corruption and worker panics remain visible to supervision.
            if satisfied.contains(&finished.key) {
                host.retire_sync(finished.ticket).await?;
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Downloads one linked account page at a time. Every transport response is
/// acknowledged and releases its byte permit before the next request starts.
async fn fetch_snapshot_pages(
    task: &SyncTask,
    context: &SyncWorkerContext,
    genesis_hash: Hash32,
    attempt: u32,
    mut response: runtime_transport::ReassembledSync,
) -> Result<(
    Vec<consensus_api::AvailableObject>,
    crate::snapshots::SnapshotLease,
)> {
    ensure!(
        response.objects.len() == 1,
        "snapshot SYNC must return one manifest"
    );
    let object = &response.objects[0];
    let maximum = context.coordinator.peer_max_object_bytes;
    let manifest = crate::snapshots::decode_manifest(
        &object.object_ref,
        &object.canonical_bytes,
        context.genesis.genesis.chain_id,
        genesis_hash,
        maximum,
    )?;
    let types::SyncObjectSelector::ExecutionSnapshot {
        anchor_block_id,
        height,
        state_root,
    } = task.selector
    else {
        return Err(anyhow!("snapshot download requires an execution anchor"));
    };
    ensure!(
        manifest.anchor_block_id == anchor_block_id
            && manifest.height == height
            && manifest.state_root == state_root,
        "snapshot manifest differs from its authorized anchor"
    );
    let archive = Arc::clone(context.coordinator.snapshot_archive()?);
    archive.validate_capacity(&manifest)?;
    let staging = archive.pin(manifest.first_page.unwrap_or(object.object_ref.object_id));
    context.p2p.try_complete_sync(
        task.recipient,
        response.scope.clone(),
        response.manifest_id,
        vec![object.object_ref.object_id],
    )?;
    let objects = std::mem::take(&mut response.objects);
    drop(response);
    let mut cursor = crate::snapshots::PageCursor::new(&manifest);
    let mut pending_pages = Vec::new();
    let mut pending_bytes = 0;
    let maximum_page_bytes = usize::from(manifest.page_accounts) * 56 + 37;
    while let Some(id) = cursor.next_page {
        let mut page_task = task.clone();
        page_task.selector = types::SyncObjectSelector::ContentObject {
            content_object_kind: 9,
            object_id: id,
        };
        let request = peer_sync_request(&page_task, context, genesis_hash, attempt)?;
        let mut response = tokio::select! {
            response = context.p2p.request_sync(task.recipient, request) => response?,
            () = wait_for_sync_retirement(&context.host, task.context.ticket) => {
                return Err(anyhow!("snapshot download retired"));
            }
        };
        let scope = response.scope.clone();
        let manifest_id = response.manifest_id;
        let result = async {
            ensure!(
                response.objects.len() == 1,
                "snapshot page SYNC must return one page"
            );
            let page = &response.objects[0];
            ensure!(
                page.object_ref.object_kind == types::ActionObjectKind::ExecutionSnapshotPage
                    && page.object_ref.object_id == id,
                "snapshot page response mismatch"
            );
            let decoded: types::ExecutionSnapshotPage =
                types::strict_decode(&page.canonical_bytes, maximum)?;
            cursor.accept(id, &decoded)?;
            let bytes = std::mem::take(&mut response.objects[0].canonical_bytes);
            pending_bytes += bytes.len();
            pending_pages.push((id, bytes));
            if cursor.next_page.is_none()
                || pending_pages.len() == crate::snapshots::SNAPSHOT_WRITE_BATCH_PAGES
                || pending_bytes + maximum_page_bytes > crate::snapshots::SNAPSHOT_WRITE_BATCH_BYTES
            {
                let archive = Arc::clone(&archive);
                let pages = std::mem::take(&mut pending_pages);
                tokio::task::spawn_blocking(move || archive.put_pages(pages, maximum)).await??;
                pending_bytes = 0;
            }
            context
                .p2p
                .try_complete_sync(task.recipient, scope.clone(), manifest_id, vec![id])?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if result.is_err() {
            let _ = context.p2p.try_cancel_sync(task.recipient, scope, 2);
        }
        drop(response);
        result?;
    }
    cursor.finish()?;
    let archived = tokio::task::spawn_blocking(move || archive.publish(&manifest)).await??;
    drop(staging);
    Ok((objects, archived.lease))
}

pub(super) async fn handle_sync_attempt(
    mut pending: PendingSyncAttempt,
    context: SyncWorkerContext,
    genesis_hash: Hash32,
) -> Result<SyncAttemptOutcome> {
    let task = &pending.task;
    if !context
        .host
        .sync_actions()
        .borrow()
        .contains(&task.context.ticket)
    {
        pending
            .lease
            .take()
            .expect("prepared SYNC owns its content lease")
            .release()
            .await?;
        return Ok(SyncAttemptOutcome::Completed(
            CompletionDisposition::Retired,
        ));
    }
    if task.recipient == context.local_node_id {
        let source = sync_completion_source(
            task.recipient,
            context.local_node_id,
            task.recovery_session_id,
        )?;
        let resolved = async {
            let objects = context
                .coordinator
                .resolve_sync(
                    task.context.ticket.lifecycle_generation,
                    task.selector.clone(),
                )
                .await?;
            context
                .coordinator
                .with_engine_protocol_object(
                    &context.host,
                    task.context.ticket.lifecycle_generation,
                    &task.selector,
                    objects,
                )
                .await
        }
        .await;
        let objects = match resolved {
            Ok(objects) if !objects.is_empty() => objects,
            Ok(_) => return retry_sync_attempt(pending).await,
            Err(error)
                if error.downcast_ref::<crate::LedgerSubmitError>()
                    == Some(&crate::LedgerSubmitError::Overloaded) =>
            {
                return retry_sync_attempt(pending).await;
            }
            Err(error) => return Err(error),
        };
        let completion_disposition = context
            .host
            .complete_with_backpressure(ActionCompletion::Sync {
                ticket: task.context.ticket,
                source,
                objects: objects.into(),
            })
            .await?;
        pending
            .lease
            .take()
            .expect("prepared SYNC owns its content lease")
            .release()
            .await?;
        return Ok(SyncAttemptOutcome::Completed(completion_disposition));
    }

    // A sidecar is public block data, never fresh peer-recovery evidence.
    // Ancestry pages are content-checked here and executed by ValidateBlock.
    if task.recovery_session_id.is_none()
        && let Ok(objects) = context
            .coordinator
            .cached_sync_blocks(
                task.context.ticket.lifecycle_generation,
                task.selector.clone(),
            )
            .await
        && !objects.is_empty()
        && let Ok(imported) = context
            .coordinator
            .import_peer_sync(
                Some(context.host.clone()),
                task.context.ticket.lifecycle_generation,
                task.selector.clone(),
                objects,
            )
            .await
    {
        let disposition = context
            .host
            .complete_with_backpressure(ActionCompletion::Sync {
                ticket: task.context.ticket,
                source: DataSource::PublicLedger,
                objects: imported.objects.into(),
            })
            .await?;
        drop(imported.execution);
        pending
            .lease
            .take()
            .expect("prepared SYNC owns its content lease")
            .release()
            .await?;
        return Ok(SyncAttemptOutcome::Completed(disposition));
    }

    let request = peer_sync_request(task, &context, genesis_hash, pending.attempt)?;
    // Only the uncompleted network wait is cancelled. Once verified data has
    // entered host completion, finish its exact acknowledgement/lease cleanup;
    // retirement of that successful ticket must not abort its own tail.
    let response = tokio::select! {
        response = context.p2p.request_sync(task.recipient, request) => response,
        () = wait_for_sync_retirement(&context.host, task.context.ticket) => {
            pending
                .lease
                .take()
                .expect("active SYNC owns its content lease")
                .release()
                .await?;
            return Ok(SyncAttemptOutcome::Completed(CompletionDisposition::Retired));
        }
    };
    match response {
        Ok(response) => {
            let verified_object_ids = response
                .objects
                .iter()
                .map(|object| object.object_ref.object_id)
                .collect::<Vec<_>>();
            let response_scope = response.scope.clone();
            let response_manifest_id = response.manifest_id;
            let paged = matches!(
                task.selector,
                types::SyncObjectSelector::ExecutionSnapshot { .. }
            );
            let (objects, _archive_lease) = if paged {
                match fetch_snapshot_pages(task, &context, genesis_hash, pending.attempt, response)
                    .await
                {
                    Ok((objects, lease)) => (objects, Some(lease)),
                    Err(error) => {
                        let _ = context
                            .p2p
                            .try_cancel_sync(task.recipient, response_scope, 2);
                        tracing::debug!(target: "dataplane::runtime", %error, "snapshot page transfer unavailable");
                        return retry_sync_attempt(pending).await;
                    }
                }
            } else {
                (response.objects, None)
            };
            match context
                .coordinator
                .import_peer_sync(
                    Some(context.host.clone()),
                    task.context.ticket.lifecycle_generation,
                    task.selector.clone(),
                    objects,
                )
                .await
            {
                Ok(imported) => {
                    let source = sync_completion_source(
                        task.recipient,
                        context.local_node_id,
                        task.recovery_session_id,
                    )?;
                    let completion_disposition = context
                        .host
                        .complete_with_backpressure(ActionCompletion::Sync {
                            ticket: task.context.ticket,
                            source,
                            objects: imported.objects.into(),
                        })
                        .await?;
                    if !paged
                        && let Err(error) = context.p2p.try_complete_sync(
                            task.recipient,
                            response_scope,
                            response_manifest_id,
                            verified_object_ids,
                        )
                    {
                        tracing::debug!(target: "dataplane::runtime",
                            peer = task.recipient.0,
                            %error,
                            "verified SYNC response could not send terminal acknowledgement"
                        );
                    }
                    drop(imported.execution);
                    pending
                        .lease
                        .take()
                        .expect("prepared SYNC owns its content lease")
                        .release()
                        .await?;
                    return Ok(SyncAttemptOutcome::Completed(completion_disposition));
                }
                Err(error) => {
                    if let Err(cancel_error) =
                        context
                            .p2p
                            .try_cancel_sync(task.recipient, response_scope, 2)
                    {
                        tracing::debug!(target: "dataplane::runtime",
                            peer = task.recipient.0,
                            %cancel_error,
                            "failed to cancel rejected peer SYNC response"
                        );
                    }
                    tracing::warn!(target: "dataplane::runtime",
                        peer = task.recipient.0,
                        attempt = pending.attempt,
                        %error,
                        "authenticated peer SYNC response failed execution/import"
                    );
                }
            }
        }
        Err(error) => {
            tracing::debug!(target: "dataplane::runtime",
                peer = task.recipient.0,
                attempt = pending.attempt,
                %error,
                "remote SYNC attempt unavailable; yielding its worker slot"
            );
        }
    }
    retry_sync_attempt(pending).await
}

async fn retry_sync_attempt(mut pending: PendingSyncAttempt) -> Result<SyncAttemptOutcome> {
    let retry_delay = pending.retry_delay;
    pending.ready_at = tokio::time::Instant::now() + retry_delay;
    pending.retry_delay = retry_delay
        .checked_mul(2)
        .unwrap_or(SYNC_MAX_RETRY_DELAY)
        .min(SYNC_MAX_RETRY_DELAY);
    pending.attempt = pending
        .attempt
        .checked_add(1)
        .context("SYNC attempt counter exhausted")?;
    pending
        .lease
        .take()
        .expect("active SYNC attempt owns its content lease")
        .release()
        .await?;
    Ok(SyncAttemptOutcome::Retry(Box::new(pending)))
}

pub(super) fn sync_completion_source(
    recipient: NodeId,
    local_node_id: NodeId,
    recovery_session_id: Option<types::RecoverySessionId>,
) -> Result<DataSource> {
    if recipient == local_node_id {
        ensure!(
            recovery_session_id.is_none(),
            "self SYNC cannot satisfy peer-recovery evidence"
        );
        Ok(DataSource::DeclaredLocalStable)
    } else {
        Ok(recovery_session_id.map_or(DataSource::PublicLedger, DataSource::FreshPeerRecovery))
    }
}
