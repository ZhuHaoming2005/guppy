//! Per-peer SEND scheduling.

use super::{
    ActionCompletion, Arc, BTreeMap, BTreeSet, CoordinatorHandle, EngineEventBody, HostHandle,
    LocalProtocolAuthenticator, MessageId, NodeId, P2pHandle, P2pSendError, ProtocolFactory,
    ProtocolMessage, Result, SendPeerTask, TRANSPORT_ACKED, TRANSPORT_RETRYABLE_FAILURE,
    TransportOutcome, VecDeque, anyhow, ensure, external_event, require_applied,
    submit_local_with_backpressure,
};
use crate::ContentInsertError;
use crate::peers::ProtocolSendReservation;

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
struct SendDiagnostics {
    attempts: AtomicU64,
    payload_bytes: AtomicU64,
    sidecar_bytes: AtomicU64,
    suppressed_sidecar_bytes: AtomicU64,
    suppressed_known_payloads: AtomicU64,
    suppressed_known_payload_bytes: AtomicU64,
    capacity_waits: AtomicU64,
    remote_retries: AtomicU64,
}

impl SendDiagnostics {
    fn report(&self, node: NodeId) {
        tracing::debug!(target: "debug_diagnostics", event = "protocol_send_totals", node = node.0,
            action_attempts = self.attempts.load(Ordering::Relaxed),
            logical_payload_bytes = self.payload_bytes.load(Ordering::Relaxed),
            logical_sidecar_bytes = self.sidecar_bytes.load(Ordering::Relaxed),
            suppressed_sidecar_bytes = self.suppressed_sidecar_bytes.load(Ordering::Relaxed),
            suppressed_known_payloads = self.suppressed_known_payloads.load(Ordering::Relaxed),
            suppressed_known_payload_bytes = self.suppressed_known_payload_bytes.load(Ordering::Relaxed),
            capacity_waits = self.capacity_waits.load(Ordering::Relaxed),
            remote_retries = self.remote_retries.load(Ordering::Relaxed));
    }
}

#[derive(Clone)]
struct PreparedSend {
    canonical: runtime_transport::CanonicalProtocolSend,
    with_sidecar: Arc<tokio::sync::OnceCell<runtime_transport::CanonicalProtocolSend>>,
}

#[derive(Clone)]
pub(super) struct SendWorkerContext {
    pub(super) host: HostHandle,
    pub(super) local_auth: Arc<LocalProtocolAuthenticator>,
    pub(super) p2p: P2pHandle,
    pub(super) local_node_id: NodeId,
    pub(super) coordinator: CoordinatorHandle,
    pub(super) max_object_bytes: usize,
    pub(super) control_send_reserve: usize,
}

pub(super) fn send_resident_capacity(fanout_burst: usize) -> Result<usize> {
    fanout_burst
        .checked_mul(super::LANE_SPOOL_MULTIPLIER)
        .ok_or_else(|| anyhow!("consensus SEND spool capacity overflow"))
}

async fn complete_known_send(
    context: &SendWorkerContext,
    task: &SendPeerTask,
    send: &runtime_transport::CanonicalProtocolSend,
    diagnostics: Option<&SendDiagnostics>,
) -> Result<bool> {
    ensure!(
        send.core().sender == context.local_node_id,
        "SEND core sender is not the local validator"
    );
    ensure!(
        send.core().auth_kind as u8 == task.auth_kind,
        "SEND authentication kind mismatch"
    );
    ensure!(
        send.message_id() == MessageId(task.message_id.0),
        "SEND message ID mismatch"
    );
    if task.recipient == context.local_node_id
        || !task.context.content_attachments.is_empty()
        || *send.sidecar_policy() != consensus_api::SidecarPolicy::Omit
        || !context.p2p.knows_protocol_payload(task.recipient, send)
    {
        return Ok(false);
    }
    context
        .host
        .complete_with_backpressure(ActionCompletion::SendPeer {
            ticket: task.context.ticket,
            outcome: TransportOutcome::new(TRANSPORT_ACKED)
                .map_err(|_| anyhow!("invalid transport outcome"))?,
        })
        .await?;
    if let Some(diagnostics) = diagnostics {
        diagnostics
            .suppressed_known_payloads
            .fetch_add(1, Ordering::Relaxed);
        diagnostics
            .suppressed_known_payload_bytes
            .fetch_add(task.payload_borsh.len() as u64, Ordering::Relaxed);
    }
    Ok(true)
}

pub(super) async fn send_loop(
    mut receiver: tokio::sync::mpsc::Receiver<SendPeerTask>,
    factory: Arc<dyn ProtocolFactory>,
    context: SendWorkerContext,
    capacity: usize,
    peer_count: usize,
    transport_active_capacity: usize,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let diagnostics = context
        .coordinator
        .mode
        .is_debug()
        .then(|| Arc::new(SendDiagnostics::default()));
    let mut report = diagnostics.as_ref().map(|_| {
        let mut timer = tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    });
    let mut prepared: Option<PreparedSend> = None;
    let sidecar_pushes = Arc::new(std::sync::Mutex::new(SidecarPushes::new(capacity)));
    let mut queue: PeerSendQueue<(SendPeerTask, PreparedSend)> = PeerSendQueue::new(
        capacity,
        peer_count,
        transport_active_capacity,
        context.control_send_reserve,
        context.local_node_id,
    );
    let mut workers = tokio::task::JoinSet::new();
    let mut capacity_waiters = tokio::task::JoinSet::new();
    let (worker_shutdown, _) = tokio::sync::watch::channel(false);
    let mut source_open = true;
    let result = async {
        loop {
            while let Some((peer, (task, send), control)) =
                queue.pop_ready()
            {
                if complete_known_send(&context, &task, &send.canonical, diagnostics.as_deref()).await?
                {
                    queue.complete(peer, control);
                    continue;
                }
                let reservation = if peer == context.local_node_id {
                    None
                } else {
                    match context.p2p.reserve_protocol_send(peer, &send.canonical) {
                        Ok(reservation) => Some(reservation),
                        Err(P2pSendError::Transport(
                            runtime_transport::TransportError::WouldBlock,
                        )) => {
                            queue.defer(peer, (task, send), control);
                            if queue.block(peer, control) {
                                let p2p = context.p2p.clone();
                                capacity_waiters.spawn(async move {
                                    (
                                        peer,
                                        control,
                                        p2p.wait_protocol_send_capacity(peer, control).await,
                                    )
                                });
                            }
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    }
                };
                let diagnostics = diagnostics.clone();
                let sidecar_pushes = Arc::clone(&sidecar_pushes);
                let context = context.clone();
                let mut shutdown = worker_shutdown.subscribe();
                workers.spawn(async move {
                    let send = tokio::select! {
                        _ = shutdown.changed() => return (peer, control, Ok(())),
                        send = send.with_sidecar.get_or_init(|| attach_proposal_sidecar(
                            send.canonical.clone(), &task, &context.coordinator, context.max_object_bytes,
                        )) => send.clone(),
                    };
                    let send = if let Some(sidecar) = send.sidecar() {
                        let first = sidecar_pushes.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert((task.context.ticket.lifecycle_generation, peer, sidecar.object_ref.object_id));
                        if first { send } else {
                            if let Some(diagnostics) = &diagnostics { diagnostics.suppressed_sidecar_bytes.fetch_add(sidecar.canonical_bytes.len() as u64, Ordering::Relaxed); }
                            send.without_sidecar()
                        }
                    } else { send };
                    (
                        peer,
                        control,
                        send_one(context, task, send, reservation, shutdown, diagnostics).await,
                    )
                });
            }
            if !source_open && queue.is_empty() {
                return Ok(());
            }
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = async { report.as_mut().expect("Debug SEND timer").tick().await }, if report.is_some() => {
                    diagnostics.as_ref().expect("Debug SEND counters").report(context.local_node_id);
                },
                finished = workers.join_next(), if !workers.is_empty() => {
                    let (peer, control, result) = finished.expect("active send worker")?;
                    queue.complete(peer, control);
                    result?;
                }
                available = capacity_waiters.join_next(), if !capacity_waiters.is_empty() => {
                    let (peer, control, result) = available.expect("active SEND capacity waiter")?;
                    result?;
                    queue.unblock(peer, control);
                }
                task = receiver.recv(), if source_open => {
                    let Some(task) = task else { source_open = false; continue; };
                    let codec = factory.verifier_bundle();
                    if prepared.as_ref().is_none_or(|send| !send.canonical.shares_bytes(&task.message_core_borsh, &task.payload_borsh)) {
                        prepared = Some(PreparedSend {
                            canonical: context.local_auth.prepare(
                                Arc::clone(&task.message_core_borsh),
                                Arc::clone(&task.payload_borsh),
                                codec.codec(),
                            )?,
                            with_sidecar: Arc::new(tokio::sync::OnceCell::new()),
                        });
                    }
                    let send = prepared.as_ref().expect("prepared send");
                    // Known echoes consume no resident slot, even when the queue is full or blocked.
                    if complete_known_send(&context, &task, &send.canonical, diagnostics.as_deref()).await? {
                        continue;
                    }
                    let core = send.canonical.core();
                    let control = task.recipient == context.local_node_id
                        || core.consensus_position.position_kind == types::ConsensusPositionKind::Control
                        || codec.codec().is_priority_payload(core.payload_kind);
                    if !queue.can_accept(task.recipient, control) {
                        if let Some(diagnostics) = &diagnostics { diagnostics.capacity_waits.fetch_add(1, Ordering::Relaxed); }
                        // Keep a disconnected peer within its resident share. The
                        // exact engine outbox retains this SEND for bounded retry.
                        context.host.complete_with_backpressure(ActionCompletion::SendPeer {
                            ticket: task.context.ticket,
                            outcome: TransportOutcome::new(TRANSPORT_RETRYABLE_FAILURE)
                                .map_err(|_| anyhow!("invalid transport outcome"))?,
                        }).await?;
                        continue;
                    }
                    queue.push(task.recipient, (task, send.clone()), control);
                }
            }
        }
    }
    .await;
    // Capacity waiters own no action state and can be aborted directly. Exact
    // outbox owners need cooperative cancellation so they can release their
    // coordinator content leases after dropping their reservations.
    capacity_waiters.shutdown().await;
    let _ = worker_shutdown.send(true);
    while workers.join_next().await.is_some() {}
    result
}

pub(super) async fn attach_proposal_sidecar(
    send: runtime_transport::CanonicalProtocolSend,
    task: &SendPeerTask,
    coordinator: &CoordinatorHandle,
    max_object_bytes: usize,
) -> runtime_transport::CanonicalProtocolSend {
    let selected = match send.sidecar_policy() {
        consensus_api::SidecarPolicy::Omit => None,
        consensus_api::SidecarPolicy::Block(reference) => Some(reference),
        consensus_api::SidecarPolicy::FirstDeclaredBlock => task
            .context
            .declared_object_refs
            .iter()
            .find(|reference| reference.object_kind == types::ActionObjectKind::RegularBlock),
    };
    let Some(object_ref) = selected
        .filter(|reference| task.context.declared_object_refs.contains(reference))
        .cloned()
    else {
        return send;
    };
    let bytes = task
        .context
        .content_attachments
        .iter()
        .find(|attachment| {
            attachment.object_kind == object_ref.object_kind
                && attachment.object_id == object_ref.object_id
        })
        .map(|attachment| Arc::clone(&attachment.canonical_bytes));
    let bytes = match bytes {
        Some(bytes) => Some(bytes),
        None => coordinator
            .cached_block_content(
                task.context.ticket.lifecycle_generation,
                types::BlockId(object_ref.object_id.0),
            )
            .await
            .ok()
            .flatten(),
    };
    let Some(canonical_bytes) =
        bytes.filter(|bytes| !bytes.is_empty() && bytes.len() <= max_object_bytes)
    else {
        return send;
    };
    send.with_sidecar(runtime_transport::ProtocolContentSidecar {
        object_ref,
        canonical_bytes,
    })
}

async fn send_one(
    context: SendWorkerContext,
    task: SendPeerTask,
    send: runtime_transport::CanonicalProtocolSend,
    reservation: Option<ProtocolSendReservation>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    diagnostics: Option<Arc<SendDiagnostics>>,
) -> Result<()> {
    let SendWorkerContext {
        host,
        local_auth,
        p2p,
        local_node_id,
        coordinator,
        max_object_bytes: _,
        control_send_reserve: _,
    } = context;
    let mut send = send;
    let expected_id = MessageId(task.message_id.0);
    let leased_refs = match coordinator
        .acquire_content(
            task.context.ticket.lifecycle_generation,
            Arc::clone(&task.context.content_attachments),
            Arc::clone(&task.context.declared_object_refs),
        )
        .await
    {
        Ok(refs) => refs,
        Err(error) if is_content_collision(&error) => {
            send = send.without_sidecar();
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    task.context.mark_attachments_transferred();
    if task.recipient == local_node_id {
        let authenticated = local_auth.authenticate(&send)?;
        ensure!(
            authenticated.message_id == expected_id,
            "authenticated self SEND message ID mismatch"
        );
        let ProtocolMessage {
            message_id,
            core,
            payload_borsh,
            auth_tag,
        } = authenticated.message;
        // Local proposals already own their verified execution and canonical bytes.
        require_applied(
            submit_local_with_backpressure(
                &host,
                external_event(
                    task.context.ticket.lifecycle_generation,
                    EngineEventBody::PeerMessage {
                        sender: core.sender,
                        message_id,
                        core,
                        payload_borsh,
                        verified_auth_tag: auth_tag,
                    },
                ),
            )
            .await?,
            "self protocol ingress",
        )?;
        let completion = host
            .complete_with_backpressure(ActionCompletion::SendPeer {
                ticket: task.context.ticket,
                outcome: TransportOutcome::new(TRANSPORT_ACKED)
                    .map_err(|_| anyhow!("invalid transport outcome"))?,
            })
            .await;
        let release = coordinator
            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
            .await;
        completion?;
        release?;
        return Ok(());
    }

    let reservation =
        reservation.ok_or_else(|| anyhow!("remote SEND is missing its FIFO reservation"))?;
    if let Some(diagnostics) = &diagnostics {
        diagnostics.attempts.fetch_add(1, Ordering::Relaxed);
        diagnostics
            .payload_bytes
            .fetch_add(task.payload_borsh.len() as u64, Ordering::Relaxed);
        diagnostics.sidecar_bytes.fetch_add(
            send.sidecar()
                .map_or(0, |sidecar| sidecar.canonical_bytes.len() as u64),
            Ordering::Relaxed,
        );
    }
    let delivery: Result<Option<u8>> = async {
        loop {
            if *shutdown.borrow() {
                return Ok(None);
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(None),
                delivery = p2p.send_reserved_protocol(&reservation, &send) => match delivery {
                    Ok(written) => {
                        if !written && let Some(diagnostics) = &diagnostics {
                            diagnostics.suppressed_known_payloads.fetch_add(1, Ordering::Relaxed);
                            diagnostics.suppressed_known_payload_bytes.fetch_add(task.payload_borsh.len() as u64, Ordering::Relaxed);
                        }
                        return Ok(Some(TRANSPORT_ACKED));
                    }
                    Err(P2pSendError::Transport(
                        runtime_transport::TransportError::Limit(_)
                        | runtime_transport::TransportError::Wire(_),
                    )) if send.sidecar().is_some() => {
                        send = send.without_sidecar();
                    }
                    Err(P2pSendError::RemoteBackpressured(_)) => {
                        if let Some(diagnostics) = &diagnostics { diagnostics.remote_retries.fetch_add(1, Ordering::Relaxed); }
                        // Correlated feedback retains the frame in the engine's
                        // outbox and releases this worker so dependencies can run.
                        return Ok(Some(TRANSPORT_RETRYABLE_FAILURE));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    .await;
    // ACK retirement frees the peer's exact window before any unrelated
    // asynchronous content-cache release can delay the next SEND.
    drop(reservation);
    let completion = match delivery {
        Ok(Some(outcome)) => host
            .complete_with_backpressure(ActionCompletion::SendPeer {
                ticket: task.context.ticket,
                outcome: TransportOutcome::new(outcome)
                    .map_err(|_| anyhow!("invalid transport outcome"))?,
            })
            .await
            .map(drop)
            .map_err(Into::into),
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    };
    let release = coordinator
        .release_content(task.context.ticket.lifecycle_generation, leased_refs)
        .await;
    completion?;
    release?;
    Ok(())
}

// This bounded hint records attempted pushes, not remote possession or ACKs.
// Loss, retries, eviction and reconnects use the existing verified SYNC path.
struct SidecarPushes {
    order: VecDeque<(u64, NodeId, types::Hash32)>,
    entries: BTreeSet<(u64, NodeId, types::Hash32)>,
    capacity: usize,
}

impl SidecarPushes {
    fn new(capacity: usize) -> Self {
        Self {
            order: VecDeque::new(),
            entries: BTreeSet::new(),
            capacity: capacity.max(1),
        }
    }

    fn insert(&mut self, key: (u64, NodeId, types::Hash32)) -> bool {
        if self.entries.contains(&key) {
            return false;
        }
        if self.order.len() == self.capacity {
            self.entries
                .remove(&self.order.pop_front().expect("full push hints"));
        }
        self.entries.insert(key);
        self.order.push_back(key);
        true
    }
}

struct PeerSendQueue<T> {
    waiting: BTreeMap<NodeId, PeerWaiting<T>>,
    ready: BTreeSet<NodeId>,
    blocked: BTreeSet<(NodeId, bool)>,
    local_node_id: NodeId,
    cursor: Option<NodeId>,
    active: BTreeMap<NodeId, PeerActive>,
    resident: usize,
    capacity: usize,
    peer_resident_capacity: usize,
    peer_non_control_resident_capacity: usize,
    peer_active_capacity: usize,
    peer_non_control_active_capacity: usize,
}

struct PeerWaiting<T> {
    entries: [VecDeque<(u64, T)>; 2],
    next_order: u64,
    control_streak: usize,
}

impl<T> Default for PeerWaiting<T> {
    fn default() -> Self {
        Self {
            entries: [VecDeque::new(), VecDeque::new()],
            next_order: 0,
            control_streak: 0,
        }
    }
}

impl<T> PeerWaiting<T> {
    fn len(&self) -> usize {
        self.entries.iter().map(VecDeque::len).sum()
    }
    fn is_empty(&self) -> bool {
        self.entries.iter().all(VecDeque::is_empty)
    }

    fn insert(&mut self, item: T, control: bool, front: bool) {
        let order = self.next_order;
        self.next_order = order.checked_add(1).expect("SEND queue order exhausted");
        let queue = &mut self.entries[usize::from(control)];
        if front {
            queue.push_front((order, item));
        } else {
            queue.push_back((order, item));
        }
    }
}

#[derive(Default)]
struct PeerActive {
    total: usize,
    non_control: usize,
}

impl<T> PeerSendQueue<T> {
    fn new(
        capacity: usize,
        peer_count: usize,
        transport_active_capacity: usize,
        progress_reserve: usize,
        local_node_id: NodeId,
    ) -> Self {
        assert!(
            transport_active_capacity > 0,
            "transport SEND capacity must be positive"
        );
        let capacity = capacity.max(1);
        let peer_resident_capacity = (capacity / peer_count.max(1)).max(1);
        let peer_active_capacity = transport_active_capacity.min(peer_resident_capacity);
        let resident_reserve = progress_reserve.min(peer_resident_capacity / 4);
        Self {
            waiting: BTreeMap::new(),
            ready: BTreeSet::new(),
            blocked: BTreeSet::new(),
            local_node_id,
            cursor: None,
            active: BTreeMap::new(),
            resident: 0,
            capacity,
            peer_resident_capacity,
            peer_non_control_resident_capacity: peer_resident_capacity - resident_reserve,
            peer_active_capacity,
            peer_non_control_active_capacity: peer_active_capacity
                - progress_reserve.min(peer_active_capacity / 4),
        }
    }

    fn has_capacity(&self) -> bool {
        self.resident < self.capacity
    }

    fn is_empty(&self) -> bool {
        self.resident == 0
    }

    fn peer_resident(&self, peer: NodeId) -> usize {
        self.waiting.get(&peer).map_or(0, PeerWaiting::len)
            + self.active.get(&peer).map_or(0, |active| active.total)
    }

    fn peer_non_control_resident(&self, peer: NodeId) -> usize {
        self.waiting
            .get(&peer)
            .map_or(0, |waiting| waiting.entries[0].len())
            + self
                .active
                .get(&peer)
                .map_or(0, |active| active.non_control)
    }

    fn can_accept(&self, peer: NodeId, control: bool) -> bool {
        self.has_capacity()
            && self.peer_resident(peer) < self.peer_resident_capacity
            && (control
                || self.peer_non_control_resident(peer) < self.peer_non_control_resident_capacity)
    }

    fn push(&mut self, peer: NodeId, item: T, control: bool) {
        assert!(
            self.can_accept(peer, control),
            "SEND lane read requires peer capacity"
        );
        let waiting = self.waiting.entry(peer).or_default();
        waiting.insert(item, control, false);
        self.resident += 1;
        self.refresh_ready(peer);
    }

    fn class_ready(&self, peer: NodeId, control: bool) -> bool {
        let Some(waiting) = self.waiting.get(&peer) else {
            return false;
        };
        let active = self.active.get(&peer);
        let capacity = if peer == self.local_node_id {
            1
        } else {
            self.peer_active_capacity
        };
        !waiting.entries[usize::from(control)].is_empty()
            && !self.blocked.contains(&(peer, control))
            && active.is_none_or(|active| active.total < capacity)
            && (control
                || peer == self.local_node_id
                || active.is_none_or(|active| {
                    active.non_control < self.peer_non_control_active_capacity
                }))
    }

    fn refresh_ready(&mut self, peer: NodeId) {
        if self.class_ready(peer, false) || self.class_ready(peer, true) {
            self.ready.insert(peer);
        } else {
            self.ready.remove(&peer);
        }
    }

    fn block(&mut self, peer: NodeId, control: bool) -> bool {
        let changed = self.blocked.insert((peer, control));
        self.refresh_ready(peer);
        changed
    }

    fn unblock(&mut self, peer: NodeId, control: bool) {
        self.blocked.remove(&(peer, control));
        self.refresh_ready(peer);
    }

    fn pop_ready(&mut self) -> Option<(NodeId, T, bool)> {
        use std::ops::Bound::{Excluded, Unbounded};
        let peer = self
            .cursor
            .and_then(|last| {
                self.ready
                    .range((Excluded(last), Unbounded))
                    .next()
                    .copied()
            })
            .or_else(|| self.ready.first().copied())?;
        let ordinary = self.class_ready(peer, false);
        let priority = self.class_ready(peer, true);
        let waiting = self.waiting.get_mut(&peer).expect("ready peer");
        let control = if peer == self.local_node_id && ordinary && priority {
            waiting.entries[1].front().expect("priority").0
                < waiting.entries[0].front().expect("ordinary").0
        } else if waiting.control_streak < 3 {
            priority
        } else {
            !ordinary
        };
        let (_, item) = waiting.entries[usize::from(control)]
            .pop_front()
            .expect("ready SEND class");
        waiting.control_streak = if control {
            (waiting.control_streak + 1).min(3)
        } else {
            0
        };
        if waiting.is_empty() {
            self.waiting.remove(&peer);
        }
        let active = self.active.entry(peer).or_default();
        active.total += 1;
        if !control {
            active.non_control += 1;
        }
        self.cursor = Some(peer);
        self.refresh_ready(peer);
        Some((peer, item, control))
    }

    fn defer(&mut self, peer: NodeId, item: T, control: bool) {
        self.finish_active(peer, control);
        let waiting = self.waiting.entry(peer).or_default();
        waiting.insert(item, control, true);
        self.refresh_ready(peer);
    }

    fn complete(&mut self, peer: NodeId, control: bool) {
        self.finish_active(peer, control);
        self.resident -= 1;
        self.refresh_ready(peer);
    }

    fn finish_active(&mut self, peer: NodeId, control: bool) {
        let active = self
            .active
            .get_mut(&peer)
            .expect("completed SEND is active");
        active.total -= 1;
        if !control {
            active.non_control -= 1;
        }
        if active.total == 0 {
            self.active.remove(&peer);
        }
    }
}

fn is_content_collision(error: &anyhow::Error) -> bool {
    let collision = ContentInsertError::Collision.to_string();
    error.to_string() == collision || error.chain().any(|cause| cause.to_string() == collision)
}

#[cfg(test)]
mod tests {
    use super::{ContentInsertError, NodeId, PeerSendQueue, send_resident_capacity};

    #[test]
    fn priority_sends_bypass_bulk_but_preserve_bulk_progress_and_class_order() {
        let mut queue = PeerSendQueue::new(64, 1, 8, 2, NodeId(1));
        let peer = NodeId(2);
        for item in 0..2 {
            queue.push(peer, item, false);
        }
        for item in 10..20 {
            queue.push(peer, item, true);
        }
        for (item, priority) in [
            (10, true),
            (11, true),
            (12, true),
            (0, false),
            (13, true),
            (14, true),
            (15, true),
            (1, false),
        ] {
            assert_eq!(queue.pop_ready(), Some((peer, item, priority)));
            queue.complete(peer, priority);
        }
        queue.block(peer, true);
        queue.push(peer, 2, false);
        assert_eq!(queue.pop_ready(), Some((peer, 2, false)));
    }

    #[test]
    fn disconnected_peer_cannot_exhaust_healthy_peers_or_control_capacity() {
        let mut queue = PeerSendQueue::new(336, 21, 128, 21, NodeId(9));
        let slow = NodeId(1);
        let healthy = NodeId(2);
        for item in 0..12 {
            queue.push(slow, item, false);
            assert_eq!(queue.pop_ready(), Some((slow, item, false)));
        }
        // Never complete the failed peer's active bulk SENDs. Sustained input
        // beyond the entire global capacity must still leave other peers live.
        for item in 0..1000 {
            assert!(!queue.can_accept(slow, false));
            assert!(queue.can_accept(healthy, false));
            queue.push(healthy, item, false);
            assert!(queue.can_accept(slow, true));
            queue.push(slow, item, true);
            assert_eq!(queue.pop_ready(), Some((healthy, item, false)));
            queue.complete(healthy, false);
            assert_eq!(queue.pop_ready(), Some((slow, item, true)));
            queue.complete(slow, true);
            assert_eq!(queue.resident, 12);
        }
        for item in 0..4 {
            queue.push(slow, item, true);
            assert_eq!(queue.pop_ready(), Some((slow, item, true)));
        }
        assert!(!queue.can_accept(slow, true));
        assert!(queue.can_accept(healthy, true));
        assert!(queue.has_capacity());
        assert_eq!(queue.peer_resident(slow), 16);
    }

    #[test]
    fn sidecar_pushes_are_bounded_and_scoped_to_peer_and_generation() {
        let mut pushes = super::SidecarPushes::new(2);
        let key = (1, NodeId(1), types::Hash32([7; 32]));
        assert!(pushes.insert(key));
        assert!(!pushes.insert(key));
        assert!(pushes.insert((1, NodeId(2), key.2)));
        assert!(pushes.insert((2, key.1, key.2)));
        assert_eq!(pushes.entries.len(), 2);
        assert!(pushes.insert(key));
    }

    #[test]
    fn non_divisible_global_capacity_preserves_every_peers_resident_share() {
        let mut queue = PeerSendQueue::new(10, 3, 8, 0, NodeId(u32::MAX));
        assert_eq!(queue.peer_resident_capacity, 3);
        assert_eq!(queue.peer_active_capacity, 3);
        for sequence in 0..3 {
            queue.push(NodeId(1), sequence, false);
        }
        assert!(!queue.can_accept(NodeId(1), false));
        assert!(queue.can_accept(NodeId(2), false));
        queue.push(NodeId(2), 20, false);
        queue.push(NodeId(0), 30, false);
        assert_eq!(queue.pop_ready(), Some((NodeId(0), 30, false)));
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 0, false)));
        assert_eq!(queue.pop_ready(), Some((NodeId(2), 20, false)));
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 1, false)));
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 2, false)));
        assert_eq!(queue.pop_ready(), None);
        assert_eq!(queue.peer_resident(NodeId(1)), 3);
        queue.complete(NodeId(2), false);
        queue.complete(NodeId(0), false);
        queue.complete(NodeId(1), false);
        queue.complete(NodeId(1), false);
        queue.complete(NodeId(1), false);
        assert!(queue.is_empty());
        assert_eq!(queue.peer_resident(NodeId(1)), 0);
    }

    #[test]
    fn zero_control_reserve_keeps_the_full_normal_send_capacity() {
        let mut queue = PeerSendQueue::new(10, 2, 2, 0, NodeId(u32::MAX));
        assert_eq!(queue.peer_resident_capacity, 5);
        assert_eq!(queue.peer_non_control_resident_capacity, 5);
        assert_eq!(queue.peer_active_capacity, 2);
        for sequence in 0..5 {
            queue.push(NodeId(1), sequence, false);
        }
        assert!(!queue.can_accept(NodeId(1), false));
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 0, false)));
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 1, false)));
        assert_eq!(queue.pop_ready(), None);
        queue.complete(NodeId(1), false);
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 2, false)));
    }

    #[test]
    fn control_reserve_keeps_active_capacity_and_preserves_each_class_fifo() {
        let mut queue = PeerSendQueue::new(20, 2, 8, 4, NodeId(u32::MAX));
        assert_eq!(queue.peer_resident_capacity, 10);
        assert_eq!(queue.peer_non_control_resident_capacity, 8);
        assert_eq!(queue.peer_active_capacity, 8);
        for sequence in 0..8 {
            queue.push(NodeId(1), sequence, false);
        }
        assert!(!queue.can_accept(NodeId(1), false));
        assert!(queue.can_accept(NodeId(1), true));
        queue.push(NodeId(1), 99, true);
        assert_eq!(queue.pop_ready(), Some((NodeId(1), 99, true)));
        for expected in 0..6 {
            assert_eq!(queue.pop_ready(), Some((NodeId(1), expected, false)));
        }
        assert_eq!(queue.pop_ready(), None);
        for expected in 6..8 {
            queue.complete(NodeId(1), false);
            assert_eq!(queue.pop_ready(), Some((NodeId(1), expected, false)));
        }
    }

    #[test]
    fn self_send_remains_serial_without_remote_ack_reservations() {
        let local = NodeId(1);
        let mut queue = PeerSendQueue::new(2, 1, 1, 0, NodeId(1));
        assert_eq!(queue.peer_non_control_resident_capacity, 2);
        queue.push(local, 1, true);
        queue.push(local, 2, true);
        assert_eq!(queue.pop_ready(), Some((local, 1, true)));
        assert_eq!(queue.pop_ready(), None);
        queue.complete(local, true);
        assert_eq!(queue.pop_ready(), Some((local, 2, true)));
    }

    #[test]
    fn local_classes_keep_global_order_and_blocked_peers_leave_ready_index() {
        let local = NodeId(9);
        let mut queue = PeerSendQueue::new(64, 4, 2, 1, local);
        for (item, control) in [(1, false), (2, true), (3, false)] {
            queue.push(local, item, control);
        }
        for (item, control) in [(1, false), (2, true), (3, false)] {
            assert_eq!(queue.pop_ready(), Some((local, item, control)));
            assert!(queue.pop_ready().is_none());
            queue.complete(local, control);
        }
        for peer in [NodeId(1), NodeId(2), NodeId(3)] {
            queue.push(peer, 1, false);
            queue.block(peer, false);
        }
        assert!(queue.ready.is_empty());
        queue.unblock(NodeId(2), false);
        assert_eq!(queue.ready.len(), 1);
        assert_eq!(queue.pop_ready(), Some((NodeId(2), 1, false)));
        assert!(queue.ready.is_empty());
    }

    #[test]
    fn reservation_backpressure_allows_control_then_resumes_normal_fifo() {
        let peer = NodeId(1);
        let other_peer = NodeId(2);
        let mut queue = PeerSendQueue::new(20, 2, 8, 4, NodeId(9));
        queue.push(peer, 1, false);
        queue.push(peer, 2, false);
        assert_eq!(queue.pop_ready(), Some((peer, 1, false)));
        queue.defer(peer, 1, false);
        queue.block(peer, false);

        queue.push(peer, 3, true);
        queue.push(peer, 4, true);
        queue.push(other_peer, 20, false);
        assert_eq!(queue.pop_ready(), Some((other_peer, 20, false)));
        queue.complete(other_peer, false);
        assert_eq!(queue.pop_ready(), Some((peer, 3, true)));
        queue.complete(peer, true);
        assert_eq!(queue.pop_ready(), Some((peer, 4, true)));
        queue.complete(peer, true);
        assert_eq!(queue.pop_ready(), None);

        queue.unblock(peer, false);
        assert_eq!(queue.pop_ready(), Some((peer, 1, false)));
        queue.complete(peer, false);
        assert_eq!(queue.pop_ready(), Some((peer, 2, false)));
        queue.complete(peer, false);
        assert_eq!(queue.pop_ready(), None);
    }

    #[test]
    fn reservation_backpressure_without_control_keeps_the_peer_blocked() {
        let peer = NodeId(1);
        let mut queue = PeerSendQueue::new(10, 1, 4, 1, NodeId(9));
        queue.push(peer, 1, false);
        queue.push(peer, 2, false);
        assert_eq!(queue.pop_ready(), Some((peer, 1, false)));
        queue.defer(peer, 1, false);
        queue.block(peer, false);

        assert_eq!(queue.pop_ready(), None);
        queue.unblock(peer, false);
        assert_eq!(queue.pop_ready(), Some((peer, 1, false)));
        queue.complete(peer, false);
        assert_eq!(queue.pop_ready(), Some((peer, 2, false)));
    }

    fn retryable_actions_for_burst(sends_per_peer: &[usize]) -> usize {
        let fanout_burst = sends_per_peer.iter().sum();
        let capacity = send_resident_capacity(fanout_burst).unwrap();
        let committee_n = sends_per_peer.len();
        let mut queue = PeerSendQueue::new(capacity, committee_n, 128, committee_n, NodeId(9));
        let mut retryable = 0;
        for (peer, sends) in sends_per_peer.iter().copied().enumerate() {
            for sequence in 0..sends {
                let peer = NodeId(u32::try_from(peer).unwrap());
                if queue.can_accept(peer, false) {
                    queue.push(peer, sequence, false);
                } else {
                    retryable += 1;
                }
            }
        }
        retryable
    }

    #[test]
    fn committee_reserve_leaves_bulk_capacity_at_twenty_one_nodes() {
        let mut queue = PeerSendQueue::new(
            send_resident_capacity(21 * 8).unwrap(),
            21,
            128,
            21,
            NodeId(1),
        );
        let peer = NodeId(2);
        assert_eq!(queue.peer_non_control_resident_capacity, 12);
        for item in 0..12 {
            assert!(queue.can_accept(peer, false));
            queue.push(peer, item, false);
        }
        assert!(!queue.can_accept(peer, false));
        assert!(queue.has_capacity());
        assert!(queue.can_accept(NodeId(3), false));
        assert!(queue.can_accept(peer, true));
        queue.push(peer, 99, true);
        for _ in 0..13 {
            let (_, _, control) = queue.pop_ready().unwrap();
            queue.complete(peer, control);
        }
        assert!(queue.can_accept(peer, false));
    }

    #[test]
    fn send_spool_headroom_accepts_balanced_and_uneven_bursts() {
        for sends_per_peer in [[128; 4], [6, 5, 5, 5]] {
            assert_eq!(retryable_actions_for_burst(&sends_per_peer), 0);
        }
    }

    #[test]
    fn content_collision_is_not_a_lane_fault() {
        assert!(super::is_content_collision(&::anyhow::anyhow!(
            ContentInsertError::Collision
        )));
        assert!(super::is_content_collision(&::anyhow::anyhow!(
            "one object reference resolved to different bytes"
        )));
        assert!(!super::is_content_collision(&::anyhow::anyhow!(
            ContentInsertError::Capacity
        )));
    }
}
