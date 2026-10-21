//! Minimal established-peer router over the authenticated mTLS adapter.

use std::{
    collections::{BTreeSet, VecDeque},
    io::{Error as IoError, ErrorKind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use consensus_api::ProtocolCodec;
use prost::Message;
use thiserror::Error;
use tokio::{
    sync::{Notify, oneshot},
    task::JoinHandle,
};
use types::{GenesisContext, Hash32, MessageAck, NodeId, SessionId, TxGossipResult};
use wire::ConnectionPhase;

use crate::{
    AcceptedInbound, AuthenticatedFrameTransport, CanonicalProtocolSend, ControlEvent,
    DeferredTransactionCandidates, EstablishedHandshake, EstablishedSession, InboundEvent,
    PeerOutboundReceiver, PeerOutboundSender, SessionAuthenticator, StartupIgnore,
    StartupIgnoreDecision, SyncAuthenticator, SyncEvent, TransactionBatchLimits, TransportError,
    control_body, peer_outbound_queue, transaction_result_batch_body,
};

const FRAME_WRITE_BASE_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_WRITE_MAX_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_WRITE_MIN_BYTES_PER_SECOND: usize = 64 * 1024;

/// Shared network CPU budget; bulky work leaves one slot for bounded control frames.
#[derive(Debug)]
pub struct PeerCpuSlots {
    all: Arc<tokio::sync::Semaphore>,
    bulk: Arc<tokio::sync::Semaphore>,
}

impl PeerCpuSlots {
    #[must_use]
    pub fn new(workers: usize) -> Self {
        let workers = workers.max(1);
        Self {
            all: Arc::new(tokio::sync::Semaphore::new(workers)),
            bulk: Arc::new(tokio::sync::Semaphore::new(
                workers.saturating_sub(1).max(1),
            )),
        }
    }

    pub(crate) async fn acquire_owned(
        self: Arc<Self>,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        Arc::clone(&self.all).acquire_owned().await
    }

    pub(crate) async fn bulk_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        Arc::clone(&self.bulk).acquire_owned().await
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.all.available_permits()
    }
}

/// Maximum unacknowledged transaction batches per peer in either direction.
// shortcut: fixed receive window; negotiate peer credits before raising it.
pub const MAX_TRANSACTION_GOSSIP_WINDOW: usize = 4;

struct ProtocolDispatchQueue {
    capacity: usize,
    state: Mutex<ProtocolDispatchState>,
    ready: Notify,
}

#[derive(Default)]
struct ProtocolDispatchState {
    closed: bool,
    resident: usize,
    waiting: VecDeque<(InboundEvent, Option<Box<dyn RegisteredProtocolIngress>>)>,
}

impl ProtocolDispatchQueue {
    fn new(capacity: usize) -> Self {
        debug_assert!(capacity > 0);
        Self {
            capacity,
            state: Mutex::new(ProtocolDispatchState::default()),
            ready: Notify::new(),
        }
    }

    fn try_push(
        &self,
        event: InboundEvent,
        registration: Option<Box<dyn RegisteredProtocolIngress>>,
    ) -> Result<(), TransportError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(TransportError::QueueClosed);
        }
        if state.resident == self.capacity {
            return Err(TransportError::QueueFull);
        }
        state.waiting.push_back((event, registration));
        state.resident += 1;
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    async fn pop_ready(
        &self,
    ) -> Option<(InboundEvent, Option<Box<dyn RegisteredProtocolIngress>>)> {
        loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (ready, closed) = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (state.waiting.pop_front(), state.closed)
            };
            if let Some(ready) = ready {
                return Some(ready);
            }
            if closed {
                return None;
            }
            notified.await;
        }
    }

    fn complete(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.resident = state
            .resident
            .checked_sub(1)
            .expect("active protocol event is resident");
    }

    fn close(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        drop(state);
        self.ready.notify_waiters();
    }
}

#[cfg(test)]
mod protocol_dispatch_tests {
    use super::*;

    #[tokio::test]
    async fn bulk_cpu_budget_leaves_control_capacity_and_releases_on_cancellation() {
        for workers in [1, 2, 4] {
            let slots = Arc::new(PeerCpuSlots::new(workers));
            let mut busy = Vec::new();
            for _ in 0..workers.saturating_sub(1).max(1) {
                busy.push((
                    slots.bulk_permit().await.unwrap(),
                    slots.clone().acquire_owned().await.unwrap(),
                ));
            }
            let mut blocked = Box::pin(slots.bulk_permit());
            tokio::select! {
                _ = &mut blocked => panic!("bulky work exceeded its reserved budget"),
                () = tokio::task::yield_now() => {}
            }
            if workers > 1 {
                let control =
                    tokio::time::timeout(Duration::from_secs(1), slots.clone().acquire_owned())
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(slots.available_permits(), 0);
                drop(control);
            }
            drop(blocked);
            drop(busy);
            assert_eq!(slots.available_permits(), workers);
            let _bulk = slots.bulk_permit().await.unwrap();
            let _cpu = slots.clone().acquire_owned().await.unwrap();
        }
    }

    #[tokio::test]
    async fn protocol_fifo_counts_active_and_waiting_against_the_resident_bound() {
        let dispatch = Arc::new(ProtocolDispatchQueue::new(4));
        for index in 1..=4 {
            dispatch
                .try_push(
                    InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: index })),
                    None,
                )
                .unwrap();
        }
        let (first, _) = dispatch.pop_ready().await.unwrap();
        assert!(matches!(
            first,
            InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 1 }))
        ));
        assert!(matches!(
            dispatch.try_push(
                InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 5 })),
                None
            ),
            Err(TransportError::QueueFull)
        ));
        dispatch.complete();
        dispatch
            .try_push(
                InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 5 })),
                None,
            )
            .unwrap();
        for expected in 2..=5 {
            assert!(matches!(
                dispatch.pop_ready().await.unwrap().0,
                InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce }))
                    if nonce == expected
            ));
            dispatch.complete();
        }
        dispatch.close();
        assert!(dispatch.pop_ready().await.is_none());
    }
}

/// Shared owner of the protocol-independent strict codec selected by the
/// dynamic registry.
pub trait ProtocolCodecProvider: Send + Sync + 'static {
    /// Borrows the immutable strict codec.
    fn codec(&self) -> &dyn ProtocolCodec;
}

impl<T> ProtocolCodecProvider for T
where
    T: ProtocolCodec + 'static,
{
    fn codec(&self) -> &dyn ProtocolCodec {
        self
    }
}

/// Owns the host's arrival timestamp and ingress barrier until verified dispatch.
/// Dropping a rejected, cancelled or stale frame releases the reservation.
#[async_trait]
pub trait RegisteredProtocolIngress: Send {
    /// Submits only after transport authentication and strict codec validation.
    /// # Errors
    /// Returns retry feedback or a terminal host rejection.
    async fn accept(
        self: Box<Self>,
        protocol: crate::AuthenticatedProtocol,
    ) -> Result<(), PeerIngressError>;
}

/// A bounded host-facing sink for fully validated established-session input.
///
/// Implementations normally route protocol input to the consensus host and
/// transaction candidates to the admission pool. Refused protocol admission
/// sends explicit retry feedback and releases the dispatch slot. Other sink
/// rejections and protocol dispatch saturation are terminal for the session.
#[async_trait]
pub trait PeerIngress: Send + Sync + 'static {
    /// Reserves arrival before a complete frame waits for CPU verification.
    /// Transport-only sinks may omit a host ingress barrier.
    /// # Errors
    /// Rejects input if its host cannot reserve the current lifecycle.
    async fn register_protocol(
        &self,
    ) -> Result<Option<Box<dyn RegisteredProtocolIngress>>, PeerIngressError> {
        Ok(None)
    }

    /// Accepts one authenticated event. Protocol input and transaction
    /// candidates use separate FIFOs, while control and synchronization stay
    /// ordered on the reader without waiting for either.
    async fn accept(
        &self,
        remote_node_id: NodeId,
        session_id: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError>;

    /// Observes a terminal reader, writer, or host-ingress failure.
    async fn disconnected(&self, _remote_node_id: NodeId) {}
}

/// A host-ingress rejection, or a retry which keeps the session available.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PeerIngressError {
    #[error("peer ingress rejected input: {0}")]
    Rejected(&'static str),
    #[error("peer ingress needs sender retry")]
    Retry,
}

/// Immutable construction inputs for one already-handshaken peer session.
pub struct PeerSessionConfig {
    /// Trusted chain and committee domain.
    pub genesis: Arc<GenesisContext>,
    /// Result of the four-step signed handshake on this same TLS stream.
    pub handshake: EstablishedHandshake,
    /// Protocol authenticator bound to the same local and remote identities.
    pub authenticator: SessionAuthenticator,
    /// Selected protocol's strict opaque codec.
    pub codec: Arc<dyn ProtocolCodecProvider>,
    /// Node-wide CPU bound, shared across sessions and retained by running jobs.
    pub cpu_slots: Arc<PeerCpuSlots>,
    /// Transaction coalescing limits.
    pub transaction_batch_limits: TransactionBatchLimits,
    /// Maximum complete frame bytes enforced by the TLS adapter.
    pub max_frame_bytes: usize,
    /// Total per-peer outbound frame capacity, divided into reserved priority,
    /// synchronization and transaction-data lanes.
    pub outbound_queue_bound: usize,
    /// Local exact-SEND ACK window and authenticated protocol resident bound.
    /// One FIFO worker drains this complete window; excess input terminates the
    /// session without an admission ACK.
    pub max_pending_protocol_sends_per_peer: usize,
    /// Shared node-wide Debug startup filter. Normal operation uses
    /// `StartupIgnore::default()`.
    pub startup_ignore: StartupIgnore,
}

impl core::fmt::Debug for PeerSessionConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PeerSessionConfig")
            .field("handshake", &self.handshake)
            .field("transaction_batch_limits", &self.transaction_batch_limits)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("outbound_queue_bound", &self.outbound_queue_bound)
            .field(
                "max_pending_protocol_sends_per_peer",
                &self.max_pending_protocol_sends_per_peer,
            )
            .field("startup_ignore", &self.startup_ignore)
            .finish_non_exhaustive()
    }
}

/// Cloneable, non-blocking sender for one authenticated remote peer.
#[derive(Clone)]
pub struct RemotePeerSender {
    remote_node_id: NodeId,
    session_id: SessionId,
    queue: PeerOutboundSender,
    authenticator: SessionAuthenticator,
    max_transaction_bytes: usize,
    max_transaction_results: usize,
    transaction_batch_limits: TransactionBatchLimits,
    sync_authenticator: SyncAuthenticator,
    ready: Arc<AtomicBool>,
    received_payloads: Arc<Mutex<ReceivedPayloads>>,
    protocol_writes: Arc<FrameWriteTracker>,
    protocol_data_writes: Arc<FrameWriteTracker>,
    candidate_writes: Arc<FrameWriteTracker>,
    sync_writes: Arc<FrameWriteTracker>,
}

struct ReceivedPayloads {
    hashes: BTreeSet<Hash32>,
    order: VecDeque<Hash32>,
    capacity: usize,
}

impl ReceivedPayloads {
    fn new(capacity: usize) -> Self {
        Self {
            hashes: BTreeSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    fn insert(&mut self, hash: Hash32) {
        if self.hashes.contains(&hash) {
            return;
        }
        if self.order.len() == self.capacity {
            self.hashes
                .remove(&self.order.pop_front().expect("received payload FIFO"));
        }
        self.hashes.insert(hash);
        self.order.push_back(hash);
    }
}

/// Session-bound proof that one queued frame reached the authenticated stream
/// writer.
///
/// Queue admission alone never completes the receipt. The receipt resolves as
/// written only after the TLS write and flush finish; session teardown resolves
/// every remaining receipt as closed.
#[derive(Clone)]
pub struct FrameWriteReceipt {
    token: u64,
    completed: Arc<Notify>,
    tracker: Arc<FrameWriteTracker>,
}

impl core::fmt::Debug for FrameWriteReceipt {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("FrameWriteReceipt")
            .field("token", &self.token)
            .field("written", &self.is_written())
            .finish_non_exhaustive()
    }
}

impl FrameWriteReceipt {
    /// Whether the unique session writer completed this frame's TLS write and
    /// flush. Queue admission alone never makes a receipt complete.
    #[must_use]
    pub fn is_written(&self) -> bool {
        self.tracker.completed.load(Ordering::Acquire) >= self.token
    }

    /// Waits until the frame is written or its authenticated session ends.
    ///
    /// # Errors
    ///
    /// Returns `QueueClosed` when the session ends before this frame is fully
    /// written and flushed.
    pub async fn wait_for_write(&self) -> Result<(), TransportError> {
        loop {
            let completed = self.completed.notified();
            let closed = self.tracker.closed_changed.notified();
            tokio::pin!(completed, closed);
            completed.as_mut().enable();
            closed.as_mut().enable();
            if self.is_written() {
                return Ok(());
            }
            if self.tracker.closed.load(Ordering::Acquire) {
                return Err(TransportError::QueueClosed);
            }
            tokio::select! {
                () = completed => {}
                () = closed => {}
            }
        }
    }

    /// Waits for the authenticated session that owned this receipt to end.
    pub async fn wait_for_session_close(&self) {
        loop {
            let closed = self.tracker.closed_changed.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.tracker.closed.load(Ordering::Acquire) {
                return;
            }
            closed.await;
        }
    }
}

#[derive(Debug)]
struct FrameWriteTracker {
    state: Mutex<FrameWriteState>,
    completed: AtomicU64,
    closed: AtomicBool,
    closed_changed: Notify,
}

#[derive(Debug)]
struct FrameWriteState {
    next_token: u64,
    pending: VecDeque<(u64, Arc<Notify>)>,
}

impl FrameWriteTracker {
    fn new() -> Self {
        Self {
            state: Mutex::new(FrameWriteState {
                // Zero is reserved as the initial completed watermark.
                next_token: 1,
                pending: VecDeque::new(),
            }),
            completed: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            closed_changed: Notify::new(),
        }
    }

    fn try_enqueue(
        self: &Arc<Self>,
        enqueue: impl FnOnce() -> Result<(), TransportError>,
    ) -> Result<FrameWriteReceipt, TransportError> {
        // Enqueue and lane-local FIFO correlation are one small critical
        // section. The writer takes the same lock only after the frame has
        // been flushed, so it cannot observe a tracked body without its token.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::QueueClosed);
        }
        let token = state.next_token;
        let next_token = token
            .checked_add(1)
            .ok_or(TransportError::SequenceExhausted)?;
        let completed = Arc::new(Notify::new());
        state.pending.push_back((token, Arc::clone(&completed)));
        if let Err(error) = enqueue() {
            let removed = state
                .pending
                .pop_back()
                .map(|(pending_token, _)| pending_token);
            debug_assert_eq!(removed, Some(token));
            return Err(error);
        }
        state.next_token = next_token;
        Ok(FrameWriteReceipt {
            token,
            completed,
            tracker: Arc::clone(self),
        })
    }

    fn complete_next(&self) -> Result<(), TransportError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::QueueClosed);
        }
        let (token, completed) = state.pending.pop_front().ok_or(TransportError::Domain(
            "frame writer completion without queued receipt",
        ))?;
        self.completed.store(token, Ordering::Release);
        completed.notify_waiters();
        Ok(())
    }

    fn close(&self) {
        // Teardown and the independent writer serialize the final watermark:
        // a receipt reported closed cannot later become written.
        let _state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.closed_changed.notify_waiters();
        }
    }
}

struct FrameWriteLifecycle {
    protocol: Arc<FrameWriteTracker>,
    protocol_data: Arc<FrameWriteTracker>,
    candidate: Arc<FrameWriteTracker>,
    sync: Arc<FrameWriteTracker>,
}

impl Drop for FrameWriteLifecycle {
    fn drop(&mut self) {
        self.protocol.close();
        self.protocol_data.close();
        self.candidate.close();
        self.sync.close();
    }
}

impl core::fmt::Debug for RemotePeerSender {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RemotePeerSender")
            .field("remote_node_id", &self.remote_node_id)
            .field("ready", &self.is_ready())
            .finish_non_exhaustive()
    }
}

impl RemotePeerSender {
    /// The authenticated peer supplied these exact relayable bytes in this session.
    /// Sidecars remain deliverable even when the peer already owns the payload.
    #[must_use]
    pub fn knows_relay_payload(&self, send: &CanonicalProtocolSend) -> bool {
        self.is_ready()
            && !self.protocol_writes.closed.load(Ordering::Acquire)
            && send.relay_payload_hash().is_some_and(|hash| {
                self.received_payloads
                    .lock()
                    .is_ok_and(|received| received.hashes.contains(&hash))
            })
    }
    /// Remote committee identity for routing and completion correlation.
    #[must_use]
    pub const fn remote_node_id(&self) -> NodeId {
        self.remote_node_id
    }

    /// Authenticated handshake transcript identity for this exact connection.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Whether both authenticated loops are still alive.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Returns currently available transaction-data queue slots. A stopped
    /// session reports no capacity even if a stale sender clone remains.
    #[must_use]
    pub fn transaction_candidate_capacity(&self) -> usize {
        if self.is_ready() {
            self.queue.transaction_data_capacity()
        } else {
            0
        }
    }

    /// Waits for bounded capacity, then authenticates and queues one protocol
    /// message with a TLS-write receipt.
    ///
    /// The receipt distinguishes local queue admission from a frame that was
    /// actually written and flushed on this authenticated session.
    ///
    /// # Errors
    ///
    /// Returns exact authentication, framing, or closed failure.
    pub async fn send_protocol_tracked(
        &self,
        send: &CanonicalProtocolSend,
    ) -> Result<FrameWriteReceipt, TransportError> {
        self.ensure_ready()?;
        let large = send.is_large();
        let permit = self.queue.reserve_protocol(large).await?;
        let body = self.authenticator.protocol_body(send)?;
        self.ensure_ready()?;
        self.queue.validate_protocol(&body)?;
        let tracker = if large {
            &self.protocol_data_writes
        } else {
            &self.protocol_writes
        };
        tracker.try_enqueue(|| {
            permit.send(crate::session::QueuedBody {
                body,
                content: Some(send.shared_frame_content()),
                delta: send.use_delta(),
            });
            Ok(())
        })
    }

    /// Reserves queue capacity before obtaining a shared canonical batch.
    /// # Errors
    /// Returns validation, framing, full or closed failures without a receipt.
    pub fn try_send_transaction_candidates_with(
        &self,
        build: impl FnOnce(
            usize,
            TransactionBatchLimits,
        ) -> Result<crate::CanonicalTransactionBatch, TransportError>,
    ) -> Result<FrameWriteReceipt, TransportError> {
        self.ensure_ready()?;
        self.candidate_writes.try_enqueue(|| {
            self.queue.try_send_candidates_with(|| {
                let batch = build(self.max_transaction_bytes, self.transaction_batch_limits)?;
                self.ensure_ready()?;
                batch.queued_for(self.max_transaction_bytes, self.transaction_batch_limits)
            })
        })
    }

    /// Waits for reserved result/control capacity and queues one atomic result
    /// batch. Ordinary saturation remains connection-preserving backpressure.
    ///
    /// # Errors
    ///
    /// Returns an invalid-result, framing, or closed failure.
    pub async fn send_transaction_results(
        &self,
        results: &[TxGossipResult],
    ) -> Result<(), TransportError> {
        self.ensure_ready()?;
        self.queue
            .send(transaction_result_batch_body(
                results,
                self.max_transaction_results,
            )?)
            .await
    }

    /// Queues necessary transport control.
    ///
    /// # Errors
    ///
    /// Returns a control validation, framing, full, or closed failure.
    pub fn try_send_control(&self, event: &ControlEvent) -> Result<(), TransportError> {
        self.ensure_ready()?;
        self.queue.try_send(control_body(event)?)
    }

    /// Waits for reserved control/protocol capacity without closing a healthy
    /// session on temporary saturation.
    ///
    /// # Errors
    ///
    /// Returns a control validation, framing, or closed failure.
    pub async fn send_control(&self, event: &ControlEvent) -> Result<(), TransportError> {
        self.ensure_ready()?;
        self.queue.send(control_body(event)?).await
    }

    /// Validates the chain, peer direction, hashes, and trusted budgets before
    /// queueing one synchronization event.
    ///
    /// # Errors
    ///
    /// Returns a sync validation, framing, full, or closed failure.
    pub fn try_send_sync(&self, event: &SyncEvent) -> Result<FrameWriteReceipt, TransportError> {
        self.ensure_ready()?;
        self.sync_writes.try_enqueue(|| {
            self.queue.try_send_sync_with(|| {
                let body = self.sync_authenticator.outbound_body(event)?;
                self.ensure_ready()?;
                Ok(body)
            })
        })
    }

    fn ensure_ready(&self) -> Result<(), TransportError> {
        if self.is_ready() {
            Ok(())
        } else {
            Err(TransportError::QueueClosed)
        }
    }
}

/// Running reader/writer pair for one established remote validator.
pub struct PeerSessionHandle {
    sender: RemotePeerSender,
    active: Arc<AtomicBool>,
    activation: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
    task: Option<JoinHandle<Result<(), TransportError>>>,
}

impl core::fmt::Debug for PeerSessionHandle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PeerSessionHandle")
            .field("sender", &self.sender)
            .field(
                "finished",
                &self.task.as_ref().is_none_or(JoinHandle::is_finished),
            )
            .finish_non_exhaustive()
    }
}

impl PeerSessionHandle {
    /// Returns a cloneable sender for host SEND and gossip tasks.
    #[must_use]
    pub fn sender(&self) -> RemotePeerSender {
        self.sender.clone()
    }

    /// Allows the reader and writer to start after the host has installed the
    /// session sender in its peer registry.
    pub fn activate(&self) {
        if !self.active.swap(true, Ordering::AcqRel) {
            self.sender.ready.store(true, Ordering::Release);
            // There is exactly one activation waiter. `notify_one` retains a
            // permit when activation wins the race with the task's first poll.
            self.activation.notify_one();
        }
    }

    /// Waits for terminal disconnect or rejection.
    ///
    /// # Errors
    ///
    /// Returns the terminal transport error or Tokio task failure.
    pub async fn wait(mut self) -> Result<(), PeerSessionWaitError> {
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        let result = task.await;
        self.task = None;
        result??;
        Ok(())
    }

    /// Cancels both halves. Readiness is cleared before cancellation.
    pub fn abort(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.sender.ready.store(false, Ordering::Release);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Drop for PeerSessionHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Terminal result when joining a peer session task.
#[derive(Debug, Error)]
pub enum PeerSessionWaitError {
    /// Authenticated stream or validation failure.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Runtime task cancellation or panic.
    #[error("peer session task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Starts a unique writer and ordered authenticated reader on an established
/// mTLS connection.
///
/// The caller must use the handshake result produced on this same `transport`.
/// The returned session stays inactive until [`PeerSessionHandle::activate`]
/// is called. It is marked not-ready on EOF, I/O failure, invalid input, or
/// terminal host-ingress rejection, or protocol dispatch saturation.
///
/// # Errors
///
/// Returns an error for inconsistent session/batch/frame/queue configuration.
pub fn spawn_peer_session(
    transport: AuthenticatedFrameTransport,
    config: PeerSessionConfig,
    ingress: Arc<dyn PeerIngress>,
) -> Result<PeerSessionHandle, TransportError> {
    if config.max_pending_protocol_sends_per_peer == 0 {
        return Err(TransportError::Limit("protocol resident capacity"));
    }
    let remote_node_id = config.handshake.remote_node_id;
    let session_id = config.handshake.session_id;
    let session = EstablishedSession::new(
        Arc::clone(&config.genesis),
        config.handshake,
        config.authenticator.clone(),
        config.transaction_batch_limits,
        config.max_frame_bytes,
    )?;
    let frame_limits = session.frame_limits();
    let sync_authenticator = session.sync_authenticator();
    let (queue, receiver) =
        peer_outbound_queue(config.handshake, frame_limits, config.outbound_queue_bound)?;
    config.startup_ignore.arm_on_first_session();
    let startup_ignore = config.startup_ignore.clone();
    let response_sender = queue.clone();
    let ready = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicBool::new(false));
    let activation = Arc::new(Notify::new());
    let cancelled = Arc::new(AtomicBool::new(false));
    let writer_cancelled = Arc::clone(&cancelled);
    let protocol_writes = Arc::new(FrameWriteTracker::new());
    let protocol_data_writes = Arc::new(FrameWriteTracker::new());
    let candidate_writes = Arc::new(FrameWriteTracker::new());
    let sync_writes = Arc::new(FrameWriteTracker::new());
    let received_payloads = Arc::new(Mutex::new(ReceivedPayloads::new(
        config.max_pending_protocol_sends_per_peer.saturating_mul(4),
    )));
    let sender = RemotePeerSender {
        remote_node_id,
        session_id,
        queue,
        authenticator: config.authenticator,
        max_transaction_bytes: config
            .genesis
            .genesis
            .consensus_critical_limits
            .max_tx_bytes as usize,
        max_transaction_results: config.transaction_batch_limits.max_transactions,
        transaction_batch_limits: config.transaction_batch_limits,
        sync_authenticator,
        ready: Arc::clone(&ready),
        received_payloads: Arc::clone(&received_payloads),
        protocol_writes: Arc::clone(&protocol_writes),
        protocol_data_writes: Arc::clone(&protocol_data_writes),
        candidate_writes: Arc::clone(&candidate_writes),
        sync_writes: Arc::clone(&sync_writes),
    };
    let task_active = Arc::clone(&active);
    let task_activation = Arc::clone(&activation);
    // The unpolled future must own teardown too: abort can precede its first poll.
    let write_lifecycle = FrameWriteLifecycle {
        protocol: Arc::clone(&protocol_writes),
        protocol_data: Arc::clone(&protocol_data_writes),
        candidate: Arc::clone(&candidate_writes),
        sync: Arc::clone(&sync_writes),
    };
    let task = tokio::spawn(async move {
        let _write_lifecycle = write_lifecycle;
        while !task_active.load(Ordering::Acquire) {
            task_activation.notified().await;
        }
        let (mut reader, mut writer) = transport.into_split();
        let (candidate_sender, mut candidate_receiver) = tokio::sync::mpsc::channel::<
            DeferredTransactionCandidates,
        >(MAX_TRANSACTION_GOSSIP_WINDOW);
        let protocol_dispatch = Arc::new(ProtocolDispatchQueue::new(
            config.max_pending_protocol_sends_per_peer,
        ));
        let candidate_ingress = Arc::clone(&ingress);
        let protocol_ingress = Arc::clone(&ingress);
        let candidate_startup_ignore = startup_ignore.clone();
        let candidate_response_sender = response_sender.clone();
        let protocol_response_sender = response_sender.clone();
        let candidate_cpu_slots = Arc::clone(&config.cpu_slots);
        let candidate_loop = async move {
            while let Some(candidates) = candidate_receiver.recv().await {
                let bulk = candidate_cpu_slots
                    .bulk_permit()
                    .await
                    .map_err(|_| TransportError::QueueClosed)?;
                let permit = Arc::clone(&candidate_cpu_slots)
                    .acquire_owned()
                    .await
                    .map_err(|_| TransportError::QueueClosed)?;
                let event = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let _bulk = bulk;
                    candidates.decode()
                })
                .await
                .map_err(|_| TransportError::Domain("candidate decoder task"))??;
                match candidate_startup_ignore.apply(&event, &candidate_response_sender)? {
                    StartupIgnoreDecision::Forward => {
                        candidate_ingress
                            .accept(remote_node_id, session_id, event)
                            .await
                            .map_err(|_| TransportError::Domain("peer transaction ingress"))?;
                    }
                    StartupIgnoreDecision::AcknowledgeAndIgnore(_) => {
                        return Err(TransportError::Domain(
                            "protocol decision in transaction dispatch",
                        ));
                    }
                    StartupIgnoreDecision::Ignored => {}
                    StartupIgnoreDecision::Terminate(error) => return Err(error),
                }
            }
            Err::<(), TransportError>(TransportError::QueueClosed)
        };
        let dispatch = Arc::clone(&protocol_dispatch);
        let protocol_loop = async move {
            while let Some((event, registration)) = dispatch.pop_ready().await {
                let InboundEvent::Protocol(protocol) = &event else {
                    return Err(TransportError::Domain("protocol dispatch event"));
                };
                let message_id = Hash32(protocol.message_id.0);
                // Receipt proves peer ownership before host admission can publish a relay.
                if protocol.relay_payload
                    && let Ok(mut received) = received_payloads.lock()
                {
                    received.insert(protocol.message.core.payload_hash);
                }
                let admitted = if let Some(registration) = registration {
                    let InboundEvent::Protocol(protocol) = event else {
                        unreachable!()
                    };
                    registration.accept(protocol).await
                } else {
                    protocol_ingress
                        .accept(remote_node_id, session_id, event)
                        .await
                };
                let retry = match admitted {
                    Ok(()) => false,
                    Err(PeerIngressError::Retry) => true,
                    Err(PeerIngressError::Rejected(_)) => {
                        return Err(TransportError::Domain("peer host ingress"));
                    }
                };
                protocol_response_sender
                    .send(control_body(&ControlEvent::MessageAck(MessageAck {
                        message_id,
                        retry,
                    }))?)
                    .await?;
                dispatch.complete();
            }
            Ok::<(), TransportError>(())
        };
        let reader_loop = async {
            let mut session = Some(session);
            let mut frames_since_yield = 0_u8;
            loop {
                let frame = reader
                    .recv_connection_frame(ConnectionPhase::Established, frame_limits)
                    .await?
                    .ok_or(TransportError::IoClosed)?;
                // A final fragment can contain a protocol body; reserve before
                // reassembly/verification and release immediately for other kinds.
                let complete = match frame.body.as_ref() {
                    Some(wire::ConnectionBody::Session(frame)) => match frame.body.as_ref() {
                        Some(wire::SessionBody::Protocol(_)) => true,
                        Some(wire::SessionBody::Fragment(part)) => {
                            u64::from(part.offset) + part.body_bytes.len() as u64
                                == u64::from(part.total_bytes)
                        }
                        _ => false,
                    },
                    _ => false,
                };
                let registration = if complete {
                    ingress
                        .register_protocol()
                        .await
                        .map_err(|_| TransportError::Domain("peer ingress registration"))?
                } else {
                    None
                };
                let mut current = session
                    .take()
                    .ok_or(TransportError::Domain("missing session decoder"))?;
                // Incomplete small fragments only validate framing and copy bytes.
                // Full decoding and authentication still use bounded CPU slots.
                let inline = matches!(frame.body.as_ref(),
                    Some(wire::ConnectionBody::Session(session))
                        if matches!(session.body.as_ref(), Some(wire::SessionBody::Fragment(part))
                            if part.body_bytes.len() <= crate::multiplex::MESSAGE_QUANTUM
                                && u64::from(part.offset) + (part.body_bytes.len() as u64)
                                    < u64::from(part.total_bytes)));
                let (returned, accepted) = if inline {
                    if current.accept_inbound_frame(frame)?.is_some() {
                        return Err(TransportError::Domain("inline fragment completed"));
                    }
                    (current, Ok(AcceptedInbound::Pending))
                } else {
                    let bulk = if frame_needs_bulk_cpu(&frame) {
                        Some(
                            config
                                .cpu_slots
                                .bulk_permit()
                                .await
                                .map_err(|_| TransportError::QueueClosed)?,
                        )
                    } else {
                        None
                    };
                    let permit = Arc::clone(&config.cpu_slots)
                        .acquire_owned()
                        .await
                        .map_err(|_| TransportError::QueueClosed)?;
                    let codec = Arc::clone(&config.codec);
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let _bulk = bulk;
                        let accepted =
                            current.accept_inbound_deferred_candidates(frame, codec.codec());
                        (current, accepted)
                    })
                    .await
                    .map_err(|_| TransportError::Domain("peer decoder task"))?
                };
                session = Some(returned);
                let accepted = accepted?;
                let registration =
                    if matches!(&accepted, AcceptedInbound::Event(InboundEvent::Protocol(_))) {
                        registration
                    } else {
                        // A final SYNC/transaction fragment shares this path but
                        // must not hold the consensus barrier while its sink runs.
                        drop(registration);
                        None
                    };
                match accepted {
                    AcceptedInbound::Pending => {}
                    AcceptedInbound::TransactionCandidates(candidates) => {
                        match candidate_sender.try_send(candidates) {
                            // Keep reading the shared ordered stream without decoding
                            // another inner batch when admission is full. The buffer holds
                            // the entire sender window, even before candidate_loop polls.
                            // Excess traffic (including timed-out retransmissions) remains
                            // bounded and unacknowledged for the sender's retry policy.
                            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                return Err(TransportError::QueueClosed);
                            }
                        }
                    }
                    AcceptedInbound::Event(event) => {
                        match startup_ignore.apply(&event, &response_sender)? {
                            StartupIgnoreDecision::Forward
                                if matches!(event, InboundEvent::Protocol(_)) =>
                            {
                                // Never wait here: control and SYNC retain their
                                // independent reader path. Saturation ends the session,
                                // leaving the consumed frame unacknowledged for exact resend.
                                protocol_dispatch.try_push(event, registration)?;
                            }
                            StartupIgnoreDecision::Forward => {
                                ingress
                                    .accept(remote_node_id, session_id, event)
                                    .await
                                    .map_err(|_| TransportError::Domain("peer host ingress"))?;
                            }
                            StartupIgnoreDecision::AcknowledgeAndIgnore(acknowledgement) => {
                                drop(registration);
                                // Debug fault injection discards only after its ACK owns
                                // bounded control-lane capacity. A saturated priority
                                // lane therefore backpressures instead of silently
                                // turning the intended loss into a later retransmission.
                                response_sender
                                    .send(control_body(&ControlEvent::MessageAck(acknowledgement))?)
                                    .await?;
                            }
                            StartupIgnoreDecision::Ignored => {}
                            StartupIgnoreDecision::Terminate(error) => return Err(error),
                        }
                    }
                }
                frames_since_yield = frames_since_yield.saturating_add(1);
                if frames_since_yield == 32 {
                    frames_since_yield = 0;
                    tokio::task::yield_now().await;
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), TransportError>(())
        };
        let (writer_shutdown, writer_shutdown_receiver) = oneshot::channel();
        let encoder_slots = Arc::clone(&config.cpu_slots);
        // A reader's synchronous codec work must not prevent the writer from
        // being polled on another runtime worker. The set aborts it on teardown.
        let mut writers = tokio::task::JoinSet::new();
        writers.spawn(async move {
            write_peer_frames(
                &mut writer,
                receiver,
                frame_limits,
                [
                    &protocol_writes,
                    &protocol_data_writes,
                    &candidate_writes,
                    &sync_writes,
                ],
                writer_shutdown_receiver,
                writer_cancelled,
                encoder_slots,
            )
            .await
        });
        let result = {
            let writer_loop = async {
                writers
                    .join_next()
                    .await
                    .ok_or(TransportError::QueueClosed)?
                    .map_err(|_| TransportError::Domain("peer writer task"))?
            };
            tokio::pin!(candidate_loop, protocol_loop, reader_loop, writer_loop);
            tokio::select! {
                value = &mut reader_loop => match value {
                    Err(TransportError::QueueFull) => {
                        ready.store(false, Ordering::Release);
                        protocol_dispatch.close();
                        tokio::select! {
                            value = &mut protocol_loop => match value {
                                Ok(()) => {
                                    let _ = writer_shutdown.send(());
                                    match (&mut writer_loop).await {
                                        Ok(()) => Err(TransportError::QueueFull),
                                        Err(error) => Err(error),
                                    }
                                }
                                Err(error) => Err(error),
                            },
                            value = &mut writer_loop => value,
                        }
                    }
                    value => value,
                },
                value = &mut writer_loop => value,
                value = &mut candidate_loop => value,
                value = &mut protocol_loop => value,
            }
        };
        writers.abort_all();
        ready.store(false, Ordering::Release);
        ingress.disconnected(remote_node_id).await;
        result
    });
    Ok(PeerSessionHandle {
        sender,
        active,
        activation,
        cancelled,
        task: Some(task),
    })
}

fn frame_needs_bulk_cpu(frame: &wire::ConnectionFrame) -> bool {
    match frame.body.as_ref() {
        Some(wire::ConnectionBody::Session(session)) => match session.body.as_ref() {
            Some(wire::SessionBody::Fragment(fragment)) => {
                fragment.total_bytes as usize > crate::multiplex::MESSAGE_QUANTUM
                    || fragment.decoded_bytes as usize > crate::multiplex::MESSAGE_QUANTUM
            }
            Some(body) => body.encoded_len() > crate::multiplex::MESSAGE_QUANTUM,
            None => false,
        },
        _ => false,
    }
}

async fn write_peer_frames(
    writer: &mut crate::AuthenticatedFrameWriter,
    mut receiver: PeerOutboundReceiver,
    frame_limits: crate::FrameLimits,
    trackers: [&FrameWriteTracker; 4],
    mut shutdown: oneshot::Receiver<()>,
    cancelled: Arc<AtomicBool>,
    cpu_slots: Arc<PeerCpuSlots>,
) -> Result<(), TransportError> {
    let mut draining = false;
    let mut frames = Vec::with_capacity(16);
    let mut completions = Vec::with_capacity(16);
    loop {
        let frame = if draining {
            receiver.recv_with_cpu_slots(&cpu_slots).await?
        } else {
            tokio::select! {
                value = receiver.recv_with_cpu_slots(&cpu_slots) => value?,
                value = &mut shutdown => match value {
                    Ok(()) => {
                        receiver.close();
                        draining = true;
                        continue;
                    }
                    Err(_) => return Err(TransportError::QueueClosed),
                },
            }
        };
        let Some(frame) = frame else {
            return if draining {
                Ok(())
            } else {
                Err(TransportError::QueueClosed)
            };
        };
        if cancelled.load(Ordering::Acquire) {
            return Err(TransportError::QueueClosed);
        }
        completions.extend(receiver.take_write_completion());
        let mut deadline = receiver.write_deadline().unwrap_or_else(|| {
            tokio::time::Instant::now() + frame_write_timeout(frame.encoded_len())
        });
        let mut bytes = frame.encoded_len();
        let mut priority = priority_frame(&frame);
        frames.push(frame);
        // Never wait to form a batch or prepare a bulk body after a priority frame.
        while frames.len() < 16 && bytes < 64 * 1024 {
            let frame = match if priority {
                receiver.try_recv_priority()
            } else {
                receiver.try_recv_prepared()
            } {
                Ok(Some(frame)) => frame,
                Ok(None) | Err(TransportError::QueueClosed) => break,
                Err(error) => return Err(error),
            };
            priority = priority_frame(&frame);
            bytes += frame.encoded_len();
            deadline = deadline.min(receiver.write_deadline().unwrap_or_else(|| {
                tokio::time::Instant::now() + frame_write_timeout(frame.encoded_len())
            }));
            completions.extend(receiver.take_write_completion());
            frames.push(frame);
        }
        if cancelled.load(Ordering::Acquire) {
            return Err(TransportError::QueueClosed);
        }
        tokio::time::timeout_at(
            deadline,
            writer.send_connection_frames(&frames, ConnectionPhase::Established, frame_limits),
        )
        .await
        .map_err(|_| {
            TransportError::Io(IoError::new(
                ErrorKind::TimedOut,
                "established peer frame write timed out",
            ))
        })??;
        for completion in completions.drain(..) {
            use crate::multiplex::WriteCompletion;
            let index = match completion {
                WriteCompletion::Protocol => 0,
                WriteCompletion::ProtocolData => 1,
                WriteCompletion::Candidates => 2,
                WriteCompletion::Sync => 3,
            };
            trackers[index].complete_next()?;
        }
        frames.clear();
    }
}

fn priority_frame(frame: &wire::ConnectionFrame) -> bool {
    match &frame.body {
        Some(wire::ConnectionBody::Session(session)) => session
            .body
            .as_ref()
            .is_some_and(|body| crate::multiplex::lane(body) == 0),
        _ => true,
    }
}

pub(crate) fn frame_write_timeout(encoded_bytes: usize) -> Duration {
    let transfer_seconds = encoded_bytes
        .div_ceil(FRAME_WRITE_MIN_BYTES_PER_SECOND)
        .max(1);
    FRAME_WRITE_BASE_TIMEOUT
        .saturating_add(Duration::from_secs(
            u64::try_from(transfer_seconds).unwrap_or(u64::MAX),
        ))
        .min(FRAME_WRITE_MAX_TIMEOUT)
}

#[cfg(test)]
mod frame_write_tracker_tests {
    use super::*;

    #[test]
    fn received_payloads_are_bounded_and_new_sessions_forget_them() {
        let mut received = ReceivedPayloads::new(2);
        let first = Hash32([1; 32]);
        received.insert(first);
        received.insert(first);
        received.insert(Hash32([2; 32]));
        assert_eq!(received.order.len(), 2);
        received.insert(Hash32([3; 32]));
        assert!(!received.hashes.contains(&first));
        assert_eq!(received.hashes.len(), 2);
        assert!(ReceivedPayloads::new(2).hashes.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn completion_wakes_only_its_receipt_until_session_close() {
        let tracker = Arc::new(FrameWriteTracker::new());
        let first = tracker.try_enqueue(|| Ok(())).unwrap();
        let second = tracker.try_enqueue(|| Ok(())).unwrap();
        let unfinished = tracker.try_enqueue(|| Ok(())).unwrap();
        let session_closed = first.wait_for_session_close();
        tokio::pin!(session_closed);

        {
            let second_completed = second.completed.notified();
            tokio::pin!(second_completed);
            second_completed.as_mut().enable();
            tracker.complete_next().unwrap();
            tokio::select! {
                biased;
                () = &mut second_completed => panic!("another token completion woke this receipt"),
                () = std::future::ready(()) => {}
            }
        }
        tokio::select! {
            biased;
            () = &mut session_closed => panic!("frame completion woke the session-close waiter"),
            () = std::future::ready(()) => {}
        }
        first.wait_for_write().await.unwrap();

        let second_clone = second.clone();
        let second_wait = second_clone.wait_for_write();
        tokio::pin!(second_wait);
        tokio::select! {
            biased;
            result = &mut second_wait => panic!("second receipt completed early: {result:?}"),
            () = std::future::ready(()) => {}
        }
        tracker.complete_next().unwrap();
        second_wait.await.unwrap();
        second.wait_for_write().await.unwrap();

        tracker.close();
        session_closed.await;
        assert!(matches!(
            unfinished.wait_for_write().await,
            Err(TransportError::QueueClosed)
        ));
        assert!(matches!(
            tracker.complete_next(),
            Err(TransportError::QueueClosed)
        ));
        assert!(!unfinished.is_written());
        first.wait_for_write().await.unwrap();
        second.wait_for_write().await.unwrap();
    }
}
