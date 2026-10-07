//! Minimal authenticated multi-validator transport composition.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{GossipCoalescer, GossipConfig, GossipDisposition, GossipError, GossipRetryCursor};
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use consensus_api::{ProtocolCodec, ProtocolVerifierBundle};
use runtime_transport::{
    AuthenticatedFrameTransport, AuthenticatedProtocol, ControlEvent, FrameWriteReceipt,
    HandshakeParty, InboundEvent, MtlsFrameListener, PeerIngress, PeerIngressError,
    PeerSessionConfig, ProtocolCodecProvider, ReassembledSync, RemotePeerSender,
    SessionAuthenticator, StartupIgnore, SyncByteBudget, SyncByteLease, SyncEvent, SyncReassembler,
    SyncResponsePlan, TransactionBatchLimits, TransportError, connect_mtls,
    drive_acceptor_handshake_from_claim, drive_dialer_handshake, receive_dial_hello_claim,
    spawn_peer_session, sync_control_max_bytes,
};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot},
    task::{JoinHandle, JoinSet},
};
use types::{
    BootId, ConsensusCriticalLimits, Hash32, NodeId, Ping, Pong, SessionId, SignedTransfer,
    SyncCancel, SyncComplete, SyncError, SyncObjectSelector, SyncRequestCore, SyncScope,
    TxGossipResult, TxGossipResultCode, TxId, Validate,
};

use crate::{
    config::{LoadedP2pConfig, LoadedPeerRoute, MAX_TRANSACTION_BATCH_ITEMS, ResourceLimits},
    runtime::{AdmissionFailure, AdmissionResult, GossipRescanPage, ValidatorRuntime},
};

const INITIAL_RECONNECT_DELAY: Duration = Duration::from_millis(50);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(2);
const STABLE_SESSION_WINDOW: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const GOSSIP_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const GOSSIP_RESCAN_MAX_BACKOFF: Duration = Duration::from_secs(1);
const GOSSIP_ACK_TIMEOUT: Duration = Duration::from_secs(1);
const GOSSIP_RESIDENT_BATCHES_PER_PEER: usize = 4;
const SYNC_FRAME_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const SYNC_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_VALIDATION_TIMEOUT: Duration = Duration::from_secs(30);
const SYNC_NETWORK_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_MIN_NETWORK_BYTES_PER_SECOND: u64 = 64 * 1024;
const SYNC_MAX_NETWORK_TIMEOUT: Duration = Duration::from_mins(5);
const SYNC_QUEUE_RETRY_DELAY: Duration = Duration::from_millis(1);
const FRAME_HEADROOM_BYTES: usize = 256 * 1024;
#[cfg(test)]
const TEST_GOSSIP_REGISTRATION: u64 = u64::MAX;

fn peer_frame_limits(limits: &ConsensusCriticalLimits) -> Result<(TransactionBatchLimits, usize)> {
    let max_transactions = usize::try_from(
        limits
            .max_transactions_per_block
            .min(MAX_TRANSACTION_BATCH_ITEMS),
    )?;
    let max_transaction_bytes = usize::try_from(limits.max_block_bytes)?;
    let maximum_transaction_batch_envelope = max_transactions
        .checked_mul(8)
        .and_then(|overhead| max_transaction_bytes.checked_add(overhead))
        .and_then(|bytes| bytes.checked_add(16))
        .context("P2P transaction batch envelope bound overflow")?;
    let maximum_transaction_result_bytes = max_transactions
        .checked_mul(40)
        .and_then(|bytes| bytes.checked_add(16))
        .context("P2P transaction result bound overflow")?;
    let largest_body = maximum_transaction_batch_envelope
        .max(maximum_transaction_result_bytes)
        .max(usize::try_from(limits.max_protocol_payload_bytes)?)
        .max(usize::try_from(limits.max_sync_chunk_bytes)?)
        .max(sync_control_max_bytes(limits)?);
    let max_frame_bytes = largest_body
        .checked_add(FRAME_HEADROOM_BYTES)
        .context("P2P frame bound overflow")?;
    ensure!(
        u32::try_from(max_frame_bytes).is_ok(),
        "P2P frame bound exceeds u32"
    );
    Ok((
        TransactionBatchLimits {
            max_transactions,
            max_transaction_bytes,
        },
        max_frame_bytes,
    ))
}

fn gossip_now() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn gossip_retry_delay(retry_attempt: u32) -> Duration {
    let shift = retry_attempt.saturating_sub(1).min(31);
    GOSSIP_RETRY_INTERVAL
        .saturating_mul(1_u32 << shift)
        .min(GOSSIP_RESCAN_MAX_BACKOFF)
}

fn sync_transfer_deadline(
    started_at: tokio::time::Instant,
    canonical_bytes: u64,
) -> Result<tokio::time::Instant> {
    ensure!(canonical_bytes > 0, "empty P2P sync response");
    let transfer_seconds = canonical_bytes.saturating_add(SYNC_MIN_NETWORK_BYTES_PER_SECOND - 1)
        / SYNC_MIN_NETWORK_BYTES_PER_SECOND;
    let window = SYNC_NETWORK_SETUP_TIMEOUT
        .saturating_add(Duration::from_secs(transfer_seconds))
        .min(SYNC_MAX_NETWORK_TIMEOUT);
    started_at
        .checked_add(window)
        .context("P2P sync transfer deadline overflow")
}

async fn hold_sync_bytes_until_write<F>(
    write: F,
    deadline: tokio::time::Instant,
    byte_lease: SyncByteLease,
) -> Result<()>
where
    F: Future<Output = std::result::Result<(), TransportError>> + Send + 'static,
{
    let mut write = Box::pin(write);
    if let Ok(result) = tokio::time::timeout_at(deadline, write.as_mut()).await {
        drop(byte_lease);
        return result.map_err(Into::into);
    }
    // The TLS writer cannot be cancelled without leaving already queued
    // canonical bytes resident. Detach only the receipt wait and keep the
    // global lease charged until the writer flushes the frame or session
    // teardown closes the receipt.
    tokio::spawn(async move {
        let _byte_lease = byte_lease;
        let _ = write.await;
    });
    Err(anyhow!("P2P sync response transfer deadline exceeded"))
}

async fn await_sync_completion(
    mut receiver: oneshot::Receiver<std::result::Result<ReassembledSync, String>>,
    progress: Arc<Notify>,
    validation_started: Arc<AtomicBool>,
    network_deadline: Arc<Mutex<Option<tokio::time::Instant>>>,
    idle_timeout: Duration,
    validation_timeout: Duration,
) -> Result<ReassembledSync> {
    loop {
        if validation_started.load(Ordering::Acquire) {
            return match tokio::time::timeout(validation_timeout, &mut receiver).await {
                Ok(Ok(Ok(response))) => Ok(response),
                Ok(Ok(Err(error))) => Err(anyhow!(error)),
                Ok(Err(_)) => Err(anyhow!("P2P sync response channel closed")),
                Err(_) => Err(anyhow!("P2P sync local validation timed out")),
            };
        }
        let hard_deadline = *network_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::select! {
            completion = &mut receiver => {
                return match completion {
                    Ok(Ok(response)) => Ok(response),
                    Ok(Err(error)) => Err(anyhow!(error)),
                    Err(_) => Err(anyhow!("P2P sync response channel closed")),
                };
            }
            () = progress.notified() => {}
            () = tokio::time::sleep(idle_timeout) => {
                if validation_started.load(Ordering::Acquire) {
                    continue;
                }
                return Err(anyhow!("P2P sync response made no progress"));
            }
            () = async {
                match hard_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                if validation_started.load(Ordering::Acquire) {
                    continue;
                }
                return Err(anyhow!("P2P sync network receive deadline exceeded"));
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ReconnectBackoff {
    next_delay: Duration,
}

impl ReconnectBackoff {
    const fn new() -> Self {
        Self {
            next_delay: INITIAL_RECONNECT_DELAY,
        }
    }

    fn next_delay_after(&mut self, reset: bool) -> Duration {
        if reset {
            self.next_delay = INITIAL_RECONNECT_DELAY;
        }
        let delay = self.next_delay;
        self.next_delay = delay.saturating_mul(2).min(MAX_RECONNECT_DELAY);
        delay
    }
}

#[derive(Clone)]
pub struct P2pHandle {
    inner: Arc<P2pRegistry>,
}

struct P2pRegistry {
    sessions: RwLock<BTreeMap<NodeId, RegisteredPeer>>,
    sessions_changed: Notify,
    next_registration: AtomicU64,
    established_peer_count: AtomicUsize,
    required_connected_remotes: usize,
    supervisor_alive: AtomicBool,
    supervisor_stopped: Notify,
    gossip: Mutex<GossipCoalescer>,
    gossip_flight_slots: Mutex<BTreeMap<NodeId, Arc<Mutex<GossipFlights>>>>,
    gossip_window: usize,
    gossip_wakeup: Notify,
    gossip_rescan_max_items: usize,
    gossip_rescan_max_bytes: usize,
    sync_limits: ConsensusCriticalLimits,
    inbound_sync_byte_budget: Arc<SyncByteBudget>,
    outbound_sync_byte_budget: Arc<SyncByteBudget>,
    max_sync_sessions: usize,
    sync_response_workers: Arc<Semaphore>,
    sync_validation_workers: Arc<Semaphore>,
    sync_response_peer_workers: Mutex<BTreeMap<NodeId, Arc<Semaphore>>>,
    pending_sync: Mutex<BTreeMap<(NodeId, Hash32), PendingSync>>,
    pending_protocol_acks: Mutex<BTreeMap<(NodeId, Hash32), PendingProtocolAcknowledgement>>,
    protocol_write_order: Mutex<BTreeMap<NodeId, ProtocolPeerWriteOrder>>,
    max_pending_protocol_acks_per_peer: usize,
    max_pending_non_control_acks_per_peer: AtomicUsize,
    control_send_reserve_configured: AtomicBool,
}

struct RegisteredPeer {
    registration: u64,
    sender: RemotePeerSender,
}

struct SessionRegistrationGuard {
    registry: P2pHandle,
    peer: NodeId,
    registration: u64,
}

impl SessionRegistrationGuard {
    fn new(registry: &P2pHandle, peer: NodeId, registration: u64) -> Self {
        Self {
            registry: registry.clone(),
            peer,
            registration,
        }
    }
}

impl Drop for SessionRegistrationGuard {
    fn drop(&mut self) {
        self.registry.remove(self.peer, self.registration);
    }
}

struct GossipAcknowledgement {
    sequence: u64,
    pending: BTreeSet<TxId>,
    rejected: bool,
    retry_attempt: u32,
    registration: u64,
}

struct ProtocolAcknowledgement {
    state: AtomicU64,
    changed: Notify,
}

struct PendingProtocolAcknowledgement {
    acknowledgement: Arc<ProtocolAcknowledgement>,
    users: usize,
}

#[derive(Default)]
struct ProtocolPeerWriteOrder {
    next_sequence: u64,
    write_registration: Option<u64>,
    write_sequence: [Option<u64>; 2],
    entries: BTreeMap<u64, ProtocolWriteOrderEntry>,
    non_control_entries: usize,
    capacity_changed: Arc<Notify>,
}

type GossipFlights = BTreeMap<u64, GossipFlightState>;

struct ProtocolWriteOrderEntry {
    writing_registration: Option<u64>,
    ready: Arc<Notify>,
    control: bool,
}

impl ProtocolPeerWriteOrder {
    fn advance_after(&mut self, sequence: u64, control: bool) -> Option<Arc<Notify>> {
        let next = self
            .entries
            .range((
                std::ops::Bound::Excluded(sequence),
                std::ops::Bound::Unbounded,
            ))
            .find(|(_, entry)| entry.control == control)
            .map(|(next, entry)| (*next, Arc::clone(&entry.ready)));
        self.write_sequence[usize::from(control)] = next.as_ref().map(|(next, _)| *next);
        next.map(|(_, ready)| ready)
    }

    fn remove(&mut self, sequence: u64) -> (Option<Arc<Notify>>, Option<Arc<Notify>>) {
        let entry = self.entries.remove(&sequence);
        let control = entry.as_ref().is_some_and(|entry| entry.control);
        if entry.as_ref().is_some_and(|entry| !entry.control) {
            self.non_control_entries -= 1;
        }
        let capacity_changed = entry.map(|_| Arc::clone(&self.capacity_changed));
        let next = if self.write_sequence[usize::from(control)] == Some(sequence) {
            self.advance_after(sequence, control)
        } else {
            None
        };
        (next, capacity_changed)
    }
}

impl ProtocolAcknowledgement {
    const ACKNOWLEDGED: u64 = u64::MAX;
    const RETRY: u64 = u64::MAX - 1;

    fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            changed: Notify::new(),
        }
    }

    fn bind_registration(&self, registration: u64) {
        // Registration tokens only increase and never reach either result sentinel.
        self.state.fetch_max(registration, Ordering::AcqRel);
    }

    fn acknowledge(&self, registration: u64, retry: bool) {
        if self
            .state
            .compare_exchange(
                registration,
                if retry {
                    Self::RETRY
                } else {
                    Self::ACKNOWLEDGED
                },
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.changed.notify_waiters();
        }
    }

    fn is_acknowledged(&self) -> bool {
        self.state.load(Ordering::Acquire) >= Self::RETRY
    }
    fn result(&self, peer: NodeId) -> Result<(), P2pSendError> {
        if self.state.load(Ordering::Acquire) == Self::RETRY {
            Err(P2pSendError::RemoteBackpressured(peer))
        } else {
            Ok(())
        }
    }

    async fn wait(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_acknowledged() {
                return;
            }
            changed.await;
        }
    }
}

struct PendingProtocolAckGuard {
    registry: Arc<P2pRegistry>,
    key: (NodeId, Hash32),
    acknowledgement: Arc<ProtocolAcknowledgement>,
}

/// One exact SEND reserved in per-class FIFO order before any asynchronous work
/// can reorder its first poll. ACK completion remains independent of this
/// reservation; the write turn is released as soon as the frame is queued.
pub(crate) struct ProtocolSendReservation {
    registry: Arc<P2pRegistry>,
    peer: NodeId,
    sequence: u64,
    write_ready: Arc<Notify>,
    acknowledgement: PendingProtocolAckGuard,
}

struct ProtocolWriteTurn {
    registry: Arc<P2pRegistry>,
    peer: NodeId,
    sequence: u64,
    registration: u64,
    finished: bool,
}

impl PendingProtocolAckGuard {
    fn is_acknowledged(&self) -> bool {
        self.acknowledgement.is_acknowledged()
    }

    async fn wait(&self) {
        self.acknowledgement.wait().await;
    }
}

impl Drop for PendingProtocolAckGuard {
    fn drop(&mut self) {
        let mut pending = self
            .registry
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove = pending
            .get(&self.key)
            .is_some_and(|pending| Arc::ptr_eq(&pending.acknowledgement, &self.acknowledgement));
        if !remove {
            return;
        }
        let entry = pending.get_mut(&self.key).expect("matching protocol ACK");
        entry.users -= 1;
        if entry.users == 0 {
            pending.remove(&self.key);
        }
    }
}

impl ProtocolSendReservation {
    fn acknowledgement_result(&self) -> Result<(), P2pSendError> {
        self.acknowledgement.acknowledgement.result(self.peer)
    }
    fn is_acknowledged(&self) -> bool {
        self.acknowledgement.is_acknowledged()
    }

    async fn wait_for_acknowledgement(&self) {
        self.acknowledgement.wait().await;
    }

    async fn acquire_write_turn(&self, registration: u64) -> ProtocolWriteTurn {
        loop {
            let ready = self.write_ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            let acquired = {
                let mut peers = self
                    .registry
                    .protocol_write_order
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let order = peers
                    .get_mut(&self.peer)
                    .expect("reserved protocol peer write order");
                if order
                    .write_registration
                    .is_none_or(|current| registration > current)
                {
                    order.write_registration = Some(registration);
                    order.write_sequence = [None; 2];
                    for (sequence, entry) in &order.entries {
                        let first = &mut order.write_sequence[usize::from(entry.control)];
                        if first.is_none() {
                            *first = Some(*sequence);
                            entry.ready.notify_one();
                        }
                    }
                }
                let control = order.entries[&self.sequence].control;
                if order.write_registration == Some(registration)
                    && order.write_sequence[usize::from(control)] == Some(self.sequence)
                {
                    let entry = order
                        .entries
                        .get_mut(&self.sequence)
                        .expect("reserved protocol write order entry");
                    if entry.writing_registration == Some(registration) {
                        false
                    } else {
                        entry.writing_registration = Some(registration);
                        true
                    }
                } else {
                    false
                }
            };
            if acquired {
                return ProtocolWriteTurn {
                    registry: Arc::clone(&self.registry),
                    peer: self.peer,
                    sequence: self.sequence,
                    registration,
                    finished: false,
                };
            }
            ready.await;
        }
    }
}

impl Drop for ProtocolSendReservation {
    fn drop(&mut self) {
        let mut peers = self
            .registry
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (next, capacity_changed) = peers
            .get_mut(&self.peer)
            .map_or((None, None), |order| order.remove(self.sequence));
        drop(peers);
        if let Some(next) = next {
            next.notify_one();
        }
        if let Some(capacity_changed) = capacity_changed {
            capacity_changed.notify_waiters();
        }
    }
}

impl ProtocolWriteTurn {
    fn admit(mut self) {
        let mut peers = self
            .registry
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = peers.get_mut(&self.peer).and_then(|order| {
            if order.write_registration != Some(self.registration) {
                return None;
            }
            let entry = order.entries.get_mut(&self.sequence)?;
            if entry.writing_registration != Some(self.registration) {
                return None;
            }
            entry.writing_registration = None;
            let control = entry.control;
            (order.write_sequence[usize::from(control)] == Some(self.sequence))
                .then(|| order.advance_after(self.sequence, control))
                .flatten()
        });
        self.finished = true;
        drop(peers);
        if let Some(next) = next {
            next.notify_one();
        }
    }
}

impl Drop for ProtocolWriteTurn {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut peers = self
            .registry
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retry = peers
            .get_mut(&self.peer)
            .and_then(|order| order.entries.get_mut(&self.sequence))
            .filter(|entry| entry.writing_registration == Some(self.registration))
            .map(|entry| {
                entry.writing_registration = None;
                Arc::clone(&entry.ready)
            });
        drop(peers);
        if let Some(retry) = retry {
            retry.notify_one();
        }
    }
}

enum GossipWriteCompletion {
    Transport {
        receipt: FrameWriteReceipt,
        registration: u64,
    },
    #[cfg(test)]
    Immediate,
    #[cfg(test)]
    Manual {
        written: Arc<AtomicBool>,
        registration: u64,
    },
}

impl GossipWriteCompletion {
    fn is_written(&self) -> bool {
        match self {
            Self::Transport { receipt, .. } => receipt.is_written(),
            #[cfg(test)]
            Self::Immediate => true,
            #[cfg(test)]
            Self::Manual { written, .. } => written.load(Ordering::Acquire),
        }
    }

    fn requires_write_observation(&self) -> bool {
        match self {
            // Even if the writer wins the enqueue race, observe completion on
            // a later pump turn so the ACK deadline cannot predate the write.
            Self::Transport { .. } => true,
            #[cfg(test)]
            Self::Immediate => false,
            #[cfg(test)]
            Self::Manual { written, .. } => !written.load(Ordering::Acquire),
        }
    }

    fn registration(&self) -> u64 {
        match self {
            Self::Transport { registration, .. } => *registration,
            #[cfg(test)]
            Self::Immediate => TEST_GOSSIP_REGISTRATION,
            #[cfg(test)]
            Self::Manual { registration, .. } => *registration,
        }
    }
}

enum GossipFlightState {
    Queued {
        acknowledgement: GossipAcknowledgement,
        completion: GossipWriteCompletion,
    },
    Awaiting {
        acknowledgement: GossipAcknowledgement,
        deadline: Instant,
    },
    RetryAfter {
        retry_attempt: u32,
        split_batch: bool,
        deadline: Instant,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GossipDriveOutcome {
    Idle,
    WriteQueued,
    AwaitingAck,
    RetryPending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GossipResultOutcome {
    Ignored,
    AwaitingAck,
    Delivered,
    Rejected,
    RetryPending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GossipRescanOutcome {
    Idle,
    Deferred,
    Progressed,
    NoProgress,
}

#[derive(Clone, Copy, Debug)]
struct GossipRescanBackoff {
    delay: Duration,
    next_attempt: Instant,
}

impl GossipRescanBackoff {
    fn after_progress(now: Instant) -> Self {
        Self {
            delay: GOSSIP_RETRY_INTERVAL,
            next_attempt: now.checked_add(GOSSIP_RETRY_INTERVAL).unwrap_or(now),
        }
    }

    fn after_no_progress(previous: Option<Self>, now: Instant) -> Self {
        let delay = previous.map_or(GOSSIP_RETRY_INTERVAL, |state| {
            state.delay.saturating_mul(2).min(GOSSIP_RESCAN_MAX_BACKOFF)
        });
        Self {
            delay,
            next_attempt: now.checked_add(delay).unwrap_or(now),
        }
    }
}

struct PendingSync {
    registration: u64,
    request: SyncRequestCore,
    state: PendingSyncState,
    progress: Arc<Notify>,
    validation_started: Arc<AtomicBool>,
    network_deadline: Arc<Mutex<Option<tokio::time::Instant>>>,
    completion: oneshot::Sender<std::result::Result<ReassembledSync, String>>,
}

struct PendingSyncGuard {
    registry: Arc<P2pRegistry>,
    key: (NodeId, Hash32),
    registration: u64,
    sender: RemotePeerSender,
    cancel_scope: Option<SyncScope>,
}

impl PendingSyncGuard {
    fn clear(&self) {
        let mut pending = self
            .registry
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending
            .get(&self.key)
            .is_some_and(|request| request.registration == self.registration)
        {
            pending.remove(&self.key);
        }
    }

    fn disarm(&mut self) {
        self.clear();
        self.cancel_scope = None;
    }
}

impl Drop for PendingSyncGuard {
    fn drop(&mut self) {
        let Some(scope) = self.cancel_scope.take() else {
            return;
        };
        self.clear();
        let peer = self.key.0;
        if let Err(error) = self.sender.try_send_sync(&SyncEvent::Cancel(SyncCancel {
            scope,
            reason_code: 1,
        })) {
            tracing::debug!(target: "dataplane::peers", peer = peer.0, %error, "cancelled local SYNC could not notify peer");
        }
    }
}

enum PendingSyncState {
    AwaitManifest,
    Receiving(Box<SyncReassembler>),
}

struct SyncResponsePermit {
    _peer: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

impl core::fmt::Debug for P2pHandle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("P2pHandle")
            .field("established_peer_count", &self.established_peer_count())
            .field(
                "required_connected_remotes",
                &self.inner.required_connected_remotes,
            )
            .field("ready", &self.is_ready())
            .finish()
    }
}

mod handle;
mod network;
pub use network::P2pNetwork;

#[derive(Debug, thiserror::Error)]
pub(crate) enum P2pSendError {
    #[error("peer {0:?} requested an exact protocol resend")]
    RemoteBackpressured(NodeId),
    #[error("peer {0:?} has no established session")]
    Unavailable(NodeId),
    #[error("{0}")]
    Transport(#[source] TransportError),
}

fn canonical_transaction_id(candidate: &[u8]) -> Option<TxId> {
    let _: SignedTransfer = types::strict_decode(candidate, candidate.len()).ok()?;
    crypto::transaction_id_from_canonical_bytes(candidate).ok()
}

fn fresh_nonce() -> Result<[u8; 32]> {
    Ok(crypto::generate_boot_id()?.0)
}

fn sync_scope(event: &SyncEvent) -> &SyncScope {
    match event {
        SyncEvent::Request(value) => &value.scope,
        SyncEvent::Manifest(value) => &value.scope,
        SyncEvent::Chunk(value) => &value.scope,
        SyncEvent::Complete(value) => &value.scope,
        SyncEvent::Cancel(value) => &value.scope,
        SyncEvent::Error(value) => &value.scope,
    }
}

pub(crate) fn project_transaction_results<T: AsRef<[u8]>>(
    candidates: &[T],
    result: std::result::Result<crate::runtime::AdmissionReply, AdmissionFailure>,
) -> Vec<TxGossipResult> {
    match result {
        Ok(reply) => reply
            .results
            .into_iter()
            .map(|result| match result {
                AdmissionResult::Admitted(tx_id) => TxGossipResult {
                    tx_id,
                    result_code: TxGossipResultCode::ADMITTED,
                },
                AdmissionResult::Duplicate(tx_id) => TxGossipResult {
                    tx_id,
                    result_code: TxGossipResultCode::DUPLICATE,
                },
                AdmissionResult::Rejected { tx_id, .. } => TxGossipResult {
                    tx_id,
                    result_code: TxGossipResultCode::REJECTED,
                },
            })
            .collect(),
        Err(error) => {
            let code = match error {
                AdmissionFailure::Overloaded(_) => TxGossipResultCode::OVERLOADED,
                AdmissionFailure::Rejected(_) => TxGossipResultCode::REJECTED,
                AdmissionFailure::Unavailable(_) | AdmissionFailure::Internal(_) => {
                    // Lifecycle/store failures are not batch-size signals. Do
                    // not trigger RetrySplit and amplify load on an unavailable
                    // node.
                    TxGossipResultCode::NODE_NOT_READY
                }
            };
            candidates
                .iter()
                .map(|candidate| TxGossipResult {
                    tx_id: canonical_transaction_id(candidate.as_ref()).unwrap_or(TxId::ZERO),
                    result_code: code,
                })
                .collect()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
