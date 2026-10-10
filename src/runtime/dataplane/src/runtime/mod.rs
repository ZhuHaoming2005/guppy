//! Bounded validator runtime: one data-plane owner, one ledger owner, and one consensus host.

mod ingress_cache;

use consensus_api::regular_block_ref;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem::size_of,
    num::NonZeroU64,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

#[cfg(feature = "benchmark")]
use std::time::Instant;

use crate::{
    AdmissionError, AdmissionLimits, AdmissionPool, AdmissionStatus, BoundedContentCache,
    ContentInsertError, LedgerBlockingError, LedgerHandle, LedgerWorker, RestartBlocks,
    RestartReferences, TransactionVerifier, content_byte_bound,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use borsh::{BorshDeserialize, BorshSerialize};
use consensus_api::{
    AvailableObject, EngineBootstrap, EngineEvent, EngineEventBody, EngineRuntimeContext,
    FactoryError, ProtocolFactory, ProtocolStateRetention, SharedContentAttachment, StableDelta,
    StableKvOp, StableStateEntry,
};
use execution::StateSnapshot;
use execution::{
    ExecutedBlock, ExecutionConfig, ExecutionError, ExecutionPool, ParentState, VerificationCache,
    VerificationCacheLimits, VerifiedTransaction,
};
use runtime_host::{
    ActionCompletion, ActionLanes, CompletionDisposition, DataSource, DeliveryTask,
    DisabledProtocolStateJournal, EventDisposition, HostConfig, HostError, HostHandle,
    HostRuntimeBindings, JournalError, JournalPersistence, LaneCapacities, LocalWorkTask,
    MemoryProtocolStateJournal, ProposalCompletion, ProtocolStateJournal, RunMode, SendPeerTask,
    SnapshotExportCompletion, SnapshotInstallCompletion, SyncTask, TransportOutcome,
    ValidationCompletion, run_timer_lane, shared_attachment_byte_bound, spawn_host_with_bindings,
};
use runtime_transport::{AuthenticatedProtocol, LocalProtocolAuthenticator};
use store::{
    CheckpointSnapshotRecord, CheckpointStateInstall, FinalityRecord, FinalizedBatch,
    FinalizedCursor, Head, InitialState, ProtocolStateMutation, Store, StoreDomain, StoreMode,
};
use tokio::task::JoinHandle;
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, Address32, BlockId, BlockValue, ChainId,
    ChangedAccount, ClientNativeProofPolicy, DecisionEvidence, DecisionValue, DeliveryBatchCore,
    DeliveryCore, DeliveryIntent, FinalityEvidenceBundle, FinalityReferenceCore,
    FinalityReferenceKind, FinalizedDeliveryCursor, FinalizedExecutionAnchor, FullBlock,
    GenesisBlockCore, GenesisContext, Hash32, HistoricalLedgerRange, LocalWorkBody, MessageId,
    NativeProofRef, NodeId, Nonce, ProtocolMessage, ReceiptMatchCore, ReplicaFinalizedReceipt,
    ResolvedReceiptSet, SchedulerKind, SyncObjectSelector, SyncRequestCore, SyncScope, TxId,
    Validate, ValidationError, WorkSubject,
};

use self::bindings::{AbsoluteTiming, ProtocolBindings, timer_deadline};
use crate::{
    config::{MAX_TRANSACTION_BATCH_ITEMS, NodeRunMode, ResourceLimits},
    peers::{P2pHandle, P2pSendError, project_transaction_results},
};

pub mod bindings;

mod coordinator;
mod delivery;
mod journal;
mod send;
mod sync;
mod work;
use coordinator::{
    CoordinatorHandle, ProposalResult, SnapshotExportResult, spawn_coordinator_with_fatal,
};
use delivery::{delivery_loop, request_fresh_transaction_wakeup};
use journal::CoordinatorProtocolStateJournal;
use send::{SendWorkerContext, send_loop, send_resident_capacity};
use sync::{SyncWorkerContext, sync_loop};
use work::spawn_local_work_workers;

#[cfg(feature = "benchmark")]
use crate::performance::{CommittedBlockMeasurement, PerformanceMetrics};

const COORDINATOR_QUEUE_CAPACITY: usize = 64;
const ADMISSION_QUEUE_CAPACITY: usize = 2;
const INFLIGHT_BYTE_MULTIPLIER: usize = 2;
const STARTUP_GENERATION: u64 = 1;
const TRANSPORT_ACKED: u8 = 2;
const TRANSPORT_RETRYABLE_FAILURE: u8 = 3;
const LANE_QUEUE_HEADROOM_MULTIPLIER: usize = 4;
const LANE_SPOOL_MULTIPLIER: usize = 2;
const PENDING_ACTION_HEADROOM_MULTIPLIER: usize = 32;
const HOST_BACKPRESSURE_RETRY_DELAY: Duration = Duration::from_millis(1);
const HOST_STATUS_TIMEOUT: Duration = Duration::from_millis(250);
const COORDINATOR_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(250);
const SPECULATIVE_CACHE_FULL: &str = "speculative execution cache is backpressured";
const SYNC_INITIAL_RETRY_DELAY: Duration = Duration::from_millis(50);
const SYNC_MAX_RETRY_DELAY: Duration = Duration::from_secs(2);
const CONSENSUS_STOP_TIMEOUT: Duration = Duration::from_secs(1);
const CONSENSUS_START_TIMEOUT: Duration = Duration::from_secs(1);
// Conservative upper bound for the fixed JSON chain-graph envelope. Per-block
// and per-spend ownership is charged while SQLite rows are projected in-store.
const COMPACT_CHAIN_RESPONSE_BASE_BYTES: usize = 1_024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Lifecycle {
    Awake = 1,
    Asleep = 2,
    Recovering = 3,
    ShuttingDown = 4,
}

impl Lifecycle {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Awake => "AWAKE",
            Self::Asleep => "ASLEEP",
            Self::Recovering => "RECOVERING",
            Self::ShuttingDown => "SHUTTING_DOWN",
        }
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Awake,
            2 => Self::Asleep,
            3 => Self::Recovering,
            _ => Self::ShuttingDown,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeSnapshot {
    pub lifecycle: Lifecycle,
    pub lifecycle_generation: u64,
    pub cursor: FinalizedCursor,
    pub snapshot_accounts: usize,
}

#[derive(Clone, Debug)]
pub enum AdmissionResult {
    Admitted(TxId),
    Duplicate(TxId),
    Rejected {
        tx_id: TxId,
        code: &'static str,
        message: &'static str,
    },
}

#[derive(Clone, Debug)]
pub struct AdmissionReply {
    pub results: Vec<AdmissionResult>,
    pub trigger: Option<TxId>,
    gossip_items: Vec<crate::gossip::GossipItem>,
}

#[derive(Debug, thiserror::Error)]
pub enum AdmissionFailure {
    #[error("{0}")]
    Overloaded(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Rejected(String),
    #[error("{0}")]
    Internal(String),
}

impl AdmissionFailure {
    fn from_pool(error: &AdmissionError) -> Self {
        match error {
            AdmissionError::Overloaded => Self::Overloaded(error.to_string()),
            AdmissionError::InvalidLimits => Self::Internal(error.to_string()),
            AdmissionError::Validation(ExecutionError::WorkerUnavailable) => {
                Self::Unavailable(error.to_string())
            }
            AdmissionError::Validation(ExecutionError::WorkerPanicked) => {
                Self::Internal(error.to_string())
            }
            AdmissionError::BatchTooLarge
            | AdmissionError::TransactionIdCollision
            | AdmissionError::Validation(_) => Self::Rejected(error.to_string()),
        }
    }

    fn from_ledger(error: &LedgerBlockingError) -> Self {
        match error {
            LedgerBlockingError::Closed => Self::Unavailable(error.to_string()),
            LedgerBlockingError::Store(_) => Self::Internal(error.to_string()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct GossipRescanPage {
    pub items: Vec<crate::gossip::GossipItem>,
    pub next: Option<TxId>,
}

#[derive(Clone, Debug)]
pub enum TransactionLookup {
    Pending,
    Finalized {
        height: u64,
        resolved_receipt_set: ResolvedReceiptSet,
    },
}

pub type CompactChainBlock = store::RecentChainBlock;

struct ConsensusRuntime {
    ingress_cache: ingress_cache::IngressCache,
    host: HostHandle,
    host_abort: tokio::task::AbortHandle,
    lifecycle_generation: u64,
    lifecycle_active: Arc<Mutex<bool>>,
    failed: Arc<AtomicBool>,
    tasks: Mutex<Vec<RuntimeTask>>,
    stop_lock: tokio::sync::Mutex<()>,
}

pub(crate) struct RegisteredConsensusIngress {
    coordinator: CoordinatorHandle,
    consensus: Arc<ConsensusRuntime>,
    pending_ingress: runtime_host::PendingIngress,
}

impl RegisteredConsensusIngress {
    async fn submit(self, authenticated: AuthenticatedProtocol) -> Result<()> {
        let consensus = &self.consensus;
        let pending_ingress = &self.pending_ingress;
        ensure!(
            !consensus.failed.load(Ordering::Acquire),
            "validator consensus input is fail-stopped"
        );
        let _flight = consensus.ingress_cache.flight(&authenticated).await;
        if consensus
            .ingress_cache
            .duplicate(&authenticated, pending_ingress.received_unix_ms())
        {
            return Ok(());
        }
        let admitted = authenticated.clone();
        let AuthenticatedProtocol {
            message_id: authenticated_id,
            message,
            sidecar,
            relay_payload: _,
        } = authenticated;
        let ProtocolMessage {
            message_id,
            core,
            payload_borsh,
            auth_tag,
        } = message;
        ensure!(
            message_id == authenticated_id,
            "authenticated protocol message ID mismatch"
        );
        if let Some(sidecar) = sidecar {
            self.coordinator.start_sidecar(
                consensus.lifecycle_generation,
                sidecar,
                Some(pending_ingress.clone()),
            );
        }
        require_applied(
            submit_event_with_backpressure_registered(
                &consensus.host,
                external_event(
                    consensus.lifecycle_generation,
                    EngineEventBody::PeerMessage {
                        sender: core.sender,
                        message_id,
                        core,
                        payload_borsh,
                        verified_auth_tag: auth_tag,
                    },
                ),
                false,
                pending_ingress,
            )
            .await?,
            "remote protocol ingress",
        )?;
        consensus
            .ingress_cache
            .admitted(&admitted, pending_ingress.received_unix_ms());
        Ok(())
    }
}

#[async_trait::async_trait]
impl runtime_transport::RegisteredProtocolIngress for RegisteredConsensusIngress {
    async fn accept(
        self: Box<Self>,
        protocol: AuthenticatedProtocol,
    ) -> std::result::Result<(), runtime_transport::PeerIngressError> {
        self.submit(protocol).await.map_err(|error| {
            if matches!(
                error.downcast_ref::<runtime_host::HostError>(),
                Some(runtime_host::HostError::IngressBackpressured)
            ) {
                runtime_transport::PeerIngressError::Retry
            } else {
                runtime_transport::PeerIngressError::Rejected(
                    "registered protocol ingress rejected",
                )
            }
        })
    }
}

struct RuntimeFailure {
    tripped: AtomicBool,
    notify: tokio::sync::Notify,
    safety_fault: OnceLock<Arc<runtime_host::ProtocolSafetyFault>>,
}

struct FatalOnDrop(Arc<RuntimeFailure>);

impl Drop for FatalOnDrop {
    fn drop(&mut self) {
        self.0.trip();
    }
}

struct RuntimeTask {
    worker_abort: tokio::task::AbortHandle,
    supervisor: JoinHandle<()>,
    graceful_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl RuntimeTask {
    #[cfg(test)]
    fn direct(worker: JoinHandle<()>) -> Self {
        Self {
            worker_abort: worker.abort_handle(),
            supervisor: worker,
            graceful_shutdown: None,
        }
    }

    fn observed(worker_abort: tokio::task::AbortHandle, supervisor: JoinHandle<()>) -> Self {
        Self {
            worker_abort,
            supervisor,
            graceful_shutdown: None,
        }
    }

    fn graceful(mut self, shutdown: tokio::sync::oneshot::Sender<()>) -> Self {
        self.graceful_shutdown = Some(shutdown);
        self
    }

    fn request_stop(&mut self) {
        if self
            .graceful_shutdown
            .take()
            .is_none_or(|shutdown| shutdown.send(()).is_err())
        {
            self.worker_abort.abort();
        }
    }

    async fn join(mut self) {
        let _ = (&mut self.supervisor).await;
    }

    fn abort(&self) {
        self.worker_abort.abort();
        self.supervisor.abort();
    }
}

impl Drop for RuntimeTask {
    fn drop(&mut self) {
        self.abort();
    }
}

impl RuntimeFailure {
    fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
            safety_fault: OnceLock::new(),
        }
    }

    fn trip(&self) {
        if !self.tripped.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_tripped() {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Clone)]
struct ConsensusFailureContext {
    preserves_engine_on_sleep: bool,
    lifecycle_active: Arc<Mutex<bool>>,
    failed: Arc<AtomicBool>,
    fatal: Arc<RuntimeFailure>,
    coordinator: CoordinatorHandle,
    host: HostHandle,
}

impl ConsensusFailureContext {
    async fn fail(&self, lane: &'static str, error: &anyhow::Error) {
        {
            let active = self
                .lifecycle_active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let lifecycle = self.coordinator.lifecycle();
            if *active && let Some(fault) = self.host.protocol_safety_fault() {
                let _ = self.fatal.safety_fault.set(fault);
            }
            if !*active
                || lifecycle == Lifecycle::ShuttingDown
                || (lifecycle == Lifecycle::Asleep && !self.preserves_engine_on_sleep)
            {
                tracing::debug!(target: "dataplane::runtime", lane, %error, "consensus worker stopped with its lifecycle");
                return;
            }
            self.failed.store(true, Ordering::Release);
            self.coordinator.set_lifecycle(Lifecycle::ShuttingDown);
            self.fatal.trip();
            self.coordinator.ledger.stop_storage_retries();
            tracing::error!(target: "dataplane::runtime", lane, ?error, "consensus worker failed closed");
        }
        let _ = tokio::time::timeout(CONSENSUS_STOP_TIMEOUT, self.host.shutdown()).await;
    }
}

#[derive(Clone)]
struct TransactionWakeup {
    inner: Arc<TransactionWakeupInner>,
}

struct TransactionWakeupInner {
    pending: Mutex<Option<TxId>>,
    notify: tokio::sync::Notify,
}

impl TransactionWakeup {
    fn new() -> Self {
        Self {
            inner: Arc::new(TransactionWakeupInner {
                pending: Mutex::new(None),
                notify: tokio::sync::Notify::new(),
            }),
        }
    }

    fn request(&self, tx_id: TxId) {
        let mut pending = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *pending = Some(pending.map_or(tx_id, |current| current.min(tx_id)));
        drop(pending);
        self.inner.notify.notify_one();
    }

    fn claim(&self) -> Option<TxId> {
        let mut pending = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.take()
    }
}

fn spawn_transaction_wakeup_worker(
    wakeup: TransactionWakeup,
    host: HostHandle,
    lifecycle_generation: u64,
    failure: ConsensusFailureContext,
) -> RuntimeTask {
    supervised(
        "transaction-wakeup",
        failure,
        transaction_wakeup_loop(wakeup, host, lifecycle_generation),
    )
}

async fn transaction_wakeup_loop(
    wakeup: TransactionWakeup,
    host: HostHandle,
    lifecycle_generation: u64,
) -> Result<()> {
    loop {
        let notified = wakeup.inner.notify.notified();
        let Some(tx_id) = wakeup.claim() else {
            notified.await;
            continue;
        };
        let event = external_event(
            lifecycle_generation,
            EngineEventBody::TransactionAvailable { tx_id },
        );
        let capacity_changed = host.capacity_changed();
        match host.submit_local_shared(Arc::new(event)).await {
            Ok(EventDisposition::Applied) => {}
            Ok(EventDisposition::StaleGeneration) => {
                tracing::debug!(target: "dataplane::runtime", ?tx_id, "transaction wakeup crossed a lifecycle generation");
            }
            Err(
                HostError::Backpressured { .. }
                | HostError::PendingBackpressured { .. }
                | HostError::AttachmentBackpressured { .. }
                | HostError::MailboxFull,
            ) => {
                // Claiming before submission prevents a same-ID request
                // arriving during the host turn from being cleared by its
                // predecessor. Merge this failed claim back for retry.
                wakeup.request(tx_id);
                capacity_changed.await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn stop_and_join_tasks(tasks: &Mutex<Vec<RuntimeTask>>) {
    let mut tasks = std::mem::take(
        &mut *tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for task in &mut tasks {
        task.request_stop();
    }
    for task in tasks {
        task.join().await;
    }
}

impl ConsensusRuntime {
    fn push_task(&self, task: RuntimeTask) {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(task);
    }

    fn retire(&self) {
        // Abort cannot preempt a running poll. Retire under the same lock as
        // callback publication before another host may reuse the lifecycle.
        *self
            .lifecycle_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
    }

    async fn stop(&self) {
        // A fail-stop and an explicit lifecycle transition may converge on the
        // same runtime. Later callers wait for the first complete owner drain.
        let _stop = self.stop_lock.lock().await;
        self.retire();
        let _ = tokio::time::timeout(CONSENSUS_STOP_TIMEOUT, self.host.shutdown()).await;
        self.host_abort.abort();
        // Old-generation exact outbox reservations live inside these tasks.
        // Stop, drain and join every owner before generation may advance.
        stop_and_join_tasks(&self.tasks).await;
    }
}

impl Drop for ConsensusRuntime {
    fn drop(&mut self) {
        // JoinHandle::drop detaches. Unpublished startup and the last runtime
        // owner must instead abort all tasks. The normal lifecycle calls
        // `stop` first for graceful host shutdown.
        self.retire();
        self.host_abort.abort();
        for task in self
            .tasks
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            task.abort();
        }
    }
}

#[derive(Clone)]
struct ConsensusAssembly {
    protocol: ProtocolBindings,
    node_id: NodeId,
    boot_id: types::BootId,
    mode: NodeRunMode,
    genesis: Arc<GenesisContext>,
    genesis_hash: Hash32,
    signing_key: Arc<crypto::Ed25519KeyPair>,
    agreement_secret: Arc<crypto::X25519Secret>,
    resources: ResourceLimits,
    protocol_state_journal: Arc<dyn ProtocolStateJournal>,
    absolute_timing: Option<Arc<dyn AbsoluteTiming>>,
    #[cfg(feature = "benchmark")]
    performance_metrics: Arc<PerformanceMetrics>,
    p2p: P2pHandle,
}

#[derive(Clone)]
pub struct ValidatorRuntime {
    coordinator: CoordinatorHandle,
    _storage_retry_lifecycle: Option<Arc<crate::ledger::StorageRetryLifecycle>>,
    assembly: ConsensusAssembly,
    p2p: P2pHandle,
    consensus: Arc<RwLock<Option<Arc<ConsensusRuntime>>>>,
    consensus_changed: Arc<tokio::sync::Notify>,
    lifecycle_transition: Arc<tokio::sync::Mutex<()>>,
    fatal: Arc<RuntimeFailure>,
}

impl ValidatorRuntime {
    #[allow(clippy::too_many_arguments)]
    /// Opens the ledger owner and starts the selected protocol host.
    /// # Errors
    /// Returns storage, configuration, projection, or host startup errors.
    pub async fn open(
        node_id: NodeId,
        mode: NodeRunMode,
        genesis: Arc<GenesisContext>,
        genesis_hash: Hash32,
        signing_key: Arc<crypto::Ed25519KeyPair>,
        agreement_secret: Arc<crypto::X25519Secret>,
        data_dir: &std::path::Path,
        resources: &ResourceLimits,
        absolute_timing: Option<Arc<dyn AbsoluteTiming>>,
        #[cfg(feature = "benchmark")] performance_metrics: Arc<PerformanceMetrics>,
        p2p: P2pHandle,
        protocol: ProtocolBindings,
    ) -> Result<Self> {
        let verifier = protocol.factory.verifier_bundle();
        if protocol.factory.local_node_id() != node_id {
            return Err(FactoryError::InvalidConfig(
                "protocol factory is bound to another local node".to_owned(),
            )
            .into());
        }
        if verifier.genesis_context() != genesis.as_ref() {
            return Err(FactoryError::InvalidConfig(
                "protocol factory is bound to another genesis context".to_owned(),
            )
            .into());
        }
        let boot_id = crypto::generate_boot_id()?;
        ensure!(
            (verifier.descriptor().state_retention != ProtocolStateRetention::None)
                == verifier.restart_state_codec().is_some(),
            "protocol state retention and restart-state codec disagree"
        );
        let retain_protocol_state = verifier
            .descriptor()
            .retains_protocol_state(!mode.memory_only());
        let fatal = Arc::new(RuntimeFailure::new());
        let coordinator = spawn_coordinator_with_fatal(
            node_id,
            mode,
            &genesis,
            genesis_hash,
            data_dir,
            resources,
            Arc::clone(&fatal),
            #[cfg(feature = "benchmark")]
            Arc::clone(&performance_metrics),
            Arc::clone(&verifier),
        )?;
        // Only runtime owners share this guard. Accepted storage jobs
        // may retain the coordinator, but cannot keep retrying after final exit.
        let storage_retry_lifecycle = Arc::new(coordinator.ledger.storage_retry_lifecycle());
        let protocol_state_journal: Arc<dyn ProtocolStateJournal> =
            match (retain_protocol_state, mode) {
                (false, _) => Arc::new(DisabledProtocolStateJournal),
                (true, NodeRunMode::Default) => Arc::new(CoordinatorProtocolStateJournal {
                    coordinator: coordinator.clone(),
                    verifier: Arc::clone(&verifier),
                }),
                #[cfg(not(feature = "performance"))]
                (true, NodeRunMode::Debug) => Arc::new(MemoryProtocolStateJournal::new()),
                #[cfg(feature = "performance")]
                (true, NodeRunMode::Performance) => Arc::new(MemoryProtocolStateJournal::new()),
            };
        let assembly = ConsensusAssembly {
            protocol: protocol.clone(),
            node_id,
            boot_id,
            mode,
            genesis: Arc::clone(&genesis),
            genesis_hash,
            signing_key: Arc::clone(&signing_key),
            agreement_secret: Arc::clone(&agreement_secret),
            resources: resources.clone(),
            protocol_state_journal: Arc::clone(&protocol_state_journal),
            absolute_timing: absolute_timing.clone(),
            #[cfg(feature = "benchmark")]
            performance_metrics: Arc::clone(&performance_metrics),
            p2p: p2p.clone(),
        };
        let consensus = Arc::new(
            start_consensus(assembly.clone(), coordinator.clone(), Arc::clone(&fatal)).await?,
        );
        let runtime = Self {
            coordinator,
            _storage_retry_lifecycle: Some(storage_retry_lifecycle),
            assembly,
            p2p,
            consensus: Arc::new(RwLock::new(None)),
            consensus_changed: Arc::new(tokio::sync::Notify::new()),
            lifecycle_transition: Arc::new(tokio::sync::Mutex::new(())),
            fatal,
        };
        if let Err(consensus) = runtime.publish_consensus_if_running(consensus) {
            runtime.fatal.trip();
            runtime.coordinator.set_lifecycle(Lifecycle::ShuttingDown);
            consensus.failed.store(true, Ordering::Release);
            consensus.stop().await;
            bail!("validator runtime failed while consensus was starting");
        }
        Ok(runtime)
    }

    fn consensus(&self) -> Option<Arc<ConsensusRuntime>> {
        self.consensus
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn replace_consensus(
        &self,
        replacement: Option<Arc<ConsensusRuntime>>,
    ) -> Option<Arc<ConsensusRuntime>> {
        let mut consensus = self
            .consensus
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::mem::replace(&mut *consensus, replacement);
        drop(consensus);
        self.consensus_changed.notify_waiters();
        previous
    }

    fn publish_consensus_if_running(
        &self,
        consensus: Arc<ConsensusRuntime>,
    ) -> std::result::Result<(), Arc<ConsensusRuntime>> {
        let published = try_publish_consensus_slot(&self.consensus, consensus, || {
            permits_consensus_publication(self.coordinator.lifecycle(), self.fatal.is_tripped())
        });
        self.consensus_changed.notify_waiters();
        published
    }

    async fn wait_for_active_consensus(&self) -> Option<Arc<ConsensusRuntime>> {
        loop {
            let changed = self.consensus_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(consensus) = self.consensus() {
                return Some(consensus);
            }
            if !waits_for_consensus_publication(
                self.coordinator.lifecycle(),
                self.fatal.is_tripped(),
            ) {
                return None;
            }
            changed.await;
        }
    }

    #[must_use]
    pub fn ready(&self) -> bool {
        self.cached_health().1
    }

    #[must_use]
    pub fn cached_health(&self) -> (Lifecycle, bool) {
        let lifecycle = self.coordinator.lifecycle();
        let ready = lifecycle == Lifecycle::Awake
            && !self.fatal.is_tripped()
            && self.p2p.is_ready()
            && self.consensus().is_some_and(|consensus| {
                !consensus.failed.load(Ordering::Acquire)
                    && (!self.assembly.protocol.factory.preserves_engine_on_sleep()
                        || consensus.host.engine_recovery_complete())
            });
        (lifecycle, ready)
    }

    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.fatal.is_tripped() || !self.p2p.supervisor_alive()
    }

    /// The first diagnostic from a failed engine, retained across host teardown.
    /// It is not a verified safety claim or protocol restart state.
    #[must_use]
    pub fn protocol_safety_fault(&self) -> Option<Arc<runtime_host::ProtocolSafetyFault>> {
        self.fatal.safety_fault.get().cloned().or_else(|| {
            self.consensus()
                .and_then(|c| c.host.protocol_safety_fault())
        })
    }

    pub async fn wait_for_failure(&self) {
        if self.fatal.is_tripped() {
            return;
        }
        if !self.p2p.supervisor_alive() {
            self.fail_stop();
            return;
        }
        tokio::select! {
            () = self.fatal.wait() => {}
            () = self.p2p.wait_supervisor_stopped() => {
                self.fail_stop();
            }
        }
    }

    /// Stops the active engine and every action lane after an operational
    /// assumption fails. The process composition root then terminates its API.
    pub fn fail_stop(&self) {
        if let Some(fault) = self.protocol_safety_fault() {
            let _ = self.fatal.safety_fault.set(fault);
        }
        self.coordinator.ledger.stop_storage_retries();
        let consensus = {
            let consensus = self
                .consensus
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.fatal.trip();
            self.coordinator.set_lifecycle(Lifecycle::ShuttingDown);
            consensus.clone()
        };
        self.consensus_changed.notify_waiters();
        if let Some(consensus) = consensus {
            consensus.failed.store(true, Ordering::Release);
            let slot = Arc::clone(&self.consensus);
            let changed = Arc::clone(&self.consensus_changed);
            tokio::spawn(async move {
                consensus.stop().await;
                let mut current = slot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if current
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &consensus))
                {
                    current.take();
                }
                drop(current);
                changed.notify_waiters();
            });
        }
    }

    pub async fn current_view(&self) -> Option<u64> {
        let consensus = self.consensus()?;
        tokio::time::timeout(HOST_STATUS_TIMEOUT, consensus.host.status())
            .await
            .ok()?
            .ok()
            .and_then(|status| status.engine.current_view)
    }

    /// Reads the current public cursor and lifecycle.
    /// # Errors
    /// Returns an error when the bounded coordinator is unavailable.
    pub async fn snapshot(&self) -> Result<RuntimeSnapshot> {
        self.coordinator.snapshot().await
    }

    /// Verifies and admits a bounded local batch, then schedules gossip.
    /// # Errors
    /// Rejects invalid batches, overload, or inactive lifecycle admission.
    pub async fn admit_local(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> std::result::Result<AdmissionReply, AdmissionFailure> {
        if !self.ready() {
            return Err(AdmissionFailure::Unavailable(
                "validator consensus is not ready".to_owned(),
            ));
        }
        let coordinator = self.coordinator.clone();
        let p2p = self.p2p.clone();
        self.coordinator
            .admit_classified(transactions, move |reply| {
                coordinator.notify_admission(reply, Some(&p2p));
            })
            .await
    }

    pub(crate) async fn gossip_rescan(
        &self,
        peer: NodeId,
        first_transaction_id: TxId,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Option<GossipRescanPage>> {
        self.coordinator
            .gossip_rescan(peer, first_transaction_id, max_items, max_bytes)
            .await
    }

    pub(crate) async fn admit_remote(
        &self,
        candidates: Vec<Vec<u8>>,
    ) -> Vec<types::TxGossipResult> {
        if !self.ready() {
            return project_transaction_results(
                &candidates,
                Err(AdmissionFailure::Unavailable(
                    "validator consensus is not ready".to_owned(),
                )),
            );
        }
        let reservation = match self.coordinator.reserve_admission(&candidates) {
            Ok(reservation) => reservation,
            Err(error) => {
                return project_transaction_results(&candidates, Err(error));
            }
        };
        let candidates = candidates
            .into_iter()
            .map(Arc::<[u8]>::from)
            .collect::<Vec<_>>();
        let retained = candidates.clone();
        let coordinator = self.coordinator.clone();
        let result = self
            .coordinator
            .admit_reserved_classified(reservation, candidates, move |reply| {
                coordinator.notify_admission(reply, None);
            })
            .await;
        project_transaction_results(&retained, result)
    }

    pub(crate) async fn register_protocol_ingress(&self) -> Result<RegisteredConsensusIngress> {
        ensure!(
            accepts_protocol_ingress(self.coordinator.lifecycle())
                || (self.coordinator.lifecycle() == Lifecycle::Asleep
                    && self.assembly.protocol.factory.preserves_engine_on_sleep()),
            "validator consensus input is fail-stopped"
        );
        let consensus = if let Some(consensus) = self.consensus() {
            consensus
        } else {
            tokio::time::timeout(CONSENSUS_START_TIMEOUT, self.wait_for_active_consensus())
                .await
                .context("validator consensus host did not finish starting")?
                .context("validator consensus host is not running")?
        };
        ensure!(
            !consensus.failed.load(Ordering::Acquire),
            "validator consensus input is fail-stopped"
        );
        let pending_ingress = consensus.host.begin_ingress()?;
        Ok(RegisteredConsensusIngress {
            coordinator: self.coordinator.clone(),
            consensus,
            pending_ingress,
        })
    }

    pub(crate) async fn submit_authenticated_protocol(
        &self,
        authenticated: AuthenticatedProtocol,
    ) -> Result<()> {
        self.register_protocol_ingress()
            .await?
            .submit(authenticated)
            .await
    }

    pub(crate) async fn resolve_peer_request(
        &self,
        request: types::SyncRequestCore,
    ) -> Result<Vec<AvailableObject>> {
        let consensus = self
            .consensus()
            .context("validator consensus host is not running")?;
        let selector = request.selector.clone();
        let objects = self
            .coordinator
            .resolve_sync_request(consensus.lifecycle_generation, request)
            .await?;
        self.coordinator
            .with_engine_protocol_object(
                &consensus.host,
                consensus.lifecycle_generation,
                &selector,
                objects,
            )
            .await
    }

    pub(crate) async fn resolve_peer_sync(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<Vec<AvailableObject>> {
        let consensus = self
            .consensus()
            .context("validator consensus host is not running")?;
        let objects = self
            .coordinator
            .resolve_sync(consensus.lifecycle_generation, selector.clone())
            .await?;
        self.coordinator
            .with_engine_protocol_object(
                &consensus.host,
                consensus.lifecycle_generation,
                &selector,
                objects,
            )
            .await
    }

    #[must_use]
    pub fn established_peer_count(&self) -> usize {
        self.p2p.established_peer_count()
    }

    #[cfg(feature = "benchmark")]
    #[must_use]
    pub fn pending_transactions(&self) -> usize {
        self.coordinator.pending_transactions()
    }

    /// Reads pending status or materializes a receipt from finalized data.
    /// # Errors
    /// Returns coordinator, store, or receipt-projection errors.
    pub async fn transaction(&self, tx_id: TxId) -> Result<Option<TransactionLookup>> {
        let finalized_receipt = || {
            self.coordinator.finalized_receipt(
                tx_id,
                self.assembly.node_id,
                Arc::clone(&self.assembly.signing_key),
                self.assembly
                    .protocol
                    .factory
                    .verifier_bundle()
                    .descriptor()
                    .semantics
                    .capability
                    .client_native_proof_policy,
            )
        };
        if let Some(finalized) = finalized_receipt().await? {
            return Ok(Some(finalized));
        }
        let pending = self.coordinator.pending_transaction(tx_id).await?;
        // Re-read after the serialized pending check. A finalization that
        // raced the first compact read is ordered before this lookup.
        Ok(finalized_receipt()
            .await?
            .or_else(|| pending.then_some(TransactionLookup::Pending)))
    }

    /// Reads an account from the finalized application state.
    /// # Errors
    /// Returns coordinator or store read errors.
    pub async fn account(&self, address: Address32) -> Result<Option<store::StoredAccount>> {
        self.coordinator.account(address).await
    }

    /// Reads a bounded contiguous chain-graph page.
    /// # Errors
    /// Returns coordinator, store, or page-bound errors.
    pub async fn recent_chain_at(
        &self,
        upper_height: u64,
        limit: usize,
    ) -> Result<Vec<CompactChainBlock>> {
        self.coordinator.recent_chain(upper_height, limit).await
    }

    fn clone_for_lifecycle_work(&self) -> Self {
        // Accepted work owns its completion, but must not keep storage retries
        // alive after the last external runtime owner has left.
        Self {
            _storage_retry_lifecycle: None,
            ..self.clone()
        }
    }

    /// Applies sleep, wake, or shutdown through the host lifecycle.
    /// # Errors
    /// Returns errors if the host cannot apply the requested lifecycle transition.
    pub async fn transition(&self, target: Lifecycle) -> Result<RuntimeSnapshot> {
        // Admission is cancellable while waiting for another transition. Once
        // admitted, the runtime owns the complete operation, not its caller.
        let transition = Arc::clone(&self.lifecycle_transition).lock_owned().await;
        let runtime = self.clone_for_lifecycle_work();
        tokio::spawn(async move {
            let _transition = transition;
            runtime.apply_transition(target).await
        })
        .await
        .context("lifecycle worker failed")?
    }

    /// Stops the host and workers without querying the final runtime snapshot.
    /// # Errors
    /// Returns errors if the shutdown lifecycle operation cannot complete.
    pub async fn shutdown(&self) -> Result<()> {
        let transition = Arc::clone(&self.lifecycle_transition).lock_owned().await;
        let runtime = self.clone_for_lifecycle_work();
        tokio::spawn(async move {
            let _transition = transition;
            runtime.apply_shutdown().await
        })
        .await
        .context("shutdown lifecycle worker failed")?
    }

    /// True while an absolute-scheduler runtime waits with voting suspended.
    #[must_use]
    pub fn timing_suspended(&self) -> bool {
        self.assembly.absolute_timing.is_some()
            && self.coordinator.lifecycle() == Lifecycle::Recovering
            && !self.fatal.is_tripped()
            && (self.consensus().is_none()
                || self.assembly.protocol.factory.preserves_engine_on_sleep())
    }

    /// Pauses on an unavailable timing report, or resumes at a complete scheduler
    /// boundary. Retained engines keep their state and queued traffic. Never wakes Sleep.
    /// # Errors
    /// Returns a timing or host lifecycle error; transient failures remain
    /// suspended and may be retried by the monitor.
    pub async fn update_timing(&self, available: bool) -> Result<()> {
        let transition = Arc::clone(&self.lifecycle_transition).lock_owned().await;
        let runtime = self.clone_for_lifecycle_work();
        tokio::spawn(async move {
            let _transition = transition;
            runtime.apply_timing(available).await
        })
        .await
        .context("timing lifecycle worker failed")?
    }

    async fn apply_timing(&self, available: bool) -> Result<()> {
        if self.assembly.absolute_timing.is_none() {
            return Ok(());
        }
        if self.assembly.protocol.factory.preserves_engine_on_sleep()
            && let Some(consensus) = self.consensus()
        {
            let lifecycle = self.coordinator.lifecycle();
            if self.fatal.is_tripped()
                || matches!(lifecycle, Lifecycle::Asleep | Lifecycle::ShuttingDown)
            {
                return Ok(());
            }
            if available != (lifecycle == Lifecycle::Awake) {
                if available {
                    self.check_retained_wake_timing().await?;
                }
                require_applied(
                    submit_local_with_backpressure(
                        &consensus.host,
                        external_event(
                            consensus.lifecycle_generation,
                            EngineEventBody::Lifecycle {
                                lifecycle_kind: if available { 2 } else { 1 },
                                recovery_session_id: None,
                            },
                        ),
                    )
                    .await?,
                    "retained engine timing gate",
                )?;
                self.coordinator.set_lifecycle(if available {
                    Lifecycle::Awake
                } else {
                    Lifecycle::Recovering
                });
            }
            return Ok(());
        }
        if available {
            if !self.timing_suspended() {
                return Ok(());
            }
            if let Err(error) = self.apply_transition(Lifecycle::Awake).await {
                let current = self
                    .consensus
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if current.is_none()
                    && !self.fatal.is_tripped()
                    && self.coordinator.lifecycle() == Lifecycle::Asleep
                {
                    // The report can disappear again during startup. Preserve
                    // the monitor's retry intent, not a partially started host.
                    self.coordinator.set_lifecycle(Lifecycle::Recovering);
                }
                self.consensus_changed.notify_waiters();
                return Err(error);
            }
            return Ok(());
        }
        let previous = {
            let mut current = self
                .consensus
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.fatal.is_tripped()
                || matches!(
                    self.coordinator.lifecycle(),
                    Lifecycle::Asleep | Lifecycle::ShuttingDown
                )
            {
                return Ok(());
            }
            self.coordinator.set_lifecycle(Lifecycle::Recovering);
            current.take()
        };
        self.consensus_changed.notify_waiters();
        if let Some(previous) = previous {
            previous.stop().await;
            // Accepted journal/ledger writes own their completion even after
            // the old host stops. Do not reload a projection ahead of them.
            self.coordinator.advance_generation().await?;
        }
        Ok(())
    }

    async fn check_retained_wake_timing(&self) -> Result<()> {
        absolute_schedule_observation(
            self.assembly.absolute_timing.as_deref(),
            self.assembly.protocol.absolute_scheduler_contract,
            self.assembly
                .protocol
                .factory
                .verifier_bundle()
                .descriptor()
                .semantics
                .capability
                .scheduler_kind,
        )
        .await?;
        Ok(())
    }

    async fn apply_transition(&self, target: Lifecycle) -> Result<RuntimeSnapshot> {
        ensure!(
            self.coordinator.lifecycle() != Lifecycle::ShuttingDown
                || target == Lifecycle::ShuttingDown,
            "validator runtime is shutting down"
        );
        // Some synchronous sleepy protocols suspend one live process and keep
        // delivered messages. Their sleep contract must not become amnesia.
        if self.assembly.protocol.factory.preserves_engine_on_sleep()
            && let Some(consensus) = self.consensus()
            && matches!(target, Lifecycle::Asleep | Lifecycle::Awake)
        {
            ensure!(
                !self.fatal.is_tripped(),
                "validator runtime is fail-stopped"
            );
            if target == Lifecycle::Awake {
                ensure!(
                    self.coordinator.lifecycle() == Lifecycle::Asleep,
                    "validator host is already running"
                );
                self.check_retained_wake_timing().await?;
            }
            require_applied(
                submit_local_with_backpressure(
                    &consensus.host,
                    external_event(
                        consensus.lifecycle_generation,
                        EngineEventBody::Lifecycle {
                            lifecycle_kind: if target == Lifecycle::Asleep { 1 } else { 2 },
                            recovery_session_id: None,
                        },
                    ),
                )
                .await?,
                "retained engine lifecycle",
            )?;
            ensure!(
                self.coordinator.set_lifecycle(target),
                "validator runtime is shutting down"
            );
            return self.snapshot().await;
        }
        match target {
            Lifecycle::Asleep => {
                ensure!(
                    self.coordinator.set_lifecycle(Lifecycle::Asleep),
                    "validator runtime is shutting down"
                );
                if let Some(consensus) = self.replace_consensus(None) {
                    notify_lifecycle_before_stop(&consensus, 1).await;
                    consensus.stop().await;
                }
                self.coordinator.advance_generation().await?;
            }
            Lifecycle::Awake => {
                ensure!(
                    permits_consensus_start(self.coordinator.lifecycle(), self.fatal.is_tripped(),),
                    "validator runtime is fail-stopped"
                );
                ensure!(
                    self.consensus().is_none(),
                    "validator host is already running"
                );
                ensure!(
                    self.coordinator.set_lifecycle(Lifecycle::Recovering),
                    "validator runtime is shutting down"
                );
                self.coordinator.advance_generation().await?;
                let assembly = self.assembly.clone();
                let started =
                    start_consensus(assembly, self.coordinator.clone(), Arc::clone(&self.fatal));
                let started = tokio::select! {
                    biased;
                    () = self.fatal.wait() => {
                        bail!("validator runtime was fail-stopped while consensus was starting");
                    }
                    started = started => started,
                };
                let consensus = match started {
                    Ok(consensus) => Arc::new(consensus),
                    Err(error) => {
                        if matches!(
                            error.downcast_ref::<FactoryError>(),
                            Some(FactoryError::InvalidBootstrap(_) | FactoryError::Restore(_))
                        ) {
                            // The engine has proved its local safety projection
                            // invalid. Retrying cannot make that state safe.
                            self.fail_stop();
                            return Err(error);
                        }
                        // An unpublished host owns its own cleanup. Keep a
                        // failed startup retryable unless an actual runtime
                        // fault already latched while it was starting.
                        let _current = self
                            .consensus
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !self.fatal.is_tripped()
                            && self.coordinator.lifecycle() != Lifecycle::ShuttingDown
                        {
                            self.coordinator.set_lifecycle(Lifecycle::Asleep);
                        }
                        self.consensus_changed.notify_waiters();
                        return Err(error);
                    }
                };
                if let Err(consensus) = self.publish_consensus_if_running(consensus) {
                    self.fatal.trip();
                    self.coordinator.set_lifecycle(Lifecycle::ShuttingDown);
                    consensus.failed.store(true, Ordering::Release);
                    consensus.stop().await;
                    bail!("validator runtime was fail-stopped while consensus was starting");
                }
            }
            Lifecycle::ShuttingDown => self.apply_shutdown().await?,
            Lifecycle::Recovering => bail!("RECOVERING is host-selected"),
        }
        self.snapshot().await
    }

    async fn apply_shutdown(&self) -> Result<()> {
        self.coordinator.set_lifecycle(Lifecycle::ShuttingDown);
        self.coordinator.ledger.stop_storage_retries();
        if let Some(consensus) = self.replace_consensus(None) {
            notify_lifecycle_before_stop(&consensus, 4).await;
            consensus.stop().await;
        }
        self.coordinator.advance_generation().await?;
        Ok(())
    }
}

const fn accepts_protocol_ingress(lifecycle: Lifecycle) -> bool {
    matches!(lifecycle, Lifecycle::Awake | Lifecycle::Recovering)
}

const fn waits_for_consensus_publication(lifecycle: Lifecycle, failed: bool) -> bool {
    !failed && accepts_protocol_ingress(lifecycle)
}

const fn permits_consensus_start(lifecycle: Lifecycle, failed: bool) -> bool {
    !failed && !matches!(lifecycle, Lifecycle::ShuttingDown)
}

const fn permits_consensus_publication(lifecycle: Lifecycle, failed: bool) -> bool {
    !failed && accepts_protocol_ingress(lifecycle)
}

fn try_publish_consensus_slot<T>(
    slot: &RwLock<Option<Arc<T>>>,
    consensus: Arc<T>,
    permits_publication: impl FnOnce() -> bool,
) -> std::result::Result<(), Arc<T>> {
    let mut current = slot
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if current.is_some() || !permits_publication() {
        return Err(consensus);
    }
    *current = Some(consensus);
    Ok(())
}

async fn notify_lifecycle_before_stop(consensus: &ConsensusRuntime, lifecycle_kind: u8) {
    let event = external_event(
        consensus.lifecycle_generation,
        EngineEventBody::Lifecycle {
            lifecycle_kind,
            recovery_session_id: None,
        },
    );
    match tokio::time::timeout(
        Duration::from_secs(1),
        submit_local_with_backpressure(&consensus.host, event),
    )
    .await
    {
        Ok(Ok(EventDisposition::Applied | EventDisposition::StaleGeneration)) => {}
        Ok(Err(error)) => {
            tracing::debug!(target: "dataplane::runtime", %error, "lifecycle notification failed before host stop");
        }
        Err(_) => {
            tracing::debug!(target: "dataplane::runtime", "lifecycle notification timed out before host stop");
        }
    }
}

async fn start_consensus(
    assembly: ConsensusAssembly,
    coordinator: CoordinatorHandle,
    fatal: Arc<RuntimeFailure>,
) -> Result<ConsensusRuntime> {
    let ConsensusAssembly {
        protocol,
        node_id,
        boot_id,
        mode,
        genesis,
        genesis_hash,
        signing_key,
        agreement_secret,
        resources,
        protocol_state_journal: journal,
        absolute_timing,
        #[cfg(feature = "benchmark")]
        performance_metrics,
        p2p,
    } = assembly;
    let absolute_schedule = absolute_schedule_observation(
        absolute_timing.as_deref(),
        protocol.absolute_scheduler_contract,
        protocol
            .factory
            .verifier_bundle()
            .descriptor()
            .semantics
            .capability
            .scheduler_kind,
    )
    .await?;
    let mut runtime_context = EngineRuntimeContext::new(boot_id, absolute_schedule);
    runtime_context.durable_storage = !mode.memory_only();
    runtime_context.proposal_pace_ms = host_mode(mode).proposal_pace_ms();
    runtime_context.inspect_full_state = mode.is_debug();
    let factory = Arc::clone(&protocol.factory);
    let verifier = factory.verifier_bundle();
    let descriptor = verifier.descriptor().clone();
    let retain_protocol_state = descriptor.retains_protocol_state(!mode.memory_only());
    let startup = coordinator.startup_snapshot().await?;
    let journal_for_load = Arc::clone(&journal);
    let protocol_state_entries = tokio::task::spawn_blocking(move || journal_for_load.load())
        .await?
        .map_err(|error| anyhow!(error))?;
    let anchor = finalized_anchor(genesis_hash, startup.cursor.head);
    let restore = descriptor.semantics.capability.restore_projection_bits;
    let bootstrap = EngineBootstrap {
        lifecycle_generation: startup.lifecycle_generation,
        genesis_context: (restore & 0x0001 != 0).then(|| genesis.as_ref().clone()),
        finalized_execution_anchor: (restore & 0x0002 != 0).then(|| anchor.clone()),
        finalized_delivery_cursor: (restore & 0x0010 != 0).then(|| FinalizedDeliveryCursor {
            last_contiguous_slot: startup.cursor.last_contiguous_slot,
            anchor: anchor.clone(),
        }),
        protocol_state_entries: if restore & 0x0004 != 0 {
            protocol_state_entries
        } else {
            Vec::new()
        },
    };
    bootstrap
        .validate()
        .map_err(|error| FactoryError::InvalidBootstrap(error.to_string()))?;
    let local_auth = Arc::new(LocalProtocolAuthenticator::new(
        Arc::clone(&genesis),
        node_id,
        signing_key,
        agreement_secret.as_ref(),
    )?);
    let burst = usize::try_from(
        genesis
            .manifest
            .expected_n
            .max(resources.max_delivery_items_per_batch)
            .max(4),
    )?;
    let lane_capacity = burst
        .checked_mul(LANE_QUEUE_HEADROOM_MULTIPLIER)
        .context("consensus lane capacity overflow")?;
    let fanout_burst = factory.host_action_burst_hint().unwrap_or(burst).max(burst);
    let committee_len = genesis.committee.members.len();
    let codec = verifier.codec();
    let priority_sends = factory.uses_control_send_position()
        || codec
            .payload_descriptors()
            .iter()
            .any(|payload| codec.is_priority_payload(payload.kind));
    let control_send_reserve = if priority_sends && committee_len > 1 {
        committee_len
            .min((resources.max_pending_protocol_sends_per_peer as usize).saturating_sub(1))
    } else {
        0
    };
    p2p.configure_control_send_reserve(control_send_reserve)?;
    let fanout_lane_capacity = fanout_burst
        .checked_mul(LANE_QUEUE_HEADROOM_MULTIPLIER)
        .context("consensus fan-out lane capacity overflow")?;
    let ingress_action_reserve = LaneCapacities {
        send: fanout_burst,
        sync: fanout_burst,
        ..LaneCapacities::uniform(burst)
    };
    let lane_spool_capacity = burst
        .checked_mul(LANE_SPOOL_MULTIPLIER)
        .context("consensus lane spool capacity overflow")?;
    let send_spool_capacity = send_resident_capacity(fanout_burst)?;
    let max_pending_actions = fanout_burst
        .checked_mul(PENDING_ACTION_HEADROOM_MULTIPLIER)
        .context("consensus pending-action capacity overflow")?;
    let send_peer_capacity = usize::try_from(resources.max_pending_protocol_sends_per_peer)?;
    let consensus_limits = &genesis.genesis.consensus_critical_limits;
    let max_sync_session_bytes = usize::try_from(consensus_limits.max_sync_session_bytes)?;
    let max_recovery_manifest_entries =
        usize::try_from(consensus_limits.max_recovery_manifest_entries)?;
    let ingress_attachment_byte_reserve =
        shared_attachment_byte_bound(max_sync_session_bytes, max_recovery_manifest_entries)
            .context("consensus attachment transition byte budget overflow")?;
    let max_inflight_attachment_bytes = ingress_attachment_byte_reserve
        .checked_mul(INFLIGHT_BYTE_MULTIPLIER)
        .context("consensus attachment byte budget overflow")?;
    // Restore may wait on the coordinator or store. Rebind at publication to
    // a still-valid report and a complete future view, using the same clock.
    runtime_context.absolute_schedule = absolute_schedule_observation(
        absolute_timing.as_deref(),
        protocol.absolute_scheduler_contract,
        descriptor.semantics.capability.scheduler_kind,
    )
    .await?;
    let engine = factory.create(runtime_context, bootstrap)?;
    #[cfg(feature = "benchmark")]
    let engine = {
        let mut engine = engine;
        let local_confirmation = engine.observe_local_confirmation(performance_metrics.clone());
        performance_metrics.use_local_confirmation(local_confirmation);
        engine
    };
    // Engine restoration can take time. Refresh only the schedule before
    // publication while retaining the same boot and run-mode context.
    runtime_context.absolute_schedule = absolute_schedule_observation(
        absolute_timing.as_deref(),
        protocol.absolute_scheduler_contract,
        descriptor.semantics.capability.scheduler_kind,
    )
    .await?;
    let running = spawn_host_with_bindings(
        HostConfig {
            mode: host_mode(mode),
            retain_protocol_state,
            node_id,
            boot_id,
            lifecycle_generation: startup.lifecycle_generation,
            engine_mailbox_capacity: usize::try_from(
                resources.max_pending_protocol_sends_per_peer,
            )?
            .max(8),
            max_pending_actions,
            max_inflight_attachment_bytes,
            ingress_attachment_byte_reserve,
            lanes: LaneCapacities {
                send: fanout_lane_capacity,
                sync: fanout_lane_capacity,
                ..LaneCapacities::uniform(lane_capacity)
            },
            ingress_action_reserve,
        },
        engine,
        journal,
        &HostRuntimeBindings { runtime_context },
    )?;
    let host = running.handle.clone();
    let host_abort = running.task.abort_handle();
    let lifecycle_active = Arc::new(Mutex::new(true));
    let failed = Arc::new(AtomicBool::new(false));
    let failure = ConsensusFailureContext {
        preserves_engine_on_sleep: protocol.factory.preserves_engine_on_sleep(),
        lifecycle_active: Arc::clone(&lifecycle_active),
        failed: Arc::clone(&failed),
        fatal,
        coordinator: coordinator.clone(),
        host: host.clone(),
    };
    let transaction_wakeup = TransactionWakeup::new();
    *coordinator
        .transaction_wakeup
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = transaction_wakeup.clone();
    // Own every spawned task before the first startup await so a startup error
    // can stop and join the unpublished runtime before returning it for retry.
    let consensus = ConsensusRuntime {
        ingress_cache: ingress_cache::IngressCache::new(
            (genesis.manifest.expected_n as usize).saturating_mul(8),
            (genesis
                .genesis
                .consensus_critical_limits
                .max_protocol_payload_bytes as usize)
                .saturating_mul(genesis.manifest.expected_n as usize),
            mode.is_debug(),
        ),
        host: host.clone(),
        host_abort,
        lifecycle_generation: startup.lifecycle_generation,
        lifecycle_active: Arc::clone(&lifecycle_active),
        failed,
        tasks: Mutex::new(spawn_lane_workers(
            running.lanes,
            &host,
            Arc::clone(&factory),
            local_auth,
            &coordinator,
            Arc::clone(&genesis),
            absolute_timing,
            boot_id,
            #[cfg(feature = "benchmark")]
            performance_metrics,
            p2p,
            node_id,
            &failure,
            lane_spool_capacity,
            send_spool_capacity,
            max_pending_actions,
            send_peer_capacity,
            control_send_reserve,
            &transaction_wakeup,
        )),
        stop_lock: tokio::sync::Mutex::new(()),
    };
    let host_failure = failure.clone();
    let host_watcher = tokio::spawn(async move {
        match running.task.await {
            Ok(Ok(())) => {
                host_failure
                    .fail("host", &anyhow!("consensus host exited unexpectedly"))
                    .await;
            }
            Ok(Err(error)) => {
                host_failure.fail("host", &anyhow!(error)).await;
            }
            Err(error) => {
                host_failure.fail("host", &anyhow!(error)).await;
            }
        }
    });
    consensus.push_task(RuntimeTask::observed(
        consensus.host_abort.clone(),
        host_watcher,
    ));
    let startup_result: Result<()> = async {
        require_applied(
            submit_local_with_backpressure(
                &host,
                external_event(
                    startup.lifecycle_generation,
                    EngineEventBody::Lifecycle {
                        lifecycle_kind: 2,
                        recovery_session_id: None,
                    },
                ),
            )
            .await?,
            "startup lifecycle",
        )?;
        coordinator.set_lifecycle(Lifecycle::Awake);
        if let Some(tx_id) = coordinator.next_pending().await? {
            require_applied(
                submit_local_with_backpressure(
                    &host,
                    external_event(
                        startup.lifecycle_generation,
                        EngineEventBody::TransactionAvailable { tx_id },
                    ),
                )
                .await?,
                "pending transaction availability",
            )?;
        }
        consensus.push_task(spawn_transaction_wakeup_worker(
            transaction_wakeup.clone(),
            host.clone(),
            startup.lifecycle_generation,
            failure,
        ));
        Ok(())
    }
    .await;
    if let Err(error) = startup_result {
        consensus.stop().await;
        return Err(error);
    }
    Ok(consensus)
}

#[allow(clippy::too_many_arguments)]
fn spawn_lane_workers(
    lanes: ActionLanes,
    host: &HostHandle,
    factory: Arc<dyn ProtocolFactory>,
    local_auth: Arc<LocalProtocolAuthenticator>,
    coordinator: &CoordinatorHandle,
    genesis: Arc<GenesisContext>,
    absolute_timing: Option<Arc<dyn AbsoluteTiming>>,
    boot_id: types::BootId,
    #[cfg(feature = "benchmark")] performance_metrics: Arc<PerformanceMetrics>,
    p2p: P2pHandle,
    local_node_id: NodeId,
    failure: &ConsensusFailureContext,
    spool_capacity: usize,
    send_spool_capacity: usize,
    max_pending_actions: usize,
    send_peer_capacity: usize,
    control_send_reserve: usize,
    transaction_wakeup: &TransactionWakeup,
) -> Vec<RuntimeTask> {
    let ActionLanes {
        send,
        local_work,
        sync,
        timer,
        delivery,
    } = lanes;
    #[cfg(feature = "benchmark")]
    let (send, send_drain) = spool_send_lane(
        send,
        send_spool_capacity,
        performance_metrics,
        Arc::clone(&factory),
        absolute_timing.clone(),
        failure.clone(),
    );
    #[cfg(not(feature = "benchmark"))]
    let (send, send_drain) = spool_lane(send, send_spool_capacity, "send-spool", failure.clone());
    let (local_work, local_work_drain) = spool_lane(
        local_work,
        spool_capacity,
        "local-work-spool",
        failure.clone(),
    );
    let (sync, sync_drain) = spool_lane(sync, spool_capacity, "sync-spool", failure.clone());
    let (timer, timer_drain) = spool_lane(timer, spool_capacity, "timer-spool", failure.clone());
    let (delivery, delivery_drain) =
        spool_lane(delivery, spool_capacity, "delivery-spool", failure.clone());
    let durable_commit_gate = Arc::new(tokio::sync::Mutex::new(()));
    let sync_context = SyncWorkerContext {
        host: host.clone(),
        coordinator: coordinator.clone(),
        p2p: p2p.clone(),
        genesis,
        boot_id,
        local_node_id,
    };
    let (send_shutdown, send_shutdown_receiver) = tokio::sync::oneshot::channel();
    let (sync_shutdown, sync_shutdown_receiver) = tokio::sync::oneshot::channel();
    let mut tasks = vec![
        send_drain,
        local_work_drain,
        sync_drain,
        timer_drain,
        delivery_drain,
        supervised(
            "send",
            failure.clone(),
            send_loop(
                send,
                factory,
                SendWorkerContext {
                    host: host.clone(),
                    local_auth,
                    p2p,
                    local_node_id,
                    coordinator: coordinator.clone(),
                    max_object_bytes: usize::try_from(
                        sync_context
                            .genesis
                            .genesis
                            .consensus_critical_limits
                            .max_sync_object_bytes,
                    )
                    .unwrap_or(usize::MAX),
                    control_send_reserve,
                },
                send_spool_capacity,
                sync_context.genesis.committee.members.len(),
                send_peer_capacity,
                send_shutdown_receiver,
            ),
        )
        .graceful(send_shutdown),
        supervised(
            "sync",
            failure.clone(),
            sync_loop(
                sync,
                sync_context.clone(),
                spool_capacity,
                sync_shutdown_receiver,
            ),
        )
        .graceful(sync_shutdown),
        supervised("timer", failure.clone(), {
            let host = host.clone();
            async move {
                run_timer_lane(timer, host, spool_capacity, move |kind, value| {
                    timer_deadline(absolute_timing.as_deref(), kind, value)
                        .map_err(|error| error.to_string())
                })
                .await?;
                Ok(())
            }
        }),
        supervised(
            "delivery",
            failure.clone(),
            delivery_loop(
                delivery,
                host.clone(),
                coordinator.clone(),
                Arc::clone(&durable_commit_gate),
                transaction_wakeup.clone(),
            ),
        ),
    ];
    tasks.extend(spawn_local_work_workers(
        local_work,
        &sync_context,
        failure,
        spool_capacity,
        max_pending_actions,
        &durable_commit_gate,
        transaction_wakeup,
    ));
    tasks
}

/// Decouples the host's atomic-turn reservation lanes from task execution.
///
/// Each source receiver is continuously drained into a second bounded FIFO.
/// This leaves reservation headroom while a lane executor is doing I/O or
/// retrying an exact completion. In particular, a turn which broadcasts to
/// several peers cannot deadlock its first completion behind the remaining
/// sends. Delivery still has exactly one FIFO consumer, so ledger order is
/// unchanged.
fn spool_lane<T: Send + 'static>(
    source: tokio::sync::mpsc::Receiver<T>,
    capacity: usize,
    lane: &'static str,
    failure: ConsensusFailureContext,
) -> (tokio::sync::mpsc::Receiver<T>, RuntimeTask) {
    let host = failure.host.clone();
    let (receiver, drain) = runtime_host::lane_spool(source, capacity, move |_| {
        host.notify_lane_dequeued();
    });
    let task = supervised_once(lane, failure, async move {
        drain.await.map_err(anyhow::Error::msg)
    });
    (receiver, task)
}

#[cfg(feature = "benchmark")]
fn spool_send_lane(
    source: tokio::sync::mpsc::Receiver<SendPeerTask>,
    capacity: usize,
    metrics: Arc<PerformanceMetrics>,
    factory: Arc<dyn ProtocolFactory>,
    absolute_timing: Option<Arc<dyn AbsoluteTiming>>,
    failure: ConsensusFailureContext,
) -> (tokio::sync::mpsc::Receiver<SendPeerTask>, RuntimeTask) {
    let host = failure.host.clone();
    let (receiver, drain) = runtime_host::lane_spool(source, capacity, move |item| {
        host.notify_lane_dequeued();
        let latency_start =
            types::strict_decode(&item.message_core_borsh, item.message_core_borsh.len())
                .ok()
                .and_then(|core| {
                    match factory
                        .verifier_bundle()
                        .codec()
                        .proposal_start_unix_ms(&core)
                    {
                        Some(start) => absolute_timing
                            .as_ref()?
                            .deadline_instant(start)
                            .ok()
                            .map(tokio::time::Instant::into_std),
                        None => Some(std::time::Instant::now()),
                    }
                });
        let confirmed =
            metrics.confirm_declared_block_refs(&item.context.declared_object_refs, latency_start);
        if confirmed > 0 {
            tracing::debug!(target: "dataplane::runtime", confirmed, "local consensus proposal send dispatched");
        }
    });
    let task = supervised_once("send-spool", failure, async move {
        drain.await.map_err(anyhow::Error::msg)
    });
    (receiver, task)
}

fn supervised(
    lane: &'static str,
    failure: ConsensusFailureContext,
    worker: impl std::future::Future<Output = Result<()>> + Send + 'static,
) -> RuntimeTask {
    let worker = tokio::spawn(worker);
    let worker_abort = worker.abort_handle();
    let supervisor = tokio::spawn(async move {
        let error = match worker.await {
            Ok(Ok(())) => anyhow!("consensus worker stopped unexpectedly"),
            Ok(Err(error)) => error,
            Err(error) => anyhow!("consensus worker task failed: {error}"),
        };
        failure.fail(lane, &error).await;
    });
    RuntimeTask::observed(worker_abort, supervisor)
}

fn supervised_once(
    lane: &'static str,
    failure: ConsensusFailureContext,
    worker: impl std::future::Future<Output = Result<()>> + Send + 'static,
) -> RuntimeTask {
    let worker = tokio::spawn(worker);
    let worker_abort = worker.abort_handle();
    let supervisor = tokio::spawn(async move {
        match worker.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failure.fail(lane, &error).await,
            Err(error) => {
                failure
                    .fail(lane, &anyhow!("consensus worker task failed: {error}"))
                    .await;
            }
        }
    });
    RuntimeTask::observed(worker_abort, supervisor)
}

fn execution_config(genesis: &GenesisContext, genesis_hash: Hash32) -> ExecutionConfig {
    let limits = &genesis.genesis.consensus_critical_limits;
    ExecutionConfig {
        chain_id: genesis.genesis.chain_id,
        genesis_hash,
        epoch: genesis.manifest.epoch.0,
        max_tx_bytes: limits.max_tx_bytes,
        max_memo_bytes: limits.max_memo_bytes,
        max_transactions_per_block: limits.max_transactions_per_block,
        max_block_bytes: limits.max_block_bytes,
        max_tx_lifetime_blocks: limits.max_tx_lifetime_blocks,
    }
}

fn host_mode(mode: NodeRunMode) -> RunMode {
    match mode {
        NodeRunMode::Default => RunMode::Default,
        #[cfg(not(feature = "performance"))]
        NodeRunMode::Debug => RunMode::Debug,
        #[cfg(feature = "performance")]
        NodeRunMode::Performance => RunMode::Performance,
    }
}

async fn absolute_schedule_observation(
    absolute_timing: Option<&dyn AbsoluteTiming>,
    contract: Option<types::AbsoluteSchedulerContract>,
    scheduler_kind: SchedulerKind,
) -> Result<Option<consensus_api::AbsoluteScheduleObservation>> {
    ensure!(
        matches!(scheduler_kind, SchedulerKind::Absolute) == contract.is_some(),
        "scheduler kind and protocol timing contract disagree"
    );
    ensure!(
        contract.is_some() == absolute_timing.is_some(),
        "absolute scheduler and validated timing gate disagree"
    );
    match (contract, absolute_timing) {
        (None, None) => Ok(None),
        (Some(contract), Some(gate)) => {
            ensure!(
                gate.contract() == contract,
                "absolute timing gate does not match the active manifest"
            );
            gate.schedule_observation().await.map(Some)
        }
        _ => unreachable!("presence equivalence checked above"),
    }
}

fn external_event(lifecycle_generation: u64, body: EngineEventBody) -> EngineEvent {
    EngineEvent {
        lifecycle_generation,
        body,
    }
}

async fn submit_local_with_backpressure(
    host: &HostHandle,
    event: EngineEvent,
) -> Result<EventDisposition> {
    submit_event_with_backpressure(host, event, true).await
}

async fn submit_event_with_backpressure(
    host: &HostHandle,
    event: EngineEvent,
    local: bool,
) -> Result<EventDisposition> {
    let pending_ingress = host.begin_ingress()?;
    submit_event_with_backpressure_registered(host, event, local, &pending_ingress).await
}

async fn submit_event_with_backpressure_registered(
    host: &HostHandle,
    event: EngineEvent,
    local: bool,
    pending_ingress: &runtime_host::PendingIngress,
) -> Result<EventDisposition> {
    let event = Arc::new(event);
    loop {
        let capacity_changed = host.capacity_changed();
        let result = if local {
            host.submit_local_shared_registered(Arc::clone(&event), pending_ingress)
                .await
        } else {
            host.submit_external_shared_registered(Arc::clone(&event), pending_ingress)
                .await
        };
        match result {
            Ok(disposition) => return Ok(disposition),
            Err(HostError::IngressBackpressured) if local => {
                capacity_changed.await;
            }
            Err(
                HostError::Backpressured { .. }
                | HostError::PendingBackpressured { .. }
                | HostError::AttachmentBackpressured { .. }
                | HostError::MailboxFull,
            ) => {
                capacity_changed.await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn require_applied(disposition: EventDisposition, operation: &str) -> Result<()> {
    ensure!(
        disposition == EventDisposition::Applied,
        "{operation} was rejected as stale"
    );
    Ok(())
}

fn finalized_anchor(genesis_hash: Hash32, head: Head) -> FinalizedExecutionAnchor {
    FinalizedExecutionAnchor {
        genesis_hash,
        block_id: head.block_id,
        height: head.height,
        state_root: head.state_root,
    }
}

fn block_value(executed: &ExecutedBlock) -> BlockValue {
    BlockValue {
        block_id: executed.block_id(),
        parent_block_id: executed.block().header.parent_block_id,
        height: executed.block().header.height,
    }
}
