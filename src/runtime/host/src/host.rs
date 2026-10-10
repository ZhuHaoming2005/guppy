use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use consensus_api::{
    ConsensusEngine, EngineActionIntent, EngineError, EngineEvent, EngineEventBody,
    EngineRuntimeContext, EngineStatus, EngineTransition, SNAPSHOT_EXPORT_OVERLOADED,
    SNAPSHOT_EXPORT_READY, SNAPSHOT_EXPORT_SOURCE_UNAVAILABLE, SNAPSHOT_INSTALL_INVALID,
    SNAPSHOT_INSTALL_VALID, SharedContentAttachment, WorkAuthorization,
};
use crypto::{authority_operation_id, hash_borsh, timer_token, work_request_id};
use thiserror::Error;
use tokio::{
    sync::{
        mpsc::{self, PermitIterator, error::TrySendError},
        oneshot, watch,
    },
    task::JoinHandle,
};
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, AuthorityOperationId, AuthorityOperationKind,
    BlockId, CanonicalActionBody, CanonicalActionPayload, ContentAttachment, Hash32, LocalWorkBody,
    MessageId, NodeId, RecoverySessionId, SyncObjectSelector, TimerOperation, TimerToken, Validate,
    WorkClass, WorkRequestId, WorkSubject,
};

use crate::{
    ActionCompletion, ActionContext, ActionLanes, ActionTicket, AttachmentByteBudget,
    AttachmentByteReservation, DataSource, DeliveryTask, HostConfig, LaneCapacities, LaneSenders,
    LocalWorkTask, ProposalCompletion, ProtocolStateJournal, RunMode, SendPeerTask,
    SnapshotExportCompletion, SnapshotInstallCompletion, SyncTask, TimerTask, ValidationCompletion,
    shared_attachment_byte_bound,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventDisposition {
    Applied,
    StaleGeneration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionDisposition {
    Applied,
    StaleGeneration,
    Retired,
}

fn durable_claim_backpressure() -> HostError {
    HostError::Backpressured {
        lane: "durable-commit",
        required: 1,
        available: 0,
    }
}

/// Stopped-engine diagnostics; the summary is untrusted until [`Self::verify`] succeeds.
#[derive(Debug, PartialEq, Eq)]
pub struct ProtocolSafetyFault {
    pub evidence: consensus_api::ProtocolSafetyEvidence,
    pub claimed_summary: consensus_api::ProtocolSafetyEvidenceSummary,
}

impl ProtocolSafetyFault {
    /// # Errors
    /// Rejects invalid evidence or an engine summary that differs from the
    /// independently computed, genesis-bound result.
    pub fn verify(
        &self,
        verifier: &dyn consensus_api::ProtocolVerifierBundle,
    ) -> Result<
        consensus_api::ProtocolSafetyEvidenceSummary,
        consensus_api::SafetyEvidenceVerificationError,
    > {
        let summary = verifier.verify_protocol_safety_evidence(&self.evidence)?;
        if summary != self.claimed_summary {
            return Err(consensus_api::SafetyEvidenceVerificationError::ProjectionMismatch);
        }
        Ok(summary)
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HostError {
    #[error("invalid host configuration: {0}")]
    InvalidConfiguration(String),
    #[error("engine mailbox is full")]
    MailboxFull,
    #[error("engine mailbox is closed")]
    MailboxClosed,
    #[error("invalid external engine event: {0}")]
    InvalidExternalEvent(String),
    #[error("engine rejected an input: {0}")]
    EngineRejected(String),
    #[error("consensus engine fault: {0}")]
    EngineFault(String),
    #[error("consensus engine stopped with protocol safety evidence")]
    ProtocolSafetyEvidence(Arc<ProtocolSafetyFault>),
    #[error("invalid engine transition: {0}")]
    InvalidTransition(String),
    #[error("protocol-state journal failed: {0}")]
    Journal(String),
    #[error("{0} action lane is closed")]
    LaneClosed(&'static str),
    #[error(
        "{lane} action lane is backpressured: a bounded turn requires {required} slots ({available} available)"
    )]
    Backpressured {
        lane: &'static str,
        required: usize,
        available: usize,
    },
    #[error(
        "pending action correlation is backpressured: a bounded turn requires {required} slots ({available} available)"
    )]
    PendingBackpressured { required: usize, available: usize },
    #[error("protocol ingress needs sender retry")]
    IngressBackpressured,
    #[error(
        "action attachment bytes are backpressured: a bounded turn requires {required} bytes ({available} available)"
    )]
    AttachmentBackpressured { required: usize, available: usize },
    #[error("completion does not match its active action: {0}")]
    CompletionMismatch(String),
    #[error("host identity allocation failed: {0}")]
    Identity(String),
}

impl HostError {
    const fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::EngineFault(_)
                | Self::ProtocolSafetyEvidence(_)
                | Self::InvalidTransition(_)
                | Self::Journal(_)
                | Self::LaneClosed(_)
                | Self::Identity(_)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostStatus {
    pub lifecycle_generation: u64,
    pub pending_actions: usize,
    pub engine: EngineStatus,
}

#[derive(Clone)]
pub struct HostHandle {
    capacity_changed: Arc<tokio::sync::Notify>,
    pub(crate) observes_validation_availability: bool,
    external_mailbox: mpsc::Sender<ExternalCommand>,
    priority_mailbox: mpsc::Sender<PriorityCommand>,
    sync_actions: watch::Receiver<BTreeSet<ActionTicket>>,
    safety_fault: Arc<OnceLock<Arc<ProtocolSafetyFault>>>,
    ingress: Arc<ingress::IngressTracker>,
    engine_recovery_complete: Arc<AtomicBool>,
}

/// A pressure-only reference snapshot. Dropping it releases the engine turn.
/// Use solely for a short in-memory cache sweep: never await another host
/// command or perform network/storage I/O while holding this guard.
pub struct BlockCacheGuard {
    pub lifecycle_generation: u64,
    pub roots: BTreeSet<BlockId>,
    _release: oneshot::Sender<()>,
}

impl HostHandle {
    /// Wakes bounded-turn retries after a runtime drains an action lane.
    /// Call at dequeue, before waiting on a downstream worker or I/O.
    pub fn notify_lane_dequeued(&self) {
        self.capacity_changed.notify_waiters();
    }

    /// Registers before attempting admission so releases during that attempt
    /// cannot be missed. This waits without reserving completion headroom.
    pub fn capacity_changed(&self) -> impl std::future::Future<Output = ()> + '_ {
        let changed = self.capacity_changed.notified();
        async move {
            tokio::select! {
                () = changed => {},
                () = self.priority_mailbox.closed() => {},
                // ponytail: raw action receivers and engine-private pressure
                // cannot signal capacity; retain a 100 ms fallback, not a hot poll.
                () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {},
            }
        }
    }

    /// Readiness of the last successfully published engine transition.
    #[must_use]
    pub fn engine_recovery_complete(&self) -> bool {
        self.engine_recovery_complete.load(Ordering::Acquire)
    }

    /// Registers authenticated ingress before sidecar work or mailbox retries.
    /// # Errors
    /// Rejects an unrepresentable host clock.
    pub fn begin_ingress(&self) -> Result<PendingIngress, HostError> {
        self.ingress.begin()
    }
    /// Available after fail-stop even when the actor and mailboxes have closed.
    #[must_use]
    pub fn protocol_safety_fault(&self) -> Option<Arc<ProtocolSafetyFault>> {
        self.safety_fault.get().cloned()
    }

    /// Reads a bounded public object from the exact running generation.
    /// # Errors
    /// Returns a closed mailbox, encoding failure or oversized-object error.
    pub async fn public_protocol_object(
        &self,
        lifecycle_generation: u64,
        kind: u16,
        object_id: Hash32,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::PublicProtocolObject {
                lifecycle_generation,
                kind,
                object_id,
                max_bytes,
                reply,
            })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Watches exact live SYNC tickets without polling the engine mailbox.
    /// Newly published and still-live SYNC authorizations must appear in the
    /// engine's `active_work_authorizations` projection. A successful turn retires
    /// tickets whose authorization disappeared, not all work from an old view.
    #[must_use]
    pub fn sync_actions(&self) -> watch::Receiver<BTreeSet<ActionTicket>> {
        self.sync_actions.clone()
    }

    /// Checks an exact validation ticket before retrying missing public data.
    /// Revoked authorizations retire only that pending ticket. This is a
    /// cache-miss check, not permission to bypass normal completion binding.
    ///
    /// # Errors
    /// Returns a mismatch for a live non-validation ticket or a closed host.
    pub async fn validation_is_live(&self, ticket: ActionTicket) -> Result<bool, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::ValidationIsLive { ticket, reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Fixes private-state and pending-action roots while the data plane
    /// reclaims unused execution branches. Not used on the ordinary hot path.
    ///
    /// # Errors
    /// Returns a closed-host error or an engine reference-projection error.
    pub async fn guard_block_cache(&self) -> Result<BlockCacheGuard, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::BlockCache { reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Rejects new ingress immediately when the bounded engine mailbox is full.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::MailboxFull`] under ingress load,
    /// [`HostError::Backpressured`] when the candidate output cannot reserve
    /// lane slots, [`HostError::AttachmentBackpressured`] when its actual
    /// attachment bytes do not fit,
    /// [`HostError::PendingBackpressured`] when exact completion correlation
    /// has reached its bounded headroom, or the input/engine/host error produced
    /// by the serialized turn.
    pub async fn submit_external(&self, event: EngineEvent) -> Result<EventDisposition, HostError> {
        self.submit_external_shared(Arc::new(event)).await
    }

    /// Submits a shared event so callers can retry bounded backpressure
    /// without repeatedly cloning protocol payload buffers.
    ///
    /// # Errors
    ///
    /// Returns the same bounded mailbox, scheduling, engine, and host errors
    /// as [`Self::submit_external`].
    pub async fn submit_external_shared(
        &self,
        event: Arc<EngineEvent>,
    ) -> Result<EventDisposition, HostError> {
        let ingress = self.begin_ingress()?;
        self.submit_external_shared_registered(event, &ingress)
            .await
    }

    /// Preserves one live ingress registration across backpressure retries.
    /// # Errors
    /// Returns the same errors as `submit_external_shared`.
    pub async fn submit_external_shared_registered(
        &self,
        event: Arc<EngineEvent>,
        ingress: &PendingIngress,
    ) -> Result<EventDisposition, HostError> {
        if !ingress.belongs_to(&self.ingress) {
            return Err(HostError::InvalidExternalEvent(
                "ingress belongs to another host".into(),
            ));
        }
        let (reply, response) = oneshot::channel();
        self.external_mailbox
            .try_send(ExternalCommand {
                event,
                reply,
                received_unix_ms: ingress.received_unix_ms(),
                _ingress: ingress.clone(),
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => HostError::MailboxFull,
                mpsc::error::TrySendError::Closed(_) => HostError::MailboxClosed,
            })?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Submits a host-generated demand/lifecycle event or authenticated local
    /// loopback through the bounded completion mailbox. Remote messages cannot
    /// use this lane. Actual-output capacity checks and fairness still apply.
    ///
    /// # Errors
    /// Returns invalid-input, bounded-turn, or closed-host errors.
    pub async fn submit_local_shared(
        &self,
        event: Arc<EngineEvent>,
    ) -> Result<EventDisposition, HostError> {
        let ingress = self.begin_ingress()?;
        self.submit_local_shared_registered(event, &ingress).await
    }

    /// Preserves the local loopback registration across backpressure retries.
    /// # Errors
    /// Returns the same errors as `submit_local_shared`.
    pub async fn submit_local_shared_registered(
        &self,
        event: Arc<EngineEvent>,
        ingress: &PendingIngress,
    ) -> Result<EventDisposition, HostError> {
        if !ingress.belongs_to(&self.ingress) {
            return Err(HostError::InvalidExternalEvent(
                "ingress belongs to another host".into(),
            ));
        }
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::Local(ExternalCommand {
                event,
                reply,
                received_unix_ms: ingress.received_unix_ms(),
                _ingress: ingress.clone(),
            }))
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Completion delivery waits for mailbox capacity. The host reserves the
    /// candidate transition's actual output before the engine commits it.
    /// Backpressure leaves the action pending and engine state untouched, so
    /// the executor may retry after downstream work drains.
    ///
    /// # Errors
    ///
    /// Returns a strict correlation error, an engine/host error, or
    /// [`HostError::MailboxClosed`] after shutdown/fail-stop.
    pub async fn complete(
        &self,
        completion: ActionCompletion,
    ) -> Result<CompletionDisposition, HostError> {
        let ingress = matches!(&completion, ActionCompletion::Sync { .. })
            .then(|| self.begin_ingress())
            .transpose()?;
        self.complete_registered(completion, ingress.as_ref()).await
    }

    pub(crate) async fn complete_registered(
        &self,
        completion: ActionCompletion,
        ingress: Option<&PendingIngress>,
    ) -> Result<CompletionDisposition, HostError> {
        if ingress.is_some_and(|i| !i.belongs_to(&self.ingress)) {
            return Err(HostError::InvalidExternalEvent(
                "completion registration belongs to another host".into(),
            ));
        }
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::Complete {
                completion: Box::new(completion),
                ingress: ingress.cloned(),
                reply,
            })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Retires one exact SYNC action without synthesizing an engine event.
    ///
    /// This is used only after another semantically equivalent fan-out action
    /// has satisfied the engine authorization. Generation and action identity
    /// remain exact; stale and already-retired tickets are idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::CompletionMismatch`] if the ticket names a live
    /// non-SYNC action, or [`HostError::MailboxClosed`] after shutdown.
    pub async fn retire_sync(
        &self,
        ticket: ActionTicket,
    ) -> Result<CompletionDisposition, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::RetireSync { ticket, reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Claims one exact durable action while its host-side commit is in flight.
    ///
    /// Snapshot claims first check completion output capacity, then freeze
    /// other engine turns to preserve their revocable authorization. Delivery
    /// claims order ledger writes and lifecycle changes but let unrelated votes,
    /// timers and completions progress. Stale tickets are reported without claiming.
    ///
    /// # Errors
    ///
    /// Returns backpressure while earlier durable work or completion output
    /// must drain, or [`HostError::MailboxClosed`] after shutdown/fail-stop.
    pub async fn claim_durable_action(
        &self,
        ticket: ActionTicket,
    ) -> Result<CompletionDisposition, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::ClaimDurable { ticket, reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)?
    }

    /// Returns the current protocol-independent host projection.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::MailboxClosed`] after shutdown/fail-stop.
    pub async fn status(&self) -> Result<HostStatus, HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::Status { reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)
    }

    /// Stops the actor after all commands ahead of this request.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::MailboxClosed`] if the actor already stopped.
    pub async fn shutdown(&self) -> Result<(), HostError> {
        let (reply, response) = oneshot::channel();
        self.priority_mailbox
            .send(PriorityCommand::Shutdown { reply })
            .await
            .map_err(|_| HostError::MailboxClosed)?;
        response.await.map_err(|_| HostError::MailboxClosed)
    }

    #[cfg(test)]
    pub(crate) fn external_capacity(&self) -> usize {
        self.external_mailbox.capacity()
    }

    #[cfg(test)]
    pub(crate) fn priority_capacity(&self) -> usize {
        self.priority_mailbox.capacity()
    }
}

pub struct RunningHost {
    pub handle: HostHandle,
    pub lanes: ActionLanes,
    pub task: JoinHandle<Result<(), HostError>>,
}

/// Process-local evidence installed before event/action publication opens.
#[derive(Clone, Copy, Debug)]
pub struct HostRuntimeBindings {
    pub runtime_context: EngineRuntimeContext,
}

/// Starts the single owner of the consensus engine and the five bounded work
/// lanes. The caller retains only the handle and lane receivers; the engine can
/// therefore never be entered concurrently.
///
/// # Errors
///
/// Returns [`HostError::InvalidConfiguration`] when queue bounds, identity,
/// journal schema, or mode persistence do not match.
pub fn spawn_host(
    config: HostConfig,
    engine: Box<dyn ConsensusEngine>,
    journal: Arc<dyn ProtocolStateJournal>,
) -> Result<RunningHost, HostError> {
    let mut runtime_context = EngineRuntimeContext::new(config.boot_id, None);
    runtime_context.durable_storage = matches!(config.mode, RunMode::Default);
    runtime_context.inspect_full_state = matches!(config.mode, RunMode::Debug);
    runtime_context.proposal_pace_ms = config.mode.proposal_pace_ms();
    spawn_host_with_bindings(
        config,
        engine,
        journal,
        &HostRuntimeBindings { runtime_context },
    )
}

/// Starts a host after rebinding absolute-schedule evidence.
/// This is the restart entry point for protocols that consume those ABI inputs.
///
/// # Errors
///
/// Returns [`HostError::InvalidConfiguration`] when the runtime bindings or
/// engine rebind are rejected, in addition to the errors from [`spawn_host`].
pub fn spawn_host_with_bindings(
    config: HostConfig,
    mut engine: Box<dyn ConsensusEngine>,
    journal: Arc<dyn ProtocolStateJournal>,
    bindings: &HostRuntimeBindings,
) -> Result<RunningHost, HostError> {
    let config = config
        .validate(journal.as_ref())
        .map_err(HostError::InvalidConfiguration)?;
    let expected_durable_storage = matches!(config.mode, RunMode::Default);
    let expected_full_inspection = matches!(config.mode, RunMode::Debug);
    if bindings.runtime_context.boot_id != config.boot_id
        || bindings.runtime_context.durable_storage != expected_durable_storage
        || bindings.runtime_context.inspect_full_state != expected_full_inspection
        || bindings.runtime_context.proposal_pace_ms != config.mode.proposal_pace_ms()
    {
        return Err(HostError::InvalidConfiguration(
            "engine runtime context disagrees with host identity or run mode".to_owned(),
        ));
    }
    engine
        .rebind_runtime(bindings.runtime_context)
        .map_err(|error| HostError::InvalidConfiguration(error.to_string()))?;
    let (external_mailbox, external_commands) = mpsc::channel(config.engine_mailbox_capacity);
    let (priority_mailbox, priority_commands) = mpsc::channel(config.engine_mailbox_capacity);
    let (send_tx, send) = mpsc::channel(config.lanes.send);
    let (local_work_tx, local_work) = mpsc::channel(config.lanes.local_work);
    let (sync_tx, sync) = mpsc::channel(config.lanes.sync);
    let (timer_tx, timer) = mpsc::channel(config.lanes.timer);
    let (delivery_tx, delivery) = mpsc::channel(config.lanes.delivery);
    let senders = LaneSenders {
        send: send_tx,
        local_work: local_work_tx,
        sync: sync_tx,
        timer: timer_tx,
        delivery: delivery_tx,
    };
    let actor = HostActor::new(config, engine, journal);
    let sync_actions = actor.sync_actions.subscribe();
    let safety_fault = Arc::clone(&actor.safety_fault);
    let ingress = Arc::clone(&actor.ingress);
    let engine_recovery_complete = Arc::clone(&actor.engine_recovery_complete);
    let observes_validation_availability = actor.engine.observes_validation_availability();
    let capacity_changed = Arc::clone(&actor.attachment_budget.capacity_changed);
    let task = tokio::spawn(actor.run(external_commands, priority_commands, senders));
    Ok(RunningHost {
        handle: HostHandle {
            capacity_changed,
            observes_validation_availability,
            external_mailbox,
            priority_mailbox,
            sync_actions,
            safety_fault,
            ingress,
            engine_recovery_complete,
        },
        lanes: ActionLanes {
            send,
            local_work,
            sync,
            timer,
            delivery,
        },
        task,
    })
}

struct ExternalCommand {
    event: Arc<EngineEvent>,
    reply: oneshot::Sender<Result<EventDisposition, HostError>>,
    received_unix_ms: u64,
    _ingress: PendingIngress,
}

/// Samples host event time without adding wall-clock reads to engines.
/// # Errors
/// Rejects clocks outside the representable Unix millisecond range.
pub fn event_unix_ms() -> Result<u64, HostError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| HostError::Identity("invalid host event clock".into()))
}

enum PriorityCommand {
    PublicProtocolObject {
        lifecycle_generation: u64,
        kind: u16,
        object_id: Hash32,
        max_bytes: usize,
        reply: oneshot::Sender<Result<Option<Vec<u8>>, HostError>>,
    },
    BlockCache {
        reply: oneshot::Sender<Result<BlockCacheGuard, HostError>>,
    },
    Local(ExternalCommand),
    Complete {
        completion: Box<ActionCompletion>,
        ingress: Option<PendingIngress>,
        reply: oneshot::Sender<Result<CompletionDisposition, HostError>>,
    },
    RetireSync {
        ticket: ActionTicket,
        reply: oneshot::Sender<Result<CompletionDisposition, HostError>>,
    },
    ValidationIsLive {
        ticket: ActionTicket,
        reply: oneshot::Sender<Result<bool, HostError>>,
    },
    ClaimDurable {
        ticket: ActionTicket,
        reply: oneshot::Sender<Result<CompletionDisposition, HostError>>,
    },
    Status {
        reply: oneshot::Sender<HostStatus>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct HostActor {
    config: HostConfig,
    engine: Box<dyn ConsensusEngine>,
    journal: Arc<dyn ProtocolStateJournal>,
    turn_sequence: u64,
    authority_counter: u64,
    pending: BTreeMap<ActionId, PendingAction>,
    pending_sync: BTreeMap<ActionId, WorkAuthorization>,
    active_work: BTreeSet<WorkAuthorization>,
    active_timers: BTreeMap<TimerKey, ActionId>,
    durable_claim: Option<ActionTicket>,
    attachment_budget: Arc<AttachmentByteBudget>,
    sync_actions: watch::Sender<BTreeSet<ActionTicket>>,
    safety_fault: Arc<OnceLock<Arc<ProtocolSafetyFault>>>,
    ingress: Arc<ingress::IngressTracker>,
    engine_recovery_complete: Arc<AtomicBool>,
}

/// Preserves low-load completion/status priority while bounding how long a
/// continuously-ready priority mailbox may delay already-queued ingress.
pub(crate) const MAX_CONSECUTIVE_PRIORITY_COMMANDS: usize = 16;

mod actor;
mod ingress;
pub use ingress::PendingIngress;

fn next_turn_sequence(current: u64) -> Result<u64, HostError> {
    current
        .checked_add(1)
        .ok_or_else(|| HostError::Identity("engine turn sequence overflow".into()))
}

pub(crate) fn retained_attachment_bytes(
    attachments: &[ContentAttachment],
) -> Result<usize, HostError> {
    if attachments.is_empty() {
        return Ok(0);
    }
    let canonical_bytes = attachments.iter().try_fold(0_usize, |total, attachment| {
        total
            .checked_add(attachment.canonical_bytes.len())
            .ok_or_else(|| {
                HostError::InvalidTransition("content attachment byte size overflowed".into())
            })
    })?;
    shared_attachment_byte_bound(canonical_bytes, attachments.len()).ok_or_else(|| {
        HostError::InvalidTransition("content attachment retained byte size overflowed".into())
    })
}

#[cfg(test)]
mod turn_sequence_tests {
    use super::{EngineError, HostError, map_engine_error, next_turn_sequence};

    #[test]
    fn turn_sequence_overflow_fails_closed() {
        assert_eq!(
            next_turn_sequence(u64::MAX),
            Err(HostError::Identity("engine turn sequence overflow".into()))
        );
    }

    #[test]
    fn engine_backpressure_maps_to_retryable_host_backpressure() {
        assert_eq!(
            map_engine_error(EngineError::Backpressured {
                required: 1,
                available: 0,
            }),
            HostError::PendingBackpressured {
                required: 1,
                available: 0,
            }
        );
    }

    #[test]
    fn refused_ingress_is_nonfatal_and_requires_sender_retry() {
        let error = map_engine_error(EngineError::IngressBackpressured);
        assert_eq!(error, HostError::IngressBackpressured);
        assert!(!error.is_fatal());
    }
}

fn map_engine_error(error: EngineError) -> HostError {
    match error {
        EngineError::ProtocolSafetyEvidence {
            evidence,
            claimed_summary,
        } => HostError::ProtocolSafetyEvidence(Arc::new(ProtocolSafetyFault {
            evidence: *evidence,
            claimed_summary: *claimed_summary,
        })),
        EngineError::InvalidInput(message) => HostError::EngineRejected(message),
        EngineError::IngressBackpressured => HostError::IngressBackpressured,
        EngineError::Backpressured {
            required,
            available,
        } => HostError::PendingBackpressured {
            required,
            available,
        },
        other => HostError::EngineFault(other.to_string()),
    }
}

fn validate_data_source(
    local_node_id: NodeId,
    recipient: NodeId,
    expected_session: Option<RecoverySessionId>,
    source: DataSource,
) -> Result<(), HostError> {
    let valid = match source {
        DataSource::FreshPeerRecovery(session) => {
            recipient != local_node_id && expected_session == Some(session) && !session.is_zero()
        }
        DataSource::DeclaredLocalStable => recipient == local_node_id && expected_session.is_none(),
        DataSource::PublicLedger => recipient != local_node_id && expected_session.is_none(),
    };
    if valid {
        Ok(())
    } else {
        Err(HostError::CompletionMismatch(
            "data source is not bound to the SYNC recipient/recovery session".into(),
        ))
    }
}

fn completion_name(completion: &ActionCompletion) -> &'static str {
    match completion {
        ActionCompletion::ValidationAvailability { .. } => "ValidationAvailability",
        ActionCompletion::SendPeer { .. } => "SEND_PEER",
        ActionCompletion::Proposal { .. } => "BUILD_PROPOSAL",
        ActionCompletion::Validation { .. } => "VALIDATION",
        ActionCompletion::Sync { .. } => "SYNC",
        ActionCompletion::TimerFired { .. } => "TIMER",
        ActionCompletion::SnapshotExport { .. } => "SNAPSHOT_EXPORT",
        ActionCompletion::SnapshotInstall { .. } => "SNAPSHOT_INSTALL",
        ActionCompletion::DeliveryFinalized { .. } => "DELIVERY",
    }
}

fn pending_local_work(work_request_id: WorkRequestId, work: &LocalWorkBody) -> PendingKind {
    match work {
        LocalWorkBody::BuildProposal {
            parent_block_id, ..
        } => PendingKind::Proposal {
            work_request_id,
            parent_block_id: *parent_block_id,
        },
        LocalWorkBody::ValidateBlock {
            class,
            subject,
            authorization_digest,
            ..
        } => PendingKind::Validation {
            work_request_id,
            class: *class,
            subject: subject.clone(),
            authorization_digest: *authorization_digest,
            permits_block_value: true,
        },
        LocalWorkBody::ExportSnapshot {
            requester,
            operation_id,
            request_digest,
            ..
        } => PendingKind::SnapshotExport {
            work_request_id,
            requester: *requester,
            operation_id: *operation_id,
            request_digest: *request_digest,
        },
        LocalWorkBody::InstallSnapshot {
            source,
            operation_id,
            request_digest,
            snapshot_ref,
            class,
            subject,
            authorization_digest,
            ..
        } => PendingKind::SnapshotInstall {
            work_request_id,
            source: *source,
            operation_id: *operation_id,
            request_digest: *request_digest,
            snapshot_ref: snapshot_ref.clone(),
            class: *class,
            subject: subject.clone(),
            authorization_digest: *authorization_digest,
        },
    }
}

fn require_active_timer(
    timers: &BTreeMap<TimerKey, ActionId>,
    key: &TimerKey,
    expected: ActionId,
) -> Result<(), HostError> {
    if timers.get(key) == Some(&expected) {
        Ok(())
    } else {
        Err(HostError::InvalidTransition(
            "timer cancel/replace does not name the active action".into(),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TimerKey {
    kind: u16,
    scope: Vec<u8>,
}

impl TimerKey {
    fn new(kind: u16, scope: Vec<u8>) -> Self {
        Self { kind, scope }
    }
}

#[derive(Clone)]
struct PendingAction {
    action_id: ActionId,
    lifecycle_generation: u64,
    turn_sequence: u64,
    action_index: u32,
    object_refs: Arc<[ActionObjectRef]>,
    kind: PendingKind,
}

#[derive(Clone)]
enum PendingKind {
    SendPeer {
        recipient: NodeId,
        message_id: Hash32,
    },
    Proposal {
        work_request_id: WorkRequestId,
        parent_block_id: BlockId,
    },
    Validation {
        work_request_id: WorkRequestId,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
        permits_block_value: bool,
    },
    Sync {
        work_request_id: WorkRequestId,
        recipient: NodeId,
        selector: SyncObjectSelector,
        recovery_session_id: Option<RecoverySessionId>,
        authorization: WorkAuthorization,
    },
    Timer {
        timer_token: TimerToken,
        timer_kind: u16,
        timer_scope_borsh: Vec<u8>,
    },
    SnapshotExport {
        work_request_id: WorkRequestId,
        requester: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
    },
    SnapshotInstall {
        work_request_id: WorkRequestId,
        source: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
        snapshot_ref: ActionObjectRef,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
    },
    Delivery {
        authority_operation_id: AuthorityOperationId,
    },
}

impl PendingKind {
    fn sync_is_revoked(&self, active: &BTreeSet<WorkAuthorization>) -> bool {
        matches!(self, Self::Sync { authorization, .. } if !active.contains(authorization))
    }

    const fn name(&self) -> &'static str {
        match self {
            Self::SendPeer { .. } => "SEND_PEER",
            Self::Proposal { .. } => "BUILD_PROPOSAL",
            Self::Validation { .. } => "VALIDATION",
            Self::Sync { .. } => "SYNC",
            Self::Timer { .. } => "TIMER",
            Self::SnapshotExport { .. } => "SNAPSHOT_EXPORT",
            Self::SnapshotInstall { .. } => "SNAPSHOT_INSTALL",
            Self::Delivery { .. } => "DELIVERY",
        }
    }
}

enum PlannedTask {
    Send(SendPeerTask),
    LocalWork(LocalWorkTask),
    Sync(SyncTask),
    Timer(TimerTask),
    Delivery(DeliveryTask),
}

#[allow(clippy::too_many_arguments)]
fn reserve_admitted_transition<'a>(
    config: &HostConfig,
    pending: &BTreeMap<ActionId, PendingAction>,
    pending_sync: &BTreeMap<ActionId, WorkAuthorization>,
    attachment_budget: &Arc<AttachmentByteBudget>,
    lanes: &'a LaneSenders,
    transition: &EngineTransition,
    active: &BTreeSet<WorkAuthorization>,
    preserve_progress: bool,
) -> Result<(LanePermits<'a>, AttachmentByteReservation), HostError> {
    let counts = TaskCounts::from_intents(&transition.action_intents);
    let action_reserve = if preserve_progress {
        config.ingress_action_reserve
    } else {
        LaneCapacities::uniform(0)
    };
    let pending_reserve = action_reserve
        .checked_sum()
        .ok_or_else(|| HostError::Identity("ingress action reserve sum overflowed".into()))?;
    let required =
        projected_pending_count(pending, pending_sync, &transition.action_intents, active)
            .saturating_sub(pending.len());
    let available = config
        .max_pending_actions
        .saturating_sub(pending.len())
        .saturating_sub(pending_reserve);
    if required > available {
        return Err(HostError::PendingBackpressured {
            required,
            available,
        });
    }
    let required = retained_attachment_bytes(&transition.content_attachments)?;
    let attachment_reserve = if preserve_progress {
        config.ingress_attachment_byte_reserve
    } else {
        0
    };
    let attachments = attachment_budget
        .try_reserve(required, attachment_reserve)
        .map_err(|available| HostError::AttachmentBackpressured {
            required,
            available,
        })?;
    let permits = LanePermits::try_reserve_turn(lanes, counts.lanes(), action_reserve)?;
    Ok((permits, attachments))
}

fn projected_pending_count(
    pending: &BTreeMap<ActionId, PendingAction>,
    pending_sync: &BTreeMap<ActionId, WorkAuthorization>,
    intents: &[EngineActionIntent],
    active: &BTreeSet<WorkAuthorization>,
) -> usize {
    let mut added = 0;
    let mut proposals = 0;
    let mut snapshots = 0;
    let mut replace_proposals = false;
    let mut replace_snapshots = false;
    let mut retired_timers = BTreeSet::new();
    for intent in intents {
        match intent {
            EngineActionIntent::Direct {
                body: CanonicalActionBody::Timer { timer },
                ..
            } => match timer {
                TimerOperation::Cancel {
                    expected_active_action_id,
                    ..
                } => {
                    retired_timers.insert(*expected_active_action_id);
                }
                TimerOperation::Replace {
                    expected_active_action_id,
                    ..
                } => {
                    retired_timers.insert(*expected_active_action_id);
                    added += 1;
                }
                TimerOperation::Schedule { .. } => added += 1,
            },
            EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork { work },
                ..
            } => match work {
                LocalWorkBody::BuildProposal { .. } => {
                    replace_proposals = true;
                    proposals = 1;
                }
                LocalWorkBody::InstallSnapshot { .. } => {
                    replace_proposals = true;
                    replace_snapshots = true;
                    proposals = 0;
                    snapshots = 1;
                }
                _ => added += 1,
            },
            _ => added += 1,
        }
    }
    let mut retiring = pending_sync
        .iter()
        .filter_map(|(id, authorization)| (!active.contains(authorization)).then_some(*id))
        .collect::<BTreeSet<_>>();
    retiring.extend(retired_timers.into_iter().filter(|id| {
        pending
            .get(id)
            .is_some_and(|action| matches!(action.kind, PendingKind::Timer { .. }))
    }));
    if replace_proposals || replace_snapshots {
        retiring.extend(pending.values().filter_map(|action| match action.kind {
            PendingKind::Proposal { .. } if replace_proposals => Some(action.action_id),
            PendingKind::SnapshotInstall { .. } if replace_snapshots => Some(action.action_id),
            _ => None,
        }));
    }
    pending.len() - retiring.len() + added + proposals + snapshots
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TaskCounts {
    send: usize,
    local_work: usize,
    sync: usize,
    timer: usize,
    delivery: usize,
}

impl TaskCounts {
    fn from_intents(intents: &[EngineActionIntent]) -> Self {
        let mut counts = Self::default();
        for intent in intents {
            match intent {
                EngineActionIntent::Direct { body, .. } => match body {
                    CanonicalActionBody::SendPeer { .. } => counts.send += 1,
                    CanonicalActionBody::LocalWork { .. } => counts.local_work += 1,
                    CanonicalActionBody::Sync { .. } => counts.sync += 1,
                    CanonicalActionBody::Timer { .. } => counts.timer += 1,
                },
                EngineActionIntent::DeliveryLogical { .. } => counts.delivery += 1,
            }
        }
        counts
    }

    const fn lanes(self) -> LaneCapacities {
        LaneCapacities {
            send: self.send,
            local_work: self.local_work,
            sync: self.sync,
            timer: self.timer,
            delivery: self.delivery,
        }
    }

    fn from_tasks(tasks: &[PlannedTask]) -> Self {
        let mut counts = Self::default();
        for task in tasks {
            match task {
                PlannedTask::Send(_) => counts.send += 1,
                PlannedTask::LocalWork(_) => counts.local_work += 1,
                PlannedTask::Sync(_) => counts.sync += 1,
                PlannedTask::Timer(_) => counts.timer += 1,
                PlannedTask::Delivery(_) => counts.delivery += 1,
            }
        }
        counts
    }
}

struct LanePermits<'a> {
    send: PermitIterator<'a, SendPeerTask>,
    local_work: PermitIterator<'a, LocalWorkTask>,
    sync: PermitIterator<'a, SyncTask>,
    timer: PermitIterator<'a, TimerTask>,
    delivery: PermitIterator<'a, DeliveryTask>,
}

impl<'a> LanePermits<'a> {
    /// Reserves a turn before the engine commits its candidate state.
    fn try_reserve_turn(
        lanes: &'a LaneSenders,
        limits: LaneCapacities,
        progress: LaneCapacities,
    ) -> Result<Self, HostError> {
        Ok(Self {
            send: try_reserve_lane_with_progress(&lanes.send, "send", limits.send, progress.send)?,
            local_work: try_reserve_lane_with_progress(
                &lanes.local_work,
                "local-work",
                limits.local_work,
                progress.local_work,
            )?,
            sync: try_reserve_lane_with_progress(&lanes.sync, "sync", limits.sync, progress.sync)?,
            timer: try_reserve_lane_with_progress(
                &lanes.timer,
                "timer",
                limits.timer,
                progress.timer,
            )?,
            delivery: try_reserve_lane_with_progress(
                &lanes.delivery,
                "delivery",
                limits.delivery,
                progress.delivery,
            )?,
        })
    }

    fn try_reserve_committed_turn(
        lanes: &'a LaneSenders,
        limits: LaneCapacities,
    ) -> Result<Self, HostError> {
        Self::try_reserve_turn(lanes, limits, LaneCapacities::uniform(0)).map_err(|error| {
            match error {
                HostError::Backpressured { .. } => HostError::Identity(
                    "preflight lane headroom disappeared during a serialized turn".into(),
                ),
                other => other,
            }
        })
    }
}

fn try_reserve_lane_with_progress<'a, T>(
    sender: &'a mpsc::Sender<T>,
    lane: &'static str,
    required: usize,
    progress_headroom: usize,
) -> Result<PermitIterator<'a, T>, HostError> {
    if sender.is_closed() {
        return Err(HostError::LaneClosed(lane));
    }
    let ingress_available = sender.capacity().saturating_sub(progress_headroom);
    if required > ingress_available {
        return Err(HostError::Backpressured {
            lane,
            required,
            available: ingress_available,
        });
    }
    try_reserve_lane(sender, lane, required)
}

fn try_reserve_lane<'a, T>(
    sender: &'a mpsc::Sender<T>,
    lane: &'static str,
    required: usize,
) -> Result<PermitIterator<'a, T>, HostError> {
    sender
        .try_reserve_many(required)
        .map_err(|error| match error {
            TrySendError::Closed(()) => HostError::LaneClosed(lane),
            TrySendError::Full(()) => HostError::Backpressured {
                lane,
                required,
                available: sender.capacity(),
            },
        })
}

impl LaneSenders {
    fn ensure_open(&self) -> Result<(), HostError> {
        if self.send.is_closed() {
            Err(HostError::LaneClosed("send"))
        } else if self.local_work.is_closed() {
            Err(HostError::LaneClosed("local-work"))
        } else if self.sync.is_closed() {
            Err(HostError::LaneClosed("sync"))
        } else if self.timer.is_closed() {
            Err(HostError::LaneClosed("timer"))
        } else if self.delivery.is_closed() {
            Err(HostError::LaneClosed("delivery"))
        } else {
            Ok(())
        }
    }
}

impl PlannedTask {
    fn send(self, permits: &mut LanePermits<'_>) {
        match self {
            Self::Send(task) => permits
                .send
                .next()
                .expect("send task count fits the reserved turn budget")
                .send(task),
            Self::LocalWork(task) => permits
                .local_work
                .next()
                .expect("local-work task count fits the reserved turn budget")
                .send(task),
            Self::Sync(task) => permits
                .sync
                .next()
                .expect("sync task count fits the reserved turn budget")
                .send(task),
            Self::Timer(task) => permits
                .timer
                .next()
                .expect("timer task count fits the reserved turn budget")
                .send(task),
            Self::Delivery(task) => permits
                .delivery
                .next()
                .expect("delivery task count fits the reserved turn budget")
                .send(task),
        }
    }
}
