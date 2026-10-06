use std::{collections::BTreeSet, sync::Arc};

use borsh::{BorshDeserialize, BorshSerialize};
use thiserror::Error;
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, AuthorityOperationId, BlockValue, BootId,
    CanonicalActionBody, DeliveryBatchId, DeliveryIntent, FinalizedDeliveryCursor,
    FinalizedExecutionAnchor, GenesisContext, Hash32, MAX_STABLE_KEY_BYTES, MessageId, NodeId,
    ProtocolMessageCore, RecoverySessionId, SyncObjectSelector, TimerToken, TxId, Validate,
    ValidationError, WorkClass, WorkRequestId, WorkSubject, ensure_limit, ensure_non_empty,
    ensure_strictly_sorted_by,
};

pub const SNAPSHOT_EXPORT_READY: u8 = 1;
pub const SNAPSHOT_EXPORT_SOURCE_UNAVAILABLE: u8 = 2;
pub const SNAPSHOT_EXPORT_OVERLOADED: u8 = 3;
pub const SNAPSHOT_INSTALL_VALID: u8 = 1;
pub const SNAPSHOT_INSTALL_INVALID: u8 = 2;
pub use types::ContentAttachment;

/// An attachment converted to shared storage exactly once at the host
/// publication boundary. All sibling action workers and the content cache
/// clone only the `Arc`, so retained bytes stay within the host's byte budget.
#[derive(Clone, Debug)]
pub struct SharedContentAttachment {
    pub object_kind: ActionObjectKind,
    pub object_id: Hash32,
    pub canonical_bytes: Arc<[u8]>,
}

impl From<ContentAttachment> for SharedContentAttachment {
    fn from(attachment: ContentAttachment) -> Self {
        Self {
            object_kind: attachment.object_kind,
            object_id: attachment.object_id,
            canonical_bytes: Arc::from(attachment.canonical_bytes),
        }
    }
}

/// Process-local absolute-schedule selection proven by the host's trusted
/// timing gate. The engine validates this projection against its canonical
/// protocol parameters before it permits ordinary view participation.
///
/// This observation is deliberately not Borsh-serializable: it is a fresh
/// runtime precondition, not consensus state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsoluteScheduleObservation {
    pub schedule_origin_unix_ms: u64,
    pub view_period_ms: u64,
    pub observed_unix_ms: u64,
    pub readiness_margin_ms: u64,
    pub first_eligible_view: u64,
    pub first_eligible_boundary_unix_ms: u64,
}

impl Validate for AbsoluteScheduleObservation {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.schedule_origin_unix_ms == 0
            || self.view_period_ms == 0
            || self.observed_unix_ms == 0
            || self.readiness_margin_ms == 0
            || self.first_eligible_view == 0
            || self.first_eligible_boundary_unix_ms == 0
        {
            return Err(ValidationError::Zero {
                field: "AbsoluteScheduleObservation fields",
            });
        }
        let expected_boundary = self
            .first_eligible_view
            .checked_sub(1)
            .and_then(|index| index.checked_mul(self.view_period_ms))
            .and_then(|offset| self.schedule_origin_unix_ms.checked_add(offset))
            .ok_or(ValidationError::ArithmeticOverflow {
                field: "AbsoluteScheduleObservation boundary",
            })?;
        if expected_boundary != self.first_eligible_boundary_unix_ms {
            return Err(ValidationError::ProjectionMismatch {
                field: "AbsoluteScheduleObservation first eligible boundary",
            });
        }
        let ready_after = self
            .observed_unix_ms
            .checked_add(self.readiness_margin_ms)
            .ok_or(ValidationError::ArithmeticOverflow {
                field: "AbsoluteScheduleObservation readiness horizon",
            })?;
        if self.first_eligible_boundary_unix_ms <= ready_after {
            return Err(ValidationError::Invalid {
                field: "AbsoluteScheduleObservation first eligible boundary",
                reason: "must be strictly after the host readiness horizon",
            });
        }
        Ok(())
    }
}

/// Process-local inputs supplied by the host whenever a protocol factory
/// constructs an engine. This context is deliberately excluded from canonical
/// bootstrap state and must never be persisted as consensus state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineRuntimeContext {
    /// The host has file-backed runtime storage; does not alter protocol rules.
    pub durable_storage: bool,
    /// Enables complete private-state inspection and extra safety-evidence
    /// diagnostics in Debug and tests. Default and Performance leave this
    /// false. Native validation and safety checks do not depend on this flag;
    /// construction and restore always validate independently.
    pub inspect_full_state: bool,
    /// Optional host pacing before building proposals, in milliseconds. This
    /// is independent of diagnostics and never refreshes a view deadline.
    pub proposal_pace_ms: u64,
    /// Fresh CSPRNG identity of one opened validator runtime. Every engine
    /// created within that runtime observes the same value, including
    /// lifecycle replacements.
    pub boot_id: BootId,
    /// Fresh host-selected safe boundary for absolute-scheduler protocols.
    /// Relative-timer protocols leave this absent.
    pub absolute_schedule: Option<AbsoluteScheduleObservation>,
}

impl EngineRuntimeContext {
    #[must_use]
    pub const fn new(
        boot_id: BootId,
        absolute_schedule: Option<AbsoluteScheduleObservation>,
    ) -> Self {
        Self {
            durable_storage: false,
            inspect_full_state: true,
            proposal_pace_ms: 0,
            boot_id,
            absolute_schedule,
        }
    }
}

impl Validate for EngineRuntimeContext {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.boot_id.is_zero() {
            return Err(ValidationError::Required {
                field: "EngineRuntimeContext.boot_id",
            });
        }
        if let Some(observation) = self.absolute_schedule {
            observation.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StableStateEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl Validate for StableStateEntry {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_non_empty(&self.key, "StableStateEntry.key")?;
        ensure_limit(self.key.len(), MAX_STABLE_KEY_BYTES, "StableStateEntry.key")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct EngineBootstrap {
    pub lifecycle_generation: u64,
    pub genesis_context: Option<GenesisContext>,
    pub finalized_execution_anchor: Option<FinalizedExecutionAnchor>,
    pub finalized_delivery_cursor: Option<FinalizedDeliveryCursor>,
    pub protocol_state_entries: Vec<StableStateEntry>,
}

impl Validate for EngineBootstrap {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_strictly_sorted_by(
            &self.protocol_state_entries,
            "EngineBootstrap.protocol_state_entries",
            |entry| entry.key.clone(),
        )?;
        for entry in &self.protocol_state_entries {
            entry.validate()?;
        }
        if let Some(cursor) = &self.finalized_delivery_cursor {
            let Some(anchor) = &self.finalized_execution_anchor else {
                return Err(ValidationError::Required {
                    field: "finalized_execution_anchor with delivery cursor",
                });
            };
            if &cursor.anchor != anchor {
                return Err(ValidationError::ProjectionMismatch {
                    field: "FinalizedDeliveryCursor.anchor",
                });
            }
            if cursor.last_contiguous_slot < anchor.height {
                return Err(ValidationError::Invalid {
                    field: "FinalizedDeliveryCursor.last_contiguous_slot",
                    reason: "must be at least the finalized block height",
                });
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum EngineEventBody {
    PeerMessage {
        sender: NodeId,
        message_id: MessageId,
        core: ProtocolMessageCore,
        payload_borsh: Arc<[u8]>,
        verified_auth_tag: Vec<u8>,
    } = 1,
    TransactionAvailable {
        tx_id: TxId,
    } = 2,
    ProposalReady {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        block_value: BlockValue,
        block_ref: ActionObjectRef,
    } = 3,
    ValidationCompleted {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
        /// 1 = valid, 2 = invalid, 3 = unavailable (opt-in block validation).
        outcome: u8,
        block_value: Option<BlockValue>,
    } = 4,
    TimerFired {
        timer_token: TimerToken,
        source_action_id: ActionId,
        timer_kind: u16,
        timer_scope_borsh: Vec<u8>,
    } = 5,
    DataAvailable {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        selector: SyncObjectSelector,
        source_kind: u8,
        recovery_session_id: Option<RecoverySessionId>,
        // Completion retries share the canonical object allocations.
        objects: Arc<[AvailableObject]>,
    } = 6,
    LedgerFinalized {
        authority_operation_id: AuthorityOperationId,
        delivery_batch_id: DeliveryBatchId,
        ledger_revision: u64,
        anchor: FinalizedExecutionAnchor,
        delivery_cursor: Option<FinalizedDeliveryCursor>,
    } = 7,
    TransportFeedback {
        source_action_id: ActionId,
        recipient: NodeId,
        message_id: Option<MessageId>,
        outcome: u8,
    } = 8,
    Lifecycle {
        lifecycle_kind: u8,
        recovery_session_id: Option<RecoverySessionId>,
    } = 9,
    SnapshotExported {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        requester: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
        outcome: u8,
        snapshot_ref: Option<ActionObjectRef>,
    } = 10,
    SnapshotInstalled {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        source: NodeId,
        operation_id: Hash32,
        request_digest: Hash32,
        snapshot_ref: ActionObjectRef,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
        outcome: u8,
    } = 11,
    ProposalUnavailable {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
    } = 12,
    /// Nonterminal readiness of an existing block validation. Unavailable
    /// inputs suspend the work; they do not establish that a block is invalid.
    ValidationAvailability {
        work_request_id: WorkRequestId,
        source_action_id: ActionId,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
        available: bool,
    } = 13,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct EngineEvent {
    pub lifecycle_generation: u64,
    pub body: EngineEventBody,
}

impl Validate for EngineEvent {
    fn validate(&self) -> Result<(), ValidationError> {
        match &self.body {
            EngineEventBody::PeerMessage { sender, core, .. } => {
                if sender != &core.sender {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "PeerMessage.sender",
                    });
                }
            }
            EngineEventBody::ValidationCompleted { outcome, .. } if !matches!(outcome, 1..=3) => {
                return Err(ValidationError::UnknownDiscriminant {
                    field: "ValidationCompleted.outcome",
                    value: u64::from(*outcome),
                });
            }
            EngineEventBody::DataAvailable { source_kind, .. } if !matches!(source_kind, 1..=3) => {
                return Err(ValidationError::UnknownDiscriminant {
                    field: "DataAvailable.source_kind",
                    value: u64::from(*source_kind),
                });
            }
            EngineEventBody::TransportFeedback { outcome, .. } if !matches!(outcome, 1..=4) => {
                return Err(ValidationError::UnknownDiscriminant {
                    field: "TransportFeedback.outcome",
                    value: u64::from(*outcome),
                });
            }
            EngineEventBody::Lifecycle { lifecycle_kind, .. }
                if !matches!(lifecycle_kind, 1..=4) =>
            {
                return Err(ValidationError::UnknownDiscriminant {
                    field: "Lifecycle.lifecycle_kind",
                    value: u64::from(*lifecycle_kind),
                });
            }
            EngineEventBody::SnapshotExported {
                requester,
                operation_id,
                request_digest,
                outcome,
                snapshot_ref,
                ..
            } => {
                if requester.get() == 0 || operation_id.is_zero() || request_digest.is_zero() {
                    return Err(ValidationError::Zero {
                        field: "SnapshotExported identity",
                    });
                }
                if !matches!(
                    *outcome,
                    SNAPSHOT_EXPORT_READY
                        | SNAPSHOT_EXPORT_SOURCE_UNAVAILABLE
                        | SNAPSHOT_EXPORT_OVERLOADED
                ) {
                    return Err(ValidationError::UnknownDiscriminant {
                        field: "SnapshotExported.outcome",
                        value: u64::from(*outcome),
                    });
                }
                match (*outcome, snapshot_ref) {
                    (SNAPSHOT_EXPORT_READY, Some(snapshot_ref)) => {
                        validate_snapshot_ref(snapshot_ref)?;
                    }
                    (SNAPSHOT_EXPORT_READY, None) => {
                        return Err(ValidationError::Required {
                            field: "SnapshotExported.snapshot_ref",
                        });
                    }
                    (_, None) => {}
                    (_, Some(_)) => {
                        return Err(ValidationError::Invalid {
                            field: "SnapshotExported.snapshot_ref",
                            reason: "only READY carries a snapshot reference",
                        });
                    }
                }
            }
            EngineEventBody::SnapshotInstalled {
                source,
                operation_id,
                request_digest,
                snapshot_ref,
                class,
                subject,
                authorization_digest,
                outcome,
                ..
            } => {
                if source.get() == 0
                    || operation_id.is_zero()
                    || request_digest.is_zero()
                    || authorization_digest.is_zero()
                {
                    return Err(ValidationError::Zero {
                        field: "SnapshotInstalled identity",
                    });
                }
                if !matches!(*outcome, SNAPSHOT_INSTALL_VALID | SNAPSHOT_INSTALL_INVALID) {
                    return Err(ValidationError::UnknownDiscriminant {
                        field: "SnapshotInstalled.outcome",
                        value: u64::from(*outcome),
                    });
                }
                validate_snapshot_ref(snapshot_ref)?;
                if *class != WorkClass::StateTransfer {
                    return Err(ValidationError::Invalid {
                        field: "SnapshotInstalled.class",
                        reason: "must be STATE_TRANSFER",
                    });
                }
                subject.validate()?;
                let WorkSubject::Snapshot { snapshot_id, .. } = subject else {
                    return Err(ValidationError::Invalid {
                        field: "SnapshotInstalled.subject",
                        reason: "must be a SNAPSHOT subject",
                    });
                };
                if *snapshot_id != snapshot_ref.object_id {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "SnapshotInstalled subject/snapshot",
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn validate_snapshot_ref(snapshot_ref: &ActionObjectRef) -> Result<(), ValidationError> {
    snapshot_ref.validate()?;
    if snapshot_ref.object_kind != ActionObjectKind::ExecutionSnapshot
        || snapshot_ref.object_id.is_zero()
    {
        return Err(ValidationError::Invalid {
            field: "snapshot_ref",
            reason: "must name a canonical ExecutionSnapshotManifest",
        });
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AvailableObject {
    pub object_ref: ActionObjectRef,
    pub canonical_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum StableKvOp {
    Put { key: Vec<u8>, value: Vec<u8> } = 1,
    Delete { key: Vec<u8> } = 2,
}

impl StableKvOp {
    #[must_use]
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StableDelta {
    pub operations: Vec<StableKvOp>,
}

impl StableDelta {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            operations: Vec::new(),
        }
    }
}

impl Validate for StableDelta {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_strictly_sorted_by(&self.operations, "StableDelta.operations", |op| {
            op.key().to_vec()
        })?;
        for operation in &self.operations {
            ensure_non_empty(operation.key(), "StableKvOp.key")?;
            ensure_limit(
                operation.key().len(),
                MAX_STABLE_KEY_BYTES,
                "StableKvOp.key",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum EngineActionIntent {
    Direct {
        declared_object_refs: Vec<ActionObjectRef>,
        body: CanonicalActionBody,
    } = 1,
    DeliveryLogical {
        delivery: DeliveryIntent,
    } = 2,
}

#[must_use]
pub fn regular_block_ref(block_id: types::BlockId) -> ActionObjectRef {
    ActionObjectRef {
        object_kind: ActionObjectKind::RegularBlock,
        object_id: Hash32(block_id.0),
    }
}

#[cfg(feature = "engine-support")]
impl EngineActionIntent {
    /// Constructs an absolute timer whose canonical scope is one u64 serial.
    #[must_use]
    pub fn absolute_timer(kind: u16, serial: u64, at: u64) -> Self {
        Self::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Timer {
                timer: types::TimerOperation::Schedule {
                    timer_kind: kind,
                    timer_scope_borsh: serial.to_le_bytes().to_vec(),
                    deadline_kind: types::DeadlineKind::Absolute,
                    deadline_value_ms: at,
                },
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct EngineTransition {
    pub stable_delta: StableDelta,
    pub content_attachments: Vec<ContentAttachment>,
    pub action_intents: Vec<EngineActionIntent>,
}

impl EngineTransition {
    /// Per-turn publication budget, not a limit on retained dependencies or history.
    #[cfg(feature = "engine-support")]
    #[must_use]
    pub fn sync_has_capacity(&self) -> bool {
        self.action_intents
            .iter()
            .filter(|intent| {
                matches!(
                    intent,
                    EngineActionIntent::Direct {
                        body: CanonicalActionBody::Sync { .. },
                        ..
                    }
                )
            })
            .take(4)
            .count()
            < 4
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: Vec::new(),
        }
    }
}

impl Validate for EngineTransition {
    fn validate(&self) -> Result<(), ValidationError> {
        self.stable_delta.validate()?;
        ensure_strictly_sorted_by(
            &self.content_attachments,
            "EngineTransition.content_attachments",
            |item| (item.object_kind, item.object_id),
        )?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkAuthorization {
    pub class: WorkClass,
    pub subject: WorkSubject,
    pub authorization_digest: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EngineError {
    #[error("invalid engine input: {0}")]
    InvalidInput(String),
    #[error(
        "consensus engine is backpressured: a bounded turn requires {required} slots ({available} available)"
    )]
    Backpressured { required: usize, available: usize },
    /// Refuse this peer frame and release ingress; the sender must retry it.
    /// Unlike publication backpressure, waiting on this frame can deadlock
    /// reception of its remaining fragments or dependencies.
    #[error("protocol ingress needs sender retry")]
    IngressBackpressured,
    #[error("protocol safety invariant failed: {0}")]
    SafetyInvariant(String),
    /// Optional diagnostic evidence, not a prerequisite for safety rejection.
    #[error("protocol produced independently verifiable safety evidence")]
    ProtocolSafetyEvidence {
        evidence: Box<crate::ProtocolSafetyEvidence>,
        /// An untrusted engine projection. A consumer reporting verified
        /// evidence must independently run the genesis-bound verifier and
        /// require exact equality with this summary.
        claimed_summary: Box<crate::ProtocolSafetyEvidenceSummary>,
    },
    #[error("protocol state is unsupported")]
    UnsupportedState,
    #[error("canonical encoding failed: {0}")]
    Encoding(String),
    #[error("arithmetic overflow: {0}")]
    Arithmetic(&'static str),
}

/// Minimal protocol-independent live state exposed to the host status plane.
///
/// This projection deliberately contains no locks, votes, certificates, or
/// other protocol-private material. `current_view` is optional so test engines
/// and future protocols which have no view coordinate can omit it without
/// inventing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineStatus {
    pub current_view: Option<u64>,
    pub recovery_complete: bool,
}

/// Process-local timing evidence, deliberately excluded from canonical events
/// and restart state. Arrival survives host queueing; observation samples the
/// serialized dispatch after ingress authentication or work completion. Engines
/// treat one synchronous turn atomically at that observed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineEventTiming {
    pub received_unix_ms: u64,
    pub observed_unix_ms: u64,
    /// Every authenticated ingress registered at or before this time has
    /// finished dispatch. Includes mailbox and caller-side backpressure waits;
    /// excludes the open observation millisecond. None closes no prefix.
    pub ingress_closed_through_unix_ms: Option<u64>,
}

/// Optional observation of local confirmation; it grants no delivery authority.
pub trait LocalConfirmationObserver: std::fmt::Debug + Send + Sync {
    fn confirmed(&self, block_id: types::BlockId);
}

pub trait ConsensusEngine: Send {
    /// Returns true when latency ends at local confirmation instead of ledger commit.
    fn observe_local_confirmation(
        &mut self,
        _observer: std::sync::Arc<dyn LocalConfirmationObserver>,
    ) -> bool {
        false
    }

    /// Opts into readiness notifications and terminal unavailable results for
    /// block validation. The engine retains dependencies and schedules retries.
    fn observes_validation_availability(&self) -> bool {
        false
    }

    /// Applies a host-timestamped event. Relative/untimed protocols use their
    /// ordinary event path. Absolute protocols may require this timing evidence.
    /// # Errors
    /// Returns the same transactional errors as `on_event_with_admission`.
    fn on_event_with_timing(
        &mut self,
        event: EngineEvent,
        _timing: EngineEventTiming,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        self.on_event_with_admission(event, admit)
    }
    /// Applies one serialized host event and returns the complete deterministic
    /// stable delta and action-intent batch.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] when the event is invalid, canonical encoding
    /// fails, arithmetic overflows, or a protocol safety invariant is violated.
    /// An error is transactional: implementations must leave protocol state,
    /// active authorizations, and runtime bindings exactly as they were before
    /// the call.
    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        self.on_event_with_admission(event, &mut |_, _| true)
            .map(|transition| transition.expect("unconditional transition admission"))
    }

    /// Applies an event only if the host can accept its actual output. The
    /// callback runs once on the validated candidate, before publishing any
    /// protocol state. Returning `false` leaves state and runtime bindings
    /// unchanged and returns `Ok(None)`; the same event may then be retried.
    /// Its second argument is the candidate's complete active-work projection,
    /// identical to `active_work_authorizations()` after a successful commit.
    /// The host uses it to reserve capacity after retiring revoked SYNC work;
    /// reporting it must not revoke the current state's work before admission.
    /// This is flow control, not a protocol transition or a persistence hook.
    ///
    /// # Errors
    /// Returns the same transactional errors as [`Self::on_event`].
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError>;

    /// Reports the engine's active work authorizations without exposing
    /// private authorization bytes to the host.
    /// Newly emitted and still-live SYNC actions must appear in this projection;
    /// the host retires an exact SYNC ticket when its authorization disappears.
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization>;

    /// Public block bodies still needed by private protocol state, including
    /// validated values which can be reused without another SYNC. Queried only
    /// under execution-cache pressure; not a persistence or protocol rule.
    /// The host also retains queued actions and in-flight worker results.
    ///
    /// # Errors
    /// Returns an error if an engine-owned reference cannot be decoded.
    fn block_cache_roots(&self) -> Result<BTreeSet<types::BlockId>, EngineError> {
        Ok(BTreeSet::new())
    }

    /// Reads one public protocol object retained by the current engine.
    /// This read-only projection must not expose private votes or recovery state,
    /// change state, or exceed the trusted genesis object-size bound.
    ///
    /// # Errors
    /// Returns an error if retained public data cannot be canonically encoded.
    fn public_protocol_object(
        &self,
        _kind: u16,
        _object_id: Hash32,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(None)
    }

    /// Returns the protocol-owned recovery session for one exact remote SYNC
    /// action. The host binds this process-local metadata to dispatch and its
    /// completion; it is not added to the canonical action ABI or treated as
    /// restart evidence.
    ///
    /// Engines which do not issue protocol-owned recovery transfers retain
    /// the default. Callers must reject dispatch when a class which requires
    /// an engine-owned session returns `None`.
    fn action_recovery_session(
        &self,
        _recipient: NodeId,
        _class: WorkClass,
        _subject: &WorkSubject,
        _authorization_digest: Hash32,
    ) -> Option<RecoverySessionId> {
        None
    }

    /// Rebinds process-local runtime evidence while public inputs and action
    /// dispatch remain closed. Implementations may cache this evidence only;
    /// durable state changes and canonical actions must still be produced by
    /// a subsequent ordinary engine event (normally `Lifecycle::Resume`).
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] when the runtime evidence is invalid or the
    /// engine does not support the supplied absolute-scheduler inputs.
    fn rebind_runtime(&mut self, runtime_context: EngineRuntimeContext) -> Result<(), EngineError> {
        runtime_context
            .validate()
            .map_err(|error| EngineError::InvalidInput(error.to_string()))?;
        if runtime_context.absolute_schedule.is_some() {
            return Err(EngineError::InvalidInput(
                "engine does not support absolute runtime rebinding".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reports whether protocol-required recovery has reached the point at
    /// which ordinary voting and public transaction input may be published.
    /// This common ABI deliberately exposes no protocol-private payload or
    /// state. Protocols which restore directly into an operational state use
    /// the default; recovery-driven protocols override it.
    fn recovery_complete(&self) -> bool {
        true
    }

    /// Returns the common live status projection used by `/node`.
    /// Protocol implementations with a view coordinate must override this
    /// method; the default is intentionally `None`, never a fabricated zero.
    fn status(&self) -> EngineStatus {
        EngineStatus {
            current_view: None,
            recovery_complete: self.recovery_complete(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_context_rejects_zero_boot_id() {
        assert!(
            EngineRuntimeContext {
                durable_storage: false,
                inspect_full_state: true,
                proposal_pace_ms: 0,
                boot_id: BootId::ZERO,
                absolute_schedule: None,
            }
            .validate()
            .is_err()
        );
        EngineRuntimeContext {
            durable_storage: false,
            inspect_full_state: true,
            proposal_pace_ms: 0,
            boot_id: BootId([1; 32]),
            absolute_schedule: None,
        }
        .validate()
        .expect("non-zero process BootId");
    }

    #[test]
    fn absolute_schedule_observation_requires_exact_future_boundary() {
        let observation = AbsoluteScheduleObservation {
            schedule_origin_unix_ms: 1_000,
            view_period_ms: 100,
            observed_unix_ms: 1_187,
            readiness_margin_ms: 12,
            first_eligible_view: 3,
            first_eligible_boundary_unix_ms: 1_200,
        };
        observation.validate().expect("strictly future boundary");
        EngineRuntimeContext::new(BootId([2; 32]), Some(observation))
            .validate()
            .expect("absolute runtime context");

        let mut at_horizon = observation;
        at_horizon.observed_unix_ms = 1_188;
        assert!(at_horizon.validate().is_err());
        let mut wrong_projection = observation;
        wrong_projection.first_eligible_boundary_unix_ms = 1_201;
        assert!(wrong_projection.validate().is_err());
    }
}
