use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
    mpsc as std_mpsc,
};

use consensus_api::{
    ConsensusEngine, EngineActionIntent, EngineError, EngineEvent, EngineEventBody,
    EngineRuntimeContext, EngineTransition, SNAPSHOT_INSTALL_VALID, StableDelta, StableKvOp,
    StableStateEntry, WorkAuthorization,
};
use types::{
    ActionObjectKind, AuthKind, BlockId, BootId, CanonicalActionBody, ChainId, ConsensusPosition,
    ConsensusPositionKind, ContentAttachment, DecisionEvidence, DecisionValue, DeliveryCore,
    DeliveryIntent, Epoch, FinalizedExecutionAnchor, Hash32, LocalWorkBody, NodeId, Noop,
    ProtocolId, ProtocolMessageCore, TimerOperation, TxId, VerifiedDecisionCore, WorkClass,
    WorkSubject, strict_encode,
};

use crate::{
    ActionCompletion, CompletionDisposition, DataSource, DisabledProtocolStateJournal,
    EventDisposition, HostConfig, HostError, HostRuntimeBindings, JournalError, JournalPersistence,
    LaneCapacities, MemoryProtocolStateJournal, ProposalCompletion, ProtocolStateJournal, RunMode,
    SnapshotInstallCompletion, TransportOutcome, spawn_host, spawn_host_with_bindings,
};

mod safety;
mod sync_rotation;
mod timing;

#[derive(Default)]
struct RecordingEngine {
    events: Arc<Mutex<Vec<EngineEventBody>>>,
}

struct ReplacingProposalEngine {
    events: Arc<Mutex<Vec<EngineEventBody>>>,
}

#[derive(Default)]
struct OrderedDurableEngine {
    durable_turns: usize,
    snapshot_active: bool,
}

struct SnapshotClaimEngine(Option<WorkAuthorization>);

#[derive(Default)]
struct DeliveryThenStaleSnapshotEngine {
    durable_turns: usize,
}

impl RecordingEngine {
    fn with_events(events: Arc<Mutex<Vec<EngineEventBody>>>) -> Self {
        Self { events }
    }
}

impl ConsensusEngine for RecordingEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_len = self.events.lock().expect("event recorder").len();
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.events
                .lock()
                .expect("event recorder")
                .truncate(previous_len);
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let emit_actions = matches!(event.body, EngineEventBody::TransactionAvailable { .. });
        self.events.lock().expect("event recorder").push(event.body);
        Ok(if emit_actions {
            EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: all_action_intents(),
            }
        } else {
            EngineTransition::empty()
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        vec![sync_active_authorization()]
    }
}

impl ConsensusEngine for ReplacingProposalEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_len = self.events.lock().expect("event recorder").len();
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.events
                .lock()
                .expect("event recorder")
                .truncate(previous_len);
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let emit_proposal = matches!(&event.body, EngineEventBody::TransactionAvailable { .. });
        self.events.lock().expect("event recorder").push(event.body);
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: if emit_proposal {
                vec![proposal_action_intent()]
            } else {
                Vec::new()
            },
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ConsensusEngine for OrderedDurableEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_durable_turns = self.durable_turns;
        let previous_snapshot_active = self.snapshot_active;
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.durable_turns = previous_durable_turns;
            self.snapshot_active = previous_snapshot_active;
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let action_intents = match event.body {
            EngineEventBody::TransactionAvailable { .. } => {
                self.durable_turns += 1;
                match self.durable_turns {
                    1 => {
                        self.snapshot_active = true;
                        vec![snapshot_install_action_intent()]
                    }
                    2 => vec![EngineActionIntent::DeliveryLogical {
                        delivery: noop_delivery_intent(),
                    }],
                    _ => Vec::new(),
                }
            }
            EngineEventBody::SnapshotInstalled { outcome, .. } => {
                self.snapshot_active = false;
                (outcome == SNAPSHOT_INSTALL_VALID)
                    .then(|| EngineActionIntent::DeliveryLogical {
                        delivery: noop_delivery_intent(),
                    })
                    .into_iter()
                    .collect()
            }
            _ => Vec::new(),
        };
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.snapshot_active
            .then(snapshot_active_authorization)
            .into_iter()
            .collect()
    }
}

impl ConsensusEngine for SnapshotClaimEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: matches!(event.body, EngineEventBody::TransactionAvailable { .. })
                .then(snapshot_install_action_intent)
                .into_iter()
                .collect(),
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.0.iter().cloned().collect()
    }
}

impl ConsensusEngine for DeliveryThenStaleSnapshotEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_durable_turns = self.durable_turns;
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.durable_turns = previous_durable_turns;
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let action_intents = if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
            self.durable_turns += 1;
            match self.durable_turns {
                1 => vec![EngineActionIntent::DeliveryLogical {
                    delivery: noop_delivery_intent(),
                }],
                2 => vec![snapshot_install_action_intent()],
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

struct BurstEngine {
    send_count: usize,
}

struct AttachmentBurstEngine {
    attachment: ContentAttachment,
    send_count: usize,
    calls: Arc<AtomicUsize>,
}

impl ConsensusEngine for BurstEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
            let send = all_action_intents()
                .into_iter()
                .next()
                .expect("send fixture");
            Ok(EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: vec![send; self.send_count],
            })
        } else {
            Ok(EngineTransition::empty())
        }
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ConsensusEngine for AttachmentBurstEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_calls = self.calls.load(Ordering::SeqCst);
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.calls.store(previous_calls, Ordering::SeqCst);
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
            return Ok(EngineTransition::empty());
        }
        let send = all_action_intents()
            .into_iter()
            .next()
            .expect("send fixture");
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: vec![self.attachment.clone()],
            action_intents: vec![send; self.send_count],
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

struct CountingBurstEngine {
    send_count: usize,
    calls: Arc<AtomicUsize>,
}

struct ChainedLaneBurstEngine {
    calls: usize,
}

impl ConsensusEngine for CountingBurstEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_calls = self.calls.load(Ordering::SeqCst);
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.calls.store(previous_calls, Ordering::SeqCst);
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
            let send = all_action_intents()
                .into_iter()
                .next()
                .expect("send fixture");
            Ok(EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: vec![send; self.send_count],
            })
        } else {
            Ok(EngineTransition::empty())
        }
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ConsensusEngine for ChainedLaneBurstEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_calls = self.calls;
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.calls = previous_calls;
            Ok(None)
        }
    }

    fn on_event(&mut self, _event: EngineEvent) -> Result<EngineTransition, EngineError> {
        self.calls += 1;
        let send_count = if self.calls == 1 { 1 } else { 2 };
        let send = all_action_intents()
            .into_iter()
            .next()
            .expect("send fixture");
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: vec![send; send_count],
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

struct CountingDisabledJournal {
    applies: Arc<AtomicUsize>,
}

struct DeclaredJournal {
    persistence: JournalPersistence,
}

struct BlockingDurableJournal {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

struct CountingDurableJournal {
    applies: Arc<AtomicUsize>,
    fail: bool,
}

impl ProtocolStateJournal for BlockingDurableJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Durable
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(Vec::new())
    }

    fn apply<'a>(
        &'a self,
        _lifecycle_generation: u64,
        _delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        })
    }
}

impl ProtocolStateJournal for CountingDurableJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Durable
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(Vec::new())
    }

    fn apply<'a>(
        &'a self,
        _lifecycle_generation: u64,
        _delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move {
            self.applies.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(JournalError::new("storage rejected delta"));
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct StatefulSendEngine;

impl ConsensusEngine for StatefulSendEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let actions = if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
            vec![
                all_action_intents()
                    .into_iter()
                    .next()
                    .expect("send fixture"),
            ]
        } else {
            Vec::new()
        };
        Ok(EngineTransition {
            stable_delta: StableDelta {
                operations: vec![StableKvOp::Put {
                    key: b"state".to_vec(),
                    value: vec![1],
                }],
            },
            content_attachments: Vec::new(),
            action_intents: actions,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

#[derive(Default)]
struct EmptyStatefulSendEngine;

impl ConsensusEngine for EmptyStatefulSendEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let actions = matches!(event.body, EngineEventBody::TransactionAvailable { .. })
            .then(|| all_action_intents().into_iter().take(1).collect::<Vec<_>>())
            .unwrap_or_default();
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: actions,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ProtocolStateJournal for DeclaredJournal {
    fn persistence(&self) -> JournalPersistence {
        self.persistence
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(Vec::new())
    }

    fn apply<'a>(
        &'a self,
        _lifecycle_generation: u64,
        _delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move { Ok(()) })
    }
}

struct PriorityEngine {
    calls: Arc<AtomicUsize>,
    events: Arc<Mutex<Vec<EngineEventBody>>>,
    second_call_entered: Arc<tokio::sync::Notify>,
    release_second_call: std_mpsc::Receiver<()>,
}

struct FairMailboxEngine {
    calls: Arc<AtomicUsize>,
    call_entered: Arc<tokio::sync::Notify>,
    release_calls: std_mpsc::Receiver<()>,
}

#[derive(Default)]
struct OverflowingCompletionEngine {
    calls: usize,
}

impl ConsensusEngine for OverflowingCompletionEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_calls = self.calls;
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.calls = previous_calls;
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        if matches!(event.body, EngineEventBody::TimerFired { .. }) {
            return Ok(EngineTransition::empty());
        }
        self.calls += 1;
        if self.calls > 4 {
            return Ok(EngineTransition::empty());
        }
        let mut actions = all_action_intents();
        if self.calls > 1 {
            actions.retain(|intent| {
                !matches!(
                    intent,
                    EngineActionIntent::Direct {
                        body: CanonicalActionBody::Timer { .. },
                        ..
                    }
                )
            });
        }
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents: actions,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        vec![sync_active_authorization()]
    }
}

impl ConsensusEngine for PriorityEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.events.lock().expect("event recorder").push(event.body);
        if call == 2 {
            self.second_call_entered.notify_one();
            self.release_second_call
                .recv()
                .map_err(|_| EngineError::InvalidInput("test release channel closed".into()))?;
        }
        if call == 1 {
            let send = all_action_intents()
                .into_iter()
                .next()
                .expect("send fixture");
            Ok(EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: vec![send],
            })
        } else {
            Ok(EngineTransition::empty())
        }
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ConsensusEngine for FairMailboxEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, _event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call <= 2 {
            self.call_entered.notify_one();
            self.release_calls
                .recv()
                .map_err(|_| EngineError::InvalidInput("test release channel closed".into()))?;
        }
        Ok(EngineTransition::empty())
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }
}

impl ProtocolStateJournal for CountingDisabledJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Disabled
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(Vec::new())
    }

    fn apply<'a>(
        &'a self,
        _lifecycle_generation: u64,
        delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move {
            if !delta.operations.is_empty() {
                return Err(JournalError::new("unexpected stateful delta"));
            }
            self.applies.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

fn host_config(mode: RunMode, retain_protocol_state: bool) -> HostConfig {
    HostConfig {
        mode,
        node_id: NodeId(1),
        boot_id: BootId([9; 32]),
        lifecycle_generation: 7,
        retain_protocol_state,
        engine_mailbox_capacity: 8,
        max_pending_actions: 64,
        lanes: LaneCapacities::uniform(8),
        ingress_action_reserve: LaneCapacities::uniform(4),
        max_inflight_attachment_bytes: 2 * 1024 * 1024,
        ingress_attachment_byte_reserve: 1024 * 1024,
    }
}

#[test]
fn host_rejects_runtime_context_that_disagrees_with_its_identity_or_mode() {
    let config = host_config(RunMode::Debug, false);
    let mut context = EngineRuntimeContext::new(config.boot_id, None);
    context.inspect_full_state = true;
    context.proposal_pace_ms = RunMode::Debug.proposal_pace_ms();
    for invalid in [
        EngineRuntimeContext {
            proposal_pace_ms: 0,
            ..context
        },
        EngineRuntimeContext {
            boot_id: BootId([8; 32]),
            ..context
        },
        EngineRuntimeContext {
            durable_storage: true,
            ..context
        },
        EngineRuntimeContext {
            inspect_full_state: false,
            ..context
        },
    ] {
        let error = spawn_host_with_bindings(
            config,
            Box::<RecordingEngine>::default(),
            Arc::new(DisabledProtocolStateJournal),
            &HostRuntimeBindings {
                runtime_context: invalid,
            },
        )
        .err()
        .expect("mismatched runtime context must be rejected");
        assert!(matches!(error, HostError::InvalidConfiguration(_)));
        assert!(error.to_string().contains("identity or run mode"));
    }
}

fn transaction_event(generation: u64) -> EngineEvent {
    EngineEvent {
        lifecycle_generation: generation,
        body: EngineEventBody::TransactionAvailable {
            tx_id: TxId([8; 32]),
        },
    }
}

#[tokio::test]
async fn cache_reference_guard_covers_queued_actions_and_releases_on_drop() {
    let running = spawn_host(
        host_config(RunMode::Debug, false),
        Box::<RecordingEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    let guard = running.handle.guard_block_cache().await.unwrap();
    assert_eq!(guard.lifecycle_generation, 7);
    assert!(
        guard.roots.contains(&BlockId([4; 32])),
        "queued proposal parent"
    );
    assert!(
        guard.roots.contains(&BlockId([5; 32])),
        "queued SYNC target"
    );
    let status = running.handle.status();
    tokio::pin!(status);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut status)
            .await
            .is_err()
    );
    drop(guard);
    assert!(status.await.unwrap().pending_actions > 0);
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

fn content_attachment(canonical_bytes: usize) -> ContentAttachment {
    ContentAttachment {
        object_kind: ActionObjectKind::ProtocolObject,
        object_id: Hash32([0xa5; 32]),
        canonical_bytes: vec![0x5a; canonical_bytes],
    }
}

fn sync_active_authorization() -> WorkAuthorization {
    WorkAuthorization {
        class: WorkClass::Normal,
        subject: WorkSubject::Block {
            block_id: BlockId([5; 32]),
        },
        authorization_digest: Hash32([6; 32]),
    }
}

fn all_action_intents() -> Vec<EngineActionIntent> {
    let payload = vec![0x44];
    let core = ProtocolMessageCore {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        protocol_id: ProtocolId(1),
        epoch: Epoch(1),
        membership_hash: Hash32([3; 32]),
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        },
        sender: NodeId(1),
        recipient: None,
        payload_kind: 1,
        auth_kind: AuthKind::Ed25519,
        payload_hash: crypto::payload_hash(&payload).expect("payload hash"),
    };
    let message_id = crypto::message_id(&core).expect("message ID");
    let authorization = sync_active_authorization();
    vec![
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::SendPeer {
                recipient: NodeId(2),
                message_id: Hash32(message_id.0),
                message_core_borsh: strict_encode(&core).expect("message core").into(),
                payload_borsh: payload.into(),
                auth_kind: AuthKind::Ed25519 as u8,
            },
        },
        proposal_action_intent(),
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Sync {
                recipient: NodeId(2),
                selector: types::SyncObjectSelector::Block {
                    block_id: BlockId([5; 32]),
                },
                class: authorization.class,
                subject: authorization.subject,
                authorization_digest: authorization.authorization_digest,
            },
        },
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Timer {
                timer: TimerOperation::Schedule {
                    timer_kind: 1,
                    timer_scope_borsh: vec![1],
                    deadline_kind: types::DeadlineKind::Relative,
                    deadline_value_ms: 10,
                },
            },
        },
        EngineActionIntent::DeliveryLogical {
            delivery: noop_delivery_intent(),
        },
    ]
}

fn proposal_action_intent() -> EngineActionIntent {
    EngineActionIntent::Direct {
        declared_object_refs: Vec::new(),
        body: CanonicalActionBody::LocalWork {
            work: LocalWorkBody::BuildProposal {
                parent_block_id: BlockId([4; 32]),
                target_height: 1,
                max_tx_count: 16,
                max_block_bytes: 4096,
            },
        },
    }
}

fn snapshot_active_authorization() -> WorkAuthorization {
    WorkAuthorization {
        class: WorkClass::StateTransfer,
        subject: WorkSubject::Snapshot {
            anchor_block_id: BlockId([0xc1; 32]),
            snapshot_id: Hash32([0xc2; 32]),
        },
        authorization_digest: Hash32([0xc3; 32]),
    }
}

fn snapshot_install_action_intent() -> EngineActionIntent {
    let authorization = snapshot_active_authorization();
    let WorkSubject::Snapshot { snapshot_id, .. } = authorization.subject.clone() else {
        unreachable!("snapshot authorization fixture")
    };
    let snapshot_ref = types::ActionObjectRef {
        object_kind: ActionObjectKind::ExecutionSnapshot,
        object_id: snapshot_id,
    };
    EngineActionIntent::Direct {
        declared_object_refs: vec![snapshot_ref.clone()],
        body: CanonicalActionBody::LocalWork {
            work: LocalWorkBody::InstallSnapshot {
                source: NodeId(2),
                operation_id: Hash32([0xc4; 32]),
                request_digest: Hash32([0xc5; 32]),
                snapshot_ref,
                last_contiguous_slot: 1,
                class: authorization.class,
                subject: authorization.subject,
                authorization_digest: authorization.authorization_digest,
            },
        },
    }
}

fn noop_delivery_intent() -> DeliveryIntent {
    let position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Slot,
        instance: 0,
        index: 1,
    };
    let chain_id = ChainId([1; 32]);
    let genesis_hash = Hash32([2; 32]);
    let membership_hash = Hash32([3; 32]);
    let decision_identity = Hash32([7; 32]);
    let noop = Noop { slot: 1 };
    DeliveryIntent {
        protocol_objects: Vec::new(),
        decision_evidence: DecisionEvidence {
            verified_decision_core: VerifiedDecisionCore {
                chain_id,
                genesis_hash,
                protocol_id: ProtocolId(1),
                epoch: Epoch(1),
                membership_hash,
                consensus_position: position.clone(),
                decision_value: DecisionValue::Noop(noop.clone()),
            },
            logical_ancestry_headers: Vec::new(),
            native_proof_evidence: None,
        },
        logical_deliveries: vec![DeliveryCore {
            chain_id,
            genesis_hash,
            protocol_id: ProtocolId(1),
            epoch: Epoch(1),
            membership_hash,
            consensus_position: position,
            decision_identity,
            decision_offset: 0,
            delivered_value: DecisionValue::Noop(noop),
        }],
    }
}

#[tokio::test]
async fn routes_all_lanes_and_closes_the_completion_loop() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::new(RecordingEngine::with_events(Arc::clone(&events))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("submit transaction"),
        EventDisposition::Applied
    );
    let send = lanes.send.recv().await.expect("send task");
    let proposal = lanes.local_work.recv().await.expect("local-work task");
    let sync = lanes.sync.recv().await.expect("sync task");
    let timer = lanes.timer.recv().await.expect("timer task");
    let delivery = lanes.delivery.recv().await.expect("delivery task");

    assert_eq!(*delivery.delivery, noop_delivery_intent());
    assert!(timer.timer_token.is_some());
    assert_eq!(proposal.context.ticket.lifecycle_generation, 7);

    handle
        .complete(ActionCompletion::SendPeer {
            ticket: send.context.ticket,
            outcome: TransportOutcome::new(2).expect("transport outcome"),
        })
        .await
        .expect("send completion");
    handle
        .complete(ActionCompletion::Proposal {
            ticket: proposal.context.ticket,
            completion: ProposalCompletion::Unavailable,
        })
        .await
        .expect("proposal completion");
    handle
        .complete(ActionCompletion::Sync {
            ticket: sync.context.ticket,
            source: DataSource::PublicLedger,
            objects: Vec::new().into(),
        })
        .await
        .expect("sync completion");
    handle
        .complete(ActionCompletion::TimerFired {
            ticket: timer.context.ticket,
        })
        .await
        .expect("timer completion");
    assert!(matches!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: delivery.context.ticket,
                authority_operation_id: types::AuthorityOperationId([0x30; 32]),
                delivery_batch_id: types::DeliveryBatchId([0x31; 32]),
                ledger_revision: 1,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0x32; 32]),
                    height: 1,
                    state_root: Hash32([0x33; 32]),
                },
                delivery_cursor: None,
            })
            .await,
        Err(HostError::CompletionMismatch(_))
    ));
    handle
        .complete(ActionCompletion::DeliveryFinalized {
            ticket: delivery.context.ticket,
            authority_operation_id: delivery.authority_operation_id,
            delivery_batch_id: types::DeliveryBatchId([0x31; 32]),
            ledger_revision: 1,
            anchor: FinalizedExecutionAnchor {
                genesis_hash: Hash32([2; 32]),
                block_id: BlockId([0x32; 32]),
                height: 1,
                state_root: Hash32([0x33; 32]),
            },
            delivery_cursor: None,
        })
        .await
        .expect("delivery completion");

    let status = handle.status().await.expect("host status");
    assert_eq!(status.pending_actions, 0);
    {
        let recorded = events.lock().expect("event recorder");
        assert_eq!(recorded.len(), 6);
        assert!(matches!(
            &recorded[1],
            EngineEventBody::TransportFeedback { source_action_id, .. }
                if *source_action_id == send.context.ticket.action_id
        ));
        assert!(matches!(
            &recorded[2],
            EngineEventBody::ProposalUnavailable {
                source_action_id,
                work_request_id,
            } if *source_action_id == proposal.context.ticket.action_id
                && *work_request_id == proposal.work_request_id
        ));
        assert!(matches!(
            &recorded[3],
            EngineEventBody::DataAvailable {
                source_action_id,
                work_request_id,
                selector,
                ..
            } if *source_action_id == sync.context.ticket.action_id
                && *work_request_id == sync.work_request_id
                && *selector == sync.selector
        ));
    }

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test(start_paused = true)]
async fn capacity_notification_before_wait_does_not_require_a_retry_tick() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::new(RecordingEngine::with_events(Arc::new(Mutex::new(
            Vec::new(),
        )))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let before = tokio::time::Instant::now();
    let capacity = running.handle.capacity_changed();
    running.handle.notify_lane_dequeued();
    capacity.await;
    assert_eq!(
        tokio::time::Instant::now(),
        before,
        "release before first poll must not be lost"
    );

    let capacity = running.handle.capacity_changed();
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    capacity.await;
    assert_eq!(
        tokio::time::Instant::now(),
        before,
        "a committed turn wakes pending-action retries"
    );
    running.handle.capacity_changed().await;
    assert_eq!(
        tokio::time::Instant::now() - before,
        std::time::Duration::from_millis(100),
        "unchanged capacity must not generate millisecond engine retries"
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn delivery_claim_allows_unrelated_completions_during_commit() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::<RecordingEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn durable-claim host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish fixture actions");
    let send = lanes.send.recv().await.expect("send task");
    let delivery = lanes.delivery.recv().await.expect("delivery task");
    assert_eq!(
        handle
            .claim_durable_action(delivery.context.ticket)
            .await
            .expect("claim delivery"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: send.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("SEND progresses while delivery is writing"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: delivery.context.ticket,
                authority_operation_id: delivery.authority_operation_id,
                delivery_batch_id: types::DeliveryBatchId([0xd1; 32]),
                ledger_revision: 1,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0xd2; 32]),
                    height: 1,
                    state_root: Hash32([0xd3; 32]),
                },
                delivery_cursor: None,
            })
            .await
            .expect("complete claimed delivery"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: send.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("completed SEND remains retired after durable release"),
        CompletionDisposition::Retired
    );

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn snapshot_claim_requires_exact_live_authorization() {
    let expected = snapshot_active_authorization();
    let mut wrong_class = expected.clone();
    wrong_class.class = WorkClass::Normal;
    let mut wrong_target = expected.clone();
    wrong_target.subject = WorkSubject::Snapshot {
        anchor_block_id: BlockId([0xdd; 32]),
        snapshot_id: Hash32([0xc2; 32]),
    };
    let mut wrong_digest = expected.clone();
    wrong_digest.authorization_digest = Hash32([0xff; 32]);
    for authorization in [
        None,
        Some(wrong_class),
        Some(wrong_target),
        Some(wrong_digest),
        Some(expected.clone()),
    ] {
        let active = authorization.as_ref() == Some(&expected);
        let crate::RunningHost {
            handle,
            mut lanes,
            task,
        } = spawn_host(
            host_config(RunMode::Default, false),
            Box::new(SnapshotClaimEngine(authorization)),
            Arc::new(DisabledProtocolStateJournal),
        )
        .expect("spawn snapshot host");
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("publish snapshot");
        let snapshot = lanes.local_work.recv().await.expect("snapshot task");
        assert_eq!(
            handle
                .claim_durable_action(snapshot.context.ticket)
                .await
                .expect("claim snapshot"),
            if active {
                CompletionDisposition::Applied
            } else {
                CompletionDisposition::Retired
            }
        );
        assert_eq!(
            handle.status().await.expect("host status").pending_actions,
            usize::from(active)
        );
        handle.shutdown().await.expect("shutdown host");
        task.await.expect("host task join").expect("host task");
    }
}

#[tokio::test]
async fn snapshot_claim_preflight_preserves_state_journal_and_pending() {
    struct SnapshotPreflightEngine {
        committed: Arc<AtomicUsize>,
        invalid_probes: Arc<AtomicUsize>,
    }

    impl ConsensusEngine for SnapshotPreflightEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let action_intents = match event.body {
                EngineEventBody::TransactionAvailable { .. } => vec![
                    snapshot_install_action_intent(),
                    all_action_intents().into_iter().next().unwrap(),
                ],
                EngineEventBody::SnapshotInstalled { outcome, .. } => {
                    assert_eq!(self.committed.load(Ordering::SeqCst), 1);
                    if outcome != SNAPSHOT_INSTALL_VALID {
                        self.invalid_probes.fetch_add(1, Ordering::SeqCst);
                        return Err(EngineError::SafetyInvariant("invalid snapshot".into()));
                    }
                    vec![all_action_intents().into_iter().next().unwrap(); 2]
                }
                _ => unreachable!("unexpected preflight fixture event"),
            };
            let next = self.committed.load(Ordering::SeqCst) + 1;
            let transition = EngineTransition {
                stable_delta: StableDelta {
                    operations: vec![StableKvOp::Put {
                        key: b"snapshot".to_vec(),
                        value: next.to_le_bytes().to_vec(),
                    }],
                },
                content_attachments: Vec::new(),
                action_intents,
            };
            let active = (next == 1)
                .then(snapshot_active_authorization)
                .into_iter()
                .collect::<Vec<_>>();
            if !admit(&transition, &active) {
                return Ok(None);
            }
            self.committed.store(next, Ordering::SeqCst);
            Ok(Some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            (self.committed.load(Ordering::SeqCst) == 1)
                .then(snapshot_active_authorization)
                .into_iter()
                .collect()
        }
    }

    let committed = Arc::new(AtomicUsize::new(0));
    let invalid_probes = Arc::new(AtomicUsize::new(0));
    let applies = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, true);
    config.lanes.send = 2;
    config.ingress_action_reserve.send = 1;
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(SnapshotPreflightEngine {
            committed: Arc::clone(&committed),
            invalid_probes: Arc::clone(&invalid_probes),
        }),
        Arc::new(CountingDurableJournal {
            applies: Arc::clone(&applies),
            fail: false,
        }),
    )
    .unwrap();
    handle.submit_external(transaction_event(7)).await.unwrap();
    let snapshot = lanes.local_work.recv().await.unwrap();
    // One queued SEND leaves less room than the two-SEND completion needs.
    assert!(matches!(
        handle.claim_durable_action(snapshot.context.ticket).await,
        Err(HostError::Backpressured {
            lane: "durable-commit",
            ..
        })
    ));
    assert_eq!(committed.load(Ordering::SeqCst), 1);
    assert_eq!(applies.load(Ordering::SeqCst), 1);
    assert_eq!(handle.status().await.unwrap().pending_actions, 2);

    let _earlier_send = lanes.send.try_recv().unwrap();
    assert_eq!(
        handle
            .claim_durable_action(snapshot.context.ticket)
            .await
            .unwrap(),
        CompletionDisposition::Applied
    );
    assert_eq!(invalid_probes.load(Ordering::SeqCst), 1);
    assert_eq!(committed.load(Ordering::SeqCst), 1);
    assert_eq!(applies.load(Ordering::SeqCst), 1);
    assert_eq!(handle.status().await.unwrap().pending_actions, 2);
    assert!(matches!(
        lanes.send.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        handle
            .complete(ActionCompletion::SnapshotInstall {
                ticket: snapshot.context.ticket,
                completion: SnapshotInstallCompletion::Valid,
            })
            .await
            .unwrap(),
        CompletionDisposition::Applied
    );
    assert_eq!(committed.load(Ordering::SeqCst), 2);
    assert_eq!(applies.load(Ordering::SeqCst), 2);
    assert_eq!(handle.status().await.unwrap().pending_actions, 3);
    let send = lanes.send.try_recv().unwrap();
    assert_eq!(
        send.context.turn_sequence,
        snapshot.context.turn_sequence + 1
    );
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn stale_snapshot_does_not_retire_an_earlier_delivery() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::<DeliveryThenStaleSnapshotEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn delivery-before-stale-snapshot host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish earlier delivery");
    let delivery = lanes.delivery.recv().await.expect("delivery task");
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish stale snapshot");
    let snapshot = lanes.local_work.recv().await.expect("snapshot task");

    assert_eq!(
        handle
            .claim_durable_action(snapshot.context.ticket)
            .await
            .expect("retire inactive snapshot"),
        CompletionDisposition::Retired
    );
    assert_eq!(
        handle
            .claim_durable_action(delivery.context.ticket)
            .await
            .expect("claim retained earlier delivery"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: delivery.context.ticket,
                authority_operation_id: delivery.authority_operation_id,
                delivery_batch_id: types::DeliveryBatchId([0xed; 32]),
                ledger_revision: 1,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0xee; 32]),
                    height: 1,
                    state_root: Hash32([0xef; 32]),
                },
                delivery_cursor: None,
            })
            .await
            .expect("complete retained delivery"),
        CompletionDisposition::Applied
    );

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn validation_ticket_liveness_requires_exact_authorization_and_retires_revoked_work() {
    struct ValidationEngine {
        active: bool,
        replacement: Option<WorkAuthorization>,
    }

    impl ConsensusEngine for ValidationEngine {
        fn observes_validation_availability(&self) -> bool {
            true
        }
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let mut active = self.active;
            let mut transition = EngineTransition::empty();
            match event.body {
                EngineEventBody::TransactionAvailable { .. } => {
                    active = true;
                    let authorization = sync_active_authorization();
                    transition.action_intents = vec![
                        EngineActionIntent::Direct {
                            declared_object_refs: Vec::new(),
                            body: CanonicalActionBody::LocalWork {
                                work: LocalWorkBody::ValidateBlock {
                                    block_id: BlockId([5; 32]),
                                    parent_block_id: BlockId([4; 32]),
                                    height: 1,
                                    class: authorization.class,
                                    subject: authorization.subject,
                                    authorization_digest: authorization.authorization_digest,
                                },
                            },
                        },
                        all_action_intents().into_iter().next().unwrap(),
                    ];
                }
                EngineEventBody::ValidationAvailability {
                    class,
                    subject,
                    authorization_digest,
                    ..
                } => {
                    assert_eq!(
                        WorkAuthorization {
                            class,
                            subject,
                            authorization_digest
                        },
                        sync_active_authorization()
                    );
                }
                EngineEventBody::Lifecycle { .. } => active = false,
                _ => {}
            }
            let authorizations = if active {
                vec![sync_active_authorization()]
            } else {
                self.replacement.iter().cloned().collect()
            };
            if !admit(&transition, &authorizations) {
                return Ok(None);
            }
            self.active = active;
            Ok(Some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            if self.active {
                vec![sync_active_authorization()]
            } else {
                self.replacement.iter().cloned().collect()
            }
        }
    }

    let expected = sync_active_authorization();
    let mut wrong_class = expected.clone();
    wrong_class.class = WorkClass::Finalization;
    let mut wrong_target = expected.clone();
    wrong_target.subject = WorkSubject::Block {
        block_id: BlockId([0xdd; 32]),
    };
    let mut wrong_digest = expected;
    wrong_digest.authorization_digest = Hash32([0xff; 32]);
    for replacement in [
        None,
        Some(wrong_class),
        Some(wrong_target),
        Some(wrong_digest),
    ] {
        let crate::RunningHost {
            handle,
            mut lanes,
            task,
        } = spawn_host(
            host_config(RunMode::Default, false),
            Box::new(ValidationEngine {
                active: false,
                replacement,
            }),
            Arc::new(DisabledProtocolStateJournal),
        )
        .unwrap();
        handle.submit_external(transaction_event(7)).await.unwrap();
        let validation = lanes.local_work.recv().await.unwrap();
        let send = lanes.send.recv().await.unwrap();
        let ticket = validation.context.ticket;
        assert!(handle.validation_is_live(ticket).await.unwrap());
        for available in [false, true, false] {
            assert_eq!(
                handle
                    .validation_availability(ticket, available)
                    .await
                    .unwrap(),
                CompletionDisposition::Applied
            );
            assert!(handle.validation_is_live(ticket).await.unwrap());
            assert_eq!(handle.status().await.unwrap().pending_actions, 2);
        }
        assert!(matches!(
            handle
                .validation_availability(send.context.ticket, false)
                .await,
            Err(HostError::CompletionMismatch(_))
        ));
        for stale_ticket in [
            crate::ActionTicket {
                lifecycle_generation: 6,
                ..ticket
            },
            crate::ActionTicket {
                action_id: types::ActionId([0xfd; 32]),
                ..ticket
            },
        ] {
            assert!(!handle.validation_is_live(stale_ticket).await.unwrap());
            assert_ne!(
                handle
                    .validation_availability(stale_ticket, false)
                    .await
                    .unwrap(),
                CompletionDisposition::Applied
            );
        }
        assert!(matches!(
            handle.validation_is_live(send.context.ticket).await,
            Err(HostError::CompletionMismatch(_))
        ));
        assert_eq!(handle.status().await.unwrap().pending_actions, 2);

        let mut revoke = transaction_event(7);
        revoke.body = EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        };
        handle.submit_external(revoke).await.unwrap();
        assert!(!handle.validation_is_live(ticket).await.unwrap());
        assert!(!handle.validation_is_live(ticket).await.unwrap());
        assert_eq!(handle.status().await.unwrap().pending_actions, 1);
        assert_eq!(
            handle.validation_availability(ticket, true).await.unwrap(),
            CompletionDisposition::Retired
        );
        assert_eq!(
            handle
                .complete(ActionCompletion::Validation {
                    ticket,
                    completion: crate::ValidationCompletion::Invalid,
                })
                .await
                .unwrap(),
            CompletionDisposition::Retired
        );
        assert_eq!(
            handle
                .complete(ActionCompletion::SendPeer {
                    ticket: send.context.ticket,
                    outcome: TransportOutcome::new(2).unwrap(),
                })
                .await
                .unwrap(),
            CompletionDisposition::Applied
        );
        handle.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn later_durable_worker_retries_behind_the_earlier_action() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::<OrderedDurableEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn ordered-durable host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish earlier snapshot");
    let snapshot = lanes.local_work.recv().await.expect("snapshot task");
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish later delivery");
    let delivery = lanes.delivery.recv().await.expect("delivery task");

    assert!(matches!(
        handle.claim_durable_action(delivery.context.ticket).await,
        Err(HostError::Backpressured {
            lane: "durable-commit",
            ..
        })
    ));
    assert_eq!(
        handle
            .claim_durable_action(snapshot.context.ticket)
            .await
            .expect("claim earlier snapshot"),
        CompletionDisposition::Applied
    );
    assert!(matches!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::Backpressured {
            lane: "durable-commit",
            ..
        })
    ));
    assert_eq!(
        handle
            .complete(ActionCompletion::SnapshotInstall {
                ticket: snapshot.context.ticket,
                completion: SnapshotInstallCompletion::Invalid,
            })
            .await
            .expect("complete earlier snapshot"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .claim_durable_action(delivery.context.ticket)
            .await
            .expect("claim later delivery after retry"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: delivery.context.ticket,
                authority_operation_id: delivery.authority_operation_id,
                delivery_batch_id: types::DeliveryBatchId([0xe1; 32]),
                ledger_revision: 1,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0xe2; 32]),
                    height: 1,
                    state_root: Hash32([0xe3; 32]),
                },
                delivery_cursor: None,
            })
            .await
            .expect("complete later delivery"),
        CompletionDisposition::Applied
    );

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn snapshot_claim_completes_with_saturated_send_pipeline() {
    struct SnapshotSendEngine;

    impl ConsensusEngine for SnapshotSendEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let intent = match event.body {
                EngineEventBody::TransactionAvailable { .. } => Some(proposal_action_intent()),
                EngineEventBody::Lifecycle { .. } => Some(snapshot_install_action_intent()),
                EngineEventBody::ProposalUnavailable { .. }
                | EngineEventBody::SnapshotInstalled {
                    outcome: SNAPSHOT_INSTALL_VALID,
                    ..
                } => all_action_intents().into_iter().next(),
                _ => None,
            };
            let transition = EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: intent.into_iter().collect(),
            };
            Ok(admit(&transition, &self.active_work_authorizations()).then_some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            vec![snapshot_active_authorization()]
        }
    }

    let mut config = host_config(RunMode::Default, false);
    config.lanes.send = 2;
    config.ingress_action_reserve.send = 1;
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(SnapshotSendEngine),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn snapshot/SEND host");

    let (spool_blocked, mut wait_for_spool) = tokio::sync::oneshot::channel();
    let mut spool_blocked = Some(spool_blocked);
    let mut dequeued = 0;
    let (mut sends, drain) = crate::lane_spool(lanes.send, 1, move |_| {
        dequeued += 1;
        if dequeued == 3 {
            spool_blocked.take().unwrap().send(()).unwrap();
        }
    });
    let drain = tokio::spawn(drain);
    let (send_entered, mut wait_for_send) = tokio::sync::oneshot::channel();
    let (resume_send, wait_to_complete) = tokio::sync::oneshot::channel();
    let mut send_worker = tokio::spawn({
        let handle = handle.clone();
        async move {
            let mut first_send = Some((send_entered, wait_to_complete));
            for _ in 0..6 {
                let send = sends.recv().await.expect("bounded SEND task");
                if let Some((entered, resume)) = first_send.take() {
                    entered.send(()).unwrap();
                    resume.await.unwrap();
                }
                assert_eq!(
                    handle
                        .complete_with_backpressure(ActionCompletion::SendPeer {
                            ticket: send.context.ticket,
                            outcome: TransportOutcome::new(2).unwrap(),
                        })
                        .await?,
                    CompletionDisposition::Applied
                );
            }
            Ok::<_, HostError>(())
        }
    });

    // Local-work completions can consume the SEND reserve even though their
    // external request emits no SEND. The fixture models this scheduling edge,
    // not protocol validation or a deployment execution.
    for index in 0..5 {
        handle.submit_external(transaction_event(7)).await.unwrap();
        let work = lanes.local_work.recv().await.unwrap();
        handle
            .complete(ActionCompletion::Proposal {
                ticket: work.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .unwrap();
        if index == 0 {
            // The worker owns one SEND and cannot complete it before the claim.
            (&mut wait_for_send).await.unwrap();
        } else if index == 2 {
            (&mut wait_for_spool).await.unwrap();
        }
    }
    // One SEND is in the worker, one in the spool, one held by the blocked
    // drain, and both source-lane slots are occupied: no buffer can hide a cycle.
    let mut snapshot_event = transaction_event(7);
    snapshot_event.body = EngineEventBody::Lifecycle {
        lifecycle_kind: 2,
        recovery_session_id: None,
    };
    handle.submit_external(snapshot_event).await.unwrap();
    let snapshot = lanes.local_work.recv().await.unwrap();
    assert_eq!(handle.status().await.unwrap().pending_actions, 6);

    let (claim_attempted, wait_for_claim) = tokio::sync::oneshot::channel();
    let mut snapshot_worker = tokio::spawn({
        let handle = handle.clone();
        async move {
            let mut claim_attempted = Some(claim_attempted);
            loop {
                let result = handle.claim_durable_action(snapshot.context.ticket).await;
                if let Some(attempted) = claim_attempted.take() {
                    attempted.send(()).unwrap();
                }
                match result {
                    Ok(CompletionDisposition::Applied) => break,
                    Err(HostError::Backpressured {
                        lane: "durable-commit",
                        ..
                    }) => tokio::task::yield_now().await,
                    other => panic!("unexpected snapshot claim: {other:?}"),
                }
            }
            handle
                .complete_with_backpressure(ActionCompletion::SnapshotInstall {
                    ticket: snapshot.context.ticket,
                    completion: SnapshotInstallCompletion::Valid,
                })
                .await
        }
    });
    wait_for_claim.await.unwrap();
    resume_send.send(()).unwrap();
    let progress = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert_eq!(
            (&mut snapshot_worker).await.unwrap().unwrap(),
            CompletionDisposition::Applied
        );
        (&mut send_worker).await.unwrap().unwrap();
    })
    .await;
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    snapshot_worker.abort();
    send_worker.abort();
    drain.abort();
    assert!(
        progress.is_ok(),
        "snapshot completion and SEND feedback must not deadlock behind full bounded queues"
    );
}

#[tokio::test]
async fn valid_snapshot_retires_only_deliveries_published_before_its_completion() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::<OrderedDurableEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn snapshot-covered-delivery host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish earlier snapshot");
    let snapshot = lanes.local_work.recv().await.expect("snapshot task");
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish late old-view delivery");
    let covered_delivery = lanes.delivery.recv().await.expect("covered delivery task");

    assert_eq!(
        handle
            .claim_durable_action(snapshot.context.ticket)
            .await
            .expect("claim earlier snapshot"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::SnapshotInstall {
                ticket: snapshot.context.ticket,
                completion: SnapshotInstallCompletion::Valid,
            })
            .await
            .expect("complete valid snapshot"),
        CompletionDisposition::Applied
    );
    let post_install_delivery = lanes
        .delivery
        .recv()
        .await
        .expect("delivery emitted by snapshot completion");

    assert_eq!(
        handle
            .claim_durable_action(covered_delivery.context.ticket)
            .await
            .expect("claim covered delivery"),
        CompletionDisposition::Retired
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: covered_delivery.context.ticket,
                authority_operation_id: covered_delivery.authority_operation_id,
                delivery_batch_id: types::DeliveryBatchId([0xf1; 32]),
                ledger_revision: 1,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0xf2; 32]),
                    height: 1,
                    state_root: Hash32([0xf3; 32]),
                },
                delivery_cursor: None,
            })
            .await
            .expect("complete covered delivery"),
        CompletionDisposition::Retired
    );
    assert_eq!(
        handle
            .claim_durable_action(post_install_delivery.context.ticket)
            .await
            .expect("claim post-install delivery"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::DeliveryFinalized {
                ticket: post_install_delivery.context.ticket,
                authority_operation_id: post_install_delivery.authority_operation_id,
                delivery_batch_id: types::DeliveryBatchId([0xf4; 32]),
                ledger_revision: 2,
                anchor: FinalizedExecutionAnchor {
                    genesis_hash: Hash32([2; 32]),
                    block_id: BlockId([0xf5; 32]),
                    height: 2,
                    state_root: Hash32([0xf6; 32]),
                },
                delivery_cursor: None,
            })
            .await
            .expect("complete post-install delivery"),
        CompletionDisposition::Applied
    );

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn replacement_proposal_retires_the_previous_completion_binding() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::new(ReplacingProposalEngine {
            events: Arc::clone(&events),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn replacement-proposal host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("submit first proposal trigger"),
        EventDisposition::Applied
    );
    let first = lanes.local_work.recv().await.expect("first proposal task");

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("submit replacement proposal trigger"),
        EventDisposition::Applied
    );
    let replacement = lanes
        .local_work
        .recv()
        .await
        .expect("replacement proposal task");
    assert_ne!(
        first.context.ticket.action_id,
        replacement.context.ticket.action_id
    );
    assert_eq!(
        handle.status().await.expect("host status").pending_actions,
        1
    );

    assert_eq!(
        handle
            .complete(ActionCompletion::Proposal {
                ticket: first.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .expect("retired first completion"),
        CompletionDisposition::Retired
    );
    {
        let recorded = events.lock().expect("event recorder");
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|event| !matches!(
            event,
            EngineEventBody::ProposalReady { .. } | EngineEventBody::ProposalUnavailable { .. }
        )));
    }

    assert_eq!(
        handle
            .complete(ActionCompletion::Proposal {
                ticket: replacement.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .expect("replacement completion"),
        CompletionDisposition::Applied
    );
    {
        let recorded = events.lock().expect("event recorder");
        assert_eq!(recorded.len(), 3);
        assert!(matches!(
            recorded.last(),
            Some(EngineEventBody::ProposalUnavailable {
                source_action_id,
                work_request_id,
            }) if *source_action_id == replacement.context.ticket.action_id
                && *work_request_id == replacement.work_request_id
        ));
    }

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn burst_larger_than_reserve_is_published_without_waiting_for_completions() {
    let applies = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.lanes.send = 6;
    config.ingress_action_reserve.send = 2;
    let running = spawn_host(
        config,
        Box::new(BurstEngine { send_count: 3 }),
        Arc::new(CountingDisabledJournal {
            applies: Arc::clone(&applies),
        }),
    )
    .expect("spawn burst host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            handle.submit_external(transaction_event(7)),
        )
        .await
        .expect("burst submission must not block")
        .expect("burst submission"),
        EventDisposition::Applied
    );

    let mut sends = Vec::new();
    for _ in 0..3 {
        let send = tokio::time::timeout(std::time::Duration::from_millis(250), lanes.send.recv())
            .await
            .expect("pre-published send must be available")
            .expect("send lane remains open");
        sends.push(send);
    }
    for send in sends {
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_millis(250),
                handle.complete(ActionCompletion::SendPeer {
                    ticket: send.context.ticket,
                    outcome: TransportOutcome::new(2).expect("transport outcome"),
                }),
            )
            .await
            .expect("drained-lane completion must not block")
            .expect("send completion"),
            CompletionDisposition::Applied
        );
    }
    assert_eq!(handle.status().await.expect("status").pending_actions, 0);
    assert_eq!(applies.load(Ordering::SeqCst), 0);
    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn send_lane_retains_engine_allocations_and_owned_action_identity() {
    struct SharedSendEngine(EngineActionIntent);

    impl ConsensusEngine for SharedSendEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let transition = self.on_event(event)?;
            Ok(admit(&transition, &self.active_work_authorizations()).then_some(transition))
        }

        fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
            Ok(EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: if matches!(
                    event.body,
                    EngineEventBody::TransactionAvailable { .. }
                ) {
                    vec![self.0.clone(); 2]
                } else {
                    Vec::new()
                },
            })
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
    }

    let send = all_action_intents()
        .into_iter()
        .next()
        .expect("SEND fixture");
    let EngineActionIntent::Direct {
        declared_object_refs,
        body:
            CanonicalActionBody::SendPeer {
                recipient,
                message_id,
                message_core_borsh,
                payload_borsh,
                auth_kind,
            },
    } = &send
    else {
        unreachable!("SEND fixture");
    };
    let original_core = Arc::clone(message_core_borsh);
    let original_payload = Arc::clone(payload_borsh);
    let owned_intent = (
        1_u8,
        declared_object_refs.clone(),
        (
            1_u8,
            *recipient,
            *message_id,
            message_core_borsh.to_vec(),
            payload_borsh.to_vec(),
            *auth_kind,
        ),
    );
    assert_eq!(
        borsh::to_vec(&send).unwrap(),
        borsh::to_vec(&owned_intent).unwrap()
    );
    let mut config = host_config(RunMode::Default, false);
    config.lanes.send = 4;
    config.ingress_action_reserve.send = 2;
    let identity = (config.node_id, config.boot_id, config.lifecycle_generation);
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(SharedSendEngine(send)),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn shared SEND host");

    handle.submit_external(transaction_event(7)).await.unwrap();
    for action_index in 0..2_u32 {
        let send = lanes.send.recv().await.expect("published SEND");
        assert!(Arc::ptr_eq(&send.message_core_borsh, &original_core));
        assert!(Arc::ptr_eq(&send.payload_borsh, &original_payload));
        let owned_digest = crypto::hash_borsh(
            "runtime/host-action",
            &(
                identity.0,
                identity.1,
                identity.2,
                send.context.turn_sequence,
                action_index,
                &owned_intent,
            ),
        )
        .unwrap();
        assert_eq!(
            send.context.ticket.action_id,
            types::ActionId(owned_digest.0)
        );
    }
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn published_actions_share_a_turn_sequence_and_distinct_turns_advance() {
    let mut config = host_config(RunMode::Default, false);
    config.lanes.send = 4;
    config.ingress_action_reserve.send = 2;
    let running = spawn_host(
        config,
        Box::new(BurstEngine { send_count: 2 }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn turn-sequence host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("first engine turn");
    let first_a = lanes.send.recv().await.expect("first action");
    let first_b = lanes.send.recv().await.expect("first sibling action");
    assert_eq!(first_a.context.turn_sequence, first_b.context.turn_sequence);
    assert!(Arc::ptr_eq(
        &first_a.message_core_borsh,
        &first_b.message_core_borsh
    ));
    assert!(Arc::ptr_eq(&first_a.payload_borsh, &first_b.payload_borsh));

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("second engine turn");
    let second_a = lanes.send.recv().await.expect("second action");
    let second_b = lanes.send.recv().await.expect("second sibling action");
    assert!(
        !Arc::ptr_eq(&first_a.payload_borsh, &second_a.payload_borsh),
        "distinct engine turns create independent buffers"
    );
    assert_eq!(
        second_a.context.turn_sequence,
        second_b.context.turn_sequence
    );
    assert!(
        second_a.context.turn_sequence > first_a.context.turn_sequence,
        "successive engine turns must have strictly increasing cohorts"
    );

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn attachment_budget_is_shared_across_siblings_and_follows_spooled_task_lifetime() {
    let attachment = content_attachment(257);
    let charge = crate::host::retained_attachment_bytes(std::slice::from_ref(&attachment))
        .expect("attachment charge");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.max_inflight_attachment_bytes = charge * 2;
    config.ingress_attachment_byte_reserve = charge;
    let running = spawn_host(
        config,
        Box::new(AttachmentBurstEngine {
            attachment,
            send_count: 2,
            calls: Arc::clone(&calls),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn attachment-budget host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("publish attachment turn"),
        EventDisposition::Applied
    );
    let first = lanes.send.recv().await.expect("first sibling");
    let second = lanes.send.recv().await.expect("second sibling");
    assert!(Arc::ptr_eq(
        &first.context.content_attachments,
        &second.context.content_attachments,
    ));
    assert!(Arc::ptr_eq(
        &first.context.content_attachments[0].canonical_bytes,
        &second.context.content_attachments[0].canonical_bytes,
    ));

    let (spool_sender, mut spool_receiver) = tokio::sync::mpsc::channel(1);
    spool_sender.send(first).await.expect("spool first sibling");
    drop(spool_sender);
    drop(second);
    assert_eq!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::AttachmentBackpressured {
            required: charge,
            available: 0,
        })
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    drop(spool_receiver.recv().await.expect("drain spooled sibling"));
    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("attachment capacity released after final context drop"),
        EventDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(lanes.send.recv().await.expect("next first sibling"));
    drop(lanes.send.recv().await.expect("next second sibling"));

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[test]
fn attachment_charge_matches_the_retained_shared_allocation_layout() {
    let mut first = content_attachment(3);
    first.canonical_bytes.reserve(128);
    let mut second = content_attachment(5);
    second.object_id = Hash32([0xb6; 32]);
    let attachments = [first, second];
    let arc_header_bytes = std::mem::size_of::<usize>() * 2;
    let expected = std::mem::size_of::<consensus_api::SharedContentAttachment>()
        * attachments.len()
        + arc_header_bytes * (attachments.len() + 1)
        + attachments
            .iter()
            .map(|attachment| attachment.canonical_bytes.len())
            .sum::<usize>();

    assert_eq!(
        crate::host::retained_attachment_bytes(&attachments).expect("attachment charge"),
        expected
    );
}

#[tokio::test]
async fn completion_progress_headroom_breaks_the_cache_and_host_budget_cycle() {
    let attachment = content_attachment(512 * 1024);
    let charge = crate::host::retained_attachment_bytes(std::slice::from_ref(&attachment))
        .expect("attachment charge");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.max_inflight_attachment_bytes = charge * 2;
    config.ingress_attachment_byte_reserve = charge;
    let running = spawn_host(
        config,
        Box::new(AttachmentBurstEngine {
            attachment,
            send_count: 1,
            calls: Arc::clone(&calls),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn attachment-transfer host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish first cache-resident cohort");
    let first = lanes.send.recv().await.expect("first cache-resident task");
    first.context.mark_attachments_transferred();

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish second cache-resident cohort");
    let second = lanes.send.recv().await.expect("second cache-resident task");
    second.context.mark_attachments_transferred();

    // Model a new source-lane cohort waiting for the two cache residents. It
    // retains one host turn, while ingress cannot consume the other turn that
    // is reserved for completion progress.
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish cache-blocked cohort");
    let blocked = lanes.send.recv().await.expect("cache-blocked task");
    assert_eq!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::AttachmentBackpressured {
            required: charge,
            available: 0,
        })
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let completion = ActionCompletion::SendPeer {
        ticket: first.context.ticket,
        outcome: TransportOutcome::new(2).expect("transport outcome"),
    };
    assert_eq!(
        handle
            .complete(completion)
            .await
            .expect("cache owner completion uses progress headroom"),
        CompletionDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    // Returning from the completion lets the runtime release the first cache
    // pin. The waiting cohort can then transfer its exact Arc allocation and
    // ingress may use the bounded data-plane slot again.
    blocked.context.mark_attachments_transferred();
    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("ingress resumes after cache ownership transfer"),
        EventDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    drop(lanes.send.recv().await.expect("resumed ingress task"));
    drop(first);
    drop(second);
    drop(blocked);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn attachment_pressure_rolls_back_and_larger_than_reserve_local_output_can_progress() {
    let attachment = content_attachment(257);
    let charge = crate::host::retained_attachment_bytes(std::slice::from_ref(&attachment))
        .expect("attachment charge");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.max_inflight_attachment_bytes = (charge - 1) * 2;
    config.ingress_attachment_byte_reserve = charge - 1;
    let running = spawn_host(
        config,
        Box::new(AttachmentBurstEngine {
            attachment,
            send_count: 1,
            calls: Arc::clone(&calls),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn attachment-bound host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::AttachmentBackpressured {
            required: charge,
            available: charge - 1,
        })
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(handle.status().await.unwrap().pending_actions, 0);
    assert!(lanes.send.try_recv().is_err());
    handle
        .submit_local_shared(Arc::new(transaction_event(7)))
        .await
        .expect("actual output fits the total budget despite exceeding the ingress reserve");
    let send = lanes.send.recv().await.unwrap();
    assert_eq!(
        handle
            .submit_local_shared(Arc::new(transaction_event(7)))
            .await,
        Err(HostError::AttachmentBackpressured {
            required: charge,
            available: charge - 2,
        })
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    handle
        .complete(ActionCompletion::SendPeer {
            ticket: send.context.ticket,
            outcome: TransportOutcome::new(2).unwrap(),
        })
        .await
        .expect("zero-byte completion releases pending work under byte pressure");
    assert_eq!(handle.status().await.unwrap().pending_actions, 0);
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn burst_headroom_allows_pipeline_until_queue_is_backpressured() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.lanes = LaneCapacities::uniform(4);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let running = spawn_host(
        config,
        Box::new(CountingBurstEngine {
            send_count: 1,
            calls: Arc::clone(&calls),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn bounded host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("first turn"),
        EventDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for accepted in 2..=3 {
        assert_eq!(
            handle
                .submit_external(transaction_event(7))
                .await
                .expect("pipelined turn"),
            EventDisposition::Applied
        );
        assert_eq!(calls.load(Ordering::SeqCst), accepted);
    }
    assert!(matches!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::Backpressured {
            lane: "send",
            required: 1,
            available: 0,
        })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        handle
            .status()
            .await
            .expect("host remains live")
            .pending_actions,
        3
    );

    let first = lanes.send.recv().await.expect("drain first turn");
    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: first.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("completion after drain"),
        CompletionDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("turn after recovery"),
        EventDisposition::Applied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert!(lanes.send.recv().await.is_some());

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn pending_action_headroom_bounds_drained_but_uncompleted_work() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    config.max_pending_actions = 14;
    let running = spawn_host(
        config,
        Box::new(CountingBurstEngine {
            send_count: 1,
            calls: Arc::clone(&calls),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn pending-bounded host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    let mut drained = Vec::new();
    for _ in 0..9 {
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("turn with pending headroom");
        drained.push(
            lanes
                .send
                .recv()
                .await
                .expect("drain send without completing"),
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 9);
    assert_eq!(handle.status().await.expect("status").pending_actions, 9);
    assert!(matches!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::PendingBackpressured {
            required: 1,
            available: 0,
        })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 9);

    handle
        .submit_local_shared(Arc::new(EngineEvent {
            lifecycle_generation: 7,
            body: EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            },
        }))
        .await
        .expect("local progress does not need external ingress headroom");
    let first = drained.remove(0);
    handle
        .complete(ActionCompletion::SendPeer {
            ticket: first.context.ticket,
            outcome: TransportOutcome::new(2).expect("transport outcome"),
        })
        .await
        .expect("completion uses one retiring pending slot");
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("headroom restored after completion");
    assert_eq!(calls.load(Ordering::SeqCst), 12);
    assert_eq!(handle.status().await.expect("status").pending_actions, 9);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn completion_can_release_a_pending_map_filled_by_one_legal_turn() {
    let mut config = host_config(RunMode::Default, false);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    config.max_pending_actions = 10;
    let running = spawn_host(
        config,
        Box::<RecordingEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn minimally pending-bounded host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("maximum legal first turn");
    let send = lanes.send.recv().await.expect("send task");
    let _proposal = lanes.local_work.recv().await.expect("proposal task");
    let _sync = lanes.sync.recv().await.expect("sync task");
    let _timer = lanes.timer.recv().await.expect("timer task");
    let _delivery = lanes.delivery.recv().await.expect("delivery task");
    assert_eq!(handle.status().await.expect("status").pending_actions, 5);

    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: send.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("zero-action completion must make progress"),
        CompletionDisposition::Applied
    );
    assert_eq!(handle.status().await.expect("status").pending_actions, 4);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn pending_progress_headroom_rejects_ingress_and_accepts_completion_expansion() {
    let mut config = host_config(RunMode::Default, false);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    config.max_pending_actions = 10;
    let running = spawn_host(
        config,
        Box::<OverflowingCompletionEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn minimally pending-bounded host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("maximum legal first turn");
    let send = lanes.send.recv().await.expect("send task");
    let _proposal = lanes.local_work.recv().await.expect("proposal task");
    let _sync = lanes.sync.recv().await.expect("sync task");
    let timer = lanes.timer.recv().await.expect("timer task");
    let _delivery = lanes.delivery.recv().await.expect("delivery task");

    assert_eq!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::PendingBackpressured {
            required: 3,
            available: 0,
        })
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: send.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("completion uses reserved pending headroom"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle.status().await.expect("status").pending_actions,
        7,
        "the completion adds four actions while replacing the prior proposal"
    );

    let completion = |send: crate::SendPeerTask| ActionCompletion::SendPeer {
        ticket: send.context.ticket,
        outcome: TransportOutcome::new(2).unwrap(),
    };
    handle
        .complete(completion(lanes.send.recv().await.unwrap()))
        .await
        .unwrap();
    assert_eq!(handle.status().await.unwrap().pending_actions, 9);
    let retry = completion(lanes.send.recv().await.unwrap());
    assert_eq!(
        handle.complete(retry.clone()).await,
        Err(HostError::PendingBackpressured {
            required: 3,
            available: 2,
        })
    );
    // A zero-output completion must still run with no maximum-turn headroom.
    handle
        .complete(ActionCompletion::TimerFired {
            ticket: timer.context.ticket,
        })
        .await
        .expect("timer frees correlation capacity");
    handle
        .complete(retry)
        .await
        .expect("retry after exact capacity is available");
    assert_eq!(
        handle.status().await.unwrap().pending_actions,
        10,
        "rejected admission must not advance the engine's candidate state"
    );
    handle
        .complete(completion(lanes.send.recv().await.unwrap()))
        .await
        .unwrap();
    assert_eq!(handle.status().await.unwrap().pending_actions, 9);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

fn peer_event_with_payload(payload_borsh: Arc<[u8]>) -> EngineEvent {
    let EngineActionIntent::Direct {
        body: CanonicalActionBody::SendPeer {
            message_core_borsh, ..
        },
        ..
    } = all_action_intents().remove(0)
    else {
        unreachable!("SEND fixture");
    };
    let mut core: ProtocolMessageCore = borsh::from_slice(&message_core_borsh).unwrap();
    core.sender = NodeId(2);
    core.payload_hash = crypto::payload_hash(&payload_borsh).unwrap();
    EngineEvent {
        lifecycle_generation: 7,
        body: EngineEventBody::PeerMessage {
            sender: core.sender,
            message_id: crypto::message_id(&core).unwrap(),
            core,
            payload_borsh,
            verified_auth_tag: vec![0x61; 64],
        },
    }
}

#[test]
fn shared_peer_payload_preserves_vector_borsh_bytes_and_message_ids() {
    for size in [1, 64, 65_536] {
        let event = peer_event_with_payload(vec![0xa5; size].into());
        let EngineEventBody::PeerMessage {
            sender,
            message_id,
            core,
            payload_borsh,
            verified_auth_tag,
        } = &event.body
        else {
            unreachable!("peer fixture");
        };
        let owned_payload = payload_borsh.to_vec();
        let owned_message =
            borsh::to_vec(&(message_id, core, &owned_payload, verified_auth_tag)).unwrap();
        let message = types::ProtocolMessage {
            message_id: *message_id,
            core: core.clone(),
            payload_borsh: Arc::clone(payload_borsh),
            auth_tag: verified_auth_tag.clone(),
        };
        assert_eq!(strict_encode(&message).unwrap(), owned_message);
        assert_eq!(
            types::strict_decode::<types::ProtocolMessage>(&owned_message, owned_message.len())
                .unwrap(),
            message
        );
        let owned_event = borsh::to_vec(&(
            event.lifecycle_generation,
            (
                1_u8,
                sender,
                message_id,
                core,
                &owned_payload,
                verified_auth_tag,
            ),
        ))
        .unwrap();
        assert_eq!(strict_encode(&event).unwrap(), owned_event);
        assert_eq!(
            types::strict_decode::<EngineEvent>(&owned_event, owned_event.len()).unwrap(),
            event
        );
        assert_eq!(
            crypto::payload_hash(&owned_payload).unwrap(),
            core.payload_hash
        );
        let owned_core = borsh::to_vec(core).unwrap();
        assert_eq!(
            crypto::domain_hash("consensus/message", &owned_core)
                .unwrap()
                .0,
            message_id.0
        );
    }
}

#[tokio::test]
async fn peer_retries_share_payload_through_actual_output_admission() {
    struct PeerRetryEngine {
        attempts: Arc<Mutex<Vec<(usize, bool)>>>,
        retained: Arc<Mutex<Vec<types::ProtocolMessage>>>,
    }

    impl ConsensusEngine for PeerRetryEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let message = match event.body {
                EngineEventBody::PeerMessage {
                    message_id,
                    core,
                    payload_borsh,
                    verified_auth_tag,
                    ..
                } => Some(types::ProtocolMessage {
                    message_id,
                    core,
                    payload_borsh,
                    auth_tag: verified_auth_tag,
                }),
                _ => None,
            };
            let transition = EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: all_action_intents().into_iter().take(1).collect(),
            };
            let admitted = admit(&transition, &self.active_work_authorizations());
            if let Some(message) = message {
                self.attempts
                    .lock()
                    .unwrap()
                    .push((message.payload_borsh.as_ptr() as usize, admitted));
                if admitted {
                    self.retained.lock().unwrap().push(message);
                }
            }
            Ok(admitted.then_some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
    }

    let attempts = Arc::new(Mutex::new(Vec::new()));
    let retained = Arc::new(Mutex::new(Vec::new()));
    let mut config = host_config(RunMode::Default, false);
    config.lanes = LaneCapacities::uniform(2);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(PeerRetryEngine {
            attempts: Arc::clone(&attempts),
            retained: Arc::clone(&retained),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    handle.submit_external(transaction_event(7)).await.unwrap();
    let pending_before = handle.status().await.unwrap().pending_actions;
    let payload: Arc<[u8]> = vec![0x7a; 1024 * 1024].into();
    let event = Arc::new(peer_event_with_payload(Arc::clone(&payload)));
    for _ in 0..3 {
        assert!(matches!(
            handle.submit_external_shared(Arc::clone(&event)).await,
            Err(HostError::Backpressured { .. })
        ));
    }
    assert!(retained.lock().unwrap().is_empty());
    assert_eq!(
        handle.status().await.unwrap().pending_actions,
        pending_before
    );
    drop(lanes.send.recv().await.unwrap());
    assert_eq!(
        handle.submit_external_shared(Arc::clone(&event)).await,
        Ok(EventDisposition::Applied)
    );
    assert_eq!(
        *attempts.lock().unwrap(),
        [false, false, false, true].map(|admitted| (payload.as_ptr() as usize, admitted))
    );
    {
        let retained = retained.lock().unwrap();
        assert_eq!(retained.len(), 1);
        assert!(Arc::ptr_eq(&payload, &retained[0].payload_borsh));
    }
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn sync_completion_retries_share_payload_through_actual_output_admission() {
    struct SyncRetryEngine {
        started: bool,
        attempts: Arc<Mutex<Vec<(usize, bool)>>>,
        committed: Arc<AtomicUsize>,
    }

    impl ConsensusEngine for SyncRetryEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let payload = match &event.body {
                EngineEventBody::DataAvailable { objects, .. } => {
                    Some(objects[0].canonical_bytes.as_ptr() as usize)
                }
                _ => None,
            };
            let transition = EngineTransition {
                stable_delta: StableDelta::empty(),
                content_attachments: Vec::new(),
                action_intents: all_action_intents()
                    .into_iter()
                    .filter(|intent| match intent {
                        EngineActionIntent::Direct {
                            body: CanonicalActionBody::SendPeer { .. },
                            ..
                        } => true,
                        EngineActionIntent::Direct {
                            body: CanonicalActionBody::Sync { .. },
                            ..
                        } => !self.started,
                        _ => false,
                    })
                    .collect(),
            };
            let admitted = admit(&transition, &self.active_work_authorizations());
            if let Some(payload) = payload {
                self.attempts.lock().unwrap().push((payload, admitted));
            }
            if !admitted {
                return Ok(None);
            }
            self.started = true;
            if payload.is_some() {
                self.committed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(Some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            vec![sync_active_authorization()]
        }
    }

    let attempts = Arc::new(Mutex::new(Vec::new()));
    let committed = Arc::new(AtomicUsize::new(0));
    let mut config = host_config(RunMode::Default, false);
    config.lanes = LaneCapacities::uniform(2);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(SyncRetryEngine {
            started: false,
            attempts: Arc::clone(&attempts),
            committed: Arc::clone(&committed),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    handle.submit_external(transaction_event(7)).await.unwrap();
    let sync = lanes.sync.recv().await.unwrap();
    // Local progress can consume the lane's reserved completion cohort.
    handle
        .submit_local_shared(Arc::new(transaction_event(7)))
        .await
        .unwrap();
    let pending_before = handle.status().await.unwrap().pending_actions;
    let canonical_bytes = vec![0x7a; 1024 * 1024];
    let payload_pointer = canonical_bytes.as_ptr() as usize;
    let completion = ActionCompletion::Sync {
        ticket: sync.context.ticket,
        source: DataSource::PublicLedger,
        objects: vec![consensus_api::AvailableObject {
            object_ref: types::ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([5; 32]),
            },
            canonical_bytes,
        }]
        .into(),
    };
    let retry = tokio::spawn({
        let handle = handle.clone();
        let completion = completion.clone();
        async move { handle.complete_with_backpressure(completion).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while attempts.lock().unwrap().len() < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SYNC reaches the engine and is denied by the full SEND lane repeatedly");
    assert_eq!(committed.load(Ordering::SeqCst), 0);
    assert_eq!(
        handle.status().await.unwrap().pending_actions,
        pending_before
    );
    assert!(
        handle
            .sync_actions()
            .borrow()
            .contains(&sync.context.ticket)
    );
    drop(lanes.send.recv().await.unwrap());
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), retry)
            .await
            .expect("completion progresses after one SEND slot is freed")
            .expect("retry task joins"),
        Ok(CompletionDisposition::Applied)
    );
    assert_eq!(committed.load(Ordering::SeqCst), 1);
    {
        let attempts = attempts.lock().unwrap();
        assert!(attempts.len() >= 4);
        assert!(
            attempts
                .iter()
                .all(|(pointer, _)| *pointer == payload_pointer)
        );
        assert!(
            attempts[..attempts.len() - 1]
                .iter()
                .all(|(_, admitted)| !admitted)
        );
        assert!(attempts.last().unwrap().1);
    }
    assert_eq!(
        handle.complete(completion).await,
        Ok(CompletionDisposition::Retired)
    );
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_demand_and_completion_bypass_full_external_mailbox_in_fifo_order() {
    let calls = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, release_receiver) = std_mpsc::sync_channel(1);
    let mut config = host_config(RunMode::Default, false);
    config.engine_mailbox_capacity = 3;
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let running = spawn_host(
        config,
        Box::new(PriorityEngine {
            calls: Arc::clone(&calls),
            events: Arc::clone(&events),
            second_call_entered: Arc::clone(&entered),
            release_second_call: release_receiver,
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn priority host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("initial action turn");
    let send = lanes.send.recv().await.expect("initial send");

    let blocked_external = tokio::spawn({
        let handle = handle.clone();
        async move { handle.submit_external(transaction_event(7)).await }
    });
    entered.notified().await;

    let mut external_backlog = Vec::new();
    for _ in 0..3 {
        external_backlog.push(tokio::spawn({
            let handle = handle.clone();
            async move { handle.submit_external(transaction_event(7)).await }
        }));
    }
    tokio::time::timeout(std::time::Duration::from_millis(250), async {
        while handle.external_capacity() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("external mailbox fills while engine is busy");
    assert!(matches!(
        handle.submit_external(transaction_event(7)).await,
        Err(HostError::MailboxFull)
    ));

    let completion = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .complete(ActionCompletion::SendPeer {
                    ticket: send.context.ticket,
                    outcome: TransportOutcome::new(2).expect("transport outcome"),
                })
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_millis(250), async {
        while handle.priority_capacity() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("completion enters priority mailbox");
    let demand = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .submit_local_shared(Arc::new(transaction_event(7)))
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_millis(250), async {
        while handle.priority_capacity() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("local demand queues despite full external mailbox");
    let shutdown = tokio::spawn({
        let handle = handle.clone();
        async move { handle.shutdown().await }
    });
    tokio::time::timeout(std::time::Duration::from_millis(250), async {
        while handle.priority_capacity() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown queues behind the accepted completion");

    release.send(()).expect("release engine turn");
    assert_eq!(
        blocked_external.await.expect("blocked external join"),
        Ok(EventDisposition::Applied)
    );
    assert_eq!(
        completion.await.expect("completion join"),
        Ok(CompletionDisposition::Applied)
    );
    assert_eq!(
        demand.await.expect("local demand join"),
        Ok(EventDisposition::Applied)
    );
    assert_eq!(shutdown.await.expect("shutdown join"), Ok(()));
    for external in external_backlog {
        assert_eq!(
            external.await.expect("external backlog join"),
            Err(HostError::MailboxClosed)
        );
    }
    task.await.expect("host task join").expect("host task");

    let recorded = events.lock().expect("event recorder");
    assert_eq!(recorded.len(), 4);
    assert!(matches!(
        recorded[3],
        EngineEventBody::TransactionAvailable { .. }
    ));
    assert!(matches!(
        recorded[2],
        EngineEventBody::TransportFeedback { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_priority_load_yields_to_queued_external_within_bound() {
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, release_receiver) = std_mpsc::sync_channel(2);
    let mailbox_capacity = crate::MAX_CONSECUTIVE_PRIORITY_COMMANDS + 4;
    let mut config = host_config(RunMode::Default, false);
    config.engine_mailbox_capacity = mailbox_capacity;
    let running = spawn_host(
        config,
        Box::new(FairMailboxEngine {
            calls: Arc::clone(&calls),
            call_entered: Arc::clone(&entered),
            release_calls: release_receiver,
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn fair mailbox host");
    let crate::RunningHost {
        handle,
        lanes: _lanes,
        task,
    } = running;

    let blocking_external = tokio::spawn({
        let handle = handle.clone();
        async move { handle.submit_external(transaction_event(7)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
        .await
        .expect("first external enters engine");

    let mut statuses = Vec::with_capacity(mailbox_capacity);
    for _ in 0..mailbox_capacity {
        statuses.push(tokio::spawn({
            let handle = handle.clone();
            async move { handle.status().await }
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while handle.priority_capacity() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("continuous priority backlog fills mailbox");

    let fair_external = tokio::spawn({
        let handle = handle.clone();
        async move { handle.submit_external(transaction_event(7)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while handle.external_capacity() == mailbox_capacity {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("external command queues behind priority backlog");

    release.send(()).expect("release first external turn");
    assert_eq!(
        blocking_external.await.expect("first external join"),
        Ok(EventDisposition::Applied)
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
        .await
        .expect("queued external enters within priority streak bound");

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        handle.priority_capacity(),
        crate::MAX_CONSECUTIVE_PRIORITY_COMMANDS,
        "external must run while later priority commands remain queued"
    );

    release.send(()).expect("release fair external turn");
    assert_eq!(
        fair_external.await.expect("fair external join"),
        Ok(EventDisposition::Applied)
    );
    for status in statuses {
        status
            .await
            .expect("status task join")
            .expect("priority status");
    }
    handle.shutdown().await.expect("shutdown fair mailbox host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn durable_journal_apply_does_not_block_the_tokio_worker_and_precedes_publish() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let running = spawn_host(
        host_config(RunMode::Default, true),
        Box::<StatefulSendEngine>::default(),
        Arc::new(BlockingDurableJournal {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }),
    )
    .expect("spawn durable host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    let submission = tokio::spawn({
        let handle = handle.clone();
        async move { handle.submit_external(transaction_event(7)).await }
    });
    entered.notified().await;
    assert!(matches!(
        lanes.send.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    let (scheduled, observed) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = scheduled.send(());
    });
    tokio::time::timeout(std::time::Duration::from_millis(250), observed)
        .await
        .expect("Tokio task must run while durable journal is blocked")
        .expect("scheduler probe sender");

    release.notify_one();
    assert_eq!(
        submission.await.expect("submission join"),
        Ok(EventDisposition::Applied)
    );
    assert!(lanes.send.recv().await.is_some());
    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn empty_stable_delta_skips_durable_journal_dispatch() {
    let applies = Arc::new(AtomicUsize::new(0));
    let running = spawn_host(
        host_config(RunMode::Default, true),
        Box::<EmptyStatefulSendEngine>::default(),
        Arc::new(CountingDurableJournal {
            applies: Arc::clone(&applies),
            fail: false,
        }),
    )
    .expect("spawn durable host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    assert_eq!(
        handle
            .submit_external(transaction_event(7))
            .await
            .expect("submit transaction"),
        EventDisposition::Applied
    );
    assert!(lanes.send.recv().await.is_some());
    assert_eq!(applies.load(Ordering::SeqCst), 0);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn journal_failure_stops_host_without_publishing_dependent_actions() {
    let running = spawn_host(
        host_config(RunMode::Default, true),
        Box::<StatefulSendEngine>::default(),
        Arc::new(CountingDurableJournal {
            applies: Arc::new(AtomicUsize::new(0)),
            fail: true,
        }),
    )
    .unwrap();
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;
    assert!(handle.submit_external(transaction_event(7)).await.is_err());
    assert!(matches!(task.await.unwrap(), Err(HostError::Journal(_))));
    assert!(lanes.send.recv().await.is_none());
    assert!(lanes.timer.recv().await.is_none());
    assert!(lanes.local_work.recv().await.is_none());
    assert!(lanes.sync.recv().await.is_none());
    assert!(lanes.delivery.recv().await.is_none());
}

#[tokio::test]
async fn completion_progresses_with_a_full_spool_cohort_and_ingress_lane_cohort() {
    let mut config = host_config(RunMode::Default, false);
    config.lanes.send = 4;
    config.ingress_action_reserve.send = 2;
    let running = spawn_host(
        config,
        Box::new(ChainedLaneBurstEngine { calls: 0 }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn bounded host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("publish task for the runtime spool");
    let spooled = lanes.send.recv().await.expect("drain task into spool");
    let (spool_sender, mut spool_receiver) = tokio::sync::mpsc::channel(1);
    spool_sender
        .send(spooled)
        .await
        .expect("fill runtime spool");

    handle
        .submit_external(transaction_event(7))
        .await
        .expect("fill ingress portion of source lane");
    let worker_task = spool_receiver
        .recv()
        .await
        .expect("worker takes spooled task");
    assert_eq!(
        handle
            .complete(ActionCompletion::SendPeer {
                ticket: worker_task.context.ticket,
                outcome: TransportOutcome::new(2).expect("transport outcome"),
            })
            .await
            .expect("completion uses the lane progress headroom"),
        CompletionDisposition::Applied
    );
    for _ in 0..4 {
        drop(lanes.send.recv().await.expect("published source-lane task"));
    }
    drop(spool_sender);

    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn over_capacity_candidate_rolls_back_without_stopping_later_input_or_completion() {
    struct StatefulBurstEngine {
        applied: u64,
    }

    impl ConsensusEngine for StatefulBurstEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let send_count = match event.body {
                EngineEventBody::TransactionAvailable { tx_id } => usize::from(tx_id.0[0]),
                EngineEventBody::TransportFeedback { .. } => 2,
                _ => 0,
            };
            let applied = self.applied + 1;
            let send = all_action_intents().into_iter().next().unwrap();
            let transition = EngineTransition {
                stable_delta: StableDelta {
                    operations: vec![StableKvOp::Put {
                        key: b"applied".to_vec(),
                        value: applied.to_le_bytes().to_vec(),
                    }],
                },
                content_attachments: Vec::new(),
                action_intents: vec![send; send_count],
            };
            if !admit(&transition, &self.active_work_authorizations()) {
                return Ok(None);
            }
            self.applied = applied;
            Ok(Some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }

        fn status(&self) -> consensus_api::EngineStatus {
            consensus_api::EngineStatus {
                current_view: Some(self.applied),
                recovery_complete: true,
            }
        }
    }

    let journal = Arc::new(MemoryProtocolStateJournal::new());
    let mut config = host_config(RunMode::Debug, true);
    config.lanes.send = 4;
    config.ingress_action_reserve.send = 1;
    let running = spawn_host(
        config,
        Box::new(StatefulBurstEngine { applied: 0 }),
        journal.clone(),
    )
    .expect("spawn burst host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;

    for local in [false, true] {
        let result = tokio::time::timeout(std::time::Duration::from_millis(250), async {
            if local {
                handle
                    .submit_local_shared(Arc::new(transaction_event(7)))
                    .await
            } else {
                handle.submit_external(transaction_event(7)).await
            }
        })
        .await
        .expect("over-capacity candidate returns immediately");
        assert_eq!(
            result,
            Err(HostError::Backpressured {
                lane: "send",
                required: 8,
                available: if local { 4 } else { 3 },
            })
        );
        let status = handle.status().await.expect("host remains live");
        assert_eq!(status.pending_actions, 0);
        assert_eq!(status.engine.current_view, Some(0));
        assert_eq!(
            journal.load().unwrap(),
            [] as [consensus_api::StableStateEntry; 0]
        );
        assert!(matches!(
            lanes.send.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    let mut small = transaction_event(7);
    small.body = EngineEventBody::TransactionAvailable {
        tx_id: TxId([1; 32]),
    };
    handle
        .submit_external(small)
        .await
        .expect("smaller input progresses after rejection");
    let send = lanes.send.recv().await.unwrap();
    assert_eq!(
        send.context.turn_sequence, 1,
        "rejection allocated no turn identity"
    );
    assert_eq!(journal.load().unwrap()[0].value, 1_u64.to_le_bytes());
    handle
        .complete(ActionCompletion::SendPeer {
            ticket: send.context.ticket,
            outcome: TransportOutcome::new(2).unwrap(),
        })
        .await
        .expect("completion larger than the reserve fits actual capacity");
    let status = handle.status().await.unwrap();
    assert_eq!(status.pending_actions, 2);
    assert_eq!(status.engine.current_view, Some(2));
    assert_eq!(journal.load().unwrap()[0].value, 2_u64.to_le_bytes());
    for _ in 0..2 {
        assert_eq!(lanes.send.recv().await.unwrap().context.turn_sequence, 2);
    }
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn closed_lane_fails_before_journal_or_other_lane_publication() {
    let applies = Arc::new(AtomicUsize::new(0));
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::new(BurstEngine { send_count: 1 }),
        Arc::new(CountingDisabledJournal {
            applies: Arc::clone(&applies),
        }),
    )
    .expect("spawn burst host");
    let crate::RunningHost {
        handle,
        lanes,
        task,
    } = running;
    let crate::ActionLanes {
        send,
        local_work,
        sync,
        timer,
        delivery,
    } = lanes;
    drop(send);
    let _open_lanes = (local_work, sync, timer, delivery);

    assert!(matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            handle.submit_external(transaction_event(7)),
        )
        .await
        .expect("closed lane must fail fast"),
        Err(HostError::LaneClosed("send"))
    ));
    assert_eq!(applies.load(Ordering::SeqCst), 0);
    assert!(matches!(
        task.await.expect("host task join"),
        Err(HostError::LaneClosed("send"))
    ));
}

#[tokio::test]
async fn rejects_mismatched_completion_and_drops_stale_generation() {
    let running = spawn_host(
        host_config(RunMode::Default, false),
        Box::<RecordingEngine>::default(),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn host");
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = running;
    handle
        .submit_external(transaction_event(7))
        .await
        .expect("submit transaction");
    let proposal = lanes.local_work.recv().await.expect("proposal task");

    let mismatch = handle
        .complete(ActionCompletion::TimerFired {
            ticket: proposal.context.ticket,
        })
        .await;
    assert!(matches!(mismatch, Err(HostError::CompletionMismatch(_))));
    assert_eq!(handle.status().await.expect("status").pending_actions, 5);

    let mut stale_ticket = proposal.context.ticket;
    stale_ticket.lifecycle_generation = 6;
    assert_eq!(
        handle
            .complete(ActionCompletion::Proposal {
                ticket: stale_ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .expect("stale completion"),
        CompletionDisposition::StaleGeneration
    );
    let send = lanes.send.recv().await.expect("send task");
    let _sync = lanes.sync.recv().await.expect("sync task");
    let _timer = lanes.timer.recv().await.expect("timer task");
    let _delivery = lanes.delivery.recv().await.expect("delivery task");
    let mut remote_core: ProtocolMessageCore = borsh::from_slice(&send.message_core_borsh).unwrap();
    remote_core.sender = NodeId(2);
    assert!(matches!(
        handle
            .submit_local_shared(Arc::new(EngineEvent {
                lifecycle_generation: 7,
                body: EngineEventBody::PeerMessage {
                    sender: NodeId(2),
                    message_id: crypto::message_id(&remote_core).unwrap(),
                    core: remote_core,
                    payload_borsh: Arc::clone(&send.payload_borsh),
                    verified_auth_tag: vec![0; 64],
                },
            }))
            .await,
        Err(HostError::InvalidExternalEvent(_))
    ));
    assert_eq!(
        handle
            .complete(ActionCompletion::Proposal {
                ticket: proposal.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .expect("valid completion"),
        CompletionDisposition::Applied
    );
    assert_eq!(
        handle
            .complete(ActionCompletion::Proposal {
                ticket: proposal.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .expect("duplicate completion"),
        CompletionDisposition::Retired
    );

    // Exercise a second typed mismatch to keep the snapshot variant covered.
    assert!(matches!(
        handle
            .complete(ActionCompletion::SnapshotInstall {
                ticket: send.context.ticket,
                completion: SnapshotInstallCompletion::Invalid,
            })
            .await,
        Err(HostError::CompletionMismatch(_))
    ));
    handle.shutdown().await.expect("shutdown host");
    task.await.expect("host task join").expect("host task");
}

#[tokio::test]
async fn live_timer_cancellation_retires_only_its_exact_completion() {
    struct TimerCommandEngine(Arc<Mutex<TimerOperation>>);

    impl ConsensusEngine for TimerCommandEngine {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let mut transition = EngineTransition::empty();
            if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
                transition.action_intents.push(EngineActionIntent::Direct {
                    declared_object_refs: Vec::new(),
                    body: CanonicalActionBody::Timer {
                        timer: self.0.lock().expect("timer command").clone(),
                    },
                });
            }
            Ok(admit(&transition, &self.active_work_authorizations()).then_some(transition))
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
    }

    let schedule = |deadline_value_ms| TimerOperation::Schedule {
        timer_kind: 9,
        timer_scope_borsh: vec![4, 1],
        deadline_kind: types::DeadlineKind::Relative,
        deadline_value_ms,
    };
    let operation = Arc::new(Mutex::new(schedule(60_000)));
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        host_config(RunMode::Default, false),
        Box::new(TimerCommandEngine(Arc::clone(&operation))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn timer host");
    let (timer_sender, timer_receiver) = tokio::sync::mpsc::channel(2);
    let timer_worker = tokio::spawn(crate::run_timer_lane(
        timer_receiver,
        handle.clone(),
        2,
        |kind, delay| {
            assert_eq!(kind, types::DeadlineKind::Relative);
            Ok(tokio::time::Instant::now() + std::time::Duration::from_millis(delay))
        },
    ));

    handle.submit_external(transaction_event(7)).await.unwrap();
    let scheduled = lanes.timer.recv().await.expect("live timer schedule");
    let retired_ticket = scheduled.context.ticket;
    timer_sender.send(scheduled).await.unwrap();

    *operation.lock().unwrap() = TimerOperation::Cancel {
        timer_kind: 9,
        timer_scope_borsh: vec![4, 1],
        expected_active_action_id: retired_ticket.action_id,
    };
    handle.submit_external(transaction_event(7)).await.unwrap();
    let cancelled = lanes.timer.recv().await.expect("live timer cancellation");
    assert!(cancelled.timer_token.is_none());
    timer_sender.send(cancelled).await.unwrap();
    assert_eq!(handle.status().await.unwrap().pending_actions, 0);
    assert_eq!(
        handle
            .complete(ActionCompletion::TimerFired {
                ticket: retired_ticket,
            })
            .await,
        Ok(CompletionDisposition::Retired)
    );

    *operation.lock().unwrap() = schedule(1);
    handle.submit_external(transaction_event(7)).await.unwrap();
    let scheduled = lanes
        .timer
        .recv()
        .await
        .expect("new timer in the same scope");
    assert_ne!(scheduled.context.ticket, retired_ticket);
    timer_sender.send(scheduled).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while handle.status().await.unwrap().pending_actions != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("new timer must fire through the real timer worker");

    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    drop(timer_sender);
    timer_worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn journal_modes_and_memory_delta_are_explicit() {
    let journal = MemoryProtocolStateJournal::new();
    assert_eq!(journal.persistence(), JournalPersistence::Volatile);
    assert!(host_config(RunMode::Debug, true).validate(&journal).is_ok());
    assert!(
        host_config(RunMode::Performance, true)
            .validate(&journal)
            .is_ok()
    );
    assert!(
        host_config(RunMode::Default, true)
            .validate(&journal)
            .is_err()
    );

    journal
        .apply(
            7,
            &StableDelta {
                operations: vec![StableKvOp::Put {
                    key: b"state".to_vec(),
                    value: vec![1, 2, 3],
                }],
            },
        )
        .await
        .expect("apply memory delta");
    assert_eq!(
        journal.load().expect("load memory state")[0].value,
        [1, 2, 3]
    );
    assert!(
        journal
            .apply(
                6,
                &StableDelta {
                    operations: vec![StableKvOp::Put {
                        key: b"state".to_vec(),
                        value: vec![9],
                    }],
                },
            )
            .await
            .is_err()
    );
    assert_eq!(
        journal.load().expect("load unchanged memory state")[0].value,
        [1, 2, 3]
    );

    let mut zero_generation = host_config(RunMode::Debug, true);
    zero_generation.lifecycle_generation = 0;
    assert!(zero_generation.validate(&journal).is_err());

    let disabled = DisabledProtocolStateJournal;
    let mut burst_exceeds_capacity = host_config(RunMode::Default, false);
    burst_exceeds_capacity.ingress_action_reserve.send = burst_exceeds_capacity.lanes.send + 1;
    assert!(burst_exceeds_capacity.validate(&disabled).is_err());

    let mut insufficient_lane_progress = host_config(RunMode::Default, false);
    insufficient_lane_progress.lanes.send =
        insufficient_lane_progress.ingress_action_reserve.send * 2 - 1;
    assert!(insufficient_lane_progress.validate(&disabled).is_err());

    let mut zero_burst = host_config(RunMode::Default, false);
    zero_burst.ingress_action_reserve.delivery = 0;
    assert!(zero_burst.validate(&disabled).is_err());

    let mut insufficient_pending = host_config(RunMode::Default, false);
    insufficient_pending.max_pending_actions = 19;
    assert!(insufficient_pending.validate(&disabled).is_err());

    let mut zero_attachment_budget = host_config(RunMode::Default, false);
    zero_attachment_budget.max_inflight_attachment_bytes = 0;
    assert!(zero_attachment_budget.validate(&disabled).is_err());

    let mut attachment_turn_exceeds_budget = host_config(RunMode::Default, false);
    attachment_turn_exceeds_budget.ingress_attachment_byte_reserve =
        attachment_turn_exceeds_budget.max_inflight_attachment_bytes + 1;
    assert!(attachment_turn_exceeds_budget.validate(&disabled).is_err());

    let mut insufficient_attachment_progress = host_config(RunMode::Default, false);
    insufficient_attachment_progress.max_inflight_attachment_bytes =
        insufficient_attachment_progress.ingress_attachment_byte_reserve * 2 - 1;
    assert!(
        insufficient_attachment_progress
            .validate(&disabled)
            .is_err()
    );

    let durable_stateless = DeclaredJournal {
        persistence: JournalPersistence::Durable,
    };
    assert!(
        host_config(RunMode::Default, false)
            .validate(&durable_stateless)
            .is_err()
    );
    let volatile_stateless = DeclaredJournal {
        persistence: JournalPersistence::Volatile,
    };
    assert!(
        host_config(RunMode::Debug, false)
            .validate(&volatile_stateless)
            .is_err()
    );
}

#[test]
fn transport_outcome_is_bounded_by_the_consensus_abi() {
    assert!(TransportOutcome::new(1).is_ok());
    assert!(TransportOutcome::new(4).is_ok());
    assert_eq!(TransportOutcome::new(0), Err(0));
    assert_eq!(TransportOutcome::new(5), Err(5));
}
