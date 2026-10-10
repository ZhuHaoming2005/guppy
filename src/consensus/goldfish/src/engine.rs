use crate::{
    Block, Codec, Effect, Event, Payload, Phase, Protocol, VerifierBundle, WirePayload,
    codec::{decode, encode},
};
use consensus_api::{
    CandidateMap, CandidateSet, CandidateVec, ConsensusEngine, EngineActionIntent, EngineBootstrap,
    EngineError, EngineEvent, EngineEventBody, EngineEventTiming, EngineRuntimeContext,
    EngineStatus, EngineTransition, FactoryError, ProtocolCodec, ProtocolFactory,
    ProtocolVerifierBundle, WorkAuthorization, regular_block_ref,
};
use std::{collections::BTreeSet, sync::Arc};
use types::{
    ActionObjectKind, AuthKind, BlockHeader, BlockId, BlockValue, CanonicalActionBody,
    ConsensusPosition, ConsensusPositionKind, DeadlineKind, DecisionEvidence, DecisionValue,
    DeliveryBatchCore, DeliveryCore, DeliveryIntent, FinalizedExecutionAnchor, FullBlock, Hash32,
    LocalWorkBody, NodeId, ProtocolMessageCore, SyncObjectSelector, TimerOperation, Validate,
    VerifiedDecisionCore, WorkClass, WorkSubject,
};

#[allow(clippy::needless_pass_by_value)]
fn input(error: impl ToString) -> EngineError {
    EngineError::InvalidInput(error.to_string())
}
#[allow(clippy::needless_pass_by_value)]
fn config(error: impl ToString) -> FactoryError {
    FactoryError::InvalidConfig(error.to_string())
}

// Activity window, not a limit on retained protocol dependencies.
const MAX_ACTIVE_VALIDATIONS: usize = 8;

mod console;
mod proposal_parts;
mod proposal_references;
use console::{ConsoleEvent, ProtocolStatus};
use proposal_parts::{Outbound, PooledPiece, ProposalAssembly};
use proposal_references::{CachedVote, PendingProposal};

#[derive(Clone, Debug)]
pub struct Factory {
    local: NodeId,
    bundle: Arc<VerifierBundle>,
    key: Option<crypto::ThresholdSecretShare>,
}
impl Factory {
    /// # Errors
    /// Rejects invalid genesis or a non-voting local identity.
    pub fn new(local: NodeId, context: types::GenesisContext) -> Result<Self, FactoryError> {
        consensus_api::validate_local_voting_member(&context, local)?;
        Ok(Self {
            local,
            bundle: Arc::new(VerifierBundle::new(context)?),
            key: None,
        })
    }
}
impl ProtocolFactory for Factory {
    fn local_node_id(&self) -> NodeId {
        self.local
    }
    fn verifier_bundle(&self) -> Arc<dyn ProtocolVerifierBundle> {
        self.bundle.clone()
    }
    fn preserves_engine_on_sleep(&self) -> bool {
        true
    }
    fn uses_control_send_position(&self) -> bool {
        false
    }
    fn host_action_burst_hint(&self) -> Option<usize> {
        self.bundle.codec.domain().members.len().checked_mul(8)
    }
    fn bind_threshold_share(
        &mut self,
        key: crypto::ThresholdSecretShare,
    ) -> Result<(), FactoryError> {
        self.bundle
            .codec
            .authentication
            .check_secret(self.local, &key)
            .map_err(config)?;
        self.key = Some(key);
        Ok(())
    }
    fn validate_local_identity(&self) -> Result<(), FactoryError> {
        self.key
            .as_ref()
            .ok_or_else(|| config("Goldfish requires its BLS identity share"))?;
        Ok(())
    }
    fn create(
        &self,
        runtime: EngineRuntimeContext,
        bootstrap: EngineBootstrap,
    ) -> Result<Box<dyn ConsensusEngine>, FactoryError> {
        self.validate_local_identity()?;
        runtime.validate().map_err(config)?;
        bootstrap.validate().map_err(config)?;
        let codec = self.bundle.codec.clone();
        if bootstrap.genesis_context.as_ref() != Some(codec.context.as_ref())
            || !bootstrap.protocol_state_entries.is_empty()
            || bootstrap.finalized_delivery_cursor.is_some()
        {
            return Err(FactoryError::InvalidBootstrap(
                "Goldfish bootstrap must supply genesis and no private restart projection".into(),
            ));
        }
        let anchor = bootstrap.finalized_execution_anchor.ok_or_else(|| {
            FactoryError::InvalidBootstrap("Goldfish genesis anchor is absent".into())
        })?;
        if anchor.genesis_hash != codec.genesis_hash
            || anchor.block_id != codec.genesis_block
            || anchor.height != 0
            || anchor.state_root != codec.context.genesis.initial_state_root
        {
            return Err(FactoryError::InvalidBootstrap("Goldfish process restart from a non-genesis ledger needs a retained message history; sleep must suspend the live engine".into()));
        }
        let key = self.key.clone().expect("validated identity");
        let protocol = Protocol::new(
            codec.params.clone(),
            codec.authentication.clone(),
            key,
            self.local,
            codec.fault_bound_f(),
            Hash32(codec.genesis_block.0),
            BlockValue {
                block_id: codec.genesis_block,
                parent_block_id: codec.genesis_block,
                height: 0,
            },
        )
        .map_err(config)?;
        let mut engine = Engine {
            codec,
            protocol,
            local: self.local,
            generation: bootstrap.lifecycle_generation,
            runtime,
            next: None,
            scheduled: None,
            build: None,
            waiting_build: None,
            validations: CandidateMap::new(),
            queued_validations: CandidateVec::new(),
            deferred_validations: CandidateMap::new(),
            prefer_validation_retry: false,
            fetches: CandidateMap::new(),
            fetch_deadlines: CandidateSet::new(),
            headers: CandidateMap::new(),
            finalized: anchor,
            delivery: None,
            deliveries: CandidateVec::new(),
            serial: 0,
            outbox: CandidateVec::new(),
            vote_outbox: CandidateVec::new(),
            sends: CandidateMap::new(),
            send_retries: CandidateMap::new(),
            vote_send_retries: CandidateMap::new(),
            prefer_send_retry: false,
            continuation_timer: None,
            proposal_assemblies: CandidateMap::new(),
            proposal_pieces: CandidateMap::new(),
            referenced_proposals: CandidateMap::new(),
            reference_votes: CandidateMap::new(),
            fetch_timer: None,
            now: 0,
            console_dedup: consensus_api::ConsoleDedup::default(),
            console_events: Vec::new(),
            confirmation_observer: None,
        };
        engine.rebind_runtime(runtime).map_err(config)?;
        Ok(Box::new(engine))
    }
}

#[derive(Clone, Debug)]
struct Fetch {
    selector: SyncObjectSelector,
    authorization: WorkAuthorization,
    peer: usize,
    retry_at: u64,
}

#[derive(Clone, Debug)]
struct PendingSend {
    intent: EngineActionIntent,
    failures: u32,
    priority: bool,
}

/// Goldfish host adapter. Protocol sleep preserves the live object; process crash
/// recovery is intentionally absent from the paper and from this factory.
#[derive(Clone, Debug)]
pub struct Engine {
    codec: Arc<Codec>,
    protocol: Protocol,
    local: NodeId,
    generation: u64,
    runtime: EngineRuntimeContext,
    /// (logical deadline, slot, phase)
    next: Option<(u64, u64, Phase)>,
    // Phase coordinates only advance. Retain the last published timer across
    // sleep; neither wake nor a late completion may schedule that phase again.
    scheduled: Option<(u64, u64, Phase)>,
    build: Option<(u64, Hash32, BlockValue)>,
    waiting_build: Option<(u64, Hash32, BlockValue)>,
    validations: CandidateMap<Hash32, (Block, WorkAuthorization)>,
    queued_validations: CandidateVec<(Hash32, Block)>,
    deferred_validations: CandidateMap<(u64, Hash32), Block>,
    prefer_validation_retry: bool,
    fetches: CandidateMap<Hash32, Fetch>,
    fetch_deadlines: CandidateSet<(u64, Hash32)>,
    headers: CandidateMap<BlockId, BlockHeader>,
    finalized: FinalizedExecutionAnchor,
    delivery: Option<DeliveryIntent>,
    deliveries: CandidateVec<Block>,
    serial: u64,
    outbox: CandidateVec<Outbound>,
    vote_outbox: CandidateVec<Outbound>,
    sends: CandidateMap<(NodeId, types::MessageId), PendingSend>,
    send_retries: CandidateMap<(u64, NodeId, types::MessageId), PendingSend>,
    vote_send_retries: CandidateMap<(u64, NodeId, types::MessageId), PendingSend>,
    prefer_send_retry: bool,
    continuation_timer: Option<(u64, u64)>,
    proposal_assemblies: CandidateMap<(NodeId, Hash32), ProposalAssembly>,
    proposal_pieces: CandidateMap<Hash32, PooledPiece>,
    referenced_proposals: CandidateMap<(NodeId, Hash32), PendingProposal>,
    reference_votes: CandidateMap<Hash32, CachedVote>,
    fetch_timer: Option<u64>,
    now: u64,
    console_dedup: consensus_api::ConsoleDedup,
    // Candidate-local observations are emitted only after successful admission.
    console_events: Vec<ConsoleEvent>,
    confirmation_observer: Option<Arc<dyn consensus_api::LocalConfirmationObserver>>,
}

impl Engine {
    fn apply_protocol(&mut self, now: u64, event: Event) -> Result<(), EngineError> {
        if matches!(&event, Event::Sleep) {
            for key in self
                .referenced_proposals
                .keys()
                .copied()
                .collect::<Vec<_>>()
            {
                self.referenced_proposals
                    .get_mut(&key)
                    .expect("retained reference")
                    .retained_sleep = true;
            }
            for key in self.proposal_assemblies.keys().copied().collect::<Vec<_>>() {
                self.proposal_assemblies
                    .get_mut(&key)
                    .expect("retained assembly")
                    .retained_sleep = true;
            }
        }
        let before = ProtocolStatus::of(&self.protocol);
        let before_slot = self.protocol.slot();
        let rejected = self.protocol.rejected_block_count();
        let released_fragment = matches!(&event, Event::ReleaseFragment { .. });
        let received = match &event {
            Event::Receive {
                payload: payload @ Payload::Propose(_),
                ..
            } => Some(Protocol::message_id(payload)?),
            Event::ReceiveRetainedProposal { proposal, .. } => {
                Some(Protocol::message_id(&Payload::Propose(proposal.clone()))?)
            }
            _ => None,
        };
        let queued = self.protocol.queued_messages().clone();
        let effects = self.protocol.apply_candidate(now, event)?;
        // Only reception and queue removals can release a completed proposal.
        // Persistent-map changes skip unchanged history; sources are committee-bounded.
        let completed = received
            .into_iter()
            .chain(
                self.protocol
                    .queued_messages()
                    .changes(&queued)
                    .filter_map(|(id, message)| message.is_none().then_some(*id)),
            )
            .collect::<BTreeSet<_>>();
        let codec = Arc::clone(&self.codec);
        for id in completed {
            if !self.protocol.has_queued_message(id) {
                for sender in &codec.domain().members {
                    self.remove_proposal_assembly((*sender, id))?;
                }
            }
        }
        self.record_protocol_step(before, &effects);
        for effect in effects {
            match effect {
                Effect::Broadcast(payload) => {
                    self.remember_payload_votes(&payload, now)?;
                    let queue = if matches!(&payload, Payload::Vote(_)) {
                        &mut self.vote_outbox
                    } else {
                        &mut self.outbox
                    };
                    queue.push(Outbound::Broadcast(Arc::new(payload)));
                }
                Effect::Build {
                    slot,
                    parent,
                    parent_value,
                } => self.waiting_build = Some((slot, parent, parent_value)),
                Effect::ValidateBlock { id, block } => {
                    if self.protocol.validation_pending(id) {
                        self.queued_validations.push((id, block));
                    }
                }
                Effect::Finalize { block, .. } => self.deliveries.push_back(block),
            }
        }
        if released_fragment
            || self.protocol.rejected_block_count() != rejected
            || self.protocol.slot() != before_slot
            || self.protocol.pending_deadline().is_none()
        {
            self.validations
                .retain(|id, _| self.protocol.validation_pending(*id));
            self.queued_validations
                .retain(|(id, _)| self.protocol.validation_pending(*id));
            self.deferred_validations
                .retain(|(_, id), _| self.protocol.validation_pending(*id));
        }
        Ok(())
    }
    fn schedule_after(&mut self, now: u64) -> Result<(), EngineError> {
        let params = &self.codec.params;
        let (slot, phase) = if now < params.schedule_origin_unix_ms {
            (1, Phase::Propose)
        } else {
            let elapsed = now - params.schedule_origin_unix_ms;
            let step = elapsed / params.delta_ms;
            let step = step
                .checked_add(1)
                .ok_or(EngineError::Arithmetic("Goldfish next phase"))?;
            let phase = match step % 4 {
                0 => Phase::Propose,
                1 => Phase::Vote,
                2 => Phase::FastConfirm,
                _ => Phase::Confirm,
            };
            (step / 4 + 1, phase)
        };
        self.next = Some((
            params
                .phase_time(slot, phase as u8)
                .ok_or(EngineError::Arithmetic("Goldfish schedule"))?,
            slot,
            phase,
        ));
        Ok(())
    }
    fn advance(&mut self, now: u64, ingress_closed: Option<u64>) -> Result<(), EngineError> {
        if let Some((cutoff, expires)) = self.protocol.pending_deadline() {
            if now > expires {
                if self.runtime.inspect_full_state {
                    tracing::debug!(target: "debug_diagnostics", event = "goldfish_deadline_missed",
                    reason = "pending_turn", now, cutoff, expires, ?ingress_closed,
                    ingress_pending = self.protocol.ingress_pending());
                }
                return self.defer_wake(now);
            }
            if self.protocol.ingress_pending()
                && ingress_closed.is_some_and(|closed| cutoff <= closed)
            {
                self.apply_protocol(now, Event::IngressDrained)?;
            }
            if self.protocol.pending_deadline().is_some() {
                return Ok(());
            }
        }
        if let Some((at, slot, phase)) = self.next {
            if now <= at {
                return Ok(());
            }
            let expires = at
                .checked_add(self.codec.params.delta_ms)
                .and_then(|n| n.checked_sub(1))
                .ok_or(EngineError::Arithmetic("Goldfish phase expiry"))?;
            if now > expires {
                if self.runtime.inspect_full_state {
                    tracing::debug!(target: "debug_diagnostics", event = "goldfish_deadline_missed",
                    reason = "timer", now, cutoff = at, expires, slot, ?phase, ?ingress_closed);
                }
                return self.defer_wake(now);
            }
            self.apply_protocol(
                now,
                Event::Phase {
                    slot,
                    phase,
                    ingress_complete: ingress_closed.is_some_and(|closed| at <= closed),
                },
            )?;
            self.schedule_after(at)?;
        }
        Ok(())
    }
    fn defer_wake(&mut self, now: u64) -> Result<(), EngineError> {
        self.apply_protocol(now, Event::Sleep)?;
        self.apply_protocol(now, Event::Wake)?;
        self.waiting_build = None;
        self.schedule_after(now)?;
        Ok(())
    }
    fn handle(
        &mut self,
        event: EngineEvent,
        timing: EngineEventTiming,
    ) -> Result<EngineTransition, EngineError> {
        if event.lifecycle_generation != self.generation {
            return Ok(EngineTransition::empty());
        }
        if timing.received_unix_ms > timing.observed_unix_ms {
            return Err(input("Goldfish event timing is inconsistent"));
        }
        let now = timing.observed_unix_ms;
        if now < self.now {
            return Err(input("Goldfish host event clock moved backwards"));
        }
        self.now = now;
        // SEND completions must release the worker without requiring more SEND
        // lane capacity. Pumping a large forwarded view here creates a cycle:
        // a full lane waits for this worker, while its completion needs that lane.
        if let EngineEventBody::TransportFeedback {
            recipient,
            message_id: Some(id),
            outcome,
            ..
        } = &event.body
        {
            let mut transition = EngineTransition::empty();
            if *outcome != 3 {
                self.sends.remove_discard(&(*recipient, *id));
            } else if let Some(mut send) = self.sends.remove(&(*recipient, *id)) {
                let delay = (1_u64 << send.failures.min(7)).min(100);
                send.failures = send.failures.saturating_add(1);
                let retry_at = now
                    .checked_add(delay)
                    .ok_or(EngineError::Arithmetic("Goldfish send retry time"))?;
                let retries = if send.priority {
                    &mut self.vote_send_retries
                } else {
                    &mut self.send_retries
                };
                retries.insert_discard((retry_at, *recipient, *id), send);
                self.schedule_continuation(retry_at, &mut transition)?;
            }
            return Ok(transition);
        }
        if let EngineEventBody::TimerFired {
            timer_kind: 2,
            timer_scope_borsh,
            ..
        } = &event.body
        {
            if self
                .continuation_timer
                .is_none_or(|(serial, _)| timer_scope_borsh.as_slice() != serial.to_le_bytes())
            {
                return Ok(EngineTransition::empty());
            }
            // Sleep retains the host timer. Only its admitted completion releases
            // ownership; a rejected candidate keeps the timer available for retry.
            self.continuation_timer = None;
        }
        // The current input is not processed yet, even if a synthetic caller
        // supplies a closed prefix covering it. Host timing also keeps other
        // queued/retrying ingress visible until their dispatch has finished.
        let ingress = matches!(event.body, EngineEventBody::PeerMessage { .. });
        let timed_input = ingress || matches!(event.body, EngineEventBody::DataAvailable { .. });
        let before_event_closed = if timed_input {
            timing
                .ingress_closed_through_unix_ms
                .zip(timing.received_unix_ms.checked_sub(1))
                .map(|(closed, before)| closed.min(before))
        } else {
            timing.ingress_closed_through_unix_ms
        };
        self.advance(now, before_event_closed)?;
        let mut transition = EngineTransition::empty();
        match event.body {
            EngineEventBody::Lifecycle {
                lifecycle_kind: 1 | 4,
                ..
            } => {
                self.apply_protocol(now, Event::Sleep)?;
                self.next = None;
                self.waiting_build = None;
            }
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2, ..
            } => {
                if !self.protocol.awake() && self.next.is_none() {
                    self.apply_protocol(now, Event::Wake)?;
                    // Wake precedes a coincident phase; do not replay earlier ones.
                    self.schedule_after(now.saturating_sub(1))?;
                }
            }
            EngineEventBody::Lifecycle { .. } => {
                return Err(input("Goldfish has no private-state recovery mode"));
            }
            EngineEventBody::PeerMessage {
                sender,
                message_id,
                core,
                payload_borsh,
                verified_auth_tag,
            } => {
                if sender != core.sender {
                    return Err(input("Goldfish peer envelope mismatch"));
                }
                let message = types::ProtocolMessage {
                    message_id,
                    core,
                    payload_borsh,
                    auth_tag: verified_auth_tag,
                };
                let (payload, proposal_id) = self
                    .codec
                    .authenticate_message(&message, None)
                    .map_err(input)?;
                self.record_console(ConsoleEvent::received(message_id, sender, &payload));
                if !proposal_id.is_some_and(|id| self.protocol.has_message(id)) {
                    self.receive_wire(sender, payload, timing.received_unix_ms, now)?;
                }
            }
            EngineEventBody::ProposalReady {
                block_value,
                block_ref,
                ..
            } => {
                if let Some((slot, parent, parent_value)) = self.build.take() {
                    if block_ref != regular_block_ref(block_value.block_id)
                        || block_value.parent_block_id != parent_value.block_id
                        || parent_value.height.checked_add(1) != Some(block_value.height)
                    {
                        return Err(input("Goldfish build completion changed its request"));
                    }
                    self.apply_protocol(
                        now,
                        Event::Built {
                            slot,
                            parent,
                            value: block_value,
                        },
                    )?;
                }
            }
            EngineEventBody::ProposalUnavailable { .. } => {
                self.build = None;
            }
            EngineEventBody::ValidationAvailability {
                class,
                subject,
                authorization_digest,
                available,
                ..
            } => {
                let id = self.validations.iter().find_map(|(id, (_, a))| {
                    (a.class == class
                        && a.subject == subject
                        && a.authorization_digest == authorization_digest)
                        .then_some(*id)
                });
                if let Some(block) = id {
                    self.apply_protocol(now, Event::ValidationAvailability { block, available })?;
                }
            }
            EngineEventBody::ValidationCompleted {
                class,
                subject,
                authorization_digest,
                outcome,
                block_value,
                ..
            } => {
                let id = self.validations.iter().find_map(|(id, (_, a))| {
                    (a.class == class
                        && a.subject == subject
                        && a.authorization_digest == authorization_digest)
                        .then_some(*id)
                });
                if let Some(id) = id {
                    let (block, _) = self.validations.remove(&id).expect("matched validation");
                    if outcome == 3 {
                        let retry_at = self
                            .codec
                            .params
                            .fetch_retry_at(now)
                            .ok_or(EngineError::Arithmetic("Goldfish validation retry"))?;
                        self.deferred_validations
                            .insert_discard((retry_at, id), block);
                        self.apply_protocol(
                            now,
                            Event::ValidationAvailability {
                                block: id,
                                available: false,
                            },
                        )?;
                    } else {
                        let valid = outcome == 1 && block_value.as_ref() == Some(&block.value);
                        self.apply_protocol(now, Event::Validated { block: id, valid })?;
                    }
                }
            }
            EngineEventBody::DataAvailable {
                selector,
                recovery_session_id,
                objects,
                ..
            } if recovery_session_id.is_none() => {
                self.data_available(now, timing.received_unix_ms, &selector, &objects)?;
            }
            EngineEventBody::LedgerFinalized {
                delivery_batch_id,
                anchor,
                ..
            } => {
                if let Some(delivery) = &self.delivery {
                    let expected = crypto::delivery_batch_id(&DeliveryBatchCore {
                        deliveries: delivery.logical_deliveries.clone(),
                    })
                    .map_err(input)?;
                    let header = &delivery.decision_evidence.logical_ancestry_headers[0];
                    if expected != delivery_batch_id
                        || anchor.genesis_hash != self.codec.genesis_hash
                        || crypto::block_id(header).map_err(input)? != anchor.block_id
                        || anchor.height != header.height
                        || anchor.state_root != header.state_root
                    {
                        return Err(EngineError::SafetyInvariant(
                            "Goldfish ledger completion changed the delivered block".into(),
                        ));
                    }
                    self.finalized = anchor;
                    self.delivery = None;
                    self.deliveries.remove(0);
                }
            }
            _ => {}
        }
        self.drive_proposal_parts(now)?;
        self.drive_proposal_references(now)?;
        self.advance(now, timing.ingress_closed_through_unix_ms)?;
        self.drain_outbox(now, !ingress, &mut transition)?;
        self.drive_validations(now, &mut transition)?;
        self.drive_build(now, &mut transition)?;
        self.drive_delivery(&mut transition)?;
        self.fetch_dependencies(&mut transition)?;
        self.retry_fetches(now, &mut transition)?;
        self.schedule(&mut transition)?;
        transition
            .content_attachments
            .sort_by_key(|a| (a.object_kind, a.object_id));
        transition
            .content_attachments
            .dedup_by_key(|a| (a.object_kind, a.object_id));
        Ok(transition)
    }

    fn authorization(&mut self, subject: WorkSubject) -> Result<WorkAuthorization, EngineError> {
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or(EngineError::Arithmetic("Goldfish work serial"))?;
        Ok(WorkAuthorization {
            class: WorkClass::Normal,
            authorization_digest: crypto::hash_borsh(
                "GOLDFISH_WORK",
                &(
                    self.codec.genesis_hash,
                    self.generation,
                    self.serial,
                    &subject,
                ),
            )
            .map_err(input)?,
            subject,
        })
    }
    fn drain_outbox(
        &mut self,
        now: u64,
        publish: bool,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        // Bound publication and retry inspection together. The deadline index
        // leaves future retries structurally shared with the retained engine.
        // Ingress must commit even with a full SEND lane so transport can ACK it.
        // Local work is queued separately; a continuation publishes pending sends.
        let mut published = 0;
        while publish && published < 8 {
            let regular_fresh_ready = self.outbox_deadline(now)?.is_some_and(|at| at <= now);
            let regular_ready = regular_fresh_ready
                || self
                    .send_retries
                    .keys()
                    .next()
                    .is_some_and(|(at, ..)| *at <= now);
            let vote_ready = !self.vote_outbox.is_empty()
                || self
                    .vote_send_retries
                    .keys()
                    .next()
                    .is_some_and(|(at, ..)| *at <= now);
            // Reserve two publications for ordinary evidence when both classes are backlogged.
            let priority = vote_ready && (published < 6 || !regular_ready);
            let (outbox, retries) = if priority {
                (&mut self.vote_outbox, &mut self.vote_send_retries)
            } else {
                (&mut self.outbox, &mut self.send_retries)
            };
            let fresh_ready = if priority {
                !outbox.is_empty()
            } else {
                regular_fresh_ready
            };
            let retry = retries.keys().next().copied().filter(|(at, ..)| *at <= now);
            if let Some(key @ (_, recipient, message_id)) = retry
                && (self.prefer_send_retry || !fresh_ready)
            {
                let send = retries.remove(&key).expect("due send retry");
                transition.action_intents.push(send.intent.clone());
                self.sends.insert_discard((recipient, message_id), send);
                self.prefer_send_retry = false;
                published += 1;
                continue;
            }
            if !fresh_ready {
                break;
            }
            self.prefer_send_retry = true;
            published += 1;
            let outbound = outbox.remove(0);
            let payload = match outbound {
                Outbound::Broadcast(payload) => Arc::unwrap_or_clone(payload),
                Outbound::Proposal {
                    proposal,
                    view_hash,
                    offset,
                } => {
                    self.broadcast_proposal_part(proposal, view_hash, offset, transition)?;
                    continue;
                }
            };
            match payload {
                Payload::Propose(proposal) => {
                    let wire = WirePayload::Propose(proposal.clone().into());
                    if borsh::object_length(&wire).map_err(input)?
                        <= self
                            .codec
                            .context
                            .genesis
                            .consensus_critical_limits
                            .max_protocol_payload_bytes as usize
                    {
                        self.broadcast(&wire, transition)?;
                        continue;
                    }
                    let view_hash = self
                        .codec
                        .authentication()
                        .shared_view_hash(&proposal.view)
                        .map_err(input)?;
                    self.broadcast_proposal_part(Arc::new(proposal), view_hash, 0, transition)?;
                }
                payload => self.broadcast(&payload.into(), transition)?,
            }
        }
        let next = self
            .outbox_deadline(now)?
            .into_iter()
            .chain(self.send_retries.keys().next().map(|(at, ..)| *at))
            .chain(self.vote_send_retries.keys().next().map(|(at, ..)| *at))
            .chain((!self.vote_outbox.is_empty()).then_some(now))
            .chain(self.protocol.ingress_pending().then_some(now))
            .min();
        if let Some(at) = next {
            let earliest = now
                .checked_add(1)
                .ok_or(EngineError::Arithmetic("Goldfish continuation deadline"))?;
            self.schedule_continuation(at.max(earliest), transition)?;
        }
        Ok(())
    }

    fn outbox_deadline(&self, now: u64) -> Result<Option<u64>, EngineError> {
        self.outbox
            .get(0)
            .map(|outbound| {
                // Full proposals and every partition retain the publication gate.
                outbound.proposal_slot().map_or(Ok(now), |slot| {
                    self.codec
                        .params
                        .proposal_send_at(slot)
                        .ok_or(EngineError::Arithmetic("Goldfish proposal publication"))
                })
            })
            .transpose()
    }
    fn schedule_continuation(
        &mut self,
        at: u64,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if self
            .continuation_timer
            .is_none_or(|(_, deadline)| at < deadline)
        {
            self.serial = self
                .serial
                .checked_add(1)
                .ok_or(EngineError::Arithmetic("Goldfish continuation"))?;
            transition
                .action_intents
                .push(EngineActionIntent::absolute_timer(2, self.serial, at));
            self.continuation_timer = Some((self.serial, at));
        }
        Ok(())
    }
    fn drive_validations(
        &mut self,
        now: u64,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        while self.validations.len() < MAX_ACTIVE_VALIDATIONS {
            let due = self
                .deferred_validations
                .iter()
                .next()
                .map(|(key, _)| *key)
                .filter(|(at, _)| *at <= now);
            let retry = due.is_some()
                && (self.prefer_validation_retry || self.queued_validations.is_empty());
            let (id, block) = if retry {
                let key = due.expect("due retry");
                (
                    key.1,
                    self.deferred_validations
                        .remove(&key)
                        .expect("deferred validation"),
                )
            } else if !self.queued_validations.is_empty() {
                self.queued_validations.remove(0)
            } else {
                break;
            };
            self.prefer_validation_retry = !retry;
            if retry {
                self.apply_protocol(
                    now,
                    Event::ValidationAvailability {
                        block: id,
                        available: true,
                    },
                )?;
            }
            let authorization = self.authorization(WorkSubject::Block {
                block_id: block.value.block_id,
            })?;
            transition.action_intents.push(EngineActionIntent::Direct {
                declared_object_refs: vec![regular_block_ref(block.value.block_id)],
                body: CanonicalActionBody::LocalWork {
                    work: LocalWorkBody::ValidateBlock {
                        block_id: block.value.block_id,
                        parent_block_id: block.value.parent_block_id,
                        height: block.value.height,
                        class: authorization.class,
                        subject: authorization.subject.clone(),
                        authorization_digest: authorization.authorization_digest,
                    },
                },
            });
            self.validations.insert_discard(id, (block, authorization));
        }
        Ok(())
    }
    fn broadcast(
        &mut self,
        payload: &WirePayload,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        self.send(payload, None, transition)
    }
    fn send(
        &mut self,
        payload: &WirePayload,
        only: Option<NodeId>,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        let bytes: Arc<[u8]> = encode(payload).map_err(input)?.into();
        self.send_encoded(
            (payload.kind(), payload.slot()),
            &bytes,
            &crate::codec::object_refs(payload),
            only,
            transition,
        )
    }

    fn send_encoded(
        &mut self,
        (kind, slot): (u16, u64),
        bytes: &Arc<[u8]>,
        refs: &[types::ActionObjectRef],
        only: Option<NodeId>,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        let hash = crypto::payload_hash(bytes).map_err(input)?;
        let core = ProtocolMessageCore {
            chain_id: self.codec.domain().chain_id,
            genesis_hash: self.codec.genesis_hash,
            protocol_id: crate::PROTOCOL_ID,
            epoch: self.codec.domain().epoch,
            membership_hash: self.codec.domain().membership_hash,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: slot,
            },
            sender: self.local,
            recipient: None,
            payload_kind: kind,
            auth_kind: AuthKind::Ed25519,
            payload_hash: hash,
        };
        let id = crypto::message_id(&core).map_err(input)?;
        let core_bytes: Arc<[u8]> = encode(&core).map_err(input)?.into();
        let mut broadcast_id = None;
        for recipient in self
            .codec
            .domain()
            .members
            .iter()
            .copied()
            .filter(|id| *id != self.local && only.is_none_or(|peer| peer == *id))
        {
            broadcast_id = Some(id);
            let intent = EngineActionIntent::Direct {
                declared_object_refs: refs.to_vec(),
                body: CanonicalActionBody::SendPeer {
                    recipient,
                    message_id: Hash32(id.0),
                    message_core_borsh: Arc::clone(&core_bytes),
                    payload_borsh: bytes.clone(),
                    auth_kind: AuthKind::Ed25519 as u8,
                },
            };
            self.sends.insert_discard(
                (recipient, id),
                PendingSend {
                    intent: intent.clone(),
                    failures: 0,
                    priority: kind == crate::VOTE,
                },
            );
            transition.action_intents.push(intent);
        }
        if let Some(id) = broadcast_id {
            self.record_console(ConsoleEvent::broadcast(id, kind, slot));
        }
        Ok(())
    }
    fn drive_build(
        &mut self,
        now: u64,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if self.build.is_some() {
            return Ok(());
        }
        if let Some((slot, parent, value)) = self.waiting_build.take() {
            if !self.protocol.participating()
                || slot != self.protocol.slot()
                || self.codec.params.deadline(slot).is_none_or(|d| now > d)
            {
                return Ok(());
            }
            transition.action_intents.push(EngineActionIntent::Direct {
                declared_object_refs: Vec::new(),
                body: CanonicalActionBody::LocalWork {
                    work: LocalWorkBody::BuildProposal {
                        parent_block_id: value.block_id,
                        target_height: value
                            .height
                            .checked_add(1)
                            .ok_or(EngineError::Arithmetic("Goldfish block height"))?,
                        max_tx_count: self
                            .codec
                            .context
                            .genesis
                            .consensus_critical_limits
                            .max_transactions_per_block,
                        max_block_bytes: self
                            .codec
                            .context
                            .genesis
                            .consensus_critical_limits
                            .max_block_bytes,
                    },
                },
            });
            self.build = Some((slot, parent, value));
        }
        Ok(())
    }
    fn schedule(&mut self, transition: &mut EngineTransition) -> Result<(), EngineError> {
        if let Some((at, slot, phase)) = self.next
            && self.next != self.scheduled
        {
            transition.action_intents.push(EngineActionIntent::Direct {
                declared_object_refs: Vec::new(),
                body: CanonicalActionBody::Timer {
                    timer: TimerOperation::Schedule {
                        timer_kind: 1,
                        timer_scope_borsh: encode(&(slot, phase as u8)).map_err(input)?,
                        deadline_kind: DeadlineKind::Absolute,
                        deadline_value_ms: at
                            .checked_add(crate::params::CLOSED_MILLISECOND_MS)
                            .ok_or(EngineError::Arithmetic("Goldfish closed deadline"))?,
                    },
                },
            });
            self.scheduled = self.next;
        }
        Ok(())
    }
    fn request_fetch(
        &mut self,
        id: Hash32,
        selector: SyncObjectSelector,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if self.fetches.contains_key(&id) || !transition.sync_has_capacity() {
            return Ok(());
        }
        let subject = match selector {
            SyncObjectSelector::Block { block_id } => WorkSubject::Block { block_id },
            _ => WorkSubject::Object { object_id: id },
        };
        let authorization = self.authorization(subject)?;
        let local_first = matches!(selector, SyncObjectSelector::Block { .. });
        let mut peer = self
            .codec
            .domain()
            .members
            .iter()
            .position(|m| (*m == self.local) == local_first)
            .unwrap_or(0);
        if matches!(
            selector,
            SyncObjectSelector::ProtocolObject {
                protocol_object_kind: crate::VOTE,
                ..
            }
        ) && let Some(source) = self.missing_proposal_votes().get(&id)
        {
            peer = self
                .codec
                .domain()
                .members
                .iter()
                .position(|m| m == source)
                .unwrap_or(peer);
        }
        let retry_at = self
            .codec
            .params
            .fetch_retry_at(self.now)
            .ok_or(EngineError::Arithmetic("Goldfish fetch retry"))?;
        let fetch = Fetch {
            selector,
            authorization,
            peer,
            retry_at,
        };
        transition.action_intents.push(self.fetch_action(&fetch));
        self.track_fetch(id, fetch);
        Ok(())
    }
    fn track_fetch(&mut self, id: Hash32, fetch: Fetch) {
        if let Some(previous) = self.fetches.get(&id) {
            self.fetch_deadlines.remove(&(previous.retry_at, id));
        }
        self.fetch_deadlines.insert((fetch.retry_at, id));
        self.fetches.insert_discard(id, fetch);
    }
    fn remove_fetch(&mut self, id: Hash32) -> Option<Fetch> {
        let fetch = self.fetches.remove(&id)?;
        self.fetch_deadlines.remove(&(fetch.retry_at, id));
        Some(fetch)
    }
    fn fetch_action(&self, fetch: &Fetch) -> EngineActionIntent {
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Sync {
                recipient: self.codec.domain().members[fetch.peer],
                selector: fetch.selector.clone(),
                class: fetch.authorization.class,
                subject: fetch.authorization.subject.clone(),
                authorization_digest: fetch.authorization.authorization_digest,
            },
        }
    }
    fn retry_fetches(
        &mut self,
        now: u64,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        let due = self
            .fetch_deadlines
            .iter()
            .take_while(|(at, _)| *at <= now)
            .take(4)
            .copied()
            .collect::<Vec<_>>();
        // Only four retries can be published; all other requests remain retained.
        for (_, id) in due {
            if !transition.sync_has_capacity() {
                break;
            }
            let mut fetch = self.remove_fetch(id).expect("due fetch");
            fetch.peer = (fetch.peer + 1) % self.codec.domain().members.len();
            fetch.authorization = self.authorization(fetch.authorization.subject.clone())?;
            fetch.retry_at = self
                .codec
                .params
                .fetch_retry_at(now)
                .ok_or(EngineError::Arithmetic("Goldfish fetch retry"))?;
            transition.action_intents.push(self.fetch_action(&fetch));
            self.track_fetch(id, fetch);
        }
        let validation_retry = (self.validations.len() < MAX_ACTIVE_VALIDATIONS)
            .then(|| {
                self.deferred_validations
                    .iter()
                    .next()
                    .map(|((at, _), _)| *at)
            })
            .flatten();
        let next = self
            .fetch_deadlines
            .iter()
            .next()
            .map(|(at, _)| *at)
            .into_iter()
            .chain(validation_retry)
            .min();
        if next != self.fetch_timer {
            if let Some(at) = next {
                self.serial = self
                    .serial
                    .checked_add(1)
                    .ok_or(EngineError::Arithmetic("Goldfish fetch timer"))?;
                transition
                    .action_intents
                    .push(EngineActionIntent::absolute_timer(3, self.serial, at));
            }
            self.fetch_timer = next;
        }
        Ok(())
    }
    fn fetch_dependencies(&mut self, transition: &mut EngineTransition) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        let missing = self.protocol.missing_blocks();
        let missing_votes = self.missing_proposal_votes();
        let retired = self
            .fetches
            .iter()
            .filter_map(|(id, fetch)| {
                (matches!(fetch.selector, SyncObjectSelector::ProtocolObject { .. })
                    && !missing.contains(id)
                    && !missing_votes.contains_key(id))
                .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in retired {
            self.remove_fetch(id);
        }
        for id in missing {
            self.request_fetch(
                id,
                SyncObjectSelector::ProtocolObject {
                    protocol_object_kind: crate::BLOCK,
                    object_id: id,
                },
                transition,
            )?;
        }
        for (id, _) in missing_votes {
            self.request_fetch(
                id,
                SyncObjectSelector::ProtocolObject {
                    protocol_object_kind: crate::VOTE,
                    object_id: id,
                },
                transition,
            )?;
        }
        Ok(())
    }
    fn data_available(
        &mut self,
        now: u64,
        arrival: u64,
        selector: &SyncObjectSelector,
        objects: &[consensus_api::AvailableObject],
    ) -> Result<(), EngineError> {
        let id = self
            .fetches
            .iter()
            .find_map(|(id, f)| (&f.selector == selector).then_some(*id));
        let Some(id) = id else {
            return Ok(());
        };
        let limit = usize::try_from(
            self.codec
                .context
                .genesis
                .consensus_critical_limits
                .max_sync_object_bytes,
        )
        .unwrap_or(usize::MAX);
        match selector {
            SyncObjectSelector::ProtocolObject {
                object_id,
                protocol_object_kind,
            } if matches!(*protocol_object_kind, crate::BLOCK | crate::VOTE) => {
                let Some(object) = objects.iter().find(|o| {
                    o.object_ref.object_id == *object_id
                        && o.object_ref.object_kind == ActionObjectKind::ProtocolObject
                }) else {
                    return Ok(());
                };
                if !self
                    .codec
                    .identify_protocol_object(*object_id, &object.canonical_bytes)
                    .is_ok_and(|kind| kind == *protocol_object_kind)
                {
                    return Ok(());
                }
                if *protocol_object_kind == crate::VOTE {
                    let vote: crate::Vote =
                        decode(&object.canonical_bytes, limit).map_err(input)?;
                    self.remember_vote(&vote, arrival, false)?;
                    self.remove_fetch(id);
                    return Ok(());
                }
                let block: Block = decode(&object.canonical_bytes, limit).map_err(input)?;
                self.remove_fetch(id);
                if self.protocol.staged_dependency(*object_id) {
                    self.apply_protocol(now, Event::StageDependency { block })?;
                    return Ok(());
                }
                self.apply_protocol(
                    now,
                    Event::Receive {
                        payload: Payload::Block(block),
                        arrival_ms: now,
                    },
                )?;
            }
            SyncObjectSelector::Block { block_id } => {
                let Some(object) = objects
                    .iter()
                    .find(|o| o.object_ref == regular_block_ref(*block_id))
                else {
                    return Ok(());
                };
                let block: FullBlock = decode(&object.canonical_bytes, limit).map_err(input)?;
                block.validate().map_err(input)?;
                if crypto::block_id(&block.header).map_err(input)? != *block_id
                    || block.header.chain_id != self.codec.domain().chain_id
                    || block.header.genesis_hash != self.codec.genesis_hash
                    || block.header.epoch != self.codec.domain().epoch.0
                {
                    return Err(input("Goldfish fetched header identity mismatch"));
                }
                self.headers.insert_discard(*block_id, block.header);
                self.remove_fetch(id);
            }
            _ => {}
        }
        Ok(())
    }
    fn drive_delivery(&mut self, transition: &mut EngineTransition) -> Result<(), EngineError> {
        if self.delivery.is_some() || !self.protocol.awake() {
            return Ok(());
        }
        let Some(block) = self.deliveries.get(0).cloned() else {
            return Ok(());
        };
        if block.value.parent_block_id != self.finalized.block_id
            || self.finalized.height.checked_add(1) != Some(block.value.height)
        {
            return Err(EngineError::SafetyInvariant(
                "Goldfish application delivery is not a contiguous prefix".into(),
            ));
        }
        let Some(header) = self.headers.get(&block.value.block_id).cloned() else {
            self.request_fetch(
                Hash32(block.value.block_id.0),
                SyncObjectSelector::Block {
                    block_id: block.value.block_id,
                },
                transition,
            )?;
            return Ok(());
        };
        if header.height != block.value.height
            || header.parent_block_id != block.value.parent_block_id
        {
            return Err(input("Goldfish finalized header projection"));
        }
        let decision = VerifiedDecisionCore {
            chain_id: self.codec.domain().chain_id,
            genesis_hash: self.codec.genesis_hash,
            protocol_id: crate::PROTOCOL_ID,
            epoch: self.codec.domain().epoch,
            membership_hash: self.codec.domain().membership_hash,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: block.value.height,
            },
            decision_value: DecisionValue::Block(block.value.clone()),
        };
        let delivery = DeliveryIntent {
            protocol_objects: Vec::new(),
            logical_deliveries: vec![DeliveryCore {
                chain_id: decision.chain_id,
                genesis_hash: decision.genesis_hash,
                protocol_id: decision.protocol_id,
                epoch: decision.epoch,
                membership_hash: decision.membership_hash,
                consensus_position: decision.consensus_position.clone(),
                decision_identity: crypto::decision_identity(&decision).map_err(input)?,
                decision_offset: 0,
                delivered_value: DecisionValue::Block(block.value),
            }],
            decision_evidence: DecisionEvidence {
                verified_decision_core: decision,
                logical_ancestry_headers: vec![header],
                native_proof_evidence: None,
            },
        };
        delivery.validate().map_err(input)?;
        self.delivery = Some(delivery.clone());
        transition
            .action_intents
            .push(EngineActionIntent::DeliveryLogical { delivery });
        Ok(())
    }
}

#[cfg(test)]
fn test_engine(bundle: &VerifierBundle, key: crypto::ThresholdSecretShare) -> Engine {
    let codec = bundle.codec.clone();
    let root = codec.genesis_block;
    let protocol = Protocol::new(
        codec.params.clone(),
        codec.authentication.clone(),
        key,
        NodeId(1),
        codec.fault_bound_f(),
        Hash32(root.0),
        BlockValue {
            block_id: root,
            parent_block_id: root,
            height: 0,
        },
    )
    .unwrap();
    Engine {
        codec,
        protocol,
        local: NodeId(1),
        generation: 1,
        runtime: EngineRuntimeContext::new(types::BootId([77; 32]), None),
        next: None,
        scheduled: None,
        build: None,
        waiting_build: None,
        validations: CandidateMap::new(),
        queued_validations: CandidateVec::new(),
        deferred_validations: CandidateMap::new(),
        prefer_validation_retry: false,
        fetches: CandidateMap::new(),
        fetch_deadlines: CandidateSet::new(),
        headers: CandidateMap::new(),
        finalized: FinalizedExecutionAnchor {
            genesis_hash: bundle.codec.genesis_hash,
            block_id: root,
            height: 0,
            state_root: bundle.codec.context.genesis.initial_state_root,
        },
        delivery: None,
        deliveries: CandidateVec::new(),
        serial: 0,
        outbox: CandidateVec::new(),
        vote_outbox: CandidateVec::new(),
        sends: CandidateMap::new(),
        send_retries: CandidateMap::new(),
        vote_send_retries: CandidateMap::new(),
        prefer_send_retry: false,
        continuation_timer: None,
        proposal_assemblies: CandidateMap::new(),
        proposal_pieces: CandidateMap::new(),
        referenced_proposals: CandidateMap::new(),
        reference_votes: CandidateMap::new(),
        fetch_timer: None,
        now: 0,
        console_dedup: consensus_api::ConsoleDedup::default(),
        console_events: Vec::new(),
        confirmation_observer: None,
    }
}

#[test]
fn runtime_rebind_updates_diagnostics_only_after_validation() {
    let (_, bundle, keys) = crate::tests::setup(4096);
    let mut engine = test_engine(&bundle, keys[0].clone());
    let mut runtime = crate::tests::runtime();
    engine.rebind_runtime(runtime).unwrap();
    assert!(engine.protocol.debug_diagnostics);
    let mut invalid = runtime;
    invalid.boot_id = types::BootId([88; 32]);
    invalid.inspect_full_state = false;
    assert!(engine.rebind_runtime(invalid).is_err());
    assert!(engine.protocol.debug_diagnostics);
    runtime.inspect_full_state = false;
    engine.rebind_runtime(runtime).unwrap();
    assert!(!engine.protocol.debug_diagnostics);
}

#[test]
fn votes_bypass_evidence_backlog_without_starvation_or_early_proposals() {
    let (_, bundle, keys) = crate::tests::setup(4096);
    let mut engine = test_engine(&bundle, keys[0].clone());
    engine.protocol.apply(900, Event::Wake).unwrap();
    let auth = bundle.codec.authentication();
    let root = bundle.codec.genesis_block;
    for index in 0..4_u8 {
        let block = auth
            .sign_block(
                &keys[0],
                NodeId(1),
                1,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([40 + index; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        engine
            .outbox
            .push(Outbound::Broadcast(Arc::new(Payload::Block(block))));
    }
    for slot in 1..=12 {
        let vote = auth
            .sign_vote(&keys[0], NodeId(1), slot, Hash32(root.0))
            .unwrap();
        engine
            .vote_outbox
            .push(Outbound::Broadcast(Arc::new(Payload::Vote(vote))));
    }
    let mut transition = EngineTransition::empty();
    engine.drain_outbox(1400, true, &mut transition).unwrap();
    let kinds = |transition: &EngineTransition| {
        transition
            .action_intents
            .iter()
            .filter_map(|intent| {
                if let EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::SendPeer {
                            message_core_borsh, ..
                        },
                    ..
                } = intent
                {
                    Some(
                        types::strict_decode::<ProtocolMessageCore>(
                            message_core_borsh,
                            message_core_borsh.len(),
                        )
                        .unwrap()
                        .payload_kind,
                    )
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds(&transition),
        [vec![crate::VOTE; 18], vec![crate::BLOCK; 6]].concat()
    );
    assert_eq!((engine.vote_outbox.len(), engine.outbox.len()), (6, 2));

    let (&(recipient, id), _) = engine.sends.iter().find(|(_, send)| send.priority).unwrap();
    let feedback = EngineEvent {
        lifecycle_generation: 1,
        body: EngineEventBody::TransportFeedback {
            source_action_id: types::ActionId([1; 32]),
            recipient,
            message_id: Some(id),
            outcome: 3,
        },
    };
    let timing = EngineEventTiming {
        received_unix_ms: 1399,
        observed_unix_ms: 1399,
        ingress_closed_through_unix_ms: Some(1398),
    };
    assert!(
        engine
            .on_event_with_timing(feedback.clone(), timing, &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(engine.vote_send_retries.is_empty());
    assert!(engine.sends.contains_key(&(recipient, id)));
    engine
        .on_event_with_timing(feedback, timing, &mut |_, _| true)
        .unwrap()
        .unwrap();
    assert_eq!(engine.vote_send_retries.len(), 1);
    assert!(!engine.sends.contains_key(&(recipient, id)));

    engine.outbox.clear();
    let block = auth
        .sign_block(
            &keys[0],
            NodeId(1),
            2,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([70; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let proposal = auth.sign_proposal(&keys[0], block, Vec::new()).unwrap();
    engine
        .outbox
        .push(Outbound::Broadcast(Arc::new(Payload::Propose(proposal))));
    let (&(recipient, id), retry) = engine
        .sends
        .iter()
        .find(|(_, send)| !send.priority)
        .unwrap();
    engine
        .send_retries
        .insert_discard((1400, recipient, id), retry.clone());
    let mut transition = EngineTransition::empty();
    engine.drain_outbox(1400, true, &mut transition).unwrap();
    assert!(!kinds(&transition).contains(&crate::PROPOSE));
    assert!(kinds(&transition).contains(&crate::VOTE));
    assert_eq!(engine.outbox.len(), 1);
    assert!(engine.send_retries.is_empty());
    assert!(engine.vote_send_retries.is_empty());
}

#[test]
fn deferred_send_backlog_stays_shared_and_due_retries_share_the_publication_budget() {
    let (_, bundle, keys) = crate::tests::setup(4096);
    let mut engine = test_engine(&bundle, keys[0].clone());
    engine.protocol.apply(900, Event::Wake).unwrap();
    for index in 0..8192_u64 {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&index.to_le_bytes());
        engine.send_retries.insert_discard(
            (1200, NodeId(2), types::MessageId(id)),
            PendingSend {
                intent: EngineActionIntent::Direct {
                    declared_object_refs: vec![regular_block_ref(bundle.codec.genesis_block); 512],
                    body: CanonicalActionBody::SendPeer {
                        recipient: NodeId(2),
                        message_id: Hash32(id),
                        message_core_borsh: Arc::from([]),
                        payload_borsh: Arc::from([]),
                        auth_kind: AuthKind::Ed25519 as u8,
                    },
                },
                failures: 7,
                priority: false,
            },
        );
    }
    let retained = engine.clone();
    let started = std::time::Instant::now();
    for _ in 0..32 {
        let mut transition = EngineTransition::empty();
        engine.drain_outbox(1100, true, &mut transition).unwrap();
        assert!(engine.sends.is_empty());
        assert!(engine.send_retries.ptr_eq(&retained.send_retries));
        assert_eq!(engine.continuation_timer.unwrap().1, 1200);
    }
    eprintln!(
        "CPU_PROBE deferred_retries=8192 turns=32 copied_reference_bytes=0 elapsed_us={}",
        started.elapsed().as_micros()
    );
    let vote = bundle
        .codec
        .authentication
        .sign_vote(&keys[0], NodeId(1), 2, Hash32(bundle.codec.genesis_block.0))
        .unwrap();
    let outbound = Outbound::Broadcast(Arc::new(Payload::Vote(vote)));
    engine.outbox.push_back(outbound.clone());
    let mut fresh = EngineTransition::empty();
    engine.drain_outbox(1101, true, &mut fresh).unwrap();
    assert_eq!(fresh.action_intents.len(), 3);
    assert!(engine.send_retries.ptr_eq(&retained.send_retries));
    for _ in 0..16 {
        engine.outbox.push_back(outbound.clone());
    }
    engine.continuation_timer = None;
    let mut due = EngineTransition::empty();
    engine.drain_outbox(1200, true, &mut due).unwrap();
    assert_eq!(engine.send_retries.len(), 8192 - 4);
    assert_eq!(engine.outbox.len(), 16 - 4);
    assert_eq!(engine.continuation_timer.unwrap().1, 1201);
    assert_eq!(retained.send_retries.len(), 8192);
}

impl ConsensusEngine for Engine {
    fn observe_local_confirmation(
        &mut self,
        observer: Arc<dyn consensus_api::LocalConfirmationObserver>,
    ) -> bool {
        self.confirmation_observer = Some(observer);
        true
    }

    fn observes_validation_availability(&self) -> bool {
        true
    }

    fn on_event_with_admission(
        &mut self,
        _event: EngineEvent,
        _admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        Err(input("Goldfish requires host event timestamps"))
    }
    fn on_event_with_timing(
        &mut self,
        event: EngineEvent,
        timing: EngineEventTiming,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut next = self.clone();
        let transition = next.handle(event, timing)?;
        transition.validate().map_err(input)?;
        if !admit(&transition, &next.active_work_authorizations()) {
            return Ok(None);
        }
        let previous_fast = self.protocol.fast_head();
        *self = next;
        if let Some(observer) = &self.confirmation_observer {
            let mut head = self.protocol.fast_head();
            while head != previous_fast {
                let Some(block) = self.protocol.block(head) else {
                    break;
                };
                observer.confirmed(block.value.block_id);
                head = block.parent;
            }
        }
        self.flush_console();
        Ok(Some(transition))
    }
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.validations
            .values()
            .map(|(_, a)| a.clone())
            .chain(self.fetches.values().map(|f| f.authorization.clone()))
            .collect()
    }
    fn block_cache_roots(&self) -> Result<BTreeSet<BlockId>, EngineError> {
        Ok(self
            .protocol
            .blocks()
            .values()
            .map(|b| b.value.block_id)
            .chain(self.validations.values().map(|(b, _)| b.value.block_id))
            .chain(
                self.queued_validations
                    .iter()
                    .map(|(_, b)| b.value.block_id),
            )
            .chain(self.deferred_validations.values().map(|b| b.value.block_id))
            .collect())
    }
    fn public_protocol_object(
        &self,
        kind: u16,
        id: Hash32,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        match kind {
            crate::BLOCK => self
                .protocol
                .block(id)
                .map(|b| encode(b).map_err(input))
                .transpose(),
            crate::VOTE => self
                .reference_votes
                .get(&id)
                .map(|v| encode(&v.vote).map_err(input))
                .transpose(),
            _ => Ok(None),
        }
    }
    fn status(&self) -> EngineStatus {
        EngineStatus {
            current_view: Some(self.protocol.slot()),
            recovery_complete: self.protocol.participating(),
        }
    }
    fn rebind_runtime(&mut self, runtime: EngineRuntimeContext) -> Result<(), EngineError> {
        runtime.validate().map_err(input)?;
        let observed = runtime
            .absolute_schedule
            .ok_or_else(|| input("Goldfish needs a validated absolute schedule"))?;
        if observed.schedule_origin_unix_ms != self.codec.params.schedule_origin_unix_ms
            || observed.view_period_ms != self.codec.params.delta_ms * 4
            || runtime.boot_id != self.runtime.boot_id
        {
            return Err(input("Goldfish schedule/boot identity changed"));
        }
        self.protocol.debug_diagnostics = runtime.inspect_full_state;
        self.runtime = runtime;
        Ok(())
    }
}
