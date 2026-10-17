use crate::{
    Block, Codec, Effect, Event, Payload, Protocol, VerifierBundle, WirePayload,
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
use console::{ConsoleEvent, ProtocolStatus};
use proposal_parts::{Outbound, ProposalAssembly};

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
            .ok_or_else(|| config("Guppy requires its BLS identity share"))?;
        Ok(())
    }
    fn create(
        &self,
        runtime: EngineRuntimeContext,
        bootstrap: EngineBootstrap,
    ) -> Result<Box<dyn ConsensusEngine>, FactoryError> {
        Ok(Box::new(self.create_engine(runtime, bootstrap)?))
    }
}

impl Factory {
    fn create_engine(
        &self,
        runtime: EngineRuntimeContext,
        bootstrap: EngineBootstrap,
    ) -> Result<Engine, FactoryError> {
        self.validate_local_identity()?;
        runtime.validate().map_err(config)?;
        bootstrap.validate().map_err(config)?;
        let codec = self.bundle.codec.clone();
        if bootstrap.genesis_context.as_ref() != Some(codec.context.as_ref())
            || !bootstrap.protocol_state_entries.is_empty()
            || bootstrap.finalized_delivery_cursor.is_some()
        {
            return Err(FactoryError::InvalidBootstrap(
                "Guppy bootstrap must supply genesis and no private restart projection".into(),
            ));
        }
        let anchor = bootstrap.finalized_execution_anchor.ok_or_else(|| {
            FactoryError::InvalidBootstrap("Guppy genesis anchor is absent".into())
        })?;
        if anchor.genesis_hash != codec.genesis_hash
            || anchor.block_id != codec.genesis_block
            || anchor.height != 0
            || anchor.state_root != codec.context.genesis.initial_state_root
        {
            return Err(FactoryError::InvalidBootstrap("Guppy process restart from a non-genesis ledger needs a retained message history; sleep must suspend the live engine".into()));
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
            control_outbox: CandidateVec::new(),
            sends: CandidateMap::new(),
            send_retries: CandidateMap::new(),
            control_send_retries: CandidateMap::new(),
            prefer_send_retry: false,
            continuation_timer: None,
            proposal_assemblies: CandidateMap::new(),
            fetch_timer: None,
            now: 0,
            console_dedup: consensus_api::ConsoleDedup::default(),
            console_events: Vec::new(),
        };
        engine.rebind_runtime(runtime).map_err(config)?;
        Ok(engine)
    }
}

#[derive(Clone, Debug)]
struct Fetch {
    selector: SyncObjectSelector,
    authorization: WorkAuthorization,
    peer: usize,
    retry_at: u64,
}

/// GUPPY host adapter. Protocol sleep preserves the live object; process crash
/// recovery is intentionally absent from the paper and from this factory.
#[derive(Clone, Debug)]
pub struct Engine {
    codec: Arc<Codec>,
    protocol: Protocol,
    local: NodeId,
    generation: u64,
    runtime: EngineRuntimeContext,
    /// (logical time, slot, voting deadline, wake boundary)
    next: Option<(u64, u64, bool, bool)>,
    scheduled: Option<(u64, u64, bool, bool)>,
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
    control_outbox: CandidateVec<Outbound>,
    sends: CandidateMap<(NodeId, Hash32), PendingSend>,
    send_retries: CandidateMap<(u64, NodeId, Hash32), PendingSend>,
    control_send_retries: CandidateMap<(u64, NodeId, Hash32), PendingSend>,
    prefer_send_retry: bool,
    continuation_timer: Option<(u64, u64)>,
    proposal_assemblies: CandidateMap<Hash32, ProposalAssembly>,
    fetch_timer: Option<u64>,
    now: u64,
    console_dedup: consensus_api::ConsoleDedup,
    // Candidate-local observations are emitted only after successful admission.
    console_events: Vec<ConsoleEvent>,
}

#[derive(Clone, Debug)]
struct PendingSend {
    intent: EngineActionIntent,
    failures: u8,
    priority: bool,
}

impl Engine {
    fn apply_protocol(&mut self, now: u64, event: Event) -> Result<(), EngineError> {
        let before = ProtocolStatus::of(&self.protocol);
        let effects = self.protocol.apply_candidate(now, event)?;
        self.record_protocol_step(before, &effects);
        for effect in effects {
            match effect {
                Effect::Broadcast(payload) => {
                    let outbox = if matches!(&payload, Payload::Vote(_) | Payload::Ready(_)) {
                        &mut self.control_outbox
                    } else {
                        &mut self.outbox
                    };
                    outbox.push(Outbound::Broadcast(Arc::new(payload)));
                }
                Effect::Build {
                    slot,
                    parent,
                    parent_value,
                } => {
                    self.waiting_build = Some((slot, parent, parent_value));
                }
                Effect::ValidateBlock { id, block } => self.queued_validations.push((id, block)),
                Effect::Finalize { block, .. } => self.deliveries.push_back(block),
            }
        }
        Ok(())
    }
    fn next_wake(&self, now: u64) -> Result<u64, EngineError> {
        let params = &self.codec.params;
        let period = params
            .delta_ms
            .checked_mul(2)
            .ok_or(EngineError::Arithmetic("Guppy period"))?;
        let after = now
            .checked_add(
                self.runtime
                    .absolute_schedule
                    .ok_or_else(|| input("Guppy timing observation absent"))?
                    .readiness_margin_ms,
            )
            .ok_or(EngineError::Arithmetic("Guppy readiness horizon"))?;
        let slot = if after < params.schedule_origin_unix_ms {
            1
        } else {
            (after - params.schedule_origin_unix_ms) / period + 2
        };
        let slot = slot
            .checked_add(u64::from(slot.is_multiple_of(2)))
            .ok_or(EngineError::Arithmetic("Guppy odd wake slot"))?;
        let initial = self
            .runtime
            .absolute_schedule
            .expect("checked schedule")
            .first_eligible_view;
        let initial = initial
            .checked_add(u64::from(initial.is_multiple_of(2)))
            .ok_or(EngineError::Arithmetic("Guppy initial slot"))?;
        Ok(slot.max(initial))
    }
    fn advance(&mut self, now: u64, ingress_closed: Option<u64>) -> Result<(), EngineError> {
        while let Some((at, slot, voting, waking)) = self.next {
            if let Some((cutoff, expires)) = self.protocol.pending_deadline() {
                if now <= expires {
                    if self.protocol.ingress_pending()
                        && ingress_closed.is_some_and(|closed| cutoff <= closed)
                    {
                        self.apply_protocol(now, Event::IngressDrained)?;
                    }
                    if self.protocol.pending_deadline().is_some() {
                        break;
                    }
                    continue;
                }
                // No retroactive actions after an over-budget ingress drain.
                // Keep state/work and retry participation at a future odd slot.
                if self.runtime.inspect_full_state {
                    tracing::debug!(target: "debug_diagnostics", event = "deadline_missed",
                    reason = "pending_turn", now_ms = now,
                    cutoff_ms = cutoff, expires_ms = expires);
                }
                self.defer_wake(now)?;
                continue;
            }
            // Close a millisecond only after all turns observed within it. Wake
            // alone precedes reception at its boundary, as PROCESS_AVAILABLE
            // requires. Continuing entry and voting consume the closed prefix.
            if at > now || (!waking && at == now) {
                break;
            }
            let expires = if voting {
                self.codec
                    .params
                    .boundary(
                        slot.checked_add(1)
                            .ok_or(EngineError::Arithmetic("Guppy next slot"))?,
                    )
                    .and_then(|boundary| boundary.checked_sub(1))
            } else {
                self.codec.params.deadline(slot)
            }
            .ok_or(EngineError::Arithmetic("Guppy turn expiry"))?;
            // Check the observation before applying the logical boundary. A
            // delayed timer must not manufacture participation in expired slots.
            if now > expires {
                if self.runtime.inspect_full_state {
                    tracing::debug!(target: "debug_diagnostics", event = "deadline_missed",
                    reason = "timer", now_ms = now, slot, voting, waking, expires_ms = expires);
                }
                self.defer_wake(now)?;
                continue;
            }
            let event = if voting {
                Event::VoteDeadline {
                    slot,
                    ingress_complete: ingress_closed.is_some_and(|closed| at <= closed),
                }
            } else if waking {
                Event::Wake {
                    slot,
                    ingress_complete: ingress_closed.is_some_and(|closed| at <= closed),
                }
            } else {
                Event::Slot {
                    slot,
                    ingress_complete: ingress_closed.is_some_and(|closed| at <= closed),
                }
            };
            self.apply_protocol(at, event)?;
            self.next = if voting {
                let next = slot
                    .checked_add(1)
                    .ok_or(EngineError::Arithmetic("Guppy next slot"))?;
                Some((
                    self.codec
                        .params
                        .boundary(next)
                        .ok_or(EngineError::Arithmetic("Guppy boundary"))?,
                    next,
                    false,
                    false,
                ))
            } else {
                Some((
                    self.codec
                        .params
                        .deadline(slot)
                        .ok_or(EngineError::Arithmetic("Guppy deadline"))?,
                    slot,
                    true,
                    false,
                ))
            };
        }
        Ok(())
    }
    fn defer_wake(&mut self, now: u64) -> Result<(), EngineError> {
        self.protocol.record_automatic_sleep();
        self.apply_protocol(now, Event::Sleep)?;
        self.waiting_build = None;
        let slot = self.next_wake(now)?;
        self.next = Some((
            self.codec
                .params
                .boundary(slot)
                .ok_or(EngineError::Arithmetic("Guppy deferred wake boundary"))?,
            slot,
            false,
            true,
        ));
        self.scheduled = None;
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
            return Err(input("Guppy event timing is inconsistent"));
        }
        let now = timing.observed_unix_ms;
        if now < self.now {
            return Err(input("Guppy host event clock moved backwards"));
        }
        self.now = now;
        // Completing SEND must not publish unrelated actions into a full SEND lane.
        if let EngineEventBody::TransportFeedback {
            recipient,
            message_id: Some(id),
            outcome,
            ..
        } = &event.body
        {
            let mut transition = EngineTransition::empty();
            if let Some(mut send) = self.sends.remove(&(*recipient, Hash32(id.0)))
                && *outcome == 3
            {
                let delay = (1_u64 << send.failures.min(7)).min(100);
                let at = now
                    .checked_add(delay)
                    .ok_or(EngineError::Arithmetic("Guppy send retry"))?;
                send.failures = send.failures.saturating_add(1);
                let retries = if send.priority {
                    &mut self.control_send_retries
                } else {
                    &mut self.send_retries
                };
                retries.insert_discard((at, *recipient, Hash32(id.0)), send);
                self.schedule_continuation(at, &mut transition)?;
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
            self.continuation_timer = None;
        }
        let assembly_count = self.proposal_assemblies.len();
        self.proposal_assemblies
            .retain(|_, assembly| assembly.deadline >= now);
        if self.proposal_assemblies.len() != assembly_count {
            self.refresh_proposal_dependencies();
        }
        // The current input is not processed yet, even if a synthetic caller
        // supplies a closed prefix covering it. Host timing also keeps other
        // queued/retrying ingress visible until their dispatch has finished.
        let ingress = matches!(event.body, EngineEventBody::PeerMessage { .. });
        let before_event_closed = if ingress {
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
                self.scheduled = None;
                self.waiting_build = None;
            }
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2, ..
            } => {
                if !self.protocol.awake() && self.next.is_none() {
                    let slot = self.next_wake(now)?;
                    self.next = Some((
                        self.codec
                            .params
                            .boundary(slot)
                            .ok_or(EngineError::Arithmetic("Guppy wake boundary"))?,
                        slot,
                        false,
                        true,
                    ));
                }
            }
            EngineEventBody::Lifecycle { .. } => {
                return Err(input("Guppy has no private-state recovery mode"));
            }
            EngineEventBody::PeerMessage {
                sender,
                message_id,
                core,
                payload_borsh,
                verified_auth_tag,
            } => {
                if sender != core.sender {
                    return Err(input("Guppy peer envelope mismatch"));
                }
                let message = types::ProtocolMessage {
                    message_id,
                    core,
                    payload_borsh,
                    auth_tag: verified_auth_tag,
                };
                let payload = self
                    .codec
                    .authenticate_message(&message, None)
                    .map_err(input)?;
                self.record_console(ConsoleEvent::received(message_id, sender, &payload));
                self.receive_wire(Arc::unwrap_or_clone(payload), timing.received_unix_ms, now)?;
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
                        return Err(input("Guppy build completion changed its request"));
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
                            .ok_or(EngineError::Arithmetic("Guppy validation retry"))?;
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
                self.data_available(now, &selector, &objects)?;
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
                            "Guppy ledger completion changed the delivered block".into(),
                        ));
                    }
                    self.finalized = anchor;
                    self.delivery = None;
                    self.deliveries.remove(0);
                }
            }
            _ => {}
        }
        self.advance(now, timing.ingress_closed_through_unix_ms)?;
        self.drive_proposal_parts(now)?;
        self.drain_effects(now, !ingress, &mut transition)?;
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
            .ok_or(EngineError::Arithmetic("Guppy work serial"))?;
        Ok(WorkAuthorization {
            class: WorkClass::Normal,
            authorization_digest: crypto::hash_borsh(
                "GUPPY_WORK",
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
    fn drain_effects(
        &mut self,
        now: u64,
        publish: bool,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        // This bounds host publication, never the number of protocol messages or
        // the retained chain. Unpublished effects remain in order for later turns.
        // Ingress commits without SEND capacity; one continuation publishes its effects.
        let mut published = 0;
        while publish && published < 8 {
            let regular_fresh_ready = self.outbox_deadline(now)?.is_some_and(|at| at <= now);
            let regular_ready = regular_fresh_ready
                || self
                    .send_retries
                    .keys()
                    .next()
                    .is_some_and(|(at, ..)| *at <= now);
            let control_ready = !self.control_outbox.is_empty()
                || self
                    .control_send_retries
                    .keys()
                    .next()
                    .is_some_and(|(at, ..)| *at <= now);
            let priority = control_ready && (published < 6 || !regular_ready);
            let (outbox, retries) = if priority {
                (&mut self.control_outbox, &mut self.control_send_retries)
            } else {
                (&mut self.outbox, &mut self.send_retries)
            };
            let fresh_ready = if priority {
                !outbox.is_empty()
            } else {
                regular_fresh_ready
            };
            let retry = retries.keys().next().copied().filter(|(at, ..)| *at <= now);
            if let Some(key @ (_, recipient, id)) = retry
                && (self.prefer_send_retry || !fresh_ready)
            {
                let send = retries.remove(&key).expect("due SEND retry");
                transition.action_intents.push(send.intent.clone());
                self.sends.insert_discard((recipient, id), send);
                self.prefer_send_retry = false;
                published += 1;
                continue;
            }
            self.prefer_send_retry = true;
            if !fresh_ready {
                break;
            }
            published += 1;
            let outbound = outbox.remove(0);
            let payload = match outbound {
                Outbound::Broadcast(payload) => Arc::unwrap_or_clone(payload),
                Outbound::Proposal { proposal, offset } => {
                    self.broadcast_proposal_part(proposal, offset, transition)?;
                    continue;
                }
            };
            match payload {
                Payload::Propose(proposal)
                    if proposal.evidence.len() > self.codec.proposal_vote_capacity =>
                {
                    self.broadcast_proposal_part(Arc::new(proposal), 0, transition)?;
                }
                payload => self.broadcast(&payload.into(), transition)?,
            }
        }
        let next = self
            .outbox_deadline(now)?
            .into_iter()
            .chain(self.send_retries.keys().next().map(|(at, ..)| *at))
            .chain(self.control_send_retries.keys().next().map(|(at, ..)| *at))
            .chain((!self.control_outbox.is_empty()).then_some(now))
            .chain(self.protocol.ingress_pending().then_some(now))
            .min();
        if let Some(at) = next {
            let at = at.max(
                now.checked_add(1)
                    .ok_or(EngineError::Arithmetic("Guppy continuation deadline"))?,
            );
            self.schedule_continuation(at, transition)?;
        }
        Ok(())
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
                .ok_or(EngineError::Arithmetic("Guppy continuation"))?;
            transition
                .action_intents
                .push(EngineActionIntent::absolute_timer(2, self.serial, at));
            self.continuation_timer = Some((self.serial, at));
        }
        Ok(())
    }
    fn outbox_deadline(&self, now: u64) -> Result<Option<u64>, EngineError> {
        self.outbox
            .get(0)
            .map(|outbound| {
                // Full proposals and all partitions keep the same publication gate.
                outbound.proposal_slot().map_or(Ok(now), |slot| {
                    self.codec
                        .params
                        .proposal_send_at(slot)
                        .ok_or(EngineError::Arithmetic("Guppy proposal publication"))
                })
            })
            .transpose()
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
        let bytes: Arc<[u8]> = encode(payload).map_err(input)?.into();
        let hash = crypto::payload_hash(&bytes).map_err(input)?;
        let refs = crate::codec::object_refs(payload);
        let core = ProtocolMessageCore {
            chain_id: self.codec.domain().chain_id,
            genesis_hash: self.codec.genesis_hash,
            protocol_id: crate::PROTOCOL_ID,
            epoch: self.codec.domain().epoch,
            membership_hash: self.codec.domain().membership_hash,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: payload.slot(),
            },
            sender: self.local,
            recipient: None,
            payload_kind: payload.kind(),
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
            .filter(|id| *id != self.local)
        {
            broadcast_id = Some(id);
            let intent = EngineActionIntent::Direct {
                declared_object_refs: refs.clone(),
                body: CanonicalActionBody::SendPeer {
                    recipient,
                    message_id: Hash32(id.0),
                    message_core_borsh: Arc::clone(&core_bytes),
                    payload_borsh: bytes.clone(),
                    auth_kind: AuthKind::Ed25519 as u8,
                },
            };
            self.sends.insert_discard(
                (recipient, Hash32(id.0)),
                PendingSend {
                    intent: intent.clone(),
                    failures: 0,
                    priority: matches!(payload, WirePayload::Vote(_) | WirePayload::Ready(_)),
                },
            );
            transition.action_intents.push(intent);
        }
        if let Some(id) = broadcast_id {
            self.record_console(ConsoleEvent::broadcast(id, payload));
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
            if !self.protocol.awake()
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
                            .ok_or(EngineError::Arithmetic("Guppy block height"))?,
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
        if self.next != self.scheduled {
            if let Some((at, slot, voting, waking)) = self.next {
                if waking {
                    self.record_console(ConsoleEvent::WakeScheduled { slot, at });
                }
                transition.action_intents.push(EngineActionIntent::Direct {
                    declared_object_refs: Vec::new(),
                    body: CanonicalActionBody::Timer {
                        timer: TimerOperation::Schedule {
                            timer_kind: 1,
                            timer_scope_borsh: encode(&(slot, voting, waking)).map_err(input)?,
                            deadline_kind: DeadlineKind::Absolute,
                            deadline_value_ms: if waking {
                                at
                            } else {
                                at.checked_add(crate::params::CLOSED_MILLISECOND_MS).ok_or(
                                    EngineError::Arithmetic("Guppy closed millisecond deadline"),
                                )?
                            },
                        },
                    },
                });
            }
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
        let peer = self
            .codec
            .domain()
            .members
            .iter()
            .position(|m| (*m == self.local) == local_first)
            .unwrap_or(0);
        let retry_at = self
            .codec
            .params
            .fetch_retry_at(self.now)
            .ok_or(EngineError::Arithmetic("Guppy fetch retry"))?;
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
                .ok_or(EngineError::Arithmetic("Guppy fetch retry"))?;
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
                    .ok_or(EngineError::Arithmetic("Guppy fetch timer"))?;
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
        let queued = self.protocol.queued_dependencies();
        let retired = self
            .fetches
            .iter()
            .filter_map(|(id, fetch)| {
                (matches!(fetch.selector, SyncObjectSelector::ProtocolObject { .. })
                    && !missing.contains(id)
                    && !queued.contains(id))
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
        Ok(())
    }
    fn data_available(
        &mut self,
        now: u64,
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
            } if *protocol_object_kind == crate::BLOCK => {
                let Some(object) = objects.iter().find(|o| {
                    o.object_ref.object_id == *object_id
                        && o.object_ref.object_kind == ActionObjectKind::ProtocolObject
                }) else {
                    return Ok(());
                };
                if self
                    .codec
                    .identify_protocol_object(*object_id, &object.canonical_bytes)
                    .is_err()
                {
                    return Ok(());
                }
                self.remove_fetch(id);
                let block: Block = decode(&object.canonical_bytes, limit).map_err(input)?;
                self.reject_proposal_target(*object_id, block.slot);
                if !self.protocol.missing_blocks().contains(object_id)
                    && !self.protocol.queued_dependencies().contains(object_id)
                {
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
                    return Err(input("Guppy fetched header identity mismatch"));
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
                "Guppy application delivery is not a contiguous prefix".into(),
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
            return Err(input("Guppy finalized header projection"));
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

impl ConsensusEngine for Engine {
    fn observes_validation_availability(&self) -> bool {
        true
    }

    fn on_event_with_admission(
        &mut self,
        _event: EngineEvent,
        _admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        Err(input("Guppy requires host event timestamps"))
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
        *self = next;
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
        if kind != crate::BLOCK {
            return Ok(None);
        }
        self.protocol
            .block(id)
            .map(|b| encode(b).map_err(input))
            .transpose()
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
            .ok_or_else(|| input("Guppy needs a validated absolute schedule"))?;
        if observed.schedule_origin_unix_ms != self.codec.params.schedule_origin_unix_ms
            || observed.view_period_ms != self.codec.params.delta_ms * 2
            || runtime.boot_id != self.runtime.boot_id
        {
            return Err(input("Guppy schedule/boot identity changed"));
        }
        self.protocol.debug_diagnostics = runtime.inspect_full_state;
        self.runtime = runtime;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn synced_ancestry_progresses_at_full_quota_and_unneeded_fetches_retire() {
    use crate::Authentication;
    use types::ActionObjectRef;

    let (context, keys) = crate::tests::fixture();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let mut engine = factory
        .create_engine(
            crate::tests::runtime(),
            crate::tests::bootstrap(&factory.bundle),
        )
        .unwrap();
    engine
        .apply_protocol(
            1000,
            Event::Wake {
                slot: 1,
                ingress_complete: false,
            },
        )
        .unwrap();
    let auth = engine.codec.authentication.clone();
    let mut parent = Hash32(engine.codec.genesis_block.0);
    let mut parent_value = engine.codec.genesis_block;
    let mut chain = Vec::new();
    for height in 1..=3 {
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                height,
                parent,
                BlockValue {
                    block_id: BlockId([220 + u8::try_from(height).unwrap(); 32]),
                    parent_block_id: parent_value,
                    height,
                },
            )
            .unwrap();
        parent = Authentication::block_id(&block).unwrap();
        parent_value = block.value.block_id;
        chain.push((parent, block));
    }
    for index in 0..128_u32 {
        let mut target = [225; 32];
        target[..4].copy_from_slice(&index.to_le_bytes());
        let target = if index == 0 { parent } else { Hash32(target) };
        let vote = auth.sign_vote(&keys[1], NodeId(2), 3, target).unwrap();
        engine
            .apply_protocol(
                1000,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: 1000,
                },
            )
            .unwrap();
    }
    // A no-longer-needed response must retire even when its signer has no quota.
    let unneeded = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(engine.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([226; 32]),
                parent_block_id: engine.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let unneeded_id = Authentication::block_id(&unneeded).unwrap();
    chain.push((unneeded_id, unneeded));
    for (id, block) in chain.into_iter().rev() {
        let selector = SyncObjectSelector::ProtocolObject {
            protocol_object_kind: crate::BLOCK,
            object_id: id,
        };
        let mut transition = EngineTransition::empty();
        engine
            .request_fetch(id, selector.clone(), &mut transition)
            .unwrap();
        assert!(engine.fetches.contains_key(&id));
        let object = consensus_api::AvailableObject {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::ProtocolObject,
                object_id: id,
            },
            canonical_bytes: encode(&block).unwrap(),
        };
        engine.data_available(1000, &selector, &[object]).unwrap();
        assert!(!engine.fetches.contains_key(&id));
    }
    assert!(!engine.protocol.missing_blocks().contains(&unneeded_id));
    assert_eq!(engine.queued_validations.len(), 1);
    assert_eq!(engine.queued_validations[0].1.value.height, 1);
    let mut transition = EngineTransition::empty();
    engine
        .request_fetch(
            unneeded_id,
            SyncObjectSelector::ProtocolObject {
                protocol_object_kind: crate::BLOCK,
                object_id: unneeded_id,
            },
            &mut transition,
        )
        .unwrap();
    let application_id = Hash32([227; 32]);
    engine
        .request_fetch(
            application_id,
            SyncObjectSelector::Block {
                block_id: BlockId(application_id.0),
            },
            &mut transition,
        )
        .unwrap();
    engine.fetch_dependencies(&mut transition).unwrap();
    assert!(!engine.fetches.contains_key(&unneeded_id));
    assert!(
        engine
            .fetch_deadlines
            .iter()
            .all(|(_, id)| *id != unneeded_id)
    );
    assert!(engine.fetches.contains_key(&application_id));
}

#[cfg(test)]
#[test]
fn control_messages_bypass_backlog_and_retries_keep_their_class() {
    let (context, keys) = crate::tests::fixture();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let mut engine = factory
        .create_engine(
            crate::tests::runtime(),
            crate::tests::bootstrap(&factory.bundle),
        )
        .unwrap();
    engine
        .protocol
        .apply(
            1000,
            Event::Wake {
                slot: 1,
                ingress_complete: true,
            },
        )
        .unwrap();
    let root = engine.codec.genesis_block;
    for marker in 1..=4 {
        let block = engine
            .codec
            .authentication
            .sign_block(
                &keys[0],
                NodeId(1),
                2,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([marker; 32]),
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
        let vote = engine
            .codec
            .authentication
            .sign_vote(&keys[0], NodeId(1), slot, Hash32(root.0))
            .unwrap();
        engine
            .control_outbox
            .push(Outbound::Broadcast(Arc::new(Payload::Vote(vote))));
    }
    let mut transition = EngineTransition::empty();
    engine.drain_effects(1100, true, &mut transition).unwrap();
    let kinds = transition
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
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [vec![crate::VOTE; 18], vec![crate::BLOCK; 6]].concat()
    );
    assert_eq!((engine.control_outbox.len(), engine.outbox.len()), (6, 2));
    let (&(recipient, id), _) = engine.sends.iter().find(|(_, send)| send.priority).unwrap();
    let feedback = EngineEvent {
        lifecycle_generation: 1,
        body: EngineEventBody::TransportFeedback {
            source_action_id: types::ActionId([1; 32]),
            recipient,
            message_id: Some(types::MessageId(id.0)),
            outcome: 3,
        },
    };
    let timing = EngineEventTiming {
        received_unix_ms: 1100,
        observed_unix_ms: 1100,
        ingress_closed_through_unix_ms: Some(1100),
    };
    assert!(
        engine
            .on_event_with_timing(feedback.clone(), timing, &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(engine.control_send_retries.is_empty());
    assert!(engine.sends.contains_key(&(recipient, id)));
    engine
        .on_event_with_timing(feedback, timing, &mut |_, _| true)
        .unwrap()
        .unwrap();
    assert_eq!(engine.control_send_retries.len(), 1);
    engine.protocol.apply(1100, Event::Sleep).unwrap();
    let mut asleep = EngineTransition::empty();
    engine.drain_effects(1101, true, &mut asleep).unwrap();
    assert_eq!(asleep.action_intents, [] as [EngineActionIntent; 0]);
    assert_eq!(engine.control_send_retries.len(), 1);
}

#[cfg(test)]
#[test]
fn continuation_survives_sleep_and_shares_exact_send_retries() {
    for fires_asleep in [false, true] {
        let (context, keys) = crate::tests::fixture();
        let mut factory = Factory::new(NodeId(1), context).unwrap();
        factory.bind_threshold_share(keys[0].clone()).unwrap();
        let mut engine = factory
            .create_engine(
                crate::tests::runtime(),
                crate::tests::bootstrap(&factory.bundle),
            )
            .unwrap();
        engine
            .protocol
            .apply(
                1000,
                Event::Wake {
                    slot: 1,
                    ingress_complete: true,
                },
            )
            .unwrap();
        for slot in 1..=16 {
            let vote = engine
                .codec
                .authentication
                .sign_vote(
                    &keys[0],
                    NodeId(1),
                    slot,
                    Hash32(engine.codec.genesis_block.0),
                )
                .unwrap();
            engine
                .control_outbox
                .push(Outbound::Broadcast(Arc::new(Payload::Vote(vote))));
        }
        let timer_event = |serial: u64| EngineEvent {
            lifecycle_generation: 1,
            body: EngineEventBody::TimerFired {
                timer_token: types::TimerToken([3; 32]),
                source_action_id: types::ActionId([3; 32]),
                timer_kind: 2,
                timer_scope_borsh: serial.to_le_bytes().to_vec(),
            },
        };
        let timing = |now| EngineEventTiming {
            received_unix_ms: now,
            observed_unix_ms: now,
            ingress_closed_through_unix_ms: Some(now),
        };
        let mut deferred = EngineTransition::empty();
        engine.drain_effects(1000, false, &mut deferred).unwrap();
        let pending = engine.continuation_timer.unwrap();
        engine.protocol.apply(1000, Event::Sleep).unwrap();
        assert_eq!(engine.continuation_timer, Some(pending));
        if fires_asleep {
            let asleep = engine
                .on_event_with_timing(timer_event(pending.0), timing(1001), &mut |_, _| true)
                .unwrap()
                .unwrap();
            assert_eq!(asleep.action_intents, [] as [EngineActionIntent; 0]);
            assert!(engine.continuation_timer.is_none());
        }
        assert_eq!(engine.control_outbox.len(), 16);
        engine
            .protocol
            .apply(
                1400,
                Event::Wake {
                    slot: 3,
                    ingress_complete: true,
                },
            )
            .unwrap();
        let mut woke = EngineTransition::empty();
        engine.drain_effects(1400, false, &mut woke).unwrap();
        assert_eq!(woke.action_intents.len(), usize::from(fires_asleep));
        let current = engine.continuation_timer.unwrap();
        assert!(
            engine
                .on_event_with_timing(timer_event(current.0), timing(1401), &mut |_, _| false)
                .unwrap()
                .is_none()
        );
        assert_eq!(engine.continuation_timer, Some(current));
        assert_eq!(engine.control_outbox.len(), 16);
        engine
            .on_event_with_timing(timer_event(current.0), timing(1401), &mut |_, _| true)
            .unwrap()
            .unwrap();
        let next = engine.continuation_timer.unwrap();
        assert_eq!(next.1, 1402);
        let (&(recipient, id), send) = engine.sends.iter().next().unwrap();
        let original = send.intent.clone();
        let feedback = EngineEvent {
            lifecycle_generation: 1,
            body: EngineEventBody::TransportFeedback {
                source_action_id: types::ActionId([4; 32]),
                recipient,
                message_id: Some(types::MessageId(id.0)),
                outcome: 3,
            },
        };
        assert!(
            engine
                .on_event_with_timing(feedback.clone(), timing(1401), &mut |_, _| false)
                .unwrap()
                .is_none()
        );
        assert!(engine.control_send_retries.is_empty());
        let accepted = engine
            .on_event_with_timing(feedback, timing(1401), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(
            accepted.action_intents.is_empty(),
            "retry shares the owned continuation"
        );
        assert_eq!(engine.control_send_retries.len(), 1);
        assert_eq!(engine.continuation_timer, Some(next));
        let stale = engine
            .on_event_with_timing(timer_event(current.0), timing(1401), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert_eq!(stale.action_intents, [] as [EngineActionIntent; 0]);
        assert_eq!(engine.continuation_timer, Some(next));
        let retry = engine
            .on_event_with_timing(timer_event(next.0), timing(1402), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(retry.action_intents.contains(&original));
        assert!(engine.control_send_retries.is_empty());
        let last = engine.continuation_timer.unwrap();
        engine
            .on_event_with_timing(timer_event(last.0), timing(1403), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(engine.control_outbox.is_empty());
        assert!(engine.continuation_timer.is_none());
        engine.sends.get_mut(&(recipient, id)).unwrap().failures = 6;
        let delayed_feedback = EngineEvent {
            lifecycle_generation: 1,
            body: EngineEventBody::TransportFeedback {
                source_action_id: types::ActionId([5; 32]),
                recipient,
                message_id: Some(types::MessageId(id.0)),
                outcome: 3,
            },
        };
        engine
            .on_event_with_timing(delayed_feedback, timing(1403), &mut |_, _| true)
            .unwrap()
            .unwrap();
        let delayed = engine.continuation_timer.unwrap();
        assert_eq!(delayed.1, 1467);
        let fresh = engine
            .codec
            .authentication
            .sign_vote(&keys[1], NodeId(2), 3, Hash32(engine.codec.genesis_block.0))
            .unwrap();
        engine
            .apply_protocol(
                1404,
                Event::Receive {
                    payload: Payload::Vote(fresh),
                    arrival_ms: 1404,
                },
            )
            .unwrap();
        let mut preempted = EngineTransition::empty();
        engine.drain_effects(1404, false, &mut preempted).unwrap();
        let earlier = engine.continuation_timer.unwrap();
        assert_eq!(earlier.1, 1405);
        assert_ne!(earlier.0, delayed.0);
        assert_eq!(preempted.action_intents.len(), 1);
        let stale = engine
            .on_event_with_timing(timer_event(delayed.0), timing(1467), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert_eq!(stale.action_intents, [] as [EngineActionIntent; 0]);
        assert_eq!(engine.continuation_timer, Some(earlier));
        let resumed = engine
            .on_event_with_timing(timer_event(earlier.0), timing(1467), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(resumed.action_intents.contains(&original));
        assert!(engine.control_send_retries.is_empty());
        assert!(engine.continuation_timer.is_none());
    }
}
