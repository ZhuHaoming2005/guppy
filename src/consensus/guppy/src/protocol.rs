//! Direct transcription of docs/consensus/guppy.md. Time and application
//! validation are explicit inputs; no wall clock, transport or storage is read.
use crate::{Authentication, Block, Params, Payload, Proposal, Ready, Vote};
use consensus_api::{CandidateMap, CandidateSet, CandidateVec, EngineError};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use types::{BlockValue, Hash32, NodeId};

#[allow(clippy::needless_pass_by_value)]
fn input(error: impl ToString) -> EngineError {
    EngineError::InvalidInput(error.to_string())
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// Delivery time is retained even if processing waits for wake/dependencies.
    Receive {
        payload: Payload,
        arrival_ms: u64,
    },
    Sleep,
    /// Must occur at the beginning of an odd slot, before other handlers.
    Wake {
        slot: u64,
        ingress_complete: bool,
    },
    /// The host has dispatched every ingress available at the pending deadline.
    IngressDrained,
    Slot {
        slot: u64,
        ingress_complete: bool,
    },
    VoteDeadline {
        slot: u64,
        ingress_complete: bool,
    },
    /// Completion of the exact emitted block validation request.
    Validated {
        block: Hash32,
        valid: bool,
    },
    /// Whether the exact requested validation has all inputs for execution.
    ValidationAvailability {
        block: Hash32,
        available: bool,
    },
    /// Completion of the exact emitted proposal build request.
    Built {
        slot: u64,
        parent: Hash32,
        value: BlockValue,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalizationRule {
    Depth,
    EvenCertificate,
    ReadyMajority,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Broadcast(Payload),
    ValidateBlock {
        id: Hash32,
        block: Block,
    },
    Build {
        slot: u64,
        parent: Hash32,
        parent_value: BlockValue,
    },
    Finalize {
        id: Hash32,
        block: Block,
        rule: FinalizationRule,
    },
}

#[derive(Clone, Debug)]
struct WaitingBlock {
    block: Block,
    validation_requested: bool,
    validation_available: bool,
}

#[derive(Clone, Debug)]
struct WaitingMessage {
    payload: Payload,
    arrival_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct PendingTurn {
    slot: u64,
    cutoff: u64,
    expires: u64,
    voting: bool,
    waking: bool,
    ingress_complete: bool,
}

/// Sleep retains this state and queues incoming messages.
/// Process restart does not restore private protocol state.
#[derive(Clone, Debug)]
pub struct Protocol {
    pub(crate) debug_diagnostics: bool,
    params: Params,
    authentication: Arc<Authentication>,
    key: crypto::ThresholdSecretShare,
    local: NodeId,
    quorum: usize,
    genesis: Hash32,
    genesis_value: BlockValue,
    now: u64,
    #[cfg(test)]
    ancestor_steps: std::cell::Cell<usize>,
    slot: u64,
    awake: bool,
    pending_turn: Option<PendingTurn>,
    entered: CandidateSet<u64>,
    voted: CandidateSet<u64>,
    buffer: CandidateMap<Hash32, Block>,
    slot_blocks: CandidateMap<(u64, Hash32, Hash32), ()>,
    tree: CandidateSet<Hash32>,
    votes: CandidateMap<(u64, NodeId, Hash32), Vote>,
    even_votes: CandidateMap<(u64, NodeId, Hash32), Vote>,
    ready: CandidateMap<(u64, NodeId, Option<Hash32>), Ready>,
    eligible: CandidateMap<u64, CandidateMap<Arc<[u8]>, Proposal>>,
    waiting_blocks: CandidateMap<Hash32, WaitingBlock>,
    waiting_messages: CandidateMap<Hash32, WaitingMessage>,
    sleeping_messages: CandidateMap<Hash32, WaitingMessage>,
    proposal_dependencies: CandidateSet<Hash32>,
    sleeping_validations: CandidateVec<(Hash32, bool)>,
    forwarded_blocks: CandidateSet<Hash32>,
    forwarded_votes: CandidateSet<(u64, NodeId, Hash32)>,
    finalized: CandidateSet<Hash32>,
    finalized_head: Hash32,
    canonical: Arc<[Hash32]>,
    build: Option<(u64, Hash32, Arc<[Vote]>)>,
    finalized_counts: [u64; 3],
    late_builds: u64,
    automatic_sleeps: u64,
}

impl Protocol {
    /// # Errors
    /// Rejects inconsistent parameters, identity, quorum or genesis.
    pub fn new(
        params: Params,
        authentication: Arc<Authentication>,
        key: crypto::ThresholdSecretShare,
        local: NodeId,
        f: u32,
        genesis: Hash32,
        genesis_value: BlockValue,
    ) -> Result<Self, EngineError> {
        let n = u32::try_from(authentication.members().len()).map_err(input)?;
        params.validate_for(n, f, 0).map_err(input)?;
        authentication.check_secret(local, &key).map_err(input)?;
        if genesis.is_zero() || genesis_value.height != 0 || genesis_value.block_id.is_zero() {
            return Err(input("invalid Guppy genesis"));
        }
        Ok(Self {
            debug_diagnostics: false,
            quorum: usize::try_from(Params::quorum(n, f)).map_err(input)?,
            params,
            authentication,
            key,
            local,
            genesis,
            genesis_value,
            now: 0,
            #[cfg(test)]
            ancestor_steps: std::cell::Cell::new(0),
            slot: 0,
            awake: false,
            pending_turn: None,
            entered: CandidateSet::new(),
            voted: CandidateSet::new(),
            buffer: CandidateMap::new(),
            slot_blocks: CandidateMap::new(),
            tree: CandidateSet::from(vec![genesis]),
            votes: CandidateMap::new(),
            even_votes: CandidateMap::new(),
            ready: CandidateMap::new(),
            eligible: CandidateMap::new(),
            waiting_blocks: CandidateMap::new(),
            waiting_messages: CandidateMap::new(),
            sleeping_messages: CandidateMap::new(),
            proposal_dependencies: CandidateSet::new(),
            sleeping_validations: CandidateVec::new(),
            forwarded_blocks: CandidateSet::new(),
            forwarded_votes: CandidateSet::new(),
            finalized: CandidateSet::from(vec![genesis]),
            finalized_head: genesis,
            canonical: Arc::from([genesis]),
            build: None,
            finalized_counts: [0; 3],
            late_builds: 0,
            automatic_sleeps: 0,
        })
    }

    #[must_use]
    pub const fn slot(&self) -> u64 {
        self.slot
    }
    #[must_use]
    pub const fn awake(&self) -> bool {
        self.awake
    }
    #[must_use]
    pub(crate) fn participating(&self) -> bool {
        self.awake && !self.pending_turn.is_some_and(|turn| turn.waking)
    }
    #[must_use]
    pub(crate) fn pending_deadline(&self) -> Option<(u64, u64)> {
        self.pending_turn.map(|turn| (turn.cutoff, turn.expires))
    }
    #[must_use]
    pub(crate) fn ingress_pending(&self) -> bool {
        self.pending_turn.is_some_and(|turn| !turn.ingress_complete)
    }
    #[must_use]
    pub fn block(&self, id: Hash32) -> Option<&Block> {
        self.buffer.get(&id)
    }
    #[must_use]
    pub fn blocks(&self) -> &CandidateMap<Hash32, Block> {
        &self.buffer
    }
    #[must_use]
    pub fn canonical(&self) -> &[Hash32] {
        &self.canonical
    }
    #[must_use]
    pub const fn finalized_head(&self) -> Hash32 {
        self.finalized_head
    }
    #[must_use]
    pub fn is_finalized(&self, id: Hash32) -> bool {
        self.finalized.contains(&id)
    }

    #[must_use]
    pub fn missing_blocks(&self) -> BTreeSet<Hash32> {
        let mut missing = self
            .waiting_blocks
            .values()
            .map(|b| b.block.parent)
            .collect::<BTreeSet<_>>();
        missing.extend(self.proposal_dependencies.iter().copied());
        for message in self.waiting_messages.values() {
            if let Some(block) = message.payload.block() {
                missing.insert(block.parent);
            }
            match &message.payload {
                Payload::Vote(v) => {
                    missing.insert(v.target);
                }
                Payload::Propose(p) => {
                    missing.extend(p.evidence.iter().map(|v| v.target));
                }
                _ => {}
            }
        }
        missing.retain(|id| self.value(*id).is_none() && !self.waiting_blocks.contains_key(id));
        missing
    }

    pub(crate) fn queued_dependencies(&self) -> BTreeSet<Hash32> {
        let mut dependencies = BTreeSet::new();
        for message in self.sleeping_messages.values() {
            if let Some(block) = message.payload.block() {
                dependencies.insert(block.parent);
            }
            match &message.payload {
                Payload::Vote(vote) => {
                    dependencies.insert(vote.target);
                }
                Payload::Propose(proposal) => {
                    dependencies.extend(proposal.evidence.iter().map(|vote| vote.target));
                }
                _ => {}
            }
        }
        dependencies
            .retain(|id| self.value(*id).is_none() && !self.waiting_blocks.contains_key(id));
        dependencies
    }

    pub(crate) fn set_proposal_dependencies(&mut self, dependencies: CandidateSet<Hash32>) {
        self.proposal_dependencies = dependencies;
    }

    pub(crate) fn proposal_votes_ready(&self, votes: &[Vote]) -> Option<bool> {
        let mut ready = true;
        for vote in votes {
            match self.block_slot(vote.target) {
                Some(slot) if slot > vote.slot => return Some(false),
                Some(_) => {}
                None => ready = false,
            }
        }
        ready.then_some(true)
    }

    /// Transactional event application. Rejected output admission also rolls back
    /// forwarding markers, pending dependencies, time and finalization.
    /// # Errors
    /// Rejects invalid input/time or a conflicting finalized branch.
    pub fn apply(&mut self, now: u64, event: Event) -> Result<Vec<Effect>, EngineError> {
        self.apply_with_admission(now, event, &mut |_| true)
            .and_then(|result| result.ok_or_else(|| input("unconditional admission failed")))
    }

    /// # Errors
    /// Same transactional errors as `apply`.
    pub fn apply_with_admission(
        &mut self,
        now: u64,
        event: Event,
        admit: &mut dyn FnMut(&[Effect]) -> bool,
    ) -> Result<Option<Vec<Effect>>, EngineError> {
        let mut next = self.clone();
        let effects = next.apply_candidate(now, event)?;
        if !admit(&effects) {
            return Ok(None);
        }
        *self = next;
        Ok(Some(effects))
    }

    /// The host adapter already owns an isolated candidate for the whole turn.
    pub(crate) fn apply_candidate(
        &mut self,
        now: u64,
        event: Event,
    ) -> Result<Vec<Effect>, EngineError> {
        if now < self.now {
            return Err(input("Guppy clock moved backwards"));
        }
        self.now = now;
        let mut effects = Vec::new();
        self.handle(event, &mut effects)?;
        Ok(effects)
    }

    fn handle(&mut self, event: Event, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        if self
            .pending_turn
            .is_some_and(|turn| self.now > turn.expires)
        {
            self.awake = false;
            self.pending_turn = None;
            self.build = None;
        }
        match event {
            Event::Sleep => {
                self.awake = false;
                self.pending_turn = None;
                self.build = None;
            }
            Event::Wake {
                slot,
                ingress_complete,
            } => self.enter(slot, true, ingress_complete, out)?,
            Event::IngressDrained => {
                if let Some(turn) = &mut self.pending_turn {
                    turn.ingress_complete = true;
                    self.finish_turn(out)?;
                }
            }
            Event::Slot {
                slot,
                ingress_complete,
            } => self.enter(slot, false, ingress_complete, out)?,
            Event::VoteDeadline {
                slot,
                ingress_complete,
            } => self.begin_vote(slot, ingress_complete, out)?,
            Event::Receive {
                payload,
                arrival_ms,
            } => {
                if arrival_ms > self.now {
                    return Err(input("message arrives in the future"));
                }
                self.check_pending_capacity(&payload, arrival_ms)?;
                let message = WaitingMessage {
                    payload,
                    arrival_ms,
                };
                if self.awake
                    && self
                        .pending_turn
                        .is_none_or(|turn| arrival_ms <= turn.cutoff)
                {
                    self.receive(message, out)?;
                    self.resume(out)?;
                    self.finish_turn(out)?;
                } else {
                    Self::queue_message(&mut self.sleeping_messages, message)?;
                }
            }
            Event::Validated { block, valid } => {
                if self.awake {
                    self.validated(block, valid, out);
                    self.resume(out)?;
                    self.finish_turn(out)?;
                } else {
                    self.sleeping_validations.push((block, valid));
                }
            }
            Event::ValidationAvailability { block, available } => {
                if let Some(waiting) = self.waiting_blocks.get_mut(&block)
                    && waiting.validation_requested
                {
                    waiting.validation_available = available;
                    if self.awake {
                        self.finish_turn(out)?;
                    }
                }
            }
            Event::Built {
                slot,
                parent,
                value,
            } => self.built(slot, parent, value, out)?,
        }
        Ok(())
    }

    pub(crate) fn record_automatic_sleep(&mut self) {
        if !self.debug_diagnostics {
            return;
        }
        self.automatic_sleeps = self.automatic_sleeps.saturating_add(1);
        self.log_slot("automatic_sleep");
    }

    pub(crate) fn log_slot(&self, event: &'static str) {
        if !self.debug_diagnostics
            || !tracing::enabled!(target: "debug_diagnostics", tracing::Level::DEBUG)
        {
            return;
        }
        let votes_by_target = self.votes_by_target();
        tracing::debug!(target: "debug_diagnostics", event, node = self.local.0,
            slot = self.slot, now_ms = self.now, awake = self.awake,
            eligible_proposals = self.eligible.get(&self.slot).map_or(0, CandidateMap::len),
            voted = self.voted.contains(&self.slot), ?votes_by_target, quorum = self.quorum,
            waiting_blocks = self.waiting_blocks.len(), waiting_messages = self.waiting_messages.len(),
            ingress_pending = self.ingress_pending(), pending_turn = ?self.pending_turn,
            finalized_head = ?self.finalized_head,
            depth_finalized = self.finalized_counts[0], even_finalized = self.finalized_counts[1],
            ready_finalized = self.finalized_counts[2], late_builds = self.late_builds,
            automatic_sleeps = self.automatic_sleeps);
    }

    fn boundary(&self, slot: u64) -> Result<u64, EngineError> {
        self.params
            .boundary(slot)
            .ok_or(EngineError::Arithmetic("Guppy slot boundary"))
    }
    fn deadline(&self, slot: u64) -> Result<u64, EngineError> {
        self.params
            .deadline(slot)
            .ok_or(EngineError::Arithmetic("Guppy voting deadline"))
    }

    fn enter(
        &mut self,
        slot: u64,
        waking: bool,
        ingress_complete: bool,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        if self.entered.contains(&slot) {
            return Ok(());
        }
        if self.pending_turn.is_some()
            || self.now != self.boundary(slot)?
            || slot <= self.slot
            || (waking && (self.awake || slot.is_multiple_of(2)))
            || (!waking
                && (!self.awake
                    || slot
                        != self
                            .slot
                            .checked_add(1)
                            .ok_or(EngineError::Arithmetic("next slot"))?))
        {
            return Err(input(
                "Guppy slot entry requires its exact boundary; wake only at odd slots",
            ));
        }
        self.log_slot("slot_end");
        self.awake = true;
        self.slot = if waking { slot } else { slot - 1 };
        self.pending_turn = Some(PendingTurn {
            slot,
            cutoff: self.boundary(slot)?,
            expires: self.deadline(slot)?,
            voting: false,
            waking,
            ingress_complete,
        });
        let even = self.slot - self.slot % 2;
        self.even_votes.retain(|(q, _, _), _| *q == even);
        for (id, message) in &std::mem::take(&mut self.sleeping_messages) {
            // A malformed peer message terminates only its own reception handler.
            if message.arrival_ms <= self.boundary(slot)? {
                self.receive(message.clone(), out)?;
            } else {
                self.sleeping_messages.insert_discard(*id, message.clone());
            }
        }
        for (id, valid) in std::mem::take(&mut self.sleeping_validations) {
            self.validated(id, valid, out);
        }
        self.resume(out)?;
        self.build = None;
        self.finish_turn(out)
    }

    fn finish_turn(&mut self, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        let Some(turn) = self.pending_turn else {
            return Ok(());
        };
        if !turn.ingress_complete
            || self
                .waiting_blocks
                .values()
                .any(|block| block.validation_requested && block.validation_available)
        {
            return Ok(());
        }
        // PROCESS_AVAILABLE must finish enabled block handlers before READY
        // confirmation and fork choice. Validating a parent can enable another
        // buffered child's validation. Missing parents remain suspended handlers;
        // they do not make an arbitrary unavailable dependency a global barrier.
        self.pending_turn = None;
        self.slot = turn.slot;
        if turn.voting {
            self.vote_deadline(turn.slot, out)?;
        } else {
            self.finish_entry(turn.slot, out)?;
        }
        // Later arrivals cannot change this timed turn's READY denominator,
        // winner or parent. Resume them only after its protocol actions.
        for message in std::mem::take(&mut self.sleeping_messages).values() {
            self.receive(message.clone(), out)?;
        }
        self.resume(out)
    }

    fn finish_entry(&mut self, slot: u64, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        self.entered.insert(slot);
        let (parent, evidence) = if slot.is_multiple_of(2) {
            let evidence = self.even_votes.values().cloned().collect::<Vec<_>>();
            self.add_votes(&evidence, out)?;
            let head = self.fork_choice(slot - 2, out)?;
            let previous = self.unique_winner(slot - 1);
            let parent = previous
                .filter(|id| self.extends(head, *id))
                .unwrap_or(head);
            self.even_votes.clear();
            let target = previous
                .filter(|id| self.certified(slot - 1, *id))
                .and_then(|id| self.buffer.get(&id).cloned());
            let ready = self
                .authentication
                .sign_ready(&self.key, self.local, slot - 1, target)
                .map_err(input)?;
            self.broadcast(Payload::Ready(ready), out)?;
            (parent, evidence)
        } else {
            if let Some(previous_slot) = slot.checked_sub(2)
                && let Some(winner) = self.unique_winner(previous_slot)
            {
                let mut senders = BTreeSet::new();
                let mut supporting = BTreeSet::new();
                for ((_, sender, target), _) in self.ready.range(
                    (previous_slot, NodeId(0), None)
                        ..=(previous_slot, NodeId(u32::MAX), Some(Hash32([255; 32]))),
                ) {
                    senders.insert(*sender);
                    if *target == Some(winner) {
                        supporting.insert(*sender);
                    }
                }
                if supporting.len() > senders.len() / 2 {
                    self.finalize(winner, FinalizationRule::ReadyMajority, out)?;
                }
            }
            (self.fork_choice(slot - 1, out)?, Vec::new())
        };
        self.build = Some((slot, parent, evidence.into()));
        out.push(Effect::Build {
            slot,
            parent,
            parent_value: self
                .value(parent)
                .expect("fork-choice parent in Buffer")
                .clone(),
        });
        Ok(())
    }

    fn value(&self, id: Hash32) -> Option<&BlockValue> {
        if id == self.genesis {
            Some(&self.genesis_value)
        } else {
            self.buffer.get(&id).map(|b| &b.value)
        }
    }
    fn block_slot(&self, id: Hash32) -> Option<u64> {
        if id == self.genesis {
            Some(0)
        } else {
            self.buffer.get(&id).map(|b| b.slot)
        }
    }
    fn valid_child(&self, block: &Block) -> bool {
        self.value(block.parent).is_some_and(|parent| {
            parent.block_id == block.value.parent_block_id
                && parent.height.checked_add(1) == Some(block.value.height)
                && self
                    .block_slot(block.parent)
                    .is_some_and(|q| q < block.slot)
        })
    }

    fn built(
        &mut self,
        slot: u64,
        parent: Hash32,
        value: BlockValue,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        let Some((expected_slot, expected_parent, evidence)) = self.build.clone() else {
            return Ok(());
        };
        if !self.awake || slot != self.slot || slot != expected_slot || parent != expected_parent {
            return Ok(());
        }
        self.build = None;
        if self.now > self.deadline(slot)? {
            if self.debug_diagnostics {
                self.late_builds = self.late_builds.saturating_add(1);
                tracing::debug!(target: "debug_diagnostics", event = "late_build",
                node = self.local.0, slot, now_ms = self.now,
                deadline_ms = self.deadline(slot)?, late_builds = self.late_builds);
            }
            return Ok(());
        }
        let block = self
            .authentication
            .sign_block(&self.key, self.local, slot, parent, value)
            .map_err(input)?;
        if !self.valid_child(&block) {
            return Err(input("proposal build changed parent/height"));
        }
        let id = Authentication::block_id(&block).map_err(input)?;
        self.insert_block(id, block.clone());
        if self.forwarded_blocks.insert(id).is_none() {
            out.push(Effect::Broadcast(Payload::Block(block.clone())));
        }
        let proposal = self
            .authentication
            .sign_proposal(&self.key, block, evidence.to_vec())
            .map_err(input)?;
        self.broadcast(Payload::Propose(proposal), out)?;
        self.resume(out)
    }

    fn broadcast(&mut self, payload: Payload, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        if let Payload::Vote(vote) = &payload {
            // The original broadcast already forwards this local statement.
            self.forwarded_votes
                .insert((vote.slot, vote.sender, vote.target));
        }
        out.push(Effect::Broadcast(payload.clone()));
        self.receive(
            WaitingMessage {
                payload,
                arrival_ms: self.now,
            },
            out,
        )?;
        self.resume(out)
    }

    fn queue_message(
        queue: &mut CandidateMap<Hash32, WaitingMessage>,
        message: WaitingMessage,
    ) -> Result<(), EngineError> {
        let id = crypto::hash_borsh("GUPPY_MESSAGE", &message.payload).map_err(input)?;
        let arrival = message.arrival_ms;
        let queued = queue.entry(id).or_insert(message);
        queued.arrival_ms = queued.arrival_ms.min(arrival);
        Ok(())
    }

    fn check_pending_capacity(
        &self,
        payload: &Payload,
        arrival_ms: u64,
    ) -> Result<(), EngineError> {
        let sender = |payload: &Payload| match payload {
            Payload::Propose(proposal) => proposal.block.proposer,
            Payload::Block(block) => block.proposer,
            Payload::Vote(vote) => vote.sender,
            Payload::Ready(ready) => ready.sender,
        };
        let id = crypto::hash_borsh("GUPPY_MESSAGE", payload).map_err(input)?;
        if self.sleeping_messages.contains_key(&id) || self.waiting_messages.contains_key(&id) {
            return Ok(());
        }
        if let Payload::Block(block) = payload {
            let id = Authentication::block_id(block).map_err(input)?;
            // Accepted receptions must be able to recover their complete ancestry.
            if self.buffer.contains_key(&id)
                || self.proposal_dependencies.contains(&id)
                || self.waiting_blocks.contains_key(&id)
                || self
                    .waiting_blocks
                    .values()
                    .any(|waiting| waiting.block.parent == id)
                || self
                    .waiting_messages
                    .values()
                    .chain(self.sleeping_messages.values())
                    .any(|message| {
                        message
                            .payload
                            .block()
                            .is_some_and(|block| block.parent == id)
                            || match &message.payload {
                                Payload::Vote(vote) => vote.target == id,
                                Payload::Propose(proposal) => {
                                    proposal.evidence.iter().any(|vote| vote.target == id)
                                }
                                _ => false,
                            }
                    })
            {
                return Ok(());
            }
        }
        if self.awake
            && self
                .pending_turn
                .is_none_or(|turn| arrival_ms <= turn.cutoff)
        {
            match payload {
                Payload::Vote(vote) if self.value(vote.target).is_some() => return Ok(()),
                Payload::Propose(proposal)
                    if self.buffer.contains_key(
                        &Authentication::block_id(&proposal.block).map_err(input)?,
                    ) && proposal
                        .evidence
                        .iter()
                        .all(|vote| self.value(vote.target).is_some()) =>
                {
                    return Ok(());
                }
                Payload::Ready(ready)
                    if ready.target.as_ref().is_none_or(|block| {
                        Authentication::block_id(block)
                            .is_ok_and(|id| self.buffer.contains_key(&id))
                    }) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        let limit = self.authentication.members().len().saturating_mul(32);
        // Fixed-size blocks/votes and genesis-bounded frames share a per-signer quota.
        // Accepted sleep traffic is moved without reapplying admission limits.
        let retained = |owner| {
            self.waiting_messages
                .values()
                .chain(self.sleeping_messages.values())
                .filter(|message| sender(&message.payload) == owner)
                .map(|_| ())
                .chain(
                    self.waiting_blocks
                        .values()
                        .filter(|waiting| waiting.block.proposer == owner)
                        .map(|_| ()),
                )
                .take(limit)
                .count()
        };
        if retained(sender(payload)) >= limit {
            return Err(EngineError::IngressBackpressured);
        }
        if let Some(block) = payload.block() {
            let id = Authentication::block_id(block).map_err(input)?;
            if !self.buffer.contains_key(&id)
                && !self.waiting_blocks.contains_key(&id)
                && retained(block.proposer) >= limit
            {
                return Err(EngineError::IngressBackpressured);
            }
        }
        Ok(())
    }

    fn receive(
        &mut self,
        message: WaitingMessage,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        let statement_valid = self.authentication.verify_payload(&message.payload).is_ok();
        if let Some(block) = message.payload.block()
            && (statement_valid || self.authentication.prevalidate_block(block).is_ok())
        {
            let id = Authentication::block_id(block).map_err(input)?;
            if !self.buffer.contains_key(&id) {
                self.waiting_blocks
                    .entry(id)
                    .or_insert_with(|| WaitingBlock {
                        block: block.clone(),
                        validation_requested: false,
                        validation_available: true,
                    });
            }
        }
        // A failed enclosing statement terminates only that handler. Its
        // independently authenticated block still follows validation/forwarding.
        if !statement_valid {
            self.request_validations(out);
            return Ok(());
        }
        match &message.payload {
            Payload::Ready(ready) => {
                let id = ready
                    .target
                    .as_ref()
                    .map(Authentication::block_id)
                    .transpose()
                    .map_err(input)?;
                self.ready
                    .entry((ready.slot, ready.sender, id))
                    .or_insert_with(|| ready.clone());
            }
            Payload::Block(_) => {}
            Payload::Propose(proposal) => {
                let slot = proposal.block.slot;
                if self
                    .params
                    .boundary(slot)
                    .is_some_and(|b| message.arrival_ms >= b)
                    && self
                        .params
                        .deadline(slot)
                        .is_some_and(|d| message.arrival_ms <= d)
                {
                    Self::queue_message(&mut self.waiting_messages, message)?;
                }
            }
            Payload::Vote(_) => Self::queue_message(&mut self.waiting_messages, message)?,
        }
        self.request_validations(out);
        Ok(())
    }

    fn request_validations(&mut self, out: &mut Vec<Effect>) {
        let ids = self.waiting_blocks.keys().copied().collect::<Vec<_>>();
        for id in ids {
            let waiting = &self.waiting_blocks[&id];
            if waiting.validation_requested || self.value(waiting.block.parent).is_none() {
                continue;
            }
            if !self.valid_child(&waiting.block) {
                self.waiting_blocks.remove_discard(&id);
                continue;
            }
            let waiting = self.waiting_blocks.get_mut(&id).expect("pending block");
            waiting.validation_requested = true;
            out.push(Effect::ValidateBlock {
                id,
                block: waiting.block.clone(),
            });
        }
    }

    fn validated(&mut self, id: Hash32, valid: bool, out: &mut Vec<Effect>) {
        if !self
            .waiting_blocks
            .get(&id)
            .is_some_and(|b| b.validation_requested)
        {
            return;
        }
        let waiting = self.waiting_blocks.remove(&id).expect("exact validation");
        if valid && self.valid_child(&waiting.block) {
            self.insert_block(id, waiting.block.clone());
            if self.forwarded_blocks.insert(id).is_none() {
                out.push(Effect::Broadcast(Payload::Block(waiting.block)));
            }
        }
        self.request_validations(out);
    }

    fn valid_vote(&self, vote: &Vote) -> bool {
        self.block_slot(vote.target)
            .is_some_and(|slot| slot <= vote.slot)
    }

    fn resume(&mut self, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        for (message_id, message) in &std::mem::take(&mut self.waiting_messages) {
            match &message.payload {
                Payload::Propose(proposal) => {
                    let id = Authentication::block_id(&proposal.block).map_err(input)?;
                    if self.now > self.deadline(proposal.block.slot)? {
                        continue;
                    }
                    if !self.buffer.contains_key(&id)
                        || proposal
                            .evidence
                            .iter()
                            .any(|v| self.value(v.target).is_none())
                    {
                        self.waiting_messages
                            .insert_discard(*message_id, message.clone());
                        continue;
                    }
                    if proposal.evidence.iter().all(|v| self.valid_vote(v)) {
                        let bytes = borsh::to_vec(proposal).map_err(input)?;
                        self.eligible
                            .entry(proposal.block.slot)
                            .or_default()
                            .insert_discard(bytes.into(), proposal.clone());
                    }
                }
                Payload::Vote(vote) => {
                    if self.value(vote.target).is_none() {
                        self.waiting_messages
                            .insert_discard(*message_id, message.clone());
                        continue;
                    }
                    if !self.valid_vote(vote) {
                        continue;
                    }
                    let coordinate = (vote.slot, vote.sender, vote.target);
                    if self.forwarded_votes.insert(coordinate).is_none() {
                        out.push(Effect::Broadcast(Payload::Vote(vote.clone())));
                    }
                    if vote.slot == self.slot
                        || (vote.slot.checked_add(1) == Some(self.slot)
                            && self.now <= self.deadline(self.slot)?)
                    {
                        self.add_votes(std::slice::from_ref(vote), out)?;
                    }
                    let latest_even = self.slot - self.slot % 2;
                    if vote.slot == latest_even {
                        self.even_votes
                            .entry(coordinate)
                            .or_insert_with(|| vote.clone());
                    }
                }
                Payload::Block(_) | Payload::Ready(_) => {
                    unreachable!("only votes/proposals wait for Buffer")
                }
            }
        }
        Ok(())
    }

    fn add_votes(&mut self, votes: &[Vote], out: &mut Vec<Effect>) -> Result<(), EngineError> {
        for vote in votes {
            let coordinate = (vote.slot, vote.sender, vote.target);
            if self.votes.contains_key(&coordinate) {
                continue;
            }
            self.votes.insert_discard(coordinate, vote.clone());
            let mut head = vote.target;
            while self.tree.insert(head).is_none() {
                head = self.buffer[&head].parent;
            }
        }
        if self.slot.is_multiple_of(2) {
            let mut blocks = self
                .slot_blocks
                .range(Self::slot_range(self.slot))
                .peekable();
            if blocks.peek().is_none() {
                return Ok(());
            }
            let counts = self.votes_by_target();
            let certified = blocks
                .filter_map(|((_, _, id), ())| {
                    (counts.get(id).copied().unwrap_or(0) >= self.quorum).then_some(*id)
                })
                .collect::<Vec<_>>();
            for id in certified {
                self.finalize(id, FinalizationRule::EvenCertificate, out)?;
            }
        }
        Ok(())
    }

    fn votes_by_target(&self) -> BTreeMap<Hash32, usize> {
        let mut counts = BTreeMap::new();
        for ((_, _, target), _) in self.votes.range(
            (self.slot, NodeId(0), Hash32::ZERO)..=(self.slot, NodeId(u32::MAX), Hash32([255; 32])),
        ) {
            *counts.entry(*target).or_default() += 1;
        }
        counts
    }

    #[must_use]
    pub fn certified(&self, slot: u64, target: Hash32) -> bool {
        self.votes
            .range((slot, NodeId(0), Hash32::ZERO)..=(slot, NodeId(u32::MAX), Hash32([255; 32])))
            .filter(|((_, _, id), _)| *id == target)
            .count()
            >= self.quorum
    }

    #[must_use]
    pub fn winners(&self, slot: u64) -> BTreeSet<Hash32> {
        let mut entries = self.slot_blocks.range(Self::slot_range(slot)).rev();
        let Some(((_, best, id), ())) = entries.next() else {
            return BTreeSet::new();
        };
        std::iter::once(*id)
            .chain(
                entries
                    .take_while(|((_, rho, _), ())| rho == best)
                    .map(|((_, _, id), ())| *id),
            )
            .collect()
    }

    fn slot_range(slot: u64) -> std::ops::RangeInclusive<(u64, Hash32, Hash32)> {
        (slot, Hash32::ZERO, Hash32::ZERO)..=(slot, Hash32([255; 32]), Hash32([255; 32]))
    }

    fn insert_block(&mut self, id: Hash32, block: Block) {
        self.slot_blocks
            .insert_discard((block.slot, block.rho, id), ());
        self.buffer.insert_discard(id, block);
    }

    #[must_use]
    pub fn unique_winner(&self, slot: u64) -> Option<Hash32> {
        let winners = self.winners(slot);
        if winners.len() == 1 {
            winners.first().copied()
        } else {
            None
        }
    }

    fn chain(&self, mut head: Hash32) -> Vec<Hash32> {
        let mut chain = vec![head];
        while let Some(block) = self.buffer.get(&head) {
            head = block.parent;
            chain.push(head);
        }
        debug_assert_eq!(head, self.genesis);
        chain.reverse();
        chain
    }

    #[must_use]
    pub fn extends(&self, ancestor: Hash32, mut descendant: Hash32) -> bool {
        let Some(height) = self.value(ancestor).map(|value| value.height) else {
            return false;
        };
        while let Some(block) = self.buffer.get(&descendant) {
            if block.value.height <= height {
                break;
            }
            #[cfg(test)]
            self.ancestor_steps.set(self.ancestor_steps.get() + 1);
            descendant = block.parent;
        }
        descendant == ancestor
    }

    /// Pure GHOST-Eph selection; equivocation excludes that sender completely.
    #[must_use]
    pub fn ghost(&self, slot: u64) -> Hash32 {
        let mut by_sender = BTreeMap::<NodeId, BTreeSet<Hash32>>::new();
        for ((_, sender, target), _) in self
            .votes
            .range((slot, NodeId(0), Hash32::ZERO)..=(slot, NodeId(u32::MAX), Hash32([255; 32])))
        {
            if self.tree.contains(target) {
                by_sender.entry(*sender).or_default().insert(*target);
            }
        }
        let mut pending = BTreeMap::<(u64, Hash32), usize>::new();
        for targets in by_sender.values().filter(|targets| targets.len() == 1) {
            if let Some(&target) = targets.first() {
                let height = self.value(target).map_or(0, |value| value.height);
                *pending.entry((height, target)).or_default() += 1;
            }
        }
        let mut weight = BTreeMap::new();
        // Each eligible sender has one target. Sum descendants before their
        // parent so shared ancestry is walked once, after excluding equivocators.
        while let Some(((_, id), count)) = pending.pop_last() {
            weight.insert(id, count);
            if let Some(block) = self.buffer.get(&id) {
                #[cfg(test)]
                self.ancestor_steps.set(self.ancestor_steps.get() + 1);
                let height = self.value(block.parent).map_or(0, |value| value.height);
                *pending.entry((height, block.parent)).or_default() += count;
            }
        }
        // Only ancestors of this slot's non-equivocating votes have positive
        // weight. Select each parent's best child once, rather than scanning
        // the entire retained tree again at every depth.
        let mut children = BTreeMap::<Hash32, (Hash32, usize)>::new();
        for (id, weight) in weight {
            let Some(block) = self.buffer.get(&id) else {
                continue;
            };
            let best = children.entry(block.parent).or_insert((id, weight));
            if weight > best.1 || (weight == best.1 && id < best.0) {
                *best = (id, weight);
            }
        }
        let mut head = self.genesis;
        while let Some((child, _)) = children.get(&head) {
            head = *child;
        }
        head
    }

    fn fork_choice(&mut self, slot: u64, out: &mut Vec<Effect>) -> Result<Hash32, EngineError> {
        let head = self.ghost(slot);
        self.canonical = self.chain(head).into();
        if let Some(cutoff) = self.slot.checked_sub(self.params.confirmation_depth) {
            let confirmed = self
                .canonical
                .iter()
                .rev()
                .copied()
                .find(|id| self.block_slot(*id).is_some_and(|q| q <= cutoff));
            if let Some(id) = confirmed {
                self.finalize(id, FinalizationRule::Depth, out)?;
            }
        }
        Ok(head)
    }

    fn finalize(
        &mut self,
        head: Hash32,
        rule: FinalizationRule,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        if self.finalized.contains(&head) {
            return Ok(());
        }
        if !self.extends(self.finalized_head, head) {
            let old_chain = self.chain(self.finalized_head);
            let new_chain = self.chain(head);
            let common_ancestor = old_chain
                .iter()
                .zip(&new_chain)
                .take_while(|(old, new)| old == new)
                .last()
                .map_or(self.genesis, |(id, _)| *id);
            self.log_slot("conflicting_finalization");
            return Err(EngineError::SafetyInvariant(format!(
                "Guppy finalized conflicting protocol branches: slot={} rule={rule:?} old_head={:?} new_head={head:?} common_ancestor={common_ancestor:?}",
                self.slot, self.finalized_head,
            )));
        }
        let mut suffix = Vec::new();
        let mut next = head;
        while next != self.finalized_head {
            suffix.push(next);
            #[cfg(test)]
            self.ancestor_steps.set(self.ancestor_steps.get() + 1);
            next = self.buffer[&next].parent;
        }
        for id in suffix.into_iter().rev() {
            if self.finalized.insert(id).is_none() {
                let block = self.buffer[&id].clone();
                if self.debug_diagnostics {
                    let counter = match rule {
                        FinalizationRule::Depth => 0,
                        FinalizationRule::EvenCertificate => 1,
                        FinalizationRule::ReadyMajority => 2,
                    };
                    self.finalized_counts[counter] =
                        self.finalized_counts[counter].saturating_add(1);
                }
                out.push(Effect::Finalize { id, block, rule });
            }
        }
        self.finalized_head = head;
        Ok(())
    }

    fn begin_vote(
        &mut self,
        slot: u64,
        ingress_complete: bool,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        if !self.awake
            || self.slot != slot
            || !self.entered.contains(&slot)
            || self.voted.contains(&slot)
        {
            return Ok(());
        }
        if self.now != self.deadline(slot)? {
            return Err(input("Guppy voting handler requires its exact deadline"));
        }
        if self.pending_turn.is_some() {
            return Err(input("Guppy timed handler is still processing ingress"));
        }
        self.pending_turn = Some(PendingTurn {
            slot,
            cutoff: self.deadline(slot)?,
            expires: self.boundary(
                slot.checked_add(1)
                    .ok_or(EngineError::Arithmetic("next slot"))?,
            )? - 1,
            voting: true,
            waking: false,
            ingress_complete,
        });
        self.resume(out)?;
        self.finish_turn(out)
    }

    fn vote_deadline(&mut self, slot: u64, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        let winners = self.winners(slot);
        let selected = self
            .eligible
            .get(&slot)
            .and_then(|proposals| {
                proposals.values().find(|proposal| {
                    Authentication::block_id(&proposal.block).is_ok_and(|id| winners.contains(&id))
                })
            })
            .cloned();
        let Some(proposal) = selected else {
            if self.debug_diagnostics {
                tracing::debug!(target: "debug_diagnostics", event = "vote_skipped",
                node = self.local.0, slot, reason = "no_eligible_winner");
            }
            return Ok(());
        };
        let head = if slot.is_multiple_of(2) {
            self.add_votes(&proposal.evidence, out)?;
            if self
                .unique_winner(slot - 1)
                .is_some_and(|id| self.certified(slot - 1, id))
            {
                self.fork_choice(slot - 1, out)?
            } else {
                self.fork_choice(slot - 2, out)?
            }
        } else {
            let head = self.fork_choice(slot - 1, out)?;
            if self.block_slot(head) != Some(slot - 1) || !self.certified(slot - 1, head) {
                if self.debug_diagnostics {
                    tracing::debug!(target: "debug_diagnostics", event = "vote_skipped",
                    node = self.local.0, slot, ?head, reason = "previous_slot_not_certified");
                }
                return Ok(());
            }
            head
        };
        let block = Authentication::block_id(&proposal.block).map_err(input)?;
        let target = if self.unique_winner(slot) == Some(block) && self.extends(head, block) {
            block
        } else {
            head
        };
        let vote = self
            .authentication
            .sign_vote(&self.key, self.local, slot, target)
            .map_err(input)?;
        self.voted.insert(slot);
        self.broadcast(Payload::Vote(vote), out)
    }
}

#[cfg(test)]
mod tests;
