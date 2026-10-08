use crate::{Authentication, Block, Params, Payload, Piece, Proposal, Vote};
use consensus_api::{CandidateMap, CandidateSet, EngineError};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use types::{BlockValue, Hash32, NodeId};

#[cfg(test)]
thread_local! {
    pub(crate) static MESSAGE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[allow(clippy::needless_pass_by_value)]
fn input(error: impl ToString) -> EngineError {
    EngineError::InvalidInput(error.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Asleep,
    Dreamy,
    Awake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Phase {
    Propose = 0,
    Vote = 1,
    FastConfirm = 2,
    Confirm = 3,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    Sleep,
    Wake,
    Phase {
        slot: u64,
        phase: Phase,
        ingress_complete: bool,
    },
    IngressDrained,
    Receive {
        payload: Payload,
        arrival_ms: u64,
    },
    // Quarantined transport fragments never enter Buffer, T or forwarding.
    StageFragment {
        id: Hash32,
        pieces: Vec<Piece>,
    },
    ReleaseFragment {
        id: Hash32,
    },
    StageDependency {
        block: Block,
    },
    Validated {
        block: Hash32,
        valid: bool,
    },
    ValidationAvailability {
        block: Hash32,
        available: bool,
    },
    Built {
        slot: u64,
        parent: Hash32,
        value: BlockValue,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalizationRule {
    Depth,
    Fast,
}

#[derive(Clone, Debug)]
pub enum Effect {
    Broadcast(Payload),
    Build {
        slot: u64,
        parent: Hash32,
        parent_value: BlockValue,
    },
    ValidateBlock {
        id: Hash32,
        block: Block,
    },
    Finalize {
        id: Hash32,
        block: Block,
        rule: FinalizationRule,
    },
}

type VoteKey = (u64, NodeId, Hash32);

#[derive(Clone, Debug)]
struct WaitingBlock {
    block: Block,
    requested: bool,
    timed: bool,
}

#[derive(Clone, Debug)]
struct StagedFragment {
    dependencies: CandidateMap<Hash32, u64>,
    rejected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Message {
    payload: Arc<Payload>,
    arrival: u64,
    pending_blocks: Option<CandidateSet<Hash32>>,
}

impl Message {
    fn new(payload: Payload, arrival: u64) -> Self {
        Self {
            payload: Arc::new(payload),
            arrival,
            pending_blocks: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Turn {
    slot: u64,
    phase: Phase,
    cutoff: u64,
    expires: u64,
    ingress_complete: bool,
}

/// T and Buffer are deliberately separate. External validation makes blocks
/// available for dependencies; only the four timed rules merge votes into T.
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
    #[cfg(test)]
    validation_steps: std::cell::Cell<usize>,
    slot: u64,
    mode: Mode,
    pending: Option<Turn>,
    processed: CandidateSet<(u64, Phase)>,
    blocks: CandidateMap<Hash32, Block>,
    buffered_blocks: CandidateSet<Hash32>,
    buffer_votes: CandidateMap<VoteKey, Vote>,
    proposals: CandidateMap<Hash32, Proposal>,
    tree: CandidateSet<Hash32>,
    votes: CandidateMap<VoteKey, Vote>,
    waiting_blocks: CandidateMap<Hash32, WaitingBlock>,
    waiting_children: CandidateMap<Hash32, CandidateSet<Hash32>>,
    missing_parents: CandidateSet<Hash32>,
    ready_validations: CandidateSet<Hash32>,
    available_validations: CandidateSet<Hash32>,
    proposal_waiters: CandidateMap<Hash32, CandidateSet<Hash32>>,
    staged_dependencies: CandidateMap<Hash32, StagedFragment>,
    rejected_blocks: CandidateSet<Hash32>,
    messages: CandidateMap<Hash32, Message>,
    queued: CandidateMap<Hash32, Message>,
    sleeping_validations: CandidateMap<Hash32, bool>,
    relayed: CandidateSet<Hash32>,
    fast: Hash32,
    confirmed: Hash32,
    canonical: Arc<[Hash32]>,
    build: Option<(u64, Hash32, Arc<[Piece]>)>,
}

impl Protocol {
    /// # Errors
    /// Rejects invalid model parameters, identity or genesis.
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
        if genesis.is_zero()
            || genesis_value.height != 0
            || genesis != Hash32(genesis_value.block_id.0)
        {
            return Err(input("invalid Goldfish genesis"));
        }
        Ok(Self {
            debug_diagnostics: false,
            quorum: usize::try_from(params.fast_quorum(n)).map_err(input)?,
            params,
            authentication,
            key,
            local,
            genesis,
            genesis_value,
            now: 0,
            #[cfg(test)]
            ancestor_steps: std::cell::Cell::new(0),
            #[cfg(test)]
            validation_steps: std::cell::Cell::new(0),
            slot: 0,
            mode: Mode::Asleep,
            pending: None,
            processed: CandidateSet::new(),
            blocks: CandidateMap::new(),
            buffered_blocks: CandidateSet::new(),
            buffer_votes: CandidateMap::new(),
            proposals: CandidateMap::new(),
            tree: CandidateSet::from(vec![genesis]),
            votes: CandidateMap::new(),
            waiting_blocks: CandidateMap::new(),
            waiting_children: CandidateMap::new(),
            missing_parents: CandidateSet::new(),
            ready_validations: CandidateSet::new(),
            available_validations: CandidateSet::new(),
            proposal_waiters: CandidateMap::new(),
            staged_dependencies: CandidateMap::new(),
            rejected_blocks: CandidateSet::new(),
            messages: CandidateMap::new(),
            queued: CandidateMap::new(),
            sleeping_validations: CandidateMap::new(),
            relayed: CandidateSet::new(),
            fast: genesis,
            confirmed: genesis,
            canonical: Arc::from([genesis]),
            build: None,
        })
    }
    #[must_use]
    pub const fn slot(&self) -> u64 {
        self.slot
    }
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }
    // Reception and forwarding also run while dreamy.
    pub(crate) fn awake(&self) -> bool {
        self.mode != Mode::Asleep
    }
    pub(crate) fn participating(&self) -> bool {
        self.mode == Mode::Awake
    }
    pub(crate) fn pending_deadline(&self) -> Option<(u64, u64)> {
        self.pending.map(|t| (t.cutoff, t.expires))
    }
    pub(crate) fn ingress_pending(&self) -> bool {
        self.pending.is_some_and(|t| !t.ingress_complete)
    }
    #[must_use]
    pub fn blocks(&self) -> &CandidateMap<Hash32, Block> {
        &self.blocks
    }
    #[must_use]
    pub fn block(&self, id: Hash32) -> Option<&Block> {
        self.blocks.get(&id)
    }
    #[must_use]
    pub const fn finalized_head(&self) -> Hash32 {
        self.confirmed
    }
    #[must_use]
    pub const fn fast_head(&self) -> Hash32 {
        self.fast
    }
    #[must_use]
    pub fn canonical(&self) -> &[Hash32] {
        &self.canonical
    }
    #[must_use]
    pub fn is_finalized(&self, id: Hash32) -> bool {
        self.extends(id, self.confirmed)
    }

    #[must_use]
    pub fn missing_blocks(&self) -> BTreeSet<Hash32> {
        let mut missing = self
            .missing_parents
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let mut received = BTreeSet::new();
        for message in self.messages.values() {
            match message.payload.as_ref() {
                Payload::Block(b) => {
                    missing.insert(b.parent);
                    received.extend(Authentication::block_id(b));
                }
                Payload::Vote(v) => {
                    missing.insert(v.target);
                }
                Payload::Propose(_) => {}
            }
        }
        missing.retain(|id| {
            !self.has_validation_block(*id)
                && !self.waiting_blocks.contains_key(id)
                && !received.contains(id)
        });
        missing.extend(
            self.staged_dependencies
                .values()
                .filter(|fragment| !fragment.rejected)
                .flat_map(|fragment| fragment.dependencies.keys())
                .copied()
                .filter(|id| self.value(*id).is_none() && !self.waiting_blocks.contains_key(id)),
        );
        missing
    }

    fn has_validation_block(&self, id: Hash32) -> bool {
        id == self.genesis || self.buffered_blocks.contains(&id)
    }

    /// # Errors
    /// Rejects invalid clocks/events and conflicting confirmed branches atomically.
    pub fn apply(&mut self, now: u64, event: Event) -> Result<Vec<Effect>, EngineError> {
        self.apply_with_admission(now, event, &mut |_| true)?
            .ok_or_else(|| input("admission failed"))
    }
    /// # Errors
    /// Same errors as `apply`; rejected admission leaves state unchanged.
    pub fn apply_with_admission(
        &mut self,
        now: u64,
        event: Event,
        admit: &mut dyn FnMut(&[Effect]) -> bool,
    ) -> Result<Option<Vec<Effect>>, EngineError> {
        let mut next = self.clone();
        let out = next.apply_candidate(now, event)?;
        if !admit(&out) {
            return Ok(None);
        }
        *self = next;
        Ok(Some(out))
    }
    pub(crate) fn apply_candidate(
        &mut self,
        now: u64,
        event: Event,
    ) -> Result<Vec<Effect>, EngineError> {
        if now < self.now {
            return Err(input("Goldfish clock moved backwards"));
        }
        self.now = now;
        let previous_slot = self.slot;
        self.slot = if now < self.params.schedule_origin_unix_ms {
            0
        } else {
            (now - self.params.schedule_origin_unix_ms) / (4 * self.params.delta_ms) + 1
        };
        if self.slot != previous_slot {
            // Full views are needed only for this slot's leader selection. Their
            // individual pieces and forwarding identities remain retained.
            self.proposals.clear();
        }
        let mut out = Vec::new();
        if self.pending.is_some_and(|t| now > t.expires) {
            self.pending = None;
            self.build = None;
            if self.awake() {
                self.mode = Mode::Dreamy;
            }
        }
        match event {
            Event::Sleep => {
                self.mode = Mode::Asleep;
                self.pending = None;
                self.build = None;
            }
            Event::Wake => {
                if self.mode == Mode::Asleep {
                    self.mode = Mode::Dreamy;
                    self.drain_queued(&mut out)?;
                    for (id, valid) in std::mem::take(&mut self.sleeping_validations)
                        .iter()
                        .map(|(id, v)| (*id, *v))
                        .collect::<Vec<_>>()
                    {
                        self.validated(id, valid);
                    }
                }
            }
            Event::Phase {
                slot,
                phase,
                ingress_complete,
            } => {
                if !self.awake() || self.processed.contains(&(slot, phase)) {
                    return Ok(out);
                }
                let cutoff = self
                    .params
                    .phase_time(slot, phase as u8)
                    .ok_or(EngineError::Arithmetic("Goldfish phase"))?;
                let expires = cutoff
                    .checked_add(self.params.delta_ms)
                    .and_then(|t| t.checked_sub(1))
                    .ok_or(EngineError::Arithmetic("Goldfish phase expiry"))?;
                if now < cutoff || now > expires || self.pending.is_some() {
                    return Err(input("Goldfish phase outside its time window"));
                }
                self.pending = Some(Turn {
                    slot,
                    phase,
                    cutoff,
                    expires,
                    ingress_complete,
                });
                self.drain_queued(&mut out)?;
            }
            Event::IngressDrained => {
                if let Some(t) = &mut self.pending {
                    t.ingress_complete = true;
                }
            }
            Event::Receive {
                payload,
                arrival_ms,
            } => {
                if arrival_ms > now {
                    return Err(input("Goldfish arrival is in the future"));
                }
                if let Payload::Block(block) = &payload {
                    self.observe_dependency(block)?;
                }
                let message = Message::new(payload, arrival_ms);
                if self.awake() && self.pending.is_none_or(|t| arrival_ms <= t.cutoff) {
                    self.receive(message)?;
                } else {
                    let id = Self::message_id(&message.payload)?;
                    let queued = self.queued.entry(id).or_insert(message);
                    queued.arrival = queued.arrival.min(arrival_ms);
                }
            }
            Event::StageFragment { id, pieces } => {
                let mut dependencies = CandidateMap::<Hash32, u64>::new();
                for piece in &pieces {
                    let dependency = match piece {
                        Piece::Block(b) => Authentication::block_id(b).map_err(input)?,
                        Piece::Vote(v) => v.target,
                    };
                    let slot = dependencies.entry(dependency).or_insert(piece.slot());
                    *slot = (*slot).min(piece.slot());
                }
                self.staged_dependencies.insert_discard(
                    id,
                    StagedFragment {
                        dependencies,
                        rejected: false,
                    },
                );
                for piece in &pieces {
                    if let Piece::Block(b) = piece {
                        self.queue_staged_block(b)?;
                    }
                }
            }
            Event::ReleaseFragment { id } => {
                self.staged_dependencies.remove_discard(&id);
                self.retire_orphaned_validations();
            }
            Event::StageDependency { block } => {
                self.queue_staged_block(&block)?;
            }
            Event::Validated { block, valid } => {
                if self.awake() {
                    self.validated(block, valid);
                } else {
                    self.sleeping_validations.insert_discard(block, valid);
                }
            }
            Event::ValidationAvailability { block, available } => {
                if let Some(b) = self.waiting_blocks.get(&block)
                    && b.requested
                {
                    if available {
                        self.available_validations.insert(block);
                    } else {
                        self.available_validations.remove(&block);
                    }
                }
            }
            Event::Built {
                slot,
                parent,
                value,
            } => self.built(slot, parent, value)?,
        }
        if self.awake() {
            self.resume(&mut out)?;
            self.finish_turn(&mut out)?;
        }
        Ok(out)
    }
    pub(crate) fn message_id(payload: &Payload) -> Result<Hash32, EngineError> {
        if let Payload::Propose(p) = payload {
            return Authentication::proposal_id(
                &p.block,
                u32::try_from(p.view.len()).map_err(input)?,
                Authentication::view_hash(&p.view).map_err(input)?,
                &p.signature,
            )
            .map_err(input);
        }
        crypto::hash_borsh("GOLDFISH_MESSAGE", payload).map_err(input)
    }
    pub(crate) fn has_message(&self, id: Hash32) -> bool {
        #[cfg(test)]
        MESSAGE_LOOKUPS.with(|count| count.set(count.get() + 1));
        // Queued copies can be later than fragments still waiting in ingress.
        self.relayed.contains(&id) || self.messages.contains_key(&id)
    }
    pub(crate) fn has_queued_message(&self, id: Hash32) -> bool {
        self.queued.contains_key(&id)
    }
    pub(crate) fn queued_messages(&self) -> &CandidateMap<Hash32, Message> {
        &self.queued
    }
    pub(crate) fn rejected_block_count(&self) -> usize {
        self.rejected_blocks.len()
    }
    pub(crate) fn validation_pending(&self, id: Hash32) -> bool {
        self.waiting_blocks.get(&id).is_some_and(|b| b.requested)
    }
    fn rejected_payload(payload: &Payload, rejected: &CandidateSet<Hash32>) -> bool {
        let invalid = |b: &Block| {
            rejected.contains(&b.parent)
                || Authentication::block_id(b).is_ok_and(|id| rejected.contains(&id))
        };
        match payload {
            Payload::Block(b) => invalid(b),
            Payload::Vote(v) => rejected.contains(&v.target),
            Payload::Propose(p) => {
                invalid(&p.block)
                    || p.view.iter().any(|piece| match piece {
                        Piece::Block(b) => invalid(b),
                        Piece::Vote(v) => rejected.contains(&v.target),
                    })
            }
        }
    }
    fn payload_blocks(payload: &Payload) -> impl Iterator<Item = &Block> {
        let (block, view) = match payload {
            Payload::Block(b) => (Some(b), None),
            Payload::Propose(p) => (Some(&p.block), Some(p.view.as_ref())),
            Payload::Vote(_) => (None, None),
        };
        block
            .into_iter()
            .chain(view.into_iter().flatten().filter_map(|piece| {
                if let Piece::Block(b) = piece {
                    Some(b)
                } else {
                    None
                }
            }))
    }
    fn value(&self, id: Hash32) -> Option<&BlockValue> {
        #[cfg(test)]
        self.validation_steps.set(self.validation_steps.get() + 1);
        if id == self.genesis {
            Some(&self.genesis_value)
        } else {
            self.blocks.get(&id).map(|b| &b.value)
        }
    }
    fn block_slot(&self, id: Hash32) -> Option<u64> {
        if id == self.genesis {
            Some(0)
        } else {
            self.blocks.get(&id).map(|b| b.slot)
        }
    }
    fn valid_child(&self, b: &Block) -> bool {
        self.value(b.parent).is_some_and(|v| {
            self.block_slot(b.parent)
                .is_some_and(|slot| Self::valid_link(b, v, slot))
        })
    }
    fn valid_link(child: &Block, parent: &BlockValue, parent_slot: u64) -> bool {
        parent.block_id == child.value.parent_block_id
            && parent.height.checked_add(1) == Some(child.value.height)
            && parent_slot < child.slot
    }
    pub(crate) fn fragment_rejected(&self, id: Hash32) -> bool {
        self.staged_dependencies
            .get(&id)
            .is_some_and(|fragment| fragment.rejected)
    }
    pub(crate) fn fragment_ready(&self, pieces: &[Piece]) -> Option<bool> {
        let mut ready = true;
        for piece in pieces {
            if piece.slot() > self.slot {
                ready = false;
                continue;
            }
            let (id, vote_slot) = match piece {
                Piece::Block(b) => (Authentication::block_id(b).ok()?, None),
                Piece::Vote(v) => (v.target, Some(v.slot)),
            };
            if self.rejected_blocks.contains(&id) {
                return Some(false);
            }
            let Some(slot) = self.block_slot(id) else {
                ready = false;
                continue;
            };
            if vote_slot.is_some_and(|v| slot > v) {
                return Some(false);
            }
        }
        ready.then_some(true)
    }
    pub(crate) fn orphaned_fragments(&self, active: &BTreeSet<Hash32>) -> Vec<Hash32> {
        self.staged_dependencies
            .keys()
            .filter(|id| !active.contains(id))
            .copied()
            .collect()
    }
    pub(crate) fn staged_dependency(&self, id: Hash32) -> bool {
        if self.staged_dependencies.is_empty() {
            return false;
        }
        // A normal handler owns its public fetch even if quarantine also needs it.
        if self.proposal_waiters.contains_key(&id) {
            return false;
        }
        for message in self.messages.values() {
            let normal = match message.payload.as_ref() {
                Payload::Block(b) => b.parent == id || Authentication::block_id(b).ok() == Some(id),
                Payload::Vote(v) => v.target == id,
                Payload::Propose(_) => false,
            };
            if normal {
                return false;
            }
        }
        !self
            .waiting_blocks
            .values()
            .any(|b| b.timed && b.block.parent == id)
    }
    fn receive(&mut self, message: Message) -> Result<(), EngineError> {
        let id = Self::message_id(&message.payload)?;
        if self.relayed.contains(&id) || self.messages.contains_key(&id) {
            return Ok(());
        }
        if self
            .authentication
            .verify_payload(&message.payload)
            .is_err()
        {
            return Ok(());
        }
        self.queued.remove_discard(&id);
        if Self::rejected_payload(&message.payload, &self.rejected_blocks) {
            let rejected = Self::payload_blocks(&message.payload)
                .filter_map(|b| {
                    Authentication::block_id(b).ok().filter(|id| {
                        self.rejected_blocks.contains(id)
                            || self.rejected_blocks.contains(&b.parent)
                    })
                })
                .collect::<Vec<_>>();
            if !rejected.is_empty() {
                // Make the authenticated ancestry visible to rejection propagation,
                // without scheduling validation or admitting any part of the view.
                self.messages.insert_discard(id, message);
                self.reject_blocks(rejected);
            }
        } else {
            self.messages.insert_discard(id, message);
        }
        Ok(())
    }
    fn drain_queued(&mut self, _out: &mut Vec<Effect>) -> Result<(), EngineError> {
        for (id, message) in std::mem::take(&mut self.queued)
            .iter()
            .map(|(id, m)| (*id, m.clone()))
            .collect::<Vec<_>>()
        {
            if self.pending.is_none_or(|t| message.arrival <= t.cutoff) {
                self.receive(message)?;
            } else {
                self.queued.insert_discard(id, message);
            }
        }
        Ok(())
    }
    fn queue_block(&mut self, b: &Block) -> Result<(), EngineError> {
        self.queue_block_with_timing(b, true)
    }
    fn queue_staged_block(&mut self, b: &Block) -> Result<(), EngineError> {
        let id = Authentication::block_id(b).map_err(input)?;
        self.observe_dependency(b)?;
        // Reject a bad reference, not its potentially valid parent or vote target.
        // A fetched ancestor with no remaining owner must not extend quarantine.
        if !self.waiting_children.contains_key(&id)
            && !self
                .staged_dependencies
                .values()
                .any(|fragment| !fragment.rejected && fragment.dependencies.contains_key(&id))
        {
            return Ok(());
        }
        let parent = if b.parent == self.genesis {
            Some((&self.genesis_value, 0))
        } else {
            self.blocks
                .get(&b.parent)
                .or_else(|| {
                    self.waiting_blocks
                        .get(&b.parent)
                        .map(|waiting| &waiting.block)
                })
                .map(|parent| (&parent.value, parent.slot))
        };
        if parent.is_some_and(|(value, slot)| !Self::valid_link(b, value, slot)) {
            self.reject_blocks(vec![id]);
            return Ok(());
        }
        self.queue_block_with_timing(b, false)
    }
    fn observe_dependency(&mut self, b: &Block) -> Result<(), EngineError> {
        let id = Authentication::block_id(b).map_err(input)?;
        let mut rejected_fragment = false;
        for fragment_id in self.staged_dependencies.keys().copied().collect::<Vec<_>>() {
            let fragment = self
                .staged_dependencies
                .get_mut(&fragment_id)
                .expect("staged fragment");
            if !fragment.rejected
                && fragment
                    .dependencies
                    .get(&id)
                    .is_some_and(|slot| b.slot > *slot)
            {
                fragment.rejected = true;
                rejected_fragment = true;
            }
        }
        // Signed coordinates are immutable: invalid links can be rejected before
        // external execution, without treating a waiting parent as validated.
        let rejected = self
            .waiting_children
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|child| {
                self.waiting_blocks
                    .get(child)
                    .filter(|waiting| !Self::valid_link(&waiting.block, &b.value, b.slot))
                    .map(|_| *child)
            })
            .collect::<Vec<_>>();
        if !rejected.is_empty() {
            self.reject_blocks(rejected);
        } else if rejected_fragment {
            self.retire_orphaned_validations();
        }
        Ok(())
    }
    fn queue_block_with_timing(&mut self, b: &Block, timed: bool) -> Result<(), EngineError> {
        #[cfg(test)]
        self.validation_steps.set(self.validation_steps.get() + 1);
        let id = Authentication::block_id(b).map_err(input)?;
        if timed {
            self.mark_timed_validation(id);
        }
        if self.blocks.contains_key(&id) || self.waiting_blocks.contains_key(&id) {
            return Ok(());
        }
        self.waiting_blocks.insert_discard(
            id,
            WaitingBlock {
                block: b.clone(),
                requested: false,
                timed,
            },
        );
        self.missing_parents.remove(&id);
        if self.value(b.parent).is_some() {
            self.ready_validations.insert(id);
        } else {
            if timed {
                self.mark_timed_validation(b.parent);
            }
            self.waiting_children
                .entry(b.parent)
                .or_default()
                .insert(id);
            if !self.waiting_blocks.contains_key(&b.parent) {
                self.missing_parents.insert(b.parent);
            }
        }
        Ok(())
    }
    fn mark_timed_validation(&mut self, mut id: Hash32) {
        while let Some(waiting) = self.waiting_blocks.get_mut(&id) {
            if waiting.timed {
                break;
            }
            waiting.timed = true;
            id = waiting.block.parent;
        }
    }
    fn remove_waiting_block(&mut self, id: Hash32) -> Option<WaitingBlock> {
        let waiting = self.waiting_blocks.remove(&id)?;
        self.ready_validations.remove(&id);
        self.available_validations.remove(&id);
        if let Some(children) = self.waiting_children.get_mut(&waiting.block.parent) {
            children.remove(&id);
            if children.is_empty() {
                self.waiting_children.remove_discard(&waiting.block.parent);
                self.missing_parents.remove(&waiting.block.parent);
            }
        }
        if self.waiting_children.contains_key(&id) && !self.blocks.contains_key(&id) {
            self.missing_parents.insert(id);
        }
        Some(waiting)
    }
    fn make_block_available(&mut self, id: Hash32, block: Block) {
        self.blocks.insert_discard(id, block);
        self.missing_parents.remove(&id);
        if let Some(children) = self.waiting_children.remove(&id) {
            self.ready_validations.extend(children.iter().copied());
        }
        if let Some(waiters) = self.proposal_waiters.remove(&id) {
            for message_id in &waiters {
                if let Some(message) = self.messages.get_mut(message_id)
                    && let Some(pending) = &mut message.pending_blocks
                {
                    pending.remove(&id);
                }
            }
        }
    }
    fn remove_message(&mut self, id: Hash32) {
        let Some(message) = self.messages.remove(&id) else {
            return;
        };
        for block in message.pending_blocks.iter().flat_map(CandidateSet::iter) {
            if let Some(waiters) = self.proposal_waiters.get_mut(block) {
                waiters.remove(&id);
                if waiters.is_empty() {
                    self.proposal_waiters.remove_discard(block);
                }
            }
        }
    }
    fn validated(&mut self, id: Hash32, valid: bool) {
        if !self.waiting_blocks.get(&id).is_some_and(|b| b.requested) {
            return;
        }
        let b = self.remove_waiting_block(id).expect("requested block");
        if valid && self.valid_child(&b.block) {
            self.make_block_available(id, b.block);
        } else {
            self.reject_blocks(vec![id]);
        }
    }
    fn reject_blocks(&mut self, mut rejected: Vec<Hash32>) {
        let mut children = BTreeMap::<Hash32, Vec<Hash32>>::new();
        for block in self.waiting_blocks.values().map(|b| &b.block).chain(
            self.messages
                .values()
                .chain(self.queued.values())
                .flat_map(|m| Self::payload_blocks(&m.payload)),
        ) {
            children
                .entry(block.parent)
                .or_default()
                .extend(Authentication::block_id(block));
        }
        while let Some(id) = rejected.pop() {
            self.rejected_blocks.insert(id);
            self.remove_waiting_block(id);
            rejected.extend(children.remove(&id).into_iter().flatten());
        }
        let invalid_messages = self
            .messages
            .iter()
            .filter_map(|(id, m)| {
                Self::rejected_payload(&m.payload, &self.rejected_blocks).then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in invalid_messages {
            self.remove_message(id);
        }
        self.queued
            .retain(|_, m| !Self::rejected_payload(&m.payload, &self.rejected_blocks));
        for id in self.staged_dependencies.keys().copied().collect::<Vec<_>>() {
            let fragment = self
                .staged_dependencies
                .get_mut(&id)
                .expect("staged fragment");
            fragment.rejected |= fragment
                .dependencies
                .keys()
                .any(|id| self.rejected_blocks.contains(id));
        }
        self.retire_orphaned_validations();
    }
    fn retire_orphaned_validations(&mut self) {
        // A rejected proposal may also have introduced unrelated, valid branches.
        // Retire only their orphaned work; another pending handler can still own it.
        let mut needed = BTreeSet::new();
        needed.extend(self.proposal_waiters.keys().copied());
        needed.extend(
            self.staged_dependencies
                .values()
                .filter(|fragment| !fragment.rejected)
                .flat_map(|fragment| fragment.dependencies.keys())
                .copied(),
        );
        for message in self.messages.values() {
            match message.payload.as_ref() {
                Payload::Block(b) => {
                    needed.extend(Authentication::block_id(b));
                }
                Payload::Propose(_) => {}
                Payload::Vote(v) => {
                    needed.insert(v.target);
                }
            }
        }
        // Ancestors still serve a retained child validation.
        for mut id in needed.clone() {
            while let Some(waiting) = self.waiting_blocks.get(&id) {
                id = waiting.block.parent;
                if !needed.insert(id) {
                    break;
                }
            }
        }
        let orphaned = self
            .waiting_blocks
            .keys()
            .copied()
            .filter(|id| !needed.contains(id))
            .collect::<Vec<_>>();
        for id in orphaned {
            self.remove_waiting_block(id);
        }
    }
    fn forward(&mut self, payload: Payload, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        if self.relayed.insert(Self::message_id(&payload)?).is_none() {
            out.push(Effect::Broadcast(payload));
        }
        Ok(())
    }
    fn resume(&mut self, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        loop {
            let mut progressed = false;
            for (id, mut message) in std::mem::take(&mut self.messages)
                .iter()
                .map(|(id, m)| (*id, m.clone()))
                .collect::<Vec<_>>()
            {
                if message.payload.slot() > self.slot {
                    self.messages.insert_discard(id, message);
                    continue;
                }
                let complete = match message.payload.as_ref() {
                    Payload::Block(b) => {
                        self.queue_block(b)?;
                        let block_id = Authentication::block_id(b).map_err(input)?;
                        if self.blocks.contains_key(&block_id)
                            && self.has_validation_block(b.parent)
                        {
                            self.buffered_blocks.insert(block_id);
                            true
                        } else {
                            false
                        }
                    }
                    Payload::Vote(v) => {
                        if let Some(slot) = self
                            .block_slot(v.target)
                            .filter(|_| self.has_validation_block(v.target))
                        {
                            if slot > v.slot {
                                continue;
                            }
                            self.buffer_votes
                                .insert_discard((v.slot, v.sender, v.target), v.clone());
                            true
                        } else {
                            false
                        }
                    }
                    Payload::Propose(p) => {
                        if message.pending_blocks.is_none() {
                            let mut pending = CandidateSet::new();
                            for b in Self::payload_blocks(&message.payload) {
                                self.queue_block(b)?;
                                let block = Authentication::block_id(b).map_err(input)?;
                                if !self.blocks.contains_key(&block) {
                                    pending.insert(block);
                                    self.proposal_waiters.entry(block).or_default().insert(id);
                                }
                            }
                            message.pending_blocks = Some(pending);
                        }
                        let ready = message
                            .pending_blocks
                            .as_ref()
                            .expect("prepared proposal")
                            .is_empty();
                        if ready {
                            if p.block.slot == self.slot
                                && !self.processed.contains(&(self.slot, Phase::Vote))
                            {
                                self.proposals.insert_discard(id, p.clone());
                            }
                            for piece in p
                                .view
                                .iter()
                                .cloned()
                                .chain(std::iter::once(Piece::Block(p.block.clone())))
                            {
                                if let Piece::Block(b) = &piece {
                                    self.buffered_blocks
                                        .insert(Authentication::block_id(b).map_err(input)?);
                                }
                                if let Piece::Vote(v) = &piece {
                                    self.buffer_votes
                                        .insert_discard((v.slot, v.sender, v.target), v.clone());
                                }
                                self.forward(piece.into(), out)?;
                            }
                        }
                        ready
                    }
                };
                if complete {
                    progressed = true;
                    self.forward(Arc::unwrap_or_clone(message.payload), out)?;
                } else {
                    self.messages.insert_discard(id, message);
                }
            }
            if !progressed {
                break;
            }
        }
        while let Some(id) = self.ready_validations.iter().next().copied() {
            self.ready_validations.remove(&id);
            let Some(b) = self.waiting_blocks.get(&id) else {
                continue;
            };
            if self.rejected_blocks.contains(&id) || self.rejected_blocks.contains(&b.block.parent)
            {
                self.reject_blocks(vec![id]);
                continue;
            }
            if !self.valid_child(&b.block) {
                self.reject_blocks(vec![id]);
                continue;
            }
            let b = self.waiting_blocks.get_mut(&id).expect("waiting block");
            b.requested = true;
            self.available_validations.insert(id);
            out.push(Effect::ValidateBlock {
                id,
                block: b.block.clone(),
            });
        }
        Ok(())
    }
    fn finish_turn(&mut self, out: &mut Vec<Effect>) -> Result<(), EngineError> {
        let Some(t) = self.pending else {
            return Ok(());
        };
        if !t.ingress_complete
            || self
                .available_validations
                .iter()
                .any(|id| self.waiting_blocks.get(id).is_some_and(|b| b.timed))
        {
            return Ok(());
        }
        self.pending = None;
        self.processed.insert((t.slot, t.phase));
        if self.participating() || t.phase == Phase::Confirm {
            self.run_phase(t.slot, t.phase, out)?;
        }
        self.drain_queued(out)?;
        self.resume(out)
    }
    fn merged_view(&self, before: u64) -> Vec<Piece> {
        // Fork choice uses sets/maps; canonicalize once when signing the view.
        self.buffered_blocks
            .iter()
            .filter_map(|id| self.blocks.get(id))
            .filter(|b| b.slot < before)
            .cloned()
            .map(Piece::Block)
            .chain(
                self.buffer_votes
                    .values()
                    .filter(|v| v.slot < before)
                    .cloned()
                    .map(Piece::Vote),
            )
            .collect()
    }
    fn merge_all(&mut self) {
        self.tree.extend(self.buffered_blocks.iter().copied());
        self.votes = self.buffer_votes.clone();
    }
    fn merge_proposal(&mut self, p: &Proposal) -> Result<(), EngineError> {
        self.tree
            .insert(Authentication::block_id(&p.block).map_err(input)?);
        for piece in p.view.iter() {
            match piece {
                Piece::Block(b) => {
                    self.tree
                        .insert(Authentication::block_id(b).map_err(input)?);
                }
                Piece::Vote(v) => {
                    self.votes
                        .insert_discard((v.slot, v.sender, v.target), v.clone());
                }
            }
        }
        Ok(())
    }
    fn run_phase(
        &mut self,
        slot: u64,
        phase: Phase,
        out: &mut Vec<Effect>,
    ) -> Result<(), EngineError> {
        match phase {
            Phase::Propose => {
                let (rho, _) = self
                    .authentication
                    .open(&self.key, self.local, crate::BLOCK, slot)
                    .map_err(input)?;
                if !Params::wins(rho, self.params.proposal_probability_ppm) {
                    return Ok(());
                }
                let view = self.merged_view(slot);
                let parent = self.ghost_in(
                    self.buffered_blocks
                        .iter()
                        .filter(|id| self.blocks.get(id).is_some_and(|block| block.slot < slot)),
                    self.buffer_votes
                        .range(
                            (slot - 1, NodeId(0), Hash32::ZERO)
                                ..=(slot - 1, NodeId(u32::MAX), Hash32([255; 32])),
                        )
                        .map(|(_, vote)| vote),
                );
                self.build = Some((slot, parent, view.into()));
                out.push(Effect::Build {
                    slot,
                    parent,
                    parent_value: self.value(parent).expect("tree parent").clone(),
                });
            }
            Phase::Vote => {
                let selected = self
                    .proposals
                    .values()
                    .filter(|p| p.block.slot == slot)
                    .min_by(|a, b| {
                        a.block.rho.cmp(&b.block.rho).then_with(|| {
                            borsh::to_vec(a)
                                .expect("proposal encoding")
                                .cmp(&borsh::to_vec(b).expect("proposal encoding"))
                        })
                    })
                    .cloned();
                if let Some(p) = selected {
                    self.merge_proposal(&p)?;
                }
                self.proposals.clear();
                let (rho, _) = self
                    .authentication
                    .open(&self.key, self.local, crate::VOTE, slot)
                    .map_err(input)?;
                if Params::wins(rho, self.params.vote_probability_ppm) {
                    let v = self
                        .authentication
                        .sign_vote(&self.key, self.local, slot, self.ghost(slot - 1))
                        .map_err(input)?;
                    self.buffer_votes
                        .insert_discard((v.slot, v.sender, v.target), v.clone());
                    self.forward(Payload::Vote(v), out)?;
                }
            }
            Phase::FastConfirm => {
                self.merge_all();
                let support = self.subtree_support(slot);
                if self.debug_diagnostics {
                    tracing::debug!(target: "debug_diagnostics", event = "goldfish_support",
                    node = self.local.0, slot, mode = ?self.mode, quorum = self.quorum,
                    voters = support.get(&self.genesis).copied().unwrap_or(0),
                    max_block_support = support.iter().filter(|(id, _)| **id != self.genesis)
                        .map(|(_, count)| *count).max().unwrap_or(0),
                    fast = ?self.fast, confirmed = ?self.confirmed);
                }
                let candidate = self
                    .tree
                    .iter()
                    .copied()
                    .filter(|id| support.get(id).copied().unwrap_or(0) >= self.quorum)
                    .min_by(|a, b| {
                        self.value(*b)
                            .expect("tree block")
                            .height
                            .cmp(&self.value(*a).expect("tree block").height)
                            .then_with(|| {
                                let encoded = |id: &Hash32| {
                                    self.blocks
                                        .get(id)
                                        .map(borsh::to_vec)
                                        .transpose()
                                        .expect("fixed block encoding")
                                        .unwrap_or_default()
                                };
                                encoded(a).cmp(&encoded(b))
                            })
                    });
                if let Some(id) = candidate {
                    let Some(head) = self.advance_head(self.fast, id, "fast") else {
                        return Ok(());
                    };
                    self.fast = head;
                }
            }
            Phase::Confirm => {
                self.merge_all();
                self.mode = Mode::Awake;
                let head = self.ghost(slot);
                if self.debug_diagnostics {
                    tracing::debug!(target: "debug_diagnostics", event = "goldfish_confirm",
                    node = self.local.0, slot, ?head, fast = ?self.fast, confirmed = ?self.confirmed,
                    head_height = self.value(head).map(|value| value.height));
                }
                self.canonical = self.chain(head).into();
                let depth_head = slot
                    .checked_sub(self.params.confirmation_depth)
                    .and_then(|cutoff| {
                        self.canonical
                            .iter()
                            .rev()
                            .copied()
                            .find(|id| self.block_slot(*id).is_some_and(|s| s <= cutoff))
                    })
                    .unwrap_or(self.genesis);
                let Some(candidate) = self.advance_head(self.fast, depth_head, "depth") else {
                    return Ok(());
                };
                let Some(head) = self.advance_head(self.confirmed, candidate, "confirmed") else {
                    return Ok(());
                };
                let rule = if head == self.fast {
                    FinalizationRule::Fast
                } else {
                    FinalizationRule::Depth
                };
                let mut suffix = Vec::new();
                let mut next = head;
                while next != self.confirmed {
                    let block = &self.blocks[&next];
                    suffix.push((next, block.clone()));
                    next = block.parent;
                }
                for (id, block) in suffix.into_iter().rev() {
                    out.push(Effect::Finalize { id, block, rule });
                }
                self.confirmed = head;
            }
        }
        Ok(())
    }
    fn built(&mut self, slot: u64, parent: Hash32, value: BlockValue) -> Result<(), EngineError> {
        let Some((q, expected, view)) = self.build.clone() else {
            return Ok(());
        };
        if !self.participating() || slot != q || slot != self.slot || parent != expected {
            return Ok(());
        }
        self.build = None;
        if self.params.deadline(slot).is_none_or(|at| self.now > at)
            || self.processed.contains(&(slot, Phase::Vote))
        {
            if self.debug_diagnostics {
                tracing::debug!(target: "debug_diagnostics", event = "goldfish_late_build",
                node = self.local.0, slot, now = self.now, deadline = self.params.deadline(slot));
            }
            return Ok(());
        }
        let b = self
            .authentication
            .sign_block(&self.key, self.local, slot, parent, value)
            .map_err(input)?;
        if !self.valid_child(&b) {
            return Err(input("Goldfish build changed parent/height"));
        }
        let id = Authentication::block_id(&b).map_err(input)?;
        self.make_block_available(id, b.clone());
        let p = self
            .authentication
            .sign_proposal(&self.key, b, view.to_vec())
            .map_err(input)?;
        self.receive(Message::new(Payload::Propose(p), self.now))
    }
    fn chain(&self, mut head: Hash32) -> Vec<Hash32> {
        let mut chain = vec![head];
        while let Some(b) = self.blocks.get(&head) {
            #[cfg(test)]
            self.ancestor_steps.set(self.ancestor_steps.get() + 1);
            head = b.parent;
            chain.push(head);
        }
        chain.reverse();
        chain
    }
    #[must_use]
    pub fn extends(&self, ancestor: Hash32, mut descendant: Hash32) -> bool {
        let Some(height) = self.value(ancestor).map(|v| v.height) else {
            return false;
        };
        while let Some(block) = self.blocks.get(&descendant) {
            if block.value.height <= height {
                break;
            }
            #[cfg(test)]
            self.ancestor_steps.set(self.ancestor_steps.get() + 1);
            descendant = block.parent;
        }
        descendant == ancestor
    }
    // ADVANCE's failed REQUIRE terminates this phase handler. Keep both
    // confirmed heads and the ordered application prefix on rejection.
    fn advance_head(&self, old: Hash32, new: Hash32, rule: &str) -> Option<Hash32> {
        if self.extends(old, new) {
            Some(new)
        } else if self.extends(new, old) {
            Some(old)
        } else {
            if self.debug_diagnostics {
                tracing::debug!(target: "debug_diagnostics", event = "goldfish_advance_rejected",
                node = self.local.0, slot = self.slot, rule, ?old, ?new,
                old_height = self.value(old).map(|value| value.height),
                new_height = self.value(new).map(|value| value.height),
                confirmed = ?self.confirmed, fast = ?self.fast);
            }
            None
        }
    }
    #[must_use]
    pub fn support(&self, block: Hash32, slot: u64) -> usize {
        self.slot_votes(slot)
            .filter(|v| self.extends(block, v.target))
            .map(|v| v.sender)
            .collect::<BTreeSet<_>>()
            .len()
    }
    fn slot_votes(&self, slot: u64) -> impl Iterator<Item = &Vote> {
        self.votes
            .range((slot, NodeId(0), Hash32::ZERO)..=(slot, NodeId(u32::MAX), Hash32([255; 32])))
            .map(|(_, vote)| vote)
    }
    fn subtree_support(&self, slot: u64) -> BTreeMap<Hash32, usize> {
        self.support_for(self.slot_votes(slot))
    }

    fn support_for<'a>(&self, votes: impl Iterator<Item = &'a Vote>) -> BTreeMap<Hash32, usize> {
        let mut pending = BTreeMap::<(u64, Hash32), BTreeSet<NodeId>>::new();
        for vote in votes {
            let height = self.value(vote.target).map_or(0, |value| value.height);
            pending
                .entry((height, vote.target))
                .or_default()
                .insert(vote.sender);
        }
        let mut support = BTreeMap::new();
        // Validated ancestry strictly decreases in height. Merge descendants
        // before their parent so each shared edge is visited only once, while
        // equivocating voters still count once in every supported subtree.
        while let Some(((_, id), voters)) = pending.pop_last() {
            support.insert(id, voters.len());
            if let Some(block) = self.blocks.get(&id) {
                #[cfg(test)]
                self.ancestor_steps.set(self.ancestor_steps.get() + 1);
                let height = self.value(block.parent).map_or(0, |value| value.height);
                pending
                    .entry((height, block.parent))
                    .and_modify(|parent| parent.extend(voters.iter().copied()))
                    .or_insert(voters);
            }
        }
        support
    }
    /// Algorithm 3: a sender counts once per subtree, and zero-weight children
    /// remain eligible. Guppy's pruning/equivocation-discounting is not applied.
    #[must_use]
    // All Block fields have fixed, infallible Borsh encodings.
    #[allow(clippy::missing_panics_doc)]
    pub fn ghost(&self, slot: u64) -> Hash32 {
        self.ghost_in(self.tree.iter(), self.slot_votes(slot))
    }

    fn ghost_in<'a>(
        &self,
        tree: impl Iterator<Item = &'a Hash32>,
        votes: impl Iterator<Item = &'a Vote>,
    ) -> Hash32 {
        let support = self.support_for(votes);
        let mut children = BTreeMap::<Hash32, (usize, &Block, Option<Vec<u8>>, Hash32)>::new();
        for id in tree {
            let Some(b) = self.blocks.get(id) else {
                continue;
            };
            let weight = support.get(id).copied().unwrap_or(0);
            children
                .entry(b.parent)
                .and_modify(|best| {
                    if weight > best.0 {
                        *best = (weight, b, None, *id);
                    } else if weight == best.0 {
                        let encoding = borsh::to_vec(b).expect("fixed-size block encoding");
                        let previous = best.1;
                        let best_encoding = best.2.get_or_insert_with(|| {
                            borsh::to_vec(previous).expect("fixed-size block encoding")
                        });
                        if encoding < *best_encoding {
                            *best = (weight, b, Some(encoding), *id);
                        }
                    }
                })
                .or_insert((weight, b, None, *id));
        }
        let mut head = self.genesis;
        while let Some((_, _, _, child)) = children.get(&head) {
            head = *child;
        }
        head
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::BlockId;

    #[test]
    fn invalid_ancestry_terminates_handlers_without_discarding_missing_dependencies() {
        for parent_available in [false, true] {
            let (context, keys) = crate::tests::fixture();
            let bundle = crate::VerifierBundle::new(context).unwrap();
            let codec = bundle.codec();
            let root = codec.genesis_block;
            let auth = codec.authentication();
            let mut protocol = Protocol::new(
                codec.params.clone(),
                auth.clone(),
                keys[0].clone(),
                NodeId(1),
                1,
                Hash32(root.0),
                BlockValue {
                    block_id: root,
                    parent_block_id: root,
                    height: 0,
                },
            )
            .unwrap();
            protocol.apply(900, Event::Wake).unwrap();
            let receive = |payload| Event::Receive {
                payload,
                arrival_ms: 1400,
            };
            let validated = |block| Event::Validated { block, valid: true };
            let parent = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    1,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([42; 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let parent_id = Authentication::block_id(&parent).unwrap();
            if parent_available {
                protocol
                    .apply(1400, receive(Payload::Block(parent.clone())))
                    .unwrap();
                protocol.apply(1400, validated(parent_id)).unwrap();
            }
            for index in 20..36 {
                let block = auth
                    .sign_block(
                        &keys[1],
                        NodeId(2),
                        2,
                        parent_id,
                        BlockValue {
                            block_id: BlockId([index; 32]),
                            parent_block_id: parent.value.block_id,
                            height: 3,
                        },
                    )
                    .unwrap();
                let id = Authentication::block_id(&block).unwrap();
                let vote = auth.sign_vote(&keys[1], NodeId(2), 2, id).unwrap();
                protocol.apply(1400, receive(Payload::Vote(vote))).unwrap();
                protocol
                    .apply(1400, receive(Payload::Block(block)))
                    .unwrap();
            }
            let other_parent = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    1,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([43; 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let other_parent_id = Authentication::block_id(&other_parent).unwrap();
            let child = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    2,
                    other_parent_id,
                    BlockValue {
                        block_id: BlockId([44; 32]),
                        parent_block_id: other_parent.value.block_id,
                        height: 2,
                    },
                )
                .unwrap();
            let child_id = Authentication::block_id(&child).unwrap();
            protocol
                .apply(1400, receive(Payload::Block(child)))
                .unwrap();
            if !parent_available {
                protocol
                    .apply(1400, receive(Payload::Block(parent)))
                    .unwrap();
                protocol.apply(1400, validated(parent_id)).unwrap();
            }
            protocol.apply(1401, Event::IngressDrained).unwrap();
            assert_eq!(protocol.messages.len(), 1);
            assert_eq!(protocol.waiting_blocks.len(), 1);
            assert!(protocol.waiting_blocks.contains_key(&child_id));
            assert_eq!(protocol.missing_blocks(), BTreeSet::from([other_parent_id]));

            protocol
                .apply(1401, receive(Payload::Block(other_parent)))
                .unwrap();
            protocol.apply(1401, validated(other_parent_id)).unwrap();
            protocol.apply(1401, validated(child_id)).unwrap();
            assert!(protocol.messages.is_empty());
            assert!(protocol.waiting_blocks.is_empty());
            assert!(protocol.buffered_blocks.contains(&child_id));
        }
    }

    fn fixture() -> (
        Protocol,
        Arc<Authentication>,
        Vec<crypto::ThresholdSecretShare>,
    ) {
        let (context, keys) = crate::tests::fixture();
        let bundle = crate::VerifierBundle::new(context).unwrap();
        let codec = bundle.codec();
        let root = codec.genesis_block;
        let auth = codec.authentication().clone();
        let p = Protocol::new(
            codec.params.clone(),
            auth.clone(),
            keys[0].clone(),
            NodeId(1),
            1,
            Hash32(root.0),
            BlockValue {
                block_id: root,
                parent_block_id: root,
                height: 0,
            },
        )
        .unwrap();
        (p, auth, keys)
    }
    fn child(
        auth: &Authentication,
        key: &crypto::ThresholdSecretShare,
        parent: Hash32,
        value: &BlockValue,
        slot: u64,
    ) -> Block {
        let mut bytes = [9; 32];
        bytes[..8].copy_from_slice(&slot.to_le_bytes());
        auth.sign_block(
            key,
            NodeId(2),
            slot,
            parent,
            BlockValue {
                block_id: BlockId(bytes),
                parent_block_id: value.block_id,
                height: value.height + 1,
            },
        )
        .unwrap()
    }

    #[test]
    fn quarantine_rejects_invalid_ancestry_before_fetching_more_blocks() {
        for length in [64_u64, 256] {
            let (_, bundle, keys) = crate::tests::setup(822);
            let codec = bundle.codec();
            let root = codec.genesis_block;
            let auth = codec.authentication().clone();
            let mut p = Protocol::new(
                codec.params.clone(),
                auth.clone(),
                keys[0].clone(),
                NodeId(1),
                1,
                Hash32(root.0),
                BlockValue {
                    block_id: root,
                    parent_block_id: root,
                    height: 0,
                },
            )
            .unwrap();
            let now = 1500;
            p.apply(now, Event::Wake).unwrap();
            let mut parent = p.genesis;
            let mut value = p.genesis_value.clone();
            let mut chain = Vec::new();
            for height in 1..=length {
                let mut bytes = [9; 32];
                bytes[..8].copy_from_slice(&height.to_le_bytes());
                let b = auth
                    .sign_block(
                        &keys[1],
                        NodeId(2),
                        1,
                        parent,
                        BlockValue {
                            block_id: BlockId(bytes),
                            parent_block_id: value.block_id,
                            height,
                        },
                    )
                    .unwrap();
                parent = Authentication::block_id(&b).unwrap();
                value = b.value.clone();
                chain.push(b);
            }
            let raw = chain.pop().unwrap();
            let raw_id = Authentication::block_id(&raw).unwrap();
            let proposal_block = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
            let piece_count = u32::MAX;
            let view_hash = Hash32([212; 32]);
            let digest = crypto::hash_borsh(
                "GOLDFISH_PROPOSAL",
                &(
                    crate::PROTOCOL_ID,
                    codec.genesis_hash,
                    (&proposal_block, piece_count, view_hash),
                ),
            )
            .unwrap();
            let part = crate::ProposalPart {
                block: proposal_block,
                signature: keys[1].sign(digest.as_bytes()),
                piece_count,
                view_hash,
                offset: 0,
                pieces: vec![Piece::Block(raw.clone())],
            };
            codec.verify_part(&part).unwrap();
            assert_eq!(
                borsh::object_length(&crate::WirePayload::ProposalPart(part)).unwrap(),
                822
            );
            let fragment = Hash32([88; 32]);
            p.apply(
                now,
                Event::StageFragment {
                    id: fragment,
                    pieces: vec![Piece::Block(raw)],
                },
            )
            .unwrap();
            assert_eq!(p.waiting_blocks.len(), 1);
            let fetched = chain.pop().unwrap();
            let parent_id = Authentication::block_id(&fetched).unwrap();
            auth.prevalidate_block(&fetched).unwrap();
            assert!(p.missing_blocks().contains(&parent_id));
            let event = Event::StageDependency { block: fetched };
            assert!(
                p.apply_with_admission(now, event.clone(), &mut |_| false)
                    .unwrap()
                    .is_none()
            );
            assert!(!p.fragment_rejected(fragment));
            assert_eq!(p.waiting_blocks.len(), 1);
            assert!(p.apply(now, event).unwrap().is_empty());
            assert!(p.fragment_rejected(fragment));
            assert!(p.rejected_blocks.contains(&raw_id));
            assert!(!p.rejected_blocks.contains(&parent_id));
            assert!(p.waiting_blocks.is_empty());
            assert!(p.missing_blocks().is_empty());
            assert!(p.available_validations.is_empty());
            for block in chain.into_iter().rev() {
                assert!(
                    p.apply(now, Event::StageDependency { block })
                        .unwrap()
                        .is_empty()
                );
                assert!(p.waiting_blocks.is_empty());
            }
        }
    }

    #[test]
    fn quarantine_checks_parent_coordinates_without_rejecting_shared_parents() {
        for parent_first in [false, true] {
            for fault in 0..3 {
                let (mut p, auth, keys) = fixture();
                let now = 1900;
                p.apply(now, Event::Wake).unwrap();
                let parent = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
                let parent_id = Authentication::block_id(&parent).unwrap();
                let bad = auth
                    .sign_block(
                        &keys[1],
                        NodeId(2),
                        if fault == 0 { 1 } else { 2 },
                        parent_id,
                        BlockValue {
                            block_id: BlockId([71; 32]),
                            parent_block_id: if fault == 1 {
                                p.genesis_value.block_id
                            } else {
                                parent.value.block_id
                            },
                            height: if fault == 2 { 3 } else { 2 },
                        },
                    )
                    .unwrap();
                let bad_id = Authentication::block_id(&bad).unwrap();
                let good_fragment = Hash32([72; 32]);
                let bad_fragment = Hash32([73; 32]);
                let good = Event::StageFragment {
                    id: good_fragment,
                    pieces: vec![Piece::Block(parent)],
                };
                let bad = Event::StageFragment {
                    id: bad_fragment,
                    pieces: vec![Piece::Block(bad)],
                };
                let events = if parent_first {
                    [good, bad]
                } else {
                    [bad, good]
                };
                for event in events {
                    p.apply(now, event).unwrap();
                }
                assert!(p.fragment_rejected(bad_fragment));
                assert!(!p.fragment_rejected(good_fragment));
                assert!(p.rejected_blocks.contains(&bad_id));
                assert!(!p.rejected_blocks.contains(&parent_id));
                assert_eq!(p.waiting_blocks.len(), 1);
                assert!(p.validation_pending(parent_id));
                p.apply(
                    now,
                    Event::Validated {
                        block: parent_id,
                        valid: true,
                    },
                )
                .unwrap();
                assert!(p.blocks.contains_key(&parent_id));
                assert!(p.buffered_blocks.is_empty());
                assert_eq!(p.tree.len(), 1);
            }
        }
    }

    #[test]
    fn quarantine_rejects_future_vote_references_without_poisoning_the_target() {
        for normal_receive in [false, true] {
            let (mut p, auth, keys) = fixture();
            p.apply(1100, Event::Wake).unwrap();
            let target = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
            let target_id = Authentication::block_id(&target).unwrap();
            let old_fragment = Hash32([74; 32]);
            let old_vote = auth.sign_vote(&keys[1], NodeId(2), 1, target_id).unwrap();
            p.apply(
                1100,
                Event::StageFragment {
                    id: old_fragment,
                    pieces: vec![Piece::Vote(old_vote)],
                },
            )
            .unwrap();
            let event = if normal_receive {
                Event::Receive {
                    payload: Payload::Block(target.clone()),
                    arrival_ms: 1100,
                }
            } else {
                Event::StageDependency {
                    block: target.clone(),
                }
            };
            assert!(p.apply(1100, event).unwrap().is_empty());
            assert!(p.fragment_rejected(old_fragment));
            assert!(!p.rejected_blocks.contains(&target_id));
            assert!(p.waiting_blocks.is_empty());
            assert!(p.available_validations.is_empty());
            let vote = auth.sign_vote(&keys[1], NodeId(2), 2, target_id).unwrap();
            let new_fragment = Hash32([75; 32]);
            p.apply(
                1500,
                Event::StageFragment {
                    id: new_fragment,
                    pieces: vec![Piece::Vote(vote.clone())],
                },
            )
            .unwrap();
            p.apply(1500, Event::StageDependency { block: target })
                .unwrap();
            assert!(p.validation_pending(target_id));
            p.apply(
                1500,
                Event::Validated {
                    block: target_id,
                    valid: true,
                },
            )
            .unwrap();
            assert!(!p.fragment_rejected(new_fragment));
            assert_eq!(p.fragment_ready(&[Piece::Vote(vote)]), Some(true));
            assert!(p.blocks.contains_key(&target_id));
        }
    }

    #[test]
    fn quarantine_keeps_valid_history_untruncated_and_outside_buffer() {
        let (mut p, auth, keys) = fixture();
        let mut parent = p.genesis;
        let mut value = p.genesis_value.clone();
        let mut chain = Vec::new();
        for slot in 1..=64 {
            let b = child(&auth, &keys[1], parent, &value, slot);
            parent = Authentication::block_id(&b).unwrap();
            value = b.value.clone();
            chain.push(b);
        }
        let now = p.params.boundary(65).unwrap();
        p.apply(now, Event::Wake).unwrap();
        let piece = Piece::Block(chain.pop().unwrap());
        let fragment = Hash32([76; 32]);
        p.apply(
            now,
            Event::StageFragment {
                id: fragment,
                pieces: vec![piece.clone()],
            },
        )
        .unwrap();
        let mut effects = Vec::new();
        for block in chain.into_iter().rev() {
            effects.extend(p.apply(now, Event::StageDependency { block }).unwrap());
        }
        assert_eq!(p.waiting_blocks.len(), 64);
        let mut validations = 0;
        while let Some(id) = effects.iter().find_map(|effect| match effect {
            Effect::ValidateBlock { id, .. } => Some(*id),
            _ => None,
        }) {
            validations += 1;
            effects = p
                .apply(
                    now,
                    Event::Validated {
                        block: id,
                        valid: true,
                    },
                )
                .unwrap();
        }
        assert_eq!(validations, 64);
        assert_eq!(p.blocks.len(), 64);
        assert_eq!(p.fragment_ready(&[piece]), Some(true));
        assert!(p.waiting_blocks.is_empty());
        assert!(p.buffered_blocks.is_empty());
        assert!(p.buffer_votes.is_empty());
        assert_eq!(p.tree.len(), 1);
        p.apply(now, Event::ReleaseFragment { id: fragment })
            .unwrap();
        assert_eq!(p.blocks.len(), 64);
    }

    #[test]
    fn ghost_matches_eager_canonical_order_for_weighted_and_zero_weight_forks() {
        let (mut p, auth, keys) = fixture();
        let mut parent = p.genesis;
        let mut value = p.genesis_value.clone();
        for slot in 1..=32 {
            let block = child(&auth, &keys[1], parent, &value, slot);
            parent = Authentication::block_id(&block).unwrap();
            value = block.value.clone();
            p.tree.insert(parent);
            p.blocks.insert_discard(parent, block);
        }
        let tip = parent;
        for slot in 33..=36 {
            let block = child(&auth, &keys[1], p.genesis, &p.genesis_value, slot);
            let id = Authentication::block_id(&block).unwrap();
            p.tree.insert(id);
            p.blocks.insert_discard(id, block);
            let vote = auth.sign_vote(&keys[0], NodeId(1), 2, id).unwrap();
            p.votes.insert_discard((2, NodeId(1), id), vote);
        }
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, 1, tip).unwrap();
            p.votes.insert_discard((1, sender, tip), vote);
        }
        let ancestor = p.blocks[&tip].parent;
        let vote = auth.sign_vote(&keys[1], NodeId(2), 1, ancestor).unwrap();
        p.votes.insert_discard((1, NodeId(2), ancestor), vote);
        for slot in 0..=3 {
            p.ancestor_steps.set(0);
            let support = p.subtree_support(slot);
            assert!(p.ancestor_steps.get() <= p.blocks.len());
            for id in &p.tree {
                assert_eq!(support.get(id).copied().unwrap_or(0), p.support(*id, slot));
            }
            let mut children = BTreeMap::<Hash32, (usize, Vec<u8>, Hash32)>::new();
            for id in &p.tree {
                let Some(block) = p.blocks.get(id) else {
                    continue;
                };
                let weight = p.support(*id, slot);
                let encoding = borsh::to_vec(block).unwrap();
                let best = children
                    .entry(block.parent)
                    .or_insert_with(|| (weight, encoding.clone(), *id));
                if weight > best.0 || (weight == best.0 && encoding < best.1) {
                    *best = (weight, encoding, *id);
                }
            }
            let mut expected = p.genesis;
            while let Some((_, _, child)) = children.get(&expected) {
                expected = *child;
            }
            assert_eq!(p.ghost(slot), expected, "slot={slot}");
        }
        assert_eq!(p.ghost(1), tip);
    }

    #[test]
    fn cold_proposal_validation_advances_dependencies_linearly() {
        for size in [16_u64, 32, 64] {
            let (mut p, auth, keys) = fixture();
            p.apply(900, Event::Wake).unwrap();
            let mut parent = p.genesis;
            let mut value = p.genesis_value.clone();
            let mut view = Vec::new();
            for slot in 1..=size {
                let block = child(&auth, &keys[1], parent, &value, slot);
                parent = Authentication::block_id(&block).unwrap();
                value = block.value.clone();
                view.push(Piece::Block(block));
            }
            let block = child(&auth, &keys[1], parent, &value, size + 1);
            let id = Authentication::block_id(&block).unwrap();
            let proposal = auth.sign_proposal(&keys[1], block, view).unwrap();
            let now = p.params.phase_time(size + 1, Phase::Confirm as u8).unwrap();
            p.validation_steps.set(0);
            let mut effects = p
                .apply(
                    now,
                    Event::Receive {
                        payload: Payload::Propose(proposal),
                        arrival_ms: now,
                    },
                )
                .unwrap();
            p.apply(
                now,
                Event::Phase {
                    slot: size + 1,
                    phase: Phase::Confirm,
                    ingress_complete: true,
                },
            )
            .unwrap();
            let mut validations = 0;
            while let Some(block) = effects.iter().find_map(|e| {
                if let Effect::ValidateBlock { id, .. } = e {
                    Some(*id)
                } else {
                    None
                }
            }) {
                assert!(p.pending.is_some());
                assert!(p.missing_blocks().is_empty());
                let event = Event::Validated { block, valid: true };
                if validations == size / 2 {
                    let before = p.blocks.len();
                    assert!(
                        p.apply_with_admission(now, event.clone(), &mut |_| false)
                            .unwrap()
                            .is_none()
                    );
                    assert_eq!(p.blocks.len(), before);
                    assert!(p.validation_pending(block));
                }
                validations += 1;
                effects = p.apply(now, event).unwrap();
            }
            assert_eq!(validations, size + 1);
            assert!(p.buffered_blocks.contains(&id));
            assert!(p.messages.is_empty());
            assert!(p.pending.is_none());
            assert!(p.waiting_blocks.is_empty());
            assert!(p.waiting_children.is_empty());
            assert!(p.proposal_waiters.is_empty());
            assert!(p.missing_parents.is_empty());
            assert!(p.ready_validations.is_empty());
            assert!(p.available_validations.is_empty());
            let steps = p.validation_steps.get();
            assert!(
                steps <= usize::try_from(12 * (size + 1)).unwrap(),
                "history={size}, steps={steps}"
            );
        }
    }

    #[test]
    fn shared_proposal_dependencies_survive_sleep_and_branch_rejection() {
        let (mut p, auth, keys) = fixture();
        p.apply(900, Event::Wake).unwrap();
        let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
        let aid = Authentication::block_id(&a).unwrap();
        let b = child(&auth, &keys[1], aid, &a.value, 2);
        let bid = Authentication::block_id(&b).unwrap();
        let c = child(&auth, &keys[1], aid, &a.value, 3);
        let cid = Authentication::block_id(&c).unwrap();
        for block in [b, c] {
            let proposal = auth
                .sign_proposal(&keys[1], block, vec![Piece::Block(a.clone())])
                .unwrap();
            p.apply(
                1800,
                Event::Receive {
                    payload: Payload::Propose(proposal),
                    arrival_ms: 1800,
                },
            )
            .unwrap();
        }
        assert_eq!(p.proposal_waiters[&aid].len(), 2);
        assert!(p.buffered_blocks.is_empty());
        p.apply(1801, Event::Sleep).unwrap();
        p.apply(
            1802,
            Event::Validated {
                block: aid,
                valid: true,
            },
        )
        .unwrap();
        assert!(!p.blocks.contains_key(&aid));
        let effects = p.apply(1803, Event::Wake).unwrap();
        let requested = effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::ValidateBlock { id, .. } => Some(*id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(requested, BTreeSet::from([bid, cid]));
        assert!(p.buffered_blocks.is_empty());
        p.apply(
            1804,
            Event::Validated {
                block: bid,
                valid: true,
            },
        )
        .unwrap();
        assert!(p.buffered_blocks.contains(&aid));
        assert!(p.buffered_blocks.contains(&bid));
        p.apply(
            1805,
            Event::Validated {
                block: cid,
                valid: false,
            },
        )
        .unwrap();
        assert_eq!(p.rejected_blocks, CandidateSet::from(vec![cid]));
        assert!(p.messages.is_empty());
        assert!(p.waiting_blocks.is_empty());
        assert!(p.waiting_children.is_empty());
        assert!(p.proposal_waiters.is_empty());
        assert!(p.missing_blocks().is_empty());
        assert!(p.available_validations.is_empty());
    }

    #[test]
    fn rejected_proposals_retire_descendants_and_orphans_without_poisoning_valid_branches() {
        let (mut p, auth, keys) = fixture();
        p.apply(900, Event::Wake).unwrap();
        let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
        let aid = Authentication::block_id(&a).unwrap();
        let b = child(&auth, &keys[1], aid, &a.value, 2);
        let bid = Authentication::block_id(&b).unwrap();
        let c = child(&auth, &keys[1], bid, &b.value, 3);
        let cid = Authentication::block_id(&c).unwrap();
        let valid = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
        let valid_id = Authentication::block_id(&valid).unwrap();
        let proposal = auth
            .sign_proposal(
                &keys[1],
                c.clone(),
                vec![
                    Piece::Block(a.clone()),
                    Piece::Block(b.clone()),
                    Piece::Block(valid.clone()),
                ],
            )
            .unwrap();
        let receive = |payload| Event::Receive {
            payload,
            arrival_ms: 1800,
        };
        let effects = p
            .apply(1800, receive(Payload::Propose(proposal.clone())))
            .unwrap();
        assert!(
            effects
                .iter()
                .any(|e| matches!(e,Effect::ValidateBlock{id,..} if *id == aid))
        );
        p.apply(
            1800,
            Event::Validated {
                block: aid,
                valid: false,
            },
        )
        .unwrap();
        assert!(p.messages.is_empty());
        assert!(p.waiting_blocks.is_empty());
        assert!(p.missing_blocks().is_empty());
        p.receive(Message::new(Payload::Propose(proposal.clone()), 1801))
            .unwrap();
        assert!(
            p.messages.is_empty(),
            "known rejected proposal cannot restart handlers"
        );
        for payload in [
            Payload::Propose(proposal),
            Payload::Block(a),
            Payload::Block(b),
            Payload::Block(c),
            Payload::Vote(auth.sign_vote(&keys[1], NodeId(2), 3, cid).unwrap()),
        ] {
            assert!(p.apply(1801, receive(payload)).unwrap().is_empty());
        }
        assert!(p.messages.is_empty());
        assert!(p.waiting_blocks.is_empty());
        assert!(p.missing_blocks().is_empty());
        let effects = p.apply(1801, receive(Payload::Block(valid))).unwrap();
        assert!(
            effects
                .iter()
                .any(|e| matches!(e,Effect::ValidateBlock{id,..} if *id == valid_id))
        );
        p.apply(
            1801,
            Event::Validated {
                block: valid_id,
                valid: true,
            },
        )
        .unwrap();
        assert!(p.buffered_blocks.contains(&valid_id));
    }

    #[test]
    fn voting_releases_proposal_views_but_keeps_history_and_forwarding_identity() {
        let (mut p, auth, keys) = fixture();
        p.apply(900, Event::Wake).unwrap();
        p.apply(
            1300,
            Event::Phase {
                slot: 1,
                phase: Phase::Confirm,
                ingress_complete: true,
            },
        )
        .unwrap();
        let mut head = p.genesis;
        let mut value = p.genesis_value.clone();
        let mut view = Vec::new();
        let mut first = None;
        for slot in 2..=65 {
            let now = p.params.boundary(slot).unwrap();
            let block = child(&auth, &keys[1], head, &value, slot);
            head = Authentication::block_id(&block).unwrap();
            value = block.value.clone();
            let proposal = auth
                .sign_proposal(&keys[1], block.clone(), view.clone())
                .unwrap();
            first.get_or_insert_with(|| proposal.clone());
            p.apply(
                now,
                Event::Receive {
                    payload: Payload::Propose(proposal),
                    arrival_ms: now,
                },
            )
            .unwrap();
            p.apply(
                now,
                Event::Validated {
                    block: head,
                    valid: true,
                },
            )
            .unwrap();
            assert_eq!(p.proposals.len(), 1);
            p.apply(
                now + 100,
                Event::Phase {
                    slot,
                    phase: Phase::Vote,
                    ingress_complete: true,
                },
            )
            .unwrap();
            assert!(p.proposals.is_empty());
            view.push(Piece::Block(block));
        }
        assert_eq!(p.buffered_blocks.len(), 64);
        assert_eq!(p.blocks.len(), 64);
        assert!(p.merged_view(66).len() >= 64);
        let first = first.unwrap();
        assert!(p.has_message(Protocol::message_id(&Payload::Propose(first.clone())).unwrap()));
        let now = p.now;
        assert!(
            p.apply(
                now,
                Event::Receive {
                    payload: Payload::Propose(first),
                    arrival_ms: now
                }
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn conflicting_advance_rejects_only_the_phase_and_preserves_delivery_heads() {
        let (mut p, auth, keys) = fixture();
        let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
        let b = auth
            .sign_block(
                &keys[2],
                NodeId(3),
                1,
                p.genesis,
                BlockValue {
                    block_id: BlockId([43; 32]),
                    parent_block_id: p.genesis_value.block_id,
                    height: 1,
                },
            )
            .unwrap();
        let aid = Authentication::block_id(&a).unwrap();
        let bid = Authentication::block_id(&b).unwrap();
        for (id, block) in [(aid, a), (bid, b)] {
            p.blocks.insert_discard(id, block);
            p.buffered_blocks.insert(id);
        }
        p.fast = aid;
        p.confirmed = aid;
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, 2, bid).unwrap();
            p.buffer_votes.insert_discard((2, sender, bid), vote);
        }
        p.mode = Mode::Awake;
        let mut out = Vec::new();
        p.apply(
            1601,
            Event::Phase {
                slot: 2,
                phase: Phase::FastConfirm,
                ingress_complete: true,
            },
        )
        .unwrap();
        assert!(p.processed.contains(&(2, Phase::FastConfirm)));
        assert_eq!((p.fast, p.confirmed), (aid, aid));
        // A slow head conflicting with fast also rejects only Confirm.
        let confirm_slot = 2 + p.params.confirmation_depth;
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, confirm_slot, bid).unwrap();
            p.buffer_votes
                .insert_discard((confirm_slot, sender, bid), vote);
        }
        p.run_phase(confirm_slot, Phase::Confirm, &mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!((p.fast, p.confirmed), (aid, aid));
        // Later compatible votes still advance the same live protocol.
        p.buffer_votes.clear();
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, 3, aid).unwrap();
            p.buffer_votes.insert_discard((3, sender, aid), vote);
        }
        p.run_phase(3, Phase::FastConfirm, &mut out).unwrap();
        p.run_phase(3, Phase::Confirm, &mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!((p.fast, p.confirmed), (aid, aid));
    }

    #[test]
    fn late_votes_do_not_reopen_fast_confirmation_and_next_slot_delivers_once() {
        let (mut p, auth, keys) = fixture();
        p.mode = Mode::Awake;
        let block = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
        let id = Authentication::block_id(&block).unwrap();
        p.make_block_available(id, block);
        p.buffered_blocks.insert(id);
        let cutoff = p.params.phase_time(2, Phase::FastConfirm as u8).unwrap();
        p.apply(
            cutoff,
            Event::Phase {
                slot: 2,
                phase: Phase::FastConfirm,
                ingress_complete: false,
            },
        )
        .unwrap();
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, 2, id).unwrap();
            p.apply(
                cutoff + 1,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: cutoff + 1,
                },
            )
            .unwrap();
        }
        p.apply(cutoff + 1, Event::IngressDrained).unwrap();
        assert_eq!(p.fast, p.genesis);
        assert!(p.processed.contains(&(2, Phase::FastConfirm)));
        let confirm = p.params.phase_time(2, Phase::Confirm as u8).unwrap();
        let out = p
            .apply(
                confirm,
                Event::Phase {
                    slot: 2,
                    phase: Phase::Confirm,
                    ingress_complete: true,
                },
            )
            .unwrap();
        assert!(!out.iter().any(|e| matches!(e, Effect::Finalize { .. })));
        let next = p.params.phase_time(3, Phase::FastConfirm as u8).unwrap();
        for (index, key) in keys.iter().enumerate() {
            let sender = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, sender, 3, id).unwrap();
            p.apply(
                next - 1,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: next - 1,
                },
            )
            .unwrap();
        }
        p.apply(
            next,
            Event::Phase {
                slot: 3,
                phase: Phase::FastConfirm,
                ingress_complete: true,
            },
        )
        .unwrap();
        assert_eq!(p.fast, id);
        let confirm = p.params.phase_time(3, Phase::Confirm as u8).unwrap();
        let event = Event::Phase {
            slot: 3,
            phase: Phase::Confirm,
            ingress_complete: true,
        };
        let out = p.apply(confirm, event.clone()).unwrap();
        assert_eq!(
            out.iter()
                .filter(|e| matches!(e, Effect::Finalize { .. }))
                .count(),
            1
        );
        assert_eq!(p.confirmed, id);
        assert!(p.apply(confirm, event).unwrap().is_empty());
    }

    #[test]
    fn confirmation_walks_history_linearly_and_emits_only_the_new_suffix() {
        for height in [16_u64, 32, 64] {
            let (mut p, auth, keys) = fixture();
            let mut head = p.genesis;
            let mut value = p.genesis_value.clone();
            for slot in 1..=height {
                let b = child(&auth, &keys[1], head, &value, slot);
                head = Authentication::block_id(&b).unwrap();
                value = b.value.clone();
                p.blocks.insert_discard(head, b);
                p.buffered_blocks.insert(head);
            }
            for (index, key) in keys.iter().enumerate() {
                let node = NodeId(u32::try_from(index).unwrap() + 1);
                let vote = auth.sign_vote(key, node, height, head).unwrap();
                p.buffer_votes.insert_discard((height, node, head), vote);
            }
            p.ancestor_steps.set(0);
            p.run_phase(height, Phase::FastConfirm, &mut Vec::new())
                .unwrap();
            let bound = usize::try_from(height).unwrap() * 8;
            assert!(p.ancestor_steps.get() <= bound);
            assert_eq!(p.fast, head);
            let mut out = Vec::new();
            p.run_phase(height, Phase::Confirm, &mut out).unwrap();
            assert_eq!(out.len(), usize::try_from(height).unwrap());
            assert!(out.iter().enumerate().all(|(i,e)|matches!(e,Effect::Finalize{block,..} if block.value.height == u64::try_from(i).unwrap()+1)));
            p.ancestor_steps.set(0);
            out.clear();
            p.run_phase(height, Phase::Confirm, &mut out).unwrap();
            assert!(out.is_empty());
            assert!(p.ancestor_steps.get() <= bound);
        }
    }
    #[test]
    fn cached_unbuffered_dependencies_are_fetched_for_votes_and_validated_children() {
        for use_vote in [true, false] {
            let (mut p, auth, keys) = fixture();
            p.apply(900, Event::Wake).unwrap();
            let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
            let aid = Authentication::block_id(&a).unwrap();
            let parent = child(&auth, &keys[1], aid, &a.value, 2);
            let parent_id = Authentication::block_id(&parent).unwrap();
            let b = child(&auth, &keys[1], parent_id, &parent.value, 3);
            let bid = Authentication::block_id(&b).unwrap();
            let proposal = auth
                .sign_proposal(
                    &keys[1],
                    b,
                    vec![Piece::Block(a.clone()), Piece::Block(parent.clone())],
                )
                .unwrap();
            p.apply(
                1800,
                Event::Receive {
                    payload: Payload::Propose(proposal),
                    arrival_ms: 1800,
                },
            )
            .unwrap();
            p.apply(
                1800,
                Event::Validated {
                    block: aid,
                    valid: true,
                },
            )
            .unwrap();
            p.apply(
                1800,
                Event::Validated {
                    block: parent_id,
                    valid: true,
                },
            )
            .unwrap();
            p.apply(
                1800,
                Event::Validated {
                    block: bid,
                    valid: false,
                },
            )
            .unwrap();
            assert!(p.blocks.contains_key(&aid));
            assert!(!p.buffered_blocks.contains(&aid));
            assert!(p.messages.is_empty());
            let payload = if use_vote {
                Payload::Vote(auth.sign_vote(&keys[1], NodeId(2), 4, parent_id).unwrap())
            } else {
                Payload::Block(child(&auth, &keys[1], parent_id, &parent.value, 4))
            };
            let payload_id = Protocol::message_id(&payload).unwrap();
            p.apply(
                2200,
                Event::Receive {
                    payload: payload.clone(),
                    arrival_ms: 2200,
                },
            )
            .unwrap();
            if let Payload::Block(b) = &payload {
                p.apply(
                    2200,
                    Event::Validated {
                        block: Authentication::block_id(b).unwrap(),
                        valid: true,
                    },
                )
                .unwrap();
            }
            for now in [2201, 2300, 2400] {
                p.apply(now, Event::IngressDrained).unwrap();
                assert_eq!(p.messages.len(), 1);
                assert!(p.waiting_blocks.is_empty());
                assert_eq!(p.missing_blocks(), BTreeSet::from([parent_id]));
                assert!(!p.relayed.contains(&payload_id));
            }
            p.apply(
                2401,
                Event::Receive {
                    payload: Payload::Block(parent),
                    arrival_ms: 2401,
                },
            )
            .unwrap();
            assert_eq!(p.missing_blocks(), BTreeSet::from([aid]));
            p.apply(
                2402,
                Event::Receive {
                    payload: Payload::Block(a),
                    arrival_ms: 2402,
                },
            )
            .unwrap();
            assert!(p.messages.is_empty());
            assert!(p.buffered_blocks.contains(&aid));
            assert!(p.relayed.contains(&payload_id));
        }
    }
    #[test]
    fn late_rejected_descendant_retires_votes_in_either_arrival_order() {
        for vote_first in [false, true] {
            let (mut p, auth, keys) = fixture();
            p.apply(900, Event::Wake).unwrap();
            let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
            let aid = Authentication::block_id(&a).unwrap();
            let b = child(&auth, &keys[1], aid, &a.value, 2);
            let bid = Authentication::block_id(&b).unwrap();
            p.apply(
                1400,
                Event::Receive {
                    payload: Payload::Block(a),
                    arrival_ms: 1400,
                },
            )
            .unwrap();
            p.apply(
                1400,
                Event::Validated {
                    block: aid,
                    valid: false,
                },
            )
            .unwrap();
            assert!(p.rejected_blocks.contains(&aid));
            let vote = Payload::Vote(auth.sign_vote(&keys[1], NodeId(2), 2, bid).unwrap());
            let pair = if vote_first {
                [vote, Payload::Block(b.clone())]
            } else {
                [Payload::Block(b.clone()), vote]
            };
            for payload in pair {
                p.apply(
                    1401,
                    Event::Receive {
                        payload,
                        arrival_ms: 1401,
                    },
                )
                .unwrap();
            }
            for now in [1402, 1500, 1800, 2000] {
                p.apply(
                    now,
                    Event::Receive {
                        payload: Payload::Block(b.clone()),
                        arrival_ms: now,
                    },
                )
                .unwrap();
                assert!(p.messages.is_empty());
                assert!(p.waiting_blocks.is_empty());
                assert!(p.rejected_blocks.contains(&bid));
                assert!(p.missing_blocks().is_empty());
            }
        }
    }

    #[test]
    fn rejection_propagates_through_future_queued_and_late_proposal_branches() {
        for scenario in 0..3 {
            let (mut p, auth, keys) = fixture();
            p.apply(900, Event::Wake).unwrap();
            let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
            let aid = Authentication::block_id(&a).unwrap();
            let b = child(&auth, &keys[1], aid, &a.value, 2);
            let bid = Authentication::block_id(&b).unwrap();
            let c = child(&auth, &keys[1], bid, &b.value, 3);
            let cid = Authentication::block_id(&c).unwrap();
            let valid = child(&auth, &keys[1], p.genesis, &p.genesis_value, 4);
            let valid_id = Authentication::block_id(&valid).unwrap();
            let proposal = auth
                .sign_proposal(
                    &keys[1],
                    valid.clone(),
                    vec![Piece::Block(a.clone()), Piece::Block(b), Piece::Block(c)],
                )
                .unwrap();
            let receive = |payload| Event::Receive {
                payload,
                arrival_ms: 1400,
            };
            p.apply(1400, receive(Payload::Block(a))).unwrap();
            if scenario == 1 {
                p.apply(1400, Event::Sleep).unwrap();
            }
            let reject = Event::Validated {
                block: aid,
                valid: false,
            };
            if scenario == 2 {
                p.apply(1400, reject.clone()).unwrap();
            }
            p.apply(
                1400,
                receive(Payload::Vote(
                    auth.sign_vote(&keys[1], NodeId(2), 3, cid).unwrap(),
                )),
            )
            .unwrap();
            p.apply(1400, receive(Payload::Propose(proposal))).unwrap();
            if scenario != 2 {
                p.apply(1400, reject).unwrap();
            }
            if scenario == 1 {
                p.apply(1400, Event::Wake).unwrap();
            }
            assert!(
                [aid, bid, cid]
                    .iter()
                    .all(|id| p.rejected_blocks.contains(id))
            );
            assert!(!p.rejected_blocks.contains(&valid_id));
            assert!(p.messages.is_empty());
            assert!(p.queued.is_empty());
            assert!(p.waiting_blocks.is_empty());
            assert!(p.missing_blocks().is_empty());
            let effects = p.apply(2200, receive(Payload::Block(valid))).unwrap();
            assert!(
                effects
                    .iter()
                    .any(|e| matches!(e, Effect::ValidateBlock { id, .. } if *id == valid_id))
            );
            p.apply(
                2200,
                Event::Validated {
                    block: valid_id,
                    valid: true,
                },
            )
            .unwrap();
            assert!(p.buffered_blocks.contains(&valid_id));
        }
    }
}
