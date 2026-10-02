use super::{Engine, input};
use crate::{Block, Effect, Event, Payload, Proposal, ProposalPart, WirePayload};
use consensus_api::{CandidateMap, EngineError, EngineTransition};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) enum Outbound {
    Effect(Arc<Effect>),
    Proposal {
        proposal: Arc<Proposal>,
        offset: usize,
    },
}

impl Outbound {
    pub(super) fn proposal_slot(&self) -> Option<u64> {
        match self {
            Self::Effect(effect) => match effect.as_ref() {
                Effect::Broadcast(Payload::Propose(proposal)) => Some(proposal.block.slot),
                _ => None,
            },
            Self::Proposal { proposal, .. } => Some(proposal.block.slot),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct ProposalAssembly {
    block: Block,
    signature: crypto::ThresholdSignature,
    parts: CandidateMap<u32, Vec<crate::Vote>>,
    received: usize,
    arrival_ms: u64,
    pub(super) deadline: u64,
}

impl Engine {
    pub(super) fn receive_wire(
        &mut self,
        payload: WirePayload,
        arrival_ms: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        let WirePayload::ProposalPart(part) = payload else {
            return self.apply_protocol(
                now,
                Event::Receive {
                    payload: payload.complete().expect("complete frame"),
                    arrival_ms,
                },
            );
        };
        // Every authenticated block is processed independently, even when its
        // containing proposal is incomplete or late.
        self.apply_protocol(
            now,
            Event::Receive {
                payload: Payload::Block(part.block.clone()),
                arrival_ms,
            },
        )?;
        // A malformed partition can still contain an independently valid block,
        // but its offsets/evidence must never enter the assembly.
        if self.codec.verify_part(&part).is_err() {
            return Ok(());
        }
        let Some(boundary) = self.codec.params.boundary(part.block.slot) else {
            return Ok(());
        };
        let Some(deadline) = self.codec.params.deadline(part.block.slot) else {
            return Ok(());
        };
        if arrival_ms < boundary || now > deadline {
            return Ok(());
        }
        let id = crypto::hash_borsh(
            "GUPPY_PROPOSAL_ASSEMBLY",
            &(
                crate::Authentication::block_id(&part.block).map_err(input)?,
                part.signature,
                part.evidence_count,
            ),
        )
        .map_err(input)?;
        let assembly = self
            .proposal_assemblies
            .entry(id)
            .or_insert_with(|| ProposalAssembly {
                block: part.block,
                signature: part.signature,
                parts: CandidateMap::new(),
                received: 0,
                arrival_ms,
                deadline,
            });
        // The codec enforces aligned, non-overlapping partitions. No allocation
        // is based on an untrusted advertised total; retain only received votes.
        if assembly.parts.contains_key(&part.offset) {
            return Ok(());
        }
        assembly.received += part.evidence.len();
        assembly.arrival_ms = assembly.arrival_ms.max(arrival_ms);
        assembly.parts.insert_discard(part.offset, part.evidence);
        if assembly.received != part.evidence_count as usize {
            return Ok(());
        }
        let assembly = self
            .proposal_assemblies
            .remove(&id)
            .expect("complete proposal");
        let proposal = Payload::Propose(Proposal {
            block: assembly.block,
            signature: assembly.signature,
            evidence: assembly.parts.values().flatten().cloned().collect(),
        });
        // A sender can sign individual transport frames for an invalid whole.
        // Such a proposal terminates only its reception handler.
        self.apply_protocol(
            now,
            Event::Receive {
                payload: proposal,
                arrival_ms: assembly.arrival_ms,
            },
        )
    }

    pub(super) fn broadcast_proposal_part(
        &mut self,
        proposal: Arc<Proposal>,
        offset: usize,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        let end = offset
            .saturating_add(self.codec.part_vote_capacity)
            .min(proposal.evidence.len());
        let part = ProposalPart {
            block: proposal.block.clone(),
            signature: proposal.signature,
            evidence_count: u32::try_from(proposal.evidence.len()).map_err(input)?,
            offset: u32::try_from(offset).map_err(input)?,
            evidence: proposal.evidence[offset..end].to_vec(),
        };
        if end < proposal.evidence.len() {
            self.outbox.insert(
                0,
                Outbound::Proposal {
                    proposal,
                    offset: end,
                },
            );
        }
        self.broadcast(&WirePayload::ProposalPart(part), transition)
    }
}
