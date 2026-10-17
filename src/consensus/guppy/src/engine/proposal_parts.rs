use super::{Engine, input};
use crate::{Block, Event, Payload, Proposal, ProposalPart, WirePayload};
use consensus_api::{CandidateMap, CandidateSet, EngineError, EngineTransition};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) enum Outbound {
    Broadcast(Arc<Payload>),
    Proposal {
        proposal: Arc<Proposal>,
        offset: usize,
    },
}

impl Outbound {
    pub(super) fn proposal_slot(&self) -> Option<u64> {
        match self {
            Self::Broadcast(payload) => match payload.as_ref() {
                Payload::Propose(proposal) => Some(proposal.block.slot),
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
    evidence: CandidateSet<(types::NodeId, types::Hash32)>,
    pending: Option<(ProposalPart, u64)>,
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
        // The whole signature is unchecked until completion. Do not let one
        // proposer multiply retained evidence by inventing new commitments.
        if !self.proposal_assemblies.contains_key(&id)
            && self
                .proposal_assemblies
                .values()
                .any(|assembly| assembly.block.proposer == part.block.proposer)
        {
            return Err(EngineError::IngressBackpressured);
        }
        let assembly = self
            .proposal_assemblies
            .entry(id)
            .or_insert_with(|| ProposalAssembly {
                block: part.block.clone(),
                signature: part.signature,
                parts: CandidateMap::new(),
                evidence: CandidateSet::new(),
                pending: None,
                received: 0,
                arrival_ms,
                deadline,
            });
        // The codec enforces aligned, non-overlapping partitions. No allocation
        // is based on an untrusted advertised total; retain only received votes.
        if assembly.parts.contains_key(&part.offset) {
            return Ok(());
        }
        if let Some((pending, arrival)) = &mut assembly.pending {
            if pending == &part {
                *arrival = (*arrival).min(arrival_ms);
                return Ok(());
            }
            return Err(EngineError::IngressBackpressured);
        }
        // A vote cannot occupy multiple offsets of a valid proposal.
        if part
            .evidence
            .iter()
            .any(|vote| assembly.evidence.contains(&(vote.sender, vote.target)))
        {
            return Ok(());
        }
        // The final frame transfers a fully authenticated proposal to its normal
        // reception handler before dependency completion can close a timed turn.
        if assembly.received + part.evidence.len() != part.evidence_count as usize {
            match self.protocol.proposal_votes_ready(&part.evidence) {
                Some(false) => return Ok(()),
                Some(true) => {}
                None => {
                    assembly.pending = Some((part, arrival_ms));
                    self.refresh_proposal_dependencies();
                    return Ok(());
                }
            }
        }
        self.accept_proposal_part(id, part, arrival_ms, now)
    }

    fn accept_proposal_part(
        &mut self,
        id: types::Hash32,
        part: ProposalPart,
        arrival_ms: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        let assembly = self
            .proposal_assemblies
            .get_mut(&id)
            .expect("accepted assembly");
        for vote in &part.evidence {
            assembly.evidence.insert((vote.sender, vote.target));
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

    pub(super) fn refresh_proposal_dependencies(&mut self) {
        self.protocol.set_proposal_dependencies(
            self.proposal_assemblies
                .values()
                .filter_map(|assembly| assembly.pending.as_ref())
                .flat_map(|(part, _)| part.evidence.iter().map(|vote| vote.target))
                .collect(),
        );
    }

    pub(super) fn drive_proposal_parts(&mut self, now: u64) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        let ready = self
            .proposal_assemblies
            .iter()
            .filter_map(|(id, assembly)| {
                assembly.pending.as_ref().and_then(|(part, _)| {
                    self.protocol
                        .proposal_votes_ready(&part.evidence)
                        .map(|valid| (*id, valid))
                })
            })
            .collect::<Vec<_>>();
        if ready.is_empty() {
            return Ok(());
        }
        for (id, valid) in ready {
            let (part, arrival) = self
                .proposal_assemblies
                .get_mut(&id)
                .expect("pending assembly")
                .pending
                .take()
                .expect("pending part");
            if valid {
                self.accept_proposal_part(id, part, arrival, now)?;
            }
        }
        self.refresh_proposal_dependencies();
        Ok(())
    }

    pub(super) fn reject_proposal_target(&mut self, target: types::Hash32, slot: u64) {
        let count = self.proposal_assemblies.len();
        self.proposal_assemblies.retain(|_, assembly| {
            assembly.pending.as_ref().is_none_or(|(part, _)| {
                !part
                    .evidence
                    .iter()
                    .any(|vote| vote.target == target && slot > vote.slot)
            })
        });
        if self.proposal_assemblies.len() != count {
            self.refresh_proposal_dependencies();
        }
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

#[cfg(test)]
#[test]
fn sleeping_assembly_quota_isolated_by_proposer_under_the_default_frame_limit() {
    use consensus_api::ProtocolFactory;
    use types::{BlockId, BlockValue, Hash32, NodeId};

    let (context, keys) = crate::tests::fixture();
    let mut factory = super::Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let mut engine = factory
        .create_engine(
            crate::tests::runtime(),
            crate::tests::bootstrap(&factory.bundle),
        )
        .unwrap();
    let genesis = engine.codec.genesis_block;
    for proposer in [2_u8, 3] {
        let block = engine
            .codec
            .authentication
            .sign_block(
                &keys[usize::from(proposer - 1)],
                NodeId(u32::from(proposer)),
                4,
                Hash32(genesis.0),
                BlockValue {
                    block_id: BlockId([proposer; 32]),
                    parent_block_id: genesis,
                    height: 1,
                },
            )
            .unwrap();
        let capacity = u32::try_from(engine.codec.part_vote_capacity).unwrap();
        let part = ProposalPart {
            block,
            signature: [0; 96],
            evidence_count: 2 * capacity + 1,
            offset: 2 * capacity,
            evidence: vec![
                engine
                    .codec
                    .authentication
                    .sign_vote(&keys[1], NodeId(2), 2, Hash32(genesis.0))
                    .unwrap(),
            ],
        };
        assert_eq!(
            borsh::to_vec(&WirePayload::ProposalPart(part.clone()))
                .unwrap()
                .len(),
            589
        );
        engine
            .receive_wire(WirePayload::ProposalPart(part.clone()), 1601, 1601)
            .unwrap();
        engine
            .receive_wire(WirePayload::ProposalPart(part.clone()), 1601, 1601)
            .unwrap();
        for index in 1..=32_u32 {
            let mut replacement = part.clone();
            replacement.signature[..4].copy_from_slice(&index.to_le_bytes());
            assert!(matches!(
                engine.receive_wire(WirePayload::ProposalPart(replacement), 1601, 1601),
                Err(EngineError::IngressBackpressured)
            ));
        }
        assert_eq!(engine.proposal_assemblies.len(), usize::from(proposer - 1));
    }
}
