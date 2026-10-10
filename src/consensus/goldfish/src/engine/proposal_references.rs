use super::{Engine, input};
use crate::{
    Authentication, Event, Payload, Piece, Proposal, ProposalEvidence, ReferencedProposal, Vote,
};
use consensus_api::EngineError;
use std::collections::{BTreeMap, BTreeSet};
use types::{Hash32, NodeId};

#[derive(Clone, Debug)]
pub(super) struct PendingProposal {
    proposal: ReferencedProposal,
    arrival: u64,
    pub(super) retained_sleep: bool,
    restored: bool,
}

#[derive(Clone, Debug)]
pub(super) struct CachedVote {
    pub(super) vote: Vote,
    arrival: u64,
    retained: bool,
}

impl Engine {
    pub(super) fn receive_referenced_proposal(
        &mut self,
        sender: NodeId,
        proposal: &ReferencedProposal,
        arrival: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        let id = crypto::hash_borsh("GOLDFISH_REFERENCED_PROPOSAL", proposal).map_err(input)?;
        let key = (sender, id);
        if let Some(pending) = self.referenced_proposals.get_mut(&key) {
            pending.arrival = pending.arrival.min(arrival);
        } else {
            // Isolate each authenticated source/proposer, including malformed references.
            if self
                .referenced_proposals
                .iter()
                .any(|((source, _), pending)| {
                    *source == sender && pending.proposal.block.proposer == proposal.block.proposer
                })
            {
                return Err(EngineError::IngressBackpressured);
            }
            self.referenced_proposals.insert_discard(
                key,
                PendingProposal {
                    proposal: proposal.clone(),
                    arrival,
                    retained_sleep: !self.protocol.awake(),
                    restored: false,
                },
            );
        }
        self.drive_proposal_references(now)
    }

    pub(super) fn remember_payload_votes(
        &mut self,
        payload: &Payload,
        arrival: u64,
    ) -> Result<(), EngineError> {
        match payload {
            Payload::Vote(vote) => self.remember_vote(vote, arrival, false)?,
            Payload::Propose(proposal) => {
                for piece in proposal.view.iter() {
                    if let Piece::Vote(vote) = piece {
                        self.remember_vote(vote, arrival, true)?;
                    }
                }
            }
            Payload::Block(_) => {}
        }
        Ok(())
    }

    pub(super) fn remember_vote(
        &mut self,
        vote: &Vote,
        arrival: u64,
        required: bool,
    ) -> Result<(), EngineError> {
        let id = Authentication::vote_id(vote).map_err(input)?;
        let slot = if arrival < self.codec.params.schedule_origin_unix_ms {
            0
        } else {
            (arrival - self.codec.params.schedule_origin_unix_ms) / (4 * self.codec.params.delta_ms)
                + 1
        };
        let ordinary = vote.slot >= slot.saturating_sub(1)
            && vote.slot <= slot
            && self
                .reference_votes
                .values()
                .filter(|v| v.retained && v.vote.sender == vote.sender && v.vote.slot == vote.slot)
                .take(2)
                .count()
                < 2;
        if let Some(cached) = self.reference_votes.get_mut(&id) {
            cached.arrival = cached.arrival.min(arrival);
            cached.retained |= required || ordinary;
            return Ok(());
        }
        let requested = self.referenced_proposals.values().any(|p| {
            p.proposal.view.iter().any(
                |e| matches!(e, ProposalEvidence::Vote { id: requested, .. } if *requested == id),
            )
        });
        // Extra evidence is retained only for a signed view or an accepted reference.
        if !required && !requested && !ordinary {
            return Ok(());
        }
        let n = self.codec.domain().members.len();
        // At most n² accepted reference views, each with 2n votes, plus live gossip.
        let maximum = n
            .saturating_mul(n)
            .saturating_mul(n)
            .saturating_mul(2)
            .saturating_add(n.saturating_mul(4));
        if self.reference_votes.len() >= maximum {
            let retained = self
                .referenced_proposals
                .values()
                .flat_map(|p| &p.proposal.view)
                .filter_map(|e| match e {
                    ProposalEvidence::Vote { id, .. } => Some(*id),
                    ProposalEvidence::Block(_) => None,
                })
                .collect::<BTreeSet<_>>();
            let removable = self
                .reference_votes
                .keys()
                .find(|id| !retained.contains(id))
                .copied();
            let Some(removable) = removable else {
                return Err(EngineError::IngressBackpressured);
            };
            self.reference_votes.remove_discard(&removable);
        }
        self.reference_votes.insert_discard(
            id,
            CachedVote {
                vote: vote.clone(),
                arrival,
                retained: required || ordinary,
            },
        );
        Ok(())
    }

    pub(super) fn missing_proposal_votes(&self) -> BTreeMap<Hash32, NodeId> {
        let mut missing = BTreeMap::new();
        for ((source, _), pending) in &self.referenced_proposals {
            if pending.proposal.block.slot > self.protocol.slot() {
                continue;
            }
            for piece in &pending.proposal.view {
                if let ProposalEvidence::Vote { id, .. } = piece
                    && !self.reference_votes.contains_key(id)
                {
                    missing.entry(*id).or_insert(*source);
                }
            }
        }
        missing
    }

    pub(super) fn drive_proposal_references(&mut self, now: u64) -> Result<(), EngineError> {
        if !self.protocol.awake() {
            return Ok(());
        }
        self.referenced_proposals.retain(|_, p| {
            p.retained_sleep || !self.protocol.proposal_expired(p.proposal.block.slot)
        });
        for key in self
            .referenced_proposals
            .keys()
            .copied()
            .collect::<Vec<_>>()
        {
            let pending = self
                .referenced_proposals
                .get(&key)
                .expect("retained references")
                .clone();
            if pending.proposal.block.slot > self.protocol.slot() {
                continue;
            }
            let proposal_id = Authentication::proposal_id(
                &pending.proposal.block,
                u32::try_from(pending.proposal.view.len()).map_err(input)?,
                pending.proposal.view_hash,
                &pending.proposal.signature,
            )
            .map_err(input)?;
            if pending.restored {
                if !self.protocol.reception_pending(proposal_id) {
                    self.referenced_proposals.remove_discard(&key);
                }
                continue;
            }
            let mut arrival = pending.arrival;
            let mut view = Vec::with_capacity(pending.proposal.view.len());
            let mut ready = true;
            let mut valid = true;
            for piece in &pending.proposal.view {
                match piece {
                    ProposalEvidence::Block(block) => {
                        view.push(Piece::Block(block.as_ref().clone()));
                    }
                    ProposalEvidence::Vote { voter, id } => {
                        let Some(vote) = self.reference_votes.get(id) else {
                            ready = false;
                            break;
                        };
                        arrival = arrival.max(vote.arrival);
                        valid &= vote.vote.sender == *voter
                            && vote.vote.slot == pending.proposal.block.slot - 1;
                        view.push(Piece::Vote(vote.vote.clone()));
                    }
                }
            }
            if !ready {
                continue;
            }
            let view = Authentication::canonical_view(view).map_err(input)?;
            valid &= Authentication::view_hash(&view).map_err(input)? == pending.proposal.view_hash;
            let proposal = Proposal {
                block: pending.proposal.block.clone(),
                signature: pending.proposal.signature,
                view: view.into(),
            };
            self.referenced_proposals.remove_discard(&key);
            if valid && self.codec.authentication.verify_proposal(&proposal).is_ok() {
                self.remember_payload_votes(&Payload::Propose(proposal.clone()), arrival)?;
                self.apply_protocol(
                    now,
                    if pending.retained_sleep {
                        Event::ReceiveRetainedProposal {
                            proposal,
                            arrival_ms: arrival,
                        }
                    } else {
                        Event::Receive {
                            payload: Payload::Propose(proposal),
                            arrival_ms: arrival,
                        }
                    },
                )?;
                if pending.retained_sleep && self.protocol.reception_pending(proposal_id) {
                    self.referenced_proposals.insert_discard(
                        key,
                        PendingProposal {
                            restored: true,
                            ..pending
                        },
                    );
                }
            }
        }
        let floor = self.protocol.slot().saturating_sub(1);
        let pinned = self
            .referenced_proposals
            .values()
            .flat_map(|p| &p.proposal.view)
            .filter_map(|e| match e {
                ProposalEvidence::Vote { id, .. } => Some(*id),
                ProposalEvidence::Block(_) => None,
            })
            .collect::<BTreeSet<_>>();
        self.reference_votes.retain(|id, v| {
            (v.retained && v.vote.slot >= floor && v.vote.slot <= self.protocol.slot())
                || pinned.contains(id)
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Phase, WirePayload};
    use consensus_api::{AvailableObject, ConsensusEngine, EngineTransition, ProtocolCodec};
    use types::{ActionObjectKind, ActionObjectRef, BlockId, BlockValue, SyncObjectSelector};

    fn proposal(bundle: &crate::VerifierBundle, keys: &[crypto::ThresholdSecretShare]) -> Proposal {
        let auth = bundle.codec.authentication();
        let root = bundle.codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                2,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([31; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let votes = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                Piece::Vote(
                    auth.sign_vote(
                        key,
                        NodeId(u32::try_from(i + 1).unwrap()),
                        1,
                        Hash32(root.0),
                    )
                    .unwrap(),
                )
            })
            .collect();
        auth.sign_proposal(&keys[1], block, votes).unwrap()
    }

    #[test]
    fn repeated_sleep_preserves_reference_and_fragment_sharing() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(1400, Event::Wake).unwrap();
        let proposal = proposal(&bundle, &keys);
        engine
            .receive_referenced_proposal(
                NodeId(2),
                &ReferencedProposal::from(proposal.clone()),
                1400,
                1400,
            )
            .unwrap();
        let part = crate::ProposalPart {
            block: proposal.block.clone(),
            signature: proposal.signature,
            piece_count: u32::try_from(proposal.view.len()).unwrap(),
            view_hash: Authentication::view_hash(&proposal.view).unwrap(),
            offset: 0,
            pieces: proposal.view[..1].to_vec(),
        };
        engine
            .receive_wire(
                NodeId(2),
                std::sync::Arc::new(WirePayload::ProposalPart(part)),
                1400,
                1400,
            )
            .unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        assert_eq!(engine.proposal_assemblies.len(), 1);
        let awake = engine.clone();
        engine.apply_protocol(1401, Event::Sleep).unwrap();
        assert!(
            engine
                .referenced_proposals
                .values()
                .all(|p| p.retained_sleep && p.arrival == 1400)
        );
        assert!(
            engine
                .proposal_assemblies
                .values()
                .all(|p| p.retained_sleep)
        );
        assert!(
            awake
                .referenced_proposals
                .values()
                .all(|p| !p.retained_sleep)
        );
        assert!(
            awake
                .proposal_assemblies
                .values()
                .all(|p| !p.retained_sleep)
        );
        let asleep = engine.clone();
        engine.apply_protocol(1402, Event::Sleep).unwrap();
        assert!(
            engine
                .referenced_proposals
                .ptr_eq(&asleep.referenced_proposals)
        );
        assert!(
            engine
                .proposal_assemblies
                .ptr_eq(&asleep.proposal_assemblies)
        );
    }

    #[test]
    fn cold_references_fetch_exact_votes_and_restore_the_original_signed_view() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.protocol.apply(1400, Event::Wake).unwrap();
        let proposal = proposal(&bundle, &keys);
        let wire = ReferencedProposal::from(proposal.clone());
        assert_eq!(wire.signature, proposal.signature);
        assert_eq!(
            borsh::to_vec(&WirePayload::Propose(wire.clone()))
                .unwrap()
                .len(),
            473 + 37 * keys.len()
        );
        engine
            .receive_referenced_proposal(NodeId(2), &wire, 1400, 1400)
            .unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        assert!(!engine.protocol.has_message(
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal.clone())).unwrap()
        ));
        let mut transition = EngineTransition::empty();
        engine.fetch_dependencies(&mut transition).unwrap();
        assert_eq!(engine.fetches.len(), keys.len());
        for piece in proposal.view.iter() {
            let Piece::Vote(vote) = piece else {
                unreachable!()
            };
            let id = Authentication::vote_id(vote).unwrap();
            let selector = SyncObjectSelector::ProtocolObject {
                protocol_object_kind: crate::VOTE,
                object_id: id,
            };
            let bytes = borsh::to_vec(vote).unwrap();
            assert_eq!(
                bundle.codec.identify_protocol_object(id, &bytes).unwrap(),
                crate::VOTE
            );
            assert!(
                bundle
                    .codec
                    .identify_protocol_object(Hash32([99; 32]), &bytes)
                    .is_err()
            );
            assert_eq!(engine.fetches[&id].selector, selector);
            let object = AvailableObject {
                object_ref: ActionObjectRef {
                    object_kind: ActionObjectKind::ProtocolObject,
                    object_id: id,
                },
                canonical_bytes: bytes,
            };
            engine
                .data_available(1401, 1401, &selector, &[object])
                .unwrap();
            assert!(
                engine
                    .public_protocol_object(crate::VOTE, id)
                    .unwrap()
                    .is_some()
            );
        }
        engine.drive_proposal_references(1401).unwrap();
        assert!(engine.referenced_proposals.is_empty());
        assert!(engine.protocol.has_message(
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal.clone())).unwrap()
        ));
        assert!(engine.reference_votes.values().all(|v| v.vote.slot == 1));
        assert!(engine.fetches.is_empty());
    }

    #[test]
    fn references_survive_sleep_forward_after_vote_and_expire_at_confirm() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.protocol.apply(1400, Event::Wake).unwrap();
        let proposal = proposal(&bundle, &keys);
        let wire = ReferencedProposal::from(proposal.clone());
        engine
            .receive_referenced_proposal(NodeId(2), &wire, 1400, 1400)
            .unwrap();
        engine.protocol.apply(1401, Event::Sleep).unwrap();
        engine
            .remember_payload_votes(&Payload::Propose(proposal.clone()), 1400)
            .unwrap();
        engine.drive_proposal_references(1800).unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        engine.protocol.apply(1402, Event::Wake).unwrap();
        engine
            .protocol
            .apply(
                1500,
                Event::Phase {
                    slot: 2,
                    phase: Phase::Vote,
                    ingress_complete: true,
                },
            )
            .unwrap();
        assert!(!engine.protocol.proposal_expired(2));
        engine.drive_proposal_references(1501).unwrap();
        assert!(engine.referenced_proposals.is_empty());
        engine
            .protocol
            .apply(
                1501,
                Event::Validated {
                    block: Authentication::block_id(&proposal.block).unwrap(),
                    valid: true,
                },
            )
            .unwrap();
        // A missing reference cannot extend the phase or survive Confirm.
        engine.reference_votes.clear();
        engine
            .receive_referenced_proposal(NodeId(3), &wire, 1502, 1502)
            .unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        engine
            .protocol
            .apply(
                1700,
                Event::Phase {
                    slot: 2,
                    phase: Phase::Confirm,
                    ingress_complete: true,
                },
            )
            .unwrap();
        engine.drive_proposal_references(1701).unwrap();
        assert!(engine.referenced_proposals.is_empty());
        assert!(engine.missing_proposal_votes().is_empty());
    }

    #[test]
    fn invalid_reference_source_cannot_poison_another_forwarders_complete_view() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.protocol.apply(1400, Event::Wake).unwrap();
        let proposal = proposal(&bundle, &keys);
        engine
            .remember_payload_votes(&Payload::Propose(proposal.clone()), 1400)
            .unwrap();
        let mut invalid = ReferencedProposal::from(proposal.clone());
        let ids = invalid
            .view
            .iter()
            .filter_map(|e| match e {
                ProposalEvidence::Vote { id, .. } => Some(*id),
                ProposalEvidence::Block(_) => None,
            })
            .collect::<Vec<_>>();
        if let ProposalEvidence::Vote { id, .. } = &mut invalid.view[0] {
            *id = ids[1];
        }
        if let ProposalEvidence::Vote { id, .. } = &mut invalid.view[1] {
            *id = ids[0];
        }
        invalid
            .view
            .sort_by_cached_key(|e| borsh::to_vec(e).unwrap());
        bundle
            .codec
            .decode_payload(
                crate::PROPOSE,
                &borsh::to_vec(&WirePayload::Propose(invalid.clone())).unwrap(),
            )
            .unwrap();
        engine
            .receive_referenced_proposal(NodeId(3), &invalid, 1400, 1400)
            .unwrap();
        assert!(engine.referenced_proposals.is_empty());
        assert!(!engine.protocol.has_message(
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal.clone())).unwrap()
        ));
        engine
            .receive_referenced_proposal(NodeId(2), &proposal.clone().into(), 1400, 1400)
            .unwrap();
        assert!(engine.protocol.has_message(
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal)).unwrap()
        ));
    }

    #[test]
    fn a_valid_vote_refused_by_buffer_is_still_available_to_a_signed_proposal() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.protocol.apply(1400, Event::Wake).unwrap();
        let auth = bundle.codec.authentication();
        let root = bundle.codec.genesis_block;
        for byte in [41, 42] {
            let block = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    1,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([byte; 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let id = Authentication::block_id(&block).unwrap();
            engine
                .apply_protocol(
                    1400,
                    Event::Receive {
                        payload: Payload::Block(block),
                        arrival_ms: 1400,
                    },
                )
                .unwrap();
            engine
                .apply_protocol(
                    1400,
                    Event::Validated {
                        block: id,
                        valid: true,
                    },
                )
                .unwrap();
            let vote = auth.sign_vote(&keys[0], NodeId(1), 1, id).unwrap();
            engine
                .receive_wire(
                    NodeId(1),
                    std::sync::Arc::new(WirePayload::Vote(vote)),
                    1400,
                    1400,
                )
                .unwrap();
        }
        let third = auth
            .sign_vote(&keys[0], NodeId(1), 1, Hash32(root.0))
            .unwrap();
        let queued = engine.vote_outbox.len();
        engine
            .receive_wire(
                NodeId(1),
                std::sync::Arc::new(WirePayload::Vote(third.clone())),
                1400,
                1400,
            )
            .unwrap();
        assert_eq!(
            engine.vote_outbox.len(),
            queued,
            "third target must not be forwarded from Buffer"
        );
        let id = Authentication::vote_id(&third).unwrap();
        assert!(!engine.reference_votes.contains_key(&id));
        let block = proposal(&bundle, &keys).block;
        let proposal = auth
            .sign_proposal(&keys[1], block, vec![Piece::Vote(third.clone())])
            .unwrap();
        engine
            .receive_referenced_proposal(NodeId(2), &proposal.clone().into(), 1400, 1400)
            .unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        engine.remember_vote(&third, 1400, false).unwrap();
        engine.drive_proposal_references(1400).unwrap();
        assert!(engine.referenced_proposals.is_empty());
        assert!(engine.protocol.has_message(
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal)).unwrap()
        ));
    }

    #[test]
    fn ready_reference_proposal_survives_cross_slot_wake() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(1400, Event::Wake).unwrap();
        let proposal = proposal(&bundle, &keys);
        engine
            .remember_payload_votes(&Payload::Propose(proposal.clone()), 1400)
            .unwrap();
        engine.apply_protocol(1401, Event::Sleep).unwrap();
        engine
            .receive_referenced_proposal(NodeId(2), &proposal.clone().into(), 1402, 1402)
            .unwrap();
        assert_eq!(engine.referenced_proposals.len(), 1);
        engine.apply_protocol(1800, Event::Wake).unwrap();
        engine.drive_proposal_references(1800).unwrap();
        let id = Authentication::block_id(&proposal.block).unwrap();
        let proposal_id =
            crate::protocol::Protocol::message_id(&Payload::Propose(proposal)).unwrap();
        assert!(engine.protocol.reception_pending(proposal_id));
        // Confirm and another slot boundary cannot retire the sleeping handler's validation.
        engine
            .apply_protocol(
                2100,
                Event::Phase {
                    slot: 3,
                    phase: Phase::Confirm,
                    ingress_complete: true,
                },
            )
            .unwrap();
        engine
            .apply_protocol(
                2200,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        engine.drive_proposal_references(2200).unwrap();
        assert!(engine.protocol.block(id).is_some());
        assert!(!engine.protocol.reception_pending(proposal_id));
        assert!(engine.referenced_proposals.is_empty());
        assert!(engine.outbox.iter().any(|m| {
            matches!(m, super::super::Outbound::Broadcast(p)
                if matches!(p.as_ref(), Payload::Block(b) if Authentication::block_id(b).unwrap() == id))
        }));
    }

    #[test]
    fn sync_vote_received_before_cutoff_resolves_before_voting() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(900, Event::Wake).unwrap();
        engine
            .apply_protocol(
                1300,
                Event::Phase {
                    slot: 1,
                    phase: Phase::Confirm,
                    ingress_complete: true,
                },
            )
            .unwrap();
        let mut proposal = proposal(&bundle, &keys);
        proposal = bundle
            .codec
            .authentication()
            .sign_proposal(
                &keys[1],
                proposal.block.clone(),
                vec![proposal.view[0].clone()],
            )
            .unwrap();
        let id = Authentication::block_id(&proposal.block).unwrap();
        engine
            .apply_protocol(
                1400,
                Event::Receive {
                    payload: Payload::Block(proposal.block.clone()),
                    arrival_ms: 1400,
                },
            )
            .unwrap();
        engine
            .apply_protocol(
                1400,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        let mut inline = engine.clone();
        inline
            .apply_protocol(
                1401,
                Event::Receive {
                    payload: Payload::Propose(proposal.clone()),
                    arrival_ms: 1401,
                },
            )
            .unwrap();
        inline.next = Some((1500, 2, Phase::Vote));
        inline
            .apply_protocol(
                1501,
                Event::Phase {
                    slot: 2,
                    phase: Phase::Vote,
                    ingress_complete: true,
                },
            )
            .unwrap();
        let inline_vote = inline
            .vote_outbox
            .iter()
            .find_map(|outbound| match outbound {
                super::super::Outbound::Broadcast(payload) => match payload.as_ref() {
                    Payload::Vote(v) if v.slot == 2 && v.sender == NodeId(1) => Some(v.target),
                    _ => None,
                },
                super::super::Outbound::Proposal { .. } => None,
            })
            .unwrap();
        assert_eq!(
            inline_vote, id,
            "inline control must vote for the proposal block"
        );
        engine
            .receive_referenced_proposal(NodeId(2), &proposal.clone().into(), 1401, 1401)
            .unwrap();
        engine
            .fetch_dependencies(&mut EngineTransition::empty())
            .unwrap();
        let Piece::Vote(vote) = &proposal.view[0] else {
            unreachable!()
        };
        let vote_id = Authentication::vote_id(vote).unwrap();
        let selector = SyncObjectSelector::ProtocolObject {
            protocol_object_kind: crate::VOTE,
            object_id: vote_id,
        };
        engine.next = Some((1500, 2, Phase::Vote));
        let event = consensus_api::EngineEvent {
            lifecycle_generation: 1,
            body: consensus_api::EngineEventBody::DataAvailable {
                selector,
                source_action_id: types::ActionId([1; 32]),
                work_request_id: types::WorkRequestId([2; 32]),
                source_kind: 1,
                recovery_session_id: None,
                objects: vec![AvailableObject {
                    object_ref: ActionObjectRef {
                        object_kind: ActionObjectKind::ProtocolObject,
                        object_id: vote_id,
                    },
                    canonical_bytes: borsh::to_vec(vote).unwrap(),
                }]
                .into(),
            },
        };
        let transition = engine
            .handle(
                event,
                consensus_api::EngineEventTiming {
                    received_unix_ms: 1499,
                    observed_unix_ms: 1501,
                    ingress_closed_through_unix_ms: Some(1500),
                },
            )
            .unwrap();
        let cast = transition
            .action_intents
            .iter()
            .find_map(|intent| {
                if let consensus_api::EngineActionIntent::Direct {
                    body: types::CanonicalActionBody::SendPeer { payload_borsh, .. },
                    ..
                } = intent
                    && let Ok(WirePayload::Vote(v)) =
                        borsh::from_slice::<WirePayload>(payload_borsh)
                    && v.slot == 2
                    && v.sender == NodeId(1)
                {
                    return Some(v.target);
                }
                None
            })
            .expect("no own slot-2 vote was emitted");
        assert_eq!(
            cast, id,
            "a pre-cutoff SYNC result was dispatched after Vote had already closed"
        );
    }

    #[test]
    fn gossip_pool_bounds_equivocations_without_pending_references() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(1400, Event::Wake).unwrap();
        for k in 1u16..=100 {
            let mut target = [0u8; 32];
            target[..2].copy_from_slice(&k.to_le_bytes());
            let vote = bundle
                .codec
                .authentication()
                .sign_vote(&keys[1], NodeId(2), 1, Hash32(target))
                .unwrap();
            engine
                .receive_wire(
                    NodeId(2),
                    std::sync::Arc::new(WirePayload::Vote(vote)),
                    1400,
                    1400,
                )
                .unwrap();
        }
        assert_eq!(engine.reference_votes.len(), 2);
        assert!(engine.referenced_proposals.is_empty());
    }

    #[test]
    fn a_cold_reference_uses_the_complete_content_arrival_cutoff() {
        for arrival in [1500, 1501] {
            let (_, bundle, keys) = crate::tests::setup(4096);
            let mut engine = super::super::test_engine(&bundle, keys[0].clone());
            engine.apply_protocol(900, Event::Wake).unwrap();
            engine
                .apply_protocol(
                    1300,
                    Event::Phase {
                        slot: 1,
                        phase: Phase::Confirm,
                        ingress_complete: true,
                    },
                )
                .unwrap();
            let proposal = proposal(&bundle, &keys);
            let id = Authentication::block_id(&proposal.block).unwrap();
            engine
                .apply_protocol(
                    1400,
                    Event::Receive {
                        payload: Payload::Block(proposal.block.clone()),
                        arrival_ms: 1400,
                    },
                )
                .unwrap();
            engine
                .apply_protocol(
                    1400,
                    Event::Validated {
                        block: id,
                        valid: true,
                    },
                )
                .unwrap();
            engine
                .receive_referenced_proposal(NodeId(2), &proposal.clone().into(), 1401, 1401)
                .unwrap();
            engine
                .apply_protocol(
                    1500,
                    Event::Phase {
                        slot: 2,
                        phase: Phase::Vote,
                        ingress_complete: false,
                    },
                )
                .unwrap();
            for piece in proposal.view.iter() {
                let Piece::Vote(vote) = piece else {
                    unreachable!()
                };
                engine.remember_vote(vote, arrival, false).unwrap();
            }
            engine.drive_proposal_references(arrival).unwrap();
            let proposal_id =
                crate::protocol::Protocol::message_id(&Payload::Propose(proposal)).unwrap();
            assert_eq!(
                engine.protocol.has_queued_message(proposal_id),
                arrival > 1500
            );
            engine.apply_protocol(1502, Event::IngressDrained).unwrap();
            let cast = engine
                .vote_outbox
                .iter()
                .find_map(|outbound| match outbound {
                    super::super::Outbound::Broadcast(payload) => match payload.as_ref() {
                        Payload::Vote(v) if v.slot == 2 && v.sender == NodeId(1) => Some(v.target),
                        _ => None,
                    },
                    super::super::Outbound::Proposal { .. } => None,
                })
                .unwrap();
            assert_eq!(
                cast,
                if arrival <= 1500 {
                    id
                } else {
                    Hash32(bundle.codec.genesis_block.0)
                }
            );
        }
    }

    #[test]
    fn sleeping_partitions_complete_after_wake_in_a_later_slot() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(1400, Event::Wake).unwrap();
        engine.apply_protocol(1401, Event::Sleep).unwrap();
        let proposal = proposal(&bundle, &keys);
        let view_hash = Authentication::view_hash(&proposal.view).unwrap();
        let parts = proposal
            .view
            .chunks(bundle.codec.part_piece_capacity)
            .enumerate()
            .map(|(i, pieces)| crate::ProposalPart {
                block: proposal.block.clone(),
                signature: proposal.signature,
                piece_count: u32::try_from(proposal.view.len()).unwrap(),
                view_hash,
                offset: u32::try_from(i * bundle.codec.part_piece_capacity).unwrap(),
                pieces: pieces.to_vec(),
            })
            .collect::<Vec<_>>();
        assert!(parts.len() > 1);
        engine
            .receive_wire(
                NodeId(2),
                std::sync::Arc::new(WirePayload::ProposalPart(parts[0].clone())),
                1402,
                1402,
            )
            .unwrap();
        engine.apply_protocol(1800, Event::Wake).unwrap();
        engine.drive_proposal_parts(1800).unwrap();
        assert_eq!(engine.proposal_assemblies.len(), 1);
        for part in &parts[1..] {
            engine
                .receive_wire(
                    NodeId(2),
                    std::sync::Arc::new(WirePayload::ProposalPart(part.clone())),
                    1801,
                    1801,
                )
                .unwrap();
        }
        let id = Authentication::block_id(&proposal.block).unwrap();
        engine
            .apply_protocol(
                2200,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        assert!(engine.protocol.block(id).is_some());
        assert!(engine.proposal_assemblies.is_empty());
        assert!(engine.proposal_pieces.is_empty());
    }

    #[test]
    fn invalid_references_release_extra_votes_without_evicting_gossip() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        engine.apply_protocol(1400, Event::Wake).unwrap();
        let auth = bundle.codec.authentication();
        let mut votes = Vec::new();
        for byte in [61, 62, 63] {
            let vote = auth
                .sign_vote(&keys[1], NodeId(2), 1, Hash32([byte; 32]))
                .unwrap();
            votes.push(vote);
        }
        for vote in &votes[..2] {
            engine.remember_vote(vote, 1400, false).unwrap();
        }
        let mut wire = ReferencedProposal::from(
            auth.sign_proposal(
                &keys[1],
                proposal(&bundle, &keys).block,
                vec![Piece::Vote(
                    auth.sign_vote(&keys[0], NodeId(1), 1, Hash32(bundle.codec.genesis_block.0))
                        .unwrap(),
                )],
            )
            .unwrap(),
        );
        let id = Authentication::vote_id(&votes[2]).unwrap();
        wire.view[0] = ProposalEvidence::Vote {
            voter: NodeId(1),
            id,
        };
        bundle
            .codec
            .decode_payload(
                crate::PROPOSE,
                &borsh::to_vec(&WirePayload::Propose(wire.clone())).unwrap(),
            )
            .unwrap();
        engine
            .receive_referenced_proposal(NodeId(2), &wire, 1400, 1400)
            .unwrap();
        engine.remember_vote(&votes[2], 1400, false).unwrap();
        assert_eq!(engine.reference_votes.len(), 3);
        engine.drive_proposal_references(1400).unwrap();
        assert!(engine.referenced_proposals.is_empty());
        assert_eq!(engine.reference_votes.len(), 2);
        assert!(!engine.reference_votes.contains_key(&id));
    }
}
