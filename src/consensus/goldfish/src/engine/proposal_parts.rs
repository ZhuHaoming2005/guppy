use super::{Engine, input};
use crate::{Authentication, Block, Event, Payload, Piece, Proposal, ProposalPart, WirePayload};
use consensus_api::{CandidateMap, EngineError, EngineTransition};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) enum Outbound {
    Broadcast(Arc<Payload>),
    Proposal {
        proposal: Arc<Proposal>,
        view_hash: types::Hash32,
        offset: usize,
    },
}
impl Outbound {
    pub(super) fn proposal_slot(&self) -> Option<u64> {
        match self {
            Self::Broadcast(payload) => match payload.as_ref() {
                Payload::Propose(p) => Some(p.block.slot),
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
    view_hash: types::Hash32,
    parts: CandidateMap<u32, (Vec<Arc<Piece>>, u64)>,
    pending: Option<(ProposalPart, u64, bool)>,
    received: usize,
    canonical_piece_bytes: usize,
    complete_arrival: Option<u64>,
    pub(super) retained_sleep: bool,
}

#[derive(Clone, Debug)]
pub(super) struct PooledPiece {
    piece: Arc<Piece>,
    references: usize,
}

impl Engine {
    pub(super) fn receive_wire(
        &mut self,
        sender: types::NodeId,
        payload: Arc<WirePayload>,
        arrival: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        // The codec has authenticated this frame and its signed commitment.
        if let WirePayload::Propose(proposal) = payload.as_ref() {
            return self.receive_referenced_proposal(sender, proposal, arrival, now);
        }
        if let WirePayload::Vote(vote) = payload.as_ref() {
            self.remember_vote(vote, arrival, false)?;
        }
        let WirePayload::ProposalPart(p) = payload.as_ref() else {
            return self.apply_protocol(
                now,
                Event::Receive {
                    payload: Arc::unwrap_or_clone(payload)
                        .complete()
                        .expect("complete frame"),
                    arrival_ms: arrival,
                },
            );
        };
        let id = Authentication::proposal_id(&p.block, p.piece_count, p.view_hash, &p.signature)
            .map_err(input)?;
        if self.protocol.has_message(id) {
            return Ok(());
        }
        let key = (sender, id);
        ensure_assembly(&mut self.proposal_assemblies, sender, id, p)?;
        let assembly = self
            .proposal_assemblies
            .get_mut(&key)
            .expect("admitted assembly");
        assembly.retained_sleep |= !self.protocol.awake();
        if let Some((pending, at, _)) = &mut assembly.pending
            && pending.offset == p.offset
        {
            if pending == p {
                *at = (*at).min(arrival);
            } else {
                self.remove_proposal_assembly(key)?;
            }
            return Ok(());
        }
        if assembly.parts.contains_key(&p.offset) {
            return self.accept_verified_part(sender, id, p, arrival, now);
        }
        if assembly.received + p.pieces.len() == p.piece_count as usize {
            // At most this last frame is unverified. A complete signed view
            // transfers to the ordinary atomic proposal validation handler,
            // which owns timed validation and retains the full receipt cutoff.
            return self.accept_verified_part(sender, id, p, arrival, now);
        }
        // Known dependencies require no asynchronous quarantine and preserve
        // receipt cutoffs even when host dispatch happens after the deadline.
        match self.protocol.fragment_ready(&p.pieces) {
            Some(true) => return self.accept_verified_part(sender, id, p, arrival, now),
            Some(false) => {
                self.remove_proposal_assembly(key)?;
                return Ok(());
            }
            None => {}
        }
        if assembly.pending.is_some() {
            return Err(EngineError::IngressBackpressured);
        }
        assembly.pending = Some((p.clone(), arrival, false));
        Ok(())
    }

    pub(super) fn drive_proposal_parts(&mut self, now: u64) -> Result<(), EngineError> {
        if self.protocol.awake() {
            let expired = self
                .proposal_assemblies
                .iter()
                .filter_map(|(key, assembly)| {
                    (!assembly.retained_sleep
                        && self.protocol.proposal_expired(assembly.block.slot))
                    .then_some(*key)
                })
                .collect::<Vec<_>>();
            for key in expired {
                self.remove_proposal_assembly(key)?;
            }
        }
        self.release_orphaned_fragments(now)?;
        if !self.protocol.awake() {
            return Ok(());
        }
        let pending = self
            .proposal_assemblies
            .iter()
            .filter_map(|(key, a)| a.pending.as_ref().map(|p| (*key, p.clone())))
            .collect::<Vec<_>>();
        for ((sender, id), (part, arrival, staged)) in pending {
            if !self.proposal_assemblies.contains_key(&(sender, id)) {
                continue;
            }
            if part.block.slot > self.protocol.slot() {
                continue;
            }
            if self
                .protocol
                .pending_deadline()
                .is_some_and(|(cutoff, _)| arrival > cutoff)
            {
                continue;
            }
            let stage_id = crypto::hash_borsh("GOLDFISH_FRAGMENT", &(sender, id, part.offset))
                .map_err(input)?;
            if !staged {
                self.apply_protocol(
                    now,
                    Event::StageFragment {
                        id: stage_id,
                        pieces: part.pieces.clone(),
                    },
                )?;
                self.proposal_assemblies
                    .get_mut(&(sender, id))
                    .expect("pending assembly")
                    .pending
                    .as_mut()
                    .expect("pending part")
                    .2 = true;
            }
            let ready = if self.protocol.fragment_rejected(stage_id) {
                Some(false)
            } else {
                self.protocol.fragment_ready(&part.pieces)
            };
            let Some(valid) = ready else {
                continue;
            };
            self.proposal_assemblies
                .get_mut(&(sender, id))
                .expect("pending assembly")
                .pending = None;
            if valid {
                self.accept_verified_part(sender, id, &part, arrival, now)?;
            } else {
                self.remove_proposal_assembly((sender, id))?;
            }
            self.apply_protocol(now, Event::ReleaseFragment { id: stage_id })?;
        }
        self.release_orphaned_fragments(now)?;
        Ok(())
    }

    fn release_orphaned_fragments(&mut self, now: u64) -> Result<(), EngineError> {
        let active = self
            .proposal_assemblies
            .iter()
            .filter_map(|((sender, id), a)| {
                a.pending
                    .as_ref()
                    .filter(|(_, _, staged)| *staged)
                    .map(|(p, _, _)| {
                        crypto::hash_borsh("GOLDFISH_FRAGMENT", &(*sender, *id, p.offset))
                            .map_err(input)
                    })
            })
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        for id in self.protocol.orphaned_fragments(&active) {
            self.apply_protocol(now, Event::ReleaseFragment { id })?;
        }
        Ok(())
    }

    fn accept_verified_part(
        &mut self,
        sender: types::NodeId,
        id: types::Hash32,
        part: &ProposalPart,
        arrival: u64,
        now: u64,
    ) -> Result<(), EngineError> {
        let Some((proposal, arrival_ms)) = assemble(
            &mut self.proposal_assemblies,
            &mut self.proposal_pieces,
            sender,
            id,
            part,
            arrival,
        )?
        else {
            return Ok(());
        };
        if self
            .codec
            .authentication
            .verify_proposal(&proposal)
            .is_err()
        {
            self.remove_proposal_assembly((sender, id))?;
            return Ok(());
        }
        self.remember_payload_votes(&Payload::Propose(proposal.clone()), arrival_ms)?;
        let retained_sleep = self.proposal_assemblies[&(sender, id)].retained_sleep;
        self.apply_protocol(
            now,
            if retained_sleep {
                Event::ReceiveRetainedProposal {
                    proposal,
                    arrival_ms,
                }
            } else {
                Event::Receive {
                    arrival_ms,
                    payload: Payload::Propose(proposal),
                }
            },
        )
    }

    pub(super) fn remove_proposal_assembly(
        &mut self,
        key: (types::NodeId, types::Hash32),
    ) -> Result<(), EngineError> {
        remove_assembly(
            &mut self.proposal_assemblies,
            &mut self.proposal_pieces,
            key,
        )
    }

    pub(super) fn broadcast_proposal_part(
        &mut self,
        proposal: Arc<Proposal>,
        view_hash: types::Hash32,
        offset: usize,
        transition: &mut EngineTransition,
    ) -> Result<(), EngineError> {
        let end = offset
            .saturating_add(self.codec.part_piece_capacity)
            .min(proposal.view.len());
        let bytes = encode_part(&proposal, view_hash, offset, end)?;
        let refs = crate::codec::proposal_refs(&proposal.block, &proposal.view[offset..end]);
        let slot = proposal.block.slot;
        if end < proposal.view.len() {
            self.outbox.insert(
                0,
                Outbound::Proposal {
                    proposal,
                    view_hash,
                    offset: end,
                },
            );
        }
        self.send_encoded(
            (crate::PROPOSAL_PART, slot),
            &bytes.into(),
            &refs,
            None,
            transition,
        )
    }
}

fn encode_part(
    proposal: &Proposal,
    view_hash: types::Hash32,
    offset: usize,
    end: usize,
) -> Result<Vec<u8>, EngineError> {
    // The enum tag and borrowed slice retain the exact ProposalPart Vec encoding.
    consensus_api::canonical_encode(&(
        u8::try_from(crate::PROPOSAL_PART).expect("wire payload tag"),
        &proposal.block,
        proposal.signature,
        u32::try_from(proposal.view.len()).map_err(input)?,
        view_hash,
        u32::try_from(offset).map_err(input)?,
        &proposal.view[offset..end],
    ))
    .map_err(input)
}

fn ensure_assembly(
    assemblies: &mut CandidateMap<(types::NodeId, types::Hash32), ProposalAssembly>,
    sender: types::NodeId,
    id: types::Hash32,
    part: &ProposalPart,
) -> Result<(), EngineError> {
    if assemblies.contains_key(&(sender, id)) {
        return Ok(());
    }
    // Every authenticated forwarder/proposer pair owns one commitment. A Byzantine
    // proposer cannot consume another proposer's quota; refusal requires explicit retry.
    if assemblies
        .iter()
        .any(|((source, _), a)| *source == sender && a.block.proposer == part.block.proposer)
    {
        return Err(EngineError::IngressBackpressured);
    }
    assemblies.insert_discard(
        (sender, id),
        ProposalAssembly {
            block: part.block.clone(),
            signature: part.signature,
            view_hash: part.view_hash,
            parts: CandidateMap::new(),
            pending: None,
            received: 0,
            canonical_piece_bytes: 0,
            complete_arrival: None,
            retained_sleep: false,
        },
    );
    Ok(())
}

fn remove_assembly(
    assemblies: &mut CandidateMap<(types::NodeId, types::Hash32), ProposalAssembly>,
    pool: &mut CandidateMap<types::Hash32, PooledPiece>,
    key: (types::NodeId, types::Hash32),
) -> Result<(), EngineError> {
    let Some(assembly) = assemblies.remove(&key) else {
        return Ok(());
    };
    for piece in assembly.parts.values().flat_map(|(pieces, _)| pieces) {
        let id = crypto::hash_borsh("GOLDFISH_FRAGMENT_PIECE", piece.as_ref()).map_err(input)?;
        let pooled = pool.get_mut(&id).expect("pooled assembly piece");
        pooled.references -= 1;
        if pooled.references == 0 {
            pool.remove_discard(&id);
        }
    }
    // Counts belong to this candidate's assemblies. Older snapshots may still
    // own Arcs, but cannot keep a retired entry in the current candidate's index.
    Ok(())
}

// Successfully received fragments cannot be evicted: the sender has no missing-
// fragment notification or acknowledgement of complete proposal reception.
fn assemble(
    assemblies: &mut CandidateMap<(types::NodeId, types::Hash32), ProposalAssembly>,
    pool: &mut CandidateMap<types::Hash32, PooledPiece>,
    sender: types::NodeId,
    id: types::Hash32,
    part: &ProposalPart,
    arrival: u64,
) -> Result<Option<(Proposal, u64)>, EngineError> {
    let key = (sender, id);
    if let Some((previous, first_arrival)) = assemblies
        .get(&key)
        .and_then(|assembly| assembly.parts.get(&part.offset))
    {
        if !previous.iter().map(Arc::as_ref).eq(part.pieces.iter()) {
            remove_assembly(assemblies, pool, key)?;
            return Ok(None);
        }
        if arrival >= *first_arrival {
            return Ok(None);
        }
    }
    ensure_assembly(assemblies, sender, id, part)?;
    let assembly = assemblies.get_mut(&key).expect("admitted assembly");
    if let Some((_, first_arrival)) = assembly.parts.get_mut(&part.offset) {
        *first_arrival = arrival;
    } else {
        // Full views are strictly canonical. Check neighboring received ranges now,
        // so repeated pieces cannot fill an enormous, never-completing declaration.
        let first = borsh::to_vec(part.pieces.first().expect("codec checked nonempty part"))
            .map_err(input)?;
        let last = borsh::to_vec(part.pieces.last().expect("codec checked nonempty part"))
            .map_err(input)?;
        let before = assembly
            .parts
            .range(..part.offset)
            .next_back()
            .and_then(|(_, (pieces, _))| pieces.last())
            .map(|piece| borsh::to_vec(piece.as_ref()))
            .transpose()
            .map_err(input)?;
        let after = assembly
            .parts
            .range(part.offset..)
            .next()
            .and_then(|(_, (pieces, _))| pieces.first())
            .map(|piece| borsh::to_vec(piece.as_ref()))
            .transpose()
            .map_err(input)?;
        if before.is_some_and(|b| b >= first) || after.is_some_and(|a| a <= last) {
            remove_assembly(assemblies, pool, key)?;
            return Ok(None);
        }
        // Serialized retained pieces, including each partition's Vec length.
        // This is diagnostic accounting, not a limit on valid historical views.
        assembly.canonical_piece_bytes = assembly
            .canonical_piece_bytes
            .checked_add(borsh::object_length(&part.pieces).map_err(input)?)
            .ok_or_else(|| input("retained proposal piece byte count overflow"))?;
        assembly.received += part.pieces.len();
        let pieces = part
            .pieces
            .iter()
            .map(|piece| {
                let id = crypto::hash_borsh("GOLDFISH_FRAGMENT_PIECE", piece).map_err(input)?;
                if let Some(pooled) = pool.get_mut(&id) {
                    pooled.references += 1;
                    return Ok(Arc::clone(&pooled.piece));
                }
                let piece = Arc::new(piece.clone());
                pool.insert_discard(
                    id,
                    PooledPiece {
                        piece: Arc::clone(&piece),
                        references: 1,
                    },
                );
                Ok(piece)
            })
            .collect::<Result<Vec<_>, EngineError>>()?;
        assembly
            .parts
            .insert_discard(part.offset, (pieces, arrival));
    }
    if assembly.received != part.piece_count as usize {
        return Ok(None);
    }
    let arrival = assembly
        .parts
        .values()
        .map(|(_, at)| *at)
        .max()
        .expect("complete view");
    if assembly
        .complete_arrival
        .is_some_and(|known| known <= arrival)
    {
        return Ok(None);
    }
    let proposal = Proposal {
        block: assembly.block.clone(),
        signature: assembly.signature,
        view: assembly
            .parts
            .values()
            .flat_map(|(pieces, _)| pieces)
            .map(|piece| piece.as_ref().clone())
            .collect::<Vec<_>>()
            .into(),
    };
    if Authentication::view_hash(&proposal.view).map_err(input)? != assembly.view_hash {
        remove_assembly(assemblies, pool, key)?;
        return Ok(None);
    }
    // Host dispatch may reorder receipts. A queued complete copy cannot discard
    // earlier parts, including duplicates still in ingress from this source.
    assembly.complete_arrival = Some(arrival);
    Ok(Some((proposal, arrival)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Codec, PROPOSAL_PART};
    use types::{BlockId, BlockValue, Hash32, NodeId};

    #[test]
    fn borrowed_part_encoding_preserves_wire_bytes_and_object_refs() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let root = codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[3],
                NodeId(4),
                2,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([81; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let view = Authentication::canonical_view(vec![
            Piece::Vote(
                auth.sign_vote(&keys[1], NodeId(2), 1, Hash32(root.0))
                    .unwrap(),
            ),
            Piece::Block(block.clone()),
        ])
        .unwrap();
        let proposal = Proposal {
            block,
            view: view.into(),
            signature: [7; 96],
        };
        let hash = Authentication::view_hash(&proposal.view).unwrap();
        for (offset, end) in [(0, 1), (1, 2), (0, 2)] {
            let owned = WirePayload::ProposalPart(ProposalPart {
                block: proposal.block.clone(),
                signature: proposal.signature,
                piece_count: 2,
                view_hash: hash,
                offset: u32::try_from(offset).unwrap(),
                pieces: proposal.view[offset..end].to_vec(),
            });
            assert_eq!(
                encode_part(&proposal, hash, offset, end).unwrap(),
                borsh::to_vec(&owned).unwrap()
            );
            assert_eq!(
                crate::codec::proposal_refs(&proposal.block, &proposal.view[offset..end]),
                crate::codec::object_refs(&owned)
            );
        }
    }

    fn receive(
        assemblies: &mut CandidateMap<(NodeId, Hash32), ProposalAssembly>,
        pool: &mut CandidateMap<Hash32, PooledPiece>,
        codec: &Codec,
        part: ProposalPart,
        sender: NodeId,
        arrival: u64,
    ) -> Option<(Proposal, u64)> {
        let payload = codec
            .decode_payload(
                PROPOSAL_PART,
                &borsh::to_vec(&WirePayload::ProposalPart(part)).unwrap(),
            )
            .unwrap();
        let WirePayload::ProposalPart(part) = payload else {
            unreachable!()
        };
        let id = Authentication::proposal_id(
            &part.block,
            part.piece_count,
            part.view_hash,
            &part.signature,
        )
        .unwrap();
        assemble(assemblies, pool, sender, id, &part, arrival).unwrap()
    }

    #[test]
    fn authenticated_incomplete_commitments_backpressure_without_eviction() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let root = codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[3],
                NodeId(4),
                2,
                types::Hash32(root.0),
                BlockValue {
                    block_id: BlockId([81; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let pieces = vec![Piece::Vote(
            auth.sign_vote(&keys[1], NodeId(2), 1, types::Hash32(root.0))
                .unwrap(),
        )];
        let piece_bytes = borsh::object_length(&pieces).unwrap();
        let mut assemblies = CandidateMap::new();
        let mut pool = CandidateMap::new();
        for count in 1..=128_u32 {
            let piece_count = u32::MAX - count;
            let view_hash = types::Hash32([81; 32]);
            // A member can sign an unfulfillable declaration with its own key;
            // this is not an invented or modified unauthenticated commitment.
            let digest = crypto::hash_borsh(
                "GOLDFISH_PROPOSAL",
                &(
                    crate::PROTOCOL_ID,
                    codec.genesis_hash,
                    (&block, piece_count, view_hash),
                ),
            )
            .unwrap();
            let part = ProposalPart {
                block: block.clone(),
                signature: keys[3].sign(digest.as_bytes()),
                piece_count,
                view_hash,
                offset: 0,
                pieces: pieces.clone(),
            };
            let id = Authentication::proposal_id(
                &part.block,
                part.piece_count,
                part.view_hash,
                &part.signature,
            )
            .unwrap();
            codec.verify_part(&part).unwrap();
            let before = assemblies.clone();
            let result = assemble(&mut assemblies, &mut pool, NodeId(4), id, &part, 1000);
            if count == 1 {
                assert!(result.unwrap().is_none());
            } else {
                assert!(matches!(result, Err(EngineError::IngressBackpressured)));
                assert!(
                    assemblies.ptr_eq(&before),
                    "denied admission preserves accepted fragments"
                );
            }
            assert_eq!(assemblies.len(), 1);
            assert_eq!(
                assemblies
                    .values()
                    .map(|a| a.canonical_piece_bytes)
                    .sum::<usize>(),
                piece_bytes,
            );
            assert!(
                assemblies
                    .values()
                    .all(|a| a.received == 1 && a.complete_arrival.is_none())
            );
        }
    }

    #[test]
    fn committee_quotas_isolate_proposers_and_share_verified_piece_storage() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let root = codec.genesis_block;
        let piece = Piece::Vote(
            auth.sign_vote(&keys[1], NodeId(2), 1, Hash32(root.0))
                .unwrap(),
        );
        let mut assemblies = CandidateMap::new();
        let mut pool = CandidateMap::new();
        for proposer in 1..=4_u8 {
            let block = auth
                .sign_block(
                    &keys[usize::from(proposer - 1)],
                    NodeId(u32::from(proposer)),
                    2,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([proposer; 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let count = u32::MAX;
            let view_hash = Hash32([99; 32]);
            let digest = crypto::hash_borsh(
                "GOLDFISH_PROPOSAL",
                &(
                    crate::PROTOCOL_ID,
                    codec.genesis_hash,
                    (&block, count, view_hash),
                ),
            )
            .unwrap();
            let part = ProposalPart {
                block,
                signature: keys[usize::from(proposer - 1)].sign(digest.as_bytes()),
                piece_count: count,
                view_hash,
                offset: 0,
                pieces: vec![piece.clone()],
            };
            codec.verify_part(&part).unwrap();
            let id = Authentication::proposal_id(&part.block, count, view_hash, &part.signature)
                .unwrap();
            for sender in 1..=4 {
                assert!(
                    assemble(&mut assemblies, &mut pool, NodeId(sender), id, &part, 1000)
                        .unwrap()
                        .is_none()
                );
            }
        }
        assert_eq!(assemblies.len(), 16);
        assert_eq!(
            pool.len(),
            1,
            "committee fanout retains one verified payload allocation"
        );
        let first = &assemblies.values().next().unwrap().parts[&0].0[0];
        assert!(
            assemblies
                .values()
                .all(|a| Arc::ptr_eq(first, &a.parts[&0].0[0]))
        );
        let retained = assemblies.clone();
        let retained_pool = pool.clone();
        let keys = assemblies.keys().copied().collect::<Vec<_>>();
        for key in &keys[..keys.len() - 1] {
            remove_assembly(&mut assemblies, &mut pool, *key).unwrap();
        }
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.values().next().unwrap().references, 1);
        remove_assembly(&mut assemblies, &mut pool, *keys.last().unwrap()).unwrap();
        assert!(assemblies.is_empty());
        assert!(
            pool.is_empty(),
            "old snapshots cannot retain a current index entry"
        );
        assert_eq!(retained.len(), 16);
        assert_eq!(retained_pool.values().next().unwrap().references, 16);
    }

    #[test]
    fn conflicting_pending_parts_release_piece_indexes_across_candidate_snapshots() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let codec = bundle.codec.clone();
        let auth = codec.authentication.clone();
        let root = codec.genesis_block;
        let mut engine = super::super::test_engine(&bundle, keys[0].clone());
        let now = 51_800;
        engine.protocol.apply(now, Event::Wake).unwrap();
        assert_eq!(engine.protocol.slot(), 128);
        for slot in 1..=32_u64 {
            let mut block_id = [81; 32];
            block_id[..8].copy_from_slice(&slot.to_le_bytes());
            let block = auth
                .sign_block(
                    &keys[3],
                    NodeId(4),
                    129,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId(block_id),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let piece_count = u32::MAX;
            let view_hash = Hash32([81; 32]);
            let digest = crypto::hash_borsh(
                "GOLDFISH_PROPOSAL",
                &(
                    crate::PROTOCOL_ID,
                    engine.codec.genesis_hash,
                    (&block, piece_count, view_hash),
                ),
            )
            .unwrap();
            let mut part = ProposalPart {
                block,
                signature: keys[3].sign(digest.as_bytes()),
                piece_count,
                view_hash,
                offset: 0,
                pieces: vec![Piece::Vote(
                    auth.sign_vote(&keys[1], NodeId(2), 128, Hash32(root.0))
                        .unwrap(),
                )],
            };
            engine.codec.verify_part(&part).unwrap();
            engine
                .receive_wire(
                    NodeId(4),
                    Arc::new(WirePayload::ProposalPart(part.clone())),
                    now,
                    now,
                )
                .unwrap();
            part.offset = 1;
            part.pieces = vec![Piece::Vote(
                auth.sign_vote(&keys[3], NodeId(4), 128, Hash32([202; 32]))
                    .unwrap(),
            )];
            engine.codec.verify_part(&part).unwrap();
            engine
                .receive_wire(
                    NodeId(4),
                    Arc::new(WirePayload::ProposalPart(part.clone())),
                    now,
                    now,
                )
                .unwrap();
            let mut next = engine.clone();
            part.pieces = vec![Piece::Vote(
                auth.sign_vote(&keys[3], NodeId(4), 128, Hash32([203; 32]))
                    .unwrap(),
            )];
            engine.codec.verify_part(&part).unwrap();
            next.receive_wire(
                NodeId(4),
                Arc::new(WirePayload::ProposalPart(part)),
                now,
                now,
            )
            .unwrap();
            next.drive_proposal_parts(now).unwrap();
            assert!(next.proposal_assemblies.is_empty());
            assert!(next.proposal_pieces.is_empty());
            assert_eq!(engine.proposal_assemblies.len(), 1);
            assert_eq!(engine.proposal_pieces.len(), 1);
            engine = next;
        }
    }

    #[test]
    fn long_reordered_views_reject_conflicting_ranges() {
        let (_, bundle, keys) = crate::tests::setup(2000);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let root = codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[3],
                NodeId(4),
                65,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([219; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let view = (1..=64)
            .map(|slot| {
                Piece::Block(
                    auth.sign_block(
                        &keys[1],
                        NodeId(2),
                        slot,
                        Hash32(root.0),
                        BlockValue {
                            block_id: BlockId([u8::try_from(slot).unwrap(); 32]),
                            parent_block_id: root,
                            height: 1,
                        },
                    )
                    .unwrap(),
                )
            })
            .collect();
        let proposal = auth.sign_proposal(&keys[3], block.clone(), view).unwrap();
        let parts = proposal
            .view
            .chunks(codec.part_piece_capacity)
            .enumerate()
            .map(|(index, pieces)| ProposalPart {
                block: block.clone(),
                signature: proposal.signature,
                view_hash: Authentication::view_hash(&proposal.view).unwrap(),
                piece_count: u32::try_from(proposal.view.len()).unwrap(),
                offset: u32::try_from(index * codec.part_piece_capacity).unwrap(),
                pieces: pieces.to_vec(),
            })
            .collect::<Vec<_>>();
        let mut assemblies = CandidateMap::new();
        let mut pool = CandidateMap::new();
        receive(
            &mut assemblies,
            &mut pool,
            codec,
            parts.last().unwrap().clone(),
            NodeId(3),
            1000,
        );
        let retained = assemblies.clone();
        for arrival in [1000, 1001] {
            assert!(
                receive(
                    &mut assemblies,
                    &mut pool,
                    codec,
                    parts.last().unwrap().clone(),
                    NodeId(3),
                    arrival,
                )
                .is_none()
            );
            assert!(
                assemblies.ptr_eq(&retained),
                "duplicate keeps shared candidate storage"
            );
        }
        assert!(
            receive(
                &mut assemblies,
                &mut pool,
                codec,
                parts.last().unwrap().clone(),
                NodeId(3),
                999,
            )
            .is_none()
        );
        assert!(!assemblies.ptr_eq(&retained));
        assert_eq!(
            retained
                .values()
                .next()
                .unwrap()
                .parts
                .values()
                .next()
                .unwrap()
                .1,
            1000
        );
        assert_eq!(
            assemblies
                .values()
                .next()
                .unwrap()
                .parts
                .values()
                .next()
                .unwrap()
                .1,
            999
        );
        let mut completed = None;
        for part in parts[..parts.len() - 1].iter().rev() {
            completed = receive(
                &mut assemblies,
                &mut pool,
                codec,
                part.clone(),
                NodeId(3),
                1400,
            );
        }
        let (received, _) = completed.expect("reordered history completes");
        assert_eq!(received, proposal);
        auth.verify_proposal(&received).unwrap();
        assert_eq!(assemblies.len(), 1);
        assert!(
            assemblies
                .values()
                .all(|a| a.complete_arrival == Some(1400))
        );

        let mut malformed = parts[0].clone();
        malformed.pieces.swap(0, 1);
        assert!(
            codec
                .decode_payload(
                    PROPOSAL_PART,
                    &borsh::to_vec(&WirePayload::ProposalPart(malformed)).unwrap()
                )
                .is_err()
        );
        for conflicting_offset in [0, parts[1].offset] {
            let mut isolated = CandidateMap::new();
            let mut isolated_pool = CandidateMap::new();
            receive(
                &mut isolated,
                &mut isolated_pool,
                codec,
                parts[0].clone(),
                NodeId(4),
                1600,
            );
            let mut corrupt = if conflicting_offset == 0 {
                parts[1].clone()
            } else {
                parts[0].clone()
            };
            corrupt.offset = conflicting_offset;
            assert!(
                receive(
                    &mut isolated,
                    &mut isolated_pool,
                    codec,
                    corrupt,
                    NodeId(4),
                    1601
                )
                .is_none()
            );
            assert!(
                isolated.is_empty(),
                "conflicting or repeated ranges retire only this source's assembly"
            );
        }
    }
    #[test]
    fn competing_valid_commitments_complete_after_explicit_retry() {
        let (_, bundle, keys) = crate::tests::setup(822);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let root = codec.genesis_block;
        let view = (1..=4)
            .map(|m| {
                Piece::Vote(
                    auth.sign_vote(
                        &keys[m - 1],
                        NodeId(u32::try_from(m).unwrap()),
                        1,
                        Hash32(root.0),
                    )
                    .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let mut parts = Vec::new();
        for (left, right) in [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)] {
            let block = auth
                .sign_block(
                    &keys[3],
                    NodeId(4),
                    2,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([181; 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap();
            let proposal = auth
                .sign_proposal(
                    &keys[3],
                    block,
                    vec![view[left].clone(), view[right].clone()],
                )
                .unwrap();
            auth.verify_proposal(&proposal).unwrap();
            parts.push(
                proposal
                    .view
                    .iter()
                    .enumerate()
                    .map(|(offset, piece)| ProposalPart {
                        block: proposal.block.clone(),
                        signature: proposal.signature,
                        piece_count: 2,
                        view_hash: Authentication::view_hash(&proposal.view).unwrap(),
                        offset: u32::try_from(offset).unwrap(),
                        pieces: vec![piece.clone()],
                    })
                    .collect::<Vec<_>>(),
            );
        }
        let mut assemblies = CandidateMap::new();
        let mut pool = CandidateMap::new();
        receive(
            &mut assemblies,
            &mut pool,
            codec,
            parts[0][0].clone(),
            NodeId(3),
            1400,
        );
        for p in &parts[1..] {
            let id = Authentication::proposal_id(&p[0].block, 2, p[0].view_hash, &p[0].signature)
                .unwrap();
            assert!(matches!(
                assemble(&mut assemblies, &mut pool, NodeId(3), id, &p[0], 1401),
                Err(EngineError::IngressBackpressured)
            ));
        }
        assert!(
            receive(
                &mut assemblies,
                &mut pool,
                codec,
                parts[0][1].clone(),
                NodeId(3),
                1402
            )
            .is_some()
        );
        // The protocol removes a processed complete commitment. Every denied
        // commitment can then retry both fragments without truncated evidence.
        for p in &parts[1..] {
            assemblies.clear();
            pool.clear();
            assert!(
                receive(
                    &mut assemblies,
                    &mut pool,
                    codec,
                    p[1].clone(),
                    NodeId(3),
                    1403
                )
                .is_none()
            );
            assert!(
                receive(
                    &mut assemblies,
                    &mut pool,
                    codec,
                    p[0].clone(),
                    NodeId(3),
                    1404
                )
                .is_some()
            );
        }
    }
}
