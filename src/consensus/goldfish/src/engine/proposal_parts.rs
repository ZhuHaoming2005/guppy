use super::{Engine, input};
use crate::{Authentication, Block, Event, Payload, Piece, Proposal, ProposalPart, WirePayload};
use consensus_api::{CandidateMap, EngineError, EngineTransition};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) enum Outbound {
    Broadcast(Arc<Payload>),
    Retry {
        recipient: types::NodeId,
        payload: Arc<WirePayload>,
    },
    Proposal {
        proposal: Arc<Proposal>,
        view_hash: types::Hash32,
        offset: usize,
    },
}
impl Outbound {
    pub(super) fn proposal_slot(&self) -> Option<u64> {
        match self {
            Self::Retry { payload, .. } => match payload.as_ref() {
                WirePayload::Propose(p) => Some(p.block.slot),
                WirePayload::ProposalPart(p) => Some(p.block.slot),
                _ => None,
            },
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
    parts: CandidateMap<u32, (Vec<Piece>, u64)>,
    received: usize,
    canonical_piece_bytes: usize,
    complete_arrival: Option<u64>,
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
        let Some((proposal, arrival_ms)) =
            assemble(&mut self.proposal_assemblies, sender, id, p, arrival)?
        else {
            return Ok(());
        };
        if self
            .codec
            .authentication
            .verify_proposal(&proposal)
            .is_err()
        {
            self.proposal_assemblies.remove_discard(&(sender, id));
            return Ok(());
        }
        self.apply_protocol(
            now,
            Event::Receive {
                arrival_ms,
                payload: Payload::Propose(proposal),
            },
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
        let part = ProposalPart {
            block: proposal.block.clone(),
            signature: proposal.signature,
            piece_count: u32::try_from(proposal.view.len()).map_err(input)?,
            view_hash,
            offset: u32::try_from(offset).map_err(input)?,
            pieces: proposal.view[offset..end].to_vec(),
        };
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
        self.broadcast(&WirePayload::ProposalPart(part), transition)
    }
}

// Successfully received fragments cannot be evicted: the sender has no missing-
// fragment notification or acknowledgement of complete proposal reception.
fn assemble(
    assemblies: &mut CandidateMap<(types::NodeId, types::Hash32), ProposalAssembly>,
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
        if *previous != part.pieces {
            assemblies.remove_discard(&key);
            return Ok(None);
        }
        if arrival >= *first_arrival {
            return Ok(None);
        }
    }
    let assembly = assemblies.entry(key).or_insert_with(|| ProposalAssembly {
        block: part.block.clone(),
        signature: part.signature,
        view_hash: part.view_hash,
        parts: CandidateMap::new(),
        received: 0,
        canonical_piece_bytes: 0,
        complete_arrival: None,
    });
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
            .map(borsh::to_vec)
            .transpose()
            .map_err(input)?;
        let after = assembly
            .parts
            .range(part.offset..)
            .next()
            .and_then(|(_, (pieces, _))| pieces.first())
            .map(borsh::to_vec)
            .transpose()
            .map_err(input)?;
        if before.is_some_and(|b| b >= first) || after.is_some_and(|a| a <= last) {
            assemblies.remove_discard(&key);
            return Ok(None);
        }
        // Serialized retained pieces, including each partition's Vec length.
        // This is diagnostic accounting, not a limit on valid historical views.
        assembly.canonical_piece_bytes = assembly
            .canonical_piece_bytes
            .checked_add(borsh::object_length(&part.pieces).map_err(input)?)
            .ok_or_else(|| input("retained proposal piece byte count overflow"))?;
        assembly.received += part.pieces.len();
        assembly
            .parts
            .insert_discard(part.offset, (part.pieces.clone(), arrival));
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
            .cloned()
            .collect(),
    };
    if Authentication::view_hash(&proposal.view).map_err(input)? != assembly.view_hash {
        assemblies.remove_discard(&key);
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

    fn receive(
        assemblies: &mut CandidateMap<(NodeId, Hash32), ProposalAssembly>,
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
        assemble(assemblies, sender, id, &part, arrival).unwrap()
    }

    #[test]
    fn authenticated_incomplete_commitments_account_for_retained_piece_bytes() {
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
            assert!(receive(&mut assemblies, codec, part.clone(), NodeId(4), 1000).is_none());
            assert!(receive(&mut assemblies, codec, part, NodeId(4), 1001).is_none());
            assert_eq!(assemblies.len(), count as usize);
            assert_eq!(
                assemblies
                    .values()
                    .map(|a| a.canonical_piece_bytes)
                    .sum::<usize>(),
                count as usize * piece_bytes,
            );
            assert!(
                assemblies
                    .values()
                    .all(|a| a.received == 1 && a.complete_arrival.is_none())
            );
        }
        println!(
            "retained incomplete assemblies=128, canonical piece bytes={}, duplicates add zero bytes",
            128 * piece_bytes
        );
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
                Piece::Vote(
                    auth.sign_vote(&keys[1], NodeId(2), slot, Hash32(root.0))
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
        receive(
            &mut assemblies,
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
            completed = receive(&mut assemblies, codec, part.clone(), NodeId(3), 1400);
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
            receive(&mut isolated, codec, parts[0].clone(), NodeId(4), 1600);
            let mut corrupt = if conflicting_offset == 0 {
                parts[1].clone()
            } else {
                parts[0].clone()
            };
            corrupt.offset = conflicting_offset;
            assert!(receive(&mut isolated, codec, corrupt, NodeId(4), 1601).is_none());
            assert!(
                isolated.is_empty(),
                "conflicting or repeated ranges retire only this source's assembly"
            );
        }
    }
    #[test]
    fn all_valid_interleaved_parts_complete_without_retransmission() {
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
        let mut completed = 0;
        let mut arrival = 1400;
        for offset in 0..2 {
            for p in &parts {
                arrival += 1;
                completed += usize::from(
                    receive(
                        &mut assemblies,
                        codec,
                        p[offset].clone(),
                        NodeId(3),
                        arrival,
                    )
                    .is_some(),
                );
            }
        }
        assert_eq!(completed, 5);
        assert_eq!(assemblies.len(), 5);
        assert!(assemblies.values().all(|a| a.complete_arrival.is_some()));
    }
}
