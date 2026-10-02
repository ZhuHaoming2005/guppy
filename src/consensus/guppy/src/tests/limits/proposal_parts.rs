use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn frames(transition: &EngineTransition) -> Vec<WirePayload> {
    transition
        .action_intents
        .iter()
        .filter_map(|i| match i {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::SendPeer {
                        recipient,
                        payload_borsh,
                        ..
                    },
                ..
            } if *recipient == NodeId(2) => Some(borsh::from_slice(payload_borsh).unwrap()),
            _ => None,
        })
        .collect()
}

pub(super) fn validate(
    engine: &mut dyn ConsensusEngine,
    transition: &EngineTransition,
    value: &BlockValue,
    now: u64,
) -> EngineTransition {
    let (class, subject, authorization_digest) = transition
        .action_intents
        .iter()
        .find_map(|i| match i {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::LocalWork {
                        work:
                            LocalWorkBody::ValidateBlock {
                                class,
                                subject,
                                authorization_digest,
                                block_id,
                                ..
                            },
                    },
                ..
            } if *block_id == value.block_id => {
                Some((*class, subject.clone(), *authorization_digest))
            }
            _ => None,
        })
        .expect("block validation requested");
    apply(
        engine,
        EngineEventBody::ValidationCompleted {
            work_request_id: WorkRequestId([2; 32]),
            source_action_id: ActionId([2; 32]),
            class,
            subject,
            authorization_digest,
            outcome: 1,
            block_value: Some(value.clone()),
        },
        now,
    )
}

pub(super) fn proposal_ready(value: BlockValue) -> EngineEventBody {
    EngineEventBody::ProposalReady {
        work_request_id: WorkRequestId([1; 32]),
        source_action_id: ActionId([1; 32]),
        block_ref: ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32(value.block_id.0),
        },
        block_value: value,
    }
}

#[test]
fn equivocating_votes_produce_complete_bounded_proposal_parts_without_stopping() {
    for (maximum, extra_blocks) in [(1001, 0_u8), (1001, 30), (589, 30)] {
        let (mut engine, bundle, keys) = setup(maximum);
        wake(&mut *engine);
        tick(&mut *engine, 1000);
        let genesis = bundle.codec.genesis_block;
        let b1 = build(
            &mut *engine,
            BlockValue {
                block_id: BlockId([11; 32]),
                parent_block_id: genesis,
                height: 1,
            },
            1003,
        )
        .block;
        tick(&mut *engine, 1101);
        tick(&mut *engine, 1201);
        let b2 = build(
            &mut *engine,
            BlockValue {
                block_id: BlockId([12; 32]),
                parent_block_id: b1.value.block_id,
                height: 2,
            },
            1203,
        )
        .block;
        tick(&mut *engine, 1301);
        let id2 = Authentication::block_id(&b2).unwrap();
        for member in 2..=4 {
            apply(
                &mut *engine,
                peer_vote(&bundle, &keys, member, 2, id2),
                1300 + u64::from(member),
            );
        }
        apply(
            &mut *engine,
            peer_vote(&bundle, &keys, 2, 2, Hash32(genesis.0)),
            1305,
        );
        for i in 0..extra_blocks {
            let block = bundle
                .codec
                .authentication
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    1,
                    Hash32(genesis.0),
                    BlockValue {
                        block_id: BlockId([i + 60; 32]),
                        parent_block_id: genesis,
                        height: 1,
                    },
                )
                .unwrap();
            let target = Authentication::block_id(&block).unwrap();
            let t = apply(
                &mut *engine,
                peer_payload(&bundle, WirePayload::Block(block.clone()), 2),
                1305,
            );
            validate(&mut *engine, &t, &block.value, 1305);
            apply(&mut *engine, peer_vote(&bundle, &keys, 2, 2, target), 1305);
        }
        tick(&mut *engine, 1401);
        let b3 = build(
            &mut *engine,
            BlockValue {
                block_id: BlockId([13; 32]),
                parent_block_id: b2.value.block_id,
                height: 3,
            },
            1403,
        )
        .block;
        tick(&mut *engine, 1501);
        tick(&mut *engine, 1601);
        let mut t = apply(
            &mut *engine,
            proposal_ready(BlockValue {
                block_id: BlockId([14; 32]),
                parent_block_id: b3.value.block_id,
                height: 4,
            }),
            1602,
        );
        let total = 5 + usize::from(extra_blocks);
        let mut collected = BTreeMap::new();
        for now in 1603..1620 {
            let batch = frames(&t);
            assert!(
                batch.len() <= 8,
                "partitioning must retain the per-turn publication bound"
            );
            for frame in batch {
                let bytes = borsh::to_vec(&frame).unwrap();
                assert!(bytes.len() <= maximum as usize);
                bundle
                    .codec
                    .strict_decode_and_reencode_payload(frame.kind(), &bytes)
                    .unwrap();
                if let WirePayload::ProposalPart(part) = frame {
                    assert_eq!(part.evidence_count as usize, total);
                    collected.insert(part.offset, part);
                }
            }
            if collected.values().map(|p| p.evidence.len()).sum::<usize>() == total {
                break;
            }
            t = tick(&mut *engine, now);
        }
        let first = collected.first_key_value().unwrap().1;
        let proposal = Proposal {
            block: first.block.clone(),
            signature: first.signature,
            evidence: collected
                .values()
                .flat_map(|p| p.evidence.clone())
                .collect(),
        };
        assert_eq!(proposal.evidence.len(), total);
        let distinct = proposal
            .evidence
            .iter()
            .map(|v| (v.sender, v.target))
            .collect::<BTreeSet<_>>();
        assert_eq!(distinct.len(), total);
        bundle
            .codec
            .authentication
            .verify_payload(&Payload::Propose(proposal))
            .unwrap();
        assert_eq!(engine.status().current_view, Some(4));
    }
}

fn receiving_fixture() -> (Box<dyn ConsensusEngine>, VerifierBundle, Vec<ProposalPart>) {
    let (mut engine, bundle, keys) = setup(1001);
    wake(&mut *engine);
    tick(&mut *engine, 1000);
    let genesis = bundle.codec.genesis_block;
    let parent = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(genesis.0),
            BlockValue {
                block_id: BlockId([21; 32]),
                parent_block_id: genesis,
                height: 1,
            },
        )
        .unwrap();
    let t = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(parent.clone()), 2),
        1002,
    );
    validate(&mut *engine, &t, &parent.value, 1002);
    let block = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            Hash32(genesis.0),
            BlockValue {
                block_id: BlockId([24; 32]),
                parent_block_id: genesis,
                height: 1,
            },
        )
        .unwrap();
    let mut evidence = (1..=4)
        .map(|id| {
            bundle
                .codec
                .authentication
                .sign_vote(&keys[(id - 1) as usize], NodeId(id), 2, Hash32(genesis.0))
                .unwrap()
        })
        .collect::<Vec<_>>();
    evidence.push(
        bundle
            .codec
            .authentication
            .sign_vote(
                &keys[1],
                NodeId(2),
                2,
                Authentication::block_id(&parent).unwrap(),
            )
            .unwrap(),
    );
    let p = bundle
        .codec
        .authentication
        .sign_proposal(&keys[1], block, evidence)
        .unwrap();
    let parts = p
        .evidence
        .chunks(3)
        .enumerate()
        .map(|(index, votes)| ProposalPart {
            block: p.block.clone(),
            signature: p.signature,
            evidence_count: 5,
            offset: u32::try_from(index * 3).unwrap(),
            evidence: votes.to_vec(),
        })
        .collect();
    for now in [1101, 1201, 1301, 1401, 1501, 1601] {
        tick(&mut *engine, now);
    }
    (engine, bundle, parts)
}

fn voted_for(t: &EngineTransition, block: &Block) -> bool {
    let id = Authentication::block_id(block).unwrap();
    frames(t)
        .iter()
        .any(|p| matches!(p, WirePayload::Vote(v) if v.slot == 4 && v.target == id))
}

#[test]
fn complete_reordered_parts_and_duplicate_frames_vote_at_closed_deadline() {
    let (mut engine, bundle, parts) = receiving_fixture();
    let last = peer_payload(&bundle, WirePayload::ProposalPart(parts[1].clone()), 2);
    let t = apply(&mut *engine, last.clone(), 1698);
    validate(&mut *engine, &t, &parts[1].block.value, 1698);
    apply(&mut *engine, last, 1699);
    assert!(!voted_for(&tick(&mut *engine, 1700), &parts[0].block));
    apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::ProposalPart(parts[0].clone()), 2),
        1700,
    );
    assert!(voted_for(&tick(&mut *engine, 1701), &parts[0].block));
}

#[test]
fn incomplete_late_or_invalid_signed_whole_cannot_vote() {
    for case in [
        "missing",
        "late",
        "signature",
        "mixed",
        "repeated-vote",
        "forged-vote",
    ] {
        let (mut engine, bundle, mut parts) = receiving_fixture();
        if case == "signature" {
            for part in &mut parts {
                part.signature[0] ^= 1;
            }
        }
        if case == "mixed" {
            parts[1].signature[0] ^= 1;
        }
        if case == "repeated-vote" {
            parts[1].evidence[0] = parts[0].evidence[0].clone();
        }
        if case == "forged-vote" {
            parts[0].evidence[0].signature[0] ^= 1;
        }
        let t = apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::ProposalPart(parts[0].clone()), 2),
            1698,
        );
        validate(&mut *engine, &t, &parts[0].block.value, 1698);
        if case != "missing" {
            apply(
                &mut *engine,
                peer_payload(&bundle, WirePayload::ProposalPart(parts[1].clone()), 2),
                if case == "late" { 1701 } else { 1700 },
            );
        }
        assert!(
            !voted_for(&tick(&mut *engine, 1702), &parts[0].block),
            "{case}"
        );
    }
}

#[test]
fn invalid_partition_keeps_its_block_but_rejects_assembly_and_foreign_sender() {
    let (mut engine, bundle, parts) = receiving_fixture();
    let mut overlapping = parts[1].clone();
    overlapping.offset = 1;
    assert!(bundle.codec.verify_part(&overlapping).is_err());
    assert!(
        bundle
            .codec
            .decode_payload(
                PROPOSAL_PART,
                &borsh::to_vec(&WirePayload::ProposalPart(overlapping.clone())).unwrap()
            )
            .is_ok()
    );
    let t = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::ProposalPart(overlapping), 2),
        1697,
    );
    validate(&mut *engine, &t, &parts[0].block.value, 1697);
    let foreign = peer_payload(&bundle, WirePayload::ProposalPart(parts[0].clone()), 3);
    assert!(
        engine
            .on_event_with_timing(event(foreign), timing(1698), &mut |_, _| true)
            .is_err()
    );
    let mut huge = parts[0].clone();
    huge.evidence_count = u32::MAX;
    // Sparse assembly must not reserve the declared vote count.
    apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::ProposalPart(huge), 2),
        1699,
    );
    assert!(!voted_for(&tick(&mut *engine, 1701), &parts[0].block));
}

#[test]
fn denied_part_admission_rolls_back_assembly() {
    let (mut engine, bundle, parts) = receiving_fixture();
    let first = peer_payload(&bundle, WirePayload::ProposalPart(parts[0].clone()), 2);
    assert!(
        engine
            .on_event_with_timing(event(first.clone()), timing(1697), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    let t = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::ProposalPart(parts[1].clone()), 2),
        1698,
    );
    validate(&mut *engine, &t, &parts[0].block.value, 1698);
    apply(&mut *engine, first, 1701);
    assert!(!voted_for(&tick(&mut *engine, 1702), &parts[0].block));
}
