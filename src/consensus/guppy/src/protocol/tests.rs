use super::*;
use types::BlockId;

fn fixture() -> (
    Protocol,
    Arc<Authentication>,
    Vec<crypto::ThresholdSecretShare>,
) {
    let (context, keys) = crate::tests::fixture();
    let bundle = crate::VerifierBundle::new(context).unwrap();
    let codec = bundle.codec();
    let p = Protocol::new(
        codec.params.clone(),
        codec.authentication.clone(),
        keys[0].clone(),
        NodeId(1),
        1,
        Hash32(codec.genesis_block.0),
        BlockValue {
            block_id: codec.genesis_block,
            parent_block_id: codec.genesis_block,
            height: 0,
        },
    )
    .unwrap();
    (p, codec.authentication.clone(), keys)
}

#[test]
fn orphan_quota_isolated_by_signer_preserves_sleep_and_releases_on_validation() {
    for asleep in [false, true] {
        let (mut p, auth, keys) = fixture();
        if !asleep {
            p.apply(
                1000,
                Event::Wake {
                    slot: 1,
                    ingress_complete: true,
                },
            )
            .unwrap();
        }
        let now = if asleep { 900 } else { 1001 };
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                1,
                p.genesis,
                BlockValue {
                    block_id: BlockId([81; 32]),
                    parent_block_id: p.genesis_value.block_id,
                    height: 1,
                },
            )
            .unwrap();
        let target = Authentication::block_id(&block).unwrap();
        let mut votes = Vec::new();
        for index in 0..128_u32 {
            let id = if index == 0 {
                target
            } else {
                let mut bytes = [82; 32];
                bytes[..4].copy_from_slice(&index.to_le_bytes());
                Hash32(bytes)
            };
            let vote = auth.sign_vote(&keys[1], NodeId(2), 1, id).unwrap();
            p.apply(
                now,
                Event::Receive {
                    payload: Payload::Vote(vote.clone()),
                    arrival_ms: now,
                },
            )
            .unwrap();
            votes.push(vote);
        }
        let rejected = auth
            .sign_vote(&keys[1], NodeId(2), 1, Hash32([83; 32]))
            .unwrap();
        assert!(matches!(
            p.apply(
                now + 1,
                Event::Receive {
                    payload: Payload::Vote(rejected.clone()),
                    arrival_ms: now,
                }
            ),
            Err(EngineError::IngressBackpressured)
        ));
        assert_eq!(p.now, now, "rejected ingress rolls back the candidate");
        let ready = auth
            .sign_ready(&keys[2], NodeId(3), 1, Some(block.clone()))
            .unwrap();
        assert!(
            matches!(
                p.apply(
                    now,
                    Event::Receive {
                        payload: Payload::Ready(ready),
                        arrival_ms: now,
                    }
                ),
                Err(EngineError::IngressBackpressured)
            ),
            "an enclosing signer cannot bypass the block proposer's quota"
        );
        p.apply(
            now,
            Event::Receive {
                payload: Payload::Vote(votes[0].clone()),
                arrival_ms: now,
            },
        )
        .unwrap();
        let other = auth
            .sign_vote(&keys[2], NodeId(3), 1, Hash32([84; 32]))
            .unwrap();
        p.apply(
            now,
            Event::Receive {
                payload: Payload::Vote(other),
                arrival_ms: now,
            },
        )
        .unwrap();
        if asleep {
            assert_eq!(p.sleeping_messages.len(), 129);
            p.apply(
                1000,
                Event::Wake {
                    slot: 1,
                    ingress_complete: true,
                },
            )
            .unwrap();
        }
        assert_eq!(p.missing_blocks().len(), 129);
        for (slot, at) in [(2, 1200), (3, 1400)] {
            p.apply(
                at,
                Event::Slot {
                    slot,
                    ingress_complete: true,
                },
            )
            .unwrap();
        }
        assert_eq!(
            p.missing_blocks().len(),
            129,
            "accepted dependencies survive slot changes"
        );
        let effects = p
            .apply(
                1402,
                Event::Receive {
                    payload: Payload::Block(block),
                    arrival_ms: 1402,
                },
            )
            .unwrap();
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::ValidateBlock { id, .. } if *id == target))
        );
        p.apply(
            1402,
            Event::Validated {
                block: target,
                valid: true,
            },
        )
        .unwrap();
        p.apply(
            1402,
            Event::Receive {
                payload: Payload::Vote(rejected),
                arrival_ms: 1402,
            },
        )
        .unwrap();
        assert_eq!(p.missing_blocks().len(), 129);
    }
}

#[test]
fn full_orphan_block_quota_allows_the_parent_that_releases_validation() {
    let (mut p, auth, keys) = fixture();
    p.apply(
        1000,
        Event::Wake {
            slot: 1,
            ingress_complete: true,
        },
    )
    .unwrap();
    let parent = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            p.genesis,
            BlockValue {
                block_id: BlockId([201; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let parent_id = Authentication::block_id(&parent).unwrap();
    let mut first = None;
    for index in 0..128_u32 {
        let mut bytes = [202; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        let child = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                2,
                parent_id,
                BlockValue {
                    block_id: BlockId(bytes),
                    parent_block_id: parent.value.block_id,
                    height: 2,
                },
            )
            .unwrap();
        first.get_or_insert(Authentication::block_id(&child).unwrap());
        p.apply(
            1001,
            Event::Receive {
                payload: Payload::Block(child),
                arrival_ms: 1001,
            },
        )
        .unwrap();
    }
    assert_eq!(p.waiting_blocks.len(), 128);
    let effects = p
        .apply(
            1001,
            Event::Receive {
                payload: Payload::Block(parent),
                arrival_ms: 1001,
            },
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::ValidateBlock { id, .. } if *id == parent_id))
    );
    let effects = p
        .apply(
            1001,
            Event::Validated {
                block: parent_id,
                valid: true,
            },
        )
        .unwrap();
    assert_eq!(
        effects
            .iter()
            .filter(|effect| matches!(effect, Effect::ValidateBlock { .. }))
            .count(),
        128
    );
    p.apply(
        1001,
        Event::Validated {
            block: first.unwrap(),
            valid: true,
        },
    )
    .unwrap();
    assert_eq!(p.waiting_blocks.len(), 127);
}

#[test]
fn full_orphan_quota_recovers_ancestry_during_sleep_and_pending_turns() {
    for (wake_first, arrival_ms) in [(false, 900), (true, 1000), (true, 1001)] {
        let (mut p, auth, keys) = fixture();
        let mut chain = Vec::new();
        let mut parent = p.genesis;
        let mut parent_value = p.genesis_value.clone();
        for slot in 1..=3 {
            let block = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    slot,
                    parent,
                    BlockValue {
                        block_id: BlockId([210 + u8::try_from(slot).unwrap(); 32]),
                        parent_block_id: parent_value.block_id,
                        height: slot,
                    },
                )
                .unwrap();
            parent = Authentication::block_id(&block).unwrap();
            parent_value = block.value.clone();
            chain.push((parent, block));
        }
        for index in 0..128_u32 {
            let mut target = [215; 32];
            target[..4].copy_from_slice(&index.to_le_bytes());
            let target = if index == 0 { parent } else { Hash32(target) };
            let vote = auth.sign_vote(&keys[1], NodeId(2), 3, target).unwrap();
            p.apply(
                900,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: 900,
                },
            )
            .unwrap();
        }
        if wake_first {
            p.apply(
                1000,
                Event::Wake {
                    slot: 1,
                    ingress_complete: false,
                },
            )
            .unwrap();
        }
        let unrelated = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                1,
                p.genesis,
                BlockValue {
                    block_id: BlockId([216; 32]),
                    parent_block_id: p.genesis_value.block_id,
                    height: 1,
                },
            )
            .unwrap();
        assert!(matches!(
            p.apply(
                arrival_ms,
                Event::Receive {
                    payload: Payload::Block(unrelated),
                    arrival_ms,
                }
            ),
            Err(EngineError::IngressBackpressured)
        ));
        for (_, block) in chain.iter().rev() {
            p.apply(
                arrival_ms,
                Event::Receive {
                    payload: Payload::Block(block.clone()),
                    arrival_ms,
                },
            )
            .unwrap();
        }
        if !wake_first || arrival_ms > 1000 {
            assert!(
                p.waiting_blocks.is_empty(),
                "queued arrivals keep their cutoff"
            );
        }
        if !wake_first {
            p.apply(
                1000,
                Event::Wake {
                    slot: 1,
                    ingress_complete: false,
                },
            )
            .unwrap();
        }
        p.apply(1001, Event::IngressDrained).unwrap();
        for (id, _) in chain {
            assert!(p.waiting_blocks[&id].validation_requested);
            p.apply(
                1001,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
            assert!(p.block(id).is_some());
        }
        assert!(p.pending_turn.is_none());
        assert!(p.waiting_blocks.is_empty());
        assert!(p.sleeping_messages.is_empty());
        assert_eq!(p.waiting_messages.len(), 127);
        let vote = auth
            .sign_vote(&keys[1], NodeId(2), 3, Hash32([217; 32]))
            .unwrap();
        p.apply(
            1001,
            Event::Receive {
                payload: Payload::Vote(vote),
                arrival_ms: 1001,
            },
        )
        .unwrap();
    }
}

#[test]
fn suspended_replays_preserve_earliest_arrival_and_distinct_equivocations() {
    let (mut p, auth, keys) = fixture();
    let blocks = [61, 62].map(|marker| {
        auth.sign_block(
            &keys[1],
            NodeId(2),
            1,
            p.genesis,
            BlockValue {
                block_id: BlockId([marker; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap()
    });
    let votes = blocks.clone().map(|block| {
        auth.sign_vote(
            &keys[1],
            NodeId(2),
            1,
            Authentication::block_id(&block).unwrap(),
        )
        .unwrap()
    });
    for vote in &votes {
        for arrival in [800, 700].into_iter().cycle().take(64) {
            p.apply(
                900,
                Event::Receive {
                    payload: Payload::Vote(vote.clone()),
                    arrival_ms: arrival,
                },
            )
            .unwrap();
        }
    }
    assert_eq!(p.sleeping_messages.len(), 2);
    assert!(
        p.sleeping_messages
            .values()
            .all(|message| message.arrival_ms == 700)
    );
    let rejected = p
        .apply_with_admission(
            900,
            Event::Receive {
                payload: Payload::Vote(votes[0].clone()),
                arrival_ms: 600,
            },
            &mut |_| false,
        )
        .unwrap();
    assert!(rejected.is_none());
    assert!(
        p.sleeping_messages
            .values()
            .all(|message| message.arrival_ms == 700)
    );
    p.apply(
        1000,
        Event::Wake {
            slot: 1,
            ingress_complete: true,
        },
    )
    .unwrap();
    assert!(p.sleeping_messages.is_empty());
    for vote in &votes {
        for _ in 0..64 {
            p.apply(
                1001,
                Event::Receive {
                    payload: Payload::Vote(vote.clone()),
                    arrival_ms: 1001,
                },
            )
            .unwrap();
        }
    }
    assert_eq!(p.waiting_messages.len(), 2);
    assert!(
        p.waiting_messages
            .values()
            .all(|message| message.arrival_ms == 700)
    );
    for (block, vote) in blocks.into_iter().zip(&votes) {
        let id = Authentication::block_id(&block).unwrap();
        p.apply(
            1001,
            Event::Receive {
                payload: Payload::Block(block),
                arrival_ms: 1001,
            },
        )
        .unwrap();
        let effects = p
            .apply(
                1001,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, Effect::Broadcast(Payload::Vote(v)) if v == vote))
                .count(),
            1
        );
    }
    assert!(p.waiting_messages.is_empty());
    assert_eq!(
        p.votes.len(),
        2,
        "distinct conflicting statements must remain"
    );
    assert_eq!(
        p.ghost(1),
        p.genesis,
        "equivocating sender contributes no support"
    );
}

#[test]
fn suspended_replays_preserve_payload_kinds_and_proposal_evidence() {
    let (mut p, auth, keys) = fixture();
    let block = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            p.genesis,
            BlockValue {
                block_id: BlockId([63; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let vote = auth.sign_vote(&keys[1], NodeId(2), 2, p.genesis).unwrap();
    let ready_block = auth
        .sign_block(&keys[1], NodeId(2), 3, p.genesis, block.value.clone())
        .unwrap();
    let payloads = [
        Payload::Block(block.clone()),
        Payload::Propose(
            auth.sign_proposal(&keys[1], block.clone(), Vec::new())
                .unwrap(),
        ),
        Payload::Propose(
            auth.sign_proposal(&keys[1], block.clone(), vec![vote.clone()])
                .unwrap(),
        ),
        Payload::Ready(auth.sign_ready(&keys[1], NodeId(2), 3, None).unwrap()),
        Payload::Ready(
            auth.sign_ready(&keys[1], NodeId(2), 3, Some(ready_block))
                .unwrap(),
        ),
        Payload::Vote(vote),
    ];
    for payload in payloads {
        for _ in 0..64 {
            p.apply(
                900,
                Event::Receive {
                    payload: payload.clone(),
                    arrival_ms: 800,
                },
            )
            .unwrap();
        }
    }
    assert_eq!(p.sleeping_messages.len(), 6);
}

#[test]
fn cutoff_and_sleep_transfers_merge_replays_without_losing_arrival() {
    let (mut p, auth, keys) = fixture();
    let vote = auth
        .sign_vote(&keys[1], NodeId(2), 1, Hash32([64; 32]))
        .unwrap();
    p.apply(
        1000,
        Event::Wake {
            slot: 1,
            ingress_complete: false,
        },
    )
    .unwrap();
    for arrival in [1001, 1000].into_iter().cycle().take(64) {
        p.apply(
            1001,
            Event::Receive {
                payload: Payload::Vote(vote.clone()),
                arrival_ms: arrival,
            },
        )
        .unwrap();
    }
    assert_eq!(p.sleeping_messages.len(), 1);
    assert_eq!(p.waiting_messages.len(), 1);
    p.apply(1001, Event::IngressDrained).unwrap();
    assert!(p.sleeping_messages.is_empty());
    assert_eq!(p.waiting_messages.len(), 1);
    assert_eq!(p.waiting_messages.values().next().unwrap().arrival_ms, 1000);
    p.apply(1001, Event::Sleep).unwrap();
    for _ in 0..64 {
        p.apply(
            1001,
            Event::Receive {
                payload: Payload::Vote(vote.clone()),
                arrival_ms: 999,
            },
        )
        .unwrap();
    }
    p.apply(
        1400,
        Event::Wake {
            slot: 3,
            ingress_complete: true,
        },
    )
    .unwrap();
    assert!(p.sleeping_messages.is_empty());
    assert_eq!(p.waiting_messages.len(), 1);
    assert_eq!(p.waiting_messages.values().next().unwrap().arrival_ms, 999);
}

#[test]
fn proposal_replays_merge_while_distinct_evidence_resumes_independently() {
    let (mut p, auth, keys) = fixture();
    let block = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            p.genesis,
            BlockValue {
                block_id: BlockId([66; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let target = auth
        .sign_block(
            &keys[2],
            NodeId(3),
            2,
            p.genesis,
            BlockValue {
                block_id: BlockId([67; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let target_id = Authentication::block_id(&target).unwrap();
    let vote = auth.sign_vote(&keys[1], NodeId(2), 2, target_id).unwrap();
    let proposals = [
        auth.sign_proposal(&keys[1], block.clone(), Vec::new())
            .unwrap(),
        auth.sign_proposal(&keys[1], block.clone(), vec![vote])
            .unwrap(),
    ];
    p.apply(
        1400,
        Event::Wake {
            slot: 3,
            ingress_complete: true,
        },
    )
    .unwrap();
    p.apply(
        1600,
        Event::Slot {
            slot: 4,
            ingress_complete: true,
        },
    )
    .unwrap();
    for proposal in proposals {
        for arrival in [1601, 1600].into_iter().cycle().take(64) {
            p.apply(
                1601,
                Event::Receive {
                    payload: Payload::Propose(proposal.clone()),
                    arrival_ms: arrival,
                },
            )
            .unwrap();
        }
    }
    assert_eq!(p.waiting_messages.len(), 2);
    assert!(
        p.waiting_messages
            .values()
            .all(|message| message.arrival_ms == 1600)
    );
    p.apply(
        1601,
        Event::Validated {
            block: Authentication::block_id(&block).unwrap(),
            valid: true,
        },
    )
    .unwrap();
    assert_eq!(p.eligible[&4].len(), 1);
    assert_eq!(p.waiting_messages.len(), 1);
    p.apply(
        1602,
        Event::Receive {
            payload: Payload::Block(target),
            arrival_ms: 1602,
        },
    )
    .unwrap();
    p.apply(
        1602,
        Event::Validated {
            block: target_id,
            valid: true,
        },
    )
    .unwrap();
    assert!(p.waiting_messages.is_empty());
    assert_eq!(p.eligible[&4].len(), 2);
}

#[test]
fn shared_ancestry_and_finalization_suffix_keep_equivocation_and_fork_checks() {
    let (context, keys) = crate::tests::fixture();
    let bundle = crate::VerifierBundle::new(context).unwrap();
    let codec = bundle.codec();
    let auth = &codec.authentication;
    let genesis = Hash32(codec.genesis_block.0);
    let mut p = Protocol::new(
        codec.params.clone(),
        auth.clone(),
        keys[0].clone(),
        NodeId(1),
        1,
        genesis,
        BlockValue {
            block_id: codec.genesis_block,
            parent_block_id: codec.genesis_block,
            height: 0,
        },
    )
    .unwrap();
    let mut head = genesis;
    for byte in 1_u8..=64 {
        let parent = p.value(head).unwrap();
        let block = auth
            .sign_block(
                &keys[0],
                NodeId(1),
                u64::from(byte),
                head,
                BlockValue {
                    block_id: BlockId([byte; 32]),
                    parent_block_id: parent.block_id,
                    height: parent.height + 1,
                },
            )
            .unwrap();
        head = Authentication::block_id(&block).unwrap();
        p.buffer.insert_discard(head, block);
        p.tree.insert(head);
    }
    let mut tips = Vec::new();
    for byte in [253_u8, 254] {
        let block = auth
            .sign_block(
                &keys[0],
                NodeId(1),
                65,
                head,
                BlockValue {
                    block_id: BlockId([byte; 32]),
                    parent_block_id: p.value(head).unwrap().block_id,
                    height: 65,
                },
            )
            .unwrap();
        let id = Authentication::block_id(&block).unwrap();
        p.buffer.insert_discard(id, block);
        p.tree.insert(id);
        tips.push(id);
    }
    for (sender, target) in [
        (1, tips[0]),
        (2, tips[0]),
        (3, tips[0]),
        (3, tips[1]),
        (4, tips[1]),
    ] {
        let vote = auth
            .sign_vote(&keys[sender as usize - 1], NodeId(sender), 66, target)
            .unwrap();
        p.votes.insert_discard((66, NodeId(sender), target), vote);
    }
    p.ancestor_steps.set(0);
    assert_eq!(p.ghost(66), tips[0]);
    assert_eq!(p.ancestor_steps.get(), 66);
    let mut out = Vec::new();
    p.finalize(head, FinalizationRule::Depth, &mut out).unwrap();
    assert_eq!(out.len(), 64);
    assert!(out.iter().enumerate().all(|(i, effect)| matches!(effect, Effect::Finalize { block, .. } if block.value.height == u64::try_from(i).unwrap() + 1)));
    out.clear();
    p.ancestor_steps.set(0);
    p.finalize(tips[0], FinalizationRule::Depth, &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(p.ancestor_steps.get(), 2);
    assert_eq!(p.finalized_head, tips[0]);
    out.clear();
    assert!(matches!(
        p.finalize(tips[1], FinalizationRule::Depth, &mut out),
        Err(EngineError::SafetyInvariant(_))
    ));
    assert_eq!(out, [] as [Effect; 0]);
    assert_eq!(p.finalized_head, tips[0]);
}
