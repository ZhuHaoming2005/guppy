use super::*;
use types::BlockId;

#[test]
fn appendix_e_discounts_every_subtree_for_all_target_orders_and_rejects_expired_waiters() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let (mut p, auth, keys) = fixture();
        p.apply(1000, Event::Wake).unwrap();
        let mut targets = Vec::new();
        for (index, key) in keys.iter().enumerate().take(4).skip(1) {
            let b = auth
                .sign_block(
                    key,
                    NodeId(u32::try_from(index + 1).unwrap()),
                    1,
                    p.genesis,
                    BlockValue {
                        block_id: BlockId([u8::try_from(index + 40).unwrap(); 32]),
                        parent_block_id: p.genesis_value.block_id,
                        height: 1,
                    },
                )
                .unwrap();
            let id = Authentication::block_id(&b).unwrap();
            p.apply(
                1000,
                Event::Receive {
                    payload: Payload::Block(b),
                    arrival_ms: 1000,
                },
            )
            .unwrap();
            p.apply(
                1000,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
            targets.push(id);
        }
        let votes = targets
            .iter()
            .map(|id| auth.sign_vote(&keys[0], NodeId(1), 1, *id).unwrap())
            .collect::<Vec<_>>();
        let mut invalid = votes[order[0]].clone();
        invalid.signature[0] ^= 1;
        p.apply(
            1000,
            Event::Receive {
                payload: Payload::Vote(invalid),
                arrival_ms: 1000,
            },
        )
        .unwrap();
        assert!(p.buffer_votes.is_empty());
        for (step, index) in order.into_iter().enumerate() {
            p.apply(
                1000,
                Event::Receive {
                    payload: Payload::Vote(votes[index].clone()),
                    arrival_ms: 1000,
                },
            )
            .unwrap();
            p.merge_all();
            let distinct_targets = order[..=step]
                .iter()
                .map(|i| targets[*i])
                .collect::<BTreeSet<_>>();
            for id in std::iter::once(p.genesis).chain(targets.iter().copied()) {
                let expected = usize::from(
                    distinct_targets.len() == 1
                        && (id == p.genesis || distinct_targets.contains(&id)),
                );
                assert_eq!(p.support(id, 1), expected);
            }
            p.apply(
                1000,
                Event::Receive {
                    payload: Payload::Vote(votes[index].clone()),
                    arrival_ms: 1000,
                },
            )
            .unwrap();
        }
        assert_eq!(p.buffer_votes.len(), 2);
        assert_ne!(
            p.ghost(1),
            p.genesis,
            "zero-weight branches remain eligible"
        );
        p.run_phase(1, Phase::FastConfirm, &mut Vec::new()).unwrap();
        assert_eq!(p.fast, p.genesis);
        let block = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
        let id = Authentication::block_id(&block).unwrap();
        let proposal = auth
            .sign_proposal(
                &keys[1],
                block,
                [p.genesis, targets[order[2]]]
                    .into_iter()
                    .map(|target| {
                        Piece::Vote(auth.sign_vote(&keys[0], NodeId(1), 1, target).unwrap())
                    })
                    .collect(),
            )
            .unwrap();
        p.apply(
            1400,
            Event::Receive {
                payload: Payload::Propose(proposal.clone()),
                arrival_ms: 1400,
            },
        )
        .unwrap();
        p.apply(
            1400,
            Event::Validated {
                block: id,
                valid: true,
            },
        )
        .unwrap();
        p.merge_proposal(&proposal).unwrap();
        assert_eq!(p.buffer_votes.len(), 2);
        assert_eq!(
            p.votes.len(),
            2,
            "a different nested pair cannot replace known equivocation with one vote"
        );
        assert_eq!(p.support(p.genesis, 1), 0);
        p.apply(
            1400,
            Event::Receive {
                payload: Payload::Vote(
                    auth.sign_vote(&keys[1], NodeId(2), 1, Hash32([99; 32]))
                        .unwrap(),
                ),
                arrival_ms: 1400,
            },
        )
        .unwrap();
        assert!(!p.missing_blocks().is_empty());
        p.apply(
            1700,
            Event::Phase {
                slot: 2,
                phase: Phase::Confirm,
                ingress_complete: true,
            },
        )
        .unwrap();
        assert_eq!(p.vote_floor, 2);
        assert!(p.buffer_votes.is_empty());
        assert!(
            p.missing_blocks().is_empty(),
            "expired votes do not retain target fetches"
        );
        let stale = auth.sign_vote(&keys[2], NodeId(3), 1, targets[0]).unwrap();
        assert!(
            p.apply(
                1700,
                Event::Receive {
                    payload: Payload::Vote(stale),
                    arrival_ms: 1700
                }
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(p.blocks.len(), 4, "expiry preserves historical blocks");
    }
}

#[test]
fn proposal_rejects_old_votes_and_third_targets_but_preserves_two_target_evidence() {
    let (p, auth, keys) = fixture();
    let a = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
    let aid = Authentication::block_id(&a).unwrap();
    let b = auth
        .sign_block(
            &keys[2],
            NodeId(3),
            1,
            p.genesis,
            BlockValue {
                block_id: BlockId([72; 32]),
                parent_block_id: p.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let bid = Authentication::block_id(&b).unwrap();
    let block = child(&auth, &keys[1], aid, &a.value, 2);
    let mut view = vec![Piece::Block(a), Piece::Block(b)];
    for target in [aid, bid] {
        view.push(Piece::Vote(
            auth.sign_vote(&keys[0], NodeId(1), 1, target).unwrap(),
        ));
    }
    auth.sign_proposal(&keys[1], block.clone(), view.clone())
        .unwrap();
    view.push(Piece::Vote(
        auth.sign_vote(&keys[0], NodeId(1), 1, p.genesis).unwrap(),
    ));
    assert!(auth.sign_proposal(&keys[1], block, view).is_err());
    let later = child(&auth, &keys[1], p.genesis, &p.genesis_value, 3);
    assert!(
        auth.sign_proposal(
            &keys[1],
            later,
            vec![Piece::Vote(
                auth.sign_vote(&keys[0], NodeId(1), 1, p.genesis).unwrap()
            )]
        )
        .is_err()
    );
}

#[test]
fn suspended_replays_preserve_earliest_arrival_and_distinct_statements() {
    let (mut p, auth, keys) = fixture();
    let votes = [p.genesis, Hash32([63; 32])]
        .map(|target| auth.sign_vote(&keys[0], NodeId(1), 1, target).unwrap());
    for vote in votes {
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
    assert_eq!(p.queued.len(), 2);
    assert!(p.queued.values().all(|message| message.arrival == 700));
}

#[test]
fn live_vote_views_preserve_canonical_encoding_cutoffs_and_shared_signing() {
    let (mut p, auth, keys) = fixture();
    let mut head = p.genesis;
    let mut value = p.genesis_value.clone();
    let mut pieces = Vec::new();
    for slot in 1..=16 {
        let block = child(&auth, &keys[1], head, &value, slot);
        head = Authentication::block_id(&block).unwrap();
        value = block.value.clone();
        p.make_block_available(head, block.clone());
        let piece = Piece::Block(block);
        p.buffer_piece(piece.clone()).unwrap();
        pieces.push(piece);
        let vote = Piece::Vote(auth.sign_vote(&keys[0], NodeId(1), slot, head).unwrap());
        p.buffer_piece(vote.clone()).unwrap();
        pieces.push(vote);
    }
    let original = p.clone();
    let future = Piece::Vote(auth.sign_vote(&keys[0], NodeId(1), 20, head).unwrap());
    p.buffer_piece(future).unwrap();
    assert_eq!(
        original.buffer_votes.len(),
        pieces
            .iter()
            .filter(|p| matches!(p, Piece::Vote(_)))
            .count()
    );
    let votes = p.buffer_votes.len();
    for piece in pieces.iter().rev() {
        p.buffer_piece(piece.clone()).unwrap();
    }
    assert_eq!(
        p.buffer_votes.len(),
        votes,
        "duplicates do not retain additional votes"
    );
    for cutoff in [1, 8, 17, 20] {
        let expected = Authentication::canonical_view(
            pieces
                .iter()
                .filter(|piece| match piece {
                    Piece::Block(_) => false,
                    Piece::Vote(v) => v.slot == cutoff - 1,
                })
                .cloned()
                .collect(),
        )
        .unwrap();
        assert_eq!(p.merged_view(cutoff).as_ref(), &expected);
    }
    assert_eq!(
        p.buffer_votes.len(),
        votes,
        "view construction does not mutate the vote buffer"
    );
    let view = p.merged_view(17);
    let block = child(&auth, &keys[1], head, &value, 17);
    let proposal = auth
        .sign_canonical_proposal(&keys[1], block.clone(), view.clone())
        .unwrap();
    assert!(Arc::ptr_eq(&view, &proposal.view));
    let reference = auth
        .sign_proposal(&keys[1], block.clone(), view.to_vec())
        .unwrap();
    assert_eq!(proposal, reference, "the signed wire contract is unchanged");
    let mut reversed = view.iter().rev().cloned().collect::<Vec<_>>();
    reversed.push(reversed[0].clone());
    assert!(
        auth.sign_canonical_proposal(&keys[1], block, reversed.into())
            .is_err()
    );
}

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

#[test]
fn pending_votes_share_a_signer_quota_across_active_and_sleep_queues() {
    for sleep_at in [None, Some(0), Some(64)] {
        let (mut p, auth, keys) = fixture();
        p.apply(1000, Event::Wake).unwrap();
        let limit = auth.members().len() * 32;
        let votes = (0..=limit)
            .map(|index| {
                auth.sign_vote(
                    &keys[1],
                    NodeId(2),
                    10 + u64::try_from(index).unwrap(),
                    p.genesis,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let receive = |vote: &Vote| Event::Receive {
            payload: Payload::Vote(vote.clone()),
            arrival_ms: 1000,
        };
        for (index, vote) in votes.iter().take(limit).enumerate() {
            if sleep_at == Some(index) {
                p.apply(1000, Event::Sleep).unwrap();
            }
            p.apply(1000, receive(vote)).unwrap();
        }
        assert_eq!(p.messages.len() + p.queued.len(), limit);
        let before = p.clone();
        assert!(matches!(
            p.apply(1001, receive(&votes[limit])),
            Err(EngineError::IngressBackpressured)
        ));
        assert_eq!(p.now, before.now);
        assert!(p.messages.ptr_eq(&before.messages));
        assert!(p.queued.ptr_eq(&before.queued));
        p.apply(1000, receive(&votes[0])).unwrap();
        let other = auth.sign_vote(&keys[2], NodeId(3), 10, p.genesis).unwrap();
        p.apply(1000, receive(&other)).unwrap();
        // Invalid future coordinates never occupy either waiting queue.
        let mut invalid = votes[0].clone();
        invalid.slot = u64::MAX;
        p.apply(1000, receive(&invalid)).unwrap();
        assert_eq!(p.messages.len() + p.queued.len(), limit + 1);
        p.apply(1000, Event::Wake).unwrap();
        assert!(p.queued.is_empty());
        assert_eq!(p.messages.len(), limit + 1);
        // The full quota must not prevent immediately enabled reception.
        let ready = auth.sign_vote(&keys[1], NodeId(2), 1, p.genesis).unwrap();
        p.apply(1000, receive(&ready)).unwrap();
        assert!(p.buffer_votes.contains_key(&(1, NodeId(2), p.genesis)));
        assert_eq!(p.messages.len(), limit + 1);
        let now = p.params.boundary(10).unwrap();
        p.apply(now, Event::IngressDrained).unwrap();
        assert_eq!(p.messages.len(), limit - 1);
        p.apply(now, receive(&votes[limit])).unwrap();
        assert_eq!(p.messages.len(), limit);
    }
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
fn repeated_sleep_preserves_retained_message_sharing_and_arrival() {
    let (mut p, auth, keys) = fixture();
    p.apply(1000, Event::Wake).unwrap();
    for (index, messages) in [&mut p.messages, &mut p.queued].into_iter().enumerate() {
        let payload = Payload::Vote(
            auth.sign_vote(
                &keys[index],
                NodeId(u32::try_from(index + 1).unwrap()),
                1,
                p.genesis,
            )
            .unwrap(),
        );
        messages.insert(
            Protocol::message_id(&payload).unwrap(),
            Message::new(payload, 1000),
        );
    }
    let before = p.clone();
    assert!(
        p.apply_with_admission(1001, Event::Sleep, &mut |_| false)
            .unwrap()
            .is_none()
    );
    assert!(p.messages.ptr_eq(&before.messages));
    assert!(p.queued.ptr_eq(&before.queued));
    p.apply(1001, Event::Sleep).unwrap();
    for messages in [&p.messages, &p.queued] {
        assert!(
            messages
                .values()
                .all(|m| m.retained_sleep && m.arrival == 1000)
        );
    }
    assert!(before.messages.values().all(|m| !m.retained_sleep));
    assert!(before.queued.values().all(|m| !m.retained_sleep));
    let asleep = p.clone();
    p.apply(1002, Event::Sleep).unwrap();
    assert!(p.messages.ptr_eq(&asleep.messages));
    assert!(p.queued.ptr_eq(&asleep.queued));
}

#[test]
fn vote_only_proposal_waits_for_validated_target_chain_and_rejects_future_targets() {
    let (mut p, auth, keys) = fixture();
    let mut parent = p.genesis;
    let mut value = p.genesis_value.clone();
    let mut chain = Vec::new();
    for slot in 1..=12 {
        let block = child(&auth, &keys[1], parent, &value, slot);
        parent = Authentication::block_id(&block).unwrap();
        value = block.value.clone();
        chain.push(block);
    }
    let block = child(&auth, &keys[1], parent, &value, 13);
    let id = Authentication::block_id(&block).unwrap();
    let proposal = auth
        .sign_proposal(
            &keys[1],
            block,
            vec![Piece::Vote(
                auth.sign_vote(&keys[0], NodeId(1), 12, parent).unwrap(),
            )],
        )
        .unwrap();
    let now = p.params.phase_time(13, Phase::Propose as u8).unwrap();
    p.apply(now, Event::Wake).unwrap();
    p.apply(
        now,
        Event::Receive {
            payload: Payload::Propose(proposal.clone()),
            arrival_ms: now,
        },
    )
    .unwrap();
    assert!(p.proposals.is_empty());
    assert_eq!(p.missing_blocks(), BTreeSet::from([parent]));
    for block in chain.iter().rev() {
        p.apply(
            now,
            Event::Receive {
                payload: Payload::Block(block.clone()),
                arrival_ms: now,
            },
        )
        .unwrap();
        assert!(
            p.proposals.is_empty(),
            "unvalidated targets cannot select a leader"
        );
    }
    for block in &chain {
        let block = Authentication::block_id(block).unwrap();
        assert!(p.validation_pending(block));
        p.apply(now, Event::Validated { block, valid: true })
            .unwrap();
        assert!(
            p.proposals.is_empty(),
            "the proposed block also needs validation"
        );
    }
    assert!(p.validation_pending(id));
    p.apply(
        now,
        Event::Validated {
            block: id,
            valid: true,
        },
    )
    .unwrap();
    assert_eq!(p.proposals.len(), 1);
    assert!(p.missing_blocks().is_empty());
    assert_eq!(p.buffer_votes.len(), 1);
    p.merge_proposal(&proposal).unwrap();
    assert_eq!(
        p.tree.len(),
        14,
        "the resolved tree includes all ancestors and genesis"
    );
    assert_eq!(p.support(parent, 12), 1);

    let invalid_target = child(&auth, &keys[1], parent, &value, 13);
    let target_id = Authentication::block_id(&invalid_target).unwrap();
    let invalid = auth
        .sign_proposal(
            &keys[1],
            child(&auth, &keys[1], p.genesis, &p.genesis_value, 13),
            vec![Piece::Vote(
                auth.sign_vote(&keys[2], NodeId(3), 12, target_id).unwrap(),
            )],
        )
        .unwrap();
    assert!(
        auth.verify_proposal(&invalid).is_ok(),
        "static authentication does not resolve external targets"
    );
    let effects = p
        .apply(
            now,
            Event::Receive {
                payload: Payload::Propose(invalid),
                arrival_ms: now,
            },
        )
        .unwrap();
    for effect in effects {
        if let Effect::ValidateBlock { id, .. } = effect {
            p.apply(
                now,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        }
    }
    assert_eq!(
        p.proposals.len(),
        1,
        "a validated future target still invalidates the proposal"
    );
    assert_eq!(p.buffer_votes.len(), 1);
}

#[test]
fn generated_view_excludes_history_and_borsh_budget_is_constant() {
    let (mut p, auth, keys) = fixture();
    let mut parent = p.genesis;
    let mut value = p.genesis_value.clone();
    for slot in 1..=500 {
        let block = child(&auth, &keys[1], parent, &value, slot);
        parent = Authentication::block_id(&block).unwrap();
        value = block.value.clone();
        p.make_block_available(parent, block.clone());
        p.buffer_piece(Piece::Block(block)).unwrap();
        p.buffer_piece(Piece::Vote(
            auth.sign_vote(&keys[0], NodeId(1), slot, parent).unwrap(),
        ))
        .unwrap();
        p.run_phase(slot, Phase::Confirm, &mut Vec::new()).unwrap();
        if [1, 26, 100, 500].contains(&slot) {
            let votes = p.buffer_votes.len();
            let view = p.merged_view(slot + 1);
            assert_eq!(view.len(), 1);
            assert!(matches!(&view[0], Piece::Vote(v) if v.slot == slot));
            assert_eq!(p.buffer_votes.len(), 1);
            assert_eq!(
                p.buffer_votes.len(),
                votes,
                "building a view does not mutate the vote buffer"
            );
            assert_eq!(p.blocks.len(), usize::try_from(slot).unwrap());
        }
    }
    // Encoding-only committee-size probe; signer validity is tested separately.
    let vote = auth.sign_vote(&keys[0], NodeId(1), 500, parent).unwrap();
    let block = child(&auth, &keys[1], parent, &value, 501);
    for count in [41_usize, 82] {
        let proposal = Proposal {
            block: block.clone(),
            view: vec![Piece::Vote(vote.clone()); count].into(),
            signature: vote.signature,
        };
        let bytes = borsh::to_vec(&Payload::Propose(proposal.clone()))
            .unwrap()
            .len();
        assert_eq!(bytes, 441 + 269 * count);
        let wire_bytes = borsh::to_vec(&crate::WirePayload::Propose(proposal.into()))
            .unwrap()
            .len();
        assert_eq!(wire_bytes, 473 + 37 * count);
    }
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
fn subtree_support_sums_sibling_counts_and_excludes_equivocators() {
    let (mut p, auth, keys) = fixture();
    let mut votes = Vec::new();
    let mut expected = BTreeMap::from([(p.genesis, 2)]);
    for sender in [1, 2] {
        let block = child(
            &auth,
            &keys[1],
            p.genesis,
            &p.genesis_value,
            u64::from(sender),
        );
        let id = Authentication::block_id(&block).unwrap();
        p.blocks.insert_discard(id, block);
        expected.insert(id, 1);
        votes.push(
            auth.sign_vote(&keys[(sender - 1) as usize], NodeId(sender), 3, id)
                .unwrap(),
        );
        votes.push(auth.sign_vote(&keys[2], NodeId(3), 3, id).unwrap());
    }
    assert_eq!(p.support_for(votes.iter()), expected);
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
    assert!(
        p.merged_view(66)
            .iter()
            .all(|p| matches!(p, Piece::Vote(v) if v.slot == 65))
    );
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
        p.buffer_piece(Piece::Block(block.clone())).unwrap();
        p.blocks.insert_discard(id, block);
    }
    p.fast = aid;
    p.confirmed = aid;
    for (index, key) in keys.iter().enumerate() {
        let sender = NodeId(u32::try_from(index).unwrap() + 1);
        let vote = auth.sign_vote(key, sender, 2, bid).unwrap();
        p.buffer_piece(Piece::Vote(vote)).unwrap();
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
        p.buffer_piece(Piece::Vote(vote)).unwrap();
    }
    p.run_phase(confirm_slot, Phase::Confirm, &mut out).unwrap();
    assert!(out.is_empty());
    assert_eq!((p.fast, p.confirmed), (aid, aid));
    // Later compatible votes still advance the same live protocol.
    p.buffer_votes.clear();
    for (index, key) in keys.iter().enumerate() {
        let sender = NodeId(u32::try_from(index).unwrap() + 1);
        let vote = auth.sign_vote(key, sender, 3, aid).unwrap();
        p.buffer_piece(Piece::Vote(vote)).unwrap();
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
    p.buffer_piece(Piece::Block(block.clone())).unwrap();
    p.make_block_available(id, block);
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
            p.buffer_piece(Piece::Block(b.clone())).unwrap();
            p.blocks.insert_discard(head, b);
        }
        for (index, key) in keys.iter().enumerate() {
            let node = NodeId(u32::try_from(index).unwrap() + 1);
            let vote = auth.sign_vote(key, node, height, head).unwrap();
            p.buffer_piece(Piece::Vote(vote)).unwrap();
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
fn proposal_relays_validated_ancestry_before_votes() {
    let (mut p, auth, keys) = fixture();
    p.apply(900, Event::Wake).unwrap();
    let first = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
    let first_id = Authentication::block_id(&first).unwrap();
    let second = child(&auth, &keys[1], first_id, &first.value, 2);
    let second_id = Authentication::block_id(&second).unwrap();
    let tip = child(&auth, &keys[1], second_id, &second.value, 3);
    let tip_id = Authentication::block_id(&tip).unwrap();
    let vote = auth.sign_vote(&keys[0], NodeId(1), 2, second_id).unwrap();
    let proposal = auth
        .sign_proposal(
            &keys[1],
            tip,
            vec![Piece::Block(first), Piece::Block(second), Piece::Vote(vote)],
        )
        .unwrap();
    let received = Event::Receive {
        payload: Payload::Propose(proposal),
        arrival_ms: 1800,
    };
    let mut effects = p.apply(1800, received.clone()).unwrap();
    for block in [first_id, second_id, tip_id] {
        assert!(matches!(effects.as_slice(), [Effect::ValidateBlock { id, .. }] if *id == block));
        effects = p
            .apply(1800, Event::Validated { block, valid: true })
            .unwrap();
    }
    let relayed: Vec<_> = effects
        .iter()
        .map(|effect| match effect {
            Effect::Broadcast(Payload::Propose(p)) => ("proposal", p.block.slot),
            Effect::Broadcast(Payload::Block(b)) => ("block", b.slot),
            Effect::Broadcast(Payload::Vote(v)) => ("vote", v.slot),
            _ => panic!("unexpected effect after validation"),
        })
        .collect();
    assert_eq!(
        relayed,
        [
            ("proposal", 3),
            ("block", 1),
            ("block", 2),
            ("block", 3),
            ("vote", 2)
        ]
    );
    assert!(p.apply(1800, received).unwrap().is_empty());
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

#[test]
fn proposal_merge_uses_signed_votes_without_importing_late_equivocation() {
    let (mut p, auth, keys) = fixture();
    let block = child(&auth, &keys[1], p.genesis, &p.genesis_value, 2);
    let first = auth.sign_vote(&keys[0], NodeId(1), 1, p.genesis).unwrap();
    let late = auth
        .sign_vote(
            &keys[0],
            NodeId(1),
            1,
            Authentication::block_id(&block).unwrap(),
        )
        .unwrap();
    p.buffer_piece(Piece::Vote(first.clone())).unwrap();
    p.buffer_piece(Piece::Vote(late.clone())).unwrap();
    let proposal = auth
        .sign_proposal(&keys[1], block.clone(), vec![Piece::Vote(first.clone())])
        .unwrap();
    p.merge_proposal(&proposal).unwrap();
    assert_eq!(p.votes.len(), 1);
    assert_eq!(
        p.support(p.genesis, 1),
        1,
        "late Buffer evidence must wait for MERGE_ALL"
    );
    p.merge_all();
    assert_eq!(p.votes.len(), 2);
    assert_eq!(p.support(p.genesis, 1), 0);

    // A full Buffer must not reject the signed evidence in the selected view.
    p.votes.clear();
    let third = auth
        .sign_vote(&keys[0], NodeId(1), 1, Hash32([87; 32]))
        .unwrap();
    p.tree.insert(third.target);
    assert!(!p.buffer_piece(Piece::Vote(third.clone())).unwrap());
    let proposal = auth
        .sign_proposal(&keys[1], block, vec![Piece::Vote(third.clone())])
        .unwrap();
    p.merge_proposal(&proposal).unwrap();
    assert!(p.votes.contains_key(&(1, NodeId(1), third.target)));
    p.merge_all();
    assert_eq!(p.votes.len(), 2);
    assert_eq!(p.support(p.genesis, 1), 0);
}

#[test]
fn expired_unresolved_proposals_release_only_their_dependency_ownership() {
    let (mut p, auth, keys) = fixture();
    p.apply(900, Event::Wake).unwrap();
    let ancestor = child(&auth, &keys[1], p.genesis, &p.genesis_value, 1);
    let parent = Authentication::block_id(&ancestor).unwrap();
    for slot in [2, 3] {
        let block = child(&auth, &keys[1], parent, &ancestor.value, slot);
        let proposal = auth
            .sign_proposal(&keys[1], block, vec![Piece::Block(ancestor.clone())])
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
    assert_eq!(p.proposal_waiters[&parent].len(), 2);
    p.retire_proposals(2);
    assert_eq!(p.proposal_waiters[&parent].len(), 1);
    assert_eq!(p.messages.len(), 1);
    assert!(p.waiting_blocks.contains_key(&parent));
    p.retire_proposals(3);
    assert!(p.messages.is_empty());
    assert!(p.proposal_waiters.is_empty());
    assert!(p.waiting_blocks.is_empty());
    assert!(p.missing_blocks().is_empty());
    assert!(p.value(p.genesis).is_some());
}
