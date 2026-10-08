use super::*;

fn finalized_prefix() -> (
    Box<dyn ConsensusEngine>,
    VerifierBundle,
    Vec<crypto::ThresholdSecretShare>,
    Block,
) {
    let (mut engine, bundle, keys) = setup(1001);
    wake(&mut *engine);
    let mut parent = bundle.codec.genesis_block;
    let mut head = None;
    for slot in 1..=3 {
        let boundary = bundle.codec.params.boundary(slot).unwrap();
        tick(&mut *engine, boundary + u64::from(slot != 1));
        let block = build(
            &mut *engine,
            BlockValue {
                block_id: BlockId([u8::try_from(slot).unwrap() + 10; 32]),
                parent_block_id: parent,
                height: slot,
            },
            boundary + 15,
        )
        .block;
        parent = block.value.block_id;
        let deadline = bundle.codec.params.deadline(slot).unwrap();
        tick(&mut *engine, deadline + 1);
        if slot >= 2 {
            let id = Authentication::block_id(&block).unwrap();
            for member in 2..=4 {
                apply(
                    &mut *engine,
                    peer_vote(&bundle, &keys, member, slot, id),
                    deadline + u64::from(member),
                );
            }
        }
        head = Some(block);
    }
    tick(&mut *engine, 1601);
    // No slot-four proposal completes, so there is no eligible voting trigger.
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1602,
    );
    tick(&mut *engine, 1701);
    (engine, bundle, keys, head.unwrap())
}

fn build_parent(transition: &EngineTransition) -> Option<BlockId> {
    transition
        .action_intents
        .iter()
        .find_map(|intent| match intent {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::LocalWork {
                        work:
                            LocalWorkBody::BuildProposal {
                                parent_block_id, ..
                            },
                    },
                ..
            } => Some(*parent_block_id),
            _ => None,
        })
}

#[test]
fn missing_even_round_builds_on_genesis_and_late_votes_restore_progress() {
    let (mut engine, bundle, keys, head) = finalized_prefix();
    // A rejected host candidate must not consume the slot transition or its work.
    assert!(
        engine
            .on_event_with_timing(
                event(EngineEventBody::TransactionAvailable {
                    tx_id: TxId([1; 32]),
                }),
                timing(1801),
                &mut |_, _| false,
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(engine.status().current_view, Some(4));
    let transition = tick(&mut *engine, 1801);
    assert_eq!(engine.status().current_view, Some(5));
    assert_eq!(build_parent(&transition), Some(bundle.codec.genesis_block));
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1815,
    );
    assert!(
        transition.action_intents.iter().any(|intent| matches!(
            intent,
            EngineActionIntent::Direct {
                body: CanonicalActionBody::Timer { .. },
                ..
            }
        )),
        "the next deadline must remain scheduled"
    );

    let head = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            Authentication::block_id(&head).unwrap(),
            BlockValue {
                block_id: BlockId([24; 32]),
                parent_block_id: head.value.block_id,
                height: head.value.height + 1,
            },
        )
        .unwrap();
    let received = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(head.clone()), 2),
        1820,
    );
    super::proposal_parts::validate(&mut *engine, &received, &head.value, 1821);
    let target = Authentication::block_id(&head).unwrap();
    for member in 2..=4 {
        let received = apply(
            &mut *engine,
            peer_vote(&bundle, &keys, member, 4, target),
            1820 + u64::from(member),
        );
        assert_eq!(sent(&received), [] as [Payload; 0]);
        let forwarded = tick(&mut *engine, 1820 + u64::from(member));
        assert!(
            sent(&forwarded)
                .iter()
                .any(|p| matches!(p, Payload::Vote(v) if v.slot == 4)),
            "late vote is processed and forwarded"
        );
        assert!(
            build_parent(&received).is_none(),
            "do not replace this slot's frozen fork choice"
        );
    }
    // A timely proposal on the voted branch remains eligible.
    let block = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            5,
            target,
            BlockValue {
                block_id: BlockId([25; 32]),
                parent_block_id: head.value.block_id,
                height: head.value.height + 1,
            },
        )
        .unwrap();
    let proposal = bundle
        .codec
        .authentication
        .sign_proposal(&keys[1], block.clone(), Vec::new())
        .unwrap();
    let received = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Propose(proposal), 2),
        1830,
    );
    super::proposal_parts::validate(&mut *engine, &received, &block.value, 1831);
    let transition = tick(&mut *engine, 1901);
    let target = Authentication::block_id(&block).unwrap();
    assert!(
        sent(&transition)
            .iter()
            .any(|p| matches!(p, Payload::Vote(v) if v.slot == 5 && v.target == target))
    );
    let transition = tick(&mut *engine, 2001);
    assert_eq!(build_parent(&transition), Some(block.value.block_id));
    let built = build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([26; 32]),
            parent_block_id: block.value.block_id,
            height: block.value.height + 1,
        },
        2015,
    );
    assert_eq!(built.block.parent, target);
    tick(&mut *engine, 2101);
    let target = Authentication::block_id(&built.block).unwrap();
    for member in 2..=4 {
        apply(
            &mut *engine,
            peer_vote(&bundle, &keys, member, 6, target),
            2110 + u64::from(member),
        );
    }
    // With no slot-six votes this would select genesis again.
    assert_eq!(
        build_parent(&tick(&mut *engine, 2201)),
        Some(built.block.value.block_id)
    );
}

#[test]
fn post_finalization_genesis_build_publishes_the_requested_parent() {
    let (mut engine, bundle, _, _) = finalized_prefix();
    assert_eq!(
        build_parent(&tick(&mut *engine, 1801)),
        Some(bundle.codec.genesis_block)
    );
    let built = build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([55; 32]),
            parent_block_id: bundle.codec.genesis_block,
            height: 1,
        },
        1815,
    );
    assert_eq!(built.block.parent, Hash32(bundle.codec.genesis_block.0));
    bundle
        .codec
        .authentication
        .verify_payload(&Payload::Propose(built))
        .unwrap();
}

#[test]
fn conflicting_finalization_still_fails_without_admitting_actions() {
    let (mut engine, bundle, keys, _) = finalized_prefix();
    let block = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            Hash32(bundle.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([44; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let received = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(block.clone()), 2),
        1710,
    );
    super::proposal_parts::validate(&mut *engine, &received, &block.value, 1711);
    let target = Authentication::block_id(&block).unwrap();
    for member in 2..=3 {
        apply(
            &mut *engine,
            peer_vote(&bundle, &keys, member, 4, target),
            1720 + u64::from(member),
        );
    }
    let mut admitted = false;
    let error = engine
        .on_event_with_timing(
            event(peer_vote(&bundle, &keys, 4, 4, target)),
            timing(1724),
            &mut |_, _| {
                admitted = true;
                true
            },
        )
        .unwrap_err();
    assert!(
        matches!(error, consensus_api::EngineError::SafetyInvariant(ref reason) if reason.contains("finalized conflicting"))
    );
    assert!(!admitted);
}

#[test]
fn empty_rounds_before_finalization_can_still_build_on_genesis() {
    let (mut engine, _, _) = setup(1001);
    wake(&mut *engine);
    for slot in 1..=6 {
        let boundary = 1000 + (slot - 1) * 200;
        let transition = tick(&mut *engine, boundary + u64::from(slot != 1));
        assert!(transition.action_intents.iter().any(|intent| matches!(
            intent,
            EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork {
                    work: LocalWorkBody::BuildProposal {
                        target_height: 1,
                        ..
                    }
                },
                ..
            }
        )));
        apply(
            &mut *engine,
            EngineEventBody::ProposalUnavailable {
                work_request_id: WorkRequestId([1; 32]),
                source_action_id: ActionId([1; 32]),
            },
            boundary + 2,
        );
        tick(&mut *engine, boundary + 101);
    }
}
