use super::*;
use consensus_guppy::Block;

fn block(net: &Network, slot: u64, tag: u8, parent: Option<&Block>) -> Block {
    let parent_id = parent.map_or(net.genesis, |b| Authentication::block_id(b).unwrap());
    let value = parent.map_or(&net.genesis_value, |b| &b.value);
    net.auth
        .sign_block(
            &net.keys[1],
            NodeId(2),
            slot,
            parent_id,
            BlockValue {
                block_id: BlockId([tag; 32]),
                parent_block_id: value.block_id,
                height: value.height + 1,
            },
        )
        .unwrap()
}

fn receive(p: &mut Protocol, now: u64, payload: Payload) -> Vec<Effect> {
    p.apply(
        now,
        Event::Receive {
            payload,
            arrival_ms: now,
        },
    )
    .unwrap()
}

fn validated(p: &mut Protocol, now: u64, block: &Block, valid: bool) -> Vec<Effect> {
    p.apply(
        now,
        Event::Validated {
            block: Authentication::block_id(block).unwrap(),
            valid,
        },
    )
    .unwrap()
}

fn entry_effect(e: &Effect) -> bool {
    matches!(e, Effect::Build { .. } | Effect::Finalize { .. })
}

fn ready(net: &Network, sender: u32, target: Option<Block>) -> Payload {
    Payload::Ready(
        net.auth
            .sign_ready(&net.keys[(sender - 1) as usize], NodeId(sender), 3, target)
            .unwrap(),
    )
}

fn known_winner(net: &mut Network) -> Block {
    let a = block(net, 3, 40, None);
    let p = &mut net.replicas[0];
    p.apply(
        1000,
        Event::Wake {
            slot: 1,
            ingress_complete: true,
        },
    )
    .unwrap();
    p.apply(
        1200,
        Event::Slot {
            slot: 2,
            ingress_complete: true,
        },
    )
    .unwrap();
    p.apply(
        1400,
        Event::Slot {
            slot: 3,
            ingress_complete: true,
        },
    )
    .unwrap();
    receive(p, 1401, Payload::Block(a.clone()));
    validated(p, 1401, &a, true);
    p.apply(1450, Event::Sleep).unwrap();
    a
}

#[test]
fn wake_waits_for_buffered_equivocation_before_ready_finality() {
    for valid in [true, false] {
        let mut net = Network::new(4, 1, 16);
        let a = known_winner(&mut net);
        let b = block(&net, 3, 41, None);
        let a_id = Authentication::block_id(&a).unwrap();
        let messages = [
            Payload::Block(b.clone()),
            ready(&net, 3, Some(a.clone())),
            ready(&net, 4, Some(a)),
        ];
        let p = &mut net.replicas[0];
        for payload in messages {
            receive(p, 1601, payload);
        }
        let effects = p
            .apply(
                1800,
                Event::Wake {
                    slot: 5,
                    ingress_complete: true,
                },
            )
            .unwrap();
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::ValidateBlock { .. }))
        );
        assert!(!effects.iter().any(entry_effect));
        let completion = Event::Validated {
            block: Authentication::block_id(&b).unwrap(),
            valid,
        };
        assert!(
            p.apply_with_admission(1801, completion.clone(), &mut |_| false)
                .unwrap()
                .is_none()
        );
        assert!(!p.is_finalized(a_id));
        let effects = p.apply(1801, completion).unwrap();
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Build { slot: 5, .. }))
        );
        assert_eq!(p.is_finalized(a_id), !valid);
        assert_eq!(p.unique_winner(3), if valid { None } else { Some(a_id) });
    }
}

#[test]
fn wake_drains_parent_then_child_before_confirmation_and_fork_choice() {
    let mut net = Network::new(4, 1, 16);
    let parent = block(&net, 2, 42, None);
    let child = block(&net, 3, 43, Some(&parent));
    let child_id = Authentication::block_id(&child).unwrap();
    let vote = net
        .auth
        .sign_vote(&net.keys[2], NodeId(3), 4, child_id)
        .unwrap();
    let messages = [
        Payload::Block(child.clone()),
        ready(&net, 4, Some(child.clone())),
        Payload::Vote(vote),
        Payload::Block(parent.clone()),
    ];
    let p = &mut net.replicas[0];
    for payload in messages {
        receive(p, 1700, payload);
    }
    let effects = p
        .apply(
            1800,
            Event::Wake {
                slot: 5,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(!effects.iter().any(entry_effect));
    let effects = validated(p, 1801, &parent, true);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::ValidateBlock { id, .. } if *id == child_id))
    );
    assert!(!effects.iter().any(entry_effect));
    let effects = validated(p, 1802, &child, true);
    assert!(p.is_finalized(child_id));
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Build { parent, .. } if *parent == child_id))
    );
}

#[test]
fn unresolved_missing_parent_does_not_block_wake_entry() {
    let mut net = Network::new(4, 1, 16);
    let missing = block(&net, 2, 42, None);
    let child = block(&net, 3, 43, Some(&missing));
    let p = &mut net.replicas[0];
    receive(p, 1700, Payload::Block(child));
    let effects = p
        .apply(
            1800,
            Event::Wake {
                slot: 5,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Build { slot: 5, .. }))
    );
    assert!(
        p.missing_blocks()
            .contains(&Authentication::block_id(&missing).unwrap())
    );
}

#[test]
fn ready_arriving_after_wake_boundary_cannot_change_delayed_entry() {
    let mut net = Network::new(4, 1, 16);
    let a = known_winner(&mut net);
    let a_id = Authentication::block_id(&a).unwrap();
    let pending = block(&net, 2, 44, None);
    let late_ready = ready(&net, 3, Some(a));
    let p = &mut net.replicas[0];
    receive(p, 1700, Payload::Block(pending.clone()));
    p.apply(
        1800,
        Event::Wake {
            slot: 5,
            ingress_complete: true,
        },
    )
    .unwrap();
    assert_eq!(
        receive(p, 1801, late_ready),
        [] as [consensus_guppy::Effect; 0]
    );
    let effects = validated(p, 1802, &pending, true);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Build { slot: 5, .. }))
    );
    assert!(!p.is_finalized(a_id));
}

#[test]
fn invalid_proposal_retains_equivocation_without_becoming_eligible() {
    let mut net = Network::new(4, 1, 16);
    let a = block(&net, 2, 45, None);
    let b = block(&net, 2, 46, None);
    let mut proposal = net
        .auth
        .sign_proposal(&net.keys[1], b.clone(), Vec::new())
        .unwrap();
    proposal.signature[0] ^= 1;
    let p = &mut net.replicas[0];
    p.apply(
        1000,
        Event::Wake {
            slot: 1,
            ingress_complete: true,
        },
    )
    .unwrap();
    p.apply(
        1200,
        Event::Slot {
            slot: 2,
            ingress_complete: true,
        },
    )
    .unwrap();
    receive(p, 1201, Payload::Block(a.clone()));
    validated(p, 1201, &a, true);
    assert_eq!(
        p.unique_winner(2),
        Some(Authentication::block_id(&a).unwrap())
    );
    let effects = receive(p, 1202, Payload::Propose(proposal));
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::ValidateBlock { .. }))
    );
    let effects = validated(p, 1203, &b, true);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Broadcast(Payload::Block(_))))
    );
    assert_eq!(p.unique_winner(2), None);
    let effects = p
        .apply(
            1300,
            Event::VoteDeadline {
                slot: 2,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::Broadcast(Payload::Vote(_))))
    );
}

#[test]
fn late_wake_validation_is_retained_for_next_odd_entry() {
    let mut net = Network::new(4, 1, 16);
    let a = known_winner(&mut net);
    let b = block(&net, 3, 48, None);
    let a_id = Authentication::block_id(&a).unwrap();
    let r = ready(&net, 3, Some(a));
    let p = &mut net.replicas[0];
    receive(p, 1700, Payload::Block(b.clone()));
    receive(p, 1700, r);
    p.apply(
        1800,
        Event::Wake {
            slot: 5,
            ingress_complete: true,
        },
    )
    .unwrap();
    assert_eq!(
        validated(p, 1901, &b, true),
        [] as [consensus_guppy::Effect; 0]
    );
    assert!(!p.awake());
    assert!(!p.is_finalized(a_id));
    let effects = p
        .apply(
            2200,
            Event::Wake {
                slot: 7,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Build { slot: 7, .. }))
    );
    assert_eq!(p.unique_winner(3), None);
    assert!(!p.is_finalized(a_id));
}

#[test]
fn invalid_ready_retains_its_block_without_counting_sender() {
    let mut net = Network::new(4, 1, 16);
    let a = block(&net, 3, 47, None);
    let a_id = Authentication::block_id(&a).unwrap();
    let Payload::Ready(mut invalid) = ready(&net, 3, Some(a.clone())) else {
        unreachable!()
    };
    invalid.signature[0] ^= 1;
    let p = &mut net.replicas[0];
    receive(p, 1700, Payload::Ready(invalid));
    p.apply(
        1800,
        Event::Wake {
            slot: 5,
            ingress_complete: true,
        },
    )
    .unwrap();
    let effects = validated(p, 1801, &a, true);
    assert_eq!(p.unique_winner(3), Some(a_id));
    assert!(!p.is_finalized(a_id));
    assert!(effects.iter().any(|e| matches!(e, Effect::Build { .. })));
}
