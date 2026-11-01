#![cfg(feature = "engine")]
use consensus_guppy::{Authentication, Effect, Event, FinalizationRule, Params, Payload, Protocol};
use std::{collections::VecDeque, sync::Arc};
use types::{BlockId, BlockValue, Hash32, NodeId};

#[path = "protocol/wake.rs"]
mod wake;

fn reference_ghost(
    protocol: &Protocol,
    genesis: Hash32,
    votes: &[consensus_guppy::Vote],
) -> Hash32 {
    use std::collections::{BTreeMap, BTreeSet};
    let mut senders = BTreeMap::<NodeId, BTreeSet<Hash32>>::new();
    for vote in votes {
        senders.entry(vote.sender).or_default().insert(vote.target);
    }
    let targets = senders
        .values()
        .filter(|targets| targets.len() == 1)
        .map(|targets| *targets.first().unwrap())
        .collect::<Vec<_>>();
    let mut head = genesis;
    loop {
        let mut best = None;
        for (id, block) in protocol.blocks() {
            if block.parent != head {
                continue;
            }
            let weight = targets
                .iter()
                .filter(|target| protocol.extends(*id, **target))
                .count();
            if weight > 0 && best.is_none_or(|(_, old)| weight > old) {
                best = Some((*id, weight));
            }
        }
        let Some((id, _)) = best else {
            return head;
        };
        head = id;
    }
}

#[test]
fn indexed_history_matches_reference_fork_choice_and_candidates_isolate_new_blocks() {
    let mut net = Network::new(4, 1, 64);
    for slot in 1..=24 {
        net.enter(slot);
        net.vote(slot, 4);
    }
    let original = net.replicas[0].clone();
    assert!(original.blocks().ptr_eq(net.replicas[0].blocks()));
    let original_len = original.blocks().len();
    let mut ancestors = original.blocks().keys().copied().collect::<Vec<_>>();
    ancestors.extend([net.genesis, Hash32([0xfe; 32])]);
    for descendant in &ancestors {
        let mut path = Vec::new();
        if *descendant == net.genesis || original.blocks().contains_key(descendant) {
            let mut head = *descendant;
            path.push(head);
            while let Some(block) = original.blocks().get(&head) {
                head = block.parent;
                path.push(head);
            }
        }
        for ancestor in &ancestors {
            assert_eq!(
                original.extends(*ancestor, *descendant),
                path.contains(ancestor)
            );
        }
    }
    net.enter(25);
    assert_eq!(original.blocks().len(), original_len);
    assert!(net.replicas[0].blocks().len() > original_len);
    for slot in 0..=26 {
        let votes = net
            .effects
            .iter()
            .filter_map(|(_, effect)| match effect {
                Effect::Broadcast(Payload::Vote(v)) if v.slot == slot => Some(v.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let p = &net.replicas[0];
        assert_eq!(p.ghost(slot), reference_ghost(p, net.genesis, &votes));
        let rho = p
            .blocks()
            .values()
            .filter(|b| b.slot == slot)
            .map(|b| b.rho)
            .max();
        let winners = p
            .blocks()
            .iter()
            .filter_map(|(id, block)| (block.slot == slot && Some(block.rho) == rho).then_some(*id))
            .collect();
        assert_eq!(p.winners(slot), winners);
    }
    let p = &mut net.replicas[0];
    let before = p.clone();
    assert!(
        p.apply_with_admission(net.now, Event::Sleep, &mut |_| false)
            .unwrap()
            .is_none()
    );
    assert!(p.awake());
    assert!(p.blocks().ptr_eq(before.blocks()));
    p.apply(net.now, Event::Sleep).unwrap();
    assert!(!p.awake());
    assert!(before.awake());
    assert!(p.blocks().ptr_eq(before.blocks()));
}

struct Network {
    params: Params,
    auth: Arc<Authentication>,
    keys: Vec<crypto::ThresholdSecretShare>,
    replicas: Vec<Protocol>,
    effects: Vec<(usize, Effect)>,
    now: u64,
    genesis: Hash32,
    genesis_value: BlockValue,
}

impl Network {
    fn new(n: u32, f: u32, depth: u64) -> Self {
        let (public, keys) = crypto::generate_threshold_keys(
            n as usize,
            usize::try_from(Params::quorum(n, f)).unwrap(),
        )
        .unwrap();
        let params = Params {
            delta_ms: 100,
            confirmation_depth: depth,
            schedule_origin_unix_ms: 1000,
            threshold_public_keys: public,
        };
        let members = (1..=n).map(NodeId).collect();
        let auth = Arc::new(Authentication::new(Hash32([8; 32]), members, &params, f).unwrap());
        let genesis = Hash32([9; 32]);
        let genesis_value = BlockValue {
            block_id: BlockId([9; 32]),
            parent_block_id: BlockId([9; 32]),
            height: 0,
        };
        let replicas = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                Protocol::new(
                    params.clone(),
                    auth.clone(),
                    k.clone(),
                    NodeId(u32::try_from(i).unwrap() + 1),
                    f,
                    genesis,
                    genesis_value.clone(),
                )
                .unwrap()
            })
            .collect();
        Self {
            params,
            auth,
            keys,
            replicas,
            effects: Vec::new(),
            now: 1000,
            genesis,
            genesis_value,
        }
    }

    fn pump(&mut self, initial: Vec<(usize, Effect)>) {
        let mut queue = VecDeque::from(initial);
        while let Some((sender, effect)) = queue.pop_front() {
            self.effects.push((sender, effect.clone()));
            match effect {
                Effect::Broadcast(payload) => {
                    for i in 0..self.replicas.len() {
                        if i == sender {
                            continue;
                        }
                        let effects = self.replicas[i]
                            .apply(
                                self.now,
                                Event::Receive {
                                    payload: payload.clone(),
                                    arrival_ms: self.now,
                                },
                            )
                            .unwrap();
                        queue.extend(effects.into_iter().map(|e| (i, e)));
                    }
                }
                Effect::Build {
                    slot,
                    parent,
                    parent_value,
                } => {
                    let digest = crypto::hash_borsh(
                        "GUPPY_TEST_APPLICATION",
                        &(parent_value.block_id, slot, sender as u64),
                    )
                    .unwrap();
                    let value = BlockValue {
                        block_id: BlockId(digest.0),
                        parent_block_id: parent_value.block_id,
                        height: parent_value.height + 1,
                    };
                    let effects = self.replicas[sender]
                        .apply(
                            self.now,
                            Event::Built {
                                slot,
                                parent,
                                value,
                            },
                        )
                        .unwrap();
                    queue.extend(effects.into_iter().map(|e| (sender, e)));
                }
                Effect::ValidateBlock { id, .. } => {
                    let effects = self.replicas[sender]
                        .apply(
                            self.now,
                            Event::Validated {
                                block: id,
                                valid: true,
                            },
                        )
                        .unwrap();
                    queue.extend(effects.into_iter().map(|e| (sender, e)));
                }
                Effect::Finalize { .. } => {}
            }
        }
    }

    fn enter(&mut self, slot: u64) {
        self.now = self.params.boundary(slot).unwrap();
        let mut out = Vec::new();
        for (i, replica) in self.replicas.iter_mut().enumerate() {
            let event = if replica.awake() {
                Event::Slot {
                    slot,
                    ingress_complete: true,
                }
            } else {
                Event::Wake {
                    slot,
                    ingress_complete: true,
                }
            };
            out.extend(
                replica
                    .apply(self.now, event)
                    .unwrap()
                    .into_iter()
                    .map(|e| (i, e)),
            );
        }
        self.pump(out);
    }

    fn vote(&mut self, slot: u64, count: usize) {
        self.now = self.params.deadline(slot).unwrap();
        let mut out = Vec::new();
        for (i, replica) in self.replicas.iter_mut().enumerate().take(count) {
            out.extend(
                replica
                    .apply(
                        self.now,
                        Event::VoteDeadline {
                            slot,
                            ingress_complete: true,
                        },
                    )
                    .unwrap()
                    .into_iter()
                    .map(|e| (i, e)),
            );
        }
        self.pump(out);
    }
}

#[test]
fn missed_even_proposals_after_finalization_fail_closed() {
    // Diagnostic reproduction outside the synchronous processing assumption,
    // not evidence of a safety violation within that assumption.
    let mut net = Network::new(4, 1, 64);
    for slot in 1..=3 {
        net.enter(slot);
        net.vote(slot, 4);
    }
    let finalized = net.replicas[0].finalized_head();
    assert_ne!(finalized, net.genesis);

    // Model one whole round of proposal work missing its deadline. All nodes
    // stay awake and run the voting handler; no Byzantine votes are injected.
    net.now = net.params.boundary(4).unwrap();
    let mut out = Vec::new();
    for (i, replica) in net.replicas.iter_mut().enumerate() {
        let effects = replica
            .apply(
                net.now,
                Event::Slot {
                    slot: 4,
                    ingress_complete: true,
                },
            )
            .unwrap();
        out.extend(
            effects
                .into_iter()
                .filter(|e| !matches!(e, Effect::Build { .. }))
                .map(|e| (i, e)),
        );
    }
    net.pump(out);
    net.vote(4, 4);
    assert!(
        !net.effects
            .iter()
            .any(|(_, e)| matches!(e, Effect::Broadcast(Payload::Vote(v)) if v.slot == 4))
    );

    net.enter(5);
    net.vote(5, 4);
    assert_eq!(net.replicas[0].ghost(4), net.genesis);
    net.enter(6);
    let winner = net.replicas[0].unique_winner(6).unwrap();
    assert!(!net.replicas[0].extends(finalized, winner));
    // Timely honest votes resume, but certify the branch produced after the gap.
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| net.vote(6, 4)))
        .expect_err("conflicting finalization must fail closed");
    let message = failure.downcast_ref::<String>().unwrap();
    assert!(
        message.contains("Guppy finalized conflicting protocol branches"),
        "{message}"
    );
    assert!(net.replicas[0].extends(finalized, net.replicas[0].finalized_head()));
    assert!(!net.replicas[0].is_finalized(winner));
}

#[test]
fn even_fast_finality_and_odd_ready_finality_follow_distinct_rules() {
    let mut net = Network::new(4, 1, 50);
    net.enter(1);
    net.vote(1, 4);
    assert!(
        !net.effects
            .iter()
            .any(|(_, e)| matches!(e, Effect::Broadcast(Payload::Vote(_))))
    );
    net.enter(2);
    net.vote(2, 4);
    let even = net.replicas[0].unique_winner(2).unwrap();
    assert!(net.replicas.iter().all(|p| p.is_finalized(even)));
    assert!(net.effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Finalize {
            rule: FinalizationRule::EvenCertificate,
            ..
        }
    )));
    net.enter(3);
    net.vote(3, 4);
    let odd = net.replicas[0].unique_winner(3).unwrap();
    assert!(net.replicas.iter().all(|p| !p.is_finalized(odd)));
    net.enter(4);
    net.vote(4, 0);
    net.enter(5);
    assert!(net.replicas.iter().all(|p| p.is_finalized(odd)));
    assert!(net.effects.iter().any(|(_,e)| matches!(e,Effect::Finalize {id,rule:FinalizationRule::ReadyMajority,..} if *id==odd)));
}

#[test]
fn low_participation_uses_depth_and_never_invents_a_quorum() {
    let mut net = Network::new(5, 1, 4);
    // Three awake voters preserve honest majority but cannot reach Q=4.
    for slot in 1..=10 {
        net.enter(slot);
        net.vote(slot, 3);
    }
    assert!(net.effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Finalize {
            rule: FinalizationRule::Depth,
            ..
        }
    )));
    assert!(!net.effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Finalize {
            rule: FinalizationRule::EvenCertificate | FinalizationRule::ReadyMajority,
            ..
        }
    )));
    for replica in &net.replicas {
        assert!(replica.block(replica.finalized_head()).unwrap().slot <= 6);
    }
}

#[test]
fn quorum_is_ceiling_of_n_plus_f_plus_one_over_two() {
    assert_eq!(Params::quorum(4, 1), 3);
    assert_eq!(Params::quorum(5, 1), 4);
    assert_eq!(Params::quorum(6, 1), 4);
    assert_eq!(Params::quorum(7, 2), 5);
    assert_eq!(Params::quorum(u32::MAX, u32::MAX), u64::from(u32::MAX) + 1);
}

#[test]
fn unique_vrf_is_bound_to_identity_slot_and_domain() {
    let net = Network::new(4, 1, 10);
    let value = BlockValue {
        block_id: BlockId([2; 32]),
        parent_block_id: net.genesis_value.block_id,
        height: 1,
    };
    let block = net
        .auth
        .sign_block(&net.keys[0], NodeId(1), 1, net.genesis, value.clone())
        .unwrap();
    assert_eq!(
        block,
        net.auth
            .sign_block(&net.keys[0], NodeId(1), 1, net.genesis, value)
            .unwrap()
    );
    let mut changed = block.clone();
    changed.slot = 2;
    assert!(net.auth.prevalidate_block(&changed).is_err());
    let mut changed = block.clone();
    changed.proposer = NodeId(2);
    assert!(net.auth.prevalidate_block(&changed).is_err());
    let other =
        Authentication::new(Hash32([7; 32]), net.auth.members().to_vec(), &net.params, 1).unwrap();
    assert!(other.prevalidate_block(&block).is_err());
}

#[test]
fn equal_vrf_equivocation_removes_unique_winner_and_duplicate_votes_do_not_count() {
    let mut net = Network::new(4, 1, 20);
    net.enter(1);
    net.enter(2);
    let winner = net.replicas[0].unique_winner(2).unwrap();
    let original = net.replicas[0].block(winner).unwrap().clone();
    let mut value = original.value.clone();
    value.block_id = BlockId([77; 32]);
    let key = &net.keys[(original.proposer.0 - 1) as usize];
    let equivocation = net
        .auth
        .sign_block(key, original.proposer, 2, original.parent, value)
        .unwrap();
    assert_eq!(original.rho, equivocation.rho);
    let other = Authentication::block_id(&equivocation).unwrap();
    let effects = net.replicas[0]
        .apply(
            net.now,
            Event::Receive {
                payload: Payload::Block(equivocation),
                arrival_ms: net.now,
            },
        )
        .unwrap();
    net.pump(effects.into_iter().map(|e| (0, e)).collect());
    assert!(net.replicas.iter().all(|p| p.unique_winner(2).is_none()));
    let vote = net
        .auth
        .sign_vote(&net.keys[0], NodeId(1), 2, winner)
        .unwrap();
    for _ in 0..5 {
        net.replicas[0]
            .apply(
                net.now,
                Event::Receive {
                    payload: Payload::Vote(vote.clone()),
                    arrival_ms: net.now,
                },
            )
            .unwrap();
    }
    assert!(!net.replicas[0].certified(2, winner));
    for (sender, target) in [(2, other), (3, other), (2, winner), (4, winner)] {
        let vote = net
            .auth
            .sign_vote(&net.keys[(sender - 1) as usize], NodeId(sender), 2, target)
            .unwrap();
        net.replicas[0]
            .apply(
                net.now,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: net.now,
                },
            )
            .unwrap();
        assert_eq!(net.replicas[0].is_finalized(winner), sender == 4);
        assert!(!net.replicas[0].is_finalized(other));
    }
}

#[test]
fn sleep_queues_messages_and_wake_rejects_even_slots_without_mutation() {
    let mut net = Network::new(4, 1, 20);
    net.enter(1);
    net.replicas[3].apply(net.now, Event::Sleep).unwrap();
    net.now = net.params.boundary(2).unwrap();
    assert!(
        net.replicas[3]
            .apply(
                net.now,
                Event::Wake {
                    slot: 2,
                    ingress_complete: true
                }
            )
            .is_err()
    );
    assert_eq!(net.replicas[3].slot(), 1);
    let mut out = Vec::new();
    for i in 0..3 {
        out.extend(
            net.replicas[i]
                .apply(
                    net.now,
                    Event::Slot {
                        slot: 2,
                        ingress_complete: true,
                    },
                )
                .unwrap()
                .into_iter()
                .map(|e| (i, e)),
        );
    }
    net.pump(out);
    net.vote(2, 3);
    let winner = net.replicas[0].unique_winner(2).unwrap();
    assert!(net.replicas[3].block(winner).is_none());
    net.enter(3);
    assert!(net.replicas[3].block(winner).is_some());
    assert!(net.replicas[3].certified(2, winner));
    net.vote(3, 4);
    net.enter(4);
    net.vote(4, 4);
    assert!(net.replicas.iter().all(|p| p.is_finalized(winner)));
}

#[test]
fn denied_admission_does_not_enter_slot_or_consume_build() {
    let mut net = Network::new(2, 0, 4);
    let p = &mut net.replicas[0];
    let result = p
        .apply_with_admission(
            net.now,
            Event::Wake {
                slot: 1,
                ingress_complete: true,
            },
            &mut |_| false,
        )
        .unwrap();
    assert!(result.is_none());
    assert!(!p.awake());
    assert_eq!(p.slot(), 0);
    let effects = p
        .apply(
            net.now,
            Event::Wake {
                slot: 1,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::Build { slot: 1, .. }))
    );
}

#[test]
fn proposal_requires_both_arrival_and_dependency_readiness_by_the_deadline() {
    for (arrival_offset, completion_offset, expects_vote) in
        [(0, 0, true), (-101, 0, false), (0, 1, false)]
    {
        let mut net = Network::new(2, 0, 20);
        let p = &mut net.replicas[0];
        p.apply(
            net.params.boundary(1).unwrap(),
            Event::Wake {
                slot: 1,
                ingress_complete: true,
            },
        )
        .unwrap();
        p.apply(
            net.params.boundary(2).unwrap(),
            Event::Slot {
                slot: 2,
                ingress_complete: true,
            },
        )
        .unwrap();
        let block = net
            .auth
            .sign_block(
                &net.keys[1],
                NodeId(2),
                2,
                net.genesis,
                BlockValue {
                    block_id: BlockId([25; 32]),
                    parent_block_id: net.genesis_value.block_id,
                    height: 1,
                },
            )
            .unwrap();
        let id = Authentication::block_id(&block).unwrap();
        let proposal = net
            .auth
            .sign_proposal(&net.keys[1], block, Vec::new())
            .unwrap();
        let deadline = net.params.deadline(2).unwrap();
        let arrival = deadline.checked_add_signed(arrival_offset).unwrap();
        p.apply(
            deadline,
            Event::Receive {
                payload: Payload::Propose(proposal),
                arrival_ms: arrival,
            },
        )
        .unwrap();
        if completion_offset == 0 {
            p.apply(
                deadline,
                Event::Validated {
                    block: id,
                    valid: true,
                },
            )
            .unwrap();
        }
        let effects = p
            .apply(
                deadline,
                Event::VoteDeadline {
                    slot: 2,
                    ingress_complete: true,
                },
            )
            .unwrap();
        assert_eq!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Broadcast(Payload::Vote(_)))),
            expects_vote
        );
        if completion_offset != 0 {
            let late = p
                .apply(
                    deadline + 1,
                    Event::Validated {
                        block: id,
                        valid: true,
                    },
                )
                .unwrap();
            assert!(
                !late
                    .iter()
                    .any(|e| matches!(e, Effect::Broadcast(Payload::Vote(_))))
            );
        }
    }
}

#[test]
fn ghost_excludes_all_equivocating_senders_and_uses_one_common_tie_order() {
    let mut net = Network::new(4, 1, 20);
    net.enter(1);
    net.enter(2);
    let blocks = net.replicas[0]
        .blocks()
        .iter()
        .filter_map(|(id, b)| (b.slot == 2).then_some(*id))
        .take(2)
        .collect::<Vec<_>>();
    let a = blocks[0];
    let b = blocks[1];
    for (sender, target) in [(1, a), (2, b)] {
        let vote = net
            .auth
            .sign_vote(&net.keys[(sender - 1) as usize], NodeId(sender), 2, target)
            .unwrap();
        net.replicas[0]
            .apply(
                net.now,
                Event::Receive {
                    payload: Payload::Vote(vote),
                    arrival_ms: net.now,
                },
            )
            .unwrap();
    }
    assert_eq!(net.replicas[0].ghost(2), a.min(b));
    let equivocation = net.auth.sign_vote(&net.keys[0], NodeId(1), 2, b).unwrap();
    net.replicas[0]
        .apply(
            net.now,
            Event::Receive {
                payload: Payload::Vote(equivocation),
                arrival_ms: net.now,
            },
        )
        .unwrap();
    assert_eq!(net.replicas[0].ghost(2), b);
}

#[test]
fn children_and_votes_wait_for_verified_parents_without_blocking_other_handlers() {
    let mut net = Network::new(2, 0, 20);
    let parent = net
        .auth
        .sign_block(
            &net.keys[1],
            NodeId(2),
            1,
            net.genesis,
            BlockValue {
                block_id: BlockId([24; 32]),
                parent_block_id: net.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let parent_id = Authentication::block_id(&parent).unwrap();
    let child = net
        .auth
        .sign_block(
            &net.keys[1],
            NodeId(2),
            2,
            parent_id,
            BlockValue {
                block_id: BlockId([25; 32]),
                parent_block_id: parent.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let child_id = Authentication::block_id(&child).unwrap();
    let vote = net
        .auth
        .sign_vote(&net.keys[1], NodeId(2), 2, child_id)
        .unwrap();
    let p = &mut net.replicas[0];
    p.apply(
        net.now,
        Event::Wake {
            slot: 1,
            ingress_complete: true,
        },
    )
    .unwrap();
    net.now = net.params.boundary(2).unwrap();
    p.apply(
        net.now,
        Event::Slot {
            slot: 2,
            ingress_complete: true,
        },
    )
    .unwrap();
    for payload in [Payload::Block(child), Payload::Vote(vote)] {
        assert_eq!(
            p.apply(
                net.now,
                Event::Receive {
                    payload,
                    arrival_ms: net.now
                }
            )
            .unwrap(),
            [] as [consensus_guppy::Effect; 0]
        );
    }
    assert_eq!(
        p.missing_blocks(),
        std::collections::BTreeSet::from([parent_id])
    );
    let output = p
        .apply(
            net.now,
            Event::Receive {
                payload: Payload::Block(parent),
                arrival_ms: net.now,
            },
        )
        .unwrap();
    assert!(
        output
            .iter()
            .any(|e| matches!(e,Effect::ValidateBlock{id,..} if *id==parent_id))
    );
    let output = p
        .apply(
            net.now,
            Event::Validated {
                block: parent_id,
                valid: true,
            },
        )
        .unwrap();
    assert!(
        output
            .iter()
            .any(|e| matches!(e,Effect::ValidateBlock{id,..} if *id==child_id))
    );
    p.apply(
        net.now,
        Event::Validated {
            block: child_id,
            valid: true,
        },
    )
    .unwrap();
    assert_eq!(p.ghost(2), child_id);
}
