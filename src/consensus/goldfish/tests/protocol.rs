#![cfg(feature = "engine")]
use consensus_goldfish::{
    Authentication, BLOCK, Effect, Event, FinalizationRule, Mode, Params, Payload, Phase, Piece,
    Protocol, SCALE, VOTE,
};
use std::{collections::VecDeque, sync::Arc};
use types::{BlockId, BlockValue, Hash32, NodeId};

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
        Self::with_proposal_probability(n, f, depth, SCALE)
    }

    fn with_proposal_probability(n: u32, f: u32, depth: u64, probability: u32) -> Self {
        let (public, keys) = crypto::generate_threshold_keys(
            n as usize,
            usize::try_from(Params::key_quorum(n, f)).unwrap(),
        )
        .unwrap();
        let params = Params {
            delta_ms: 100,
            confirmation_depth: depth,
            schedule_origin_unix_ms: 1000,
            epsilon_ppm: 100_000,
            proposal_probability_ppm: probability,
            vote_probability_ppm: SCALE,
            analysis_horizon_slots: 10000,
            min_awake: (3 * f).max(1),
            threshold_public_keys: public,
        };
        let members = (1..=n).map(NodeId).collect();
        let genesis = Hash32([9; 32]);
        let genesis_value = BlockValue {
            block_id: BlockId([9; 32]),
            parent_block_id: BlockId([9; 32]),
            height: 0,
        };
        let auth = Arc::new(
            Authentication::new(Hash32([8; 32]), members, &params, f, genesis_value.clone())
                .unwrap(),
        );
        let mut replicas: Vec<Protocol> = keys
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
        for p in &mut replicas {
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
        }
        Self {
            params,
            auth,
            keys,
            replicas,
            effects: Vec::new(),
            now: 1300,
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
                        "GOLDFISH_TEST_APPLICATION",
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

    fn phase(&mut self, slot: u64, phase: Phase) {
        self.now = self.params.phase_time(slot, phase as u8).unwrap();
        let mut out = Vec::new();
        for (i, p) in self.replicas.iter_mut().enumerate() {
            out.extend(
                p.apply(
                    self.now,
                    Event::Phase {
                        slot,
                        phase,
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
    fn round(&mut self, slot: u64) {
        for phase in [
            Phase::Propose,
            Phase::Vote,
            Phase::FastConfirm,
            Phase::Confirm,
        ] {
            self.phase(slot, phase);
        }
    }
    fn receive(&mut self, node: usize, payload: Payload) {
        let out = self.replicas[node]
            .apply(
                self.now,
                Event::Receive {
                    payload,
                    arrival_ms: self.now,
                },
            )
            .unwrap();
        self.pump(out.into_iter().map(|e| (node, e)).collect());
    }
}

#[test]
fn four_phases_select_minimum_vrf_and_confirm_only_at_three_delta() {
    let mut net = Network::new(4, 1, 64);
    net.phase(2, Phase::Propose);
    let chosen = net
        .effects
        .iter()
        .filter_map(|(_, e)| match e {
            Effect::Broadcast(Payload::Propose(p)) if p.block.slot == 2 => Some(p),
            _ => None,
        })
        .min_by_key(|p| p.block.rho)
        .unwrap();
    let chosen = Authentication::block_id(&chosen.block).unwrap();
    net.phase(2, Phase::Vote);
    for (_, e) in &net.effects {
        if let Effect::Broadcast(Payload::Vote(v)) = e
            && v.slot == 2
        {
            assert_eq!(v.target, chosen);
        }
    }
    assert!(
        net.replicas
            .iter()
            .all(|p| p.finalized_head() == net.genesis)
    );
    net.phase(2, Phase::FastConfirm);
    assert!(
        net.replicas
            .iter()
            .all(|p| p.fast_head() == chosen && p.finalized_head() == net.genesis)
    );
    net.phase(2, Phase::Confirm);
    assert!(net.replicas.iter().all(|p| p.is_finalized(chosen)));
    assert!(net.effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Finalize {
            rule: FinalizationRule::Fast,
            ..
        }
    )));
    for slot in 3..=6 {
        net.round(slot);
    }
    assert!(
        net.replicas
            .iter()
            .all(|p| p.finalized_head() == net.replicas[0].finalized_head())
    );
}

#[test]
fn low_participation_uses_slot_depth_and_sleep_retains_messages_until_confirm() {
    let mut net = Network::new(4, 0, 2);
    for p in &mut net.replicas[1..] {
        p.apply(net.now, Event::Sleep).unwrap();
    }
    for slot in 2..=5 {
        net.round(slot);
    }
    let confirmed = net.replicas[0].finalized_head();
    assert_ne!(confirmed, net.genesis);
    assert_eq!(net.replicas[0].fast_head(), net.genesis);
    assert!(net.effects.iter().any(|(_, e)| matches!(
        e,
        Effect::Finalize {
            rule: FinalizationRule::Depth,
            ..
        }
    )));
    net.now += 1;
    let out = net.replicas[1].apply(net.now, Event::Wake).unwrap();
    assert_eq!(net.replicas[1].mode(), Mode::Dreamy);
    net.pump(out.into_iter().map(|e| (1, e)).collect());
    let before = net.effects.len();
    net.phase(6, Phase::Propose);
    net.phase(6, Phase::Vote);
    net.phase(6, Phase::FastConfirm);
    assert!(
        !net.effects[before..]
            .iter()
            .any(|(i, e)| *i == 1 && matches!(e, Effect::Build { .. }))
    );
    assert_eq!(net.replicas[1].mode(), Mode::Dreamy);
    net.phase(6, Phase::Confirm);
    assert_eq!(net.replicas[1].mode(), Mode::Awake);
    assert!(net.replicas[1].is_finalized(confirmed));
    net.round(7);
    assert_eq!(
        net.replicas[1].finalized_head(),
        net.replicas[0].finalized_head()
    );
}

#[test]
fn buffering_vote_expiry_zero_weight_children_and_distinct_subtree_support() {
    let mut net = Network::new(4, 1, 64);
    net.phase(2, Phase::Propose);
    assert_eq!(
        net.replicas[0].ghost(1),
        net.genesis,
        "pieces alone must not change T"
    );
    net.phase(2, Phase::Vote);
    let zero = net.replicas[0].ghost(99);
    assert_ne!(zero, net.genesis, "zero-weight subtree is traversed");
    let targets = net.replicas[0].blocks().keys().copied().collect::<Vec<_>>();
    for target in &targets {
        let v = net
            .auth
            .sign_vote(&net.keys[0], NodeId(1), 2, *target)
            .unwrap();
        net.receive(0, Payload::Vote(v.clone()));
        net.receive(0, Payload::Vote(v));
    }
    assert_eq!(
        net.replicas[0].support(net.genesis, 2),
        0,
        "new votes are still buffered"
    );
    net.phase(2, Phase::FastConfirm);
    assert_eq!(
        net.replicas[0].support(net.genesis, 2),
        4,
        "equivocations count once per subtree"
    );
    assert_eq!(
        net.replicas[0].support(net.genesis, 3),
        0,
        "only the requested slot counts"
    );
    for target in targets {
        assert!(net.replicas[0].support(target, 2) >= 1);
    }
}

#[test]
fn lotteries_bind_tag_identity_slot_domain_and_exact_integer_thresholds() {
    let net = Network::new(4, 1, 64);
    let (block_rho, block_pi) = net.auth.open(&net.keys[0], NodeId(1), BLOCK, 2).unwrap();
    let (vote_rho, _) = net.auth.open(&net.keys[0], NodeId(1), VOTE, 2).unwrap();
    assert_ne!(block_rho, vote_rho);
    let mut vote = net
        .auth
        .sign_vote(&net.keys[0], NodeId(1), 2, net.genesis)
        .unwrap();
    vote.rho = block_rho;
    vote.pi = block_pi;
    assert!(net.auth.verify_vote(&vote).is_err());
    let foreign = Authentication::new(
        Hash32([7; 32]),
        (1..=4).map(NodeId).collect(),
        &net.params,
        1,
        net.genesis_value.clone(),
    )
    .unwrap();
    let vote = net
        .auth
        .sign_vote(&net.keys[0], NodeId(1), 2, net.genesis)
        .unwrap();
    assert!(foreign.verify_vote(&vote).is_err());
    let mut vote2 = vote.clone();
    vote2.slot += 1;
    assert!(net.auth.verify_vote(&vote2).is_err());
    vote2 = vote;
    vote2.sender = NodeId(2);
    assert!(net.auth.verify_vote(&vote2).is_err());
    let half = Hash32([
        128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ]);
    assert!(Params::wins(half, 500_000));
    let mut over = half;
    over.0[31] = 1;
    assert!(!Params::wins(over, 500_000));
    assert!(Params::wins(Hash32([255; 32]), SCALE));
    assert!(!Params::wins(Hash32::ZERO, 0));
    assert_eq!(net.params.fast_quorum(4), 4);
    assert_eq!(net.params.fast_quorum(5), 4);
    let mut params = net.params.clone();
    params.vote_probability_ppm = 500_000;
    assert!(
        params.validate_for(4, 1, 0).is_err(),
        "small sampled committees lack the declared budget"
    );
    params.epsilon_ppm = 400_000;
    params.min_awake = 1_000_000;
    assert!(params.validate_for(1_000_000, 1, 0).is_ok());
}

#[test]
fn sampled_proposers_keep_full_voting_and_contiguous_confirmation() {
    let mut net = Network::with_proposal_probability(10, 1, 64, SCALE / 2);
    let mut sampled_slot = false;
    for slot in 2..=8 {
        net.round(slot);
        let builds = net.effects.iter().filter(|(_, effect)| {
            matches!(effect, Effect::Build { slot: built_slot, .. } if *built_slot == slot)
        }).count();
        sampled_slot |= builds < 10;
        let voters = net
            .effects
            .iter()
            .filter_map(|(_, effect)| match effect {
                Effect::Broadcast(Payload::Vote(vote)) if vote.slot == slot => Some(vote.sender),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(voters.len(), 10);
        let confirmed = net.replicas[0].finalized_head();
        assert!(
            net.replicas
                .iter()
                .all(|replica| replica.finalized_head() == confirmed)
        );
    }
    assert!(
        sampled_slot,
        "the lottery must actually omit some proposals"
    );
    assert_ne!(net.replicas[0].finalized_head(), net.genesis);
}

#[test]
fn sampled_proposers_validate_leader_gaps_without_relaxing_voter_budget() {
    let mut params = Network::new(4, 1, 64).params;
    params.delta_ms = 2000;
    params.proposal_probability_ppm = (5 * SCALE).div_ceil(21);
    params.min_awake = 20;
    params.analysis_horizon_slots = 1_000_000;
    assert!(params.validate_for(21, 1, 1).is_ok());
    assert_eq!(params.fast_quorum(21), 17);
    assert_eq!(params.boundary(2), Some(9000));

    params.vote_probability_ppm = 500_000;
    assert!(params.validate_for(21, 1, 1).is_err());
    params.vote_probability_ppm = SCALE;
    params.min_awake = 4;
    assert!(params.validate_for(21, 1, 1).is_err());
    params.min_awake = 20;
    params.proposal_probability_ppm = 1;
    assert!(params.validate_for(21, 1, 1).is_err());
}

#[test]
fn proposals_require_their_own_complete_historical_tree() {
    let mut net = Network::new(4, 1, 64);
    net.round(2);
    net.phase(3, Phase::Propose);
    let p = net
        .effects
        .iter()
        .find_map(|(_, e)| match e {
            Effect::Broadcast(Payload::Propose(p)) if p.block.slot == 3 => Some(p.clone()),
            _ => None,
        })
        .unwrap();
    assert!(p.view.iter().any(|piece| matches!(piece, Piece::Block(_))));
    assert!(p.view.iter().any(|piece| matches!(piece, Piece::Vote(_))));
    assert!(
        net.auth
            .sign_proposal(
                &net.keys[(p.block.proposer.0 - 1) as usize],
                p.block.clone(),
                vec![]
            )
            .is_err()
    );
    let mut forged = p.clone();
    std::sync::Arc::make_mut(&mut forged.view).reverse();
    assert!(net.auth.verify_payload(&Payload::Propose(forged)).is_err());
    let mut view = p.view.to_vec();
    view.push(Piece::Block(p.block.clone()));
    assert!(
        net.auth
            .sign_proposal(&net.keys[(p.block.proposer.0 - 1) as usize], p.block, view)
            .is_err()
    );
}

#[test]
fn phase_admission_and_ingress_barrier_are_transactional() {
    let mut net = Network::new(4, 1, 64);
    let now = net.params.boundary(2).unwrap();
    let event = Event::Phase {
        slot: 2,
        phase: Phase::Propose,
        ingress_complete: true,
    };
    assert!(
        net.replicas[0]
            .apply_with_admission(now, event.clone(), &mut |_| false)
            .unwrap()
            .is_none()
    );
    assert_eq!(net.replicas[0].slot(), 1);
    let out = net.replicas[0].apply(now, event).unwrap();
    assert!(out.iter().any(|e| matches!(e, Effect::Build { .. })));
    assert!(
        net.replicas[0]
            .apply(
                now,
                Event::Phase {
                    slot: 2,
                    phase: Phase::Propose,
                    ingress_complete: true
                }
            )
            .unwrap()
            .is_empty()
    );
    let out = net.replicas[1]
        .apply(
            now,
            Event::Phase {
                slot: 2,
                phase: Phase::Propose,
                ingress_complete: false,
            },
        )
        .unwrap();
    assert!(out.is_empty());
    assert!(
        net.replicas[1]
            .apply(now + 1, Event::IngressDrained)
            .unwrap()
            .iter()
            .any(|e| matches!(e, Effect::Build { .. }))
    );
    assert!(net.replicas[1].apply(now - 1, Event::Sleep).is_err());
}

#[test]
fn invalid_application_proposal_never_leaks_its_partial_view_into_buffer() {
    let mut net = Network::new(4, 1, 64);
    let first = net
        .auth
        .sign_block(
            &net.keys[1],
            NodeId(2),
            1,
            net.genesis,
            BlockValue {
                block_id: BlockId([71; 32]),
                parent_block_id: net.genesis_value.block_id,
                height: 1,
            },
        )
        .unwrap();
    let first_id = Authentication::block_id(&first).unwrap();
    let child = net
        .auth
        .sign_block(
            &net.keys[1],
            NodeId(2),
            2,
            first_id,
            BlockValue {
                block_id: BlockId([72; 32]),
                parent_block_id: first.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let child_id = Authentication::block_id(&child).unwrap();
    let p = net
        .auth
        .sign_proposal(&net.keys[1], child, vec![Piece::Block(first)])
        .unwrap();
    let replica = &mut net.replicas[0];
    let receive = |payload| Event::Receive {
        payload,
        arrival_ms: 1400,
    };
    replica.apply(1400, receive(Payload::Propose(p))).unwrap();
    replica
        .apply(
            1400,
            Event::Validated {
                block: first_id,
                valid: true,
            },
        )
        .unwrap();
    let vote = net
        .auth
        .sign_vote(&net.keys[2], NodeId(3), 2, first_id)
        .unwrap();
    replica.apply(1400, receive(Payload::Vote(vote))).unwrap();
    replica
        .apply(
            1400,
            Event::Validated {
                block: child_id,
                valid: false,
            },
        )
        .unwrap();
    replica
        .apply(
            1600,
            Event::Phase {
                slot: 2,
                phase: Phase::FastConfirm,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert_eq!(replica.ghost(2), net.genesis);
    assert_eq!(replica.support(net.genesis, 2), 0);
}

#[test]
fn conflicting_fast_confirmation_rejects_the_handler_and_keeps_confirmed_heads() {
    let mut net = Network::new(4, 1, 64);
    net.round(2);
    let finalized = net.replicas[0].finalized_head();
    let sibling = net.replicas[0]
        .blocks()
        .keys()
        .copied()
        .find(|id| *id != finalized)
        .unwrap();
    net.now = net.params.boundary(3).unwrap();
    // Deliberately violate the honest-majority assumption to exercise ADVANCE.
    for member in 1..=4 {
        let vote = net
            .auth
            .sign_vote(
                &net.keys[member - 1],
                NodeId(u32::try_from(member).unwrap()),
                3,
                sibling,
            )
            .unwrap();
        net.receive(0, Payload::Vote(vote));
    }
    let result = net.replicas[0].apply(
        net.params.phase_time(3, 2).unwrap(),
        Event::Phase {
            slot: 3,
            phase: Phase::FastConfirm,
            ingress_complete: true,
        },
    );
    assert!(
        result
            .unwrap()
            .iter()
            .all(|effect| !matches!(effect, Effect::Finalize { .. }))
    );
    assert_eq!(net.replicas[0].fast_head(), finalized);
    assert_eq!(net.replicas[0].finalized_head(), finalized);
    let effects = net.replicas[0]
        .apply(
            net.params.phase_time(3, 3).unwrap(),
            Event::Phase {
                slot: 3,
                phase: Phase::Confirm,
                ingress_complete: true,
            },
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::Finalize { .. }))
    );
    assert_eq!(net.replicas[0].finalized_head(), finalized);
}
