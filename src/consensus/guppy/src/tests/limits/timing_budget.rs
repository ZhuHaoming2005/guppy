use super::proposal_parts::{frames, proposal_ready, validate};
use super::*;

#[test]
fn declared_message_budget_reserves_dispatch_clock_and_guard_allowances() {
    let (context, _) = fixture();
    let mut params: Params = context.manifest.protocol_config.decode_params().unwrap();
    for delta in 0..45 {
        params.delta_ms = delta;
        assert!(params.validate_for(4, 1, 1).is_err());
        assert!(
            crate::params::derive_absolute_scheduler_contract(
                &ProtocolConfig::from_params(&params).unwrap()
            )
            .is_err()
        );
    }
    for delta in [45, 46, 99, 100, 101, 500] {
        params.delta_ms = delta;
        params.validate_for(4, 1, 1).unwrap();
        let contract = crate::params::derive_absolute_scheduler_contract(
            &ProtocolConfig::from_params(&params).unwrap(),
        )
        .unwrap();
        assert_eq!(contract.max_clock_error_ms, 5);
        assert_eq!(contract.clock_guard_ms, 5);
        let clock_allowance = 2 * contract.max_clock_error_ms + contract.clock_guard_ms;
        let publication_delay = params.proposal_send_at(1).unwrap() - params.boundary(1).unwrap();
        assert_eq!(publication_delay, clock_allowance);
        assert_eq!(
            contract.max_network_delay_ms
                + contract.max_local_path_delay_ms
                + clock_allowance
                + publication_delay.max(crate::params::CLOSED_MILLISECOND_MS),
            delta
        );
        // Local work may be entirely before publication, entirely at the
        // receiver, or split between them. The hold must fit all three cases.
        for sender_work in [
            0,
            contract.max_local_path_delay_ms / 2,
            contract.max_local_path_delay_ms,
        ] {
            let latest_ready = publication_delay
                .max(crate::params::CLOSED_MILLISECOND_MS + sender_work)
                + contract.max_network_delay_ms
                + contract.max_local_path_delay_ms
                - sender_work
                + clock_allowance;
            assert!(latest_ready <= delta);
        }
    }
}

fn receiver(
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
) -> Box<dyn ConsensusEngine> {
    let mut factory = Factory::new(NodeId(2), bundle.genesis_context().clone()).unwrap();
    factory.bind_threshold_share(keys[1].clone()).unwrap();
    factory.create(runtime(), bootstrap(bundle)).unwrap()
}

fn cancel_build(engine: &mut dyn ConsensusEngine, now: u64) {
    apply(
        engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        now,
    );
}

fn proposals(transition: &EngineTransition) -> Vec<WirePayload> {
    frames(transition)
        .into_iter()
        .filter(|p| matches!(p, WirePayload::Propose(_) | WirePayload::ProposalPart(_)))
        .collect()
}

#[test]
fn expired_timer_does_not_replay_old_slots_and_rejected_admission_preserves_schedule() {
    for observed in [1400, 1801] {
        let (mut engine, bundle, _) = setup(1 << 20);
        wake(&mut *engine);
        tick(&mut *engine, 1000);
        cancel_build(&mut *engine, 1001);
        tick(&mut *engine, 1101);
        tick(&mut *engine, 1201);
        apply(
            &mut *engine,
            proposal_ready(BlockValue {
                block_id: BlockId([71; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            }),
            1201,
        );
        tick(&mut *engine, 1203);
        let timer = event(EngineEventBody::TimerFired {
            timer_token: types::TimerToken([9; 32]),
            source_action_id: ActionId([9; 32]),
            timer_kind: 1,
            timer_scope_borsh: borsh::to_vec(&(2_u64, true, false)).unwrap(),
        });
        let status = engine.status();
        assert!(
            engine
                .on_event_with_timing(timer.clone(), timing(observed), &mut |_, _| false)
                .unwrap()
                .is_none()
        );
        assert_eq!(engine.status(), status);
        let turn = engine
            .on_event_with_timing(timer, timing(observed), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(
            sent(&turn).is_empty(),
            "expired timers cannot emit a stale VOTE or READY"
        );
        assert!(!engine.status().recovery_complete);
        let wake_at = if observed == 1400 { 1800 } else { 2200 };
        tick(&mut *engine, wake_at);
        assert!(engine.status().recovery_complete);
    }
}

#[test]
fn publication_guard_covers_wake_continuing_slots_and_parts_under_clock_skew() {
    for (slot, maximum) in [(1, 1 << 20), (2, 1 << 20), (4, 589)] {
        for clock_difference in [10, 15] {
            let (mut source, bundle, keys) = setup(maximum);
            let mut dest = receiver(&bundle, &keys);
            let mut scheduled = Vec::new();
            for engine in [&mut *source, &mut *dest] {
                wake(engine);
            }
            for previous in 1..slot {
                let entry =
                    bundle.codec.params.boundary(previous).unwrap() + u64::from(previous != 1);
                for (engine, is_source) in [(&mut *source, true), (&mut *dest, false)] {
                    let entered = tick(engine, entry);
                    if is_source {
                        scheduled.extend(entered.action_intents);
                    }
                    cancel_build(engine, entry);
                    let deadline =
                        tick(engine, bundle.codec.params.deadline(previous).unwrap() + 1);
                    if is_source {
                        scheduled.extend(deadline.action_intents);
                    }
                }
                if previous == 2 {
                    for member in 2..=4 {
                        let received = apply(
                            &mut *source,
                            peer_vote(
                                &bundle,
                                &keys,
                                member,
                                2,
                                Hash32(bundle.codec.genesis_block.0),
                            ),
                            1301,
                        );
                        scheduled.extend(received.action_intents);
                    }
                }
            }
            let boundary = bundle.codec.params.boundary(slot).unwrap();
            let entry = boundary + u64::from(slot != 1);
            scheduled.extend(tick(&mut *source, entry).action_intents);
            let value = BlockValue {
                block_id: BlockId([51; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            };
            let built = apply(&mut *source, proposal_ready(value.clone()), entry);
            assert!(
                proposals(&built).is_empty(),
                "no proposal may escape at slot entry"
            );
            let release_at = boundary + 15;
            // No continuation callback has fired; an earlier owned timer also wakes publication.
            assert!(scheduled.iter().chain(&built.action_intents).any(|i| matches!(i,
                EngineActionIntent::Direct { body: CanonicalActionBody::Timer {
                    timer: types::TimerOperation::Schedule {timer_kind: 2, deadline_kind: types::DeadlineKind::Absolute, deadline_value_ms, ..}
                }, ..} if *deadline_value_ms <= release_at
            )));
            assert_eq!(
                proposals(&tick(&mut *source, release_at - 1)),
                [] as [wire_payload::WirePayload; 0]
            );
            let release = event(EngineEventBody::TransactionAvailable {
                tx_id: TxId([1; 32]),
            });
            assert!(
                source
                    .on_event_with_timing(release.clone(), timing(release_at), &mut |_, _| false)
                    .unwrap()
                    .is_none()
            );
            let released = source
                .on_event_with_timing(release, timing(release_at), &mut |_, _| true)
                .unwrap()
                .unwrap();
            let published = proposals(&released);
            assert_eq!(published.len(), if slot == 4 { 3 } else { 1 });
            // Fast sender +5 ms, slow receiver -5 ms; also exercise the
            // additional 5 ms guard. Zero propagation is the earliest arrival.
            let arrival = release_at - clock_difference;
            assert!(arrival >= boundary);
            let mut target = None;
            for (index, frame) in published.into_iter().enumerate() {
                let block = match &frame {
                    WirePayload::Propose(p) => &p.block,
                    WirePayload::ProposalPart(p) => &p.block,
                    _ => unreachable!(),
                };
                target = Some(Authentication::block_id(block).unwrap());
                let turn = apply(&mut *dest, peer_payload(&bundle, frame, 1), arrival);
                if index == 0 {
                    validate(&mut *dest, &turn, &value, arrival);
                }
            }
            if slot.is_multiple_of(2) {
                tick(&mut *dest, arrival + 1);
                let voted = tick(&mut *dest, bundle.codec.params.deadline(slot).unwrap() + 1);
                assert!(
                    sent(&voted).iter().any(|p| matches!(p,
                        Payload::Vote(v) if v.target == target.unwrap() && v.slot == slot
                    )),
                    "clock skew must not prevent voting for a complete honest proposal"
                );
            }
        }
    }
}

#[test]
fn full_declared_delay_proposal_remains_eligible_at_the_deadline() {
    let (mut source, bundle, keys) = setup(1 << 20);
    let mut receiver = receiver(&bundle, &keys);
    for engine in [&mut *source, &mut *receiver] {
        wake(engine);
        tick(engine, 1000);
        apply(
            engine,
            EngineEventBody::ProposalUnavailable {
                work_request_id: WorkRequestId([1; 32]),
                source_action_id: ActionId([1; 32]),
            },
            1001,
        );
        tick(engine, 1101);
        tick(engine, 1200);
        tick(engine, 1201);
    }
    let contract = crate::params::derive_absolute_scheduler_contract(
        &bundle.genesis_context().manifest.protocol_config,
    )
    .unwrap();
    assert_eq!(
        (
            contract.max_network_delay_ms,
            contract.max_local_path_delay_ms
        ),
        (35, 35)
    );
    let value = BlockValue {
        block_id: BlockId([51; 32]),
        parent_block_id: bundle.codec.genesis_block,
        height: 1,
    };
    let built = apply(&mut *source, proposal_ready(value.clone()), 1201);
    assert_eq!(proposals(&built), [] as [wire_payload::WirePayload; 0]);
    let publication = 1215;
    let proposal = proposals(&tick(&mut *source, publication)).pop().unwrap();
    let WirePayload::Propose(p) = &proposal else {
        panic!("complete proposal expected")
    };
    let target = Authentication::block_id(&p.block).unwrap();
    // The full local-path budget belongs to the receiver in this worst case:
    // none of it can overlap the sender's publication wait.
    let arrival = publication
        + contract.max_network_delay_ms
        + 2 * contract.max_clock_error_ms
        + contract.clock_guard_ms;
    let ready = arrival + contract.max_local_path_delay_ms;
    assert_eq!(ready, bundle.codec.params.deadline(2).unwrap());
    let transition = apply(&mut *receiver, peer_payload(&bundle, proposal, 1), arrival);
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
                                ..
                            },
                    },
                ..
            } => Some((*class, subject.clone(), *authorization_digest)),
            _ => None,
        })
        .unwrap();
    apply(
        &mut *receiver,
        EngineEventBody::ValidationCompleted {
            work_request_id: WorkRequestId([2; 32]),
            source_action_id: ActionId([2; 32]),
            class,
            subject,
            authorization_digest,
            outcome: 1,
            block_value: Some(value),
        },
        ready,
    );
    assert!(sent(&tick(&mut *receiver, ready + 1)).iter().any(
        |p| matches!(p, Payload::Vote(v) if v.sender==NodeId(2) && v.target==target && v.slot==2)
    ));
}
