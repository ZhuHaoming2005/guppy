use super::*;
use consensus_api::{
    AbsoluteScheduleObservation, EngineBootstrap, EngineEvent, EngineEventBody, EngineEventTiming,
    EngineRuntimeContext, ProtocolCodec, ProtocolFactory, ProtocolVerifierBundle,
};
use types::{
    BlockValue, BootId, ChainId, Committee, ConsensusCriticalLimits, ConsensusManifest, Epoch,
    FinalizedExecutionAnchor, GenesisContext, GenesisCore, Hash32, Member, NodeId, ProtocolConfig,
    X25519PublicKey,
};

mod limits;
use limits::peer_payload;

#[test]
fn forwarded_payloads_share_validation_without_reusing_envelope_authority() {
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context).unwrap();
    let codec = &bundle.codec;
    let root = codec.genesis_block;
    let block = codec
        .authentication
        .sign_block(
            &keys[0],
            NodeId(1),
            2,
            Hash32(root.0),
            BlockValue {
                block_id: types::BlockId([88; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let vote = codec
        .authentication
        .sign_vote(&keys[0], NodeId(1), 1, Hash32(root.0))
        .unwrap();
    let message = |payload: WirePayload, forwarder: u8| {
        let bytes = borsh::to_vec(&payload).unwrap();
        let core = types::ProtocolMessageCore {
            chain_id: codec.domain().chain_id,
            genesis_hash: codec.domain().genesis_hash,
            protocol_id: PROTOCOL_ID,
            epoch: codec.domain().epoch,
            membership_hash: codec.domain().membership_hash,
            consensus_position: types::ConsensusPosition {
                position_kind: types::ConsensusPositionKind::Slot,
                instance: 0,
                index: payload.slot(),
            },
            sender: NodeId(u32::from(forwarder)),
            recipient: None,
            payload_kind: payload.kind(),
            auth_kind: types::AuthKind::Ed25519,
            payload_hash: crypto::payload_hash(&bytes).unwrap(),
        };
        let id = crypto::message_id(&core).unwrap();
        types::ProtocolMessage {
            message_id: id,
            core,
            payload_borsh: bytes.into(),
            auth_tag: crypto::Ed25519KeyPair::from_seed([forwarder; 32])
                .unwrap()
                .sign(id.as_bytes())
                .0
                .to_vec(),
        }
    };
    for payload in [WirePayload::Block(block.clone()), WirePayload::Vote(vote)] {
        assert!(codec.is_relay_payload(payload.kind()));
        let first = codec
            .authenticate_message(&message(payload.clone(), 2), None)
            .unwrap();
        let mut forwarded = message(payload, 3);
        let second = codec.authenticate_message(&forwarded, None).unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let mut received = Vec::new();
        for forwarder in [2, 3] {
            let original = message(second.as_ref().clone(), forwarder);
            let hash = crypto::HashedProtocolPayload::new(&original.payload_borsh).unwrap();
            let (canonical, _) = codec
                .validate_received_message(original.core, &hash, original.auth_tag, None, false)
                .unwrap();
            received.push(canonical);
        }
        assert!(std::sync::Arc::ptr_eq(
            &received[0].payload_borsh,
            &received[1].payload_borsh
        ));
        forwarded.auth_tag[0] ^= 1;
        assert!(codec.authenticate_message(&forwarded, None).is_err());
    }
    let proposal = codec
        .authentication
        .sign_proposal(&keys[0], block, Vec::new())
        .unwrap();
    assert!(!codec.is_relay_payload(PROPOSE));
    assert!(!codec.is_relay_payload(READY));
    assert!(!codec.is_relay_payload(PROPOSAL_PART));
    codec
        .authenticate_message(&message(WirePayload::Propose(proposal.clone()), 1), None)
        .unwrap();
    assert!(
        codec
            .authenticate_message(&message(WirePayload::Propose(proposal), 2), None)
            .is_err()
    );
}

pub(super) fn fixture() -> (GenesisContext, Vec<crypto::ThresholdSecretShare>) {
    let (public, keys) = crypto::generate_threshold_keys(4, 3).unwrap();
    let committee = Committee {
        chain_id: ChainId([21; 32]),
        epoch: Epoch(1),
        members: (1..=4)
            .map(|i| Member {
                node_id: NodeId(u32::from(i)),
                ed25519_public_key: crypto::Ed25519KeyPair::from_seed([i; 32])
                    .unwrap()
                    .public_key(),
                x25519_public_key: X25519PublicKey([i + 41; 32]),
            })
            .collect(),
    };
    let mut context = GenesisContext {
        genesis: GenesisCore {
            chain_id: committee.chain_id,
            membership_hash: crypto::membership_hash(&committee).unwrap(),
            protocol_manifest_hash: Hash32::ZERO,
            initial_accounts: Vec::new(),
            initial_state_root: crypto::state_root::<types::InitialAccount>(&[]).unwrap(),
            consensus_critical_limits: ConsensusCriticalLimits {
                max_tx_bytes: 4096,
                max_memo_bytes: 256,
                max_transactions_per_block: 100,
                max_block_bytes: 1 << 20,
                max_tx_lifetime_blocks: 1000,
                max_certificate_signers: 4,
                max_protocol_payload_bytes: 1 << 20,
                max_sync_object_bytes: 1 << 22,
                max_sync_session_bytes: 1 << 23,
                max_sync_chunk_bytes: 65536,
                max_recovery_manifest_entries: 4,
            },
        },
        committee,
        manifest: ConsensusManifest {
            protocol_id: PROTOCOL_ID,
            epoch: Epoch(1),
            expected_n: 4,
            fault_bound_f: 1,
            sleep_bound_s: 1,
            payload_catalog_hash: Hash32::ZERO,
            native_proof_catalog_hash: Hash32::ZERO,
            protocol_config: ProtocolConfig::from_params(&Params {
                delta_ms: 100,
                confirmation_depth: 16,
                schedule_origin_unix_ms: 1000,
                threshold_public_keys: public,
            })
            .unwrap(),
        },
    };
    let (payload, proof) = VerifierBundle::derive_manifest_catalog_hashes(&context).unwrap();
    context.manifest.payload_catalog_hash = payload;
    context.manifest.native_proof_catalog_hash = proof;
    context.genesis.protocol_manifest_hash =
        crypto::protocol_manifest_hash(&context.manifest).unwrap();
    (context, keys)
}
pub(super) fn runtime() -> EngineRuntimeContext {
    EngineRuntimeContext::new(
        BootId([77; 32]),
        Some(AbsoluteScheduleObservation {
            schedule_origin_unix_ms: 1000,
            view_period_ms: 200,
            observed_unix_ms: 800,
            readiness_margin_ms: 10,
            first_eligible_view: 1,
            first_eligible_boundary_unix_ms: 1000,
        }),
    )
}
pub(super) fn bootstrap(bundle: &VerifierBundle) -> EngineBootstrap {
    EngineBootstrap {
        lifecycle_generation: 1,
        genesis_context: Some(bundle.genesis_context().clone()),
        finalized_execution_anchor: Some(FinalizedExecutionAnchor {
            genesis_hash: bundle.codec.genesis_hash,
            block_id: bundle.codec.genesis_block,
            height: 0,
            state_root: bundle.codec.context.genesis.initial_state_root,
        }),
        finalized_delivery_cursor: None,
        protocol_state_entries: Vec::new(),
    }
}
fn event(body: EngineEventBody) -> EngineEvent {
    EngineEvent {
        lifecycle_generation: 1,
        body,
    }
}
fn timing(now: u64) -> EngineEventTiming {
    EngineEventTiming {
        received_unix_ms: now,
        observed_unix_ms: now,
        ingress_closed_through_unix_ms: Some(now),
    }
}

fn continuations(transition: &consensus_api::EngineTransition) -> Vec<EngineEventBody> {
    transition
        .action_intents
        .iter()
        .filter_map(|intent| match intent {
            consensus_api::EngineActionIntent::Direct {
                body:
                    types::CanonicalActionBody::Timer {
                        timer:
                            types::TimerOperation::Schedule {
                                timer_kind: 2,
                                timer_scope_borsh,
                                ..
                            },
                    },
                ..
            } => Some(EngineEventBody::TimerFired {
                timer_token: types::TimerToken([3; 32]),
                source_action_id: types::ActionId([3; 32]),
                timer_kind: 2,
                timer_scope_borsh: timer_scope_borsh.clone(),
            }),
            _ => None,
        })
        .collect()
}

#[test]
fn ingress_commits_without_send_capacity_and_coalesces_publication() {
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context).unwrap();
    let votes = (1..=16)
        .map(|slot| {
            bundle
                .codec
                .authentication
                .sign_vote(
                    &keys[2],
                    NodeId(3),
                    slot,
                    Hash32(bundle.codec.genesis_block.0),
                )
                .unwrap()
        })
        .collect::<Vec<_>>();
    let sends = |transition: &consensus_api::EngineTransition| {
        transition
            .action_intents
            .iter()
            .filter_map(|intent| match intent {
                consensus_api::EngineActionIntent::Direct {
                    body:
                        types::CanonicalActionBody::SendPeer {
                            recipient,
                            message_id,
                            ..
                        },
                    ..
                } => Some((*recipient, *message_id)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    for local in [1_u8, 2] {
        let mut factory =
            Factory::new(NodeId(u32::from(local)), bundle.genesis_context().clone()).unwrap();
        factory
            .bind_threshold_share(keys[usize::from(local - 1)].clone())
            .unwrap();
        let mut engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
        for (body, now) in [
            (
                EngineEventBody::Lifecycle {
                    lifecycle_kind: 2,
                    recovery_session_id: None,
                },
                800,
            ),
            (
                EngineEventBody::TransactionAvailable {
                    tx_id: types::TxId([1; 32]),
                },
                1000,
            ),
        ] {
            engine
                .on_event_with_timing(event(body), timing(now), &mut |_, _| true)
                .unwrap()
                .unwrap();
        }
        let first = event(peer_payload(
            &bundle,
            WirePayload::Vote(votes[0].clone()),
            3,
        ));
        let mut rejected = Vec::new();
        assert!(
            engine
                .on_event_with_timing(first.clone(), timing(1001), &mut |transition, _| {
                    assert_eq!(sends(transition), [] as [(NodeId, Hash32); 0]);
                    rejected = continuations(transition);
                    false
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(rejected.len(), 1);
        let mut timers = Vec::new();
        for vote in &votes {
            for member in [3, 4] {
                let transition = engine
                    .on_event_with_timing(
                        event(peer_payload(
                            &bundle,
                            WirePayload::Vote(vote.clone()),
                            member,
                        )),
                        timing(1001),
                        &mut |transition, _| sends(transition).is_empty(),
                    )
                    .unwrap()
                    .unwrap();
                timers.extend(continuations(&transition));
                assert_eq!(sends(&transition), [] as [(NodeId, Hash32); 0]);
            }
        }
        assert_eq!(
            timers, rejected,
            "one admitted timer, including rollback and forwarded copies"
        );
        let timer = timers.remove(0);
        for _ in 0..3 {
            assert!(
                engine
                    .on_event_with_timing(
                        event(timer.clone()),
                        timing(1002),
                        &mut |transition, _| sends(transition).is_empty(),
                    )
                    .unwrap()
                    .is_none()
            );
        }
        let mut output = engine
            .on_event_with_timing(event(timer.clone()), timing(1002), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert_eq!(sends(&output).len(), 24);
        let mut published = sends(&output);
        let stale = engine
            .on_event_with_timing(event(timer), timing(1002), &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(
            stale.action_intents.is_empty(),
            "stale timer cannot release current ownership"
        );
        let mut now = 1002;
        loop {
            let next = continuations(&output);
            if next.is_empty() {
                break;
            }
            assert_eq!(next.len(), 1);
            now += 1;
            output = engine
                .on_event_with_timing(event(next[0].clone()), timing(now), &mut |_, _| true)
                .unwrap()
                .unwrap();
            published.extend(sends(&output));
        }
        assert_eq!(published.len(), 16 * 3);
        assert_eq!(
            published
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            published.len()
        );
        let block = bundle
            .codec
            .authentication
            .sign_block(
                &keys[2],
                NodeId(3),
                1,
                Hash32(bundle.codec.genesis_block.0),
                BlockValue {
                    block_id: types::BlockId([65; 32]),
                    parent_block_id: bundle.codec.genesis_block,
                    height: 1,
                },
            )
            .unwrap();
        let validation = engine
            .on_event_with_timing(
                event(peer_payload(&bundle, WirePayload::Block(block), 3)),
                timing(now),
                &mut |transition, _| sends(transition).is_empty(),
            )
            .unwrap()
            .unwrap();
        assert!(
            validation.action_intents.iter().any(|intent| matches!(
                intent,
                consensus_api::EngineActionIntent::Direct {
                    body: types::CanonicalActionBody::LocalWork {
                        work: types::LocalWorkBody::ValidateBlock { .. }
                    },
                    ..
                }
            )),
            "block validation must not wait behind deferred SEND"
        );
    }
}

#[test]
fn canonical_codec_binds_nested_signatures_and_rejects_foreign_proofs() {
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context).unwrap();
    let codec = bundle.codec();
    let block = codec
        .authentication
        .sign_block(
            &keys[0],
            NodeId(1),
            2,
            Hash32(codec.genesis_block.0),
            BlockValue {
                block_id: types::BlockId([8; 32]),
                parent_block_id: codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let proposal = codec
        .authentication
        .sign_proposal(&keys[0], block, Vec::new())
        .unwrap();
    let payload = Payload::Propose(proposal.clone());
    let bytes = borsh::to_vec(&payload).unwrap();
    assert_eq!(
        codec
            .strict_decode_and_reencode_payload(PROPOSE, &bytes)
            .unwrap(),
        bytes
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(
        codec
            .strict_decode_and_reencode_payload(PROPOSE, &trailing)
            .is_err()
    );
    assert!(
        codec
            .strict_decode_and_reencode_payload(VOTE, &bytes)
            .is_err()
    );
    let mut forged = proposal;
    forged.block.pi[0] ^= 1;
    assert!(
        codec
            .decode_payload(PROPOSE, &borsh::to_vec(&Payload::Propose(forged)).unwrap())
            .is_err()
    );
    assert!(codec.strict_decode_and_reencode_proof(1, &[]).is_err());
    assert_eq!(codec.extract_object_refs(PROPOSE, &bytes).unwrap().len(), 1);
}

#[test]
fn host_factory_requires_identity_timing_and_genesis_only_process_start() {
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context.clone()).unwrap();
    let boot = bootstrap(&bundle);
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    assert!(factory.create(runtime(), boot.clone()).is_err());
    assert!(factory.bind_threshold_share(keys[1].clone()).is_err());
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    assert!(factory.preserves_engine_on_sleep());
    let mut no_clock = runtime();
    no_clock.absolute_schedule = None;
    assert!(factory.create(no_clock, boot.clone()).is_err());
    let mut non_genesis = boot.clone();
    non_genesis
        .finalized_execution_anchor
        .as_mut()
        .unwrap()
        .height = 1;
    assert!(factory.create(runtime(), non_genesis).is_err());
    let mut engine = factory.create(runtime(), boot).unwrap();
    engine
        .on_event_with_timing(
            event(EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            }),
            timing(800),
            &mut |_, _| true,
        )
        .unwrap();
    // A host status/transaction turn drives a due absolute boundary as well.
    let tick = event(EngineEventBody::TransactionAvailable {
        tx_id: types::TxId([1; 32]),
    });
    assert!(
        engine
            .on_event_with_timing(tick.clone(), timing(1000), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert_eq!(engine.status().current_view, Some(0));
    let entered = engine
        .on_event_with_timing(tick.clone(), timing(1000), &mut |_, _| true)
        .unwrap()
        .unwrap();
    assert!(entered.action_intents.iter().any(|i| matches!(
        i,
        consensus_api::EngineActionIntent::Direct {
            body: types::CanonicalActionBody::LocalWork {
                work: types::LocalWorkBody::BuildProposal { .. }
            },
            ..
        }
    )));
    engine
        .on_event_with_timing(
            event(EngineEventBody::Lifecycle {
                lifecycle_kind: 1,
                recovery_session_id: None,
            }),
            timing(1050),
            &mut |_, _| true,
        )
        .unwrap();
    assert_eq!(
        engine
            .on_event_with_timing(tick, timing(1300), &mut |_, _| true)
            .unwrap()
            .unwrap()
            .action_intents,
        [] as [consensus_api::EngineActionIntent; 0]
    );
    assert_eq!(engine.status().current_view, Some(1));
}

#[test]
fn bounded_arbitrary_payload_bytes_never_panic() {
    use proptest::prelude::*;
    let (context, _) = fixture();
    let bundle = VerifierBundle::new(context).unwrap();
    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 64,
        ..Default::default()
    });
    runner
        .run(
            &(1_u16..=5, proptest::collection::vec(any::<u8>(), 0..2048)),
            |(kind, bytes)| {
                if let Ok(canonical) = bundle
                    .codec()
                    .strict_decode_and_reencode_payload(kind, &bytes)
                {
                    prop_assert_eq!(canonical, bytes);
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn host_adapter_closes_deadline_millisecond_before_voting() {
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context.clone()).unwrap();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let mut engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
    let tick = || {
        event(EngineEventBody::TransactionAvailable {
            tx_id: types::TxId([1; 32]),
        })
    };
    let mut turn = |body, now| {
        engine
            .on_event_with_timing(body, timing(now), &mut |_, _| true)
            .unwrap()
            .unwrap()
    };
    turn(
        event(EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        }),
        800,
    );
    turn(tick(), 1000);
    // Retire slot 1's build, so slot 2 can request its own value.
    turn(
        event(EngineEventBody::ProposalUnavailable {
            work_request_id: types::WorkRequestId([1; 32]),
            source_action_id: types::ActionId([1; 32]),
        }),
        1001,
    );
    turn(tick(), 1101);
    turn(tick(), 1200);
    let entered = turn(tick(), 1201);
    assert!(entered.action_intents.iter().any(|i| matches!(
        i,
        consensus_api::EngineActionIntent::Direct {
            body: types::CanonicalActionBody::LocalWork {
                work: types::LocalWorkBody::BuildProposal { .. }
            },
            ..
        }
    )));
    // The first deadline callback cannot vote before the second callback's
    // proposal completion, which is also observed at exactly the deadline.
    let first = turn(tick(), 1300);
    let block_id = types::BlockId([12; 32]);
    let completed = turn(
        event(EngineEventBody::ProposalReady {
            work_request_id: types::WorkRequestId([2; 32]),
            source_action_id: types::ActionId([2; 32]),
            block_value: BlockValue {
                block_id,
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
            block_ref: types::ActionObjectRef {
                object_kind: types::ActionObjectKind::RegularBlock,
                object_id: Hash32(block_id.0),
            },
        }),
        1300,
    );
    let votes = |transition: &consensus_api::EngineTransition| {
        transition
            .action_intents
            .iter()
            .filter(|i| match i {
                consensus_api::EngineActionIntent::Direct {
                    body: types::CanonicalActionBody::SendPeer { payload_borsh, .. },
                    ..
                } => {
                    matches!(
                        borsh::from_slice::<Payload>(payload_borsh),
                        Ok(Payload::Vote(_))
                    )
                }
                _ => false,
            })
            .count()
    };
    assert_eq!(votes(&first), 0);
    assert_eq!(votes(&completed), 0);
    assert_eq!(votes(&turn(tick(), 1301)), 3);
}

#[test]
fn wake_dependency_backlog_and_retries_are_bounded_without_losing_targets() {
    use std::collections::BTreeSet;
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context.clone()).unwrap();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let mut engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
    let sender_key = crypto::Ed25519KeyPair::from_seed([2; 32]).unwrap();
    let targets = (1_u8..=10)
        .map(|i| Hash32([i; 32]))
        .collect::<BTreeSet<_>>();
    for target in &targets {
        let payload = Payload::Vote(
            bundle
                .codec
                .authentication
                .sign_vote(&keys[1], NodeId(2), 1, *target)
                .unwrap(),
        );
        let bytes = borsh::to_vec(&payload).unwrap();
        let domain = bundle.codec.domain();
        let core = types::ProtocolMessageCore {
            chain_id: domain.chain_id,
            genesis_hash: domain.genesis_hash,
            protocol_id: PROTOCOL_ID,
            epoch: domain.epoch,
            membership_hash: domain.membership_hash,
            consensus_position: types::ConsensusPosition {
                position_kind: types::ConsensusPositionKind::Slot,
                instance: 0,
                index: 1,
            },
            sender: NodeId(2),
            recipient: None,
            payload_kind: VOTE,
            auth_kind: types::AuthKind::Ed25519,
            payload_hash: crypto::payload_hash(&bytes).unwrap(),
        };
        let message_id = crypto::message_id(&core).unwrap();
        let transition = engine
            .on_event_with_timing(
                event(EngineEventBody::PeerMessage {
                    sender: NodeId(2),
                    message_id,
                    core,
                    payload_borsh: bytes.into(),
                    verified_auth_tag: sender_key.sign(message_id.as_bytes()).0.to_vec(),
                }),
                timing(800),
                &mut |_, _| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            transition.action_intents,
            [] as [consensus_api::EngineActionIntent; 0]
        );
    }
    engine
        .on_event_with_timing(
            event(EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            }),
            timing(800),
            &mut |_, _| true,
        )
        .unwrap();
    for now in [1000, 1216] {
        if now == 1216 {
            for at in [1101, 1201] {
                engine
                    .on_event_with_timing(
                        event(EngineEventBody::TransactionAvailable {
                            tx_id: types::TxId([1; 32]),
                        }),
                        timing(at),
                        &mut |_, _| true,
                    )
                    .unwrap();
            }
        }
        let rejected = if now == 1216 {
            let mut rejected = None;
            let result = engine
                .on_event_with_timing(
                    event(EngineEventBody::TransactionAvailable {
                        tx_id: types::TxId([1; 32]),
                    }),
                    timing(now),
                    &mut |transition, _| {
                        rejected = Some(transition.clone());
                        false
                    },
                )
                .unwrap();
            assert!(result.is_none());
            rejected
        } else {
            None
        };
        let mut requested = BTreeSet::new();
        for batch_index in 0..3 {
            let transition = engine
                .on_event_with_timing(
                    event(EngineEventBody::TransactionAvailable {
                        tx_id: types::TxId([1; 32]),
                    }),
                    timing(now),
                    &mut |_, _| true,
                )
                .unwrap()
                .unwrap();
            let batch = transition
                .action_intents
                .iter()
                .filter_map(|intent| match intent {
                    consensus_api::EngineActionIntent::Direct {
                        body:
                            types::CanonicalActionBody::Sync {
                                selector:
                                    types::SyncObjectSelector::ProtocolObject { object_id, .. },
                                ..
                            },
                        ..
                    } => Some(*object_id),
                    _ => None,
                })
                .collect::<Vec<_>>();
            if batch_index == 0
                && let Some(rejected) = &rejected
            {
                assert_eq!(
                    &transition, rejected,
                    "rejected retries leave no partial turn"
                );
            }
            let expected = targets
                .iter()
                .filter(|id| !requested.contains(*id))
                .take(4)
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(batch, expected, "oldest due ties keep their ID order");
            for id in batch {
                assert!(requested.insert(id), "retry batches must rotate fairly");
            }
        }
        assert_eq!(requested, targets);
    }
}

#[test]
fn simulator_drives_real_engine_at_absolute_slot_boundary() {
    struct Ports(Vec<consensus_api::EngineActionIntent>);
    impl simulator::SimulationPorts for Ports {
        fn persist(
            &mut self,
            _: u64,
            delta: &consensus_api::StableDelta,
        ) -> Result<(), consensus_api::EngineError> {
            assert_eq!(delta.operations, [] as [consensus_api::StableKvOp; 0]);
            Ok(())
        }
        fn publish_content(
            &mut self,
            _: u64,
            _: Vec<consensus_api::ContentAttachment>,
        ) -> Result<(), consensus_api::EngineError> {
            Ok(())
        }
        fn dispatch(
            &mut self,
            _: u64,
            action: consensus_api::EngineActionIntent,
        ) -> Result<Vec<(EngineEvent, EngineEventTiming)>, consensus_api::EngineError> {
            self.0.push(action);
            Ok(vec![])
        }
    }
    let (context, keys) = fixture();
    let bundle = VerifierBundle::new(context.clone()).unwrap();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
    let mut host = simulator::SimulationHost::new(engine, 1, 4, 16).unwrap();
    let mut ports = Ports(vec![]);
    host.enqueue(
        event(EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        }),
        timing(800),
    )
    .unwrap();
    assert_eq!(host.drive(&mut ports, 1).unwrap(), 1);
    assert_eq!(host.engine().status().current_view, Some(0));
    host.enqueue(
        event(EngineEventBody::TransactionAvailable {
            tx_id: types::TxId([1; 32]),
        }),
        timing(1000),
    )
    .unwrap();
    assert_eq!(host.drive(&mut ports, 1).unwrap(), 1);
    assert_eq!(host.engine().status().current_view, Some(1));
    assert!(ports.0.iter().any(|action| matches!(
        action,
        consensus_api::EngineActionIntent::Direct {
            body: types::CanonicalActionBody::LocalWork {
                work: types::LocalWorkBody::BuildProposal { .. }
            },
            ..
        }
    )));
}
