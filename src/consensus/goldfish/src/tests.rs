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

mod phase_timers;

#[test]
fn broadcast_reuses_core_and_payload_across_all_recipients() {
    let (mut engine, bundle, _) = setup(4096);
    wake(engine.as_mut());
    for now in [1001, 1101, 1201, 1301, 1401] {
        tick(engine.as_mut(), now);
    }
    let transition = apply(
        engine.as_mut(),
        proposal_ready(BlockValue {
            block_id: types::BlockId([9; 32]),
            parent_block_id: bundle.codec.genesis_block,
            height: 1,
        }),
        1415,
    );
    let sends = transition
        .action_intents
        .iter()
        .filter_map(|intent| match intent {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::SendPeer {
                        message_core_borsh,
                        payload_borsh,
                        ..
                    },
                ..
            } => Some((message_core_borsh, payload_borsh)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(sends.len(), 6); // Block announcement and proposal, each to three peers.
    for broadcast in sends.as_chunks::<3>().0 {
        assert!(
            broadcast.iter().all(
                |(core, payload)| std::sync::Arc::ptr_eq(core, broadcast[0].0)
                    && std::sync::Arc::ptr_eq(payload, broadcast[0].1)
            )
        );
    }
    assert!(bundle.codec.is_priority_payload(VOTE));
    assert!(!bundle.codec.is_priority_payload(PROPOSE));
}

#[test]
fn proposal_sidecar_selects_the_current_block_before_sorted_historical_refs() {
    let (_, bundle, keys) = setup(4096);
    let codec = bundle.codec();
    let historical = codec
        .authentication
        .sign_block(
            &keys[0],
            NodeId(1),
            1,
            Hash32(codec.genesis_block.0),
            BlockValue {
                block_id: types::BlockId([1; 32]),
                parent_block_id: codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let block = codec
        .authentication
        .sign_block(
            &keys[0],
            NodeId(1),
            2,
            Authentication::block_id(&historical).unwrap(),
            BlockValue {
                block_id: types::BlockId([9; 32]),
                parent_block_id: historical.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let proposal = codec
        .authentication
        .sign_proposal(&keys[0], block, vec![Piece::Block(historical)])
        .unwrap();
    let payload = WirePayload::Propose(proposal.into());
    let EngineEventBody::PeerMessage { mut core, .. } = peer_payload(&bundle, payload.clone(), 1)
    else {
        unreachable!()
    };
    let bytes = borsh::to_vec(&payload).unwrap();
    assert_eq!(
        codec.extract_object_refs(PROPOSE, &bytes).unwrap()[0].object_id,
        Hash32([1; 32])
    );
    assert_eq!(
        codec.sidecar_policy(&core, &bytes).unwrap(),
        consensus_api::SidecarPolicy::Omit
    );
    core.sender = NodeId(2);
    assert_eq!(
        codec.sidecar_policy(&core, &bytes).unwrap(),
        consensus_api::SidecarPolicy::Omit
    );
}

#[test]
fn proposal_latency_starts_at_the_four_delta_slot_boundary() {
    let (_, bundle, keys) = setup(1001);
    let vote = bundle
        .codec
        .authentication()
        .sign_vote(&keys[0], NodeId(1), 2, Hash32(bundle.codec.genesis_block.0))
        .unwrap();
    let EngineEventBody::PeerMessage { mut core, .. } =
        peer_payload(&bundle, WirePayload::Vote(vote), 1)
    else {
        unreachable!()
    };
    for kind in [PROPOSE, PROPOSAL_PART, BLOCK] {
        core.payload_kind = kind;
        assert_eq!(bundle.codec.proposal_start_unix_ms(&core), Some(1400));
    }
    core.payload_kind = VOTE;
    assert_eq!(bundle.codec.proposal_start_unix_ms(&core), None);
    core.payload_kind = PROPOSE;
    core.consensus_position.index = 0;
    assert_eq!(bundle.codec.proposal_start_unix_ms(&core), None);
}

pub(super) fn fixture() -> (GenesisContext, Vec<crypto::ThresholdSecretShare>) {
    let (public, keys) = crypto::generate_threshold_keys(4, 2).unwrap();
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
                epsilon_ppm: 100_000,
                proposal_probability_ppm: SCALE,
                vote_probability_ppm: SCALE,
                min_awake: 3,
                analysis_horizon_slots: 10000,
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
            view_period_ms: 400,
            observed_unix_ms: 800,
            readiness_margin_ms: 10,
            first_eligible_view: 1,
            first_eligible_boundary_unix_ms: 1000,
        }),
    )
}
fn bootstrap(bundle: &VerifierBundle) -> EngineBootstrap {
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
    let payload = WirePayload::Propose(proposal.clone().into());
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
            .decode_payload(
                PROPOSE,
                &borsh::to_vec(&WirePayload::from(Payload::Propose(forged))).unwrap()
            )
            .is_err()
    );
    assert!(codec.strict_decode_and_reencode_proof(1, &[]).is_err());
    assert_eq!(codec.extract_object_refs(PROPOSE, &bytes).unwrap().len(), 1);
}

use consensus_api::{ConsensusEngine, EngineActionIntent, EngineTransition};
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, AuthKind, BlockId, CanonicalActionBody,
    ConsensusPosition, ConsensusPositionKind, LocalWorkBody, ProtocolMessageCore, TxId,
    WorkRequestId,
};
pub(super) fn setup(
    maximum: u32,
) -> (
    Box<dyn ConsensusEngine>,
    VerifierBundle,
    Vec<crypto::ThresholdSecretShare>,
) {
    let (mut context, keys) = fixture();
    context
        .genesis
        .consensus_critical_limits
        .max_protocol_payload_bytes = maximum;
    let (payload, proof) = VerifierBundle::derive_manifest_catalog_hashes(&context).unwrap();
    context.manifest.payload_catalog_hash = payload;
    context.manifest.native_proof_catalog_hash = proof;
    context.genesis.protocol_manifest_hash =
        crypto::protocol_manifest_hash(&context.manifest).unwrap();
    let bundle = VerifierBundle::new(context.clone()).unwrap();
    let mut factory = Factory::new(NodeId(1), context).unwrap();
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    let engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
    (engine, bundle, keys)
}

fn apply(engine: &mut dyn ConsensusEngine, body: EngineEventBody, now: u64) -> EngineTransition {
    engine
        .on_event_with_timing(event(body), timing(now), &mut |_, _| true)
        .unwrap()
        .unwrap()
}

fn tick(engine: &mut dyn ConsensusEngine, now: u64) -> EngineTransition {
    apply(
        engine,
        EngineEventBody::TransactionAvailable {
            tx_id: TxId([1; 32]),
        },
        now,
    )
}

fn wake(engine: &mut dyn ConsensusEngine) {
    apply(
        engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        800,
    );
}

#[test]
fn wake_dependency_backlog_retries_keep_oldest_order_and_rejected_turns() {
    let (mut engine, bundle, keys) = setup(1001);
    let targets = (1_u8..=10)
        .map(|id| Hash32([id; 32]))
        .collect::<std::collections::BTreeSet<_>>();
    for target in &targets {
        let vote = bundle
            .codec
            .authentication()
            .sign_vote(&keys[1], NodeId(2), 1, *target)
            .unwrap();
        let transition = apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Vote(vote), 2),
            800,
        );
        assert_eq!(
            transition.action_intents,
            [] as [consensus_api::EngineActionIntent; 0]
        );
    }
    let mut first = Some(apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        1000,
    ));
    for now in [1000, 1216] {
        if now == 1216 {
            for at in [1101, 1201] {
                tick(&mut *engine, at);
            }
        }
        let rejected = if now == 1216 {
            let mut rejected = None;
            let result = engine
                .on_event_with_timing(
                    event(EngineEventBody::TransactionAvailable {
                        tx_id: TxId([1; 32]),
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
        let mut requested = std::collections::BTreeSet::new();
        for batch_index in 0..3 {
            let transition = first.take().unwrap_or_else(|| tick(&mut *engine, now));
            if batch_index == 0
                && let Some(rejected) = &rejected
            {
                assert_eq!(
                    &transition, rejected,
                    "rejected retries leave no partial turn"
                );
            }
            let batch = transition
                .action_intents
                .iter()
                .filter_map(|intent| match intent {
                    EngineActionIntent::Direct {
                        body:
                            CanonicalActionBody::Sync {
                                selector:
                                    types::SyncObjectSelector::ProtocolObject { object_id, .. },
                                ..
                            },
                        ..
                    } => Some(*object_id),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let expected = targets
                .iter()
                .filter(|id| !requested.contains(*id))
                .take(4)
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(batch, expected, "oldest due ties keep their ID order");
            requested.extend(batch);
        }
        assert_eq!(requested, targets);
    }
}

#[allow(clippy::needless_pass_by_value)]
fn peer_payload(bundle: &VerifierBundle, payload: WirePayload, member: u8) -> EngineEventBody {
    let codec = bundle.codec();
    let sender = NodeId(u32::from(member));
    let bytes = borsh::to_vec(&payload).unwrap();
    let d = codec.domain();
    let core = ProtocolMessageCore {
        chain_id: d.chain_id,
        genesis_hash: d.genesis_hash,
        protocol_id: PROTOCOL_ID,
        epoch: d.epoch,
        membership_hash: d.membership_hash,
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: payload.slot(),
        },
        sender,
        recipient: None,
        payload_kind: payload.kind(),
        auth_kind: AuthKind::Ed25519,
        payload_hash: crypto::payload_hash(&bytes).unwrap(),
    };
    let message_id = crypto::message_id(&core).unwrap();
    EngineEventBody::PeerMessage {
        sender,
        message_id,
        core,
        payload_borsh: bytes.into(),
        verified_auth_tag: crypto::Ed25519KeyPair::from_seed([member; 32])
            .unwrap()
            .sign(message_id.as_bytes())
            .0
            .to_vec(),
    }
}

fn frames(transition: &EngineTransition) -> Vec<WirePayload> {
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

fn continuations(transition: &EngineTransition) -> Vec<EngineEventBody> {
    transition
        .action_intents
        .iter()
        .filter_map(|intent| match intent {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::Timer {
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
                source_action_id: ActionId([3; 32]),
                timer_kind: 2,
                timer_scope_borsh: timer_scope_borsh.clone(),
            }),
            _ => None,
        })
        .collect()
}

fn validate(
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

fn proposal_ready(value: BlockValue) -> EngineEventBody {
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
fn ingress_and_validation_ignore_send_backpressure() {
    let (_, bundle, keys) = setup(822);
    let auth = bundle.codec.authentication();
    let root = bundle.codec.genesis_block;
    let block = auth
        .sign_block(
            &keys[2],
            NodeId(3),
            17,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([177; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let votes = (0..8)
        .map(|slot| {
            auth.sign_vote(
                &keys[(slot % 4) as usize],
                NodeId(u32::try_from(slot % 4 + 1).unwrap()),
                16 + slot / 4,
                Hash32(root.0),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let proposal = auth
        .sign_proposal(
            &keys[2],
            block.clone(),
            votes[..2].iter().cloned().map(Piece::Vote).collect(),
        )
        .unwrap();
    let parts = proposal
        .view
        .iter()
        .enumerate()
        .map(|(offset, piece)| {
            WirePayload::ProposalPart(ProposalPart {
                block: block.clone(),
                signature: proposal.signature,
                piece_count: 2,
                view_hash: Authentication::view_hash(&proposal.view).unwrap(),
                offset: u32::try_from(offset).unwrap(),
                pieces: vec![piece.clone()],
            })
        })
        .collect::<Vec<_>>();
    let sends = |t: &EngineTransition| {
        t.action_intents
            .iter()
            .filter_map(|intent| match intent {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::SendPeer {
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
    // Both peers have saturated outbound admission while receiving from each other.
    for local in [1_u8, 2] {
        let mut factory =
            Factory::new(NodeId(u32::from(local)), bundle.genesis_context().clone()).unwrap();
        factory
            .bind_threshold_share(keys[usize::from(local - 1)].clone())
            .unwrap();
        let mut engine = factory.create(runtime(), bootstrap(&bundle)).unwrap();
        apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            },
            7410,
        );
        let mut continuation = None;
        for vote in &votes {
            let output = engine
                .on_event_with_timing(
                    event(peer_payload(
                        &bundle,
                        WirePayload::Vote(vote.clone()),
                        3 - local,
                    )),
                    timing(7410),
                    &mut |t, _| sends(t).is_empty(),
                )
                .unwrap()
                .expect("ingress must commit with no SEND capacity");
            for timer in continuations(&output) {
                assert!(continuation.replace(timer).is_none());
            }
        }
        let continuation = continuation.expect("queued sends need a continuation");
        let mut attempted = Vec::new();
        assert!(
            engine
                .on_event_with_timing(event(continuation.clone()), timing(7411), &mut |t, _| {
                    attempted = sends(t);
                    false
                },)
                .unwrap()
                .is_none()
        );
        assert_eq!(attempted.len(), 24);

        let mut validation = None;
        for (i, part) in parts.iter().enumerate() {
            let output = engine
                .on_event_with_timing(
                    event(peer_payload(&bundle, part.clone(), 3 - local)),
                    timing(7412 + u64::try_from(i).unwrap()),
                    &mut |t, _| sends(t).is_empty(),
                )
                .unwrap()
                .expect("parts must commit while publication is blocked");
            let has_validation = output.action_intents.iter().any(|intent| {
                matches!(intent,
                    EngineActionIntent::Direct { body: CanonicalActionBody::LocalWork {
                        work: LocalWorkBody::ValidateBlock { block_id, .. }
                    }, .. } if *block_id == block.value.block_id
                )
            });
            assert_eq!(
                has_validation,
                i == 1,
                "complete view must request validation promptly"
            );
            if has_validation {
                validation = Some(output);
            }
        }
        assert!(
            engine
                .public_protocol_object(BLOCK, Authentication::block_id(&block).unwrap())
                .unwrap()
                .is_none(),
            "reception must not bypass application validation"
        );
        let first = apply(&mut *engine, continuation, 7414);
        assert_eq!(
            sends(&first),
            attempted,
            "rejected publication must lose no sends"
        );
        let second = tick(&mut *engine, 7415);
        assert_eq!(sends(&second), []);
        assert!(sends(&second).iter().all(|pair| !attempted.contains(pair)));
        let forwarded = validate(&mut *engine, &validation.unwrap(), &block.value, 7416);
        assert_eq!(
            forwarded
                .action_intents
                .iter()
                .filter(|intent| matches!(intent,
                    EngineActionIntent::Direct { body: CanonicalActionBody::SendPeer {
                        payload_borsh, ..
                    }, .. } if matches!(borsh::from_slice::<WirePayload>(payload_borsh).unwrap(),
                        WirePayload::Propose(_))
                ))
                .count(),
            3,
            "validated proposal must resume forwarding"
        );
    }
}

#[test]
fn continuation_coalesces_ingress_and_rolls_back_rejected_admission() {
    let (mut engine, bundle, keys) = setup(822);
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        7410,
    );
    let received = EngineEventTiming {
        received_unix_ms: 7499,
        observed_unix_ms: 7501,
        ingress_closed_through_unix_ms: Some(7498),
    };
    let mut timers = Vec::new();
    for slot in 1..=7 {
        let vote = bundle
            .codec
            .authentication()
            .sign_vote(
                &keys[((slot - 1) % 4) as usize],
                NodeId(u32::try_from((slot - 1) % 4 + 1).unwrap()),
                16 + (slot - 1) / 4,
                Hash32(bundle.codec.genesis_block.0),
            )
            .unwrap();
        let body = peer_payload(&bundle, WirePayload::Vote(vote), 2);
        let mut rejected_timers = None;
        if slot == 1 {
            assert!(
                engine
                    .on_event_with_timing(event(body.clone()), received, &mut |t, _| {
                        rejected_timers = Some(continuations(t));
                        false
                    })
                    .unwrap()
                    .is_none()
            );
        }
        let output = engine
            .on_event_with_timing(event(body), received, &mut |t, _| {
                slot == 1 || continuations(t).is_empty()
            })
            .unwrap()
            .expect("existing timer must suffice even with no additional TIMER capacity");
        assert_eq!(frames(&output), [] as [wire_payload::WirePayload; 0]);
        if let Some(rejected) = rejected_timers {
            assert_eq!(continuations(&output), rejected);
        }
        timers.extend(continuations(&output));
    }
    assert_eq!(timers.len(), 1);
    let mut fired = 0;
    let mut sent = 0;
    for now in 7502..=7511 {
        let mut next = Vec::new();
        for timer in timers {
            let held = EngineEventTiming {
                received_unix_ms: now,
                observed_unix_ms: now,
                ingress_closed_through_unix_ms: Some(7498),
            };
            let output = engine
                .on_event_with_timing(event(timer.clone()), held, &mut |_, _| true)
                .unwrap()
                .unwrap();
            fired += 1;
            sent += frames(&output).len();
            next.extend(continuations(&output));
            let stale = engine
                .on_event_with_timing(event(timer), held, &mut |_, _| true)
                .unwrap()
                .unwrap();
            assert!(
                stale.action_intents.is_empty(),
                "old callbacks must not release the successor"
            );
        }
        assert_eq!(next.len(), 1);
        timers = next;
    }
    assert_eq!(fired, 10);
    assert_eq!(sent, 7, "coalescing must retain every queued broadcast");
    let vote = bundle
        .codec
        .authentication()
        .sign_vote(
            &keys[3],
            NodeId(4),
            17,
            Hash32(bundle.codec.genesis_block.0),
        )
        .unwrap();
    assert!(
        engine
            .on_event_with_timing(
                event(peer_payload(&bundle, WirePayload::Vote(vote), 3)),
                EngineEventTiming {
                    observed_unix_ms: 7512,
                    ..received
                },
                &mut |t, _| continuations(t).is_empty(),
            )
            .unwrap()
            .is_some()
    );
    let output = apply(&mut *engine, timers.remove(0), 7513);
    assert_eq!(frames(&output).len(), 1);
    assert!(
        continuations(&output).is_empty(),
        "closed barrier must stop polling"
    );
}

#[test]
fn continuation_survives_sleep_and_shares_send_retries() {
    for fires_asleep in [false, true] {
        let (mut engine, bundle, keys) = setup(822);
        apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            },
            7410,
        );
        let mut pending = Vec::new();
        for slot in 1..=8 {
            let vote = bundle
                .codec
                .authentication()
                .sign_vote(
                    &keys[((slot - 1) % 4) as usize],
                    NodeId(u32::try_from((slot - 1) % 4 + 1).unwrap()),
                    16 + (slot - 1) / 4,
                    Hash32(bundle.codec.genesis_block.0),
                )
                .unwrap();
            pending.extend(continuations(&apply(
                &mut *engine,
                peer_payload(&bundle, WirePayload::Vote(vote), 2),
                7410,
            )));
        }
        assert_eq!(pending.len(), 1);
        let original = pending.remove(0);
        let sleep = apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 1,
                recovery_session_id: None,
            },
            7410,
        );
        assert_eq!(
            continuations(&sleep),
            [] as [consensus_api::EngineEventBody; 0]
        );
        if fires_asleep {
            let output = apply(&mut *engine, original.clone(), 7411);
            assert_eq!(frames(&output), [] as [wire_payload::WirePayload; 0]);
            assert_eq!(
                continuations(&output),
                [] as [consensus_api::EngineEventBody; 0]
            );
        }
        let wake = apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            },
            7412,
        );
        assert_eq!(frames(&wake).len(), 8);
        assert_eq!(continuations(&wake), []);
        if fires_asleep {
            let stale = apply(&mut *engine, original.clone(), 7412);
            assert_eq!(stale.action_intents, []);
        }
        let (recipient, message_id) = wake
            .action_intents
            .iter()
            .find_map(|intent| match intent {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::SendPeer {
                            recipient,
                            message_id,
                            ..
                        },
                    ..
                } => Some((*recipient, types::MessageId(message_id.0))),
                _ => None,
            })
            .unwrap();
        let feedback = apply(
            &mut *engine,
            EngineEventBody::TransportFeedback {
                source_action_id: ActionId([3; 32]),
                recipient,
                message_id: Some(message_id),
                outcome: 3,
            },
            7412,
        );
        let current = if fires_asleep {
            let mut timers = continuations(&feedback);
            assert_eq!(timers.len(), 1);
            timers.remove(0)
        } else {
            assert!(
                feedback.action_intents.is_empty(),
                "SEND retry shares the pending continuation"
            );
            original
        };
        let output = apply(&mut *engine, current, 7413);
        assert_eq!(frames(&output).len(), 1);
        let retry_intent = output
            .action_intents
            .iter()
            .find(|intent| {
                matches!(intent,
                    EngineActionIntent::Direct { body: CanonicalActionBody::SendPeer {
                        recipient: peer, message_id: id, ..
                    }, .. } if *peer == recipient && id.0 == message_id.0
                )
            })
            .expect("due retries share the first publication budget after wake")
            .clone();
        let retry_timer = continuations(&output);
        assert!(
            retry_timer.is_empty(),
            "all eight valid votes were already published"
        );
        let feedback = apply(
            &mut *engine,
            EngineEventBody::TransportFeedback {
                source_action_id: ActionId([4; 32]),
                recipient,
                message_id: Some(message_id),
                outcome: 3,
            },
            7415,
        );
        assert_eq!(frames(&feedback), [] as [wire_payload::WirePayload; 0]);
        let mut rearmed = continuations(&feedback);
        assert_eq!(
            rearmed.len(),
            1,
            "a retry without an existing timer must arm one"
        );
        let output = apply(&mut *engine, rearmed.remove(0), 7417);
        assert_eq!(output.action_intents, vec![retry_intent]);
    }
}

#[test]
fn unrelated_votes_do_not_rescan_proposal_message_history() {
    for assemblies in [0_u64, 32, 128] {
        let (mut engine, bundle, keys) = setup(822);
        wake(&mut *engine);
        for now in [1001, 1101, 1201, 1301, 1401] {
            tick(&mut *engine, now);
        }
        let auth = bundle.codec.authentication();
        let root = bundle.codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                1024,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([187; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        for i in 0..assemblies {
            let view = [1, i + 2]
                .into_iter()
                .map(|slot| {
                    Piece::Block(
                        auth.sign_block(
                            &keys[1],
                            NodeId(2),
                            slot,
                            Hash32(root.0),
                            BlockValue {
                                block_id: BlockId([u8::try_from(slot).unwrap(); 32]),
                                parent_block_id: root,
                                height: 1,
                            },
                        )
                        .unwrap(),
                    )
                })
                .collect();
            let p = auth.sign_proposal(&keys[1], block.clone(), view).unwrap();
            let part = ProposalPart {
                block: p.block,
                signature: p.signature,
                piece_count: 2,
                view_hash: Authentication::view_hash(&p.view).unwrap(),
                offset: 0,
                pieces: vec![p.view[0].clone()],
            };
            let result = engine.on_event_with_timing(
                event(peer_payload(&bundle, WirePayload::ProposalPart(part), 2)),
                timing(1410),
                &mut |_, _| true,
            );
            if i == 0 {
                assert!(result.unwrap().is_some());
            } else {
                assert!(matches!(
                    result,
                    Err(consensus_api::EngineError::IngressBackpressured)
                ));
            }
        }
        let vote = WirePayload::Vote(
            auth.sign_vote(&keys[3], NodeId(4), 1, Hash32(root.0))
                .unwrap(),
        );
        crate::protocol::MESSAGE_LOOKUPS.with(|count| count.set(0));
        for i in 0..64 {
            apply(
                &mut *engine,
                peer_payload(&bundle, vote.clone(), 2),
                1411 + i,
            );
        }
        crate::protocol::MESSAGE_LOOKUPS
            .with(|count| assert_eq!(count.get(), 0, "assemblies={assemblies}"));
    }
}

#[test]
fn proposal_receipts_preserve_cutoffs_across_duplicate_dispatch_order() {
    // Packets: complete proposal, first part, last part, altered first part.
    const FULL: usize = 0;
    const FIRST: usize = 1;
    const LAST: usize = 2;
    const ALTERED: usize = 3;
    for (case, schedule, timely) in [
        ("complete", vec![(2, FULL, 1499)], true),
        (
            "complete duplicate",
            vec![(3, FULL, 1501), (2, FULL, 1499)],
            true,
        ),
        ("parts", vec![(2, FIRST, 1499), (2, LAST, 1499)], true),
        (
            "cached repeated parts",
            vec![
                (2, FIRST, 1499),
                (2, FIRST, 1499),
                (2, FIRST, 1501),
                (2, LAST, 1499),
                (2, LAST, 1499),
            ],
            true,
        ),
        (
            "late parts first",
            vec![
                (3, FIRST, 1501),
                (3, LAST, 1501),
                (2, FIRST, 1499),
                (2, LAST, 1499),
            ],
            true,
        ),
        (
            "interleaved sources",
            vec![
                (2, FIRST, 1499),
                (3, FIRST, 1501),
                (3, LAST, 1501),
                (2, LAST, 1499),
            ],
            true,
        ),
        (
            "late complete first",
            vec![(3, FULL, 1501), (2, FIRST, 1499), (2, LAST, 1499)],
            true,
        ),
        (
            "complete between parts",
            vec![(2, FIRST, 1499), (3, FULL, 1501), (2, LAST, 1499)],
            true,
        ),
        (
            "early complete last",
            vec![(3, FIRST, 1501), (3, LAST, 1501), (2, FULL, 1499)],
            true,
        ),
        (
            "duplicate before completion",
            vec![(2, FIRST, 1501), (2, FIRST, 1499), (2, LAST, 1499)],
            true,
        ),
        (
            "duplicate after completion",
            vec![(2, FIRST, 1501), (2, LAST, 1499), (2, FIRST, 1499)],
            true,
        ),
        (
            "both duplicates after completion",
            vec![
                (2, FIRST, 1501),
                (2, LAST, 1501),
                (2, FIRST, 1499),
                (2, LAST, 1499),
            ],
            true,
        ),
        (
            "inclusive cutoff",
            vec![(3, FULL, 1501), (2, FIRST, 1499), (2, LAST, 1500)],
            true,
        ),
        (
            "one early duplicate",
            vec![(2, FIRST, 1501), (2, LAST, 1501), (2, FIRST, 1499)],
            false,
        ),
        (
            "only prefix timely",
            vec![(3, FULL, 1501), (2, FIRST, 1499), (2, LAST, 1501)],
            false,
        ),
        (
            "missing timely suffix",
            vec![(3, FULL, 1501), (2, FIRST, 1499)],
            false,
        ),
        (
            "different source halves",
            vec![(3, FULL, 1501), (2, FIRST, 1499), (4, LAST, 1499)],
            false,
        ),
        (
            "altered view",
            vec![(3, FULL, 1501), (2, ALTERED, 1499), (2, LAST, 1499)],
            false,
        ),
        (
            "altered source isolated",
            vec![
                (2, FIRST, 1499),
                (4, ALTERED, 1499),
                (4, LAST, 1499),
                (3, FULL, 1501),
                (2, LAST, 1499),
            ],
            true,
        ),
    ] {
        // Both representations fit; the codec's conservative piece bound still
        // permits partitioning this two-vote view into one-piece frames.
        let (mut engine, bundle, keys) = setup(1100);
        wake(&mut *engine);
        for now in [1001, 1101, 1201, 1301, 1401] {
            tick(&mut *engine, now);
        }
        let auth = bundle.codec.authentication();
        let root = bundle.codec.genesis_block;
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                2,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([174; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let id = Authentication::block_id(&block).unwrap();
        let view = (1..=2)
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
            .collect();
        let proposal = auth.sign_proposal(&keys[1], block.clone(), view).unwrap();
        for piece in proposal.view.iter() {
            if let Piece::Vote(vote) = piece {
                apply(
                    &mut *engine,
                    peer_payload(&bundle, WirePayload::Vote(vote.clone()), 2),
                    1490,
                );
            }
        }
        let mut packets = vec![WirePayload::Propose(proposal.clone().into())];
        packets.extend(proposal.view.iter().enumerate().map(|(offset, piece)| {
            WirePayload::ProposalPart(ProposalPart {
                block: proposal.block.clone(),
                signature: proposal.signature,
                piece_count: 2,
                view_hash: Authentication::view_hash(&proposal.view).unwrap(),
                offset: u32::try_from(offset).unwrap(),
                pieces: vec![piece.clone()],
            })
        }));
        let WirePayload::ProposalPart(mut altered) = packets[FIRST].clone() else {
            unreachable!()
        };
        altered.pieces[0] = Piece::Vote(
            auth.sign_vote(&keys[0], NodeId(1), 1, Hash32([44; 32]))
                .unwrap(),
        );
        packets.push(WirePayload::ProposalPart(altered));
        let mut validation = None;
        for (peer, packet, received) in schedule {
            let event = event(peer_payload(&bundle, packets[packet].clone(), peer));
            let timing = EngineEventTiming {
                received_unix_ms: received,
                observed_unix_ms: 1502,
                ingress_closed_through_unix_ms: Some(1498),
            };
            let rejected =
                if case == "duplicate after completion" && packet == FIRST && received == 1499 {
                    let mut rejected = None;
                    let result = engine
                        .on_event_with_timing(event.clone(), timing, &mut |transition, _| {
                            rejected = Some(transition.clone());
                            false
                        })
                        .unwrap();
                    assert!(result.is_none());
                    rejected
                } else {
                    None
                };
            let output = match engine.on_event_with_timing(event, timing, &mut |_, _| true) {
                Ok(Some(output)) => output,
                Err(consensus_api::EngineError::IngressBackpressured)
                    if packet == LAST
                        && (case == "altered view" || case == "altered source isolated") =>
                {
                    continue;
                }
                result => panic!("{case}: unexpected reception result {result:?}"),
            };
            if let Some(rejected) = rejected {
                assert_eq!(
                    output, rejected,
                    "earlier duplicate receipt rolls back on rejection"
                );
            }
            if output.action_intents.iter().any(|intent| {
                matches!(intent,
                    EngineActionIntent::Direct { body: CanonicalActionBody::LocalWork {
                        work: LocalWorkBody::ValidateBlock { block_id, .. },
                    }, .. } if *block_id == block.value.block_id
                )
            }) {
                assert!(
                    validation.replace(output).is_none(),
                    "{case}: repeated validation"
                );
            }
        }
        assert_eq!(
            validation.is_some(),
            timely,
            "{case}: validation eligibility"
        );
        let output = if let Some(request) = validation {
            validate(&mut *engine, &request, &block.value, 1503)
        } else {
            tick(&mut *engine, 1503)
        };
        let votes = frames(&output)
            .into_iter()
            .filter_map(|payload| match payload {
                WirePayload::Vote(v) if v.slot == 2 && v.sender == NodeId(1) => Some(v.target),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            votes,
            vec![if timely { id } else { Hash32(root.0) }],
            "{case}"
        );
        if !timely {
            validate(&mut *engine, &output, &block.value, 1504);
        }
        assert!(
            engine.public_protocol_object(BLOCK, id).unwrap().is_some(),
            "{case}"
        );
    }
}

#[test]
fn host_sleep_dreamy_deadline_and_admission_preserve_the_contract() {
    let (mut engine, bundle, keys) = setup(822);
    let mut factory = Factory::new(NodeId(1), bundle.genesis_context().clone()).unwrap();
    assert!(factory.create(runtime(), bootstrap(&bundle)).is_err());
    assert!(factory.bind_threshold_share(keys[1].clone()).is_err());
    factory.bind_threshold_share(keys[0].clone()).unwrap();
    assert!(factory.preserves_engine_on_sleep());
    let mut boot = bootstrap(&bundle);
    boot.finalized_execution_anchor.as_mut().unwrap().height = 1;
    assert!(factory.create(runtime(), boot).is_err());
    wake(&mut *engine);
    for now in [1001, 1101, 1201] {
        let t = tick(&mut *engine, now);
        assert!(!engine.status().recovery_complete);
        assert!(!t.action_intents.iter().any(|i| matches!(
            i,
            EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork {
                    work: LocalWorkBody::BuildProposal { .. }
                },
                ..
            }
        )));
    }
    tick(&mut *engine, 1300);
    assert!(!engine.status().recovery_complete);
    let body = event(EngineEventBody::TransactionAvailable {
        tx_id: TxId([1; 32]),
    });
    assert!(
        engine
            .on_event_with_timing(body.clone(), timing(1301), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(!engine.status().recovery_complete);
    engine
        .on_event_with_timing(body, timing(1301), &mut |_, _| true)
        .unwrap();
    assert!(engine.status().recovery_complete);
    let t = tick(&mut *engine, 1401);
    assert!(t.action_intents.iter().any(|i| matches!(
        i,
        EngineActionIntent::Direct {
            body: CanonicalActionBody::LocalWork {
                work: LocalWorkBody::BuildProposal { .. }
            },
            ..
        }
    )));
    let value = BlockValue {
        block_id: BlockId([9; 32]),
        parent_block_id: bundle.codec.genesis_block,
        height: 1,
    };
    let t = apply(&mut *engine, proposal_ready(value), 1415);
    assert!(
        frames(&t)
            .iter()
            .any(|p| matches!(p, WirePayload::Propose(_)))
    );
    assert_eq!(
        frames(&tick(&mut *engine, 1500)),
        [] as [wire_payload::WirePayload; 0]
    );
    let voting = tick(&mut *engine, 1501);
    assert!(
        frames(&voting)
            .iter()
            .any(|p| matches!(p, WirePayload::Vote(_)))
    );
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        },
        1510,
    );
    assert_eq!(
        frames(&tick(&mut *engine, 1901)),
        [] as [wire_payload::WirePayload; 0]
    );
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        1902,
    );
    assert!(!engine.status().recovery_complete);
    tick(&mut *engine, 2001);
    tick(&mut *engine, 2101);
    assert!(engine.status().recovery_complete);
    tick(&mut *engine, 2502); // missed Propose/Vote: resume through Dreamy, no retroactive vote
    assert!(!engine.status().recovery_complete);
}

#[test]
fn fork_choice_builds_outside_confirmed_prefix_without_replacing_its_parent() {
    #[derive(Debug, Default)]
    struct Observations(std::sync::Mutex<Vec<BlockId>>);
    impl consensus_api::LocalConfirmationObserver for Observations {
        fn confirmed(&self, block: BlockId) {
            self.0.lock().unwrap().push(block);
        }
    }
    let (mut engine, bundle, keys) = setup(1100);
    let observations = std::sync::Arc::new(Observations::default());
    assert!(engine.observe_local_confirmation(observations.clone()));
    wake(&mut *engine);
    for now in [1001, 1101, 1201, 1301, 1401] {
        tick(&mut *engine, now);
    }
    let value = BlockValue {
        block_id: BlockId([201; 32]),
        parent_block_id: bundle.codec.genesis_block,
        height: 1,
    };
    let output = apply(&mut *engine, proposal_ready(value), 1415);
    let proposed = frames(&output)
        .into_iter()
        .find_map(|p| match p {
            WirePayload::Propose(p) => Some(p.block),
            _ => None,
        })
        .unwrap();
    let target = Authentication::block_id(&proposed).unwrap();
    tick(&mut *engine, 1501);
    for member in 2..=4_u8 {
        let vote = bundle
            .codec
            .authentication
            .sign_vote(
                &keys[usize::from(member - 1)],
                NodeId(u32::from(member)),
                2,
                target,
            )
            .unwrap();
        apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Vote(vote), member),
            1501 + u64::from(member),
        );
    }
    let fast = event(EngineEventBody::TransactionAvailable {
        tx_id: TxId([1; 32]),
    });
    assert!(
        engine
            .on_event_with_timing(fast.clone(), timing(1601), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(observations.0.lock().unwrap().is_empty());
    engine
        .on_event_with_timing(fast, timing(1601), &mut |_, _| true)
        .unwrap();
    assert_eq!(*observations.0.lock().unwrap(), vec![BlockId([201; 32])]);
    tick(&mut *engine, 1701);
    assert_eq!(observations.0.lock().unwrap().len(), 1);
    let fork = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(bundle.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([202; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let output = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(fork.clone()), 2),
        1710,
    );
    validate(&mut *engine, &output, &fork.value, 1711);
    tick(&mut *engine, 1801);
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1802,
    );
    tick(&mut *engine, 1901);
    for member in 2..=4_u8 {
        let vote = bundle
            .codec
            .authentication
            .sign_vote(
                &keys[usize::from(member - 1)],
                NodeId(u32::from(member)),
                3,
                Authentication::block_id(&fork).unwrap(),
            )
            .unwrap();
        apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Vote(vote), member),
            1901 + u64::from(member),
        );
    }
    for now in [2001, 2101] {
        tick(&mut *engine, now);
    }
    let output = tick(&mut *engine, 2201);
    assert!(
        output
            .action_intents
            .iter()
            .any(|i| matches!(i, EngineActionIntent::Direct {
        body: CanonicalActionBody::LocalWork { work: LocalWorkBody::BuildProposal {
            parent_block_id, target_height: 2, ..
        } }, ..
    } if *parent_block_id == fork.value.block_id))
    );
}

#[test]
fn partitions_are_bounded_isolate_forwarders_and_authenticate_the_whole_view() {
    for poisoned in [false, true] {
        let (mut engine, bundle, keys) = setup(822);
        wake(&mut *engine);
        let auth = bundle.codec.authentication();
        let root = bundle.codec.genesis_block;
        let b = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                1,
                Hash32(root.0),
                BlockValue {
                    block_id: BlockId([11; 32]),
                    parent_block_id: root,
                    height: 1,
                },
            )
            .unwrap();
        let target = Authentication::block_id(&b).unwrap();
        let mut view = vec![Piece::Block(b.clone())];
        for member in 1..=4 {
            view.push(Piece::Vote(
                auth.sign_vote(
                    &keys[member - 1],
                    NodeId(u32::try_from(member).unwrap()),
                    1,
                    target,
                )
                .unwrap(),
            ));
        }
        let child = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                2,
                target,
                BlockValue {
                    block_id: BlockId([12; 32]),
                    parent_block_id: b.value.block_id,
                    height: 2,
                },
            )
            .unwrap();
        let p = auth.sign_proposal(&keys[1], child.clone(), view).unwrap();
        let parts = p
            .view
            .iter()
            .enumerate()
            .map(|(offset, piece)| {
                WirePayload::ProposalPart(ProposalPart {
                    block: p.block.clone(),
                    signature: p.signature,
                    piece_count: u32::try_from(p.view.len()).unwrap(),
                    view_hash: Authentication::view_hash(&p.view).unwrap(),
                    offset: u32::try_from(offset).unwrap(),
                    pieces: vec![piece.clone()],
                })
            })
            .collect::<Vec<_>>();
        for part in &parts {
            let bytes = borsh::to_vec(part).unwrap();
            assert!(bytes.len() <= 822);
            bundle.codec.decode_payload(PROPOSAL_PART, &bytes).unwrap();
        }
        // A future cold view holds one bounded unverified frame. Later frames
        // receive explicit retry feedback, rather than an ACK followed by eviction.
        let first = peer_payload(&bundle, parts[0].clone(), 3);
        assert!(
            engine
                .on_event_with_timing(event(first.clone()), timing(1001), &mut |_, _| false)
                .unwrap()
                .is_none()
        );
        let t = apply(&mut *engine, first, 1001);
        assert!(!t.action_intents.iter().any(|i| matches!(
            i,
            EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork { .. },
                ..
            }
        )));
        for part in &parts[1..] {
            assert!(matches!(
                engine.on_event_with_timing(
                    event(peer_payload(&bundle, part.clone(), 3)),
                    timing(1001),
                    &mut |_, _| true
                ),
                Err(consensus_api::EngineError::IngressBackpressured)
            ));
        }
        if poisoned {
            let last = parts.last().unwrap();
            let mut corrupt = last.clone();
            if let (WirePayload::ProposalPart(part), WirePayload::ProposalPart(replacement)) =
                (&mut corrupt, &parts[0])
            {
                part.pieces = replacement.pieces.clone();
            }
            // Individually valid pieces do not authenticate their position in the view.
            bundle
                .codec
                .decode_payload(PROPOSAL_PART, &borsh::to_vec(&corrupt).unwrap())
                .unwrap();
            apply(&mut *engine, peer_payload(&bundle, corrupt, 4), 1001);
        }
        apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 1,
                recovery_session_id: None,
            },
            1002,
        );
        apply(
            &mut *engine,
            EngineEventBody::Lifecycle {
                lifecycle_kind: 2,
                recovery_session_id: None,
            },
            1100,
        );
        tick(&mut *engine, 1101);
        tick(&mut *engine, 1201);
        tick(&mut *engine, 1301);
        let t = tick(&mut *engine, 1401);
        validate(&mut *engine, &t, &b.value, 1402);
        if poisoned {
            // A valid block at two incompatible canonical offsets retires only
            // the malicious source; the honest source's accepted first frame survives.
            let t = apply(
                &mut *engine,
                peer_payload(&bundle, parts[0].clone(), 4),
                1402,
            );
            assert!(!t.action_intents.iter().any(|i| matches!(i, EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork { work: LocalWorkBody::ValidateBlock { block_id, .. } }, ..
            } if *block_id == child.value.block_id)));
        }
        let mut complete = None;
        for part in parts[1..].iter().rev().chain(parts.iter().take(1)) {
            let t = apply(&mut *engine, peer_payload(&bundle, part.clone(), 3), 1402);
            if t.action_intents.iter().any(|i| matches!(i, EngineActionIntent::Direct {
                body: CanonicalActionBody::LocalWork { work: LocalWorkBody::ValidateBlock { block_id, .. } }, ..
            } if *block_id == child.value.block_id)) { assert!(complete.replace(t).is_none()); }
        }
        let t = complete.expect("all retried valid fragments complete the untruncated cold view");
        let mut t = validate(&mut *engine, &t, &child.value, 1415);
        t.action_intents
            .extend(tick(&mut *engine, 1416).action_intents);
        assert!(
            frames(&t)
                .iter()
                .any(|f| matches!(f, WirePayload::ProposalPart(_)))
        );
        let (recipient, id) = t
            .action_intents
            .iter()
            .find_map(|intent| match intent {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::SendPeer {
                            recipient,
                            message_id,
                            ..
                        },
                    ..
                } => Some((*recipient, types::MessageId(message_id.0))),
                _ => None,
            })
            .unwrap();
        let feedback = apply(
            &mut *engine,
            EngineEventBody::TransportFeedback {
                source_action_id: ActionId([3; 32]),
                recipient,
                message_id: Some(id),
                outcome: 3,
            },
            1416,
        );
        assert!(
            frames(&feedback).is_empty(),
            "a SEND worker must retire without needing capacity in its own full lane"
        );
        let mut retried = false;
        for now in 1417..1432 {
            let output = tick(&mut *engine, now);
            retried |= output.action_intents.iter().any(|intent|matches!(intent,
            EngineActionIntent::Direct {body:CanonicalActionBody::SendPeer {recipient:peer,message_id,..},..}
                if *peer==recipient && message_id.0==id.0));
        }
        assert!(
            retried,
            "retryable SEND must retain and republish the exact peer/message"
        );
        let mut forged = p.clone();
        forged.signature[0] ^= 1;
        assert!(
            bundle
                .codec
                .authentication()
                .verify_payload(&Payload::Propose(forged))
                .is_err()
        );
        let mut malformed = parts[0].clone();
        if let WirePayload::ProposalPart(p) = &mut malformed {
            p.offset = p.piece_count;
        }
        assert!(
            bundle
                .codec
                .decode_payload(PROPOSAL_PART, &borsh::to_vec(&malformed).unwrap())
                .is_err()
        );
    }
}

#[test]
fn stale_and_unavailable_validation_completions_do_not_admit_a_block() {
    let (mut engine, bundle, keys) = setup(822);
    wake(&mut *engine);
    tick(&mut *engine, 1001);
    let b = bundle
        .codec
        .authentication()
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(bundle.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([31; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let t = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(b.clone()), 2),
        1002,
    );
    let (class, subject, authorization_digest) = t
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
    let completion = |outcome| EngineEventBody::ValidationCompleted {
        work_request_id: WorkRequestId([2; 32]),
        source_action_id: ActionId([2; 32]),
        class,
        subject: subject.clone(),
        authorization_digest,
        outcome,
        block_value: Some(b.value.clone()),
    };
    apply(&mut *engine, completion(3), 1003);
    let t = apply(&mut *engine, completion(1), 1004);
    assert_eq!(frames(&t), [] as [wire_payload::WirePayload; 0]);
    assert!(
        engine
            .public_protocol_object(BLOCK, Authentication::block_id(&b).unwrap())
            .unwrap()
            .is_none()
    );
    tick(&mut *engine, 1101);
    tick(&mut *engine, 1201);
    let retry = tick(&mut *engine, 1219);
    validate(&mut *engine, &retry, &b.value, 1220);
    assert!(
        engine
            .public_protocol_object(BLOCK, Authentication::block_id(&b).unwrap())
            .unwrap()
            .is_some()
    );
}
#[test]
fn partitions_reject_invented_commitments_before_assembly() {
    let (_, bundle, keys) = setup(822);
    let auth = bundle.codec.authentication();
    let root = bundle.codec.genesis_block;
    let b = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            2,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([81; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let view = (1..=4)
        .map(|member| {
            Piece::Vote(
                auth.sign_vote(
                    &keys[member - 1],
                    NodeId(u32::try_from(member).unwrap()),
                    1,
                    Hash32(root.0),
                )
                .unwrap(),
            )
        })
        .collect();
    let p = auth.sign_proposal(&keys[1], b, view).unwrap();
    let honest = ProposalPart {
        block: p.block.clone(),
        signature: p.signature,
        piece_count: u32::try_from(p.view.len()).unwrap(),
        view_hash: Authentication::view_hash(&p.view).unwrap(),
        offset: 0,
        pieces: vec![p.view[0].clone()],
    };
    let check = |part| {
        bundle.codec.decode_payload(
            PROPOSAL_PART,
            &borsh::to_vec(&WirePayload::ProposalPart(part)).unwrap(),
        )
    };
    check(honest.clone()).unwrap();
    for nonce in 0_u32..256 {
        let mut forged = honest.clone();
        forged.signature = [0; 96];
        forged.signature[..4].copy_from_slice(&nonce.to_le_bytes());
        assert!(check(forged).is_err());
    }
    let mut forged = honest.clone();
    forged.piece_count = u32::MAX;
    assert!(check(forged).is_err());
    let mut forged = honest.clone();
    forged.view_hash.0[0] ^= 1;
    assert!(check(forged).is_err());
    check(honest).unwrap();
}

#[test]
fn verified_frame_reuse_rechecks_changed_envelopes_and_payloads() {
    let (_, bundle, keys) = setup(822);
    let vote = bundle
        .codec
        .authentication()
        .sign_vote(&keys[1], NodeId(2), 1, Hash32(bundle.codec.genesis_block.0))
        .unwrap();
    let EngineEventBody::PeerMessage {
        message_id,
        core,
        payload_borsh,
        verified_auth_tag,
        ..
    } = peer_payload(&bundle, WirePayload::Vote(vote.clone()), 3)
    else {
        unreachable!()
    };
    let message = types::ProtocolMessage {
        message_id,
        core,
        payload_borsh,
        auth_tag: verified_auth_tag,
    };
    let verified = bundle.codec.authenticate_message(&message, None).unwrap();
    let EngineEventBody::PeerMessage {
        message_id,
        core,
        payload_borsh,
        verified_auth_tag,
        ..
    } = peer_payload(&bundle, WirePayload::Vote(vote), 4)
    else {
        unreachable!()
    };
    let forwarded = types::ProtocolMessage {
        message_id,
        core,
        payload_borsh,
        auth_tag: verified_auth_tag,
    };
    assert_ne!(message.message_id, forwarded.message_id);
    let reused = bundle.codec.authenticate_message(&forwarded, None).unwrap();
    assert!(std::sync::Arc::ptr_eq(&verified.0, &reused.0));
    let receive = |original: &types::ProtocolMessage| {
        let hash = crypto::HashedProtocolPayload::new(&original.payload_borsh).unwrap();
        bundle
            .codec
            .validate_received_message(
                original.core.clone(),
                &hash,
                original.auth_tag.clone(),
                None,
                false,
            )
            .unwrap()
            .0
    };
    let first = receive(&message);
    let second = receive(&forwarded);
    assert!(std::sync::Arc::ptr_eq(
        &first.payload_borsh,
        &second.payload_borsh
    ));
    let mut wrong_hash = message.clone();
    wrong_hash.core.payload_hash.0[0] ^= 1;
    assert!(
        bundle
            .codec
            .validate_received_message(
                wrong_hash.core,
                &crypto::HashedProtocolPayload::new(&message.payload_borsh).unwrap(),
                wrong_hash.auth_tag,
                None,
                false
            )
            .is_err()
    );
    let mut forged_forwarder = forwarded;
    forged_forwarder.auth_tag[0] ^= 1;
    assert!(
        bundle
            .codec
            .authenticate_message(&forged_forwarder, None)
            .is_err()
    );
    assert!(std::sync::Arc::ptr_eq(
        &verified.0,
        &bundle.codec.authenticate_message(&message, None).unwrap().0
    ));
    let mut bad = message.clone();
    bad.auth_tag[0] ^= 1;
    assert!(bundle.codec.authenticate_message(&bad, None).is_err());
    let mut bad = message.clone();
    bad.core.genesis_hash.0[0] ^= 1;
    assert!(bundle.codec.authenticate_message(&bad, None).is_err());
    let mut bad = message.clone();
    let mut bytes = bad.payload_borsh.to_vec();
    bytes[10] ^= 1;
    bad.payload_borsh = bytes.into();
    assert!(bundle.codec.authenticate_message(&bad, None).is_err());
    assert!(std::sync::Arc::ptr_eq(
        &verified.0,
        &bundle.codec.authenticate_message(&message, None).unwrap().0
    ));
}
#[test]
fn forwarded_proposal_reuses_history_but_rechecks_signed_projection() {
    let (_, bundle, keys) = setup(100_000);
    let auth = bundle.codec.authentication();
    let root = bundle.codec.genesis_block;
    let view = (1..=128)
        .map(|slot| {
            Piece::Block(
                auth.sign_block(
                    &keys[1],
                    NodeId(2),
                    slot,
                    Hash32(root.0),
                    BlockValue {
                        block_id: BlockId([u8::try_from(slot).unwrap(); 32]),
                        parent_block_id: root,
                        height: 1,
                    },
                )
                .unwrap(),
            )
        })
        .collect();
    let block = auth
        .sign_block(
            &keys[0],
            NodeId(1),
            129,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([75; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let proposal = auth.sign_proposal(&keys[0], block, view).unwrap();
    let message = |payload, forwarder| {
        let EngineEventBody::PeerMessage {
            message_id,
            core,
            payload_borsh,
            verified_auth_tag,
            ..
        } = peer_payload(&bundle, payload, forwarder)
        else {
            unreachable!()
        };
        types::ProtocolMessage {
            message_id,
            core,
            payload_borsh,
            auth_tag: verified_auth_tag,
        }
    };
    let first = bundle
        .codec
        .authenticate_message(
            &message(WirePayload::Propose(proposal.clone().into()), 3),
            None,
        )
        .unwrap();
    let forwarded = message(WirePayload::Propose(proposal.clone().into()), 4);
    let second = bundle.codec.authenticate_message(&forwarded, None).unwrap();
    assert!(std::sync::Arc::ptr_eq(&first.0, &second.0));
    assert_eq!(first.1, second.1);
    assert!(first.1.is_some());
    for wrong_domain in [false, true] {
        let mut forged = forwarded.clone();
        if wrong_domain {
            forged.core.genesis_hash.0[0] ^= 1;
        } else {
            forged.core.consensus_position.index += 1;
        }
        forged.message_id = crypto::message_id(&forged.core).unwrap();
        forged.auth_tag = crypto::Ed25519KeyPair::from_seed([4; 32])
            .unwrap()
            .sign(forged.message_id.as_bytes())
            .0
            .to_vec();
        assert!(bundle.codec.authenticate_message(&forged, None).is_err());
    }
    let mut altered = proposal;
    altered.signature[0] ^= 1;
    assert!(
        bundle
            .codec
            .authenticate_message(&message(WirePayload::Propose(altered.into()), 4), None)
            .is_err()
    );
    assert!(
        bundle
            .codec
            .decode_payload(crate::VOTE, &forwarded.payload_borsh)
            .is_err()
    );
}

#[test]
fn rejected_parent_does_not_restart_sync_for_its_descendant() {
    let (mut engine, bundle, keys) = setup(822);
    wake(&mut *engine);
    let auth = bundle.codec.authentication();
    let root = bundle.codec.genesis_block;
    let parent = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([73; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let parent_id = Authentication::block_id(&parent).unwrap();
    let child = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            2,
            parent_id,
            BlockValue {
                block_id: BlockId([74; 32]),
                parent_block_id: parent.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let child_id = Authentication::block_id(&child).unwrap();
    let vote = auth.sign_vote(&keys[1], NodeId(2), 2, child_id).unwrap();
    apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Vote(vote), 2),
        1401,
    );
    let waiting = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(child), 2),
        1402,
    );
    let fetching_parent = |t: &EngineTransition| {
        t.action_intents.iter().any(|intent|matches!(intent,
        EngineActionIntent::Direct{body:CanonicalActionBody::Sync{selector:types::SyncObjectSelector::ProtocolObject{object_id,..},..},..} if *object_id==parent_id))
    };
    assert!(fetching_parent(&waiting));
    let validating = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(parent), 2),
        1403,
    );
    let (class, subject, authorization_digest) = validating
        .action_intents
        .iter()
        .find_map(|intent| match intent {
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
    let rejected = apply(
        &mut *engine,
        EngineEventBody::ValidationCompleted {
            work_request_id: WorkRequestId([92; 32]),
            source_action_id: ActionId([93; 32]),
            class,
            subject,
            authorization_digest,
            outcome: 2,
            block_value: None,
        },
        1404,
    );
    assert!(!fetching_parent(&rejected));
    for now in [1608, 1800, 2000] {
        assert!(!fetching_parent(&tick(&mut *engine, now)));
    }
}

#[test]
fn cached_unbuffered_vote_target_requests_protocol_sync() {
    let (mut engine, bundle, keys) = setup(822);
    wake(engine.as_mut());
    let codec = bundle.codec();
    let auth = codec.authentication();
    let root = codec.genesis_block;
    let parent = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(root.0),
            BlockValue {
                block_id: BlockId([181; 32]),
                parent_block_id: root,
                height: 1,
            },
        )
        .unwrap();
    let parent_id = Authentication::block_id(&parent).unwrap();
    let block = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            2,
            parent_id,
            BlockValue {
                block_id: BlockId([182; 32]),
                parent_block_id: parent.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let proposal = auth
        .sign_proposal(&keys[1], block, vec![Piece::Block(parent.clone())])
        .unwrap();
    let t = apply(
        engine.as_mut(),
        peer_payload(&bundle, WirePayload::Propose(proposal.into()), 2),
        1401,
    );
    let validating = validate(engine.as_mut(), &t, &parent.value, 1402);
    let (class, subject, authorization_digest) = validating
        .action_intents
        .iter()
        .find_map(|intent| match intent {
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
        engine.as_mut(),
        EngineEventBody::ValidationCompleted {
            work_request_id: WorkRequestId([92; 32]),
            source_action_id: ActionId([93; 32]),
            class,
            subject,
            authorization_digest,
            outcome: 2,
            block_value: None,
        },
        1403,
    );
    let vote = auth.sign_vote(&keys[2], NodeId(3), 2, parent_id).unwrap();
    let output = apply(
        engine.as_mut(),
        peer_payload(&bundle, WirePayload::Vote(vote), 3),
        1404,
    );
    assert!(output.action_intents.iter().any(|intent| matches!(intent,
        EngineActionIntent::Direct { body: CanonicalActionBody::Sync { selector: types::SyncObjectSelector::ProtocolObject { object_id, .. }, .. }, .. }
        if *object_id == parent_id)));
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
    // Goldfish closes reception through the boundary before entering Propose.
    assert_eq!(host.engine().status().current_view, Some(0));
    host.enqueue(
        event(EngineEventBody::TransactionAvailable {
            tx_id: types::TxId([1; 32]),
        }),
        timing(1001),
    )
    .unwrap();
    assert_eq!(host.drive(&mut ports, 1).unwrap(), 1);
    assert_eq!(host.engine().status().current_view, Some(1));
    // Wake first retains DREAMY reception through Confirm; the next slot builds.
    for now in [1101, 1201, 1301, 1401] {
        host.enqueue(
            event(EngineEventBody::TransactionAvailable {
                tx_id: types::TxId([1; 32]),
            }),
            timing(now),
        )
        .unwrap();
        assert_eq!(host.drive(&mut ports, 1).unwrap(), 1);
    }
    assert_eq!(host.engine().status().current_view, Some(2));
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

#[test]
fn send_retries_reuse_bytes_and_back_off_without_blocking_new_sends() {
    let (mut engine, bundle, keys) = setup(4096);
    wake(engine.as_mut());
    for now in [1001, 1101, 1201, 1301, 1401] {
        tick(engine.as_mut(), now);
    }
    let initial = apply(
        engine.as_mut(),
        proposal_ready(BlockValue {
            block_id: BlockId([9; 32]),
            parent_block_id: bundle.codec.genesis_block,
            height: 1,
        }),
        1415,
    );
    let (recipient, id, mut previous) = initial
        .action_intents
        .iter()
        .find_map(|intent| match intent {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::SendPeer {
                        recipient,
                        message_id,
                        payload_borsh,
                        ..
                    },
                ..
            } if matches!(
                borsh::from_slice::<WirePayload>(payload_borsh).unwrap(),
                WirePayload::Propose(_)
            ) =>
            {
                Some((
                    *recipient,
                    types::MessageId(message_id.0),
                    payload_borsh.clone(),
                ))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        continuations(&initial),
        [] as [consensus_api::EngineEventBody; 0]
    );
    let start = std::time::Instant::now();
    let mut attempts = 0;
    let mut now = 1416;
    let mut previous_delay = 0;
    let mut bytes = 0;
    loop {
        let feedback = apply(
            engine.as_mut(),
            EngineEventBody::TransportFeedback {
                source_action_id: ActionId([3; 32]),
                recipient,
                message_id: Some(id),
                outcome: 3,
            },
            now,
        );
        let mut timers = continuations(&feedback);
        assert_eq!(timers.len(), 1);
        let deadline = feedback
            .action_intents
            .iter()
            .find_map(|intent| match intent {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::Timer {
                            timer:
                                types::TimerOperation::Schedule {
                                    timer_kind: 2,
                                    deadline_value_ms,
                                    ..
                                },
                        },
                    ..
                } => Some(*deadline_value_ms),
                _ => None,
            })
            .unwrap();
        let delay = deadline - now;
        assert!(delay > previous_delay);
        previous_delay = delay;
        if deadline >= 1504 {
            break;
        }
        now = deadline;
        let output = apply(engine.as_mut(), timers.remove(0), now);
        let payload = output
            .action_intents
            .iter()
            .find_map(|intent| match intent {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::SendPeer {
                            recipient: target,
                            message_id,
                            payload_borsh,
                            ..
                        },
                    ..
                } if *target == recipient && message_id.0 == id.0 => Some(payload_borsh.clone()),
                _ => None,
            })
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&previous, &payload));
        attempts += 1;
        bytes += payload.len();
        previous = payload;
    }
    eprintln!(
        "CPU_PROBE retry simulated_ms=100 attempts={attempts} fresh_buffers=0 payload_bytes={bytes} elapsed_us={}",
        start.elapsed().as_micros()
    );
    assert_eq!(attempts, 6);
    let vote = bundle
        .codec
        .authentication()
        .sign_vote(&keys[1], NodeId(2), 2, Hash32(bundle.codec.genesis_block.0))
        .unwrap();
    let received = apply(
        engine.as_mut(),
        peer_payload(&bundle, WirePayload::Vote(vote), 2),
        now + 1,
    );
    let mut timers = continuations(&received);
    assert_eq!(
        timers.len(),
        1,
        "new traffic preempts the delayed retry timer"
    );
    let output = apply(engine.as_mut(), timers.remove(0), now + 2);
    assert!(
        frames(&output)
            .iter()
            .any(|payload| matches!(payload, WirePayload::Vote(_)))
    );
}
