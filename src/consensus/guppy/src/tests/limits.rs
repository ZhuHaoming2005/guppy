use super::*;
use consensus_api::{
    AvailableObject, ConsensusEngine, EngineActionIntent, EngineTransition, WorkAuthorization,
};
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, AuthKind, BlockId, CanonicalActionBody,
    ConsensusPosition, ConsensusPositionKind, LocalWorkBody, ProtocolMessageCore,
    SyncObjectSelector, TxId, WorkRequestId, WorkSubject,
};

mod codec_validation;
mod console;
mod finalized_parent;
mod proposal_parts;
mod timing_budget;
mod validation_capacity;
mod wake;

#[test]
fn rejected_send_retries_exact_message_and_ack_retires_it() {
    let (mut engine, bundle, keys) = setup(4096);
    wake(engine.as_mut());
    tick(engine.as_mut(), 1000);
    let received = apply(
        engine.as_mut(),
        peer_vote(&bundle, &keys, 2, 1, Hash32(bundle.codec.genesis_block.0)),
        1050,
    );
    assert_eq!(sent(&received), [] as [Payload; 0]);
    let sent = tick(engine.as_mut(), 1050);
    let original = sent
        .action_intents
        .iter()
        .find(|intent| {
            matches!(
                intent,
                EngineActionIntent::Direct {
                    body: CanonicalActionBody::SendPeer { .. },
                    ..
                }
            )
        })
        .unwrap()
        .clone();
    let EngineActionIntent::Direct {
        body:
            CanonicalActionBody::SendPeer {
                recipient,
                message_id,
                ..
            },
        ..
    } = &original
    else {
        unreachable!()
    };
    let feedback = |outcome| EngineEventBody::TransportFeedback {
        source_action_id: ActionId([1; 32]),
        recipient: *recipient,
        message_id: Some(types::MessageId(message_id.0)),
        outcome,
    };
    let rejected = apply(engine.as_mut(), feedback(3), 1051);
    assert!(!rejected.action_intents.iter().any(|intent| matches!(
        intent,
        EngineActionIntent::Direct {
            body: CanonicalActionBody::SendPeer { .. },
            ..
        }
    )));
    let retry = tick(engine.as_mut(), 1052);
    assert!(retry.action_intents.contains(&original));
    apply(engine.as_mut(), feedback(1), 1053);
    assert!(
        !tick(engine.as_mut(), 1054)
            .action_intents
            .contains(&original)
    );
}

#[test]
fn broadcast_reuses_core_and_payload_across_all_recipients() {
    let (mut engine, bundle, keys) = setup(4096);
    wake(engine.as_mut());
    tick(engine.as_mut(), 1000);
    let received = apply(
        engine.as_mut(),
        peer_vote(&bundle, &keys, 2, 1, Hash32(bundle.codec.genesis_block.0)),
        1050,
    );
    assert_eq!(sent(&received), [] as [Payload; 0]);
    let transition = tick(engine.as_mut(), 1050);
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
    assert_eq!(sends.len(), 3);
    assert!(
        sends
            .iter()
            .all(|(core, payload)| std::sync::Arc::ptr_eq(core, sends[0].0)
                && std::sync::Arc::ptr_eq(payload, sends[0].1))
    );
    assert!(bundle.codec.is_priority_payload(VOTE));
    assert!(bundle.codec.is_priority_payload(READY));
    assert!(!bundle.codec.is_priority_payload(PROPOSE));
}

fn setup(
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

fn peer_vote(
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
    member: u8,
    slot: u64,
    target: Hash32,
) -> EngineEventBody {
    let codec = bundle.codec();
    let sender = NodeId(u32::from(member));
    let vote = codec
        .authentication()
        .sign_vote(&keys[usize::from(member) - 1], sender, slot, target)
        .unwrap();
    peer_payload(bundle, WirePayload::Vote(vote), member)
}

#[allow(clippy::needless_pass_by_value)]
pub(super) fn peer_payload(
    bundle: &VerifierBundle,
    payload: WirePayload,
    member: u8,
) -> EngineEventBody {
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

fn sent(transition: &EngineTransition) -> Vec<Payload> {
    transition
        .action_intents
        .iter()
        .filter_map(|intent| match intent {
            EngineActionIntent::Direct {
                body: CanonicalActionBody::SendPeer { payload_borsh, .. },
                ..
            } => Some(borsh::from_slice(payload_borsh).unwrap()),
            _ => None,
        })
        .collect()
}

fn build(engine: &mut dyn ConsensusEngine, value: BlockValue, now: u64) -> Proposal {
    let transition = apply(
        engine,
        EngineEventBody::ProposalReady {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
            block_ref: ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32(value.block_id.0),
            },
            block_value: value,
        },
        now,
    );
    sent(&transition)
        .into_iter()
        .find_map(|p| match p {
            Payload::Propose(p) => Some(p),
            _ => None,
        })
        .unwrap()
}

#[test]
fn payload_floor_requires_one_complete_partition() {
    let (mut context, _) = fixture();
    // 449-byte partition base and one 140-byte vote must fit in every frame.
    for maximum in [441, 512, 588] {
        context
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes = maximum;
        let error = VerifierBundle::derive_manifest_catalog_hashes(&context).unwrap_err();
        assert!(
            error.to_string().contains("requires at least 589 bytes"),
            "{error}"
        );
    }
}

#[test]
fn minimum_payload_capacity_emits_all_committee_votes_in_slot_four() {
    let (mut engine, bundle, keys) = setup(1001);
    wake(&mut *engine);
    tick(&mut *engine, 1000);
    let b1 = build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([11; 32]),
            parent_block_id: bundle.codec.genesis_block,
            height: 1,
        },
        1015,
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
        1215,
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
    tick(&mut *engine, 1401);
    let b3 = build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([13; 32]),
            parent_block_id: b2.value.block_id,
            height: 3,
        },
        1415,
    )
    .block;
    tick(&mut *engine, 1501);
    tick(&mut *engine, 1601);
    let proposal = build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([14; 32]),
            parent_block_id: b3.value.block_id,
            height: 4,
        },
        1615,
    );
    assert_eq!(proposal.evidence.len(), 4);
    assert_eq!(
        proposal
            .evidence
            .iter()
            .map(|v| v.sender)
            .collect::<Vec<_>>(),
        vec![NodeId(1), NodeId(2), NodeId(3), NodeId(4)]
    );
    assert!(
        proposal
            .evidence
            .iter()
            .all(|v| v.target == id2 && v.slot == 2)
    );
    let bytes = borsh::to_vec(&Payload::Propose(proposal)).unwrap();
    assert_eq!(bytes.len(), 1001);
    assert_eq!(
        bundle
            .codec
            .strict_decode_and_reencode_payload(PROPOSE, &bytes)
            .unwrap(),
        bytes
    );
}

fn pending_fetch(
    engine: &mut dyn ConsensusEngine,
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
    target: Hash32,
) -> (WorkAuthorization, NodeId) {
    apply(engine, peer_vote(bundle, keys, 2, 1, target), 800);
    wake(engine);
    let transition = tick(engine, 1000);
    let authorization = engine
        .active_work_authorizations()
        .into_iter()
        .find(|a| a.subject == WorkSubject::Object { object_id: target })
        .unwrap();
    let recipient = transition
        .action_intents
        .iter()
        .find_map(|i| match i {
            EngineActionIntent::Direct {
                body: CanonicalActionBody::Sync { recipient, .. },
                ..
            } => Some(*recipient),
            _ => None,
        })
        .unwrap();
    (authorization, recipient)
}

#[test]
fn delayed_fetch_response_keeps_authorization_and_resumes_waiting_vote() {
    // The original 25 ms retry invalidated both responses. The second response
    // arrives in the last allowed millisecond, after another callback there.
    for response_at in [1040, 1215] {
        let (mut engine, bundle, keys) = setup(1 << 20);
        let block = bundle
            .codec
            .authentication
            .sign_block(
                &keys[1],
                NodeId(2),
                1,
                Hash32(bundle.codec.genesis_block.0),
                BlockValue {
                    block_id: BlockId([88; 32]),
                    parent_block_id: bundle.codec.genesis_block,
                    height: 1,
                },
            )
            .unwrap();
        let target = Authentication::block_id(&block).unwrap();
        let (authorization, _) = pending_fetch(&mut *engine, &bundle, &keys, target);
        tick(&mut *engine, 1025);
        if response_at > 1101 {
            tick(&mut *engine, 1101);
        }
        tick(&mut *engine, response_at);
        assert!(engine.active_work_authorizations().contains(&authorization));
        let transition = apply(
            &mut *engine,
            EngineEventBody::DataAvailable {
                work_request_id: WorkRequestId([1; 32]),
                source_action_id: ActionId([1; 32]),
                selector: SyncObjectSelector::ProtocolObject {
                    protocol_object_kind: BLOCK,
                    object_id: target,
                },
                source_kind: 1,
                recovery_session_id: None,
                objects: vec![AvailableObject {
                    object_ref: ActionObjectRef {
                        object_kind: ActionObjectKind::ProtocolObject,
                        object_id: target,
                    },
                    canonical_bytes: borsh::to_vec(&block).unwrap(),
                }]
                .into(),
            },
            response_at,
        );
        assert!(!engine.active_work_authorizations().contains(&authorization));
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
            .expect("fetched block must reach application validation");
        let resumed = apply(
            &mut *engine,
            EngineEventBody::ValidationCompleted {
                work_request_id: WorkRequestId([2; 32]),
                source_action_id: ActionId([2; 32]),
                class,
                subject,
                authorization_digest,
                outcome: 1,
                block_value: Some(block.value),
            },
            response_at,
        );
        assert!(
            sent(&resumed).iter().any(
                |p| matches!(p, Payload::Vote(v) if v.sender == NodeId(2) && v.target == target)
            )
        );
    }
}

#[test]
fn unavailable_fetch_rotates_after_response_window_and_renews_full_budget() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    let target = Hash32([88; 32]);
    let (mut authorization, mut recipient) = pending_fetch(&mut *engine, &bundle, &keys, target);
    for (deadline, retry_at) in [(1101, 1216), (1301, 1432)] {
        tick(&mut *engine, deadline);
        tick(&mut *engine, retry_at - 1);
        assert!(engine.active_work_authorizations().contains(&authorization));
        let transition = tick(&mut *engine, retry_at);
        assert!(!engine.active_work_authorizations().contains(&authorization));
        let replacement = transition
            .action_intents
            .iter()
            .filter_map(|i| match i {
                EngineActionIntent::Direct {
                    body:
                        CanonicalActionBody::Sync {
                            recipient,
                            subject,
                            authorization_digest,
                            class,
                            ..
                        },
                    ..
                } if subject == &authorization.subject => Some((
                    *recipient,
                    WorkAuthorization {
                        class: *class,
                        subject: subject.clone(),
                        authorization_digest: *authorization_digest,
                    },
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(replacement.len(), 1);
        assert_ne!(replacement[0].0, recipient);
        (recipient, authorization) = replacement.into_iter().next().unwrap();
        assert!(engine.active_work_authorizations().contains(&authorization));
    }
}

fn pending_proposal_fetch(
    engine: &mut dyn ConsensusEngine,
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
) -> (Block, Block) {
    wake(engine);
    for now in [1000, 1001, 1101, 1201, 1301, 1401, 1501, 1601] {
        tick(engine, now);
    }
    let auth = &bundle.codec.authentication;
    let genesis = bundle.codec.genesis_block;
    let target = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(genesis.0),
            BlockValue {
                block_id: BlockId([91; 32]),
                parent_block_id: genesis,
                height: 1,
            },
        )
        .unwrap();
    let missing = Authentication::block_id(&target).unwrap();
    let vote = auth.sign_vote(&keys[1], NodeId(2), 2, missing).unwrap();
    let block = auth
        .sign_block(
            &keys[1],
            NodeId(2),
            4,
            Hash32(genesis.0),
            BlockValue {
                block_id: BlockId([92; 32]),
                parent_block_id: genesis,
                height: 1,
            },
        )
        .unwrap();
    let proposal = auth
        .sign_proposal(&keys[1], block.clone(), vec![vote])
        .unwrap();
    let t = apply(
        engine,
        peer_payload(bundle, WirePayload::Propose(proposal), 2),
        1602,
    );
    proposal_parts::validate(engine, &t, &block.value, 1603);
    (block, target)
}

#[test]
fn expired_proposal_retires_its_fetch_without_a_response() {
    let (mut engine, bundle, keys) = setup(1001);
    let (_, target) = pending_proposal_fetch(&mut *engine, &bundle, &keys);
    let missing = Authentication::block_id(&target).unwrap();
    let live = Hash32([93; 32]);
    apply(&mut *engine, peer_vote(&bundle, &keys, 3, 4, live), 1604);
    let has_fetch = |engine: &dyn ConsensusEngine, id| {
        engine
            .active_work_authorizations()
            .iter()
            .any(|a| a.subject == WorkSubject::Object { object_id: id })
    };
    assert!(has_fetch(&*engine, missing));
    assert!(has_fetch(&*engine, live));
    tick(&mut *engine, 1700);
    assert!(has_fetch(&*engine, missing));
    // Expired suspended receptions retire at the next logical protocol turn.
    tick(&mut *engine, 1701);
    let before = engine.active_work_authorizations();
    assert!(
        engine
            .on_event_with_timing(
                event(EngineEventBody::TransactionAvailable {
                    tx_id: TxId([1; 32])
                }),
                timing(1801),
                &mut |_, _| false,
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(engine.active_work_authorizations(), before);
    for now in (1801..=2501).step_by(100) {
        let t = tick(&mut *engine, now);
        assert!(!has_fetch(&*engine, missing));
        assert!(has_fetch(&*engine, live));
        assert!(!t.action_intents.iter().any(|intent| matches!(
            intent,
            EngineActionIntent::Direct {
                body: CanonicalActionBody::Sync {
                    selector: SyncObjectSelector::ProtocolObject { object_id, .. }, ..
                }, ..
            } if *object_id == missing
        )));
    }
}

#[test]
fn queued_vote_keeps_its_fetch_authorization_across_expired_proposal_retirement() {
    for response_while_queued in [false, true] {
        let (mut engine, bundle, keys) = setup(1001);
        let (block, target) = pending_proposal_fetch(&mut *engine, &bundle, &keys);
        let missing = Authentication::block_id(&target).unwrap();
        let original = engine
            .active_work_authorizations()
            .into_iter()
            .find(|a| a.subject == WorkSubject::Object { object_id: missing })
            .unwrap();
        let mut pending = timing(1701);
        pending.ingress_closed_through_unix_ms = Some(1697);
        engine
            .on_event_with_timing(
                event(peer_vote(&bundle, &keys, 3, 4, missing)),
                pending,
                &mut |_, _| true,
            )
            .unwrap()
            .unwrap();
        let mut reordered = timing(1702);
        reordered.received_unix_ms = 1698;
        reordered.ingress_closed_through_unix_ms = Some(1697);
        let body = event(peer_payload(&bundle, WirePayload::Block(block), 2));
        assert!(
            engine
                .on_event_with_timing(body.clone(), reordered, &mut |_, _| false)
                .unwrap()
                .is_none()
        );
        assert!(engine.active_work_authorizations().contains(&original));
        engine
            .on_event_with_timing(body, reordered, &mut |_, _| true)
            .unwrap()
            .unwrap();
        assert!(engine.active_work_authorizations().contains(&original));
        if response_while_queued {
            let mut response = timing(1702);
            response.ingress_closed_through_unix_ms = Some(1697);
            engine
                .on_event_with_timing(
                    event(proposal_parts::fetched_block(missing, &target)),
                    response,
                    &mut |_, _| true,
                )
                .unwrap()
                .unwrap();
            assert!(
                !engine
                    .active_work_authorizations()
                    .iter()
                    .any(|a| a.subject == original.subject)
            );
        }
        tick(&mut *engine, 1703);
        if response_while_queued {
            assert!(
                !engine
                    .active_work_authorizations()
                    .iter()
                    .any(|a| a.subject == original.subject)
            );
        } else {
            assert!(engine.active_work_authorizations().contains(&original));
        }
    }
}

#[test]
fn fetch_clock_allowance_must_fit_validated_parameters() {
    let (context, _) = fixture();
    let mut params: Params = context.manifest.protocol_config.decode_params().unwrap();
    params.delta_ms = u64::MAX / 2;
    assert!(params.delta_ms.checked_mul(2).is_some());
    assert!(params.validate_for(4, 1, 1).is_err());
}

#[test]
fn verified_frame_reuse_rechecks_changed_envelopes_and_payloads() {
    let (_, bundle, keys) = setup(822);
    let EngineEventBody::PeerMessage {
        message_id,
        core,
        payload_borsh,
        verified_auth_tag,
        ..
    } = peer_vote(&bundle, &keys, 2, 1, Hash32(bundle.codec.genesis_block.0))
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
    assert!(std::sync::Arc::ptr_eq(
        &verified,
        &bundle.codec.authenticate_message(&message, None).unwrap()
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
        &verified,
        &bundle.codec.authenticate_message(&message, None).unwrap()
    ));
}
