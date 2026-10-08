use super::proposal_parts::{frames, validate};
use super::*;

fn block(
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
    slot: u64,
    tag: u8,
    parent: Option<&Block>,
) -> Block {
    let (parent_id, parent_value, height) = parent.map_or(
        (
            Hash32(bundle.codec.genesis_block.0),
            bundle.codec.genesis_block,
            1,
        ),
        |b| {
            (
                Authentication::block_id(b).unwrap(),
                b.value.block_id,
                b.value.height + 1,
            )
        },
    );
    bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            slot,
            parent_id,
            BlockValue {
                block_id: BlockId([tag; 32]),
                parent_block_id: parent_value,
                height,
            },
        )
        .unwrap()
}

fn build_parent(t: &EngineTransition) -> Option<BlockId> {
    t.action_intents.iter().find_map(|i| match i {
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
fn unavailable_validation_releases_timed_drain_without_losing_its_authorization() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    wake(&mut *engine);
    tick(&mut *engine, 1000);
    let missing = block(&bundle, &keys, 1, 222, None);
    let request = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(missing.clone()), 2),
        1050,
    );
    let authorization = engine
        .active_work_authorizations()
        .into_iter()
        .find(|a| {
            a.subject
                == WorkSubject::Block {
                    block_id: missing.value.block_id,
                }
        })
        .unwrap();
    assert!(build_parent(&tick(&mut *engine, 1101)).is_none());
    let availability = |available, digest| {
        event(EngineEventBody::ValidationAvailability {
            work_request_id: WorkRequestId([2; 32]),
            source_action_id: ActionId([2; 32]),
            class: authorization.class,
            subject: authorization.subject.clone(),
            authorization_digest: digest,
            available,
        })
    };
    // Another action's notification cannot release the pending turn.
    engine
        .on_event_with_timing(
            availability(false, Hash32([88; 32])),
            timing(1102),
            &mut |_, _| true,
        )
        .unwrap();
    assert!(
        engine
            .on_event_with_timing(
                availability(false, authorization.authorization_digest),
                timing(1103),
                &mut |_, _| false
            )
            .unwrap()
            .is_none()
    );
    assert!(engine.active_work_authorizations().contains(&authorization));
    engine
        .on_event_with_timing(
            availability(false, authorization.authorization_digest),
            timing(1103),
            &mut |_, _| true,
        )
        .unwrap();
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1104,
    );
    assert_eq!(
        build_parent(&tick(&mut *engine, 1201)),
        Some(bundle.codec.genesis_block)
    );
    assert!(engine.active_work_authorizations().contains(&authorization));
    // The same request can become executable later and then completes normally.
    engine
        .on_event_with_timing(
            availability(true, authorization.authorization_digest),
            timing(1250),
            &mut |_, _| true,
        )
        .unwrap();
    let voted = tick(&mut *engine, 1301);
    assert_eq!(sent(&voted), [] as [payload::Payload; 0]);
    validate(&mut *engine, &request, &missing.value, 1302);
    assert!(!engine.active_work_authorizations().contains(&authorization));
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1303,
    );
    assert_eq!(
        build_parent(&tick(&mut *engine, 1401)),
        Some(bundle.codec.genesis_block)
    );
}

fn resume(engine: &mut dyn ConsensusEngine, now: u64) {
    apply(
        engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        now,
    );
}

fn timed(
    engine: &mut dyn ConsensusEngine,
    body: EngineEventBody,
    received: u64,
    observed: u64,
    closed: Option<u64>,
) -> EngineTransition {
    engine
        .on_event_with_timing(
            event(body),
            EngineEventTiming {
                received_unix_ms: received,
                observed_unix_ms: observed,
                ingress_closed_through_unix_ms: closed,
            },
            &mut |_, _| true,
        )
        .unwrap()
        .unwrap()
}

fn timed_tick(engine: &mut dyn ConsensusEngine, now: u64, closed: Option<u64>) -> EngineTransition {
    timed(
        engine,
        EngineEventBody::TransactionAvailable {
            tx_id: TxId([1; 32]),
        },
        now,
        now,
        closed,
    )
}

fn ready_wake() -> (
    Box<dyn ConsensusEngine>,
    VerifierBundle,
    Vec<crypto::ThresholdSecretShare>,
    Block,
) {
    let (mut engine, bundle, keys) = setup(1 << 20);
    let a = block(&bundle, &keys, 3, 60, None);
    wake(&mut *engine);
    for now in [1000, 1101, 1201, 1301, 1401] {
        tick(&mut *engine, now);
    }
    let received = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(a.clone()), 2),
        1402,
    );
    validate(&mut *engine, &received, &a.value, 1403);
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        },
        1450,
    );
    for member in [3_u8, 4] {
        let ready = bundle
            .codec
            .authentication
            .sign_ready(
                &keys[usize::from(member) - 1],
                NodeId(u32::from(member)),
                3,
                Some(a.clone()),
            )
            .unwrap();
        apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Ready(ready), member),
            1601,
        );
    }
    // Keep fork choice on A without a quorum or an even-slot confirmation;
    // these cases isolate the READY denominator and ingress barrier.
    apply(
        &mut *engine,
        peer_vote(&bundle, &keys, 2, 4, Authentication::block_id(&a).unwrap()),
        1700,
    );
    resume(&mut *engine, 1700);
    (engine, bundle, keys, a)
}

fn application_fetch(t: &EngineTransition, id: BlockId) -> bool {
    t.action_intents.iter().any(|i| {
        matches!(i, EngineActionIntent::Direct {
        body: CanonicalActionBody::Sync { selector: SyncObjectSelector::Block { block_id }, .. }, ..
    } if *block_id == id)
    })
}

fn ready_continuing() -> (
    Box<dyn ConsensusEngine>,
    VerifierBundle,
    Vec<crypto::ThresholdSecretShare>,
    Block,
) {
    let (mut engine, bundle, keys) = setup(1 << 20);
    let a = block(&bundle, &keys, 3, 60, None);
    wake(&mut *engine);
    for now in [1000, 1101, 1201, 1301, 1401] {
        tick(&mut *engine, now);
    }
    let received = apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(a.clone()), 2),
        1402,
    );
    validate(&mut *engine, &received, &a.value, 1403);
    // Local node 1 broadcasts bottom; nodes 3 and 4 support A.
    tick(&mut *engine, 1501);
    tick(&mut *engine, 1601);
    for member in [3_u8, 4] {
        let ready = bundle
            .codec
            .authentication
            .sign_ready(
                &keys[usize::from(member) - 1],
                NodeId(u32::from(member)),
                3,
                Some(a.clone()),
            )
            .unwrap();
        apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Ready(ready), member),
            1602,
        );
    }
    apply(
        &mut *engine,
        peer_vote(&bundle, &keys, 2, 4, Authentication::block_id(&a).unwrap()),
        1700,
    );
    tick(&mut *engine, 1701);
    (engine, bundle, keys, a)
}

#[test]
fn ordinary_entry_counts_queued_ready_before_confirmation_in_both_dispatch_orders() {
    for timer_first in [false, true] {
        let (mut engine, bundle, keys, a) = ready_continuing();
        if timer_first {
            assert!(!application_fetch(
                &timed_tick(&mut *engine, 1801, Some(1798)),
                a.value.block_id
            ));
            assert_eq!(engine.status().current_view, Some(4));
        }
        let bottom = bundle
            .codec
            .authentication
            .sign_ready(&keys[1], NodeId(2), 3, None)
            .unwrap();
        let received = timed(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Ready(bottom), 2),
            1799,
            1801,
            Some(1798),
        );
        assert!(!application_fetch(&received, a.value.block_id));
        let entered = timed_tick(&mut *engine, 1802, Some(1801));
        assert_eq!(engine.status().current_view, Some(5));
        assert!(!application_fetch(&entered, a.value.block_id)); // 2/4 is not a majority.
    }
    let (mut control, _, _, a) = ready_continuing();
    assert!(application_fetch(
        &tick(&mut *control, 1801),
        a.value.block_id
    )); // 2/3 is.
}

#[test]
fn ordinary_entry_waits_for_validation_and_excludes_post_boundary_ready() {
    for equivocation in [false, true] {
        let (mut engine, bundle, keys, a) = ready_continuing();
        // Enabled validation must finish before choosing the unique winner.
        let b = block(&bundle, &keys, if equivocation { 3 } else { 1 }, 61, None);
        let pending = timed(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Block(b.clone()), 2),
            1799,
            1801,
            Some(1800),
        );
        assert!(!application_fetch(&pending, a.value.block_id));
        let bottom = bundle
            .codec
            .authentication
            .sign_ready(&keys[1], NodeId(2), 3, None)
            .unwrap();
        let later = timed(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Ready(bottom), 2),
            1802,
            1802,
            Some(1801),
        );
        assert!(!application_fetch(&later, a.value.block_id));
        let finished = validate(&mut *engine, &pending, &b.value, 1803);
        assert_eq!(
            application_fetch(&finished, a.value.block_id),
            !equivocation
        );
    }
}

#[test]
fn vote_deadline_drains_queued_equivocation_before_selecting_a_winner() {
    for equivocation in [false, true] {
        let (mut engine, bundle, keys) = setup(1 << 20);
        wake(&mut *engine);
        tick(&mut *engine, 1000);
        tick(&mut *engine, 1101);
        tick(&mut *engine, 1201);
        let a = block(&bundle, &keys, 2, 62, None);
        let proposal = bundle
            .codec
            .authentication
            .sign_proposal(&keys[1], a.clone(), Vec::new())
            .unwrap();
        let pending = apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Propose(proposal), 2),
            1202,
        );
        validate(&mut *engine, &pending, &a.value, 1203);
        if equivocation {
            let waiting = timed_tick(&mut *engine, 1301, Some(1298));
            assert!(
                !frames(&waiting)
                    .iter()
                    .any(|p| matches!(p, WirePayload::Vote(_)))
            );
            let b = block(&bundle, &keys, 2, 63, None);
            let pending = timed(
                &mut *engine,
                peer_payload(&bundle, WirePayload::Block(b.clone()), 2),
                1299,
                1302,
                Some(1301),
            );
            assert!(
                !frames(&pending)
                    .iter()
                    .any(|p| matches!(p, WirePayload::Vote(_)))
            );
            let finished = validate(&mut *engine, &pending, &b.value, 1303);
            assert!(frames(&finished).iter().any(|p| matches!(p, WirePayload::Vote(v) if v.target == Hash32(bundle.codec.genesis_block.0))));
            assert!(!frames(&finished).iter().any(|p| matches!(p, WirePayload::Vote(v) if v.target == Authentication::block_id(&a).unwrap())));
        } else {
            assert!(
                frames(&tick(&mut *engine, 1301))
                    .iter()
                    .any(|p| matches!(p, WirePayload::Vote(_)))
            );
        }
    }
}

#[test]
fn ordinary_ingress_close_rolls_back_and_over_budget_entry_defers_participation() {
    let (mut engine, _, _, a) = ready_continuing();
    timed_tick(&mut *engine, 1801, None);
    assert!(
        engine
            .on_event_with_timing(
                event(EngineEventBody::TransactionAvailable {
                    tx_id: TxId([1; 32])
                }),
                timing(1802),
                &mut |_, _| false
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(engine.status().current_view, Some(4));
    assert!(!application_fetch(
        &timed_tick(&mut *engine, 1803, None),
        a.value.block_id
    ));
    assert!(!application_fetch(
        &timed_tick(&mut *engine, 1901, None),
        a.value.block_id
    ));
    assert!(!engine.status().recovery_complete);
    timed_tick(&mut *engine, 2201, Some(2200));
    assert_eq!(engine.status().current_view, Some(7));
    assert!(engine.status().recovery_complete);
}

#[test]
fn wake_readiness_waits_for_odd_entry_ingress_and_validations() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    assert!(!engine.status().recovery_complete);
    wake(&mut *engine);
    assert!(!engine.status().recovery_complete);
    timed_tick(&mut *engine, 1000, None);
    assert!(!engine.status().recovery_complete);
    timed_tick(&mut *engine, 1001, Some(1000));
    assert!(engine.status().recovery_complete);
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        },
        1050,
    );
    assert!(!engine.status().recovery_complete);
    let a = block(&bundle, &keys, 1, 64, None);
    apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(a.clone()), 2),
        1200,
    );
    resume(&mut *engine, 1300);
    assert!(!engine.status().recovery_complete);
    let pending = tick(&mut *engine, 1400);
    assert!(!engine.status().recovery_complete);
    validate(&mut *engine, &pending, &a.value, 1401);
    assert!(engine.status().recovery_complete);
}

#[test]
fn queued_equivocation_precedes_wake_confirmation_even_if_timer_dispatches_first() {
    for timer_first in [false, true] {
        let (mut engine, bundle, keys, a) = ready_wake();
        let b = block(&bundle, &keys, 3, 61, None);
        if timer_first {
            let started = timed_tick(&mut *engine, 1800, Some(1798));
            assert!(!application_fetch(&started, a.value.block_id));
            assert!(started.action_intents.iter().any(|i| matches!(
                i,
                EngineActionIntent::Direct {
                    body: CanonicalActionBody::Timer {
                        timer: types::TimerOperation::Schedule {
                            timer_kind: 2,
                            deadline_value_ms: 1801,
                            ..
                        }
                    },
                    ..
                }
            )));
        }
        let received = timed(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Block(b.clone()), 2),
            1799,
            1800,
            Some(1800),
        );
        assert!(!application_fetch(&received, a.value.block_id));
        let completed = validate(&mut *engine, &received, &b.value, 1801);
        assert!(!application_fetch(&completed, a.value.block_id));
        let settled = tick(&mut *engine, 1802);
        assert!(!application_fetch(&settled, a.value.block_id));
        assert_eq!(engine.status().current_view, Some(5));
    }
}

#[test]
fn wake_ready_denominator_waits_for_entire_registered_ingress_prefix() {
    let (mut engine, bundle, keys, a) = ready_wake();
    let started = timed_tick(&mut *engine, 1800, Some(1798));
    assert!(!application_fetch(&started, a.value.block_id));
    for member in [1_u8, 2] {
        let ready = bundle
            .codec
            .authentication
            .sign_ready(
                &keys[usize::from(member) - 1],
                NodeId(u32::from(member)),
                3,
                None,
            )
            .unwrap();
        let received = timed(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Ready(ready), member),
            1799,
            1801,
            Some(1798),
        );
        assert!(!application_fetch(&received, a.value.block_id));
    }
    // Both bottom statements must enter the denominator before the 2/4 test.
    let drained = timed_tick(&mut *engine, 1802, Some(1801));
    assert!(!application_fetch(&drained, a.value.block_id));
    // Without those messages the same cached READY set legitimately confirms.
    let (mut control, _, _, a) = ready_wake();
    assert!(!application_fetch(
        &timed_tick(&mut *control, 1800, Some(1799)),
        a.value.block_id
    ));
    assert!(application_fetch(
        &timed_tick(&mut *control, 1801, Some(1800)),
        a.value.block_id
    ));
}

#[test]
fn denied_ingress_close_keeps_wake_pending_and_missing_prefix_times_out() {
    let (mut engine, _, _, a) = ready_wake();
    timed_tick(&mut *engine, 1800, None);
    assert!(
        engine
            .on_event_with_timing(
                event(EngineEventBody::TransactionAvailable {
                    tx_id: TxId([1; 32])
                }),
                timing(1801),
                &mut |_, _| false
            )
            .unwrap()
            .is_none()
    );
    assert!(!application_fetch(
        &timed_tick(&mut *engine, 1802, None),
        a.value.block_id
    ));
    let expired = timed_tick(&mut *engine, 1901, None);
    assert!(!application_fetch(&expired, a.value.block_id));
    let retried = timed_tick(&mut *engine, 2201, Some(2200));
    assert_eq!(engine.status().current_view, Some(7));
    assert!(!application_fetch(&retried, a.value.block_id));
}

#[test]
fn wake_publishes_build_only_after_parent_and_child_validations_complete() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    let parent = block(&bundle, &keys, 1, 50, None);
    let child = block(&bundle, &keys, 2, 51, Some(&parent));
    for b in [&child, &parent] {
        apply(
            &mut *engine,
            peer_payload(&bundle, WirePayload::Block(b.clone()), 2),
            1300,
        );
    }
    apply(
        &mut *engine,
        peer_vote(
            &bundle,
            &keys,
            3,
            2,
            Authentication::block_id(&child).unwrap(),
        ),
        1300,
    );
    resume(&mut *engine, 1301);
    let wake = tick(&mut *engine, 1400);
    assert_eq!(build_parent(&wake), None);
    let parent_done = validate(&mut *engine, &wake, &parent.value, 1401);
    assert_eq!(build_parent(&parent_done), None);
    let child_done = validate(&mut *engine, &parent_done, &child.value, 1402);
    assert_eq!(build_parent(&child_done), Some(child.value.block_id));
    assert_eq!(engine.status().current_view, Some(3));
    tick(&mut *engine, 1501);
}

#[test]
fn over_budget_wake_retains_validation_and_retries_at_future_odd_slot() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    let parent = block(&bundle, &keys, 1, 52, None);
    apply(
        &mut *engine,
        peer_payload(&bundle, WirePayload::Block(parent.clone()), 2),
        1300,
    );
    resume(&mut *engine, 1301);
    let wake = tick(&mut *engine, 1400);
    assert_eq!(build_parent(&wake), None);
    let authorization = engine.active_work_authorizations();
    assert_ne!(authorization, [] as [consensus_api::WorkAuthorization; 0]);
    let expired = tick(&mut *engine, 1501);
    assert_eq!(build_parent(&expired), None);
    assert_eq!(engine.active_work_authorizations(), authorization);
    let completed = validate(&mut *engine, &wake, &parent.value, 1502);
    assert_eq!(build_parent(&completed), None);
    assert_eq!(frames(&completed), [] as [wire_payload::WirePayload; 0]);
    assert_eq!(build_parent(&tick(&mut *engine, 1601)), None);
    let resumed = tick(&mut *engine, 1800);
    assert_eq!(engine.status().current_view, Some(5));
    assert!(build_parent(&resumed).is_some());
    assert!(
        frames(&resumed)
            .iter()
            .any(|p| matches!(p, WirePayload::Block(b) if b == &parent))
    );
}

#[test]
fn invalid_wrappers_reach_block_validation_but_cannot_vote_or_confirm() {
    for kind in [PROPOSE, READY, PROPOSAL_PART] {
        let (mut engine, bundle, keys) = setup(1 << 20);
        wake(&mut *engine);
        for now in [1000, 1101, 1201, 1301, 1401, 1501, 1601] {
            tick(&mut *engine, now);
        }
        let b = block(&bundle, &keys, if kind == READY { 3 } else { 4 }, 53, None);
        let payload = match kind {
            READY => {
                let mut ready = bundle
                    .codec
                    .authentication
                    .sign_ready(&keys[1], NodeId(2), 3, Some(b.clone()))
                    .unwrap();
                ready.signature[0] ^= 1;
                WirePayload::Ready(ready)
            }
            PROPOSAL_PART => {
                let vote = bundle
                    .codec
                    .authentication
                    .sign_vote(&keys[1], NodeId(2), 2, Hash32(bundle.codec.genesis_block.0))
                    .unwrap();
                let proposal = bundle
                    .codec
                    .authentication
                    .sign_proposal(&keys[1], b.clone(), vec![vote])
                    .unwrap();
                let mut part = ProposalPart {
                    block: b.clone(),
                    signature: proposal.signature,
                    evidence_count: 1,
                    offset: 0,
                    evidence: proposal.evidence,
                };
                part.evidence[0].signature[0] ^= 1;
                WirePayload::ProposalPart(part)
            }
            _ => {
                let mut proposal = bundle
                    .codec
                    .authentication
                    .sign_proposal(&keys[1], b.clone(), Vec::new())
                    .unwrap();
                proposal.signature[0] ^= 1;
                WirePayload::Propose(proposal)
            }
        };
        let bytes = borsh::to_vec(&payload).unwrap();
        bundle
            .codec
            .strict_decode_and_reencode_payload(kind, &bytes)
            .unwrap();
        let received = apply(&mut *engine, peer_payload(&bundle, payload, 2), 1602);
        let completed = validate(&mut *engine, &received, &b.value, 1603);
        assert!(
            frames(&completed)
                .iter()
                .any(|p| matches!(p, WirePayload::Block(block) if block == &b))
        );
        assert!(
            !frames(&tick(&mut *engine, 1701))
                .iter()
                .any(|p| matches!(p, WirePayload::Vote(_)))
        );
        let entered = tick(&mut *engine, 1801);
        assert!(
            !entered
                .action_intents
                .iter()
                .any(|i| matches!(i, EngineActionIntent::DeliveryLogical { .. }))
        );
    }
}

#[test]
fn block_fallback_preserves_envelope_signatures_domains_and_frame_bounds() {
    let (mut engine, bundle, keys) = setup(589);
    let b = block(&bundle, &keys, 1, 54, None);
    let mut proposal = bundle
        .codec
        .authentication
        .sign_proposal(&keys[1], b, Vec::new())
        .unwrap();
    proposal.signature[0] ^= 1;
    let payload = WirePayload::Propose(proposal.clone());
    let bytes = borsh::to_vec(&payload).unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(bundle.codec.decode_payload(PROPOSE, &trailing).is_err());
    trailing.resize(590, 0);
    assert!(bundle.codec.decode_payload(PROPOSE, &trailing).is_err());
    proposal.block.signature[0] ^= 1;
    assert!(
        bundle
            .codec
            .decode_payload(
                PROPOSE,
                &borsh::to_vec(&WirePayload::Propose(proposal)).unwrap()
            )
            .is_err()
    );
    for foreign_domain in [false, true] {
        let mut body = peer_payload(&bundle, payload.clone(), 2);
        if let EngineEventBody::PeerMessage {
            core,
            verified_auth_tag,
            ..
        } = &mut body
        {
            if foreign_domain {
                core.epoch = Epoch(2);
            } else {
                verified_auth_tag[0] ^= 1;
            }
        }
        assert!(
            engine
                .on_event_with_timing(event(body), timing(900), &mut |_, _| true)
                .is_err()
        );
        assert_eq!(
            engine.active_work_authorizations(),
            [] as [consensus_api::WorkAuthorization; 0]
        );
    }
    let mut vote = bundle
        .codec
        .authentication
        .sign_vote(&keys[1], NodeId(2), 1, Hash32(bundle.codec.genesis_block.0))
        .unwrap();
    vote.signature[0] ^= 1;
    assert!(
        bundle
            .codec
            .decode_payload(VOTE, &borsh::to_vec(&WirePayload::Vote(vote)).unwrap())
            .is_err()
    );
    let mut ready = bundle
        .codec
        .authentication
        .sign_ready(&keys[1], NodeId(2), 1, None)
        .unwrap();
    ready.signature[0] ^= 1;
    assert!(
        bundle
            .codec
            .decode_payload(READY, &borsh::to_vec(&WirePayload::Ready(ready)).unwrap())
            .is_err()
    );
}
