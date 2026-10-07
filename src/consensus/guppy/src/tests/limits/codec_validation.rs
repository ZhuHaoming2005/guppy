use super::*;

#[test]
fn proposal_measurement_uses_slot_boundary_for_complete_and_partitioned_proposals() {
    let (_, bundle, keys) = setup(1001);
    let event = peer_vote(&bundle, &keys, 1, 2, Hash32([8; 32]));
    let EngineEventBody::PeerMessage { mut core, .. } = event else {
        unreachable!()
    };
    for kind in [PROPOSE, PROPOSAL_PART, BLOCK] {
        core.payload_kind = kind;
        assert_eq!(
            bundle.codec.proposal_start_unix_ms(&core),
            bundle.codec.params.boundary(2)
        );
    }
    core.payload_kind = VOTE;
    assert_eq!(bundle.codec.proposal_start_unix_ms(&core), None);
    core.payload_kind = PROPOSE;
    core.consensus_position.index = 0;
    assert_eq!(bundle.codec.proposal_start_unix_ms(&core), None);
}

#[test]
fn warm_signature_cache_preserves_membership_coordinates_signatures_and_domains() {
    let (_, bundle, keys) = setup(1001);
    let auth = bundle.codec.authentication();
    let vote = auth
        .sign_vote(&keys[0], NodeId(1), 2, Hash32([8; 32]))
        .unwrap();
    auth.clone().verify_vote(&vote).unwrap();
    for changed in [
        Vote {
            sender: NodeId(2),
            ..vote.clone()
        },
        Vote {
            sender: NodeId(5),
            ..vote.clone()
        },
        Vote {
            slot: 3,
            ..vote.clone()
        },
        Vote {
            slot: 0,
            ..vote.clone()
        },
        Vote {
            target: Hash32([9; 32]),
            ..vote.clone()
        },
        Vote {
            target: Hash32::ZERO,
            ..vote.clone()
        },
        Vote {
            signature: [0; 96],
            ..vote.clone()
        },
    ] {
        assert!(auth.verify_vote(&changed).is_err());
        assert!(auth.verify_vote(&changed).is_err());
        auth.verify_vote(&vote).unwrap();
    }
    let params = &bundle.codec.params;
    let foreign =
        Authentication::new(Hash32([77; 32]), auth.members().to_vec(), params, 1).unwrap();
    assert!(foreign.verify_vote(&vote).is_err());
    let (public, _) = crypto::generate_threshold_keys(4, 3).unwrap();
    let mut other_keys = params.clone();
    other_keys.threshold_public_keys = public;
    let foreign = Authentication::new(
        bundle.codec.genesis_hash,
        auth.members().to_vec(),
        &other_keys,
        1,
    )
    .unwrap();
    assert!(foreign.verify_vote(&vote).is_err());
}

#[test]
fn fused_transport_validation_matches_fallback_for_valid_and_invalid_frames() {
    let (_, bundle, keys) = setup(589);
    let auth = bundle.codec.authentication();
    let block = auth
        .sign_block(
            &keys[0],
            NodeId(1),
            2,
            Hash32(bundle.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([8; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    let proposal = auth
        .sign_proposal(&keys[0], block.clone(), Vec::new())
        .unwrap();
    let vote = auth
        .sign_vote(
            &keys[0],
            NodeId(1),
            2,
            Authentication::block_id(&block).unwrap(),
        )
        .unwrap();
    let ready = auth.sign_ready(&keys[0], NodeId(1), 1, None).unwrap();
    let mut invalid_proposal = proposal.clone();
    invalid_proposal.signature = [0; 96]; // The independent block must remain available.
    let mut invalid_block = block.clone();
    invalid_block.pi = [0; 96];
    let part_block = auth
        .sign_block(
            &keys[0],
            NodeId(1),
            4,
            Authentication::block_id(&block).unwrap(),
            BlockValue {
                block_id: BlockId([9; 32]),
                parent_block_id: block.value.block_id,
                height: 2,
            },
        )
        .unwrap();
    let payloads = [
        WirePayload::Block(block),
        WirePayload::Vote(vote.clone()),
        WirePayload::Ready(ready),
        WirePayload::Propose(proposal),
        WirePayload::Propose(invalid_proposal),
        WirePayload::Block(invalid_block),
        WirePayload::Vote(Vote {
            signature: [0; 96],
            ..vote.clone()
        }),
        WirePayload::ProposalPart(ProposalPart {
            block: part_block,
            signature: [0; 96],
            evidence_count: 2,
            offset: 0,
            evidence: vec![vote],
        }),
    ];
    for payload in payloads {
        let EngineEventBody::PeerMessage {
            core,
            payload_borsh,
            ..
        } = peer_payload(&bundle, payload, 1)
        else {
            unreachable!()
        };
        assert_eq!(
            bundle.codec.sidecar_policy(&core, &payload_borsh).unwrap(),
            consensus_api::SidecarPolicy::Omit
        );
        let mut foreign = core.clone();
        foreign.genesis_hash = Hash32([77; 32]);
        let mut wrong_sender = core.clone();
        wrong_sender.sender = NodeId(2);
        let mut wrong_slot = core.clone();
        wrong_slot.consensus_position.index += 1;
        let mut wrong_kind = core.clone();
        wrong_kind.payload_kind = 99;
        let mut wrong_hash = core.clone();
        wrong_hash.payload_hash = Hash32::ZERO;
        let mut trailing = payload_borsh.to_vec();
        trailing.push(0);
        for bytes in [
            payload_borsh.as_ref(),
            &trailing,
            &payload_borsh[..payload_borsh.len() - 1],
        ] {
            for core in [
                &core,
                &foreign,
                &wrong_sender,
                &wrong_slot,
                &wrong_kind,
                &wrong_hash,
            ] {
                for refs in [false, true] {
                    assert_eq!(
                        bundle
                            .codec
                            .validate_authenticated_payload(core, bytes, refs),
                        consensus_api::validate_authenticated_payload_fallback(
                            &*bundle.codec,
                            core,
                            bytes,
                            refs
                        )
                    );
                }
            }
        }
    }
}
