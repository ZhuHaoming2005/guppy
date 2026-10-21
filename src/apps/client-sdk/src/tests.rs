// Synthetic policy contracts exercise the SDK independently of protocol engines.
use super::*;
use ::crypto::{
    Ed25519KeyPair, ancestry_path_digest, block_id, decision_identity, delivery_id,
    membership_hash, protocol_manifest_hash, receipt_signature_digest, state_root, tx_root,
};
use types::*;

fn test_semantics(protocol_id: ProtocolId) -> ProtocolSemantics {
    ProtocolSemantics {
        protocol_id,
        capability: CapabilityCore {
            protocol_message_auth_bits: 0x0001,
            lifecycle_mode_bits: 0x0005,
            scheduler_kind: SchedulerKind::Relative,
            sync_mode_bits: 0x0007,
            client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
        },
    }
}

fn fixture() -> (TrustedGenesis, Vec<Ed25519KeyPair>) {
    let keys: Vec<_> = (1_u8..=4)
        .map(|seed| Ed25519KeyPair::from_seed([seed; 32]).unwrap())
        .collect();
    let chain_id = ChainId([7; 32]);
    let committee = Committee {
        chain_id,
        epoch: Epoch(1),
        members: keys
            .iter()
            .enumerate()
            .map(|(index, key)| Member {
                node_id: NodeId(u32::try_from(index + 1).unwrap()),
                ed25519_public_key: key.public_key(),
                x25519_public_key: X25519PublicKey([u8::try_from(index + 1).unwrap(); 32]),
            })
            .collect(),
    };
    let manifest = ConsensusManifest {
        protocol_id: ProtocolId(101),
        epoch: Epoch(1),
        expected_n: 4,
        fault_bound_f: 1,
        sleep_bound_s: 0,
        payload_catalog_hash: Hash32([8; 32]),
        protocol_config: ProtocolConfig::from_params(&0_u8).unwrap(),
    };
    let initial_accounts = Vec::new();
    let genesis = GenesisCore {
        chain_id,
        membership_hash: membership_hash(&committee).unwrap(),
        protocol_manifest_hash: protocol_manifest_hash(&manifest).unwrap(),
        initial_state_root: state_root(&initial_accounts).unwrap(),
        initial_accounts,
        consensus_critical_limits: ConsensusCriticalLimits {
            max_tx_bytes: 4_096,
            max_memo_bytes: 256,
            max_transactions_per_block: 100,
            max_block_bytes: 1_048_576,
            max_tx_lifetime_blocks: 1_000,
            max_certificate_signers: 4,
            max_protocol_payload_bytes: 1_048_576,
            max_sync_object_bytes: 4_194_304,
            max_sync_session_bytes: 8_388_608,
            max_sync_chunk_bytes: 65_536,
            max_recovery_manifest_entries: 128,
        },
    };
    (
        TrustedGenesis::new(GenesisContext {
            genesis,
            committee,
            manifest,
        })
        .unwrap(),
        keys,
    )
}

fn test_policy(trust: TrustedGenesis, mode: ClientSafetyMode) -> TrustedReceiptPolicy {
    let semantics = test_semantics(trust.context().manifest.protocol_id);
    TrustedReceiptPolicy::new_with_semantics(trust, mode, semantics).unwrap()
}

fn signed_receipt(
    trust: &TrustedGenesis,
    key: &Ed25519KeyPair,
    signer: NodeId,
) -> (ReplicaFinalizedReceipt, DecisionEvidence) {
    let tx_root = tx_root(&[]).unwrap();
    let header = BlockHeader {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        epoch: 1,
        height: 1,
        parent_block_id: BlockId([3; 32]),
        tx_count: 1,
        tx_root,
        state_root: Hash32([4; 32]),
        body_bytes: 4,
    };
    let block_id = block_id(&header).unwrap();
    let position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Slot,
        instance: 0,
        index: 1,
    };
    let decision = VerifiedDecisionCore {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        protocol_id: ProtocolId(101),
        epoch: Epoch(1),
        membership_hash: trust.context().genesis.membership_hash,
        consensus_position: position.clone(),
        decision_value: DecisionValue::Block(BlockValue {
            block_id,
            parent_block_id: header.parent_block_id,
            height: 1,
        }),
    };
    let evidence = DecisionEvidence {
        verified_decision_core: decision.clone(),
        logical_ancestry_headers: vec![header],
    };
    let evidence_id = validate_decision_evidence(&evidence).unwrap();
    let delivery = DeliveryCore {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        protocol_id: ProtocolId(101),
        epoch: Epoch(1),
        membership_hash: trust.context().genesis.membership_hash,
        consensus_position: position.clone(),
        decision_identity: decision_identity(&decision).unwrap(),
        decision_offset: 0,
        delivered_value: decision.decision_value.clone(),
    };
    let match_core = ReceiptMatchCore {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        membership_hash: trust.context().genesis.membership_hash,
        tx_id: TxId([5; 32]),
        block_id,
        block_height: 1,
        tx_index: 0,
        execution_result_code: 0,
        execution_result_digest: Hash32([6; 32]),
        state_root: Hash32([4; 32]),
        protocol_id: ProtocolId(101),
        epoch: Epoch(1),
    };
    let reference = FinalityReferenceCore {
        consensus_position: position,
        decision_identity: delivery.decision_identity,
        delivery_id: delivery_id(&delivery).unwrap(),
        decision_evidence_id: evidence_id,
        ancestry_path_digest: ancestry_path_digest(&[block_id]).unwrap(),
    };
    let signature_digest =
        receipt_signature_digest(receipt_match_digest(&match_core).unwrap(), &reference).unwrap();
    (
        ReplicaFinalizedReceipt {
            match_core,
            finality_reference: reference,
            signer,
            signature: key.sign(signature_digest.as_bytes()),
            evidence_bundle: FinalityEvidenceBundle {
                delivery_core: delivery,
                decision_evidence_id: evidence_id,
                delivery_ancestry_index: Some(0),
            },
            diagnostic_ledger_revision: 1,
        },
        evidence,
    )
}

#[test]
fn trust_bundle_rejects_cross_object_tampering() {
    let (trust, _) = fixture();
    let mut context = trust.context().clone();
    context.genesis.membership_hash = Hash32([99; 32]);
    assert!(TrustedGenesis::new(context).is_err());
}

#[test]
fn verified_policy_requires_f_plus_one_matching_signers() {
    let (trust, keys) = fixture();
    let (first, evidence) = signed_receipt(&trust, &keys[0], NodeId(1));
    let (second, second_evidence) = signed_receipt(&trust, &keys[1], NodeId(2));
    assert_eq!(evidence, second_evidence);
    let policy = test_policy(trust.clone(), ClientSafetyMode::Verified);
    let pending = policy
        .evaluate_detailed(&ResolvedReceiptSet {
            receipts: vec![first.clone()],
            decision_evidence_objects: vec![evidence.clone()],
        })
        .unwrap();
    assert!(matches!(
        pending.result,
        ClientAcceptanceResult::Pending {
            distinct_valid_signers: 1,
            required: 2
        }
    ));

    let accepted = policy
        .evaluate_detailed(&ResolvedReceiptSet {
            receipts: vec![first, second],
            decision_evidence_objects: vec![evidence],
        })
        .unwrap();
    assert!(matches!(
        accepted.result,
        ClientAcceptanceResult::Accepted {
            distinct_signers: 2,
            ..
        }
    ));
}

#[test]
fn invalid_signature_is_ignored_without_poisoning_valid_receipts() {
    let (trust, keys) = fixture();
    let (first, evidence) = signed_receipt(&trust, &keys[0], NodeId(1));
    let (mut second, _) = signed_receipt(&trust, &keys[1], NodeId(2));
    second.signature.0[0] ^= 1;
    let report = test_policy(trust, ClientSafetyMode::Verified)
        .evaluate_detailed(&ResolvedReceiptSet {
            receipts: vec![first, second],
            decision_evidence_objects: vec![evidence],
        })
        .unwrap();
    assert_eq!(report.valid_receipts, 1);
    assert_eq!(report.invalid_receipts, 1);
    assert!(matches!(
        report.result,
        ClientAcceptanceResult::Pending { .. }
    ));
}

#[test]
fn candidate_groups_preserve_selection_and_count_each_signer_once() {
    let (trust, keys) = fixture();
    let (first, evidence) = signed_receipt(&trust, &keys[0], NodeId(1));
    let (second, _) = signed_receipt(&trust, &keys[1], NodeId(2));
    let mut bad_signature = first.clone();
    bad_signature.signature.0[0] ^= 1;
    let mut bad_projection = first.clone();
    bad_projection.evidence_bundle.delivery_ancestry_index = None;
    let mut unknown = first.clone();
    unknown.signer = NodeId(99);
    let mut groups = [
        vec![bad_signature.clone(), bad_projection, first.clone(), first],
        vec![second.clone(), second],
        vec![unknown.clone(), unknown],
    ];
    let policy = test_policy(trust.clone(), ClientSafetyMode::Verified);

    // Select the first base-valid receipt, retaining one invalid fallback for diagnostics.
    let selected = groups
        .iter()
        .map(|candidates| {
            candidates
                .iter()
                .find(|receipt| {
                    trust.committee().members.iter().any(|member| {
                        member.node_id == receipt.signer
                            && validate_replica_receipt(receipt, &evidence, member).is_ok()
                    })
                })
                .unwrap_or(&candidates[0])
                .clone()
        })
        .collect();
    let expected = policy
        .evaluate_detailed(&ResolvedReceiptSet {
            receipts: selected,
            decision_evidence_objects: vec![evidence.clone()],
        })
        .unwrap();
    let report = policy
        .evaluate_candidate_groups(groups.iter().map(Vec::as_slice), std::iter::once(&evidence))
        .unwrap();
    assert_eq!(report, expected);
    assert_eq!(report.valid_receipts, 2);
    assert_eq!(report.invalid_receipts, 1);

    groups[0] = vec![bad_signature.clone(), bad_signature];
    let report = policy
        .evaluate_candidate_groups(groups.iter().map(Vec::as_slice), std::iter::once(&evidence))
        .unwrap();
    assert_eq!(report.valid_receipts, 1);
    assert_eq!(report.invalid_receipts, 2);
    assert!(matches!(
        report.result,
        ClientAcceptanceResult::Pending {
            distinct_valid_signers: 1,
            required: 2,
        }
    ));
}

#[test]
fn strict_receipt_sets_and_candidate_groups_reject_ambiguous_keys() {
    let (trust, keys) = fixture();
    let (first, evidence) = signed_receipt(&trust, &keys[0], NodeId(1));
    let (second, _) = signed_receipt(&trust, &keys[1], NodeId(2));
    let policy = test_policy(trust, ClientSafetyMode::Verified);
    for receipts in [
        vec![first.clone(), first.clone()],
        vec![second.clone(), first.clone()],
    ] {
        assert!(matches!(
            policy.evaluate_detailed(&ResolvedReceiptSet {
                receipts,
                decision_evidence_objects: vec![evidence.clone()],
            }),
            Err(ClientError::NonCanonicalReceiptSet)
        ));
    }
    for groups in [
        vec![vec![]],
        vec![vec![first.clone(), second.clone()]],
        vec![vec![first.clone()], vec![first.clone()]],
        vec![vec![second], vec![first]],
    ] {
        assert!(matches!(
            policy.evaluate_candidate_groups(
                groups.iter().map(Vec::as_slice),
                std::iter::once(&evidence)
            ),
            Err(ClientError::NonCanonicalReceiptSet)
        ));
    }
    assert!(matches!(
        policy.evaluate_detailed(&ResolvedReceiptSet {
            receipts: vec![],
            decision_evidence_objects: vec![evidence.clone(), evidence],
        }),
        Err(ClientError::NonCanonicalReceiptSet)
    ));
}
