// Synthetic policy contracts exercise the SDK independently of protocol engines.
use super::*;
use ::crypto::{
    Ed25519KeyPair, ancestry_path_digest, block_id, decision_identity, delivery_id,
    membership_hash, native_proof_catalog_hash, payload_catalog_hash, protocol_manifest_hash,
    receipt_signature_digest, sparse_state_root, tx_root,
};
use consensus_api::{
    CodecError, FinalityVerifier, NativeProofDescriptor, PayloadDescriptor, ProofVerificationError,
    ProtocolCodec, ProtocolDescriptor,
};
use types::*;

fn test_semantics(protocol_id: ProtocolId) -> ProtocolSemantics {
    let (
        decision_model,
        auth,
        lifecycle,
        restore,
        scheduler,
        sync,
        proof,
        recovery,
        prefix,
        adapter,
    ) = match protocol_id {
        ProtocolId(101) => (
            DecisionModel::SlotBlockOrNoop,
            0x0001,
            0x0005,
            0x0017,
            SchedulerKind::Relative,
            0x0007,
            ClientNativeProofPolicy::OptionalVerify,
            RecoveryEvidencePolicy::None,
            false,
            false,
        ),
        ProtocolId(102) => (
            DecisionModel::SlotBlockOrNoop,
            0x0001,
            0x0005,
            0x0013,
            SchedulerKind::Relative,
            0x0007,
            ClientNativeProofPolicy::OptionalVerify,
            RecoveryEvidencePolicy::FullNativeProof,
            false,
            false,
        ),
        ProtocolId(103) => (
            DecisionModel::SequentialSlotBlock,
            0x0004,
            0x0003,
            0x0007,
            SchedulerKind::Absolute,
            0x0016,
            ClientNativeProofPolicy::None,
            RecoveryEvidencePolicy::None,
            true,
            true,
        ),
        ProtocolId(104) => (
            DecisionModel::ChainedPrefix,
            0x0003,
            0x0005,
            0x0003,
            SchedulerKind::Relative,
            0x000e,
            ClientNativeProofPolicy::OptionalVerify,
            RecoveryEvidencePolicy::FullNativeProof,
            true,
            false,
        ),
        _ => panic!("unregistered test protocol"),
    };
    ProtocolSemantics {
        protocol_id,
        capability: CapabilityCore {
            decision_model,
            protocol_message_auth_bits: auth,
            lifecycle_mode_bits: lifecycle,
            restore_projection_bits: restore,
            scheduler_kind: scheduler,
            sync_mode_bits: sync,
            client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
            client_native_proof_policy: proof,
            recovery_evidence_policy: recovery,
        },
        decision_evidence_uses_prefix: prefix,
        adapter_only_finality: adapter,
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
        native_proof_catalog_hash: Hash32([9; 32]),
        protocol_config: ProtocolConfig::from_params(&0_u8).unwrap(),
    };
    let initial_accounts = Vec::new();
    let genesis = GenesisCore {
        chain_id,
        membership_hash: membership_hash(&committee).unwrap(),
        protocol_manifest_hash: protocol_manifest_hash(&manifest).unwrap(),
        initial_state_root: sparse_state_root(&initial_accounts).unwrap(),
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

#[derive(Clone)]
struct RejectingProofCodec {
    proofs: Vec<NativeProofDescriptor>,
}

impl ProtocolCodec for RejectingProofCodec {
    fn payload_descriptors(&self) -> &[PayloadDescriptor] {
        &[]
    }

    fn native_proof_descriptors(&self) -> &[NativeProofDescriptor] {
        &self.proofs
    }

    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        _canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        Err(CodecError::UnknownPayload { kind })
    }

    fn strict_decode_and_reencode_proof(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        if self
            .proofs
            .iter()
            .any(|descriptor| descriptor.native_proof_kind == kind)
            && !canonical_bytes.is_empty()
        {
            Ok(canonical_bytes.to_vec())
        } else {
            Err(CodecError::UnknownProof { kind })
        }
    }

    fn extract_native_proof_signers(
        &self,
        kind: u16,
        _canonical_bytes: &[u8],
    ) -> Result<Vec<NodeId>, CodecError> {
        Err(CodecError::UnknownProof { kind })
    }

    fn extract_object_refs(
        &self,
        kind: u16,
        _canonical_bytes: &[u8],
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        Err(CodecError::UnknownPayload { kind })
    }

    fn validate_message_projection(
        &self,
        _core: &ProtocolMessageCore,
        _canonical_payload: &[u8],
    ) -> Result<(), CodecError> {
        Ok(())
    }
}

struct RejectingFinalityVerifier;

impl FinalityVerifier for RejectingFinalityVerifier {
    fn verify(
        &self,
        _committee: &Committee,
        _decision: &VerifiedDecisionCore,
        _proof_kind: u16,
        _canonical_proof_bytes: &[u8],
    ) -> Result<VerifiedDecisionCore, ProofVerificationError> {
        Err(ProofVerificationError::InvalidSignature)
    }
}

struct TestVerifierBundle {
    genesis: GenesisContext,
    descriptor: ProtocolDescriptor,
    codec: RejectingProofCodec,
    finality: RejectingFinalityVerifier,
    policy: TrustedReceiptPolicy,
}

impl ProtocolVerifierBundle for TestVerifierBundle {
    fn genesis_context(&self) -> &GenesisContext {
        &self.genesis
    }

    fn descriptor(&self) -> &ProtocolDescriptor {
        &self.descriptor
    }

    fn codec(&self) -> &dyn ProtocolCodec {
        &self.codec
    }

    fn finality_verifier(&self) -> &dyn FinalityVerifier {
        &self.finality
    }

    fn client_acceptance_policy(&self) -> &dyn ClientAcceptancePolicy {
        &self.policy
    }
}

fn optional_verifier_fixture(
    protocol_id: ProtocolId,
) -> (TrustedGenesis, Vec<Ed25519KeyPair>, TestVerifierBundle) {
    let keys: Vec<_> = (1_u8..=4)
        .map(|seed| Ed25519KeyPair::from_seed([seed; 32]).unwrap())
        .collect();
    let chain_byte = u8::try_from(protocol_id.0).unwrap();
    let chain_id = ChainId([chain_byte; 32]);
    let epoch = Epoch(1);
    let committee = Committee {
        chain_id,
        epoch,
        members: keys
            .iter()
            .enumerate()
            .map(|(index, key)| Member {
                node_id: NodeId(u32::try_from(index + 1).unwrap()),
                ed25519_public_key: key.public_key(),
                x25519_public_key: X25519PublicKey([u8::try_from(index + 11).unwrap(); 32]),
            })
            .collect(),
    };
    let membership_hash = membership_hash(&committee).unwrap();
    let initial_state_root = sparse_state_root::<InitialAccount>(&[]).unwrap();
    let max_protocol_payload_bytes = 1_048_576;
    let max_sync_object_bytes = 16_777_216;
    let semantics = test_semantics(protocol_id);
    let proof_descriptors = vec![NativeProofDescriptor {
        native_proof_kind: 1,
        max_proof_bytes: 4_096,
        max_nesting: 8,
    }];
    let payload_catalog_hash = payload_catalog_hash(&[]).unwrap();
    let proof_catalog_hash = native_proof_catalog_hash(&proof_descriptors).unwrap();
    let protocol_config = ProtocolConfig::from_params(&0_u8).unwrap();
    let manifest = ConsensusManifest {
        protocol_id,
        epoch,
        expected_n: 4,
        fault_bound_f: 1,
        sleep_bound_s: 0,
        payload_catalog_hash,
        native_proof_catalog_hash: proof_catalog_hash,
        protocol_config,
    };
    let context = GenesisContext {
        genesis: GenesisCore {
            chain_id,
            membership_hash,
            protocol_manifest_hash: protocol_manifest_hash(&manifest).unwrap(),
            initial_state_root,
            initial_accounts: Vec::new(),
            consensus_critical_limits: ConsensusCriticalLimits {
                max_tx_bytes: 4_096,
                max_memo_bytes: 256,
                max_transactions_per_block: 100,
                max_block_bytes: 1_048_576,
                max_tx_lifetime_blocks: 1_000,
                max_certificate_signers: 4,
                max_protocol_payload_bytes,
                max_sync_object_bytes,
                max_sync_session_bytes: 33_554_432,
                max_sync_chunk_bytes: 65_536,
                max_recovery_manifest_entries: 128,
            },
        },
        committee,
        manifest,
    };
    let trust = TrustedGenesis::new(context.clone()).unwrap();
    let bundle = TestVerifierBundle {
        genesis: context,
        descriptor: ProtocolDescriptor {
            semantics,
            state_retention: consensus_api::ProtocolStateRetention::None,
            allow_empty_proposals: false,
            report_finalized_cursor: false,
            execution_snapshots: false,
            payload_catalog: Vec::new(),
            native_proof_catalog: proof_descriptors.clone(),
        },
        codec: RejectingProofCodec {
            proofs: proof_descriptors,
        },
        finality: RejectingFinalityVerifier,
        policy: test_policy(trust.clone(), ClientSafetyMode::Verified),
    };
    (trust, keys, bundle)
}

#[test]
fn receipt_policy_rejects_a_different_verifier_semantics() {
    let (trust, _, mut verifier) = optional_verifier_fixture(ProtocolId(101));
    let policy =
        TrustedReceiptPolicy::new(trust.clone(), ClientSafetyMode::Verified, &verifier).unwrap();
    verifier
        .descriptor
        .semantics
        .capability
        .client_native_proof_policy = ClientNativeProofPolicy::RequiredVerify;

    assert!(matches!(
        policy.evaluate_detailed_with_verifier(
            &ResolvedReceiptSet {
                receipts: Vec::new(),
                decision_evidence_objects: Vec::new(),
            },
            Some(&verifier),
        ),
        Err(ClientError::ProtocolSemanticsMismatch)
    ));
}

#[derive(Clone, Copy, Debug)]
enum OptionalProofFailure {
    DigestMismatch,
    VerifierReject,
}

fn optional_proof_receipts(
    trust: &TrustedGenesis,
    keys: &[Ed25519KeyPair],
    failure: OptionalProofFailure,
) -> ResolvedReceiptSet {
    let protocol_id = trust.context().manifest.protocol_id;
    let proof_kind = 1;
    let proof_bytes = vec![0xde, 0xad, 0xbe, 0xef];
    let computed_proof_digest = native_proof_digest(
        protocol_id,
        trust.context().manifest.epoch,
        proof_kind,
        &proof_bytes,
    )
    .unwrap();
    let claimed_proof_digest = match failure {
        OptionalProofFailure::DigestMismatch => Hash32([0xa5; 32]),
        OptionalProofFailure::VerifierReject => computed_proof_digest,
    };
    if matches!(failure, OptionalProofFailure::DigestMismatch) {
        assert_ne!(claimed_proof_digest, computed_proof_digest);
    }
    let header = BlockHeader {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        epoch: trust.context().manifest.epoch.0,
        height: 1,
        parent_block_id: BlockId([3; 32]),
        tx_count: 1,
        tx_root: tx_root(&[]).unwrap(),
        state_root: Hash32([4; 32]),
        body_bytes: 4,
    };
    let block_id = block_id(&header).unwrap();
    let (position, reference_kind) = if protocol_id == ProtocolId(104) {
        (
            ConsensusPosition {
                position_kind: ConsensusPositionKind::Chain,
                instance: 0,
                index: 0,
            },
            FinalityReferenceKind::Prefix,
        )
    } else {
        (
            ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: 1,
            },
            FinalityReferenceKind::Direct,
        )
    };
    let decision = VerifiedDecisionCore {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        protocol_id,
        epoch: trust.context().manifest.epoch,
        membership_hash: trust.context().genesis.membership_hash,
        consensus_position: position.clone(),
        decision_value: DecisionValue::Block(BlockValue {
            block_id,
            parent_block_id: header.parent_block_id,
            height: header.height,
        }),
    };
    let evidence = DecisionEvidence {
        verified_decision_core: decision.clone(),
        logical_ancestry_headers: vec![header],
        native_proof_evidence: Some(NativeProofEvidence {
            native_proof_kind: proof_kind,
            native_proof_digest: claimed_proof_digest,
            canonical_proof_bytes: Some(proof_bytes),
        }),
    };
    let evidence_id = decision_evidence_id(&evidence).unwrap();
    let delivery = DeliveryCore {
        chain_id: trust.context().genesis.chain_id,
        genesis_hash: trust.genesis_hash(),
        protocol_id,
        epoch: trust.context().manifest.epoch,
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
        protocol_id,
        epoch: trust.context().manifest.epoch,
    };
    let reference = FinalityReferenceCore {
        reference_kind,
        consensus_position: position,
        decision_identity: delivery.decision_identity,
        delivery_id: delivery_id(&delivery).unwrap(),
        decision_evidence_id: evidence_id,
        ancestry_path_digest: ancestry_path_digest(&[block_id]).unwrap(),
        native_proof: Some(NativeProofRef {
            native_proof_kind: proof_kind,
            native_proof_digest: claimed_proof_digest,
        }),
    };
    let match_digest = receipt_match_digest(&match_core).unwrap();
    let signature_digest = receipt_signature_digest(match_digest, &reference).unwrap();
    let receipts = keys
        .iter()
        .take(2)
        .enumerate()
        .map(|(index, key)| ReplicaFinalizedReceipt {
            match_core: match_core.clone(),
            finality_reference: reference.clone(),
            signer: NodeId(u32::try_from(index + 1).unwrap()),
            signature: key.sign(signature_digest.as_bytes()),
            evidence_bundle: FinalityEvidenceBundle {
                delivery_core: delivery.clone(),
                decision_evidence_id: evidence_id,
                delivery_ancestry_index: Some(0),
            },
            diagnostic_ledger_revision: 1,
        })
        .collect();
    ResolvedReceiptSet {
        receipts,
        decision_evidence_objects: vec![evidence],
    }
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
        native_proof_evidence: None,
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
        reference_kind: FinalityReferenceKind::Direct,
        consensus_position: position,
        decision_identity: delivery.decision_identity,
        delivery_id: delivery_id(&delivery).unwrap(),
        decision_evidence_id: evidence_id,
        ancestry_path_digest: ancestry_path_digest(&[block_id]).unwrap(),
        native_proof: None,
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
                            && validate_replica_receipt_structure(receipt, &evidence, member)
                                .is_ok()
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
        .evaluate_candidate_groups_with_verifier(
            groups.iter().map(Vec::as_slice),
            std::iter::once(&evidence),
            None,
        )
        .unwrap();
    assert_eq!(report, expected);
    assert_eq!(report.valid_receipts, 2);
    assert_eq!(report.invalid_receipts, 1);

    groups[0] = vec![bad_signature.clone(), bad_signature];
    let report = policy
        .evaluate_candidate_groups_with_verifier(
            groups.iter().map(Vec::as_slice),
            std::iter::once(&evidence),
            None,
        )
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
            policy.evaluate_candidate_groups_with_verifier(
                groups.iter().map(Vec::as_slice),
                std::iter::once(&evidence),
                None,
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

#[test]
fn optional_native_proof_is_reported_unverified_without_blocking_receipts() {
    let (trust, keys) = fixture();
    let (mut first, mut evidence) = signed_receipt(&trust, &keys[0], NodeId(1));
    let (mut second, _) = signed_receipt(&trust, &keys[1], NodeId(2));
    let proof_bytes = vec![1, 2, 3, 4];
    let proof_kind = 1;
    let proof_digest =
        native_proof_digest(ProtocolId(101), Epoch(1), proof_kind, &proof_bytes).unwrap();
    evidence.native_proof_evidence = Some(NativeProofEvidence {
        native_proof_kind: proof_kind,
        native_proof_digest: proof_digest,
        canonical_proof_bytes: Some(proof_bytes),
    });
    let evidence_id = validate_decision_evidence(&evidence).unwrap();
    for (receipt, key) in [(&mut first, &keys[0]), (&mut second, &keys[1])] {
        receipt.evidence_bundle.decision_evidence_id = evidence_id;
        receipt.finality_reference.decision_evidence_id = evidence_id;
        receipt.finality_reference.native_proof = Some(NativeProofRef {
            native_proof_kind: proof_kind,
            native_proof_digest: proof_digest,
        });
        let digest = receipt_signature_digest(
            receipt_match_digest(&receipt.match_core).unwrap(),
            &receipt.finality_reference,
        )
        .unwrap();
        receipt.signature = key.sign(digest.as_bytes());
    }

    let report = test_policy(trust, ClientSafetyMode::Verified)
        .evaluate_detailed(&ResolvedReceiptSet {
            receipts: vec![first, second],
            decision_evidence_objects: vec![evidence],
        })
        .unwrap();
    assert!(matches!(
        report.result,
        ClientAcceptanceResult::Accepted { .. }
    ));
    assert_eq!(report.native_proofs.len(), 1);
    assert_eq!(
        report.native_proofs[0].status,
        NativeProofStatus::Unverified
    );
}

#[test]
fn optional_native_proof_failures_are_diagnostic_across_protocol_bundles() {
    for protocol_id in [ProtocolId(101), ProtocolId(102), ProtocolId(104)] {
        for failure in [
            OptionalProofFailure::DigestMismatch,
            OptionalProofFailure::VerifierReject,
        ] {
            let (trust, keys, verifier) = optional_verifier_fixture(protocol_id);
            let receipts = optional_proof_receipts(&trust, &keys, failure);
            let policy =
                TrustedReceiptPolicy::new(trust.clone(), ClientSafetyMode::Verified, &verifier)
                    .unwrap();

            assert!(matches!(
                verifier
                    .client_acceptance_policy()
                    .evaluate(trust.committee(), &receipts),
                ClientAcceptanceResult::Accepted {
                    distinct_signers: 2,
                    ..
                }
            ));

            let report = policy
                .evaluate_detailed_with_verifier(&receipts, Some(&verifier))
                .unwrap();
            assert!(matches!(
                report.result,
                ClientAcceptanceResult::Accepted {
                    distinct_signers: 2,
                    ..
                }
            ));
            assert_eq!(report.valid_receipts, 2);
            assert_eq!(report.invalid_receipts, 0);
            assert_eq!(report.native_proofs.len(), 1);
            assert_eq!(report.native_proofs[0].status, NativeProofStatus::Invalid);
            assert!(report.native_proofs[0].reason.is_some());

            let groups: Vec<_> = receipts
                .receipts
                .iter()
                .map(|receipt| {
                    let mut bad_signature = receipt.clone();
                    bad_signature.signature.0[0] ^= 1;
                    vec![bad_signature, receipt.clone(), receipt.clone()]
                })
                .collect();
            let grouped = policy
                .evaluate_candidate_groups_with_verifier(
                    groups.iter().map(Vec::as_slice),
                    receipts.decision_evidence_objects.iter(),
                    Some(&verifier),
                )
                .unwrap();
            assert_eq!(grouped, report);

            let report_without_verifier = policy.evaluate_detailed(&receipts).unwrap();
            assert!(matches!(
                report_without_verifier.result,
                ClientAcceptanceResult::Accepted { .. }
            ));
            assert_eq!(
                report_without_verifier.native_proofs[0].status,
                match failure {
                    OptionalProofFailure::DigestMismatch => NativeProofStatus::Invalid,
                    OptionalProofFailure::VerifierReject => NativeProofStatus::Unverified,
                }
            );

            let evidence = &receipts.decision_evidence_objects[0];
            let proof = evidence.native_proof_evidence.as_ref().unwrap();
            let proof_bytes = proof.canonical_proof_bytes.as_deref().unwrap();
            match failure {
                OptionalProofFailure::DigestMismatch => {
                    assert!(validate_decision_evidence(evidence).is_err());
                    assert!(::crypto::ValidatedDecisionEvidence::new(evidence).is_err());
                    let structural = ValidatedDecisionEvidenceStructure::new(evidence).unwrap();
                    assert!(
                        structural
                            .validate_receipt(&receipts.receipts[0], &trust.committee().members[0])
                            .is_ok()
                    );
                }
                OptionalProofFailure::VerifierReject => {
                    assert!(
                        verifier
                            .finality_verifier()
                            .verify(
                                trust.committee(),
                                &evidence.verified_decision_core,
                                proof.native_proof_kind,
                                proof_bytes,
                            )
                            .is_err()
                    );
                }
            }
        }
    }
}
