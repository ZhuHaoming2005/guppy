use borsh::to_vec;
use std::sync::Arc;
use types::*;

#[test]
fn streaming_canonical_comparison_rejects_mismatched_content_and_lengths() {
    #[derive(Debug, borsh::BorshDeserialize)]
    struct Value(u8);
    impl Validate for Value {
        fn validate(&self) -> Result<(), ValidationError> {
            Ok(())
        }
    }
    impl borsh::BorshSerialize for Value {
        fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
            match self.0 {
                0 => writer.write_all(&[0]),
                1 => writer.write_all(&[9]),
                2 => writer.write_all(&[2, 2]),
                3 => Ok(()),
                _ => Err(std::io::Error::other("encoding failure")),
            }
        }
    }
    assert_eq!(strict_decode::<Value>(&[0], 1).unwrap().0, 0);
    for byte in 1..=3 {
        assert!(matches!(
            strict_decode::<Value>(&[byte], 1),
            Err(StrictBorshError::NonCanonical)
        ));
    }
    assert!(matches!(
        strict_decode::<Value>(&[4], 1),
        Err(StrictBorshError::Encode(_))
    ));
}

fn unsigned_transfer() -> UnsignedTransfer {
    UnsignedTransfer {
        chain_id: ChainId([0x11; 32]),
        sender_public_key: Ed25519PublicKey([0x22; 32]),
        recipient: Address32([0x33; 32]),
        amount: Amount(7),
        nonce: Nonce(9),
        valid_until_height: 100,
        memo: vec![0xaa, 0xbb],
    }
}

#[test]
fn unsigned_transfer_field_order_is_frozen() {
    let bytes = strict_encode(&unsigned_transfer()).expect("canonical transfer");
    assert_eq!(&bytes[0..32], &[0x11; 32]);
    assert_eq!(&bytes[32..64], &[0x22; 32]);
    assert_eq!(&bytes[64..96], &[0x33; 32]);
    assert_eq!(&bytes[96..112], &7_u128.to_le_bytes());
    assert_eq!(&bytes[112..120], &9_u64.to_le_bytes());
    assert_eq!(&bytes[120..128], &100_u64.to_le_bytes());
    assert_eq!(&bytes[128..132], &2_u32.to_le_bytes());
    assert_eq!(&bytes[132..], &[0xaa, 0xbb]);
}

#[test]
fn signed_transfer_limits_match_materialized_canonical_lengths() {
    let mut transaction = SignedTransfer {
        unsigned: unsigned_transfer(),
        signature: Ed25519Signature([0x44; 64]),
    };
    for memo_len in [0, 1, 255, 256, 65_536] {
        transaction.unsigned.memo = vec![0xa5; memo_len];
        let canonical_len = to_vec(&transaction).unwrap().len();
        assert_eq!(borsh::object_length(&transaction).unwrap(), canonical_len);
        let byte_limit = u32::try_from(canonical_len).unwrap();
        for max_memo_bytes in [0, u32::try_from(memo_len).unwrap(), u32::MAX] {
            for max_tx_bytes in [0, byte_limit - 1, byte_limit, byte_limit + 1, u32::MAX] {
                assert_eq!(
                    transaction.validate_with_limits(max_memo_bytes, max_tx_bytes),
                    transaction.validate_with_canonical_len(
                        max_memo_bytes,
                        max_tx_bytes,
                        canonical_len,
                    ),
                );
            }
        }
    }
    transaction.unsigned.amount = Amount(0);
    assert_eq!(
        transaction.validate_with_limits(0, 0),
        Err(ValidationError::Zero { field: "amount" }),
    );
}

fn send_action_payload() -> CanonicalActionPayload {
    let core = ProtocolMessageCore {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        protocol_id: ProtocolId(1),
        epoch: Epoch(1),
        membership_hash: Hash32([3; 32]),
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        },
        sender: NodeId(1),
        recipient: None,
        payload_kind: 1,
        auth_kind: AuthKind::Ed25519,
        payload_hash: Hash32([4; 32]),
    };
    CanonicalActionPayload {
        object_refs: [5, 6]
            .map(|byte| ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([byte; 32]),
            })
            .to_vec(),
        body: CanonicalActionBody::SendPeer {
            recipient: NodeId(2),
            message_id: Hash32([7; 32]),
            message_core_borsh: strict_encode(&core).unwrap().into(),
            payload_borsh: vec![8, 9, 10].into(),
            auth_kind: AuthKind::Ed25519 as u8,
        },
    }
}

#[test]
fn shared_send_preserves_owned_vector_wire_bytes_and_strict_boundaries() {
    let action = send_action_payload();
    let CanonicalActionBody::SendPeer {
        recipient,
        message_id,
        message_core_borsh,
        payload_borsh,
        auth_kind,
    } = &action.body
    else {
        unreachable!("SEND fixture");
    };
    // The tuple spells out the original Vec-backed field order, including
    // the SEND enum discriminant. Arc ownership adds no wire representation.
    let owned_wire = to_vec(&(
        &action.object_refs,
        (
            1_u8,
            recipient,
            message_id,
            message_core_borsh.to_vec(),
            payload_borsh.to_vec(),
            auth_kind,
        ),
    ))
    .unwrap();
    assert_eq!(strict_encode(&action).unwrap(), owned_wire);
    assert_eq!(
        strict_decode::<CanonicalActionPayload>(&owned_wire, owned_wire.len()).unwrap(),
        action
    );
    assert!(matches!(
        strict_decode::<CanonicalActionPayload>(&owned_wire, owned_wire.len() - 1),
        Err(StrictBorshError::TooLarge { .. })
    ));
    let mut trailing = owned_wire.clone();
    trailing.push(0);
    assert!(strict_decode::<CanonicalActionPayload>(&trailing, trailing.len()).is_err());
    assert!(
        strict_decode::<CanonicalActionPayload>(
            &owned_wire[..owned_wire.len() - 1],
            owned_wire.len(),
        )
        .is_err()
    );

    let cloned = action.clone();
    let CanonicalActionBody::SendPeer {
        message_core_borsh: cloned_core,
        payload_borsh: cloned_payload,
        ..
    } = &cloned.body
    else {
        unreachable!("cloned SEND fixture");
    };
    assert!(Arc::ptr_eq(message_core_borsh, cloned_core));
    assert!(Arc::ptr_eq(payload_borsh, cloned_payload));
}

#[test]
fn borrowed_action_validation_preserves_reference_and_body_checks() {
    let valid = send_action_payload();
    assert!(CanonicalActionPayload::validate_parts(&valid.object_refs, &valid.body).is_ok());
    let mutations: [fn(&mut CanonicalActionPayload); 6] = [
        |action| action.object_refs.reverse(),
        |action| action.object_refs[1] = action.object_refs[0].clone(),
        |action| {
            let CanonicalActionBody::SendPeer {
                message_core_borsh, ..
            } = &mut action.body
            else {
                unreachable!("SEND fixture");
            };
            *message_core_borsh = Vec::new().into();
        },
        |action| {
            let CanonicalActionBody::SendPeer { payload_borsh, .. } = &mut action.body else {
                unreachable!("SEND fixture");
            };
            *payload_borsh = Vec::new().into();
        },
        |action| {
            let CanonicalActionBody::SendPeer { auth_kind, .. } = &mut action.body else {
                unreachable!("SEND fixture");
            };
            *auth_kind = 0;
        },
        |action| {
            let CanonicalActionBody::SendPeer { auth_kind, .. } = &mut action.body else {
                unreachable!("SEND fixture");
            };
            *auth_kind = AuthKind::PairwiseHmacSha256 as u8;
        },
    ];
    for mutate in mutations {
        let mut invalid = valid.clone();
        mutate(&mut invalid);
        let owned_error = invalid.validate().expect_err("invalid action");
        assert_eq!(
            CanonicalActionPayload::validate_parts(&invalid.object_refs, &invalid.body),
            Err(owned_error),
        );
    }
}

#[test]
fn block_and_decision_core_sizes_match_encoding_contract() {
    const NATIVE_PROOF_PAYLOAD_BYTES: u64 = 7;

    let header = BlockHeader {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        epoch: 3,
        height: 5,
        parent_block_id: BlockId([4; 32]),
        tx_count: 0,
        tx_root: Hash32([5; 32]),
        state_root: Hash32([6; 32]),
        body_bytes: 4,
    };
    assert_eq!(
        to_vec(&header).unwrap().len() as u64,
        CANONICAL_BLOCK_HEADER_BYTES
    );

    let transaction = SignedTransfer {
        unsigned: unsigned_transfer(),
        signature: Ed25519Signature([0x44; 64]),
    };
    for tx_count in [0, 1, 2, 256] {
        let body = BlockBody(vec![transaction.clone(); tx_count]);
        let canonical_len = to_vec(&body).unwrap().len();
        assert_eq!(borsh::object_length(&body).unwrap(), canonical_len);
        let body_bytes = u32::try_from(canonical_len).unwrap();
        let mut block = FullBlock {
            header: BlockHeader {
                tx_count: u32::try_from(tx_count).unwrap(),
                body_bytes,
                ..header.clone()
            },
            body,
        };
        block.validate().unwrap();
        for incorrect_length in [0, body_bytes - 1, body_bytes + 1, u32::MAX] {
            block.header.body_bytes = incorrect_length;
            assert_eq!(
                block.validate(),
                Err(ValidationError::ProjectionMismatch {
                    field: "BlockHeader.body_bytes",
                }),
            );
        }
        block.header.tx_count += 1;
        assert_eq!(
            block.validate(),
            Err(ValidationError::ProjectionMismatch {
                field: "BlockHeader.tx_count",
            }),
        );
    }

    let decision = VerifiedDecisionCore {
        chain_id: header.chain_id,
        genesis_hash: header.genesis_hash,
        protocol_id: ProtocolId(4),
        epoch: Epoch(3),
        membership_hash: Hash32([7; 32]),
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Chain,
            instance: 0,
            index: 0,
        },
        decision_value: DecisionValue::Block(BlockValue {
            block_id: BlockId([8; 32]),
            parent_block_id: header.parent_block_id,
            height: header.height,
        }),
    };
    assert_eq!(strict_encode(&decision).unwrap().len(), 196);

    let without_proof = DecisionEvidence {
        verified_decision_core: decision.clone(),
        logical_ancestry_headers: vec![header.clone()],
        native_proof_evidence: None,
    };
    assert_eq!(strict_encode(&without_proof).unwrap().len(), 385);
    let with_proof = DecisionEvidence {
        native_proof_evidence: Some(NativeProofEvidence {
            native_proof_kind: 1,
            native_proof_digest: Hash32([9; 32]),
            canonical_proof_bytes: Some(vec![
                0;
                usize::try_from(NATIVE_PROOF_PAYLOAD_BYTES)
                    .expect("native proof test payload fits memory")
            ]),
        }),
        ..without_proof
    };
    let with_proof_bytes = strict_encode(&with_proof).unwrap();
    assert_eq!(with_proof_bytes.len(), 431);
    assert_eq!(
        with_proof_bytes.len() as u64 - CANONICAL_BLOCK_HEADER_BYTES - NATIVE_PROOF_PAYLOAD_BYTES,
        DECISION_EVIDENCE_NATIVE_PROOF_FIXED_BYTES
    );
}

#[test]
fn decision_value_discriminants_are_frozen_and_unknown_values_fail() {
    let block = DecisionValue::Block(BlockValue {
        block_id: BlockId([1; 32]),
        parent_block_id: BlockId([2; 32]),
        height: 1,
    });
    let noop = DecisionValue::Noop(Noop { slot: 1 });
    assert_eq!(to_vec(&block).unwrap()[0], 1);
    assert_eq!(to_vec(&noop).unwrap()[0], 2);

    let invalid = vec![3_u8];
    assert!(borsh::from_slice::<DecisionValue>(&invalid).is_err());
}

#[test]
fn strict_decoder_rejects_trailing_bytes_and_limits() {
    let value = unsigned_transfer();
    let mut bytes = strict_encode(&value).unwrap();
    assert_eq!(
        strict_decode::<UnsignedTransfer>(&bytes, bytes.len()).unwrap(),
        value
    );
    bytes.push(0);
    assert!(strict_decode::<UnsignedTransfer>(&bytes, bytes.len()).is_err());
    assert!(strict_decode::<UnsignedTransfer>(&bytes[..bytes.len() - 1], 4).is_err());
}

#[test]
fn sorted_set_and_noop_batch_invariants_are_enforced() {
    let unsorted = GenesisCore {
        chain_id: ChainId([1; 32]),
        membership_hash: Hash32([2; 32]),
        protocol_manifest_hash: Hash32([3; 32]),
        initial_accounts: vec![
            InitialAccount {
                address: Address32([2; 32]),
                balance: Balance(1),
                next_nonce: Nonce(0),
            },
            InitialAccount {
                address: Address32([1; 32]),
                balance: Balance(1),
                next_nonce: Nonce(0),
            },
        ],
        initial_state_root: Hash32([4; 32]),
        consensus_critical_limits: ConsensusCriticalLimits {
            max_tx_bytes: 1024,
            max_memo_bytes: 32,
            max_transactions_per_block: 10,
            max_block_bytes: 16_384,
            max_tx_lifetime_blocks: 100,
            max_certificate_signers: 4,
            max_protocol_payload_bytes: 16_384,
            max_sync_object_bytes: 65_536,
            max_sync_session_bytes: 131_072,
            max_sync_chunk_bytes: 4096,
            max_recovery_manifest_entries: 16,
        },
    };
    assert!(unsorted.validate().is_err());

    let noop_delivery = DeliveryCore {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        protocol_id: ProtocolId(1),
        epoch: Epoch(0),
        membership_hash: Hash32([3; 32]),
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        },
        decision_identity: Hash32([4; 32]),
        decision_offset: 0,
        delivered_value: DecisionValue::Noop(Noop { slot: 1 }),
    };
    let batch = DeliveryBatchCore {
        deliveries: vec![noop_delivery.clone(), noop_delivery],
    };
    assert!(batch.validate().is_err());
}

#[test]
fn critical_limits_close_transaction_block_and_sync_object_bounds() {
    let exact = ConsensusCriticalLimits {
        max_tx_bytes: 228,
        max_memo_bytes: 32,
        max_transactions_per_block: 1,
        max_block_bytes: 416,
        max_tx_lifetime_blocks: 1,
        max_certificate_signers: 1,
        max_protocol_payload_bytes: 1,
        max_sync_object_bytes: 416,
        max_sync_session_bytes: 416,
        max_sync_chunk_bytes: 1,
        max_recovery_manifest_entries: 4,
    };
    exact.validate().expect("all three exact byte bounds fit");

    let mut too_small = exact.clone();
    too_small.max_tx_bytes -= 1;
    assert_eq!(
        too_small.validate(),
        Err(ValidationError::Invalid {
            field: "max_tx_bytes/max_memo_bytes",
            reason: "the maximum memo must fit one canonical signed transfer",
        })
    );

    let mut too_small = exact.clone();
    too_small.max_block_bytes -= 1;
    assert_eq!(
        too_small.validate(),
        Err(ValidationError::Invalid {
            field: "max_block_bytes/max_tx_bytes",
            reason: "one maximum canonical transaction must fit a block",
        })
    );

    let mut too_small = exact;
    too_small.max_sync_object_bytes -= 1;
    assert_eq!(
        too_small.validate(),
        Err(ValidationError::Invalid {
            field: "max_sync_object_bytes/max_block_bytes",
            reason: "one maximum FullBlock must fit a sync object",
        })
    );
}

#[test]
fn delivery_intent_rejects_mixed_decision_identities() {
    let chain_id = ChainId([0x21; 32]);
    let genesis_hash = Hash32([0x22; 32]);
    let membership_hash = Hash32([0x23; 32]);
    let parent = BlockId([0x24; 32]);
    let first_id = BlockId([0x25; 32]);
    let head_id = BlockId([0x26; 32]);
    let position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let first_header = BlockHeader {
        chain_id,
        genesis_hash,
        epoch: 1,
        height: 1,
        parent_block_id: parent,
        tx_count: 0,
        tx_root: Hash32([0x27; 32]),
        state_root: Hash32([0x28; 32]),
        body_bytes: 4,
    };
    let head_header = BlockHeader {
        height: 2,
        parent_block_id: first_id,
        state_root: Hash32([0x29; 32]),
        ..first_header.clone()
    };
    let decision = VerifiedDecisionCore {
        chain_id,
        genesis_hash,
        protocol_id: ProtocolId(4),
        epoch: Epoch(1),
        membership_hash,
        consensus_position: position.clone(),
        decision_value: DecisionValue::Block(BlockValue {
            block_id: head_id,
            parent_block_id: first_id,
            height: 2,
        }),
    };
    let delivery =
        |decision_identity, decision_offset, block_id, parent_block_id, height| DeliveryCore {
            chain_id,
            genesis_hash,
            protocol_id: ProtocolId(4),
            epoch: Epoch(1),
            membership_hash,
            consensus_position: position.clone(),
            decision_identity,
            decision_offset,
            delivered_value: DecisionValue::Block(BlockValue {
                block_id,
                parent_block_id,
                height,
            }),
        };
    let intent = DeliveryIntent {
        protocol_objects: Vec::new(),
        decision_evidence: DecisionEvidence {
            verified_decision_core: decision,
            logical_ancestry_headers: vec![first_header, head_header],
            native_proof_evidence: None,
        },
        logical_deliveries: vec![
            delivery(Hash32([0x31; 32]), 1, first_id, parent, 1),
            delivery(Hash32([0x32; 32]), 0, head_id, first_id, 2),
        ],
    };
    assert_eq!(
        intent.validate(),
        Err(ValidationError::ProjectionMismatch {
            field: "DeliveryIntent decision domain/identity",
        })
    );
}

#[test]
fn capability_rejects_ambiguous_none_full_proof_combination() {
    let capability = CapabilityCore {
        decision_model: DecisionModel::SequentialSlotBlock,
        protocol_message_auth_bits: 0x0002,
        lifecycle_mode_bits: 0x0003,
        restore_projection_bits: 0x0007,
        scheduler_kind: SchedulerKind::Absolute,
        sync_mode_bits: 0x0016,
        client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
        client_native_proof_policy: ClientNativeProofPolicy::None,
        recovery_evidence_policy: RecoveryEvidencePolicy::FullNativeProof,
    };
    assert!(capability.validate().is_err());
}

#[test]
fn block_subject_requires_a_nonzero_identity() {
    let block = WorkSubject::Block {
        block_id: BlockId([1; 32]),
    };
    assert!(block.validate().is_ok());
    let zero = WorkSubject::Block {
        block_id: BlockId::ZERO,
    };
    assert!(zero.validate().is_err());
}

#[test]
fn snapshot_install_work_bytes_and_resident_size_are_bounded() {
    let work = LocalWorkBody::InstallSnapshot {
        source: NodeId(2),
        operation_id: Hash32([1; 32]),
        request_digest: Hash32([2; 32]),
        snapshot_ref: ActionObjectRef {
            object_kind: ActionObjectKind::ExecutionSnapshot,
            object_id: Hash32([5; 32]),
        },
        last_contiguous_slot: 10,
        class: WorkClass::StateTransfer,
        subject: WorkSubject::Snapshot {
            anchor_block_id: BlockId([6; 32]),
            snapshot_id: Hash32([5; 32]),
        },
        authorization_digest: Hash32([7; 32]),
    };
    work.validate().unwrap();

    let mut golden = vec![4];
    golden.extend_from_slice(&2_u32.to_le_bytes());
    golden.extend_from_slice(&[1; 32]);
    golden.extend_from_slice(&[2; 32]);
    golden.push(2);
    golden.extend_from_slice(&[5; 32]);
    golden.extend_from_slice(&10_u64.to_le_bytes());
    golden.push(4);
    golden.push(2);
    golden.extend_from_slice(&[6; 32]);
    golden.extend_from_slice(&[5; 32]);
    golden.extend_from_slice(&[7; 32]);
    assert_eq!(to_vec(&work).unwrap(), golden);
    assert_eq!(golden.len(), 208);

    // Prevent future snapshot fields from silently recreating a large
    // CanonicalActionBody variant. The full anchor remains in the signed
    // snapshot request and is not duplicated in the final work item.
    assert!(core::mem::size_of::<LocalWorkBody>() <= 352);
    assert!(core::mem::size_of::<CanonicalActionBody>() <= 360);
}

#[test]
fn capability_restore_projection_bits_are_closed() {
    let mut capability = CapabilityCore {
        decision_model: DecisionModel::SequentialSlotBlock,
        protocol_message_auth_bits: 0x0004,
        lifecycle_mode_bits: 0x0003,
        restore_projection_bits: 0x0007,
        scheduler_kind: SchedulerKind::Absolute,
        sync_mode_bits: 0x0016,
        client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
        client_native_proof_policy: ClientNativeProofPolicy::None,
        recovery_evidence_policy: RecoveryEvidencePolicy::None,
    };
    capability.restore_projection_bits |= 0x8000;
    assert!(capability.validate().is_err());
}

#[test]
fn protocol_config_is_bounded_and_canonical() {
    #[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
    struct TestParams {
        quorum: u32,
        timeout_ms: u64,
    }

    let params = TestParams {
        quorum: 3,
        timeout_ms: 10,
    };
    let config = ProtocolConfig::from_params(&params).expect("canonical protocol config");
    assert_eq!(
        config
            .decode_params::<TestParams>()
            .expect("decode protocol config"),
        params
    );

    let mut invalid = config.clone();
    invalid.canonical_bytes.clear();
    assert!(invalid.validate().is_err());
    invalid.canonical_bytes = vec![0; MAX_PROTOCOL_CONFIG_BYTES + 1];
    assert!(invalid.validate().is_err());
}
