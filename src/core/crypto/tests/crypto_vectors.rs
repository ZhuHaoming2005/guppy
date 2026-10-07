use crypto::*;
use types::*;

#[test]
fn borrowed_execution_result_digest_preserves_canonical_bytes_and_validation() {
    let accounts = [
        ChangedAccount {
            address: Address32([1; 32]),
            balance: Balance(u128::MAX),
            next_nonce: Nonce(u64::MAX),
        },
        ChangedAccount {
            address: Address32([2; 32]),
            balance: Balance(0),
            next_nonce: Nonce(0),
        },
    ];
    for count in 0..=2 {
        let result = ExecutionResultCore {
            tx_id: TxId([3; 32]),
            result_code: EXECUTION_SUCCESS,
            changed_accounts: accounts[..count].to_vec(),
        };
        assert_eq!(
            execution_result_digest_parts(result.tx_id, result.result_code, &accounts[..count])
                .unwrap(),
            domain_hash("execution/result", &borsh::to_vec(&result).unwrap()).unwrap()
        );
    }
    assert!(execution_result_digest_parts(TxId([3; 32]), 1, &accounts).is_err());
    assert!(
        execution_result_digest_parts(
            TxId([3; 32]),
            0,
            &[accounts[0].clone(), accounts[0].clone()]
        )
        .is_err()
    );
    assert!(
        execution_result_digest_parts(
            TxId([3; 32]),
            0,
            &[accounts[1].clone(), accounts[0].clone()]
        )
        .is_err()
    );
}

fn decode<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value)
        .expect("valid hex")
        .try_into()
        .expect("fixed length")
}

#[test]
fn domain_hash_has_a_frozen_golden_vector() {
    let digest = domain_hash("test/vector", &[0, 1, 2, 255]).unwrap();
    assert_eq!(
        digest.0,
        decode("20120226f63efdaa666bddc30ca0fb99e7bc322515e1d17ca273e2358be56d49")
    );
    assert!(domain_hash("non-ascii-猫", &[]).is_err());
}

#[test]
fn validated_protocol_core_bytes_reuse_the_frozen_message_id_hash() {
    let core = ProtocolMessageCore {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        protocol_id: ProtocolId(1),
        epoch: Epoch(3),
        membership_hash: Hash32([4; 32]),
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        },
        sender: NodeId(1),
        recipient: None,
        payload_kind: 1,
        auth_kind: AuthKind::Ed25519,
        payload_hash: payload_hash(b"payload").unwrap(),
    };
    let canonical = strict_encode(&core).unwrap();
    let expected = message_id(&core).unwrap();
    assert_eq!(
        message_id_from_canonical_core_bytes(&canonical).unwrap(),
        expected
    );

    let signer = Ed25519KeyPair::from_seed([0x51; 32]).unwrap();
    let tag = signer.sign(expected.as_bytes());
    let verified = verify_protocol_authentication(
        AuthKind::Ed25519,
        expected,
        tag.as_bytes(),
        MessageAuthenticator::Ed25519(&signer.public_key()),
    )
    .unwrap()
    .unwrap();
    assert!(verified.matches(&signer.public_key(), expected, tag.as_bytes()));
    assert!(!verified.matches(
        &Ed25519KeyPair::from_seed([0x52; 32]).unwrap().public_key(),
        expected,
        tag.as_bytes()
    ));
    assert!(!verified.matches(&signer.public_key(), MessageId([0x53; 32]), tag.as_bytes()));
    assert!(!verified.matches(&signer.public_key(), expected, &[0; 64]));
    assert!(message_id_from_canonical_core_bytes(&[]).is_err());
    assert!(
        verify_protocol_authentication(
            AuthKind::AuthenticatedChannel,
            expected,
            &[1],
            MessageAuthenticator::AuthenticatedChannel,
        )
        .is_err()
    );
}

#[test]
fn ed25519_matches_rfc8032_vector_one() {
    let seed = decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pair = Ed25519KeyPair::from_seed(seed).unwrap();
    assert_eq!(
        pair.public_key().0,
        decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let signature = pair.sign(&[]);
    assert_eq!(
        signature.0,
        decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
    );
    verify_ed25519(&pair.public_key(), &[], &signature).unwrap();
    assert!(verify_ed25519(&pair.public_key(), b"changed", &signature).is_err());
}

#[test]
fn performance_transaction_matches_the_python_generator() {
    let bytes = hex::decode(
        include_str!("../../../../tests/fixtures/transactions/performance-transfer.hex").trim(),
    )
    .unwrap();
    let transaction: SignedTransfer = strict_decode(&bytes, 4096).unwrap();
    assert_eq!(bytes.len(), 250);
    assert_eq!(transaction.unsigned.memo, vec![0; 54]);
    assert_eq!(transaction.unsigned.chain_id, ChainId([0x47; 32]));
    assert_eq!(transaction.unsigned.amount, Amount(1));
    assert_eq!(transaction.unsigned.nonce, Nonce(0));
    assert_eq!(transaction.unsigned.valid_until_height, 10_000_000);
    assert_eq!(
        verify_transaction_signature(&transaction).unwrap(),
        transaction.unsigned.recipient
    );
    let mut tagged = bytes.clone();
    tagged.insert(bytes.len() - 64, 1);
    assert!(strict_decode::<SignedTransfer>(&tagged, 4096).is_err());
}

#[test]
fn transaction_signing_binds_every_unsigned_field() {
    let pair = Ed25519KeyPair::from_seed([7; 32]).unwrap();
    let unsigned = UnsignedTransfer {
        chain_id: ChainId([1; 32]),
        sender_public_key: pair.public_key(),
        recipient: Address32([2; 32]),
        amount: Amount(50),
        nonce: Nonce(3),
        valid_until_height: 10,
        memo: b"guppy".to_vec(),
    };
    let signed = pair.sign_transfer(unsigned).unwrap();
    let sender = verify_transaction_signature(&signed).unwrap();
    assert_eq!(sender, address_from_public_key(&pair.public_key()));
    let original_id = transaction_id(&signed).unwrap();
    let canonical = strict_encode(&signed).unwrap();
    assert_eq!(
        transaction_id_from_canonical_bytes(&canonical).unwrap(),
        original_id
    );

    let mut tampered = signed.clone();
    tampered.unsigned.amount = Amount(51);
    assert!(verify_transaction_signature(&tampered).is_err());
    assert_ne!(transaction_id(&tampered).unwrap(), original_id);
}

#[test]
fn x25519_matches_rfc7748_public_and_shared_vectors() {
    let alice = X25519Secret::from_bytes(decode(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = X25519Secret::from_bytes(decode(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    assert_eq!(
        alice.public_key().0,
        decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public_key().0,
        decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let domain = PairwiseDomain {
        genesis_hash: Hash32([1; 32]),
        membership_hash: Hash32([2; 32]),
        epoch: Epoch(3),
        protocol_id: ProtocolId(4),
        sender: NodeId(1),
        recipient: NodeId(2),
    };
    let alice_key = derive_pairwise_hmac_key(&alice, &bob.public_key(), domain).unwrap();
    let bob_key = derive_pairwise_hmac_key(&bob, &alice.public_key(), domain).unwrap();
    let message = MessageId([9; 32]);
    let tag = alice_key.sign(&message);
    assert_eq!(
        tag,
        decode("0d30d4a230901aafb208a8775996fe44e6ab4283529d5cc81e4407a951f9c71b")
    );
    bob_key.verify(&message, &tag).unwrap();
    let mut changed = tag;
    changed[0] ^= 1;
    assert!(bob_key.verify(&message, &changed).is_err());
}

#[test]
fn pairwise_self_mac_uses_the_same_direction_bound_hkdf_domain() {
    let local = X25519Secret::from_bytes(decode(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let self_domain = PairwiseDomain {
        genesis_hash: Hash32([1; 32]),
        membership_hash: Hash32([2; 32]),
        epoch: Epoch(3),
        protocol_id: ProtocolId(4),
        sender: NodeId(1),
        recipient: NodeId(1),
    };
    let self_key =
        derive_pairwise_hmac_key(&local, &local.public_key(), self_domain).expect("self MAC key");
    let message = MessageId([9; 32]);
    let tag = self_key.sign(&message);
    self_key.verify(&message, &tag).expect("self MAC verifies");

    let changed_domain = PairwiseDomain {
        recipient: NodeId(2),
        ..self_domain
    };
    let changed_key = derive_pairwise_hmac_key(&local, &local.public_key(), changed_domain)
        .expect("direction-changed key");
    assert!(changed_key.verify(&message, &tag).is_err());
}

#[test]
fn state_root_is_order_independent_and_rejects_duplicates() {
    let alice = (Address32([1; 32]), Balance(10), Nonce(1));
    let bob = (Address32([0x80; 32]), Balance(20), Nonce(2));
    let first = state_root(&[alice, bob]).unwrap();
    let second = state_root(&[bob, alice]).unwrap();
    assert_eq!(first, second);
    assert_ne!(first, empty_state_root().unwrap());
    assert!(state_root(&[alice, alice]).is_err());
}

#[test]
fn patricia_state_roots_have_frozen_golden_vectors() {
    assert_eq!(
        empty_state_root().unwrap().0,
        decode("a96f56fd1a630cc4407659ee06fdb2a2933f77f6f2745a039873b8db6bf2c5ba")
    );
    let zero = Address32([0; 32]);
    assert_eq!(
        state_root(&[(zero, Balance(0), Nonce(0))]).unwrap().0,
        decode("d5b2c7e7c6414263e9af8d54e3e4130de3a89c6eb608ea2841fe52e2384d61aa")
    );
    let mut adjacent = zero;
    adjacent.0[31] = 1;
    let accounts = [
        (zero, Balance(10), Nonce(1)),
        (adjacent, Balance(20), Nonce(2)),
        (Address32([0x80; 32]), Balance(30), Nonce(3)),
    ];
    assert_eq!(
        state_root(&accounts[..2]).unwrap().0,
        decode("dd9ed6b46ee38f5b1b0bd6ee5082daedad11b2d345e7bbb49ebcea25d9077918")
    );
    assert_eq!(
        state_root(&accounts).unwrap().0,
        decode("22771fb6981a58aa7e31b29933c3fcd60f16e34726b133e8d4800334977a9a9c")
    );
    assert_eq!(
        state_root(&accounts).unwrap(),
        state_root(&[accounts[2], accounts[0], accounts[1]]).unwrap()
    );
}

#[test]
fn domain_separation_changes_identical_payloads() {
    let bytes = [42_u8; 8];
    assert_ne!(
        domain_hash("transaction/id", &bytes).unwrap(),
        domain_hash("transaction/sign", &bytes).unwrap()
    );
}

#[test]
fn delivery_batch_hashes_match_materialized_bytes_and_preserve_validation() {
    for count in [1_u32, 2, 3, 4, 64] {
        let mut core = DeliveryBatchCore {
            deliveries: (0..count)
                .map(|index| DeliveryCore {
                    chain_id: ChainId([1; 32]),
                    genesis_hash: Hash32([2; 32]),
                    protocol_id: ProtocolId(3),
                    epoch: Epoch(1),
                    membership_hash: Hash32([3; 32]),
                    consensus_position: ConsensusPosition {
                        position_kind: ConsensusPositionKind::Slot,
                        instance: 0,
                        index: u64::from(count),
                    },
                    decision_identity: Hash32([4; 32]),
                    decision_offset: count - index - 1,
                    delivered_value: DecisionValue::Block(BlockValue {
                        block_id: BlockId([u8::try_from(index + 1).unwrap(); 32]),
                        parent_block_id: BlockId([u8::try_from(index).unwrap(); 32]),
                        height: u64::from(index) + 1,
                    }),
                })
                .collect(),
        };
        let canonical = borsh::to_vec(&core).unwrap();
        let batch_id = delivery_batch_id(&core).unwrap();
        assert_eq!(
            batch_id,
            DeliveryBatchId(domain_hash("ledger/delivery-batch", &canonical).unwrap().0),
        );
        let decision_evidence_id = DecisionEvidenceId([5; 32]);
        let mut evidence = DeliveryBatchEvidence {
            delivery_batch_id: batch_id,
            decision_evidence_id,
            evidence_bundles: core
                .deliveries
                .iter()
                .enumerate()
                .map(|(index, delivery)| FinalityEvidenceBundle {
                    delivery_core: delivery.clone(),
                    decision_evidence_id,
                    delivery_ancestry_index: Some(u32::try_from(index).unwrap()),
                })
                .collect(),
        };
        let canonical = borsh::to_vec(&evidence).unwrap();
        assert_eq!(
            delivery_batch_evidence_id(&evidence).unwrap(),
            domain_hash("ledger/delivery-batch-evidence", &canonical).unwrap(),
        );

        core.deliveries.clear();
        assert!(matches!(
            delivery_batch_id(&core),
            Err(CryptoError::Validation(ValidationError::Required {
                field: "DeliveryBatchCore.deliveries",
            })),
        ));
        evidence.evidence_bundles[0].decision_evidence_id = DecisionEvidenceId([6; 32]);
        assert!(matches!(
            delivery_batch_evidence_id(&evidence),
            Err(CryptoError::Validation(
                ValidationError::ProjectionMismatch {
                    field: "DeliveryBatchEvidence.decision_evidence_id",
                }
            )),
        ));
    }
}

#[test]
fn full_block_projection_recomputes_signatures_transaction_ids_and_root() {
    let key = Ed25519KeyPair::from_seed([0x21; 32]).unwrap();
    let chain_id = ChainId([0x31; 32]);
    let transaction = key
        .sign_transfer(UnsignedTransfer {
            chain_id,
            sender_public_key: key.public_key(),
            recipient: Address32([0x41; 32]),
            amount: Amount(7),
            nonce: Nonce(0),
            valid_until_height: 10,
            memo: b"projection".to_vec(),
        })
        .unwrap();
    let body = BlockBody(vec![transaction.clone()]);
    let transaction_id = transaction_id(&transaction).unwrap();
    let mut block = FullBlock {
        header: BlockHeader {
            chain_id,
            genesis_hash: Hash32([0x51; 32]),
            epoch: 0,
            height: 1,
            parent_block_id: BlockId([0x61; 32]),
            tx_count: 1,
            tx_root: tx_root(&[transaction_id]).unwrap(),
            state_root: Hash32([0x71; 32]),
            body_bytes: u32::try_from(borsh::to_vec(&body).unwrap().len()).unwrap(),
        },
        body,
    };
    validate_full_block(&block).unwrap();

    block.header.tx_root.0[0] ^= 1;
    assert!(validate_full_block(&block).is_err());
}

#[test]
fn one_validated_block_capability_checks_multiple_receipt_projections() {
    let key = Ed25519KeyPair::from_seed([0x22; 32]).unwrap();
    let chain_id = ChainId([0x32; 32]);
    let transactions = [0_u64, 1]
        .into_iter()
        .map(|nonce| {
            key.sign_transfer(UnsignedTransfer {
                chain_id,
                sender_public_key: key.public_key(),
                recipient: Address32([0x42; 32]),
                amount: Amount(7),
                nonce: Nonce(nonce),
                valid_until_height: 10,
                memo: vec![u8::try_from(nonce).unwrap()],
            })
            .unwrap()
        })
        .collect::<Vec<_>>();
    let transaction_ids = transactions
        .iter()
        .map(|transaction| transaction_id(transaction).unwrap())
        .collect::<Vec<_>>();
    let body = BlockBody(transactions);
    let block = FullBlock {
        header: BlockHeader {
            chain_id,
            genesis_hash: Hash32([0x52; 32]),
            epoch: 0,
            height: 1,
            parent_block_id: BlockId([0x62; 32]),
            tx_count: 2,
            tx_root: tx_root(&transaction_ids).unwrap(),
            state_root: Hash32([0x72; 32]),
            body_bytes: u32::try_from(borsh::to_vec(&body).unwrap().len()).unwrap(),
        },
        body,
    };
    let results = transaction_ids
        .iter()
        .map(|tx_id| ExecutionResultCore {
            tx_id: *tx_id,
            result_code: EXECUTION_SUCCESS,
            changed_accounts: Vec::new(),
        })
        .collect::<Vec<_>>();
    let validated = ValidatedReceiptBlock::new(&block).expect("one whole-block validation");
    let mut projection_checks = 0;
    for (index, (tx_id, result)) in transaction_ids.iter().zip(&results).enumerate() {
        let match_core = ReceiptMatchCore {
            chain_id,
            genesis_hash: block.header.genesis_hash,
            membership_hash: Hash32([0x82; 32]),
            tx_id: *tx_id,
            block_id: validated.block_id(),
            block_height: block.header.height,
            tx_index: u32::try_from(index).unwrap(),
            execution_result_code: result.result_code,
            execution_result_digest: execution_result_digest(result).unwrap(),
            state_root: block.header.state_root,
            protocol_id: ProtocolId(1),
            epoch: Epoch(0),
        };
        validated
            .validate_transaction(&match_core, result)
            .expect("receipt projection");
        projection_checks += 1;
    }
    assert_eq!(projection_checks, 2);

    let result = &results[0];
    let mismatched = ReceiptMatchCore {
        chain_id,
        genesis_hash: block.header.genesis_hash,
        membership_hash: Hash32([0x82; 32]),
        tx_id: transaction_ids[1],
        block_id: validated.block_id(),
        block_height: block.header.height,
        tx_index: 0,
        execution_result_code: result.result_code,
        execution_result_digest: execution_result_digest(result).unwrap(),
        state_root: block.header.state_root,
        protocol_id: ProtocolId(1),
        epoch: Epoch(0),
    };
    assert!(validated.validate_transaction(&mismatched, result).is_err());
}

#[test]
fn decision_evidence_recomputes_every_ancestry_block_id() {
    let empty_body = BlockBody(Vec::new());
    let body_bytes = u32::try_from(borsh::to_vec(&empty_body).unwrap().len()).unwrap();
    let common = (ChainId([1; 32]), Hash32([2; 32]), tx_root(&[]).unwrap());
    let first = BlockHeader {
        chain_id: common.0,
        genesis_hash: common.1,
        epoch: 0,
        height: 1,
        parent_block_id: BlockId([3; 32]),
        tx_count: 1,
        tx_root: common.2,
        state_root: Hash32([4; 32]),
        body_bytes,
    };
    let first_id = block_id(&first).unwrap();
    let second = BlockHeader {
        height: 2,
        parent_block_id: first_id,
        state_root: Hash32([5; 32]),
        ..first.clone()
    };
    let second_id = block_id(&second).unwrap();
    let mut evidence = DecisionEvidence {
        verified_decision_core: VerifiedDecisionCore {
            chain_id: common.0,
            genesis_hash: common.1,
            protocol_id: ProtocolId(4),
            epoch: Epoch(0),
            membership_hash: Hash32([6; 32]),
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Chain,
                instance: 0,
                index: 0,
            },
            decision_value: DecisionValue::Block(BlockValue {
                block_id: second_id,
                parent_block_id: first_id,
                height: 2,
            }),
        },
        logical_ancestry_headers: vec![first.clone(), second],
        native_proof_evidence: None,
    };
    validate_decision_evidence(&evidence).unwrap();

    evidence.verified_decision_core.protocol_id = ProtocolId(3);
    evidence
        .verified_decision_core
        .consensus_position
        .position_kind = ConsensusPositionKind::Slot;
    evidence.verified_decision_core.consensus_position.index = 2;
    let decision = &evidence.verified_decision_core;
    let delivery = DeliveryCore {
        chain_id: decision.chain_id,
        genesis_hash: decision.genesis_hash,
        protocol_id: decision.protocol_id,
        epoch: decision.epoch,
        membership_hash: decision.membership_hash,
        consensus_position: decision.consensus_position.clone(),
        decision_identity: decision_identity(decision).unwrap(),
        decision_offset: 1,
        delivered_value: DecisionValue::Block(BlockValue {
            block_id: first_id,
            parent_block_id: first.parent_block_id,
            height: first.height,
        }),
    };
    ValidatedDecisionEvidence::new(&evidence)
        .unwrap()
        .validate_delivery(&delivery, Some(0))
        .unwrap();

    let evidence_id = decision_evidence_id(&evidence).unwrap();
    let bundle = FinalityEvidenceBundle {
        delivery_core: delivery.clone(),
        decision_evidence_id: evidence_id,
        delivery_ancestry_index: Some(0),
    };
    let signing_key = Ed25519KeyPair::from_seed([0x81; 32]).unwrap();
    let member = Member {
        node_id: NodeId(1),
        ed25519_public_key: signing_key.public_key(),
        x25519_public_key: X25519PublicKey([0x82; 32]),
    };
    let match_core = ReceiptMatchCore {
        chain_id: decision.chain_id,
        genesis_hash: decision.genesis_hash,
        membership_hash: decision.membership_hash,
        tx_id: TxId([0x83; 32]),
        block_id: first_id,
        block_height: first.height,
        tx_index: 0,
        execution_result_code: 0,
        execution_result_digest: Hash32([0x84; 32]),
        state_root: first.state_root,
        protocol_id: decision.protocol_id,
        epoch: decision.epoch,
    };
    let finality_reference = FinalityReferenceCore {
        reference_kind: FinalityReferenceKind::AdapterOnly,
        consensus_position: decision.consensus_position.clone(),
        decision_identity: decision_identity(decision).unwrap(),
        delivery_id: delivery_id(&delivery).unwrap(),
        decision_evidence_id: evidence_id,
        ancestry_path_digest: ancestry_path_digest(&[first_id, second_id]).unwrap(),
        native_proof: None,
    };
    let match_digest = receipt_match_digest(&match_core).unwrap();
    let signature_digest = receipt_signature_digest(match_digest, &finality_reference).unwrap();
    let receipt = ReplicaFinalizedReceipt {
        match_core,
        finality_reference,
        signer: member.node_id,
        signature: signing_key.sign(signature_digest.as_bytes()),
        evidence_bundle: bundle,
        diagnostic_ledger_revision: 1,
    };
    assert_eq!(
        validate_replica_receipt(&receipt, &evidence, &member).unwrap(),
        match_digest
    );

    let authoritative = ValidatedDecisionEvidence::new(&evidence).unwrap();
    let structural = ValidatedDecisionEvidenceStructure::new(&evidence).unwrap();
    assert_eq!(authoritative.id(), evidence_id);
    assert_eq!(authoritative.ancestry_ids(), &[first_id, second_id]);
    assert_eq!(structural.id(), evidence_id);
    assert_eq!(
        authoritative.validate_receipt(&receipt, &member).unwrap(),
        match_digest
    );
    assert_eq!(
        structural.validate_receipt(&receipt, &member).unwrap(),
        match_digest
    );

    let mut head_receipt = receipt.clone();
    let head = &evidence.logical_ancestry_headers[1];
    head_receipt.match_core.block_id = second_id;
    head_receipt.match_core.block_height = head.height;
    head_receipt.match_core.state_root = head.state_root;
    head_receipt.evidence_bundle.delivery_ancestry_index = Some(1);
    let delivery = &mut head_receipt.evidence_bundle.delivery_core;
    delivery.delivered_value = decision.decision_value.clone();
    delivery.decision_offset = 0;
    head_receipt.finality_reference.delivery_id = delivery_id(delivery).unwrap();
    head_receipt.finality_reference.ancestry_path_digest =
        ancestry_path_digest(&[second_id]).unwrap();
    let head_digest = receipt_match_digest(&head_receipt.match_core).unwrap();
    head_receipt.signature = signing_key.sign(
        receipt_signature_digest(head_digest, &head_receipt.finality_reference)
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(
        authoritative
            .validate_receipt(&head_receipt, &member)
            .unwrap(),
        head_digest
    );
    assert_eq!(
        structural.validate_receipt(&head_receipt, &member).unwrap(),
        head_digest
    );

    let mutations: [fn(&mut ReplicaFinalizedReceipt); 11] = [
        |receipt| receipt.match_core.tx_index = 1,
        |receipt| {
            receipt.finality_reference.decision_evidence_id.0[0] ^= 1;
            receipt.evidence_bundle.decision_evidence_id =
                receipt.finality_reference.decision_evidence_id;
        },
        |receipt| receipt.finality_reference.delivery_id.0[0] ^= 1,
        |receipt| receipt.finality_reference.ancestry_path_digest.0[0] ^= 1,
        |receipt| receipt.evidence_bundle.delivery_ancestry_index = Some(1),
        |receipt| receipt.evidence_bundle.delivery_core.decision_offset = 0,
        |receipt| receipt.match_core.chain_id.0[0] ^= 1,
        |receipt| receipt.match_core.state_root.0[0] ^= 1,
        |receipt| receipt.match_core.block_id.0[0] ^= 1,
        |receipt| receipt.finality_reference.reference_kind = FinalityReferenceKind::Direct,
        |receipt| {
            receipt.finality_reference.native_proof = Some(NativeProofRef {
                native_proof_kind: 1,
                native_proof_digest: Hash32([0x85; 32]),
            });
        },
    ];
    for (index, mutate) in mutations.into_iter().enumerate() {
        let mut tampered = receipt.clone();
        mutate(&mut tampered);
        // A valid signature must not hide a broken evidence/projection binding.
        let digest = receipt_signature_digest(
            receipt_match_digest(&tampered.match_core).unwrap(),
            &tampered.finality_reference,
        )
        .unwrap();
        tampered.signature = signing_key.sign(digest.as_bytes());
        assert!(
            authoritative.validate_receipt(&tampered, &member).is_err(),
            "mutation {index}"
        );
        assert!(
            structural.validate_receipt(&tampered, &member).is_err(),
            "mutation {index}"
        );
    }
    let mut invalid_signature = receipt.clone();
    invalid_signature.signature.0[0] ^= 1;
    assert!(
        authoritative
            .validate_receipt(&invalid_signature, &member)
            .is_err()
    );
    assert!(
        structural
            .validate_receipt(&invalid_signature, &member)
            .is_err()
    );
    let mut wrong_member = member.clone();
    wrong_member.node_id = NodeId(2);
    assert!(
        authoritative
            .validate_receipt(&receipt, &wrong_member)
            .is_err()
    );
    assert!(
        structural
            .validate_receipt(&receipt, &wrong_member)
            .is_err()
    );

    evidence.logical_ancestry_headers[0].state_root.0[0] ^= 1;
    assert!(evidence.validate().is_ok());
    assert!(validate_decision_evidence(&evidence).is_err());
    assert!(ValidatedDecisionEvidence::new(&evidence).is_err());
    assert!(ValidatedDecisionEvidenceStructure::new(&evidence).is_err());
}
