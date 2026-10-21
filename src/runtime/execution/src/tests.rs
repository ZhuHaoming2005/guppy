use std::sync::Arc;

use borsh::to_vec;
use crypto::{Ed25519KeyPair, block_id, tx_root};
use proptest::prelude::*;
use types::{
    Address32, Amount, Balance, BlockBody, BlockId, ChainId, EXECUTION_SUCCESS, Ed25519Signature,
    Hash32, Nonce, SignedTransfer, UnsignedTransfer,
};

use super::*;

#[test]
fn canonical_block_reuses_bytes_but_rechecks_content_parent_and_configuration() {
    let sender = key(64);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let verifier = BatchVerifier::new(2, 64);
    let candidates = verifier
        .verify_typed_batch(config(), [transfer(&sender, address(&sender), 1, 0)])
        .unwrap();
    let block = build_block_from_verified_with_pool(
        config(),
        &parent,
        candidates.iter().cloned(),
        (1, config().max_block_bytes),
        true,
        &verifier.execution_pool(),
    )
    .unwrap();
    let bytes = block.shared_canonical_block_bytes();
    let prepared =
        prepare_canonical_block(config(), block.block_id(), Arc::clone(&bytes), &verifier).unwrap();
    assert!(Arc::ptr_eq(&bytes, &prepared.canonical_block_bytes()));
    assert!(Arc::ptr_eq(&candidates[0], &prepared.transactions()[0]));
    assert_eq!(
        execute_prepared_block(config(), &parent, &prepared).unwrap(),
        block
    );
    let mut wrong_parent = parent.clone();
    wrong_parent.block_id = BlockId([0xff; 32]);
    assert!(execute_prepared_block(config(), &wrong_parent, &prepared).is_err());
    let mut corrupt = bytes.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(
        prepare_canonical_block(config(), block.block_id(), Arc::from(corrupt), &verifier).is_err()
    );
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(
        prepare_canonical_block(config(), block.block_id(), Arc::from(trailing), &verifier)
            .is_err()
    );
    let mut constrained = config();
    constrained.max_tx_bytes = 100;
    assert!(prepare_canonical_block(constrained, block.block_id(), bytes, &verifier).is_err());
}

fn config() -> ExecutionConfig {
    ExecutionConfig {
        chain_id: ChainId([0x11; 32]),
        genesis_hash: Hash32([0x22; 32]),
        epoch: 1,
        max_tx_bytes: 4_096,
        max_memo_bytes: 128,
        max_transactions_per_block: 128,
        max_block_bytes: 1_000_000,
        max_tx_lifetime_blocks: 20,
    }
}

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed([seed; 32]).expect("test key")
}

fn address(key: &Ed25519KeyPair) -> Address32 {
    crypto::address_from_public_key(&key.public_key())
}

fn transfer(
    key: &Ed25519KeyPair,
    recipient: Address32,
    amount: u128,
    nonce: u64,
) -> SignedTransfer {
    transfer_with_memo(key, recipient, amount, nonce, Vec::new())
}

fn transfer_with_memo(
    key: &Ed25519KeyPair,
    recipient: Address32,
    amount: u128,
    nonce: u64,
    memo: Vec<u8>,
) -> SignedTransfer {
    key.sign_transfer(UnsignedTransfer {
        chain_id: config().chain_id,
        sender_public_key: key.public_key(),
        recipient,
        amount: Amount(amount),
        nonce: Nonce(nonce),
        valid_until_height: 10,
        memo,
    })
    .expect("signed transfer")
}

fn parent(accounts: impl IntoIterator<Item = (Address32, AccountState)>) -> ParentState {
    ParentState {
        block_id: types::BlockId([0x33; 32]),
        height: 0,
        state: StateSnapshot::new(accounts).expect("parent state"),
    }
}

#[test]
fn admission_snapshots_preserve_retained_forks_conflicts_and_expiry() {
    let sender = key(77);
    let recipient = key(78);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let verifier = BatchVerifier::new(2, 128);
    let candidates = verifier
        .verify_typed_batch(
            config(),
            std::iter::once(transfer(&sender, address(&recipient), 2, 0))
                .chain((0..72).map(|nonce| transfer(&sender, address(&sender), 1, nonce))),
        )
        .unwrap();
    let mut index = ProposalIndex::new();
    for candidate in &candidates {
        index
            .entry(candidate.sender())
            .or_default()
            .insert((candidate.transaction().unsigned.nonce, candidate.tx_id()));
    }
    let captured = index.clone();
    index.clear();
    for nonce in [0, 1, 64, 71, 72] {
        let mut fork = parent.clone();
        fork.state = parent
            .state
            .apply_batch([(
                address(&sender),
                AccountState {
                    balance: Balance(100),
                    next_nonce: Nonce(nonce),
                },
            )])
            .unwrap();
        for height in [0, 10] {
            fork.height = height;
            for window in [&candidates[..], &candidates[1..], &candidates[2..]] {
                let regular = build_block_from_verified_with_pool(
                    config(),
                    &fork,
                    window.iter().cloned(),
                    (3, 1_000_000),
                    true,
                    &verifier.execution_pool(),
                )
                .unwrap();
                let indexed = build_block_from_indexed_verified_with_pool(
                    config(),
                    &fork,
                    &window.iter().map(|tx| (tx.tx_id(), tx.clone())).collect(),
                    (3, 1_000_000),
                    true,
                    &verifier.execution_pool(),
                    &captured,
                )
                .unwrap();
                assert_eq!(indexed, regular);
                assert!(
                    indexed
                        .transactions()
                        .iter()
                        .all(|tx| window.iter().any(|candidate| candidate.tx_id() == tx.tx_id))
                );
            }
        }
    }
}

#[test]
fn verifier_preserves_order_and_reuses_success_tokens() {
    let first = key(1);
    let second = key(2);
    let transactions = vec![
        transfer(&first, Address32([0x81; 32]), 1, 0),
        transfer(&second, Address32([0x82; 32]), 1, 0),
    ];
    let verifier = BatchVerifier::new(4, 8);
    let initial = verifier
        .verify_typed_batch(config(), transactions.clone())
        .expect("initial verification");
    let cached = verifier
        .verify_typed_batch(config(), transactions)
        .expect("cached verification");
    assert_eq!(initial.len(), 2);
    assert!(Arc::ptr_eq(&initial[0], &cached[0]));
    assert!(Arc::ptr_eq(&initial[1], &cached[1]));
    assert_ne!(initial[0].tx_id(), initial[1].tx_id());
}

#[test]
fn shared_verification_cache_reuses_tokens_across_independent_pools() {
    let shared_cache = VerificationCache::new(VerificationCacheLimits::new(8, 1_000_000));
    let ingress = BatchVerifier::with_shared_cache(ExecutionPool::new(1), shared_cache.clone());
    let consensus = BatchVerifier::with_shared_cache(ExecutionPool::new(2), shared_cache.clone());

    assert_eq!(ingress.workers(), 1);
    assert_eq!(consensus.workers(), 2);
    let ingress_thread = ingress
        .execution_pool()
        .map_ordered(vec![()], |()| std::thread::current().id())
        .expect("ingress pool task")
        .remove(0);
    let consensus_thread = consensus
        .execution_pool()
        .map_ordered(vec![()], |()| std::thread::current().id())
        .expect("consensus pool task")
        .remove(0);
    assert_ne!(
        ingress_thread, consensus_thread,
        "the pools must not share a worker queue"
    );

    let sender = key(17);
    let transactions = vec![
        transfer(&sender, Address32([0x91; 32]), 1, 0),
        transfer(&sender, Address32([0x92; 32]), 1, 1),
    ];
    let prepared_by_ingress = ingress
        .verify_typed_batch(config(), transactions.clone())
        .expect("ingress verification");
    let reused_by_consensus = consensus
        .verify_typed_batch(config(), transactions)
        .expect("consensus cache reuse");

    assert_eq!(ingress.signature_verification_count(), 2);
    assert_eq!(consensus.signature_verification_count(), 0);
    assert!(Arc::ptr_eq(
        &prepared_by_ingress[0],
        &reused_by_consensus[0]
    ));
    assert!(Arc::ptr_eq(
        &prepared_by_ingress[1],
        &reused_by_consensus[1]
    ));
    assert_eq!(shared_cache.usage().entries, 2);
    assert_eq!(shared_cache.usage(), ingress.cache_usage());
    assert_eq!(shared_cache.usage(), consensus.cache_usage());
}

#[test]
fn verified_token_promotion_reuses_an_independent_cache_without_signature_work() {
    let ingress = BatchVerifier::new(1, 8);
    let consensus = BatchVerifier::new(2, 8);
    let sender = key(19);
    let transaction = transfer(&sender, Address32([0x95; 32]), 1, 0);

    let ingress_token = ingress
        .verify_typed_batch(config(), [transaction.clone()])
        .expect("ingress verification")
        .remove(0);
    let promoted = consensus
        .promote_verified(Arc::clone(&ingress_token))
        .expect("promote verified capability");
    let consensus_token = consensus
        .verify_typed_batch(config(), [transaction])
        .expect("consensus cache lookup")
        .remove(0);

    assert_eq!(ingress.signature_verification_count(), 1);
    assert_eq!(consensus.signature_verification_count(), 0);
    assert!(Arc::ptr_eq(&ingress_token, &promoted));
    assert!(Arc::ptr_eq(&promoted, &consensus_token));
}

#[test]
fn canonical_batch_rejects_noncanonical_or_invalid_signatures() {
    let sender = key(3);
    let transaction = transfer(&sender, Address32([0x83; 32]), 1, 0);
    let verifier = BatchVerifier::new(2, 4);
    let canonical = to_vec(&transaction).expect("canonical transaction");
    verifier
        .verify_canonical_batch(config(), std::slice::from_ref(&canonical))
        .expect("warm the cache before rejecting altered inputs");
    assert_eq!(verifier.signature_verification_count(), 1);
    let mut trailing = canonical;
    trailing.push(0);
    assert!(matches!(
        verifier.verify_canonical_batch(config(), &[trailing]),
        Err(ExecutionError::Encoding)
    ));
    assert_eq!(verifier.signature_verification_count(), 1);

    let mut invalid = transaction;
    invalid.signature = Ed25519Signature([0; 64]);
    assert!(matches!(
        verifier.verify_typed_batch(config(), [invalid]),
        Err(ExecutionError::InvalidSignature)
    ));
    assert_eq!(verifier.signature_verification_count(), 2);
}

#[test]
fn shared_canonical_batch_matches_borrowed_verification() {
    let sender = key(18);
    let canonical = vec![
        to_vec(&transfer(&sender, Address32([0x93; 32]), 1, 0)).expect("canonical transaction"),
        to_vec(&transfer(&sender, Address32([0x94; 32]), 1, 1)).expect("canonical transaction"),
    ];
    let verifier = BatchVerifier::new(2, 8);
    let borrowed = verifier
        .verify_canonical_batch(config(), &canonical)
        .expect("borrowed verification");
    let shared = verifier
        .verify_shared_canonical_batch_with_limits(
            config(),
            canonical.into_iter().map(Arc::from).collect(),
            CandidateBatchLimits::new(8, 4096),
        )
        .expect("shared verification");
    assert_eq!(borrowed, shared);
    assert!(Arc::ptr_eq(&borrowed[0], &shared[0]));
    assert!(Arc::ptr_eq(&borrowed[1], &shared[1]));
    let typed = verifier
        .verify_typed_batch(
            config(),
            borrowed
                .iter()
                .map(|verified| verified.transaction().clone()),
        )
        .expect("typed preparation reuses the canonical cache entries");
    for (original, reused) in borrowed.iter().zip(typed) {
        assert!(Arc::ptr_eq(original, &reused));
    }
    assert_eq!(verifier.signature_verification_count(), 2);
}

#[test]
fn strict_batch_caches_successes_before_returning_the_first_bad_signature() {
    let sender = key(19);
    let valid = transfer(&sender, Address32([0x95; 32]), 1, 0);
    let mut invalid = transfer(&sender, Address32([0x96; 32]), 1, 1);
    invalid.signature = Ed25519Signature([0; 64]);
    let valid_bytes = to_vec(&valid).expect("canonical valid transaction");
    let invalid_bytes = to_vec(&invalid).expect("canonical invalid transaction");
    let verifier = BatchVerifier::new(2, 8);

    assert!(matches!(
        verifier.verify_canonical_batch(config(), &[valid_bytes.clone(), invalid_bytes]),
        Err(ExecutionError::InvalidSignature)
    ));
    assert_eq!(verifier.signature_verification_count(), 2);

    verifier
        .verify_canonical_batch(config(), &[valid_bytes])
        .expect("successful sibling was retained in the bounded cache");
    assert_eq!(verifier.signature_verification_count(), 2);
}

#[test]
fn conflicting_candidates_include_only_one_spend() {
    let sender = key(4);
    let sender_address = address(&sender);
    let parent = parent([(
        sender_address,
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let executed = build_block(
        config(),
        &parent,
        [
            transfer(&sender, Address32([0x91; 32]), 60, 0),
            transfer(&sender, Address32([0x92; 32]), 70, 0),
        ],
        2,
        1_000_000,
    )
    .expect("one conflict-free choice");
    assert_eq!(executed.transactions().len(), 1);
    assert_eq!(executed.block().header.tx_count, 1);
    assert_eq!(
        executed.post_state().account(sender_address).next_nonce,
        Nonce(1)
    );
}

#[test]
fn transfer_deltas_preserve_sorted_digests_and_self_transfer_semantics() {
    let sender = key(84);
    let sender_address = address(&sender);
    for recipient in [Address32([0; 32]), sender_address, Address32([0xff; 32])] {
        let mut accounts = vec![(
            sender_address,
            AccountState {
                balance: Balance(100),
                next_nonce: Nonce(0),
            },
        )];
        if recipient != sender_address {
            accounts.push((
                recipient,
                AccountState {
                    balance: Balance(40),
                    next_nonce: Nonce(9),
                },
            ));
        }
        let parent = parent(accounts);
        let root_before = parent.state.root();
        let transaction = transfer(&sender, recipient, 30, 0);
        let tx_id = crypto::transaction_id(&transaction).unwrap();
        let executed = build_block(config(), &parent, [transaction], 1, 1_000_000).unwrap();
        let sender_update = types::ChangedAccount {
            address: sender_address,
            balance: Balance(if recipient == sender_address { 100 } else { 70 }),
            next_nonce: Nonce(1),
        };
        let recipient_update = types::ChangedAccount {
            address: recipient,
            balance: Balance(70),
            next_nonce: Nonce(9),
        };
        let expected = match recipient.cmp(&sender_address) {
            std::cmp::Ordering::Less => vec![recipient_update, sender_update],
            std::cmp::Ordering::Equal => vec![sender_update],
            std::cmp::Ordering::Greater => vec![sender_update, recipient_update],
        };
        assert_eq!(executed.account_updates(), expected);
        assert_eq!(
            executed.transactions()[0].result_digest,
            crypto::execution_result_digest(&types::ExecutionResultCore {
                tx_id,
                result_code: EXECUTION_SUCCESS,
                changed_accounts: expected,
            })
            .unwrap()
        );
        assert_eq!(parent.state.root(), root_before);
        assert_eq!(parent.state.account(sender_address).balance, Balance(100));
        assert_eq!(parent.state.account(sender_address).next_nonce, Nonce(0));
    }
}

#[test]
fn conflict_wave_execution_matches_serial_execution() {
    let first = key(5);
    let second = key(6);
    let first_address = address(&first);
    let second_address = address(&second);
    let recipient = Address32([0xA3; 32]);
    let parent = parent([
        (
            first_address,
            AccountState {
                balance: Balance(100),
                next_nonce: Nonce(0),
            },
        ),
        (
            second_address,
            AccountState {
                balance: Balance(0),
                next_nonce: Nonce(0),
            },
        ),
    ]);
    let built = build_block(
        config(),
        &parent,
        [
            transfer(&first, second_address, 40, 0),
            transfer(&second, recipient, 20, 0),
        ],
        2,
        1_000_000,
    )
    .expect("dependent chain block");
    assert_eq!(built.block().header.tx_count, 2);

    let verifier = BatchVerifier::new(4, 16);
    let prepared = prepare_block(
        config(),
        &parent,
        built.block_id(),
        built.block().clone(),
        &verifier,
    )
    .expect("prepared block");
    let serial = execute_prepared_block_with_workers(config(), &parent, &prepared, 1)
        .expect("serial execution");
    let parallel = execute_prepared_block_with_workers(config(), &parent, &prepared, 4)
        .expect("parallel execution");
    assert_eq!(serial, parallel);
    assert_eq!(
        parallel.post_state().account(first_address).balance,
        Balance(60)
    );
    assert_eq!(
        parallel.post_state().account(second_address).balance,
        Balance(20)
    );
    assert_eq!(
        parallel.post_state().account(second_address).next_nonce,
        Nonce(1)
    );
    assert_eq!(
        parallel.post_state().account(recipient).balance,
        Balance(20)
    );
}

#[test]
fn new_account_execution_matches_parallel_and_serial_execution() {
    let sender = key(51);
    let recipient = Address32([0xF1; 32]);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let built = build_block(
        config(),
        &parent,
        [transfer(&sender, recipient, 1, 0)],
        1,
        1_000_000,
    )
    .expect("new-account proposal");
    assert_eq!(built.post_state().account_count(), 2);

    let verifier = BatchVerifier::new(2, 4);
    let prepared = prepare_block(
        config(),
        &parent,
        built.block_id(),
        built.block().clone(),
        &verifier,
    )
    .expect("prepared new-account block");
    let serial = execute_prepared_block_serial_for_test(config(), &parent, &prepared)
        .expect("serial exact-boundary execution");
    let parallel = execute_prepared_block_with_workers(config(), &parent, &prepared, 4)
        .expect("parallel exact-boundary execution");
    assert_eq!(parallel, serial);
    assert_eq!(parallel.post_state().account_count(), 2);
}

#[test]
fn shared_new_recipient_matches_parallel_and_serial_execution() {
    let senders = (61..=124).map(key).collect::<Vec<_>>();
    let recipient = Address32([0xF6; 32]);
    let parent = parent(senders.iter().map(|sender| {
        (
            address(sender),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        )
    }));
    let built = build_block(
        config(),
        &parent,
        senders
            .iter()
            .map(|sender| transfer(sender, recipient, 1, 0)),
        64,
        1_000_000,
    )
    .expect("shared-recipient proposal");
    assert_eq!(built.block().header.tx_count, 64);
    assert_eq!(built.post_state().account_count(), 65);

    let verifier = BatchVerifier::new(2, 4);
    let prepared = prepare_block(
        config(),
        &parent,
        built.block_id(),
        built.block().clone(),
        &verifier,
    )
    .expect("prepared shared-recipient block");
    let serial = execute_prepared_block_serial_for_test(config(), &parent, &prepared)
        .expect("serial shared-recipient execution");
    let parallel = execute_prepared_block_with_workers(config(), &parent, &prepared, 4)
        .expect("parallel shared-recipient execution");

    assert_eq!(parallel, serial);
    assert_eq!(parallel.post_state().account_count(), 65);
    assert_eq!(
        parallel.post_state().account(recipient).balance,
        Balance(64)
    );
}

#[test]
fn multi_partition_blocks_match_serial_execution_across_retained_parents() {
    let config = ExecutionConfig {
        max_transactions_per_block: 512,
        ..config()
    };
    let keys = (0_u32..512)
        .map(|index| Ed25519KeyPair::from_seed(crypto::raw_sha256(&index.to_le_bytes()).0).unwrap())
        .collect::<Vec<_>>();
    let mut parent = parent(keys.iter().map(|key| {
        (
            address(key),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        )
    }));
    let initial = parent.state.clone();
    let pools = [
        ExecutionPool::new(1),
        ExecutionPool::new(2),
        ExecutionPool::new(3),
    ];
    let verifier = BatchVerifier::new(2, 512);
    for nonce in 0..2 {
        let candidates = verifier
            .verify_typed_batch(
                config,
                keys.iter().zip(0_u32..512).map(|(key, index)| {
                    let mut recipient = [0; 32];
                    recipient[..4].copy_from_slice(&index.to_le_bytes());
                    transfer(key, Address32(recipient), 1, nonce)
                }),
            )
            .unwrap();
        let serial = build_block_from_verified_with_pool(
            config,
            &parent,
            candidates.clone(),
            (512, 1_000_000),
            false,
            &pools[0],
        )
        .unwrap();
        assert_eq!(serial.block().header.tx_count, 512);
        assert_eq!(serial.account_updates().len(), 1024);
        let prepared = prepare_block(
            config,
            &parent,
            serial.block_id(),
            serial.block().clone(),
            &verifier,
        )
        .unwrap();
        assert_eq!(
            serial,
            execute_prepared_block_serial_for_test(config, &parent, &prepared).unwrap()
        );
        for pool in &pools[1..] {
            let parallel = build_block_from_verified_with_pool(
                config,
                &parent,
                candidates.iter().rev().cloned(),
                (512, 1_000_000),
                false,
                pool,
            )
            .unwrap();
            assert_eq!(parallel, serial);
            assert_eq!(
                parallel.canonical_block_bytes(),
                to_vec(serial.block()).unwrap()
            );
            assert_eq!(
                execute_prepared_block_with_workers(
                    config,
                    &parent,
                    &prepared,
                    pool.worker_count()
                )
                .unwrap(),
                serial
            );
        }
        parent = ParentState {
            block_id: serial.block_id(),
            height: parent.height + 1,
            state: serial.post_state().clone(),
        };
    }
    assert_eq!(initial.account(address(&keys[0])).next_nonce, Nonce(0));
    assert_eq!(parent.state.account(address(&keys[0])).next_nonce, Nonce(2));
    let updates = parent.state.iter_accounts().collect();
    let nested_pool = pools[1].clone();
    let expected = parent.state.clone();
    let completed = pools[1]
        .map_ordered(vec![parent.state], move |state| {
            apply_state_updates_with_pool(&state, &updates, &nested_pool)
        })
        .unwrap();
    assert_eq!(completed.into_iter().next().unwrap().unwrap(), expected);
}

#[test]
fn proposal_activates_nonce_chains_without_consuming_other_parent_candidates() {
    let keys = [key(25), key(26)];
    let original = parent(keys.iter().map(|key| {
        (
            address(key),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        )
    }));
    let advanced = ParentState {
        state: StateSnapshot::new(keys.iter().map(|key| {
            (
                address(key),
                AccountState {
                    balance: Balance(10),
                    next_nonce: Nonce(3),
                },
            )
        }))
        .unwrap(),
        ..original.clone()
    };
    let verifier = BatchVerifier::new(2, 64);
    let mut transactions = Vec::new();
    for key in &keys {
        for nonce in 0..8 {
            transactions.push(transfer(key, address(key), 1, nonce));
            // An unaffordable same-nonce alternative must not hide a valid one.
            transactions.push(transfer(key, address(key), 11, nonce));
        }
    }
    let candidates = verifier.verify_typed_batch(config(), transactions).unwrap();
    let pool = verifier.execution_pool();
    for parent in [&advanced, &original, &advanced] {
        let expected_nonce = parent.state.account(address(&keys[0])).next_nonce.0;
        let eligible = candidates
            .iter()
            .filter(|tx| tx.transaction().unsigned.nonce.0 >= expected_nonce)
            .cloned()
            .collect::<Vec<_>>();
        let reference = build_block_from_verified_with_pool(
            config(),
            parent,
            eligible,
            (6, 1_000_000),
            false,
            &ExecutionPool::new(1),
        )
        .unwrap();
        let built = build_block_from_verified_with_pool(
            config(),
            parent,
            candidates.iter().rev().cloned(),
            (6, 1_000_000),
            false,
            &pool,
        )
        .unwrap();
        assert_eq!(built, reference);
        assert_eq!(built.block().header.tx_count, 6);
        for key in &keys {
            assert_eq!(
                built.post_state().account(address(key)).next_nonce,
                Nonce(expected_nonce + 3)
            );
            assert_eq!(
                parent.state.account(address(key)).next_nonce,
                Nonce(expected_nonce)
            );
        }
        let prepared = prepare_block(
            config(),
            parent,
            built.block_id(),
            built.block().clone(),
            &verifier,
        )
        .unwrap();
        assert_eq!(
            built,
            execute_prepared_block_serial_for_test(config(), parent, &prepared).unwrap()
        );
    }
}

#[test]
fn proposal_parent_accounts_yield_to_funding_and_nonce_updates() {
    let sender = key(24);
    let funded = key(25);
    let recipient = address(&key(26));
    let later_recipient = address(&key(27));
    let original = parent([
        (
            address(&sender),
            AccountState {
                balance: Balance(5),
                next_nonce: Nonce(0),
            },
        ),
        (address(&funded), AccountState::default()),
    ]);
    let storage = StateStorage::temporary(&std::env::temp_dir(), 2, 1_048_576).unwrap();
    let backed = ParentState {
        state: original.state.backed_by(storage).unwrap(),
        ..original.clone()
    };
    let verifier = BatchVerifier::new(2, 8);
    let candidates = verifier
        .verify_typed_batch(
            config(),
            [
                transfer(&sender, address(&funded), 3, 0),
                transfer(&funded, recipient, 3, 0),
                transfer(&sender, address(&funded), 2, 1),
                transfer(&funded, later_recipient, 2, 1),
            ],
        )
        .unwrap();
    let mut expected = None;
    for parent in [&original, &backed] {
        let built = build_block_from_verified_with_pool(
            config(),
            parent,
            candidates.iter().rev().cloned(),
            (4, 1_000_000),
            false,
            &verifier.execution_pool(),
        )
        .unwrap();
        assert_eq!(built.block().header.tx_count, 4);
        for account in [address(&sender), address(&funded)] {
            assert_eq!(
                built.post_state().account(account),
                AccountState {
                    balance: Balance(0),
                    next_nonce: Nonce(2),
                }
            );
            assert_eq!(parent.state.account(account).next_nonce, Nonce(0));
        }
        assert_eq!(built.post_state().account(recipient).balance, Balance(3));
        assert_eq!(
            built.post_state().account(later_recipient).balance,
            Balance(2)
        );
        assert!(!parent.state.contains_account(recipient));
        assert!(!parent.state.contains_account(later_recipient));
        let prepared = prepare_block(
            config(),
            parent,
            built.block_id(),
            built.block().clone(),
            &verifier,
        )
        .unwrap();
        assert_eq!(
            built,
            execute_prepared_block_serial_for_test(config(), parent, &prepared).unwrap()
        );
        if let Some(expected) = &expected {
            assert_eq!(&built, expected);
        } else {
            expected = Some(built);
        }
    }
}

#[test]
fn proposal_conflict_waves_are_deterministic_across_worker_counts() {
    let keys = [key(30), key(31), key(32), key(33)];
    let addresses = keys.iter().map(address).collect::<Vec<_>>();
    let parent = parent(addresses.iter().copied().map(|address| {
        (
            address,
            AccountState {
                balance: Balance(100),
                next_nonce: Nonce(0),
            },
        )
    }));
    let candidates = keys
        .iter()
        .enumerate()
        .flat_map(|(index, sender)| {
            (0..3).map(move |nonce| {
                transfer(
                    sender,
                    Address32([0xC0_u8.wrapping_add(u8::try_from(index).unwrap()); 32]),
                    1,
                    nonce,
                )
            })
        })
        .collect::<Vec<_>>();
    let verifier = BatchVerifier::new(4, 16);
    let verified_candidates = verifier
        .verify_typed_batch(config(), candidates)
        .expect("verified proposal candidates");

    let serial = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates.clone(),
        (7, 1_000_000),
        false,
        &ExecutionPool::new(1),
    )
    .expect("serial proposal waves");
    for workers in [2, 4] {
        let parallel = build_block_from_verified_with_pool(
            config(),
            &parent,
            verified_candidates.iter().rev().cloned(),
            (7, 1_000_000),
            false,
            &ExecutionPool::new(workers),
        )
        .expect("parallel proposal waves");
        assert_eq!(parallel, serial);
    }
    // Fill the block partway through a later nonce cohort, with more resident
    // candidates remaining. Input order and lookup-table seeds cannot affect it.
    assert_eq!(serial.block().header.tx_count, 7);
}

#[test]
fn hot_recipient_does_not_head_block_an_independent_candidate() {
    let first_hot_sender = key(40);
    let second_hot_sender = key(41);
    let independent_sender = key(42);
    let hot_recipient = Address32([0xE1; 32]);
    let independent_recipient = Address32([0xE2; 32]);

    let variants = |sender: &Ed25519KeyPair, recipient| {
        (0_u8..64)
            .map(|marker| {
                let transaction = transfer_with_memo(sender, recipient, 1, 0, vec![marker]);
                let tx_id = crypto::transaction_id(&transaction).expect("variant transaction ID");
                (tx_id, transaction)
            })
            .collect::<Vec<_>>()
    };
    let first_hot = variants(&first_hot_sender, hot_recipient);
    let second_hot = variants(&second_hot_sender, hot_recipient);
    let independent = variants(&independent_sender, independent_recipient);
    let (first_hot_id, first_hot) = first_hot
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("first hot variant");
    let (second_hot_id, second_hot) = second_hot
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("second hot variant");
    let hot_upper_bound = (*first_hot_id).max(*second_hot_id);
    let (independent_id, independent) = independent
        .iter()
        .find(|(tx_id, _)| *tx_id > hot_upper_bound)
        .expect("fixed variants include an independent transaction after both hot spends");

    let parent = parent(
        [&first_hot_sender, &second_hot_sender, &independent_sender].map(|sender| {
            (
                address(sender),
                AccountState {
                    balance: Balance(10),
                    next_nonce: Nonce(0),
                },
            )
        }),
    );
    let batch_verifier = BatchVerifier::new(3, 8);
    let verified_candidates = batch_verifier
        .verify_typed_batch(
            config(),
            [first_hot.clone(), second_hot.clone(), independent.clone()],
        )
        .expect("verified conflict scan candidates");
    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (2, 1_000_000),
        false,
        &batch_verifier.execution_pool(),
    )
    .expect("independent transaction fits beside one hot spend");
    let selected = built
        .transactions()
        .iter()
        .map(|transaction| transaction.tx_id)
        .collect::<Vec<_>>();

    assert_eq!(selected.len(), 2);
    assert!(selected.contains(independent_id));
    assert_eq!(
        selected
            .iter()
            .filter(|tx_id| **tx_id == *first_hot_id || **tx_id == *second_hot_id)
            .count(),
        1
    );
}

#[test]
fn block_byte_limits_match_canonical_header_and_body_boundaries() {
    let sender = key(48);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let verifier = BatchVerifier::new(1, 4);
    let pool = verifier.execution_pool();
    let candidates = verifier
        .verify_typed_batch(config(), [transfer(&sender, Address32([0xE8; 32]), 1, 0)])
        .expect("verified boundary candidate");

    for candidates in [Vec::new(), candidates] {
        let build = |max_bytes| {
            build_block_from_verified_with_pool(
                config(),
                &parent,
                candidates.clone(),
                (1, max_bytes),
                true,
                &pool,
            )
        };
        let reference = build(config().max_block_bytes).expect("reference block");
        let header_bytes = to_vec(&reference.block().header)
            .expect("canonical header")
            .len();
        let body_bytes = to_vec(&reference.block().body)
            .expect("canonical body")
            .len();
        assert_eq!(
            u64::try_from(header_bytes).expect("header length"),
            types::CANONICAL_BLOCK_HEADER_BYTES
        );
        let exact_bytes = u32::try_from(header_bytes + body_bytes).expect("small block length");
        assert_eq!(
            reference.canonical_block_bytes().len(),
            header_bytes + body_bytes,
            "the canonical full block is exactly its header and body"
        );
        assert_eq!(
            build(exact_bytes)
                .expect("exact-fit proposal")
                .canonical_block_bytes(),
            reference.canonical_block_bytes()
        );
        if candidates.is_empty() {
            assert!(matches!(
                build(exact_bytes - 1),
                Err(ExecutionError::BlockLimit)
            ));
        } else {
            assert_eq!(
                build(exact_bytes - 1)
                    .expect("oversized candidate leaves an empty proposal")
                    .transactions(),
                []
            );
        }

        let exact_config = ExecutionConfig {
            max_block_bytes: exact_bytes,
            ..config()
        };
        prepare_block(
            exact_config,
            &parent,
            reference.block_id(),
            reference.block().clone(),
            &verifier,
        )
        .expect("exact-fit peer block");
        assert!(matches!(
            prepare_block(
                ExecutionConfig {
                    max_block_bytes: exact_bytes - 1,
                    ..exact_config
                },
                &parent,
                reference.block_id(),
                reference.block().clone(),
                &verifier,
            ),
            Err(ExecutionError::BlockLimit)
        ));
    }
}

#[test]
fn oversized_candidate_does_not_head_block_a_later_fitting_candidate() {
    let oversized_sender = key(43);
    let fitting_sender = key(44);
    let oversized_recipient = Address32([0xE3; 32]);
    let fitting_recipient = Address32([0xE4; 32]);
    let oversized = (0_u8..64)
        .map(|marker| {
            let transaction = transfer_with_memo(
                &oversized_sender,
                oversized_recipient,
                1,
                0,
                vec![marker; 96],
            );
            let tx_id = crypto::transaction_id(&transaction).expect("oversized transaction ID");
            (tx_id, transaction)
        })
        .collect::<Vec<_>>();
    let fitting = (0_u8..64)
        .map(|marker| {
            let transaction =
                transfer_with_memo(&fitting_sender, fitting_recipient, 1, 0, vec![marker]);
            let tx_id = crypto::transaction_id(&transaction).expect("fitting transaction ID");
            (tx_id, transaction)
        })
        .collect::<Vec<_>>();
    let (oversized_id, oversized) = oversized
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("oversized variant");
    let (fitting_id, fitting) = fitting
        .iter()
        .find(|(tx_id, _)| tx_id > oversized_id)
        .expect("fixed variants include a fitting transaction after the oversized one");
    let parent = parent([&oversized_sender, &fitting_sender].map(|sender| {
        (
            address(sender),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        )
    }));
    let batch_verifier = BatchVerifier::new(2, 8);
    let verified_candidates = batch_verifier
        .verify_typed_batch(config(), [oversized.clone(), fitting.clone()])
        .expect("verified byte scan candidates");
    let fitting_only = build_block_from_verified_with_pool(
        config(),
        &parent,
        [verified_candidates[1].clone()],
        (1, 1_000_000),
        false,
        &batch_verifier.execution_pool(),
    )
    .expect("fitting-only reference block");
    let exact_fitting_bytes = to_vec(&fitting_only.block().header)
        .expect("header bytes")
        .len()
        + to_vec(&fitting_only.block().body)
            .expect("body bytes")
            .len();
    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (
            2,
            u32::try_from(exact_fitting_bytes).expect("small block byte limit"),
        ),
        false,
        &batch_verifier.execution_pool(),
    )
    .expect("later fitting transaction remains selectable");

    assert_eq!(built.transactions().len(), 1);
    assert_eq!(built.transactions()[0].tx_id, *fitting_id);
    assert_ne!(built.transactions()[0].tx_id, *oversized_id);
}

#[test]
fn new_account_candidate_executes_with_an_existing_account_update() {
    let expanding_sender = key(53);
    let updating_sender = key(54);
    let existing_recipient = address(&key(55));
    let new_recipient = Address32([0xF3; 32]);
    let variants = |sender: &Ed25519KeyPair, recipient| {
        (0_u8..64)
            .map(|marker| {
                let transaction = transfer_with_memo(sender, recipient, 1, 0, vec![marker]);
                let tx_id = crypto::transaction_id(&transaction).expect("variant transaction ID");
                (tx_id, transaction)
            })
            .collect::<Vec<_>>()
    };
    let expanding = variants(&expanding_sender, new_recipient);
    let updating = variants(&updating_sender, existing_recipient);
    let (expanding_id, expanding) = expanding
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("expanding variant");
    let (updating_id, updating) = updating
        .iter()
        .find(|(tx_id, _)| tx_id > expanding_id)
        .expect("fixed variants include an existing-account update after the expansion");
    let parent = parent([
        (
            address(&expanding_sender),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        ),
        (
            address(&updating_sender),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        ),
        (
            existing_recipient,
            AccountState {
                balance: Balance(0),
                next_nonce: Nonce(0),
            },
        ),
    ]);
    let verifier = BatchVerifier::new(2, 8);
    let verified_candidates = verifier
        .verify_typed_batch(config(), [expanding.clone(), updating.clone()])
        .expect("verified account candidates");
    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (2, 1_000_000),
        false,
        &verifier.execution_pool(),
    )
    .expect("both independent account updates execute");

    assert_eq!(
        built
            .transactions()
            .iter()
            .map(|transaction| transaction.tx_id)
            .collect::<Vec<_>>(),
        vec![*expanding_id, *updating_id]
    );
    assert_eq!(built.post_state().account_count(), 4);
    assert!(built.post_state().contains_account(new_recipient));
    assert_eq!(
        built.post_state().account(new_recipient).balance,
        Balance(1)
    );
    assert_eq!(
        built.post_state().account(existing_recipient).balance,
        Balance(1)
    );
}

#[test]
fn same_sender_conflicts_choose_the_lowest_transaction_id() {
    let sender = key(56);
    let sender_address = address(&sender);
    let existing_recipient = address(&key(57));
    let new_recipient = Address32([0xF4; 32]);
    let variants = |recipient| {
        (0_u8..64)
            .map(|marker| {
                let transaction = transfer_with_memo(&sender, recipient, 1, 0, vec![marker]);
                let tx_id = crypto::transaction_id(&transaction).expect("variant transaction ID");
                (tx_id, transaction)
            })
            .collect::<Vec<_>>()
    };
    let expanding = variants(new_recipient);
    let updating = variants(existing_recipient);
    let (expanding_id, expanding) = expanding
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("expanding variant");
    let (updating_id, updating) = updating
        .iter()
        .find(|(tx_id, _)| tx_id > expanding_id)
        .expect("fixed variants include a later existing-account alternative");
    let parent = parent([
        (
            sender_address,
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        ),
        (
            existing_recipient,
            AccountState {
                balance: Balance(0),
                next_nonce: Nonce(0),
            },
        ),
    ]);
    let verifier = BatchVerifier::new(2, 8);
    let verified_candidates = verifier
        .verify_typed_batch(config(), [expanding.clone(), updating.clone()])
        .expect("verified same-sender alternatives");

    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (1, 1_000_000),
        false,
        &verifier.execution_pool(),
    )
    .expect("lowest same-nonce alternative is selected");

    assert_eq!(built.transactions().len(), 1);
    assert_eq!(built.transactions()[0].tx_id, *expanding_id);
    assert_ne!(built.transactions()[0].tx_id, *updating_id);
    assert_eq!(built.post_state().account_count(), 3);
    assert!(built.post_state().contains_account(new_recipient));
    assert_eq!(
        built.post_state().account(existing_recipient).balance,
        Balance(0)
    );
}

#[test]
fn same_nonce_account_expansions_choose_one_deterministically() {
    let sender = key(64);
    let sender_address = address(&sender);
    let parent = parent([(
        sender_address,
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let verifier = BatchVerifier::new(2, 8);
    let verified_candidates = verifier
        .verify_typed_batch(
            config(),
            [
                transfer(&sender, Address32([0xF9; 32]), 1, 0),
                transfer(&sender, Address32([0xFA; 32]), 1, 0),
                transfer(&sender, Address32([0xFB; 32]), 1, 0),
            ],
        )
        .expect("verified account expansions");
    let expected = verified_candidates
        .iter()
        .map(|transaction| transaction.tx_id())
        .min()
        .expect("non-empty verified candidates");
    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (3, 1_000_000),
        false,
        &verifier.execution_pool(),
    )
    .expect("one same-nonce expansion executes");
    assert_eq!(built.transactions().len(), 1);
    assert_eq!(built.transactions()[0].tx_id, expected);
    assert_eq!(built.post_state().account_count(), 2);
    assert_eq!(built.block().body.0.len(), 1);
}

#[test]
fn prior_wave_can_fund_a_new_sender_and_account() {
    let funding_sender = key(58);
    let funded_sender = key(59);
    let funded_address = address(&funded_sender);
    let existing_recipient = address(&key(60));
    let new_recipient = Address32([0xF5; 32]);
    let expanding = (0_u8..64)
        .map(|marker| {
            let transaction = transfer_with_memo(&funded_sender, new_recipient, 1, 0, vec![marker]);
            let tx_id = crypto::transaction_id(&transaction).expect("expanding transaction ID");
            (tx_id, transaction)
        })
        .collect::<Vec<_>>();
    let updating = (0_u8..64)
        .map(|marker| {
            let transaction =
                transfer_with_memo(&funded_sender, existing_recipient, 1, 0, vec![marker]);
            let tx_id = crypto::transaction_id(&transaction).expect("updating transaction ID");
            (tx_id, transaction)
        })
        .collect::<Vec<_>>();
    let (expanding_id, expanding) = expanding
        .iter()
        .min_by_key(|(tx_id, _)| *tx_id)
        .expect("expanding variant");
    let (updating_id, updating) = updating
        .iter()
        .find(|(tx_id, _)| tx_id > expanding_id)
        .expect("fixed variants include a later existing-account alternative");
    let funding = transfer(&funding_sender, funded_address, 2, 0);
    let funding_id = crypto::transaction_id(&funding).expect("funding transaction ID");
    let parent = parent([
        (
            address(&funding_sender),
            AccountState {
                balance: Balance(10),
                next_nonce: Nonce(0),
            },
        ),
        (
            existing_recipient,
            AccountState {
                balance: Balance(0),
                next_nonce: Nonce(0),
            },
        ),
    ]);
    let verifier = BatchVerifier::new(2, 8);
    let verified_candidates = verifier
        .verify_typed_batch(config(), [funding, expanding.clone(), updating.clone()])
        .expect("verified dependent candidates");

    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_candidates,
        (3, 1_000_000),
        false,
        &verifier.execution_pool(),
    )
    .expect("prior wave funds the lowest dependent alternative");
    let selected = built
        .transactions()
        .iter()
        .map(|transaction| transaction.tx_id)
        .collect::<Vec<_>>();

    assert_eq!(selected, vec![funding_id, *expanding_id]);
    assert!(!selected.contains(updating_id));
    assert_eq!(built.post_state().account_count(), 4);
    assert!(built.post_state().contains_account(funded_address));
    assert!(built.post_state().contains_account(new_recipient));
    assert_eq!(
        built.post_state().account(existing_recipient).balance,
        Balance(0)
    );
}

#[test]
fn executed_block_reuses_canonical_bytes_and_compact_results_without_reverification() {
    let keys = [key(34), key(35)];
    let parent = parent(keys.iter().map(|sender| {
        (
            address(sender),
            AccountState {
                balance: Balance(100),
                next_nonce: Nonce(0),
            },
        )
    }));
    let verifier = BatchVerifier::new(2, 8);
    let verified_transactions = verifier
        .verify_typed_batch(
            config(),
            keys.iter().enumerate().map(|(index, sender)| {
                transfer(
                    sender,
                    Address32([0xD0_u8.wrapping_add(u8::try_from(index).unwrap()); 32]),
                    1,
                    0,
                )
            }),
        )
        .expect("verified transactions");
    assert_eq!(verifier.signature_verification_count(), 2);
    let executed = build_block_from_verified_with_pool(
        config(),
        &parent,
        verified_transactions,
        (2, 1_000_000),
        false,
        &verifier.execution_pool(),
    )
    .expect("executed block");
    assert_eq!(
        executed.canonical_block_bytes(),
        to_vec(executed.block()).expect("canonical full block")
    );
    assert!(
        executed
            .transactions()
            .iter()
            .all(|transaction| transaction.result_code == EXECUTION_SUCCESS)
    );
    let parts = executed.into_commit_parts();
    assert_eq!(parts.block.body.0.len(), parts.transactions.len());
    assert_eq!(
        parts.canonical_block_bytes.as_ref(),
        to_vec(parts.block.as_ref()).unwrap()
    );
    assert_eq!(verifier.signature_verification_count(), 2);
}

#[test]
fn prepared_block_rejects_duplicate_transaction_ids() {
    let sender = key(7);
    let transaction = transfer(&sender, Address32([0xB1; 32]), 1, 0);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let mut built = build_block(config(), &parent, [transaction.clone()], 1, 1_000_000)
        .expect("single transaction block")
        .block_arc()
        .clone();
    Arc::make_mut(&mut built).body = BlockBody(vec![transaction.clone(), transaction.clone()]);
    Arc::make_mut(&mut built).header.tx_count = 2;
    Arc::make_mut(&mut built).header.body_bytes =
        u32::try_from(to_vec(&built.body).expect("body bytes").len()).expect("body length");
    let id = crypto::transaction_id(&transaction).expect("transaction ID");
    Arc::make_mut(&mut built).header.tx_root = tx_root(&[id, id]).expect("duplicate root");
    let claimed = block_id(&built.header).expect("claimed block ID");
    let verifier = BatchVerifier::new(2, 4);
    assert!(matches!(
        prepare_block(
            config(),
            &parent,
            claimed,
            built.as_ref().clone(),
            &verifier
        ),
        Err(ExecutionError::DuplicateTransactionId)
    ));
    assert_eq!(verifier.signature_verification_count(), 0);
}

#[test]
fn sidecar_content_reuses_verification_but_cannot_skip_parent_or_state_checks() {
    let sender = key(91);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let built = build_block(
        config(),
        &parent,
        [transfer(&sender, Address32([0xc1; 32]), 1, 0)],
        1,
        1_000_000,
    )
    .unwrap();
    let verifier = BatchVerifier::new(2, 8);
    let mut bad_count = built.block().clone();
    bad_count.header.tx_count += 1;
    let claimed = block_id(&bad_count.header).unwrap();
    assert!(matches!(
        prepare_block(config(), &parent, claimed, bad_count.clone(), &verifier),
        Err(ExecutionError::BlockProjection)
    ));
    assert!(matches!(
        prepare_block_content(config(), claimed, bad_count, &verifier),
        Err(ExecutionError::BlockProjection)
    ));
    assert_eq!(verifier.signature_verification_count(), 0);
    let prepared =
        prepare_block_content(config(), built.block_id(), built.block().clone(), &verifier)
            .unwrap();
    assert_eq!(verifier.signature_verification_count(), 1);
    let replayed = execute_and_validate_block_with_verifier(
        config(),
        &parent,
        built.block_id(),
        built.block().clone(),
        &verifier,
    )
    .unwrap();
    assert_eq!(replayed.post_state().root(), built.post_state().root());
    assert_eq!(
        verifier.signature_verification_count(),
        1,
        "SYNC reuses the sidecar's verified transaction"
    );
    let mut wrong_parent = parent.clone();
    wrong_parent.block_id = BlockId([0xee; 32]);
    assert!(execute_prepared_block(config(), &wrong_parent, &prepared).is_err());
    let mut wrong_state = built.block().clone();
    wrong_state.header.state_root = Hash32([0xee; 32]);
    let bad_prepared = prepare_block_content(
        config(),
        block_id(&wrong_state.header).unwrap(),
        wrong_state,
        &verifier,
    )
    .unwrap();
    assert!(matches!(
        execute_prepared_block(config(), &parent, &bad_prepared),
        Err(ExecutionError::StateRootMismatch)
    ));
}

#[test]
fn prepared_block_rejects_transaction_root_before_signature_work() {
    let sender = key(70);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let built = build_block(
        config(),
        &parent,
        [transfer(&sender, Address32([0xB2; 32]), 1, 0)],
        1,
        1_000_000,
    )
    .expect("valid block");
    let mut block = built.block_arc().clone();
    Arc::make_mut(&mut block).header.tx_root = Hash32([0xBA; 32]);
    Arc::make_mut(&mut block).body.0[0].signature = Ed25519Signature([0; 64]);
    let claimed = block_id(&block.header).expect("mutated block ID");
    let verifier = BatchVerifier::new(2, 4);
    assert!(matches!(
        prepare_block(
            config(),
            &parent,
            claimed,
            block.as_ref().clone(),
            &verifier
        ),
        Err(ExecutionError::TransactionRootMismatch)
    ));
    assert_eq!(verifier.signature_verification_count(), 0);
}

#[test]
fn execution_rejects_a_wrong_claimed_state_root() {
    let sender = key(8);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let mut block = build_block(
        config(),
        &parent,
        [transfer(&sender, Address32([0xC1; 32]), 1, 0)],
        1,
        1_000_000,
    )
    .expect("valid block")
    .block_arc()
    .clone();
    Arc::make_mut(&mut block).header.state_root = Hash32([0xFF; 32]);
    let claimed = block_id(&block.header).expect("mutated block ID");
    let verifier = BatchVerifier::new(2, 4);
    let prepared = prepare_block(
        config(),
        &parent,
        claimed,
        block.as_ref().clone(),
        &verifier,
    )
    .expect("static projection");
    assert!(matches!(
        execute_prepared_block(config(), &parent, &prepared),
        Err(ExecutionError::StateRootMismatch)
    ));
}

#[test]
fn verified_and_prepared_capabilities_reject_cross_config_reuse() {
    let sender = key(9);
    let sender_address = address(&sender);
    let parent = parent([(
        sender_address,
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let transaction = transfer_with_memo(&sender, Address32([0xD1; 32]), 1, 0, vec![7; 16]);
    let verifier = BatchVerifier::new(2, 8);
    let tokens = verifier
        .verify_typed_batch(config(), [transaction.clone()])
        .expect("wide-policy verification");
    let pool = verifier.execution_pool();

    let mut narrower = config();
    narrower.max_memo_bytes = 8;
    assert!(matches!(
        build_block_from_verified_with_pool(
            narrower,
            &parent,
            tokens.clone(),
            (1, 1_000_000),
            false,
            &pool
        ),
        Err(ExecutionError::CapabilityConfigMismatch)
    ));
    assert!(matches!(
        verifier.verify_typed_batch(narrower, [transaction]),
        Err(ExecutionError::TransactionValidation(_))
    ));

    let built = build_block_from_verified_with_pool(
        config(),
        &parent,
        tokens,
        (1, 1_000_000),
        false,
        &pool,
    )
    .expect("same-policy proposal");
    let prepared = prepare_block(
        config(),
        &parent,
        built.block_id(),
        built.block().clone(),
        &verifier,
    )
    .expect("prepared block");
    let mut different_execution = config();
    different_execution.epoch += 1;
    assert!(matches!(
        execute_prepared_block(different_execution, &parent, &prepared),
        Err(ExecutionError::CapabilityConfigMismatch)
    ));
}

#[test]
fn proposal_builder_skips_bad_candidates_without_order_dependence() {
    let sender = key(10);
    let sender_address = address(&sender);
    let parent = parent([(
        sender_address,
        AccountState {
            balance: Balance(100),
            next_nonce: Nonce(0),
        },
    )]);
    let good = transfer(&sender, Address32([0xD2; 32]), 1, 0);
    let mut bad = transfer(&key(11), Address32([0xD3; 32]), 1, 0);
    bad.signature = Ed25519Signature([0; 64]);

    let bad_first = build_block(config(), &parent, [bad.clone(), good.clone()], 1, 1_000_000)
        .expect("bad candidate skipped");
    let bad_last = build_block(config(), &parent, [good, bad.clone()], 1, 1_000_000)
        .expect("candidate order is irrelevant");
    assert_eq!(bad_first, bad_last);
    assert_eq!(bad_first.block().header.tx_count, 1);

    let pool = ExecutionPool::new(1);
    let empty =
        build_block_from_verified_with_pool(config(), &parent, [], (1, 1_000_000), true, &pool)
            .expect("empty proposal");
    assert_eq!(empty.block().body.0, [] as [SignedTransfer; 0]);
}

#[test]
fn candidate_batches_have_exact_item_and_aggregate_byte_limits() {
    let sender = key(12);
    let first = transfer(&sender, Address32([0xD4; 32]), 1, 0);
    let second = transfer(&sender, Address32([0xD5; 32]), 1, 1);
    let first_bytes = to_vec(&first).expect("first bytes").len();
    let second_bytes = to_vec(&second).expect("second bytes").len();
    let exact_bytes = first_bytes + second_bytes;
    let verifier =
        BatchVerifier::with_pool(ExecutionPool::new(2), VerificationCacheLimits::new(0, 0));

    let exact = verifier
        .verify_typed_candidates(
            config(),
            [first.clone(), second.clone()],
            CandidateBatchLimits::new(2, exact_bytes),
        )
        .expect("exact candidate budget");
    assert_eq!(exact.len(), 2);
    assert!(matches!(
        verifier.verify_typed_candidates(
            config(),
            [first.clone(), second.clone()],
            CandidateBatchLimits::new(1, exact_bytes),
        ),
        Err(ExecutionError::CandidateBatchLimit)
    ));
    assert!(matches!(
        verifier.verify_typed_candidates(
            config(),
            [first, second],
            CandidateBatchLimits::new(2, exact_bytes - 1),
        ),
        Err(ExecutionError::CandidateBatchLimit)
    ));
}

#[test]
fn verification_cache_evicts_by_fifo_entry_and_byte_budget() {
    let sender = key(13);
    let first = transfer(&sender, Address32([0xD6; 32]), 1, 0);
    let second = transfer(&sender, Address32([0xD7; 32]), 1, 1);
    let third = transfer(&sender, Address32([0xD8; 32]), 1, 2);
    let transaction_bytes = to_vec(&first).expect("transaction bytes").len();
    assert_eq!(
        to_vec(&second).expect("second bytes").len(),
        transaction_bytes
    );
    assert_eq!(
        to_vec(&third).expect("third bytes").len(),
        transaction_bytes
    );
    let probe = BatchVerifier::new(1, 1);
    let retained_bytes = probe
        .verify_typed_batch(config(), [first.clone()])
        .expect("probe verification")
        .remove(0)
        .retained_cache_bytes();
    assert!(retained_bytes > transaction_bytes);
    let verifier = BatchVerifier::with_pool(
        ExecutionPool::new(2),
        VerificationCacheLimits::new(2, retained_bytes * 2),
    );

    let first_token = verifier
        .verify_typed_batch(config(), [first.clone()])
        .expect("first verification")
        .remove(0);
    let second_token = verifier
        .verify_typed_batch(config(), [second.clone()])
        .expect("second verification")
        .remove(0);
    assert_eq!(
        verifier.cache_usage(),
        VerificationCacheUsage {
            entries: 2,
            bytes: retained_bytes * 2,
        }
    );

    verifier
        .verify_typed_batch(config(), [third])
        .expect("third verification evicts oldest");
    let second_cached = verifier
        .verify_typed_batch(config(), [second])
        .expect("second remains cached")
        .remove(0);
    assert!(Arc::ptr_eq(&second_token, &second_cached));
    let first_reverified = verifier
        .verify_typed_batch(config(), [first])
        .expect("first is reverified")
        .remove(0);
    assert!(!Arc::ptr_eq(&first_token, &first_reverified));
    assert!(verifier.cache_usage().entries <= 2);
    assert!(verifier.cache_usage().bytes <= retained_bytes * 2);
}

#[test]
fn peer_header_domain_is_rejected_before_signature_work() {
    let sender = key(14);
    let parent = parent([(
        address(&sender),
        AccountState {
            balance: Balance(10),
            next_nonce: Nonce(0),
        },
    )]);
    let built = build_block(
        config(),
        &parent,
        [transfer(&sender, Address32([0xD9; 32]), 1, 0)],
        1,
        1_000_000,
    )
    .expect("valid block");
    let wrong_parent = ParentState {
        block_id: BlockId([0xEE; 32]),
        ..parent.clone()
    };
    let mut invalid_signature = built.block_arc().clone();
    Arc::make_mut(&mut invalid_signature).body.0[0].signature = Ed25519Signature([0; 64]);
    let verifier = BatchVerifier::new(2, 4);
    assert!(matches!(
        prepare_block(
            config(),
            &wrong_parent,
            built.block_id(),
            invalid_signature.as_ref().clone(),
            &verifier,
        ),
        Err(ExecutionError::BlockProjection)
    ));
    assert_eq!(verifier.cache_usage(), VerificationCacheUsage::default());
    assert_eq!(verifier.signature_verification_count(), 0);
}

#[test]
fn fixed_pool_is_reused_and_nested_batches_run_without_deadlock() {
    use std::collections::HashSet;

    let pool = ExecutionPool::new(2);
    let first_threads = pool
        .map_ordered((0_u8..32).collect(), |_| std::thread::current().id())
        .expect("first pool batch");
    let second_threads = pool
        .map_ordered((0_u8..32).collect(), |_| std::thread::current().id())
        .expect("second pool batch");
    let used_threads = first_threads
        .into_iter()
        .chain(second_threads)
        .collect::<HashSet<_>>();
    assert!(!used_threads.is_empty());
    assert!(used_threads.len() <= pool.worker_count());

    let nested_pool = pool.clone();
    let nested = pool
        .map_ordered(vec![()], move |()| {
            nested_pool.map_ordered(vec![3_u8, 1, 2], |value| value * 2)
        })
        .expect("outer pool batch")
        .remove(0)
        .expect("nested pool batch");
    assert_eq!(nested, vec![6, 2, 4]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn random_conflict_waves_match_body_order_serial_execution(
        cases in prop::collection::vec((0u8..4, 0u8..5, 1u16..50), 1..32),
        parallel_workers in 2usize..6,
    ) {
        let keys = [key(20), key(21), key(22), key(23)];
        let addresses = keys.iter().map(address).collect::<Vec<_>>();
        let parent = parent(addresses.iter().copied().map(|address| (
            address,
            AccountState {
                balance: Balance(10_000),
                next_nonce: Nonce(0),
            },
        )));
        let mut nonces = [0_u64; 4];
        let candidates = cases
            .into_iter()
            .map(|(sender_index, recipient_index, amount)| {
                let sender_index = usize::from(sender_index);
                let nonce = nonces[sender_index];
                nonces[sender_index] += 1;
                let recipient = addresses
                    .get(usize::from(recipient_index))
                    .copied()
                    .unwrap_or(Address32([0xFA; 32]));
                transfer(
                    &keys[sender_index],
                    recipient,
                    u128::from(amount),
                    nonce,
                )
            })
            .collect::<Vec<_>>();
        let built = build_block(
            config(),
            &parent,
            candidates,
            128,
            1_000_000,
        )
        .expect("random valid proposal");
        let verifier = BatchVerifier::new(parallel_workers, 256);
        let prepared = prepare_block(
            config(),
            &parent,
            built.block_id(),
            built.block().clone(),
            &verifier,
        )
        .expect("random prepared block");
        let serial = execute_prepared_block_serial_for_test(config(), &parent, &prepared)
            .expect("body-order serial execution");
        let parallel = execute_prepared_block_with_workers(
            config(),
            &parent,
            &prepared,
            parallel_workers,
        )
        .expect("parallel conflict-wave execution");
        prop_assert_eq!(serial, parallel);
    }
}
