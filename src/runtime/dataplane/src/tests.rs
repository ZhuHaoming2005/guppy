use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use borsh::to_vec;
use crypto::{Ed25519KeyPair, transaction_id};
use execution::{
    ExecutionConfig, ExecutionPool, VerificationCache, VerificationCacheLimits, VerifiedTransaction,
};
use store::{
    CommitBatch, FinalizedBatch, Head, InitialState, ProtocolStateMutation, Store, StoreDomain,
    StoreError, StoreMode, StoredProtocolState,
};
use types::{
    Address32, Amount, Balance, BlockId, ChainId, ChangedAccount, Hash32, NodeId, Nonce,
    SignedTransfer, TxId, UnsignedTransfer,
};

use super::*;

#[test]
fn admission_is_atomic_bounded_and_duplicate_first() {
    let mut pool = admission_pool_with_candidates(2, 1_000_000, 2, 1_000_000, 1);
    let encoded = canonical_transactions(3);
    let accepted_bytes = encoded[..2].iter().map(Vec::len).sum::<usize>();

    let admitted = admit(&mut pool, &encoded[..2]).expect("admit first batch");
    assert_eq!(admitted.accepted_items, 2);
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.resident_bytes(), accepted_bytes);
    assert!(
        admitted
            .items
            .iter()
            .all(|item| item.status == AdmissionStatus::Accepted)
    );

    let duplicate = admit(&mut pool, &encoded[..1]).expect("duplicate succeeds in full pool");
    assert_eq!(duplicate.accepted_items, 0);
    assert_eq!(duplicate.items[0].status, AdmissionStatus::Duplicate);
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.resident_bytes(), accepted_bytes);

    assert!(matches!(
        admit(&mut pool, &encoded[2..]),
        Err(AdmissionError::Overloaded)
    ));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.resident_bytes(), accepted_bytes);

    let selected = pool
        .select_proposal_window(BatchLimits::new(1, usize::MAX), usize::MAX)
        .into_batch();
    assert_eq!(selected.len(), 1);
    assert_eq!(pool.len(), 2);
    let selected_id = selected.items()[0].tx_id();
    assert_eq!(pool.remove_ids(&[selected_id]), 1);
    assert_eq!(pool.len(), 1);

    assert_eq!(pool.resident_bytes(), accepted_bytes - selected.bytes());
    assert!(pool.get_prepared(&selected_id).is_none());
}

#[cfg(feature = "performance")]
#[test]
fn performance_pending_count_tracks_actual_pool_mutations() {
    use std::sync::atomic::Ordering;

    let mut pool = admission_pool(3, 1_000_000, 3, 1_000_000);
    let pending = pool.pending_count();
    assert!(Arc::ptr_eq(&pending, &pool.pending_count()));
    let check = |pool: &AdmissionPool, expected| {
        assert_eq!(pool.len(), expected);
        assert_eq!(pending.load(Ordering::Relaxed), pool.len());
    };
    let encoded = canonical_transactions(4);
    check(&pool, 0);
    assert_eq!(admit(&mut pool, &encoded[..3]).unwrap().accepted_items, 3);
    check(&pool, 3);
    let duplicate = admit(&mut pool, &encoded[..1]).unwrap();
    assert_eq!(duplicate.accepted_items, 0);
    assert_eq!(duplicate.items[0].status, AdmissionStatus::Duplicate);
    check(&pool, 3);
    assert!(matches!(
        admit(&mut pool, &encoded[3..]),
        Err(AdmissionError::Overloaded)
    ));
    check(&pool, 3);

    let selected_id = pool.iter_prepared().next().unwrap().tx_id();
    assert_eq!(pool.remove_ids(&[selected_id]), 1);
    check(&pool, 2);
    let remove_id = pool.iter_prepared().next().unwrap().tx_id();
    assert_eq!(pool.remove_ids(&[remove_id, remove_id]), 1);
    check(&pool, 1);
    assert_eq!(pool.remove_ids(&[remove_id]), 0);
    check(&pool, 1);
    assert!(pool.retire_expired(9).is_empty());
    check(&pool, 1);
    assert_eq!(pool.retire_expired(10).len(), 1);
    check(&pool, 0);
    assert_eq!(pool.resident_bytes(), 0);

    assert_eq!(admit(&mut pool, &encoded[3..]).unwrap().accepted_items, 1);
    check(&pool, 1);
    let sender = pool.iter_prepared().next().unwrap().sender();
    assert_eq!(pool.retire_consumed_senders([(sender, Nonce(1))]).len(), 1);
    check(&pool, 0);
}

#[test]
fn admission_retires_only_named_senders_below_nonce() {
    let mut pool = admission_pool_with_candidates(8, 1_000_000, 8, 1_000_000, 4);
    let encoded = canonical_transactions(3);
    admit(&mut pool, &encoded).expect("admit three nonces");
    let sender = pool
        .iter_prepared()
        .next()
        .expect("resident sender")
        .sender();
    let retired = pool.retire_consumed_senders([(sender, Nonce(1))]);
    assert_eq!(retired.len(), 1);
    assert_eq!(pool.len(), 2);
    let retired = pool.retire_consumed_senders([(Address32([0xff; 32]), Nonce(8))]);
    assert!(retired.is_empty());
    assert_eq!(pool.len(), 2);
}

#[test]
fn sender_nonce_index_keeps_future_candidates_and_tracks_every_removal() {
    let mut pool = admission_pool_with_candidates(128, 1_000_000, 128, 1_000_000, 4);
    let key = Ed25519KeyPair::from_seed([0x38; 32]).unwrap();
    let sender = crypto::address_from_public_key(&key.public_key());
    let transfer = |nonce, recipient| {
        key.sign_transfer(UnsignedTransfer {
            chain_id: execution_config().chain_id,
            sender_public_key: key.public_key(),
            recipient: Address32([recipient; 32]),
            amount: Amount(1),
            nonce: Nonce(nonce),
            valid_until_height: 10,
            memo: Vec::new(),
        })
        .unwrap()
    };
    let originals = (0..64)
        .map(|nonce| transfer(nonce, 0xa1))
        .collect::<Vec<_>>();
    let alternatives = (0..3)
        .map(|nonce| transfer(nonce, 0xa2))
        .collect::<Vec<_>>();
    let highest = transfer(u64::MAX, 0xa1);
    let highest_id = transaction_id(&highest).unwrap();
    let other = signed_transfer(0x39);
    let other_id = transaction_id(&other).unwrap();
    let other_sender = crypto::address_from_public_key(&other.unsigned.sender_public_key);
    let encoded = originals
        .iter()
        .chain(&alternatives)
        .chain([&highest, &other])
        .map(|transaction| to_vec(transaction).unwrap())
        .collect::<Vec<_>>();
    admit(&mut pool, &encoded).unwrap();
    assert_eq!(pool.len(), encoded.len());
    assert!(
        pool.retire_consumed_senders([(sender, Nonce::ZERO)])
            .is_empty()
    );

    let expected = originals[..2]
        .iter()
        .chain(&alternatives[..2])
        .map(|transaction| transaction_id(transaction).unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        pool.retire_consumed_senders([(sender, Nonce(2))])
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert!(
        pool.retire_consumed_senders([(sender, Nonce(2))])
            .is_empty()
    );
    let expected = [
        transaction_id(&originals[2]).unwrap(),
        transaction_id(&originals[3]).unwrap(),
        transaction_id(&alternatives[2]).unwrap(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    assert_eq!(
        pool.retire_consumed_senders([(sender, Nonce(4)), (sender, Nonce(3))])
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );

    let removed = transaction_id(&originals[10]).unwrap();
    assert_eq!(pool.remove_ids(&[removed]), 1);
    let retired = pool.retire_consumed_senders([(sender, Nonce(u64::MAX))]);
    assert!(
        !retired.contains(&removed),
        "explicit removal must update the nonce index"
    );
    assert!(
        !retired.contains(&highest_id),
        "the threshold nonce itself remains resident"
    );
    assert_eq!(pool.len(), 2);
    assert!(pool.get_prepared(&highest_id).is_some());
    assert!(pool.get_prepared(&other_id).is_some());

    let selected_id = pool.iter_prepared().next().unwrap().tx_id();
    assert_eq!(pool.remove_ids(&[selected_id]), 1);
    assert_eq!(pool.retire_expired(10).len(), 1);
    assert!(
        pool.retire_consumed_senders([(sender, Nonce(u64::MAX)), (other_sender, Nonce(u64::MAX))])
            .is_empty()
    );
    assert_eq!(pool.len(), 0);
    assert_eq!(pool.resident_bytes(), 0);
    #[cfg(feature = "performance")]
    assert_eq!(
        pool.pending_count()
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[test]
fn restart_retention_keeps_ancestor_bodies_without_execution_or_rewrites() {
    let parent = execution::ParentState {
        block_id: BlockId([1; 32]),
        height: 0,
        state: execution::StateSnapshot::from_accounts::<types::InitialAccount>(&[]).unwrap(),
    };
    let first = execution::build_block_from_verified_allowing_empty(
        execution_config(),
        &parent,
        [],
        1,
        1_000_000,
    )
    .unwrap();
    let second = execution::build_block_from_verified_allowing_empty(
        execution_config(),
        &execution::ParentState {
            block_id: first.block_id(),
            height: 1,
            state: first.post_state().clone(),
        },
        [],
        1,
        1_000_000,
    )
    .unwrap();
    let first_id = first.block_id();
    let second_id = second.block_id();
    let graph = std::collections::BTreeMap::from([
        (first_id, RetainedBlock::from_executed(&first)),
        (second_id, RetainedBlock::from_executed(&second)),
    ]);
    drop(first);
    drop(second);
    // Sparse and dense reference indexes must retain the same resident chain.
    // The dense case includes references whose bodies have already left memory.
    for extras in [0, 16] {
        let mut refs = vec![second_id];
        refs.extend((0..extras).map(|byte| BlockId([byte + 32; 32])));
        let mut indexed = RestartBlocks::new(
            RestartReferences::from([(b"lock".to_vec(), Some(refs))]),
            BTreeSet::new(),
        );
        assert_eq!(indexed.roots(&graph).collect::<Vec<_>>(), vec![second_id]);
        let update = indexed.plan(&RestartReferences::new(), &graph, 0);
        assert_eq!(
            update
                .inserted
                .iter()
                .map(|block| block.block_id)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([first_id, second_id])
        );
        indexed.committed(RestartReferences::new(), &update);
        let release = RestartReferences::from([(b"lock".to_vec(), None)]);
        let update = indexed.plan(&release, &graph, 0);
        assert!(update.inserted.is_empty());
        assert_eq!(
            update.removed.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([first_id, second_id])
        );
    }
    let empty = RestartBlocks::default();
    assert_eq!(empty.roots(&graph).count(), 0);
    assert!(
        empty
            .plan(&RestartReferences::new(), &graph, 0)
            .inserted
            .is_empty()
    );
    let mut retention = RestartBlocks::default();
    let changes = RestartReferences::from([(b"lock".to_vec(), Some(vec![second_id]))]);
    let missing = retention.plan(&changes, &std::collections::BTreeMap::new(), 0);
    assert!(missing.inserted.is_empty() && missing.removed.is_empty());
    retention.committed(changes.clone(), &missing);
    let update = retention.plan(&RestartReferences::new(), &graph, 0);
    assert_eq!(
        update.inserted.len(),
        2,
        "a child retains its unfinalized parent body without either execution"
    );
    retention.committed(RestartReferences::new(), &update);
    let unchanged = retention.plan(&changes, &graph, 0);
    assert!(unchanged.inserted.is_empty() && unchanged.removed.is_empty());
    // Counts include duplicate references and references shared by distinct keys.
    // Planning a rejected write must leave the committed roots intact.
    let shared = RestartReferences::from([(b"other".to_vec(), Some(vec![second_id, second_id]))]);
    let update = retention.plan(&shared, &graph, 0);
    retention.committed(shared, &update);
    let replacement = RestartReferences::from([(b"lock".to_vec(), Some(vec![first_id]))]);
    let update = retention.plan(&replacement, &graph, 0);
    assert!(update.inserted.is_empty() && update.removed.is_empty());
    retention.committed(replacement, &update);
    let remove_shared = RestartReferences::from([(b"other".to_vec(), None)]);
    let update = retention.plan(&remove_shared, &graph, 0);
    assert_eq!(update.removed, vec![second_id]);
    assert!(retention.roots(&graph).any(|id| id == second_id));
    retention.committed(remove_shared, &update);
    let update = retention.plan(&changes, &graph, 0);
    assert_eq!(update.inserted.len(), 1);
    assert_eq!(update.inserted[0].block_id, second_id);
    retention.committed(changes.clone(), &update);
    let advanced = retention.plan(&changes, &graph, 1);
    assert_eq!(advanced.removed, vec![first_id]);
    retention.committed(changes, &advanced);
    let released = retention.plan(
        &RestartReferences::from([(b"lock".to_vec(), None)]),
        &graph,
        1,
    );
    assert_eq!(released.removed, vec![second_id]);
    // Loading the reference index reconstructs the same retention plan.
    let restored = RestartBlocks::new(
        RestartReferences::from([(b"lock".to_vec(), Some(vec![second_id, second_id]))]),
        BTreeSet::from([second_id]),
    );
    let restored_release = restored.plan(
        &RestartReferences::from([(b"lock".to_vec(), None)]),
        &graph,
        1,
    );
    assert_eq!(restored_release.removed, released.removed);
}

#[test]
fn execution_eviction_keeps_both_live_branches_and_their_ancestry() {
    let transaction = signed_transfer(31);
    let sender = crypto::address_from_public_key(&transaction.unsigned.sender_public_key);
    let parent = execution::ParentState {
        block_id: BlockId([1; 32]),
        height: 0,
        state: execution::StateSnapshot::from_accounts(&[(sender, Balance(100), Nonce(0))])
            .unwrap(),
    };
    let selected =
        execution::build_block(execution_config(), &parent, [transaction], 1, 1_000_000).unwrap();
    let sibling = execution::build_block_from_verified_allowing_empty(
        execution_config(),
        &parent,
        [],
        1,
        1_000_000,
    )
    .unwrap();
    let child = |block: &execution::ExecutedBlock| {
        execution::build_block_from_verified_allowing_empty(
            execution_config(),
            &execution::ParentState {
                block_id: block.block_id(),
                height: block.block().header.height,
                state: block.post_state().clone(),
            },
            [],
            1,
            1_000_000,
        )
        .unwrap()
    };
    let middle = child(&selected);
    let middle_id = middle.block_id();
    let live = Arc::new(child(&middle));
    let abandoned = child(&sibling);
    let abandoned_id = abandoned.block_id();
    let sibling_id = sibling.block_id();
    let head = Head {
        block_id: selected.block_id(),
        height: 1,
        state_root: selected.post_state().root(),
    };
    let mut graph = std::collections::BTreeMap::from([
        (selected.block_id(), Arc::new(selected)),
        (sibling.block_id(), Arc::new(sibling)),
        (middle_id, Arc::new(middle)),
        (live.block_id(), Arc::clone(&live)),
        (abandoned.block_id(), Arc::new(abandoned)),
    ]);
    let mut bodies = graph
        .iter()
        .map(|(id, block)| (*id, RetainedBlock::from_executed(block)))
        .collect();
    // Protocol roots retain bodies, not every ancestor's state snapshot.
    assert_eq!(
        reclaim_executed_branches(&mut graph, &mut bodies, BTreeSet::from([abandoned_id]), 3,),
        2
    );
    assert!(!graph.contains_key(&head.block_id));
    assert!(!graph.contains_key(&sibling_id));
    assert_eq!(bodies.len(), 5, "both branches keep all ancestor bodies");
    assert_eq!(
        reclaim_executed_branches(&mut graph, &mut bodies, BTreeSet::from([abandoned_id]), 0,),
        2
    );
    assert_eq!(graph.len(), 1, "worker pins only its own execution");
    assert!(!graph.contains_key(&middle_id));
    assert_eq!(graph.len(), 1);
    assert_eq!(
        bodies.len(),
        5,
        "live historical branches remain replayable"
    );
    assert!(bodies.contains_key(&middle_id));
    assert!(
        Arc::ptr_eq(&graph[&live.block_id()], &live),
        "live execution survives even without its parent's execution"
    );
    drop(live);
    assert_eq!(
        reclaim_executed_branches(&mut graph, &mut bodies, BTreeSet::new(), 0),
        1
    );
    assert!(bodies.is_empty(), "unreferenced bodies are reclaimed too");
}

#[test]
fn prepared_admission_does_not_mutate_before_authoritative_prechecks_finish() {
    let mut pool = admission_pool(2, 1_000_000, 2, 1_000_000);
    let verifier = TransactionVerifier::new(execution_config(), 2, 2).unwrap();
    let encoded = canonical_transactions(1);
    let prepared = verifier
        .prepare_canonical_batch(&encoded)
        .expect("verify canonical admission batch");
    assert_eq!(pool.len(), 0, "verification is not resident admission");
    assert_eq!(pool.resident_bytes(), 0);

    // A failed authoritative duplicate lookup drops only capabilities. Retrying
    // verifies or reuses the normal cache and cannot discover a stranded entry.
    drop(prepared);
    assert_eq!(pool.len(), 0);
    let prepared = verifier
        .prepare_canonical_batch(&encoded)
        .expect("retry verified batch");
    let admitted = pool
        .admit_prepared(prepared)
        .expect("commit after authoritative prechecks");
    assert_eq!(admitted.accepted_items, 1);
    assert_eq!(pool.len(), 1);
}

#[test]
fn prepared_admission_keeps_item_and_byte_limits_atomic() {
    let prepared = prepared_transactions(2);
    let bytes = prepared
        .iter()
        .map(|transaction| transaction.canonical_len())
        .sum();
    for limits in [
        AdmissionLimits::new(2, bytes, 1, bytes, 2).unwrap(),
        AdmissionLimits::new(2, bytes, 2, bytes - 1, 2).unwrap(),
    ] {
        let mut pool = AdmissionPool::new(execution_config(), limits).unwrap();
        assert!(matches!(
            pool.admit_prepared(prepared.clone()),
            Err(AdmissionError::BatchTooLarge)
        ));
        assert!(pool.is_empty());
        assert_eq!(pool.resident_bytes(), 0);
        pool.admit_prepared(prepared[..1].to_vec())
            .expect("a bounded retry can still be admitted");
        assert_eq!(pool.len(), 1);
    }
}

#[test]
fn external_ingress_and_consensus_pools_share_verified_tokens() {
    let cache = VerificationCache::new(VerificationCacheLimits::new(8, 1_000_000));
    let ingress = TransactionVerifier::with_shared_cache(
        execution_config(),
        ExecutionPool::new(1),
        cache.clone(),
    )
    .expect("ingress verifier");
    let consensus = TransactionVerifier::with_shared_cache(
        execution_config(),
        ExecutionPool::new(2),
        cache.clone(),
    )
    .expect("consensus verifier");
    let limits = AdmissionLimits::new(4, 1_000_000, 4, 1_000_000, 4).expect("admission limits");
    let mut pool = AdmissionPool::new(execution_config(), limits).expect("admission pool");

    assert_eq!(ingress.workers(), 1);
    assert_eq!(consensus.workers(), 2);
    let canonical = canonical_transactions(2);
    let externally_prepared = ingress
        .prepare_canonical_batch(&canonical)
        .expect("prepare outside admission owner");
    let first_token = Arc::clone(&externally_prepared[0]);
    pool.admit_prepared(externally_prepared)
        .expect("atomic prepared admission");
    let retained_token = pool
        .get_prepared(&first_token.tx_id())
        .expect("retained transaction");
    assert!(Arc::ptr_eq(&first_token, retained_token));

    let consensus_prepared = consensus
        .prepare_canonical_batch(&canonical)
        .expect("reuse through consensus pool");
    assert!(Arc::ptr_eq(&first_token, &consensus_prepared[0]));
    assert_eq!(cache.usage().entries, canonical.len());
}

#[test]
fn accepted_token_promotes_between_private_caches_without_reverification() {
    let ingress = TransactionVerifier::new(execution_config(), 1, 8).expect("ingress verifier");
    let consensus = TransactionVerifier::new(execution_config(), 2, 8).expect("consensus verifier");
    let canonical = canonical_transactions(1);
    let ingress_prepared = ingress
        .prepare_canonical_batch(&canonical)
        .expect("ingress verification")
        .remove(0);
    assert_eq!(consensus.verification_cache().usage().entries, 0);

    let promoted = consensus
        .promote_verified(&ingress_prepared)
        .expect("admission-approved promotion");
    let consensus_prepared = consensus
        .prepare_canonical_batch(&canonical)
        .expect("consensus cache hit")
        .remove(0);

    assert!(Arc::ptr_eq(&ingress_prepared, &promoted));
    assert!(Arc::ptr_eq(&promoted, &consensus_prepared));
    assert_eq!(consensus.verification_cache().usage().entries, 1);
}

#[test]
fn admission_batch_can_span_multiple_block_sized_verification_batches() {
    let canonical = canonical_transactions(2);
    let canonical_bytes = canonical.iter().map(Vec::len).sum::<usize>();
    let mut config = execution_config();
    config.max_transactions_per_block = 1;
    config.max_block_bytes = config.max_tx_bytes;
    let verifier = TransactionVerifier::new(config, 2, 4).expect("admission verifier");
    let limits = AdmissionLimits::new(2, canonical_bytes, 2, canonical_bytes, 2)
        .expect("admission limits may exceed one block");
    let mut pool = AdmissionPool::new(config, limits).expect("admission pool");

    let prepared = verifier
        .prepare_canonical_batch_with_limits(&canonical, 2, canonical_bytes)
        .expect("verify the whole admission batch");
    let outcome = pool
        .admit_prepared(prepared)
        .expect("one admission batch may feed multiple future blocks");
    assert_eq!(outcome.accepted_items, 2);
    assert_eq!(pool.len(), 2);
}

#[test]
fn admission_and_promotion_reject_tokens_from_another_execution_config() {
    let foreign = TransactionVerifier::new(execution_config(), 1, 2)
        .expect("foreign verifier")
        .prepare_canonical_batch(&canonical_transactions(1))
        .expect("foreign prepared token");
    let mut local_config = execution_config();
    local_config.genesis_hash = Hash32::new([0xFE; 32]);
    let mut different_limits = execution_config();
    different_limits.max_memo_bytes -= 1;
    for config in [local_config, different_limits] {
        let local_verifier = TransactionVerifier::new(config, 1, 2).expect("local verifier");
        assert!(matches!(
            local_verifier.promote_verified(&foreign[0]),
            Err(execution::ExecutionError::CapabilityConfigMismatch)
        ));
        assert_eq!(local_verifier.verification_cache().usage().entries, 0);
        let mut pool = AdmissionPool::new(
            config,
            AdmissionLimits::new(2, 1_000_000, 2, 1_000_000, 2).expect("admission limits"),
        )
        .expect("admission pool");

        assert!(matches!(
            pool.admit_prepared(foreign.clone()),
            Err(AdmissionError::Validation(
                execution::ExecutionError::TransactionDomain
            ))
        ));
        assert!(pool.is_empty());
        assert_eq!(pool.resident_bytes(), 0);
    }
}

#[test]
fn admission_enforces_resident_bytes_without_partial_insert() {
    let encoded = canonical_transactions(2);
    let resident_bytes = encoded.iter().map(Vec::len).max().expect("transactions");
    let mut pool = admission_pool(2, resident_bytes, 1, resident_bytes);

    admit(&mut pool, &encoded[..1]).expect("first transaction fits");
    let before = pool.resident_bytes();
    assert!(matches!(
        admit(&mut pool, &encoded[1..]),
        Err(AdmissionError::Overloaded)
    ));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.resident_bytes(), before);
}

#[test]
fn finalized_height_retires_expired_transactions_and_releases_all_capacity() {
    let encoded = canonical_transactions(2);
    let resident_bytes = encoded.iter().map(Vec::len).sum::<usize>();
    let mut pool = admission_pool(2, resident_bytes, 2, resident_bytes);
    let outcomes = admit(&mut pool, &encoded).expect("admit expiring candidates");
    let expected = outcomes
        .items
        .iter()
        .map(|item| item.tx_id)
        .collect::<BTreeSet<_>>();

    assert!(pool.retire_expired(9).is_empty());
    let retired = pool.retire_expired(10).into_iter().collect::<BTreeSet<_>>();
    assert_eq!(retired, expected);
    assert!(pool.is_empty());
    assert_eq!(pool.resident_bytes(), 0);

    admit(&mut pool, &encoded).expect("item, byte and spend-key capacity were released");
}

#[test]
fn proposal_selection_and_retirement_preserve_deterministic_id_order() {
    let encoded = canonical_transactions(4);
    let mut pool = admission_pool_with_candidates(4, 1_000_000, 4, 1_000_000, 1);
    let outcomes = admit(&mut pool, &encoded).expect("admit candidate set");
    let mut expected = outcomes
        .items
        .iter()
        .map(|outcome| outcome.tx_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();

    let selected = pool
        .select_proposal_window(BatchLimits::new(2, usize::MAX), usize::MAX)
        .into_batch();
    assert_eq!(
        selected
            .items()
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>(),
        expected[..2],
    );

    assert_eq!(pool.remove_ids(&expected[..2]), 2);
    assert_eq!(
        pool.iter_prepared()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>(),
        expected[2..],
    );
    assert_eq!(pool.len(), 2);
}

#[test]
fn admission_bounds_spend_key_candidates_atomically() {
    assert!(matches!(
        AdmissionLimits::new(1, 1, 1, 1, 0),
        Err(AdmissionError::InvalidLimits)
    ));
    AdmissionLimits::new(1, 1, 1, 1, 2)
        .expect("a redundant spend-key limit above total capacity remains valid");

    let encoded = canonical_conflicting_transactions(3);
    let mut pool = admission_pool_with_candidates(6, 1_000_000, 3, 1_000_000, 2);
    let first = admit(&mut pool, &encoded[..1]).expect("first candidate");
    assert_eq!(first.accepted_items, 1);
    let resident_bytes = pool.resident_bytes();

    assert!(matches!(
        admit(&mut pool, &encoded[1..]),
        Err(AdmissionError::Overloaded)
    ));
    assert_eq!(pool.len(), 1, "overloaded batch must not insert a prefix");
    assert_eq!(pool.resident_bytes(), resident_bytes);

    let second = admit(&mut pool, &encoded[1..2])
        .expect("second candidate reaches the exact spend-key limit");
    assert_eq!(second.accepted_items, 1);
    let duplicate = admit(&mut pool, &encoded[..1])
        .expect("duplicate remains a successful no-op at the spend-key limit");
    assert_eq!(duplicate.accepted_items, 0);
    assert_eq!(duplicate.items[0].status, AdmissionStatus::Duplicate);
    assert!(matches!(
        admit(&mut pool, &encoded[2..]),
        Err(AdmissionError::Overloaded)
    ));
    assert_eq!(pool.len(), 2);

    assert_eq!(
        pool.resident_bytes(),
        encoded[..2].iter().map(Vec::len).sum::<usize>()
    );
}

#[test]
fn proposal_snapshot_preserves_conflicting_alternatives_for_execution() {
    let mut encoded = canonical_conflicting_transactions(3);
    encoded.extend(canonical_transactions(2));
    let mut pool =
        admission_pool_with_candidates(encoded.len(), 1_000_000, encoded.len(), 1_000_000, 3);
    let admitted =
        admit(&mut pool, &encoded).expect("admit conflicting and independent candidates");
    let mut conflicting_ids = admitted.items[..3]
        .iter()
        .map(|item| item.tx_id)
        .collect::<Vec<_>>();
    conflicting_ids.sort_unstable();

    let selected = pool
        .select_proposal_window(BatchLimits::new(encoded.len(), usize::MAX), usize::MAX)
        .into_batch();
    let conflict = pool
        .get_prepared(&conflicting_ids[0])
        .expect("conflicting candidate");
    let conflict_key = (conflict.sender(), conflict.transaction().unsigned.nonce);
    let selected_conflicts = selected
        .items()
        .iter()
        .filter(|transaction| {
            (
                transaction.sender(),
                transaction.transaction().unsigned.nonce,
            ) == conflict_key
        })
        .map(|transaction| transaction.tx_id())
        .collect::<Vec<_>>();
    assert_eq!(selected_conflicts, conflicting_ids);
    assert_eq!(selected.len(), 5, "all bounded alternatives remain visible");
    assert_eq!(pool.len(), 5, "proposal selection is read-only");
}

#[test]
fn proposal_window_obeys_expanded_item_and_byte_bounds() {
    let encoded = canonical_transactions(8);
    let transaction_bytes = encoded[0].len();
    assert!(
        encoded
            .iter()
            .all(|transaction| transaction.len() == transaction_bytes),
        "fixture transactions must have equal charges"
    );
    let resident_bytes = encoded.iter().map(Vec::len).sum::<usize>();
    let mut pool = admission_pool_with_candidates(
        encoded.len(),
        resident_bytes,
        encoded.len(),
        resident_bytes,
        2,
    );
    admit(&mut pool, &encoded).expect("admit proposal candidates");

    let selected =
        pool.select_proposal_window(BatchLimits::new(2, transaction_bytes * 2), usize::MAX);

    assert_eq!(
        selected.inspected(),
        4,
        "inspection remains bounded by the block item limit times the candidate factor"
    );
    let selected = selected.into_batch();
    assert_eq!(selected.len(), 4, "item window is block limit times two");
    assert_eq!(
        selected.bytes(),
        transaction_bytes * 4,
        "cloned bytes are block limit times two"
    );
    assert_eq!(
        pool.len(),
        encoded.len(),
        "selection remains non-destructive"
    );
}

#[test]
fn proposal_window_inspection_cap_limits_capture_and_cursor_progress() {
    let encoded = canonical_transactions(6);
    let mut pool =
        admission_pool_with_candidates(encoded.len(), 1_000_000, encoded.len(), 1_000_000, 3);
    let mut expected = admit(&mut pool, &encoded)
        .expect("admit proposal candidates")
        .items
        .into_iter()
        .map(|outcome| outcome.tx_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();

    let first = pool.select_proposal_window(BatchLimits::new(2, usize::MAX), 2);
    assert_eq!(
        first.inspected(),
        2,
        "explicit cap wins over the expanded six-entry item budget"
    );
    assert_eq!(
        first
            .into_batch()
            .items()
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>(),
        expected[..2]
    );

    let paused = pool.select_proposal_window(BatchLimits::new(2, usize::MAX), 0);
    assert_eq!(paused.inspected(), 0);
    assert!(paused.into_batch().is_empty());

    let resumed = pool.select_proposal_window(BatchLimits::new(2, usize::MAX), 1);
    assert_eq!(resumed.inspected(), 1);
    assert_eq!(
        resumed.into_batch().items()[0].tx_id(),
        expected[2],
        "a zero inspection cap must not advance the rotating cursor"
    );
}

#[test]
fn proposal_window_rotates_until_every_resident_candidate_is_seen() {
    let encoded = canonical_transactions(5);
    let mut pool =
        admission_pool_with_candidates(encoded.len(), 1_000_000, encoded.len(), 1_000_000, 1);
    let mut expected = admit(&mut pool, &encoded)
        .expect("admit proposal candidates")
        .items
        .into_iter()
        .map(|outcome| outcome.tx_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();

    let first = pool
        .select_proposal_window(BatchLimits::new(2, usize::MAX), usize::MAX)
        .into_batch();
    let second = pool
        .select_proposal_window(BatchLimits::new(2, usize::MAX), usize::MAX)
        .into_batch();
    let third = pool
        .select_proposal_window(BatchLimits::new(2, usize::MAX), usize::MAX)
        .into_batch();
    let ids = |batch: &PreparedBatch| {
        batch
            .items()
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>()
    };

    assert_eq!(ids(&first), expected[..2]);
    assert_eq!(ids(&second), expected[2..4]);
    assert_eq!(ids(&third), vec![expected[4], expected[0]]);
}

#[test]
fn proposal_window_continues_after_the_cursor_entry_is_removed() {
    let encoded = canonical_transactions(4);
    let mut pool =
        admission_pool_with_candidates(encoded.len(), 1_000_000, encoded.len(), 1_000_000, 1);
    let mut expected = admit(&mut pool, &encoded)
        .expect("admit proposal candidates")
        .items
        .into_iter()
        .map(|outcome| outcome.tx_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();

    let first = pool
        .select_proposal_window(BatchLimits::new(1, usize::MAX), usize::MAX)
        .into_batch();
    assert_eq!(first.items()[0].tx_id(), expected[0]);
    assert_eq!(pool.remove_ids(&[expected[0]]), 1, "remove cursor entry");

    let next = pool
        .select_proposal_window(BatchLimits::new(1, usize::MAX), usize::MAX)
        .into_batch();
    assert_eq!(next.items()[0].tx_id(), expected[1]);
}

#[test]
fn oversized_proposal_candidate_advances_cursor_without_scanning_the_pool() {
    let encoded = canonical_transactions(4);
    let mut pool =
        admission_pool_with_candidates(encoded.len(), 1_000_000, encoded.len(), 1_000_000, 1);
    let mut expected = admit(&mut pool, &encoded)
        .expect("admit proposal candidates")
        .items
        .into_iter()
        .map(|outcome| outcome.tx_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();

    let skipped = pool.select_proposal_window(BatchLimits::new(1, 1), usize::MAX);
    assert_eq!(
        skipped.inspected(),
        1,
        "an oversized candidate still counts as inspected"
    );
    assert!(
        skipped.into_batch().is_empty(),
        "candidate cannot fit the byte window"
    );

    let next = pool
        .select_proposal_window(BatchLimits::new(1, usize::MAX), usize::MAX)
        .into_batch();
    assert_eq!(
        next.items()[0].tx_id(),
        expected[1],
        "one oversized inspection advances exactly one position"
    );
}

#[test]
fn removal_releases_spend_key_capacity() {
    let encoded = canonical_conflicting_transactions(3);
    let mut pool = admission_pool_with_candidates(4, 1_000_000, 3, 1_000_000, 2);
    let admitted = admit(&mut pool, &encoded[..2]).expect("fill spend-key capacity");
    let mut initial_ids = admitted
        .items
        .iter()
        .map(|item| item.tx_id)
        .collect::<Vec<_>>();
    initial_ids.sort_unstable();

    assert_eq!(pool.remove_ids(&initial_ids[..1]), 1);
    admit(&mut pool, &encoded[2..]).expect("retirement decrements the candidate count");
    assert_eq!(
        pool.remove_ids(&[initial_ids[1], initial_ids[1]]),
        1,
        "duplicate removal IDs decrement once"
    );
    admit(&mut pool, &encoded[..1]).expect("remove decrements the candidate count");
    assert_eq!(pool.len(), 2);
}

#[test]
fn prepared_lookup_and_iteration_reuse_retained_capabilities() {
    let encoded = canonical_transactions(4);
    let mut pool = admission_pool(4, 1_000_000, 4, 1_000_000);
    admit(&mut pool, &encoded).expect("admit prepared capabilities");

    let iterated = pool
        .iter_prepared()
        .map(|transaction| transaction.tx_id())
        .collect::<Vec<_>>();
    let mut expected = iterated.clone();
    expected.sort_unstable();
    assert_eq!(iterated, expected);
    for tx_id in iterated {
        let first = pool
            .get_prepared(&tx_id)
            .expect("lookup retained capability");
        let second = pool
            .get_prepared(&tx_id)
            .expect("repeat lookup retained capability");
        assert!(Arc::ptr_eq(first, second));
    }
}

#[test]
fn peer_block_replay_reuses_admission_verifier_without_mutating_pool() {
    let transactions = vec![signed_transfer(41), signed_transfer(42)];
    let parent = execution::ParentState {
        block_id: BlockId::new([0x31; 32]),
        height: 0,
        state: execution::StateSnapshot::new(transactions.iter().map(|transaction| {
            (
                crypto::address_from_public_key(&transaction.unsigned.sender_public_key),
                execution::AccountState {
                    balance: Balance::new(100),
                    next_nonce: Nonce::new(0),
                },
            )
        }))
        .expect("peer parent state"),
    };
    let expected = execution::build_block(
        execution_config(),
        &parent,
        transactions.clone(),
        2,
        1_000_000,
    )
    .expect("build peer block");
    let canonical = transactions
        .iter()
        .map(|transaction| to_vec(transaction).expect("canonical transaction"))
        .collect::<Vec<_>>();
    let mut pool = admission_pool(4, 1_000_000, 4, 1_000_000);
    let verifier = TransactionVerifier::new(execution_config(), 2, 4).unwrap();
    let prepared = verifier.prepare_canonical_batch(&canonical).unwrap();
    let token = Arc::clone(&prepared[0]);
    pool.admit_prepared(prepared)
        .expect("warm shared verification cache");

    let replayed = verifier
        .execute_and_validate_block(&parent, expected.block_id(), expected.block().clone())
        .expect("replay peer block");

    assert_eq!(replayed, expected);
    assert_eq!(pool.len(), canonical.len());
    assert!(Arc::ptr_eq(
        &token,
        pool.get_prepared(&token.tx_id()).unwrap()
    ));
}

#[test]
fn gossip_flushes_by_count_time_and_explicit_request() {
    let mut gossip = GossipCoalescer::new(gossip_config(8, 2)).expect("valid gossip config");
    let mut items = prepared_transactions(5).into_iter();
    let peer = NodeId::new(1);
    let now = Instant::now();
    assert_eq!(gossip.next_flush_deadline(), None);

    gossip
        .try_enqueue(peer, items.by_ref().take(2), now)
        .expect("enqueue count batch");
    let first = gossip
        .poll_peer(peer, now)
        .expect("poll count batch")
        .expect("count threshold flushes");
    assert_eq!(first.sequence, 0);
    assert_eq!(first.items().len(), 2);
    assert_eq!(gossip.held_items(peer), 2);
    assert_eq!(gossip.held_bytes(peer), first.bytes());
    gossip
        .complete(peer, first.sequence, GossipDisposition::Delivered)
        .expect("complete first batch");
    assert_eq!(gossip.held_items(peer), 0);
    assert_eq!(gossip.held_bytes(peer), 0);

    gossip
        .try_enqueue(peer, items.by_ref().take(1), now)
        .expect("enqueue timed batch");
    let other_peer = NodeId::new(2);
    let other_item = items.next().expect("later peer item");
    let other_bytes = other_item.canonical_len();
    gossip
        .try_enqueue(other_peer, [other_item], now + Duration::from_millis(1))
        .expect("enqueue later peer batch");
    assert_eq!(
        gossip.next_flush_deadline(),
        Some(now + Duration::from_millis(10))
    );
    assert!(gossip.poll_peer(peer, now).expect("early poll").is_none());
    let timed = gossip
        .poll_peer(peer, now + Duration::from_millis(10))
        .expect("timed poll")
        .expect("deadline flushes");
    assert_eq!(timed.sequence, 1);
    assert_eq!(timed.items().len(), 1);
    assert_eq!(
        gossip.next_flush_deadline(),
        Some(now + Duration::from_millis(11)),
        "the earliest eligible peer excludes an in-flight batch"
    );
    gossip
        .complete(peer, timed.sequence, GossipDisposition::Delivered)
        .expect("complete timed batch");
    assert_eq!(gossip.held_items(peer), 0);
    assert_eq!(gossip.held_bytes(peer), 0);

    gossip
        .try_enqueue(peer, items.by_ref().take(1), now)
        .expect("enqueue explicit batch");
    let explicit = gossip
        .flush_peer(peer, now)
        .expect("explicit flush")
        .expect("explicit batch");
    assert_eq!(explicit.sequence, 2);
    assert_eq!(explicit.items().len(), 1);
    assert_eq!(gossip.held_items(peer), 1);
    assert_eq!(gossip.held_bytes(peer), explicit.bytes());
    assert_eq!(gossip.held_items(other_peer), 1);
    assert_eq!(gossip.held_bytes(other_peer), other_bytes);

    let byte_items = prepared_transactions(3);
    let byte_threshold = byte_items[..2]
        .iter()
        .map(|transaction| transaction.canonical_len())
        .sum::<usize>();
    let mut byte_gossip = GossipCoalescer::new(GossipConfig {
        max_in_flight_batches: 1,
        max_peers: 1,
        max_pending_items_per_peer: 4,
        max_pending_bytes_per_peer: byte_threshold,
        max_batch_items: 4,
        max_batch_bytes: byte_threshold,
        flush_interval: Duration::from_secs(1),
    })
    .expect("byte gossip config");
    byte_gossip
        .try_enqueue(NodeId::new(2), byte_items[..2].iter().cloned(), now)
        .expect("enqueue byte batch");
    assert_eq!(
        byte_gossip
            .poll_peer(NodeId::new(2), now)
            .expect("byte poll")
            .expect("byte threshold flushes")
            .bytes(),
        byte_threshold,
    );
    assert_eq!(
        byte_gossip.try_enqueue(NodeId::new(2), [byte_items[2].clone()], now),
        Err(GossipError::Overloaded)
    );
    assert_eq!(byte_gossip.held_items(NodeId::new(2)), 2);
    assert_eq!(byte_gossip.held_bytes(NodeId::new(2)), byte_threshold);
    assert_eq!(
        byte_gossip
            .retry_cursor(NodeId::new(2))
            .map(|cursor| cursor.first_rejected),
        Some(byte_items[2].tx_id())
    );
}

#[test]
fn gossip_preserves_peer_order_and_uses_one_bounded_retry_cursor() {
    let mut gossip = GossipCoalescer::new(gossip_config(3, 2)).expect("valid gossip config");
    let prepared = prepared_transactions(5);
    let queued_bytes = prepared[..3]
        .iter()
        .map(|transaction| transaction.canonical_len())
        .sum::<usize>();
    let peer = NodeId::new(7);
    let other_peer = NodeId::new(8);
    let now = Instant::now();

    gossip
        .try_enqueue(peer, prepared[..3].iter().cloned(), now)
        .expect("fill peer queue");
    let first = gossip
        .poll_peer(peer, now)
        .expect("poll first batch")
        .expect("first batch");
    let expected_first = prepared[..2]
        .iter()
        .map(|transaction| transaction.tx_id())
        .collect::<Vec<_>>();
    assert_eq!(
        first
            .items()
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>(),
        expected_first,
    );
    for (queued, original) in first.items().iter().zip(&prepared) {
        assert!(Arc::ptr_eq(queued, original));
    }
    gossip
        .try_enqueue(peer, [prepared[0].clone(), prepared[0].clone()], now)
        .expect("held duplicates consume no additional capacity");
    assert_eq!(gossip.held_items(peer), 3);
    assert_eq!(gossip.held_bytes(peer), queued_bytes);
    assert_eq!(gossip.retry_cursor(peer), None);
    assert!(
        gossip
            .flush_peer(peer, now)
            .expect("blocked second batch")
            .is_none()
    );

    let rejected_id = prepared[3].tx_id();
    assert!(matches!(
        gossip.try_enqueue(peer, [prepared[3].clone()], now),
        Err(GossipError::Overloaded)
    ));
    assert!(matches!(
        gossip.try_enqueue(peer, [prepared[4].clone()], now),
        Err(GossipError::Overloaded)
    ));
    assert_eq!(gossip.held_items(peer), 3);
    assert_eq!(gossip.held_bytes(peer), queued_bytes);
    assert_eq!(
        gossip.take_retry_cursor(peer),
        Some(GossipRetryCursor {
            first_rejected: rejected_id,
            generation: 2,
        })
    );

    let retry = gossip.retry_batch(peer).expect("one retry batch");
    assert!(Arc::ptr_eq(&retry, &first));
    assert_eq!(retry.sequence, first.sequence);
    assert_eq!(retry.items(), first.items());
    gossip
        .complete(peer, retry.sequence, GossipDisposition::Retry)
        .expect("retain rejected transport batch");
    assert_eq!(gossip.held_items(peer), 3);
    assert_eq!(gossip.held_bytes(peer), queued_bytes);
    let second_retry = gossip.retry_batch(peer).expect("same retained retry batch");
    assert_eq!(second_retry.sequence, first.sequence);
    assert_eq!(second_retry.items(), first.items());
    gossip
        .complete(peer, first.sequence, GossipDisposition::Delivered)
        .expect("deliver retry");
    let second = gossip
        .flush_peer(peer, now)
        .expect("flush second batch")
        .expect("second ordered batch");
    assert_eq!(second.sequence, 1);
    assert_eq!(second.items()[0].tx_id(), prepared[2].tx_id());

    gossip
        .try_enqueue(other_peer, [prepared[4].clone()], now)
        .expect("other peer remains independent");
    let other = gossip
        .flush_peer(other_peer, now)
        .expect("flush other peer")
        .expect("other peer batch");
    assert_eq!(other.sequence, 0);
    assert_eq!(other.items().len(), 1);
    assert_eq!(other.items()[0].tx_id(), prepared[4].tx_id());
    assert_eq!(gossip.held_items(peer), 1);
    assert_eq!(gossip.held_bytes(peer), prepared[2].canonical_len());
    assert_eq!(gossip.held_items(other_peer), 1);
    assert_eq!(gossip.held_bytes(other_peer), prepared[4].canonical_len());
}

#[test]
fn stale_retry_cursor_cannot_consume_a_concurrent_equal_or_later_overload() {
    let mut gossip = GossipCoalescer::new(gossip_config(1, 1)).expect("valid gossip config");
    let prepared = prepared_transactions(3);
    let peer = NodeId::new(9);
    let now = Instant::now();

    gossip
        .try_enqueue(peer, [prepared[0].clone()], now)
        .expect("fill peer queue");
    assert_eq!(
        gossip.try_enqueue(peer, [prepared[1].clone()], now,),
        Err(GossipError::Overloaded)
    );
    let observed = gossip.retry_cursor(peer).expect("first retry token");

    assert_eq!(
        gossip.try_enqueue(peer, [prepared[1].clone()], now,),
        Err(GossipError::Overloaded)
    );
    let equal_update = gossip.retry_cursor(peer).expect("equal-ID update token");
    assert_eq!(equal_update.first_rejected, observed.first_rejected);
    assert!(equal_update.generation > observed.generation);
    assert!(!gossip.advance_retry_cursor(peer, observed, None));
    assert_eq!(gossip.retry_cursor(peer), Some(equal_update));

    assert_eq!(
        gossip.try_enqueue(peer, [prepared[2].clone()], now,),
        Err(GossipError::Overloaded)
    );
    let later_update = gossip.retry_cursor(peer).expect("later-ID update token");
    assert!(later_update.generation > equal_update.generation);
    assert!(!gossip.advance_retry_cursor(peer, equal_update, None));
    assert_eq!(gossip.retry_cursor(peer), Some(later_update));

    assert!(gossip.remove_peer(peer));
    gossip.ensure_peer(peer).expect("re-register peer");
    gossip
        .try_enqueue(peer, [prepared[0].clone()], now)
        .expect("fill re-registered peer queue");
    assert_eq!(
        gossip.try_enqueue(peer, [prepared[1].clone()], now,),
        Err(GossipError::Overloaded)
    );
    let after_reregister = gossip
        .retry_cursor(peer)
        .expect("fresh token after re-registration");
    assert!(after_reregister.generation > later_update.generation);
    assert!(!gossip.advance_retry_cursor(peer, later_update, None));
    assert_eq!(gossip.retry_cursor(peer), Some(after_reregister));
}

#[test]
fn retry_split_reduces_an_overloaded_batch_and_success_recovers_the_ceiling() {
    let mut gossip = GossipCoalescer::new(gossip_config(8, 4)).expect("valid gossip config");
    let prepared = prepared_transactions(9);
    let peer = NodeId::new(10);
    let now = Instant::now();
    gossip
        .try_enqueue(peer, prepared[..4].iter().cloned(), now)
        .expect("enqueue initial maximum batch");
    let maximum = gossip
        .flush_peer(peer, now)
        .expect("maximum flush")
        .expect("maximum batch");
    assert_eq!(maximum.items().len(), 4);
    gossip
        .complete(peer, maximum.sequence, GossipDisposition::RetrySplit)
        .expect("split overloaded batch");
    assert_eq!(gossip.held_bytes(peer), maximum.bytes());

    let reduced = gossip
        .flush_peer(peer, now)
        .expect("reduced flush")
        .expect("reduced batch");
    assert_eq!(reduced.items().len(), 2);
    for (item, original) in reduced.items().iter().zip(maximum.items()) {
        assert!(Arc::ptr_eq(item, original));
    }
    gossip
        .complete(peer, reduced.sequence, GossipDisposition::Delivered)
        .expect("deliver reduced batch");
    assert!(
        gossip
            .poll_peer(peer, now)
            .expect("below learned limit")
            .is_none()
    );
    gossip
        .try_enqueue(peer, [prepared[4].clone()], now)
        .expect("fill learned three-item batch");
    let remainder = gossip
        .poll_peer(peer, now)
        .expect("learned-limit poll")
        .expect("the learned item limit flushes before the time threshold");
    assert_eq!(remainder.items().len(), 3);
    gossip
        .complete(peer, remainder.sequence, GossipDisposition::Delivered)
        .expect("deliver remainder and recover ceiling");

    gossip
        .try_enqueue(peer, prepared[5..].iter().cloned(), now)
        .expect("enqueue after recovery");
    let recovered = gossip
        .flush_peer(peer, now)
        .expect("recovered flush")
        .expect("recovered batch");
    assert_eq!(recovered.items().len(), 4);
}

#[test]
fn gossip_bounds_collection_before_atomic_capacity_checks() {
    let mut gossip = GossipCoalescer::new(gossip_config(3, 2)).expect("valid gossip config");
    let item = prepared_transactions(1).remove(0);

    assert!(matches!(
        gossip.try_enqueue(NodeId::new(9), std::iter::repeat(item), Instant::now(),),
        Err(GossipError::Overloaded)
    ));
    assert_eq!(gossip.peer_count(), 0);
    assert_eq!(gossip.held_items(NodeId::new(9)), 0);
    assert_eq!(gossip.held_bytes(NodeId::new(9)), 0);
}

#[test]
fn gossip_registers_disconnected_peers_with_a_fixed_catalog_bound() {
    let mut config = gossip_config(3, 2);
    config.max_peers = 1;
    let mut gossip = GossipCoalescer::new(config).expect("valid gossip config");
    let peer = NodeId::new(10);

    gossip
        .ensure_peer(peer)
        .expect("register disconnected peer");
    gossip
        .ensure_peer(peer)
        .expect("registration is idempotent");
    assert_eq!(gossip.peers(), vec![peer]);
    assert_eq!(
        gossip.ensure_peer(NodeId::new(11)),
        Err(GossipError::TooManyPeers)
    );
    assert_eq!(gossip.peer_count(), 1);
    assert_eq!(gossip.peers(), vec![peer]);
    assert_eq!(gossip.enqueue_capacity(NodeId::new(11)), None);
}

#[test]
fn ledger_worker_commits_once_and_serves_reads_on_the_owner_thread() {
    let mut store = Store::open(StoreMode::Debug).expect("open store");
    let initial = initial_state();
    store.initialize(&initial).expect("initialize store");
    let initial_cursor = store
        .load_finalized_cursor()
        .expect("initial cursor read")
        .expect("initial cursor exists");
    let worker = LedgerWorker::spawn(store, 4, 4).expect("spawn ledger worker");
    let handle = worker.handle();
    let cloned_handle = handle.clone();
    let mut parent = execution::ParentState {
        block_id: initial.head.block_id,
        height: initial.head.height,
        state: execution::StateSnapshot::from_accounts(
            &initial
                .accounts
                .iter()
                .map(|account| (account.address, account.balance, account.next_nonce))
                .collect::<Vec<_>>(),
        )
        .unwrap(),
    };
    let commit = execute_commit(&mut parent, 41);
    let second_commit = execute_commit(&mut parent, 42);
    let finalization = FinalizedBatch {
        expected: initial_cursor,
        delivered_slots: NonZeroU64::new(3).expect("mixed logical slots"),
        blocks: vec![commit.clone(), second_commit.clone()],
    };

    let committed = handle
        .try_commit_finalized(finalization.clone())
        .expect("enqueue commit")
        .wait()
        .expect("worker response")
        .expect("store commit");
    assert_eq!(committed.head.height, 2);
    assert_eq!(committed.last_contiguous_slot, 3);
    assert_eq!(
        handle
            .try_load_account(crypto::address_from_public_key(
                &signed_transfer(41).unsigned.sender_public_key
            ))
            .expect("enqueue account read")
            .wait()
            .expect("account response")
            .expect("account read")
            .expect("account exists")
            .balance,
        Balance::new(99),
    );
    let ancestry = handle
        .try_load_block_ancestry(
            second_commit.block_id(),
            Some(initial.head.block_id),
            4,
            1024 * 1024,
        )
        .expect("enqueue bounded ancestry read")
        .wait()
        .expect("ancestry response")
        .expect("ancestry read");
    assert_eq!(
        ancestry
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![second_commit.block_id(), commit.block_id()],
    );
    assert_eq!(
        handle
            .try_load_block_ancestry(
                second_commit.block_id(),
                Some(commit.block_id()),
                4,
                1024 * 1024,
            )
            .expect("enqueue stop-exclusive ancestry read")
            .wait()
            .expect("stop-exclusive ancestry response")
            .expect("stop-exclusive ancestry read")
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![second_commit.block_id()],
    );
    let finalized_transaction = handle
        .try_load_finalized_transaction(commit.transaction_metadata()[0].tx_id)
        .expect("enqueue finalized transaction projection")
        .wait()
        .expect("finalized transaction response")
        .expect("finalized transaction read")
        .expect("finalized transaction exists");
    assert_eq!(finalized_transaction.block.block_id, commit.block_id());
    assert_eq!(
        finalized_transaction.ledger_revision,
        committed.ledger_revision
    );
    assert_eq!(
        handle
            .try_load_existing_transaction_ids(vec![
                TxId::new([0xFE; 32]),
                commit.transaction_metadata()[0].tx_id,
                second_commit.transaction_metadata()[0].tx_id,
                commit.transaction_metadata()[0].tx_id,
            ])
            .expect("enqueue batched transaction presence read")
            .wait()
            .expect("batched transaction presence response")
            .expect("batched transaction presence read"),
        BTreeSet::from([
            commit.transaction_metadata()[0].tx_id,
            second_commit.transaction_metadata()[0].tx_id,
        ]),
    );
    assert_eq!(
        cloned_handle
            .load_existing_transaction_ids_blocking(vec![
                TxId::new([0xFD; 32]),
                commit.transaction_metadata()[0].tx_id,
            ])
            .expect("blocking finalized transaction presence read"),
        BTreeSet::from([commit.transaction_metadata()[0].tx_id]),
    );
    let page = handle
        .try_load_recent_chain_page(
            committed.head.height,
            None,
            store::RECENT_CHAIN_PAGE_SIZE,
            64 * 1024,
        )
        .expect("enqueue bounded chain page")
        .wait()
        .expect("bounded chain response")
        .expect("bounded chain read");
    assert_eq!(
        page.iter().map(|block| block.block_id).collect::<Vec<_>>(),
        vec![commit.block_id(), second_commit.block_id()],
    );
    assert!(
        handle
            .try_load_recent_chain_page(
                committed.head.height,
                Some(page.first().expect("page starts").height),
                store::RECENT_CHAIN_PAGE_SIZE,
                64 * 1024,
            )
            .expect("enqueue exhausted chain page")
            .wait()
            .expect("exhausted chain response")
            .expect("exhausted chain read")
            .is_empty()
    );
    let no_op = handle
        .try_commit_finalized(FinalizedBatch {
            expected: committed,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: Vec::new(),
        })
        .expect("enqueue no-op finalization")
        .wait()
        .expect("no-op response")
        .expect("no-op finalization");
    assert_eq!(no_op.head, committed.head);
    assert_eq!(no_op.ledger_revision, committed.ledger_revision + 1);
    assert_eq!(
        no_op.last_contiguous_slot,
        committed.last_contiguous_slot + 1
    );

    let stale = handle
        .try_commit_finalized(finalization)
        .expect("enqueue stale commit")
        .wait()
        .expect("stale response");
    assert!(matches!(stale, Err(StoreError::HeadMismatch)));
    cloned_handle
        .apply_protocol_state_blocking(
            1,
            vec![ProtocolStateMutation::Put {
                key: b"stable".to_vec(),
                value: vec![9],
            }],
            store::ProtocolBlockUpdate::default(),
        )
        .expect("apply protocol state through high-priority lane");
    assert_eq!(
        cloned_handle
            .load_protocol_state_blocking()
            .expect("load protocol state through high-priority lane"),
        Some(StoredProtocolState {
            lifecycle_generation: 1,
            entries: vec![(b"stable".to_vec(), vec![9])],
        }),
    );
    let store = worker.shutdown().expect("join ledger worker");
    assert_eq!(
        store.load_head().expect("head after join"),
        Some(committed.head)
    );
    assert_eq!(
        store.load_finalized_cursor().expect("cursor after join"),
        Some(no_op)
    );
    assert_eq!(store.load_accounts().expect("accounts after join").len(), 4);
    for block in [&commit, &second_commit] {
        assert!(
            store
                .load_block(block.block_id())
                .expect("block after join")
                .is_some()
        );
        assert!(
            store
                .load_finalized_transaction(block.transaction_metadata()[0].tx_id)
                .expect("transaction after join")
                .is_some()
        );
    }
    assert!(matches!(
        handle.try_load_account(initial.accounts[0].address),
        Err(LedgerSubmitError::Closed)
    ));
}

#[test]
fn blocking_ledger_write_reports_store_and_closed_errors_exactly() {
    let mut store = Store::open(StoreMode::Debug).expect("open store");
    let initial = initial_state();
    store.initialize(&initial).expect("initialize store");
    let mut stale = store
        .load_finalized_cursor()
        .expect("cursor read")
        .expect("cursor exists");
    let worker = LedgerWorker::spawn(store, 1, 1).expect("spawn ledger worker");
    let handle = worker.handle();
    stale.head.block_id = BlockId::new([0xee; 32]);
    let invalid = FinalizedBatch {
        expected: stale,
        delivered_slots: NonZeroU64::new(1).expect("one delivery slot"),
        blocks: Vec::new(),
    };

    assert!(matches!(
        handle.commit_finalized_blocking(invalid.clone()),
        Err(LedgerBlockingError::Store(StoreError::HeadMismatch))
    ));
    worker.shutdown().expect("shutdown ledger worker");
    assert!(matches!(
        handle.commit_finalized_blocking(invalid),
        Err(LedgerBlockingError::Closed)
    ));
}

#[test]
fn executed_commit_preserves_ordered_result_metadata() {
    let transactions = [signed_transfer(31), signed_transfer(32)];
    let senders = transactions.iter().map(|transaction| {
        crypto::address_from_public_key(&transaction.unsigned.sender_public_key)
    });
    let parent = execution::ParentState {
        block_id: BlockId::new([0x33; 32]),
        height: 0,
        state: execution::StateSnapshot::new(senders.map(|sender| {
            (
                sender,
                execution::AccountState {
                    balance: Balance::new(100),
                    next_nonce: Nonce::new(0),
                },
            )
        }))
        .expect("parent state"),
    };
    let executed = execution::build_block(execution_config(), &parent, transactions, 2, 1_000_000)
        .expect("execute block");
    let expected = executed.transactions().to_vec();
    let finality_record = store::FinalityRecord::Inline(vec![0x42; 128]);
    let commit = CommitBatch::from_executed(
        Head {
            height: parent.height,
            block_id: parent.block_id,
            state_root: parent.state.root(),
        },
        executed,
        Some(finality_record.clone()),
    );

    assert_eq!(commit.transaction_metadata(), expected.as_slice());
    assert_eq!(commit.certificate(), Some(&finality_record));
    assert_eq!(
        commit.canonical_block_bytes(),
        to_vec(commit.block()).unwrap().as_slice()
    );
    assert_eq!(
        commit.transaction_metadata().len(),
        commit.block().body.0.len()
    );
    assert_eq!(
        commit
            .transaction_metadata()
            .iter()
            .map(|metadata| metadata.tx_id)
            .collect::<Vec<_>>(),
        commit
            .block()
            .body
            .0
            .iter()
            .map(|transaction| transaction_id(transaction).expect("transaction ID"))
            .collect::<Vec<_>>()
    );
}

fn admission_pool(
    max_pool_items: usize,
    max_pool_bytes: usize,
    max_batch_items: usize,
    max_batch_bytes: usize,
) -> AdmissionPool {
    admission_pool_with_candidates(
        max_pool_items,
        max_pool_bytes,
        max_batch_items,
        max_batch_bytes,
        max_pool_items,
    )
}

fn admission_pool_with_candidates(
    max_pool_items: usize,
    max_pool_bytes: usize,
    max_batch_items: usize,
    max_batch_bytes: usize,
    max_candidates_per_spend_key: usize,
) -> AdmissionPool {
    AdmissionPool::new(
        execution_config(),
        AdmissionLimits::new(
            max_pool_items,
            max_pool_bytes,
            max_batch_items,
            max_batch_bytes,
            max_candidates_per_spend_key,
        )
        .expect("valid admission limits"),
    )
    .expect("valid admission pool")
}

fn admit(
    pool: &mut AdmissionPool,
    canonical: &[Vec<u8>],
) -> Result<AdmissionBatchOutcome, AdmissionError> {
    let verifier = TransactionVerifier::new(execution_config(), 2, canonical.len())?;
    let prepared = verifier.prepare_canonical_batch(canonical)?;
    pool.admit_prepared(prepared)
}

fn prepared_transactions(count: usize) -> Vec<Arc<VerifiedTransaction>> {
    let encoded = canonical_transactions(count);
    let verifier = TransactionVerifier::new(execution_config(), 2, count).unwrap();
    let mut prepared = verifier
        .prepare_canonical_batch(&encoded)
        .expect("prepare transactions");
    prepared.sort_unstable_by_key(|transaction| transaction.tx_id());
    prepared
}

fn canonical_transactions(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            to_vec(&signed_transfer(
                u8::try_from(index + 1).expect("small test seed"),
            ))
            .expect("canonical transaction")
        })
        .collect()
}

fn canonical_conflicting_transactions(count: usize) -> Vec<Vec<u8>> {
    let key = Ed25519KeyPair::from_seed([0x77; 32]).expect("conflict test key");
    (0..count)
        .map(|index| {
            let marker = u8::try_from(index + 1).expect("small conflict test marker");
            to_vec(
                &key.sign_transfer(UnsignedTransfer {
                    chain_id: execution_config().chain_id,
                    sender_public_key: key.public_key(),
                    recipient: Address32::new([marker.wrapping_add(96); 32]),
                    amount: Amount::new(1),
                    nonce: Nonce::new(0),
                    valid_until_height: 10,
                    memo: vec![marker],
                })
                .expect("signed conflicting transfer"),
            )
            .expect("canonical conflicting transaction")
        })
        .collect()
}

fn signed_transfer(seed: u8) -> SignedTransfer {
    let key = Ed25519KeyPair::from_seed([seed; 32]).expect("test key");
    key.sign_transfer(UnsignedTransfer {
        chain_id: execution_config().chain_id,
        sender_public_key: key.public_key(),
        recipient: Address32::new([seed.wrapping_add(64); 32]),
        amount: Amount::new(1),
        nonce: Nonce::new(0),
        valid_until_height: 10,
        memo: vec![seed],
    })
    .expect("signed transfer")
}

fn execution_config() -> ExecutionConfig {
    ExecutionConfig {
        chain_id: ChainId::new([0x11; 32]),
        genesis_hash: Hash32::new([0x22; 32]),
        epoch: 1,
        max_tx_bytes: 4_096,
        max_memo_bytes: 128,
        max_transactions_per_block: 128,
        max_block_bytes: 1_000_000,
        max_tx_lifetime_blocks: 20,
    }
}

fn gossip_config(max_pending_items: usize, max_batch_items: usize) -> GossipConfig {
    GossipConfig {
        max_peers: 4,
        max_in_flight_batches: 1,
        max_pending_items_per_peer: max_pending_items,
        max_pending_bytes_per_peer: 10_000_000,
        max_batch_items,
        max_batch_bytes: 1_000_000,
        flush_interval: Duration::from_millis(10),
    }
}

fn initial_state() -> InitialState {
    let genesis_block_id = BlockId::new([1; 32]);
    let mut accounts = [41, 42]
        .into_iter()
        .map(|seed| {
            let transaction = signed_transfer(seed);
            ChangedAccount {
                address: crypto::address_from_public_key(&transaction.unsigned.sender_public_key),
                balance: Balance(100),
                next_nonce: Nonce(0),
            }
        })
        .collect::<Vec<_>>();
    accounts.sort_by_key(|account| account.address);
    let state_root = execution::StateSnapshot::from_accounts(
        &accounts
            .iter()
            .map(|account| (account.address, account.balance, account.next_nonce))
            .collect::<Vec<_>>(),
    )
    .unwrap()
    .root();
    InitialState {
        domain: StoreDomain {
            genesis_hash: execution_config().genesis_hash,
            genesis_block_id,
        },
        head: Head {
            height: 0,
            block_id: genesis_block_id,
            state_root,
        },
        accounts,
    }
}

fn execute_commit(parent: &mut execution::ParentState, seed: u8) -> CommitBatch {
    let expected_parent = Head {
        height: parent.height,
        block_id: parent.block_id,
        state_root: parent.state.root(),
    };
    let executed = execution::build_block(
        execution_config(),
        parent,
        [signed_transfer(seed)],
        1,
        1_000_000,
    )
    .expect("execute ledger fixture");
    *parent = execution::ParentState {
        block_id: executed.block_id(),
        height: executed.block().header.height,
        state: executed.post_state().clone(),
    };
    CommitBatch::from_executed(
        expected_parent,
        executed,
        Some(store::FinalityRecord::Inline(vec![seed])),
    )
}

#[test]
fn gossip_rescan_preserves_delivery_knowledge_until_pool_retirement() {
    let prepared = prepared_transactions(66);
    let mut pool = admission_pool(100, 1_000_000, 100, 1_000_000);
    pool.admit_prepared(prepared.clone()).unwrap();
    let prepared = prepared
        .iter()
        .map(|item| pool.gossip_item(&item.tx_id()).unwrap().clone())
        .collect::<Vec<_>>();
    assert!(prepared.iter().all(|item| !item.needs_delivery(NodeId(2))));
    for item in &prepared {
        item.request();
    }
    let mut gossip = GossipCoalescer::new(gossip_config(1, 1)).unwrap();
    let peer = NodeId(2);
    let now = Instant::now();
    for item in &prepared[2..] {
        gossip.try_enqueue(peer, [item.clone()], now).unwrap();
        let batch = gossip.flush_peer(peer, now).unwrap().unwrap();
        gossip
            .complete(peer, batch.sequence, GossipDisposition::Delivered)
            .unwrap();
    }
    gossip
        .try_enqueue(peer, [prepared[1].clone()], now)
        .unwrap();
    assert_eq!(
        gossip.try_enqueue(peer, [prepared[0].clone()], now),
        Err(GossipError::Overloaded)
    );
    let batch = gossip.flush_peer(peer, now).unwrap().unwrap();
    gossip
        .complete(peer, batch.sequence, GossipDisposition::Delivered)
        .unwrap();
    let mut resent = 0;
    let mut total = 0;
    while let Some(cursor) = gossip.retry_cursor(peer) {
        let mut retained = pool
            .iter_gossip_from(cursor.first_rejected)
            .filter(|item| item.needs_delivery(peer));
        let item = retained.next().unwrap().clone();
        let next = retained.next().map(|item| item.tx_id());
        gossip.try_enqueue(peer, [item], now).unwrap();
        assert!(gossip.advance_retry_cursor(peer, cursor, next));
        let batch = gossip.flush_peer(peer, now).unwrap().unwrap();
        total += batch.items().len();
        resent += batch
            .items()
            .iter()
            .filter(|item| item.tx_id() != prepared[0].tx_id())
            .count();
        gossip
            .complete(peer, batch.sequence, GossipDisposition::Delivered)
            .unwrap();
    }
    eprintln!("CPU_PROBE gossip rejected=1 rescan_sent={total} already_acknowledged={resent}");
    assert_eq!((total, resent), (1, 0));
    assert!(prepared.iter().all(|item| !item.needs_delivery(peer)));
    assert!(prepared.iter().all(|item| item.needs_delivery(NodeId(3))));
    let duplicate = pool
        .admit_prepared(prepared.iter().map(|item| Arc::clone(item)).collect())
        .unwrap();
    assert_eq!(duplicate.accepted_items, 0);
    assert!(
        prepared
            .iter()
            .all(|item| pool.gossip_item(&item.tx_id()).unwrap().delivered_to(peer))
    );
    pool.remove_ids(&prepared.iter().map(|item| item.tx_id()).collect::<Vec<_>>());
    assert!(pool.iter_gossip_from(TxId::ZERO).next().is_none());
}
