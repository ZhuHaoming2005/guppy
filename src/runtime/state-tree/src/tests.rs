use super::*;
use crypto::state_root;
use proptest::prelude::*;
use std::collections::BTreeMap;
use types::StateSnapshotAccount;

fn address(byte: u8) -> Address32 {
    Address32([byte; 32])
}

fn state(balance: u128, nonce: u64) -> AccountState {
    AccountState {
        balance: Balance(balance),
        next_nonce: Nonce(nonce),
    }
}

fn oracle(accounts: &BTreeMap<Address32, AccountState>) -> Hash32 {
    let accounts = accounts
        .iter()
        .map(|(address, state)| StateSnapshotAccount {
            address: *address,
            balance: state.balance,
            next_nonce: state.next_nonce,
        })
        .collect::<Vec<_>>();
    state_root(&accounts).unwrap()
}

#[test]
fn batched_reads_match_scalar_reads_for_sparse_backed_and_retained_trees() {
    let accounts = (0_u32..257)
        .map(|index| {
            (
                Address32(crypto::raw_sha256(&index.to_le_bytes()).0),
                state(u128::from(index), u64::from(index)),
            )
        })
        .collect::<Vec<_>>();
    let memory = StateSnapshot::new(accounts.clone()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let backed = memory
        .backed_by(StateStorage::temporary(directory.path(), 3, 8 * 1024 * 1024).unwrap())
        .unwrap();
    let child = backed
        .apply_batch([(accounts[11].0, state(999, 999))])
        .unwrap();
    let queries = accounts
        .iter()
        .rev()
        .map(|(address, _)| *address)
        .chain([
            Address32([0; 32]),
            Address32([255; 32]),
            accounts[11].0,
            accounts[11].0,
        ])
        .chain((257_u32..514).map(|index| Address32(crypto::raw_sha256(&index.to_le_bytes()).0)))
        .collect::<Vec<_>>();
    for snapshot in [StateSnapshot::empty(), memory, backed, child] {
        assert_eq!(snapshot.try_accounts(&[]).unwrap(), []);
        let expected = queries
            .iter()
            .map(|address| snapshot.try_account(*address).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(snapshot.try_accounts(&queries).unwrap(), expected);
        let mut sorted_queries = queries.clone();
        sorted_queries.sort_unstable();
        assert_eq!(
            snapshot.try_accounts(&sorted_queries).unwrap(),
            sorted_queries
                .iter()
                .map(|address| snapshot.try_account(*address).unwrap())
                .collect::<Vec<_>>()
        );
        for query in &queries {
            assert_eq!(
                snapshot.try_accounts(&[*query]).unwrap(),
                [snapshot.try_account(*query).unwrap()]
            );
        }
    }
}

#[test]
fn planned_updates_are_bounded_and_preserve_retained_versions() {
    let updates = (0_u32..1024)
        .map(|index| {
            (
                Address32(crypto::raw_sha256(&index.to_le_bytes()).0),
                state(u128::from(index), 0),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let parent = StateSnapshot::new(updates.clone()).unwrap();
    for max_jobs in [0, 1, 2, 4, usize::MAX] {
        let plan = parent.plan_update(&updates, max_jobs);
        let jobs = plan.jobs();
        assert!(!jobs.is_empty());
        assert!(jobs.len() <= max_jobs.clamp(1, 4));
        if max_jobs >= 2 {
            assert!(jobs.len() > 1);
        }
        let mut results = jobs
            .into_iter()
            .map(StateUpdateJob::execute)
            .collect::<Vec<_>>();
        results.reverse();
        let unchanged = plan.finish(results).unwrap();
        assert_eq!(unchanged, parent);
        assert!(Arc::ptr_eq(
            unchanged.inner.tree.as_ref().unwrap(),
            parent.inner.tree.as_ref().unwrap()
        ));
    }
    let empty = parent.plan_update(&BTreeMap::new(), 4);
    assert!(empty.jobs().is_empty());
    assert!(Arc::ptr_eq(
        &empty.finish(vec![]).unwrap().inner,
        &parent.inner
    ));
    let small = updates
        .iter()
        .take(100)
        .map(|(address, state)| (*address, *state))
        .collect();
    assert_eq!(parent.plan_update(&small, 4).jobs().len(), 1);
    let changed = updates
        .iter()
        .take(512)
        .map(|(address, account)| (*address, state(account.balance.0, 1)))
        .collect();
    let plan = parent.plan_update(&changed, 4);
    let results = plan
        .jobs()
        .into_iter()
        .map(StateUpdateJob::execute)
        .collect();
    let next = plan.finish(results).unwrap();
    assert_eq!(next, parent.apply_ordered(&changed).unwrap());
    assert!(parent.shared_resident_node_count(&next) > 0);
    assert_eq!(
        parent.ordered_accounts(),
        updates.into_iter().collect::<Vec<_>>()
    );
}

#[test]
fn plans_reject_missing_duplicate_and_foreign_results() {
    let parent = StateSnapshot::empty();
    let updates = [(address(0), state(1, 0)), (address(128), state(2, 0))].into();
    let plan = parent.plan_update(&updates, 1);
    assert!(matches!(
        plan.finish(vec![]),
        Err(StateError::InvalidUpdateResults)
    ));
    let plan = parent.plan_update(&updates, 1);
    let duplicate = plan
        .jobs()
        .into_iter()
        .chain(plan.jobs())
        .map(StateUpdateJob::execute)
        .collect();
    assert!(matches!(
        plan.finish(duplicate),
        Err(StateError::InvalidUpdateResults)
    ));
    let plan = parent.plan_update(&updates, 1);
    let foreign = parent
        .plan_update(&updates, 1)
        .jobs()
        .into_iter()
        .map(StateUpdateJob::execute)
        .collect();
    assert!(matches!(
        plan.finish(foreign),
        Err(StateError::InvalidUpdateResults)
    ));
    assert_eq!(parent, StateSnapshot::empty());
}

#[test]
fn backed_update_jobs_pin_parent_and_persist_only_at_finish() {
    let directory = tempfile::tempdir().unwrap();
    let storage = StateStorage::temporary(directory.path(), 1, 1_048_576).unwrap();
    let parent = StateSnapshot::new([(address(0), state(10, 0)), (address(128), state(20, 0))])
        .unwrap()
        .backed_by(Arc::clone(&storage))
        .unwrap();
    let updates = [
        (address(0), state(9, 1)),
        (address(255), AccountState::default()),
    ]
    .into();
    let expected = parent.apply_ordered(&updates).unwrap().ordered_accounts();
    let mut plan = parent.plan_update(&updates, 4);
    plan.partition(4, 1);
    let jobs = plan.jobs();
    assert_eq!(jobs.len(), 2);
    drop(parent);
    storage.collect().unwrap();
    let results = jobs.into_iter().map(StateUpdateJob::execute).collect();
    storage.collect().unwrap();
    let next = plan.finish(results).unwrap();
    storage.collect().unwrap();
    assert_eq!(next.ordered_accounts(), expected);
    assert_eq!(next.account_count(), 3);
}

#[test]
fn partitioned_backed_updates_match_memory_with_new_accounts_and_retained_roots() {
    let directory = tempfile::tempdir().unwrap();
    let storage = StateStorage::temporary(directory.path(), 64, 16 * 1024 * 1024).unwrap();
    let accounts = (0_u32..1024).map(|index| {
        (
            Address32(crypto::raw_sha256(&index.to_le_bytes()).0),
            state(10, 0),
        )
    });
    let memory = StateSnapshot::new(accounts).unwrap();
    let parent = memory.backed_by(Arc::clone(&storage)).unwrap();
    let updates = (0_u32..1280)
        .map(|index| {
            (
                Address32(crypto::raw_sha256(&index.to_le_bytes()).0),
                state(9, 1),
            )
        })
        .collect();
    let expected = memory.apply_ordered(&updates).unwrap();
    let plan = parent.plan_update(&updates, 8);
    let jobs = plan.jobs();
    assert!(jobs.len() > 1 && jobs.len() <= 8);
    let results = jobs
        .into_iter()
        .rev()
        .map(StateUpdateJob::execute)
        .collect();
    storage.collect().unwrap();
    let next = plan.finish(results).unwrap();
    storage.collect().unwrap();
    assert_eq!(next.root(), expected.root());
    assert_eq!(next.ordered_accounts(), expected.ordered_accounts());
    assert_eq!(parent.ordered_accounts(), memory.ordered_accounts());
    assert_eq!(next.account_count(), 1280);
    assert!(storage.cached_nodes() <= 64);
}

#[test]
fn bounded_disk_versions_and_iterators_survive_cache_eviction_and_collection() {
    let directory = tempfile::tempdir().unwrap();
    let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
    let old = StateSnapshot::new([(address(1), state(10, 0)), (address(2), state(20, 0))])
        .unwrap()
        .backed_by(Arc::clone(&storage))
        .unwrap();
    let mut latest = old.clone();
    for nonce in 1..250 {
        latest = latest
            .apply_batch([(address(1), state(10, nonce))])
            .unwrap();
        if nonce % 20 == 0 {
            storage.collect().unwrap();
        }
    }
    assert_eq!(old.try_account(address(1)).unwrap(), state(10, 0));
    assert_eq!(latest.try_account(address(1)).unwrap(), state(10, 249));
    let iterator = latest.try_iter_accounts(false);
    drop(latest);
    storage.collect().unwrap();
    assert_eq!(
        iterator.collect::<Result<Vec<_>, _>>().unwrap(),
        vec![(address(1), state(10, 249)), (address(2), state(20, 0))]
    );
    assert!(storage.cached_nodes() <= 2);
    assert_eq!(
        old.root(),
        StateSnapshot::new([(address(1), state(10, 0)), (address(2), state(20, 0))])
            .unwrap()
            .root()
    );
}

#[test]
fn disk_versions_match_the_full_state_oracle_and_reverse_traversal() {
    let directory = tempfile::tempdir().unwrap();
    let storage = StateStorage::temporary(directory.path(), 3, 1_048_576).unwrap();
    let mut snapshot = StateSnapshot::empty().backed_by(storage).unwrap();
    let mut expected = BTreeMap::new();
    for value in 0..100_u8 {
        let account = state(u128::from(value), u64::from(value));
        snapshot = snapshot.apply_batch([(address(value), account)]).unwrap();
        expected.insert(address(value), account);
    }
    assert_eq!(snapshot.root(), oracle(&expected));
    assert_eq!(
        snapshot
            .try_iter_accounts(true)
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        expected.into_iter().rev().collect::<Vec<_>>()
    );
    assert_eq!(
        snapshot.try_account(address(200)).unwrap(),
        AccountState::default()
    );
}

#[test]
fn empty_and_explicit_zero_account_are_distinct_and_match_the_oracle() {
    let empty = StateSnapshot::empty();
    assert_eq!(
        empty.root(),
        state_root::<StateSnapshotAccount>(&[]).unwrap()
    );
    assert_eq!(empty.account(address(1)), AccountState::default());
    assert!(!empty.contains_account(address(1)));

    let explicit = StateSnapshot::new([(address(1), AccountState::default())]).unwrap();
    assert_ne!(explicit.root(), empty.root());
    assert!(explicit.contains_account(address(1)));
}

#[test]
fn input_and_update_order_do_not_change_the_snapshot() {
    let initial = [(address(3), state(30, 3)), (address(1), state(10, 1))];
    let left = StateSnapshot::new(initial).unwrap();
    let right = StateSnapshot::new(initial.into_iter().rev()).unwrap();
    assert_eq!(left, right);

    let updates = [
        AccountUpdate {
            address: address(4),
            state: state(40, 4),
        },
        AccountUpdate {
            address: address(1),
            state: state(11, 2),
        },
    ];
    assert_eq!(
        left.apply_batch(updates).unwrap(),
        right.apply_batch(updates.into_iter().rev()).unwrap()
    );
    let ordered = updates
        .iter()
        .map(|update| (update.address, update.state))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        left.apply_ordered(&ordered).unwrap(),
        right.apply_batch(updates).unwrap()
    );
    assert!(
        left.ordered_accounts()
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
    );
}

#[test]
fn duplicates_are_rejected_and_repeated_updates_across_versions_work() {
    assert!(matches!(
        StateSnapshot::new([
            (address(1), state(1, 0)),
            (address(1), state(2, 0)),
        ]),
        Err(StateError::DuplicateAccount(value)) if value == address(1)
    ));
    let snapshot = StateSnapshot::new([(address(1), state(1, 0))]).unwrap();
    assert!(matches!(
        snapshot.apply_batch([
            AccountUpdate {
                address: address(1),
                state: state(2, 1),
            },
            AccountUpdate {
                address: address(1),
                state: state(3, 2),
            },
        ]),
        Err(StateError::DuplicateUpdate(value)) if value == address(1)
    ));
    let once = snapshot
        .apply_batch([AccountUpdate {
            address: address(1),
            state: state(2, 1),
        }])
        .unwrap();
    let twice = once
        .apply_batch([AccountUpdate {
            address: address(1),
            state: state(3, 2),
        }])
        .unwrap();
    assert_eq!(twice.account(address(1)), state(3, 2));
}

#[test]
fn sibling_forks_share_the_parent_without_mutating_it() {
    let parent =
        StateSnapshot::new([(address(1), state(10, 0)), (address(2), state(20, 0))]).unwrap();
    let clone = parent.clone();
    assert!(Arc::ptr_eq(&parent.inner, &clone.inner));

    let left = parent
        .apply_batch([AccountUpdate {
            address: address(1),
            state: state(9, 1),
        }])
        .unwrap();
    let right = parent
        .apply_batch([AccountUpdate {
            address: address(2),
            state: state(19, 1),
        }])
        .unwrap();

    assert_eq!(parent.account(address(1)), state(10, 0));
    assert_eq!(parent.account(address(2)), state(20, 0));
    assert_eq!(left.account(address(1)), state(9, 1));
    assert_eq!(left.account(address(2)), state(20, 0));
    assert_eq!(right.account(address(1)), state(10, 0));
    assert_eq!(right.account(address(2)), state(19, 1));
    assert_eq!(parent, clone);
    assert_ne!(left.root(), right.root());
    assert!(parent.shared_resident_node_count(&left) > 0);
    assert!(parent.shared_resident_node_count(&right) > 0);
}

#[test]
fn compressed_forks_reuse_unchanged_patricia_subtrees() {
    let addresses = [
        Address32([0x00; 32]),
        Address32([0x20; 32]),
        Address32([0x80; 32]),
        Address32([0xa0; 32]),
    ];
    let parent = StateSnapshot::new(addresses.into_iter().enumerate().map(|(index, address)| {
        (
            address,
            state(u128::try_from(index).expect("small test index") + 1, 0),
        )
    }))
    .unwrap();
    assert_eq!(parent.resident_node_count(), 7);

    let left = parent
        .apply_batch([AccountUpdate {
            address: addresses[0],
            state: state(10, 1),
        }])
        .unwrap();
    let right = parent
        .apply_batch([AccountUpdate {
            address: addresses[2],
            state: state(20, 1),
        }])
        .unwrap();

    assert_eq!(left.resident_node_count(), 7);
    assert_eq!(right.resident_node_count(), 7);
    assert!(parent.shared_resident_node_count(&left) >= 3);
    assert!(parent.shared_resident_node_count(&right) >= 3);
    assert_eq!(parent.account(addresses[0]), state(1, 0));
    assert_eq!(parent.account(addresses[2]), state(3, 0));
}

#[test]
fn deepest_split_and_insertion_history_match_the_frozen_oracle() {
    let low = Address32([0; 32]);
    let mut high_bytes = [0; 32];
    high_bytes[31] = 1;
    let high = Address32(high_bytes);

    let low_then_high = StateSnapshot::empty()
        .apply_batch([(low, state(1, 0))])
        .unwrap()
        .apply_batch([(high, state(2, 0))])
        .unwrap();
    let high_then_low = StateSnapshot::empty()
        .apply_batch([(high, state(2, 0))])
        .unwrap()
        .apply_batch([(low, state(1, 0))])
        .unwrap();
    let expected = BTreeMap::from([(low, state(1, 0)), (high, state(2, 0))]);

    assert_eq!(low_then_high, high_then_low);
    assert_eq!(low_then_high.root(), oracle(&expected));
    assert_eq!(low_then_high.resident_node_count(), 3);
}

#[test]
#[ignore = "manual state-update timing probe"]
fn profile_ordered_updates() {
    let initial = (0_u64..2_000)
        .map(|index| {
            let address = Address32(crypto::hash_borsh("STATE_PROBE", &index).unwrap().0);
            (address, state(10, 0))
        })
        .collect::<BTreeMap<_, _>>();
    let parent = StateSnapshot::new(initial.iter().map(|(a, s)| (*a, *s))).unwrap();
    let updates = initial.keys().map(|a| (*a, state(11, 1))).collect();
    let mut elapsed = Vec::new();
    for _ in 0..11 {
        let start = std::time::Instant::now();
        let next = parent.apply_ordered(&updates).unwrap();
        std::hint::black_box(next.root());
        elapsed.push(start.elapsed());
    }
    elapsed.sort_unstable();
    eprintln!("2,000 account updates: median={:?}", elapsed[5]);
}

#[test]
fn mixed_batch_updates_preserve_old_versions_and_explicit_accounts() {
    let directory = tempfile::tempdir().unwrap();
    for disk in [false, true] {
        let initial = (0_u8..64)
            .map(|value| (address(value * 2), state(u128::from(value), 0)))
            .collect::<BTreeMap<_, _>>();
        let mut parent = StateSnapshot::new(initial.iter().map(|(a, s)| (*a, *s))).unwrap();
        if disk {
            let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
            parent = parent.backed_by(storage).unwrap();
        }
        let mut count = parent.account_count();
        let inserted = PatriciaNode::update(
            parent.inner.tree.as_ref(),
            &[(address(255), state(1, 0))],
            parent.inner.storage.as_ref(),
            &mut count,
        )
        .unwrap()
        .unwrap();
        let PatriciaNode::Branch { left, .. } = inserted.as_ref() else {
            panic!("new root branch")
        };
        assert!(Arc::ptr_eq(parent.inner.tree.as_ref().unwrap(), left));
        assert_eq!(count, parent.account_count() + 1);
        let mut updates = initial
            .iter()
            .step_by(2)
            .map(|(a, _)| (*a, state(99, 1)))
            .collect::<BTreeMap<_, _>>();
        // Insert between existing leaves, outside their prefix, and one bit
        // below a leaf; explicit zero differs from an absent account.
        for value in [1, 65, 129, 255] {
            updates.insert(address(value), AccountState::default());
        }
        let mut adjacent = address(4);
        adjacent.0[31] ^= 1;
        updates.insert(adjacent, state(1, 0));
        updates.insert(address(2), initial[&address(2)]);
        let next = parent.apply_ordered(&updates).unwrap();
        let mut expected = initial.clone();
        expected.extend(updates);
        assert_eq!(next.root(), oracle(&expected));
        assert_eq!(next.account_count(), expected.len());
        assert_eq!(
            next.ordered_accounts(),
            expected.into_iter().collect::<Vec<_>>()
        );
        assert_eq!(parent.root(), oracle(&initial));
        assert_eq!(
            parent.ordered_accounts(),
            initial.into_iter().collect::<Vec<_>>()
        );
        let accounts = next.ordered_accounts();
        for updates in [&accounts[..1], &accounts[..]] {
            let mut count = next.account_count();
            let root = PatriciaNode::update(
                next.inner.tree.as_ref(),
                updates,
                next.inner.storage.as_ref(),
                &mut count,
            )
            .unwrap()
            .unwrap();
            assert!(Arc::ptr_eq(next.inner.tree.as_ref().unwrap(), &root));
            assert_eq!(count, next.account_count());
        }
        let unchanged = next.apply_ordered(&accounts.into_iter().collect()).unwrap();
        assert_eq!(unchanged, next);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn incremental_root_matches_full_patricia_root(
        initial in prop::collection::btree_map(any::<[u8; 32]>(), (any::<u128>(), any::<u64>()), 0..24),
        updates in prop::collection::btree_map(any::<[u8; 32]>(), (any::<u128>(), any::<u64>()), 0..16),
        reverse in any::<bool>(),
    ) {
        let mut expected = initial
            .iter()
            .map(|(address, (balance, nonce))| {
                (Address32(*address), state(*balance, *nonce))
            })
            .collect::<BTreeMap<_, _>>();
        let snapshot = StateSnapshot::new(expected.iter().map(|(address, state)| (*address, *state)))
            .unwrap();
        prop_assert_eq!(snapshot.root(), oracle(&expected));
        prop_assert_eq!(
            snapshot.resident_node_count(),
            expected.len().saturating_mul(2).saturating_sub(usize::from(!expected.is_empty()))
        );

        let mut batch = updates
            .iter()
            .map(|(address, (balance, nonce))| AccountUpdate {
                address: Address32(*address),
                state: state(*balance, *nonce),
            })
            .collect::<Vec<_>>();
        if reverse {
            batch.reverse();
        }
        for update in &batch {
            expected.insert(update.address, update.state);
        }
        let ordered = batch
            .iter()
            .map(|update| (update.address, update.state))
            .collect::<BTreeMap<_, _>>();
        let ordered_incremental = snapshot.apply_ordered(&ordered).unwrap();
        let mut plan = snapshot.plan_update(&ordered, 1);
        plan.partition(4, 1);
        let results = plan.jobs().into_iter().rev().map(StateUpdateJob::execute).collect();
        let planned = plan.finish(results).unwrap();
        prop_assert_eq!(&planned, &ordered_incremental);
        prop_assert_eq!(planned.ordered_accounts(), ordered_incremental.ordered_accounts());
        let incremental = snapshot.apply_batch(batch).unwrap();
        prop_assert_eq!(&incremental, &ordered_incremental);
        prop_assert_eq!(incremental.root(), oracle(&expected));
        prop_assert_eq!(
            incremental.resident_node_count(),
            expected.len().saturating_mul(2).saturating_sub(usize::from(!expected.is_empty()))
        );
        prop_assert_eq!(
            incremental.ordered_accounts(),
            expected.into_iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn random_addresses_keep_the_resident_node_proxy_linear(
        accounts in prop::collection::btree_map(any::<[u8; 32]>(), (any::<u128>(), any::<u64>()), 1..96),
    ) {
        let snapshot = StateSnapshot::new(accounts.iter().map(|(address, (balance, nonce))| {
            (Address32(*address), state(*balance, *nonce))
        }))
        .unwrap();
        let exact_bound = accounts.len().checked_mul(2).unwrap() - 1;
        prop_assert_eq!(snapshot.resident_node_count(), exact_bound);
        prop_assert_eq!(snapshot.root(), oracle(&accounts.into_iter().map(
            |(address, (balance, nonce))| (Address32(address), state(balance, nonce))
        ).collect()));
    }
}
