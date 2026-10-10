use std::{num::NonZeroU64, sync::Arc};

use borsh::{from_slice, to_vec};
use execution::ExecutedTransaction;
use tempfile::tempdir;
use types::{
    Address32, Amount, BlockBody, BlockHeader, ChainId, ChangedAccount, Ed25519PublicKey,
    Ed25519Signature, FullBlock, Hash32, Nonce, SignedTransfer, UnsignedTransfer,
};

use super::*;

#[test]
fn account_pages_preserve_boundaries_and_seek_past_the_cursor() {
    let store = Store::open(StoreMode::Debug).unwrap();
    let addresses = [
        Address32::ZERO,
        Address32([1; 32]),
        Address32([2; 32]),
        Address32([255; 32]),
    ];
    for address in addresses {
        store
            .connection
            .execute(
                "INSERT INTO accounts VALUES(?1,?2,?3,0)",
                params![address.as_bytes().as_slice(), &[0_u8; 16], &[0_u8; 8]],
            )
            .unwrap();
    }
    let first = store.load_account_page(None, 2).unwrap();
    assert_eq!(
        first.iter().map(|row| row.address).collect::<Vec<_>>(),
        addresses[..2]
    );
    let second = store.load_account_page(Some(first[1].address), 2).unwrap();
    assert_eq!(
        second.iter().map(|row| row.address).collect::<Vec<_>>(),
        addresses[2..]
    );
    assert_eq!(
        store.load_account_page(Some(addresses[3]), 2).unwrap(),
        [] as [StoredAccount; 0]
    );
    assert!(store.load_account_page(None, 0).is_err());
    let plan: String = store
        .connection
        .query_row(
            &format!(
                "EXPLAIN QUERY PLAN {}",
                super::ops::account_page_query(Some(addresses[1]))
            ),
            params![addresses[1].as_bytes().as_slice(), 2],
            |row| row.get(3),
        )
        .unwrap();
    assert!(
        plan.contains("SEARCH accounts USING PRIMARY KEY (address>?)"),
        "{plan}"
    );
}

#[test]
fn checkpoint_table_swap_keeps_existing_reader_on_its_original_revision() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("ledger.sqlite3");
    let mut writer = Store::open(StoreMode::default_at(&path)).unwrap();
    writer.initialize(&initial_state(7)).unwrap();
    let reader = writer.open_reader().unwrap().unwrap();
    let before = writer.load_finalized_cursor().unwrap().unwrap();
    let old_accounts = writer.load_accounts().unwrap();
    let state = execution::StateSnapshot::empty()
        .apply_batch([ChangedAccount {
            address: Address32([0xab; 32]),
            balance: Balance(999),
            next_nonce: Nonce(3),
        }])
        .unwrap();
    let target = Head {
        height: before.head.height + 5,
        block_id: BlockId([0xac; 32]),
        state_root: state.root(),
    };
    reader
        .read_snapshot(|reader| {
            assert_eq!(reader.load_finalized_cursor()?, Some(before));
            writer.install_checkpoint_state(&CheckpointStateInstall {
                expected: before,
                target,
                last_contiguous_slot: target.height,
                state,
                snapshot: CheckpointSnapshotRecord {
                    snapshot_id: Hash32([0xad; 32]),
                    anchor_block_id: target.block_id,
                    height: target.height,
                    state_root: target.state_root,
                    canonical_bytes: vec![1],
                },
                max_retained_snapshots: 2,
            })?;
            assert_eq!(
                writer.connection.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name='accounts_retired'",
                    [],
                    |row| row.get::<_, u64>(0)
                )?,
                0
            );
            assert_eq!(reader.load_accounts()?, old_accounts);
            assert_eq!(reader.load_finalized_cursor()?, Some(before));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        reader.load_finalized_cursor().unwrap().unwrap().head,
        target
    );
    assert_eq!(reader.load_accounts().unwrap()[0].balance, Balance(999));
}

#[test]
fn contention_is_retryable_only_after_the_transaction_has_ended() {
    let store = Store::open(StoreMode::Debug).unwrap();
    for code in [rusqlite::ffi::SQLITE_BUSY, rusqlite::ffi::SQLITE_LOCKED] {
        let error = StoreError::Database(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        ));
        assert!(store.can_retry(&error));
        store.connection.execute_batch("BEGIN").unwrap();
        assert!(!store.can_retry(&error));
        store.connection.execute_batch("ROLLBACK").unwrap();
        assert!(store.can_retry(&error));
    }
    for code in [rusqlite::ffi::SQLITE_IOERR, rusqlite::ffi::SQLITE_CORRUPT] {
        let error = StoreError::Database(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        ));
        assert!(!store.can_retry(&error));
    }
    assert!(!store.can_retry(&StoreError::ProtocolStateGenerationRegression));
}

#[test]
fn empty_default_database_installs_schema_and_reopens() {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("empty.sqlite");
    std::fs::File::create(&path).expect("create empty database file");

    drop(Store::open(StoreMode::default_at(&path)).expect("install schema into empty database"));
    drop(Store::open(StoreMode::default_at(&path)).expect("reopen current schema"));
}

#[test]
fn schema_open_preserves_unrelated_data_and_reports_missing_columns() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("store.sqlite3");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch(super::schema::SCHEMA).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE unrelated_data(value INTEGER); INSERT INTO unrelated_data VALUES(7);",
        )
        .unwrap();
    drop(connection);
    let mut store = Store::open(StoreMode::default_at(&path)).unwrap();
    store.initialize(&initial_state(7)).unwrap();
    assert_eq!(
        store
            .connection
            .query_row("SELECT value FROM unrelated_data", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        7
    );
    drop(store);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("ALTER TABLE head RENAME COLUMN ledger_revision TO removed_revision;")
        .unwrap();
    drop(connection);
    let store = Store::open(StoreMode::default_at(&path)).unwrap();
    assert!(matches!(
        store.load_finalized_cursor(),
        Err(StoreError::Database(_))
    ));
    assert_eq!(
        store
            .connection
            .query_row("SELECT removed_revision FROM head", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn default_persists_while_debug_and_performance_are_process_local() {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("store.sqlite");
    let initial = initial_state(7);

    let committed_head = {
        let mut store = Store::open(StoreMode::default_at(&path)).expect("open default store");
        store
            .initialize(&initial)
            .expect("initialize default store");
        let batch = commit_for(initial.head, 17, 37, 123);
        commit_one(&mut store, batch).head
    };
    let reopened = Store::open(StoreMode::default_at(&path)).expect("reopen default store");
    reopened
        .verify_domain(initial.domain)
        .expect("configured genesis domain matches");
    assert!(matches!(
        reopened.verify_domain(StoreDomain {
            genesis_hash: Hash32::new([0xee; 32]),
            ..initial.domain
        }),
        Err(StoreError::DomainMismatch)
    ));
    assert_eq!(
        reopened.load_head().expect("load head"),
        Some(committed_head)
    );
    assert_eq!(
        reopened
            .load_finalized_cursor()
            .expect("load finalized cursor")
            .expect("finalized cursor exists"),
        FinalizedCursor {
            head: committed_head,
            ledger_revision: 1,
            last_contiguous_slot: 1,
        },
    );
    assert!(
        reopened
            .load_block(committed_head.block_id)
            .expect("load persisted block")
            .is_some()
    );
    assert_eq!(
        reopened
            .load_account(initial.accounts[0].address)
            .expect("load persisted account")
            .expect("persisted account exists")
            .balance,
        Balance::new(123),
    );
    assert!(
        reopened
            .load_finalized_transaction(TxId::new([37; 32]))
            .expect("load persisted transaction")
            .is_some()
    );
    drop(reopened);

    for mode in [StoreMode::Debug, StoreMode::Performance] {
        let mut store = Store::open(mode.clone()).expect("open volatile store");
        store
            .initialize(&initial)
            .expect("initialize volatile store");
        assert_eq!(
            store.load_head().expect("load volatile head"),
            Some(initial.head)
        );
        drop(store);

        let reopened = Store::open(mode).expect("reopen volatile store");
        assert_eq!(reopened.load_head().expect("load fresh head"), None);
    }
}

#[test]
fn only_default_requires_commit_synchronization() {
    let directory = tempdir().unwrap();
    for (mode, expected_sync, expected_journal) in [
        (
            StoreMode::default_at(directory.path().join("sync.sqlite")),
            2,
            "wal",
        ),
        (StoreMode::Debug, 1, "memory"),
        (StoreMode::Performance, 0, "memory"),
    ] {
        let store = Store::open(mode).unwrap();
        assert_eq!(
            store
                .connection
                .query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            expected_sync
        );
        assert_eq!(
            store
                .connection
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap(),
            expected_journal
        );
    }
}

#[test]
fn commit_is_one_atomic_sqlite_batch() {
    let mut store = initialized_memory_store();
    let initial = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(initial.head, 21, 41, 10);
    let first_cursor = commit_one(&mut store, first.clone());

    let candidate_one = commit_for(first_cursor.head, 22, 42, 500);
    let mut candidate_two = commit_for(head_after(&candidate_one), 23, 43, 999);
    Arc::make_mut(&mut candidate_two.transaction_metadata)[0].tx_id =
        first.transaction_metadata[0].tx_id;
    assert!(
        store
            .commit_finalized_batch(&FinalizedBatch {
                expected: first_cursor,
                delivered_slots: NonZeroU64::new(2).expect("two logical slots"),
                blocks: vec![candidate_one.clone(), candidate_two.clone()],
            })
            .is_err()
    );

    assert_eq!(
        store.load_head().expect("head after rollback"),
        Some(first_cursor.head)
    );
    assert_eq!(
        store
            .load_account(Address32::new([9; 32]))
            .expect("account after rollback")
            .expect("account exists")
            .balance,
        Balance::new(10),
    );
    assert!(
        store
            .load_block(candidate_one.block_id)
            .expect("first candidate after rollback")
            .is_none()
    );
    assert!(
        store
            .load_block(candidate_two.block_id)
            .expect("second candidate after rollback")
            .is_none()
    );
    assert_eq!(
        store
            .load_finalized_cursor()
            .expect("cursor after rollback"),
        Some(first_cursor),
    );
}

#[test]
fn no_op_finalization_advances_only_the_delivery_cursor() {
    let mut store = initialized_memory_store();
    let before = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let accounts = store.load_accounts().expect("load accounts");
    store
        .apply_protocol_state(
            1,
            &[ProtocolStateMutation::Put {
                key: b"projection".to_vec(),
                value: vec![7],
            }],
            &ProtocolBlockUpdate::default(),
        )
        .expect("install independent protocol state");
    let protocol_state = store.load_protocol_state().expect("load protocol state");

    let no_op = FinalizedBatch {
        expected: before,
        delivered_slots: NonZeroU64::new(1).expect("non-zero slot count"),
        blocks: Vec::new(),
    };
    let after = store
        .commit_finalized_batch(&no_op)
        .expect("commit no-op delivery");

    assert_eq!(after.head, before.head);
    assert_eq!(after.ledger_revision, before.ledger_revision + 1);
    assert_eq!(after.last_contiguous_slot, before.last_contiguous_slot + 1);
    assert_eq!(store.load_accounts().expect("unchanged accounts"), accounts);
    assert!(
        store
            .load_recent_chain_page(before.head.height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX,)
            .expect("unchanged chain")
            .is_empty()
    );
    assert_eq!(
        store
            .load_protocol_state()
            .expect("unchanged protocol state"),
        protocol_state,
    );

    assert!(matches!(
        store.commit_finalized_batch(&no_op),
        Err(StoreError::FinalizedCursorMismatch)
    ));
}

#[test]
fn finalization_does_not_touch_the_independent_checkpoint_catalog() {
    let mut store = initialized_memory_store();
    let before = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let candidate = commit_for(before.head, 24, 44, 17);
    let checkpoint = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0xc1; 32]),
        anchor_block_id: before.head.block_id,
        height: before.head.height,
        state_root: before.head.state_root,
        canonical_bytes: vec![0xc2],
    };
    store
        .store_checkpoint_snapshot(&checkpoint, 4)
        .expect("seed independent checkpoint snapshot");
    let batch = FinalizedBatch {
        expected: before,
        delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
        blocks: vec![candidate.clone()],
    };
    let after = store
        .commit_finalized_batch(&batch)
        .expect("commit independently of checkpoint catalog");
    assert_eq!(after.head, head_after(&candidate));
    assert_eq!(
        store
            .load_checkpoint_snapshot(checkpoint.snapshot_id)
            .expect("load unchanged independent checkpoint"),
        Some(checkpoint)
    );
}

#[test]
fn checkpoint_install_replaces_accounts_and_catalogs_snapshot_atomically() {
    let mut store = initialized_memory_store();
    let before = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let snapshot = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0x81; 32]),
        anchor_block_id: BlockId::new([0x82; 32]),
        height: 4,
        state_root: Hash32::new([0x83; 32]),
        canonical_bytes: vec![0x84; 64],
    };
    let replacement = vec![ChangedAccount {
        address: Address32::new([0x85; 32]),
        balance: Balance::new(900),
        next_nonce: Nonce::new(7),
    }];
    let after = store
        .install_checkpoint_state(&CheckpointStateInstall {
            expected: before,
            target: Head {
                height: snapshot.height,
                block_id: snapshot.anchor_block_id,
                state_root: snapshot.state_root,
            },
            last_contiguous_slot: 6,
            state: execution::StateSnapshot::empty()
                .apply_batch(replacement.clone())
                .unwrap(),
            snapshot: snapshot.clone(),
            max_retained_snapshots: 8,
        })
        .expect("install checkpoint state");

    assert_eq!(after.ledger_revision, before.ledger_revision + 1);
    assert_eq!(after.last_contiguous_slot, 6);
    assert_eq!(
        store
            .load_checkpoint_snapshot(snapshot.snapshot_id)
            .expect("load snapshot by ID"),
        Some(snapshot.clone())
    );
    assert_eq!(
        store
            .load_checkpoint_snapshot_by_anchor(
                snapshot.anchor_block_id,
                snapshot.height,
                snapshot.state_root,
            )
            .expect("load snapshot by anchor"),
        Some(snapshot)
    );
    assert_eq!(
        store
            .load_accounts()
            .expect("load replacement accounts")
            .into_iter()
            .map(|account| ChangedAccount {
                address: account.address,
                balance: account.balance,
                next_nonce: account.next_nonce,
            })
            .collect::<Vec<_>>(),
        replacement
    );
    assert!(
        store
            .load_account(Address32::new([9; 32]))
            .expect("load removed account")
            .is_none()
    );
}

#[test]
fn checkpoint_install_retains_target_when_newer_catalog_rows_fill_limit() {
    let mut store = initialized_memory_store();
    let newer = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0x91; 32]),
        anchor_block_id: BlockId::new([0x92; 32]),
        height: 20,
        state_root: Hash32::new([0x93; 32]),
        canonical_bytes: vec![0x94; 16],
    };
    store
        .store_checkpoint_snapshot(&newer, 4)
        .expect("seed a newer imported snapshot");

    let before = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let target = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0xa1; 32]),
        anchor_block_id: BlockId::new([0xa2; 32]),
        height: 4,
        state_root: Hash32::new([0xa3; 32]),
        canonical_bytes: vec![0xa4; 16],
    };
    store
        .install_checkpoint_state(&CheckpointStateInstall {
            expected: before,
            target: Head {
                height: target.height,
                block_id: target.anchor_block_id,
                state_root: target.state_root,
            },
            last_contiguous_slot: 4,
            state: execution::StateSnapshot::empty()
                .apply_batch([ChangedAccount {
                    address: Address32::new([0xa5; 32]),
                    balance: Balance::new(7),
                    next_nonce: Nonce::new(1),
                }])
                .unwrap(),
            snapshot: target.clone(),
            max_retained_snapshots: 1,
        })
        .expect("install lower target into a full one-row catalog");

    assert_eq!(
        store
            .load_checkpoint_snapshot(target.snapshot_id)
            .expect("load installed target"),
        Some(target),
        "the atomic install target must be protected from height-based pruning"
    );
    assert!(
        store
            .load_checkpoint_snapshot(newer.snapshot_id)
            .expect("load retired newer import")
            .is_none()
    );
}

#[test]
fn checkpoint_snapshot_catalog_is_bounded_and_persists() {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("store.sqlite");
    let initial = initial_state(7);
    let records = (1_u8..=3)
        .map(|marker| CheckpointSnapshotRecord {
            snapshot_id: Hash32::new([marker; 32]),
            anchor_block_id: BlockId::new([marker.saturating_add(10); 32]),
            height: u64::from(marker),
            state_root: Hash32::new([marker.saturating_add(20); 32]),
            canonical_bytes: vec![marker; 16],
        })
        .collect::<Vec<_>>();
    {
        let mut store = Store::open(StoreMode::default_at(&path)).expect("open default store");
        store.initialize(&initial).expect("initialize store");
        for record in &records {
            store
                .store_checkpoint_snapshot(record, 2)
                .expect("store bounded checkpoint snapshot");
        }
        assert!(
            store
                .load_checkpoint_snapshot(records[0].snapshot_id)
                .expect("load pruned snapshot")
                .is_none()
        );
    }

    let reopened = Store::open(StoreMode::default_at(&path)).expect("reopen default store");
    assert_eq!(
        reopened
            .load_checkpoint_snapshot(records[1].snapshot_id)
            .expect("load retained snapshot"),
        Some(records[1].clone())
    );
    assert_eq!(
        reopened
            .load_checkpoint_snapshot_by_anchor(
                records[2].anchor_block_id,
                records[2].height,
                records[2].state_root,
            )
            .expect("load newest snapshot by anchor"),
        Some(records[2].clone())
    );
}

#[test]
fn checkpoint_snapshot_identity_is_exact_and_conflicts_do_not_prune() {
    let mut store = initialized_memory_store();
    let record = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0x81; 32]),
        anchor_block_id: BlockId::new([0x82; 32]),
        height: 4,
        state_root: Hash32::new([0x83; 32]),
        canonical_bytes: vec![0x84; 64 * 1024],
    };
    let other = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0x91; 32]),
        anchor_block_id: BlockId::new([0x92; 32]),
        height: 8,
        state_root: Hash32::new([0x93; 32]),
        canonical_bytes: vec![0x94; 16],
    };
    for snapshot in [&record, &other, &record] {
        store.store_checkpoint_snapshot(snapshot, 2).unwrap();
    }
    for field in [
        "id",
        "anchor",
        "height",
        "root",
        "last_byte",
        "shorter",
        "longer",
    ] {
        let mut conflicting = record.clone();
        match field {
            "id" => conflicting.snapshot_id = Hash32::new([0xa1; 32]),
            "anchor" => conflicting.anchor_block_id = BlockId::new([0xa2; 32]),
            "height" => conflicting.height += 1,
            "root" => conflicting.state_root = Hash32::new([0xa3; 32]),
            "last_byte" => *conflicting.canonical_bytes.last_mut().unwrap() ^= 1,
            "shorter" => {
                conflicting.canonical_bytes.pop().unwrap();
            }
            "longer" => conflicting.canonical_bytes.push(0),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                store.store_checkpoint_snapshot(&conflicting, 1),
                Err(StoreError::CheckpointSnapshotCollision)
            ),
            "conflicting {field}"
        );
        for snapshot in [&record, &other] {
            assert_eq!(
                store
                    .load_checkpoint_snapshot(snapshot.snapshot_id)
                    .unwrap()
                    .as_ref(),
                Some(snapshot),
                "conflicting {field} must neither replace nor prune"
            );
        }
    }
    store.store_checkpoint_snapshot(&record, 1).unwrap();
    assert_eq!(
        store.load_checkpoint_snapshot(record.snapshot_id).unwrap(),
        Some(record)
    );
    assert!(
        store
            .load_checkpoint_snapshot(other.snapshot_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn checkpoint_snapshot_pruning_failure_rolls_back_insert_and_install() {
    let mut store = initialized_memory_store();
    let before = store.load_finalized_cursor().unwrap().unwrap();
    let accounts = store.load_accounts().unwrap();
    let old = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0xb1; 32]),
        anchor_block_id: BlockId::new([0xb2; 32]),
        height: 1,
        state_root: Hash32::new([0xb3; 32]),
        canonical_bytes: vec![0xb4; 16],
    };
    let target = CheckpointSnapshotRecord {
        snapshot_id: Hash32::new([0xc1; 32]),
        anchor_block_id: BlockId::new([0xc2; 32]),
        height: 2,
        state_root: Hash32::new([0xc3; 32]),
        canonical_bytes: vec![0xc4; 16],
    };
    store.store_checkpoint_snapshot(&old, 1).unwrap();
    store
        .connection
        .execute_batch(
            "CREATE TRIGGER reject_snapshot_prune BEFORE DELETE ON checkpoint_snapshots
             BEGIN SELECT RAISE(ABORT, 'injected pruning failure'); END;",
        )
        .unwrap();
    assert!(matches!(
        store.store_checkpoint_snapshot(&target, 1),
        Err(StoreError::Database(_))
    ));
    assert!(
        store
            .load_checkpoint_snapshot(target.snapshot_id)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.install_checkpoint_state(&CheckpointStateInstall {
            expected: before,
            target: Head {
                block_id: target.anchor_block_id,
                height: target.height,
                state_root: target.state_root,
            },
            last_contiguous_slot: target.height,
            state: execution::StateSnapshot::empty(),
            snapshot: target.clone(),
            max_retained_snapshots: 1,
        }),
        Err(StoreError::Database(_))
    ));
    assert_eq!(store.load_finalized_cursor().unwrap(), Some(before));
    assert_eq!(store.load_accounts().unwrap(), accounts);
    assert_eq!(
        store.load_checkpoint_snapshot(old.snapshot_id).unwrap(),
        Some(old)
    );
    assert!(
        store
            .load_checkpoint_snapshot(target.snapshot_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn finalized_slot_overflow_rejects_without_mutation() {
    let mut store = initialized_memory_store();
    let initial = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let at_sql_max = store
        .commit_finalized_batch(&FinalizedBatch {
            expected: initial,
            delivered_slots: NonZeroU64::new(
                u64::try_from(i64::MAX).expect("positive SQLite maximum"),
            )
            .expect("non-zero slot count"),
            blocks: Vec::new(),
        })
        .expect("advance to SQLite maximum");

    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected: at_sql_max,
            delivered_slots: NonZeroU64::new(u64::MAX).expect("non-zero slot count"),
            blocks: Vec::new(),
        }),
        Err(StoreError::LastContiguousSlotOverflow)
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(at_sql_max),
    );
}

#[test]
fn mixed_three_slot_two_block_batch_commits_once() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 41, 61, 200);
    let mut second = commit_for(head_after(&first), 42, 62, 300);
    second.certificate = None;
    let first_id = first.block_id;
    let first_tx = first.transaction_metadata[0].tx_id;
    let second_id = second.block_id;
    let second_tx = second.transaction_metadata[0].tx_id;

    let committed = store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(3).expect("mixed logical slots"),
            blocks: vec![first.clone(), second.clone()],
        })
        .expect("commit contiguous finalized batch");

    assert_eq!(committed.head, head_after(&second));
    assert_eq!(committed.ledger_revision, expected.ledger_revision + 1);
    assert_eq!(
        committed.last_contiguous_slot,
        expected.last_contiguous_slot + 3
    );
    assert_eq!(
        store
            .load_block(first_id)
            .expect("load first block")
            .expect("first block exists")
            .certificate,
        Some(vec![41, 61]),
    );
    assert_eq!(
        store
            .load_block(second_id)
            .expect("load second block")
            .expect("second block exists")
            .certificate,
        None,
    );
    assert!(
        store
            .load_finalized_transaction(first_tx)
            .expect("load first transaction")
            .is_some()
    );
    assert!(
        store
            .load_finalized_transaction(second_tx)
            .expect("load second transaction")
            .is_some()
    );
    let account = store
        .load_account(Address32::new([9; 32]))
        .expect("load account")
        .expect("account exists");
    assert_eq!(account.balance, Balance::new(300));
    assert_eq!(account.updated_height, 2);
}

#[test]
fn block_statements_bound_parameters_and_combined_blob_bytes() {
    let blocks = (0..=BLOCK_ROWS_PER_STATEMENT)
        .map(|_| PreparedCommit {
            height: 1,
            block_bytes: Arc::from([1]),
            certificate_bytes: None,
        })
        .collect::<Vec<_>>();
    assert_eq!(block_statement_len(&blocks), BLOCK_ROWS_PER_STATEMENT);
    let blocks = (0..3)
        .map(|_| PreparedCommit {
            height: 1,
            block_bytes: vec![1; BLOCK_STATEMENT_BYTES / 4 - 104].into(),
            certificate_bytes: Some(vec![2; BLOCK_STATEMENT_BYTES / 4]),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        block_statement_len(&blocks),
        2,
        "certificate bytes count toward the bound"
    );
    let mut oversized = blocks;
    oversized[0].block_bytes = vec![1; BLOCK_STATEMENT_BYTES + 1].into();
    assert_eq!(
        block_statement_len(&oversized),
        1,
        "one legal large block is not rejected"
    );
    assert_eq!(block_statement_len(&[]), 0);
}

#[test]
fn block_chunk_failure_rolls_back_all_rows_then_retry_commits_once() {
    let mut store = initialized_memory_store();
    let expected = store.load_finalized_cursor().unwrap().unwrap();
    let mut parent = expected.head;
    let blocks = (0..=BLOCK_ROWS_PER_STATEMENT)
        .map(|index| {
            let marker = u8::try_from(index + 1).unwrap();
            let block = commit_for(parent, marker, marker, index as u128);
            parent = head_after(&block);
            block
        })
        .collect::<Vec<_>>();
    let batch = FinalizedBatch {
        expected,
        delivered_slots: NonZeroU64::new(blocks.len() as u64).unwrap(),
        blocks,
    };
    store
        .connection
        .execute_batch(&format!(
            "CREATE TRIGGER reject_later_block BEFORE INSERT ON finalized_blocks
        WHEN NEW.height = {} BEGIN SELECT RAISE(ABORT, 'injected block failure'); END;",
            BLOCK_ROWS_PER_STATEMENT + 1
        ))
        .unwrap();
    assert!(store.commit_finalized_batch(&batch).is_err());
    assert_eq!(store.load_finalized_cursor().unwrap(), Some(expected));
    assert_eq!(
        store
            .connection
            .query_row("SELECT count(*) FROM finalized_blocks", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .connection
            .query_row("SELECT count(*) FROM tx_index", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    store
        .connection
        .execute_batch("DROP TRIGGER reject_later_block")
        .unwrap();
    let committed = store.commit_finalized_batch(&batch).unwrap();
    assert_eq!(committed.head, parent);
    assert_eq!(committed.ledger_revision, expected.ledger_revision + 1);
    assert_eq!(
        store
            .connection
            .query_row("SELECT count(*) FROM finalized_blocks", [], |row| row
                .get::<_, usize>(0))
            .unwrap(),
        batch.blocks.len()
    );
}

#[test]
fn covering_finality_record_resolves_one_hop_for_blocks_and_transactions() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let mut first = commit_for(expected.head, 43, 63, 200);
    let mut second = commit_for(head_after(&first), 44, 64, 300);
    second.certificate = Some(FinalityRecord::Inline(vec![0xa5; 512]));
    let anchor_certificate = match second.certificate.as_ref() {
        Some(FinalityRecord::Inline(certificate)) => certificate.clone(),
        _ => panic!("test anchor has an inline finality record"),
    };
    first.certificate = Some(FinalityRecord::Covering {
        anchor_height: second.block.header.height,
        anchor_block_id: second.block_id,
    });
    let first_id = first.block_id;
    let second_id = second.block_id;
    let first_tx_id = first.transaction_metadata[0].tx_id;

    store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).expect("two finalized slots"),
            blocks: vec![first.clone(), second.clone()],
        })
        .expect("commit one covered finalized batch");

    let stored_prefix_record = store
        .connection
        .query_row(
            "SELECT certificate FROM finalized_blocks WHERE block_id = ?1",
            [first_id.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("load encoded prefix record");
    assert_eq!(
        from_slice::<FinalityRecord>(&stored_prefix_record).expect("decode prefix record"),
        first.certificate.expect("prefix record")
    );
    let stored_anchor_record = store
        .connection
        .query_row(
            "SELECT certificate FROM finalized_blocks WHERE block_id = ?1",
            [second_id.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("load encoded anchor record");
    assert_eq!(
        from_slice::<FinalityRecord>(&stored_anchor_record).expect("decode anchor record"),
        second.certificate.expect("anchor record")
    );
    assert!(stored_prefix_record.len() < stored_anchor_record.len());

    assert_eq!(
        store
            .load_block(first_id)
            .expect("load prefix block")
            .expect("prefix block exists")
            .certificate,
        Some(anchor_certificate.clone())
    );
    assert_eq!(
        store
            .load_block(second_id)
            .expect("load anchor block")
            .expect("anchor block exists")
            .certificate,
        Some(anchor_certificate.clone())
    );
    assert_eq!(
        store
            .load_finalized_transaction(first_tx_id)
            .expect("load covered finalized transaction")
            .expect("covered finalized transaction exists")
            .block
            .certificate,
        Some(anchor_certificate)
    );
}

#[test]
fn invalid_finality_record_layouts_reject_the_atomic_batch() {
    assert_invalid_finality_records(2, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[0].block.header.height,
            anchor_block_id: blocks[0].block_id,
        });
    });
    assert_invalid_finality_records(2, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[1].block.header.height,
            anchor_block_id: BlockId::new([0xee; 32]),
        });
    });
    assert_invalid_finality_records(2, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[1].block.header.height,
            anchor_block_id: blocks[1].block_id,
        });
        blocks[1].certificate = None;
    });
    assert_invalid_finality_records(3, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[1].block.header.height,
            anchor_block_id: blocks[1].block_id,
        });
    });
    assert_invalid_finality_records(2, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[1].block.header.height,
            anchor_block_id: blocks[1].block_id,
        });
        blocks[1].certificate = Some(FinalityRecord::Covering {
            anchor_height: blocks[1]
                .block
                .header
                .height
                .checked_add(1)
                .expect("test height"),
            anchor_block_id: BlockId::new([0xef; 32]),
        });
    });
    assert_invalid_finality_records(1, |blocks| {
        blocks[0].certificate = Some(FinalityRecord::Inline(Vec::new()));
    });
}

#[test]
fn corrupt_stored_finality_records_fail_closed() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 45, 65, 200);
    let second = commit_for(head_after(&first), 46, 66, 300);
    let first_id = first.block_id;
    store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).expect("two finalized slots"),
            blocks: vec![first, second.clone()],
        })
        .expect("commit finalized batch");

    store
        .connection
        .execute(
            "UPDATE finalized_blocks SET certificate = ?1 WHERE block_id = ?2",
            params![vec![0xff_u8], first_id.as_bytes().as_slice()],
        )
        .expect("inject malformed finality record");
    assert!(matches!(
        store.load_block(first_id),
        Err(StoreError::Corrupt("invalid finality record encoding"))
    ));

    let covering = to_vec(&FinalityRecord::Covering {
        anchor_height: second.block.header.height,
        anchor_block_id: second.block_id,
    })
    .expect("encode covering record");
    let chained_anchor = to_vec(&FinalityRecord::Covering {
        anchor_height: second
            .block
            .header
            .height
            .checked_add(1)
            .expect("test height"),
        anchor_block_id: BlockId::new([0xf0; 32]),
    })
    .expect("encode chained anchor");
    store
        .connection
        .execute(
            "UPDATE finalized_blocks SET certificate = ?1 WHERE block_id = ?2",
            params![covering, first_id.as_bytes().as_slice()],
        )
        .expect("inject valid covering record");
    store
        .connection
        .execute(
            "UPDATE finalized_blocks SET certificate = ?1 WHERE block_id = ?2",
            params![chained_anchor, second.block_id.as_bytes().as_slice()],
        )
        .expect("inject chained anchor record");
    assert!(matches!(
        store.load_block(first_id),
        Err(StoreError::Corrupt(
            "finality covering-record chain is forbidden"
        ))
    ));

    store
        .connection
        .execute(
            "UPDATE finalized_blocks SET certificate = NULL WHERE block_id = ?1",
            [second.block_id.as_bytes().as_slice()],
        )
        .expect("remove anchor record");
    assert!(matches!(
        store.load_finalized_transaction(TxId::new([65; 32])),
        Err(StoreError::Corrupt(
            "finality anchor block has no inline record"
        ))
    ));
}

#[test]
fn executed_single_and_multi_block_commits_have_identical_public_rows() {
    use execution::{AccountState, ExecutionConfig, ParentState, StateSnapshot, build_block};

    let signer = crypto::Ed25519KeyPair::from_seed([0x31; 32]).unwrap();
    let sender = crypto::address_from_public_key(&signer.public_key());
    let state = AccountState {
        balance: Balance(10_000),
        next_nonce: Nonce(0),
    };
    let mut initial = initial_state(1);
    initial.accounts = vec![ChangedAccount {
        address: sender,
        balance: state.balance,
        next_nonce: state.next_nonce,
    }];
    let state = StateSnapshot::new([(sender, state)]).unwrap();
    initial.head.state_root = state.root();
    let mut parent = ParentState {
        block_id: initial.head.block_id,
        height: initial.head.height,
        state,
    };
    let config = ExecutionConfig {
        chain_id: ChainId([3; 32]),
        genesis_hash: initial.domain.genesis_hash,
        epoch: 1,
        max_tx_bytes: 4_096,
        max_memo_bytes: 256,
        max_transactions_per_block: 1_024,
        max_block_bytes: 1_000_000,
        max_tx_lifetime_blocks: 100,
    };
    let recipients = [Address32([0x51; 32]), Address32([0x52; 32])];
    let mut blocks = Vec::new();
    let mut nonce = 0_u64;
    for (recipient, count) in recipients
        .into_iter()
        .zip([TX_INDEX_ROWS_PER_STATEMENT - 1, 3])
    {
        let candidates = (0..count).map(|_| {
            let transfer = signer
                .sign_transfer(UnsignedTransfer {
                    chain_id: config.chain_id,
                    sender_public_key: signer.public_key(),
                    recipient,
                    amount: Amount(1),
                    nonce: Nonce(nonce),
                    valid_until_height: 100,
                    memo: Vec::new(),
                })
                .unwrap();
            nonce += 1;
            transfer
        });
        let executed = build_block(
            config,
            &parent,
            candidates,
            config.max_transactions_per_block,
            config.max_block_bytes,
        )
        .unwrap();
        let bytes = executed.canonical_block_bytes();
        assert_eq!(bytes, to_vec(executed.block()).unwrap());
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        for malformed in [Vec::new(), bytes[..bytes.len() - 1].to_vec(), trailing] {
            assert!(types::strict_decode::<FullBlock>(&malformed, usize::MAX).is_err());
        }
        let mut bad_count = executed.block().clone();
        bad_count.header.tx_count += 1;
        let mut bad_length = executed.block().clone();
        bad_length.header.body_bytes += 1;
        let verifier = execution::BatchVerifier::new(1, count);
        for malformed in [bad_count, bad_length] {
            let claimed = crypto::block_id(&malformed.header).unwrap();
            assert!(matches!(
                execution::prepare_block(config, &parent, claimed, malformed, &verifier),
                Err(execution::ExecutionError::BlockProjection)
            ));
        }
        let parts = executed.clone().into_commit_parts();
        let expected_parent = Head {
            block_id: parent.block_id,
            height: parent.height,
            state_root: parent.state.root(),
        };
        parent = ParentState {
            block_id: executed.block_id(),
            height: executed.block().header.height,
            state: executed.post_state().clone(),
        };
        let commit = CommitBatch::from_executed(expected_parent, executed, None);
        assert!(
            commit
                .account_updates()
                .windows(2)
                .all(|pair| pair[0].address < pair[1].address)
        );
        assert_eq!(
            commit.transaction_metadata().len(),
            commit.block().body.0.len()
        );
        assert!(Arc::ptr_eq(
            &commit.transaction_metadata,
            &parts.transactions
        ));
        assert!(Arc::ptr_eq(&commit.account_updates, &parts.account_updates));
        blocks.push(commit);
    }

    let mut separate = Store::open(StoreMode::Debug).unwrap();
    let mut batched = Store::open(StoreMode::Debug).unwrap();
    for store in [&mut separate, &mut batched] {
        store.initialize(&initial).unwrap();
    }
    let expected = batched.load_finalized_cursor().unwrap().unwrap();
    for block in &blocks {
        commit_one(&mut separate, block.clone());
    }
    let committed = batched
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).unwrap(),
            blocks: blocks.clone(),
        })
        .unwrap();
    let separate_cursor = separate.load_finalized_cursor().unwrap().unwrap();
    assert_eq!(committed.head, separate_cursor.head);
    assert_eq!(
        committed.last_contiguous_slot,
        separate_cursor.last_contiguous_slot
    );
    assert_eq!(committed.ledger_revision, 1);
    assert_eq!(separate_cursor.ledger_revision, 2);
    assert_eq!(
        batched.load_accounts().unwrap(),
        separate.load_accounts().unwrap()
    );
    assert_eq!(
        batched
            .load_account(recipients[0])
            .unwrap()
            .unwrap()
            .updated_height,
        1
    );
    assert_eq!(
        batched
            .load_account(sender)
            .unwrap()
            .unwrap()
            .updated_height,
        2
    );
    for block in &blocks {
        assert_eq!(
            batched.load_block(block.block_id).unwrap(),
            separate.load_block(block.block_id).unwrap(),
        );
        for (position, metadata) in block.transaction_metadata.iter().enumerate() {
            let stored = batched
                .load_finalized_transaction(metadata.tx_id)
                .unwrap()
                .unwrap()
                .transaction;
            assert_eq!(
                stored,
                separate
                    .load_finalized_transaction(metadata.tx_id)
                    .unwrap()
                    .unwrap()
                    .transaction
            );
            assert_eq!(stored.position, u32::try_from(position).unwrap());
            assert_eq!(stored.block_height, block.block.header.height);
            assert_eq!(stored.execution_result_code, metadata.result_code);
            assert_eq!(stored.execution_result_digest, metadata.result_digest);
        }
    }
}

#[test]
fn finalized_write_chunks_cross_the_parameter_boundary_and_aggregate_accounts() {
    assert_eq!(
        ACCOUNT_ROWS_PER_STATEMENT * ACCOUNT_PARAMETERS_PER_ROW,
        MAX_SQL_PARAMETERS
    );
    assert_eq!(
        TX_INDEX_ROWS_PER_STATEMENT * TX_INDEX_PARAMETERS_PER_ROW,
        MAX_SQL_PARAMETERS
    );
    assert_eq!(
        multi_value_placeholders(ACCOUNT_ROWS_PER_STATEMENT, ACCOUNT_PARAMETERS_PER_ROW)
            .bytes()
            .filter(|byte| *byte == b'?')
            .count(),
        MAX_SQL_PARAMETERS
    );

    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 43, 63, 200);
    let second = commit_for(head_after(&first), 44, 64, 300);
    let aggregation_batch = FinalizedBatch {
        expected,
        delivered_slots: NonZeroU64::new(2).expect("two delivery slots"),
        blocks: vec![first, second],
    };
    let prepared = PreparedFinalizedBatch::new(&aggregation_batch).expect("prepare aggregation");
    assert_eq!(prepared.account_updates.len(), 1);
    assert_eq!(
        prepared.account_updates[0].balance_bytes,
        300_u128.to_be_bytes()
    );
    assert_eq!(prepared.account_updates[0].updated_height, 2);

    let mut wide = wide_commit_for(
        expected.head,
        45,
        TX_INDEX_ROWS_PER_STATEMENT * 3 + 1,
        ACCOUNT_ROWS_PER_STATEMENT + 1,
        1_000,
    );
    for index in [
        0,
        ACCOUNT_ROWS_PER_STATEMENT - 1,
        ACCOUNT_ROWS_PER_STATEMENT,
    ] {
        let account = &mut Arc::make_mut(&mut wide.account_updates)[index];
        account.balance = Balance::new(u128::MAX - u128::try_from(index).expect("account index"));
        account.next_nonce = Nonce::new(u64::MAX - u64::try_from(index).expect("account index"));
    }
    let wide_block_id = wide.block_id;
    let expected_metadata = wide.transaction_metadata.clone();
    let expected_accounts = Arc::clone(&wide.account_updates);
    let committed = commit_one(&mut store, wide);
    assert_eq!(committed.head.block_id, wide_block_id);
    for (position, metadata) in expected_metadata.iter().enumerate() {
        let stored = store
            .load_finalized_transaction(metadata.tx_id)
            .expect("load transaction across statement chunks")
            .expect("committed transaction")
            .transaction;
        assert_eq!(stored.tx_id, metadata.tx_id);
        assert_eq!(stored.block_id, wide_block_id);
        assert_eq!(stored.block_height, committed.head.height);
        assert_eq!(stored.position, u32::try_from(position).expect("position"));
        assert_eq!(stored.execution_result_code, metadata.result_code);
        assert_eq!(stored.execution_result_digest, metadata.result_digest);
    }
    for account in expected_accounts.iter() {
        assert_eq!(
            store
                .load_account(account.address)
                .expect("load account across statement chunks")
                .expect("committed account"),
            StoredAccount {
                address: account.address,
                balance: account.balance,
                next_nonce: account.next_nonce,
                updated_height: committed.head.height,
            }
        );
    }
    let account_count = store
        .connection
        .query_row("SELECT COUNT(*) FROM accounts", [], |row| {
            row.get::<_, i64>(0)
        })
        .expect("count batched accounts");
    assert_eq!(
        account_count,
        i64::try_from(ACCOUNT_ROWS_PER_STATEMENT + 2).expect("account count fits i64")
    );
}

#[test]
fn transaction_chunk_failure_rolls_back_prior_chunks_and_account_batch() {
    let mut store = initialized_memory_store();
    let mut seed = commit_for(
        store.load_head().expect("head").expect("initialized"),
        46,
        66,
        200,
    );
    let existing_tx_id = indexed_tx_id(50_000);
    Arc::make_mut(&mut seed.transaction_metadata)[0].tx_id = existing_tx_id;
    let committed = commit_one(&mut store, seed);
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    assert_eq!(committed, expected);

    let mut candidate = wide_commit_for(
        expected.head,
        47,
        TX_INDEX_ROWS_PER_STATEMENT * 2 + 1,
        ACCOUNT_ROWS_PER_STATEMENT + 1,
        10_000,
    );
    Arc::make_mut(&mut candidate.transaction_metadata)
        .last_mut()
        .expect("partial final transaction chunk")
        .tx_id = existing_tx_id;
    let candidate_id = candidate.block_id;
    let first_candidate_tx = candidate.transaction_metadata[0].tx_id;
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one slot"),
            blocks: vec![candidate],
        }),
        Err(StoreError::Database(_))
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(expected)
    );
    assert!(
        store
            .load_block(candidate_id)
            .expect("candidate block lookup")
            .is_none()
    );
    assert!(
        store
            .load_finalized_transaction(first_candidate_tx)
            .expect("first chunk lookup")
            .is_none()
    );
    assert!(
        store
            .load_account(indexed_address(0))
            .expect("rolled-back account lookup")
            .is_none()
    );
}

#[test]
fn duplicate_within_single_block_rolls_back_prior_transaction_chunks() {
    let mut store = initialized_memory_store();
    let expected = store.load_finalized_cursor().unwrap().unwrap();
    let original_accounts = store.load_accounts().unwrap();
    let mut candidate = wide_commit_for(
        expected.head,
        48,
        TX_INDEX_ROWS_PER_STATEMENT + 1,
        ACCOUNT_ROWS_PER_STATEMENT + 1,
        20_000,
    );
    // This malformed projection is possible only inside the store's tests.
    // SQLite still enforces uniqueness if the execution capability is bypassed.
    let duplicate = candidate.transaction_metadata[0].tx_id;
    Arc::make_mut(&mut candidate.transaction_metadata)
        .last_mut()
        .unwrap()
        .tx_id = duplicate;
    let block_id = candidate.block_id;
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).unwrap(),
            blocks: vec![candidate],
        }),
        Err(StoreError::Database(_)),
    ));
    assert_eq!(store.load_finalized_cursor().unwrap(), Some(expected));
    assert_eq!(store.load_accounts().unwrap(), original_accounts);
    assert!(store.load_block(block_id).unwrap().is_none());
    assert!(
        store
            .load_finalized_transaction(duplicate)
            .unwrap()
            .is_none()
    );
}

#[test]
fn finalized_transaction_metadata_round_trips() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let commit = commit_for(expected.head, 45, 65, 200);
    let metadata = commit.transaction_metadata[0].clone();

    store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![commit.clone()],
        })
        .expect("commit finalized transaction");

    assert_eq!(
        store
            .load_finalized_transaction(metadata.tx_id)
            .expect("load transaction")
            .expect("transaction exists")
            .transaction,
        StoredTransaction {
            tx_id: metadata.tx_id,
            block_id: commit.block_id,
            block_height: 1,
            position: 0,
            execution_result_code: metadata.result_code,
            execution_result_digest: metadata.result_digest,
        }
    );
}

#[test]
fn finalized_transaction_presence_lookup_is_batched_and_deduplicated() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let commit = commit_for(expected.head, 46, 66, 200);
    let existing = commit.transaction_metadata[0].tx_id;
    store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![commit],
        })
        .expect("commit finalized transaction");

    let missing = TxId::new([0xEE; 32]);
    assert_eq!(
        store
            .load_existing_transaction_ids(&[missing, existing, existing])
            .expect("batched presence lookup"),
        BTreeSet::from([existing]),
    );
    let mut requested = (0..=MAX_SQL_PARAMETERS)
        .map(|index| indexed_tx_id(u64::try_from(index).expect("transaction index")))
        .collect::<Vec<_>>();
    requested.extend([missing, existing, existing]);
    for _ in 0..2 {
        assert_eq!(
            store
                .load_existing_transaction_ids(&requested)
                .expect("reused presence statement across parameter chunks"),
            BTreeSet::from([existing]),
        );
        requested.reverse();
    }
    assert!(
        store
            .load_existing_transaction_ids(&[])
            .expect("empty presence lookup")
            .is_empty()
    );
}

#[test]
fn compact_transaction_index_omits_redundant_transaction_payloads() {
    let store = initialized_memory_store();
    let mut statement = store
        .connection
        .prepare("PRAGMA table_info(tx_index)")
        .expect("prepare transaction-index schema query");
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))
        .expect("query transaction-index columns")
        .collect::<Result<Vec<_>, _>>()
        .expect("decode transaction-index columns");

    assert_eq!(
        columns,
        vec![
            "tx_id",
            "block_height",
            "tx_position",
            "execution_result_code",
            "execution_result_digest",
        ]
    );
}

#[test]
fn corrupt_transaction_execution_metadata_is_rejected() {
    let mut store = initialized_memory_store();
    let commit = commit_for(
        store.load_head().expect("load head").expect("initialized"),
        47,
        67,
        200,
    );
    let metadata = commit.transaction_metadata[0].clone();
    commit_one(&mut store, commit);

    store
        .connection
        .execute_batch("PRAGMA ignore_check_constraints = ON;")
        .expect("allow corruption injection");
    store
        .connection
        .execute(
            "UPDATE tx_index SET execution_result_digest = ?1 WHERE tx_id = ?2",
            rusqlite::params![vec![0_u8; 31], metadata.tx_id.as_bytes().as_slice()],
        )
        .expect("corrupt result digest");
    assert!(matches!(
        store.load_finalized_transaction(metadata.tx_id),
        Err(StoreError::Corrupt("transaction execution result digest"))
    ));

    store
        .connection
        .execute(
            "UPDATE tx_index
             SET execution_result_digest = ?1, execution_result_code = 256
             WHERE tx_id = ?2",
            rusqlite::params![
                metadata.result_digest.as_bytes().as_slice(),
                metadata.tx_id.as_bytes().as_slice(),
            ],
        )
        .expect("corrupt result code");
    assert!(matches!(
        store.load_finalized_transaction(metadata.tx_id),
        Err(StoreError::Corrupt("transaction execution result code"))
    ));
}

#[test]
fn finalized_transaction_query_returns_one_compact_consistent_projection() {
    let mut store = initialized_memory_store();
    let initial = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(initial.head, 48, 68, 200);
    let first_tx_id = first.transaction_metadata[0].tx_id;
    let first_block_id = first.block_id;
    let first_height = first.block.header.height;
    let first_cursor = commit_one(&mut store, first);
    let second = commit_for(first_cursor.head, 49, 69, 300);
    let current = commit_one(&mut store, second);

    let stored = store
        .load_finalized_transaction(first_tx_id)
        .expect("load finalized transaction")
        .expect("finalized transaction exists");
    assert_eq!(stored.transaction.tx_id, first_tx_id);
    assert_eq!(stored.transaction.block_id, first_block_id);
    assert_eq!(stored.block.block_id, first_block_id);
    assert_eq!(stored.block.height, first_height);
    assert_eq!(stored.ledger_revision, current.ledger_revision);

    store
        .connection
        .execute(
            "UPDATE finalized_blocks SET block_bytes = ?1 WHERE height = ?2",
            rusqlite::params![
                vec![0xee_u8; 3],
                i64::try_from(first_height).expect("height fits SQLite"),
            ],
        )
        .expect("replace the unused full-block payload");
    assert_eq!(
        store
            .load_finalized_transaction(first_tx_id)
            .expect("compact lookup does not decode block bytes")
            .expect("finalized transaction still exists"),
        stored,
    );
}

#[test]
fn duplicate_transaction_across_blocks_rejects_the_whole_batch() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 51, 71, 200);
    let mut second = commit_for(head_after(&first), 52, 72, 300);
    Arc::make_mut(&mut second.transaction_metadata)[0].tx_id = first.transaction_metadata[0].tx_id;

    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).expect("two logical slots"),
            blocks: vec![first.clone(), second.clone()],
        }),
        Err(StoreError::DuplicateTransactionId)
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(expected)
    );
    assert!(
        store
            .load_block(first.block_id)
            .expect("first block absent")
            .is_none()
    );
    assert!(
        store
            .load_block(second.block_id)
            .expect("second block absent")
            .is_none()
    );
    assert_eq!(
        store
            .load_account(Address32::new([9; 32]))
            .expect("load account")
            .expect("account exists")
            .balance,
        Balance::new(100),
    );
}

#[test]
fn finalized_batch_cannot_commit_more_blocks_than_delivery_slots() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 53, 73, 200);
    let second = commit_for(head_after(&first), 54, 74, 300);

    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![first, second],
        }),
        Err(StoreError::BlockCountExceedsDeliveredSlots {
            blocks: 2,
            delivered_slots: 1,
        })
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(expected)
    );
    assert!(
        store
            .load_recent_chain_page(
                expected.head.height,
                None,
                RECENT_CHAIN_PAGE_SIZE,
                usize::MAX,
            )
            .expect("unchanged chain")
            .is_empty()
    );
}

#[test]
fn finalized_batch_rejects_state_root_and_height_discontinuity() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let first = commit_for(expected.head, 81, 91, 200);
    let mut bad_root = commit_for(head_after(&first), 82, 92, 300);
    bad_root.expected_parent.state_root = Hash32::new([0xfe; 32]);

    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).expect("two logical slots"),
            blocks: vec![first.clone(), bad_root],
        }),
        Err(StoreError::BlockStateRootMismatch)
    ));

    let mut bad_height = commit_for(head_after(&first), 83, 93, 300);
    Arc::make_mut(&mut bad_height.block).header.height += 1;
    refresh_canonical_block_bytes(&mut bad_height);
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(2).expect("two logical slots"),
            blocks: vec![first, bad_height],
        }),
        Err(StoreError::HeightMismatch {
            expected: 2,
            actual: 3,
        })
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(expected),
    );
    assert!(
        store
            .load_recent_chain_page(
                expected.head.height,
                None,
                RECENT_CHAIN_PAGE_SIZE,
                usize::MAX,
            )
            .expect("unchanged chain")
            .is_empty()
    );
}

#[test]
fn stale_or_noncontiguous_parent_is_rejected() {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let parent = expected.head;

    let mut stale_expected = expected;
    stale_expected.head.block_id = BlockId::new([99; 32]);
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected: stale_expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: Vec::new(),
        }),
        Err(StoreError::HeadMismatch)
    ));

    let mut stale = commit_for(parent, 31, 51, 1);
    stale.expected_parent.block_id = BlockId::new([97; 32]);
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![stale],
        }),
        Err(StoreError::BlockExpectedParentMismatch)
    ));

    let mut wrong_parent = commit_for(parent, 32, 52, 1);
    Arc::make_mut(&mut wrong_parent.block)
        .header
        .parent_block_id = BlockId::new([98; 32]);
    refresh_canonical_block_bytes(&mut wrong_parent);
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![wrong_parent],
        }),
        Err(StoreError::BlockParentMismatch)
    ));

    let mut skipped = commit_for(parent, 33, 53, 1);
    Arc::make_mut(&mut skipped.block).header.height += 1;
    refresh_canonical_block_bytes(&mut skipped);
    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![skipped],
        }),
        Err(StoreError::HeightMismatch {
            expected: 1,
            actual: 2,
        })
    ));
    assert_eq!(store.load_head().expect("unchanged head"), Some(parent));
}

#[test]
fn u128_balance_round_trips_without_decimal_or_signed_conversion() {
    let mut store = Store::open(StoreMode::Debug).expect("open store");
    let mut initial = initial_state(1);
    initial.accounts[0].balance = Balance::new(u128::MAX);
    store.initialize(&initial).expect("initialize store");

    let account = store
        .load_account(initial.accounts[0].address)
        .expect("load account")
        .expect("account exists");
    assert_eq!(account.balance, Balance::new(u128::MAX));
    assert_eq!(store.load_accounts().expect("load accounts"), vec![account]);
}

#[test]
fn recent_chain_page_is_bounded_and_returned_in_ascending_order() {
    let mut store = initialized_memory_store();
    let mut head = store.load_head().expect("head").expect("initialized");
    let mut committed = Vec::new();
    for marker in 61..=63 {
        let batch = commit_for(head, marker, marker + 20, u128::from(marker));
        committed.push(batch.block_id);
        head = commit_one(&mut store, batch).head;
    }

    let recent = store
        .load_recent_chain_page(head.height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX)
        .expect("recent chain page");
    assert_eq!(
        recent.iter().map(|block| block.height).collect::<Vec<_>>(),
        vec![1, 2, 3],
    );
    assert_eq!(
        recent
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        committed,
    );

    let transaction = store
        .load_finalized_transaction(TxId::new([83; 32]))
        .expect("load transaction")
        .expect("transaction indexed")
        .transaction;
    assert_eq!(transaction.block_height, 3);
    assert_eq!(transaction.position, 0);
}

#[test]
fn recent_chain_projects_wide_rows_with_item_and_byte_bounds() {
    const TRANSACTIONS_PER_BLOCK: usize = 256;
    let mut store = initialized_memory_store();
    let mut head = store.load_head().expect("head").expect("initialized");
    for (index, marker) in (101_u8..=103).enumerate() {
        let batch = wide_commit_for(
            head,
            marker,
            TRANSACTIONS_PER_BLOCK,
            0,
            u64::try_from(index * TRANSACTIONS_PER_BLOCK).expect("offset fits u64"),
        );
        head = commit_one(&mut store, batch).head;
    }

    let block_charge =
        recent_chain_block_charge(TRANSACTIONS_PER_BLOCK).expect("wide compact block charge");
    let two_block_budget = block_charge.checked_mul(2).expect("two-block budget");
    let page = store
        .load_recent_chain_page(head.height, None, RECENT_CHAIN_PAGE_SIZE, two_block_budget)
        .expect("byte-bounded wide page");
    assert_eq!(page.charged_bytes, two_block_budget);
    assert_eq!(
        page.iter().map(|block| block.height).collect::<Vec<_>>(),
        vec![2, 3],
        "the byte cap retains the newest contiguous suffix"
    );
    assert!(
        page.iter()
            .all(|block| block.spends.len() == TRANSACTIONS_PER_BLOCK)
    );
    assert_eq!(page[1].spends[0].tx_id, indexed_tx_id(512));
    for (index, spend) in page[1].spends.iter().enumerate() {
        let marker = 103_u8.wrapping_add(u8::try_from(index % 127).unwrap());
        assert_eq!(
            spend.tx_id,
            indexed_tx_id(512 + u64::try_from(index).unwrap())
        );
        assert_eq!(
            spend.sender,
            crypto::address_from_public_key(&Ed25519PublicKey::new([marker; 32]))
        );
        assert_eq!(spend.nonce, u64::from(marker));
    }

    let one = store
        .load_recent_chain_page(head.height, None, 1, usize::MAX)
        .expect("item-bounded wide page");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].height, 3);
    assert_eq!(one.charged_bytes, block_charge);

    let none = store
        .load_recent_chain_page(head.height, None, RECENT_CHAIN_PAGE_SIZE, block_charge - 1)
        .expect("too-small byte budget is a clean empty suffix");
    assert!(none.is_empty());
    assert_eq!(none.charged_bytes, 0);
}

#[test]
fn recent_chain_rejects_incomplete_or_mispositioned_transaction_index() {
    for (corruption, expected_error) in [
        (
            "UPDATE tx_index SET tx_position = 2 WHERE tx_position = 1",
            "recent-chain transaction positions are not contiguous",
        ),
        (
            "UPDATE tx_index SET tx_position = 0 WHERE tx_position = 1",
            "recent-chain transaction positions are not contiguous",
        ),
        (
            "DELETE FROM tx_index WHERE tx_position = 1",
            "recent-chain transaction count differs from its index",
        ),
        (
            "INSERT INTO tx_index
             SELECT zeroblob(32), block_height, 2, execution_result_code, execution_result_digest
             FROM tx_index WHERE tx_position = 1",
            "recent-chain transaction count differs from its index",
        ),
    ] {
        let mut store = initialized_memory_store();
        let head = store.load_head().unwrap().unwrap();
        let block = wide_commit_for(head, 104, 2, 0, 10);
        let head = commit_one(&mut store, block).head;
        store.connection.execute_batch(corruption).unwrap();
        assert!(matches!(
            store.load_recent_chain_page(head.height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX),
            Err(StoreError::Corrupt(message)) if message == expected_error
        ));
    }
}

#[test]
fn block_ancestry_is_newest_first_bounded_exclusive_and_stops_at_missing_parent() {
    let mut store = initialized_memory_store();
    let genesis = store.load_head().expect("head").expect("initialized");
    let first = commit_for(genesis, 64, 84, 100);
    let first_id = first.block_id;
    let first_head = commit_one(&mut store, first).head;
    let second = commit_for(first_head, 65, 85, 200);
    let second_id = second.block_id;
    let second_head = commit_one(&mut store, second).head;
    let third = commit_for(second_head, 66, 86, 300);
    let third_id = third.block_id;
    commit_one(&mut store, third);

    let bounded = store
        .load_block_ancestry(third_id, None, 2, usize::MAX)
        .expect("load bounded ancestry");
    assert_eq!(
        bounded
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![third_id, second_id],
    );
    assert_eq!(
        store
            .load_block_ancestry(third_id, Some(second_id), 8, usize::MAX)
            .expect("load stop-exclusive ancestry")
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![third_id],
    );
    assert_eq!(
        store
            .load_block_ancestry(third_id, Some(third_id), 8, usize::MAX)
            .expect("head equals stop"),
        [] as [StoredBlock; 0]
    );
    assert_eq!(
        store
            .load_block_ancestry(third_id, None, 0, usize::MAX)
            .expect("zero bound"),
        [] as [StoredBlock; 0]
    );
    assert_eq!(
        store
            .load_block_ancestry(BlockId::new([0xee; 32]), None, 8, usize::MAX)
            .expect("missing head"),
        [] as [StoredBlock; 0]
    );

    store
        .connection
        .execute("DELETE FROM tx_index WHERE block_height = 2", [])
        .expect("remove retained parent transaction index");
    store
        .connection
        .execute(
            "DELETE FROM finalized_blocks WHERE block_id = ?1",
            [second_id.as_bytes().as_slice()],
        )
        .expect("remove retained parent");
    assert_eq!(
        store
            .load_block_ancestry(third_id, None, 8, usize::MAX)
            .expect("ancestry stops at missing parent")
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![third_id],
    );
    assert!(store.load_block(first_id).expect("first block").is_some());
}

#[test]
fn block_ancestry_stops_at_the_canonical_response_byte_budget() {
    const TRANSACTIONS_PER_BLOCK: usize = 256;
    let mut store = initialized_memory_store();
    let genesis = store.load_head().expect("head").expect("initialized");
    let first = wide_commit_for(genesis, 81, TRANSACTIONS_PER_BLOCK, 0, 0);
    let first_id = first.block_id;
    let first_head = commit_one(&mut store, first).head;
    let second = wide_commit_for(
        first_head,
        82,
        TRANSACTIONS_PER_BLOCK,
        0,
        u64::try_from(TRANSACTIONS_PER_BLOCK).expect("transaction count fits u64"),
    );
    let second_id = second.block_id;
    let second_bytes = to_vec(second.block.as_ref())
        .expect("second block bytes")
        .len();
    let second_head = commit_one(&mut store, second).head;
    let third = wide_commit_for(
        second_head,
        83,
        TRANSACTIONS_PER_BLOCK,
        0,
        u64::try_from(TRANSACTIONS_PER_BLOCK * 2).expect("transaction offset fits u64"),
    );
    let third_id = third.block_id;
    let third_bytes = to_vec(third.block.as_ref())
        .expect("third block bytes")
        .len();
    commit_one(&mut store, third);

    let two_block_budget = third_bytes
        .checked_add(second_bytes)
        .expect("two-block ancestry budget");
    let bounded = store
        .load_block_ancestry(third_id, None, 3, two_block_budget)
        .expect("byte-bounded ancestry");
    assert_eq!(
        bounded
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![third_id, second_id]
    );
    assert!(bounded.iter().all(|block| block.certificate.is_none()));

    assert_eq!(
        store
            .load_block_ancestry(third_id, None, 3, third_bytes)
            .expect("exact newest-block budget")
            .iter()
            .map(|block| block.block_id)
            .collect::<Vec<_>>(),
        vec![third_id]
    );
    assert_eq!(
        store
            .load_block_ancestry(third_id, None, 3, third_bytes - 1)
            .expect("insufficient newest-block budget"),
        [] as [StoredBlock; 0]
    );
    assert!(store.load_block(first_id).expect("oldest block").is_some());
}

#[test]
fn block_ancestry_byte_budget_bounds_sql_work_before_sorting() {
    const BLOCK_BYTES: usize = 4_096;
    const BLOCK_COUNT: usize = 128;
    let mut store = initialized_memory_store();
    let mut head = store.load_head().expect("head").expect("initialized");
    for marker in 20_u8..148 {
        let mut batch = commit_for(head, marker, marker, 100);
        let block = Arc::make_mut(&mut batch.block);
        let fixed_bytes = batch.canonical_block_bytes.len() - block.body.0[0].unsigned.memo.len();
        block.body.0[0]
            .unsigned
            .memo
            .resize(BLOCK_BYTES - fixed_bytes, marker);
        block.header.body_bytes =
            u32::try_from(to_vec(&block.body).expect("body").len()).expect("body length fits u32");
        refresh_canonical_block_bytes(&mut batch);
        assert_eq!(batch.canonical_block_bytes.len(), BLOCK_BYTES);
        head = commit_one(&mut store, batch).head;
    }

    let measure = |max_blocks, max_bytes| {
        store
            .connection
            .prepare_cached(BLOCK_ANCESTRY_QUERY)
            .expect("cached ancestry statement")
            .reset_status(rusqlite::StatementStatus::VmStep);
        let blocks = store
            .load_block_ancestry(head.block_id, None, max_blocks, max_bytes)
            .expect("ancestry query");
        let steps = store
            .connection
            .prepare_cached(BLOCK_ANCESTRY_QUERY)
            .expect("same ancestry statement")
            .reset_status(rusqlite::StatementStatus::VmStep);
        assert!(steps > 0, "the counter must observe the executed SQL");
        (blocks, steps)
    };

    let (count_bounded, short_steps) = measure(2, BLOCK_BYTES * 2);
    let (byte_bounded, bounded_steps) = measure(u32::MAX as usize, BLOCK_BYTES * 2);
    assert_eq!(byte_bounded, count_bounded);
    assert_eq!(byte_bounded.len(), 2);
    assert!(
        bounded_steps <= short_steps * 2,
        "8 KiB must stop recursive SQL work, not only trim its result: \
         short={short_steps}, byte-bounded={bounded_steps}"
    );

    let (all, full_steps) = measure(u32::MAX as usize, BLOCK_BYTES * BLOCK_COUNT);
    assert_eq!(all.len(), BLOCK_COUNT);
    assert!(full_steps > bounded_steps * 8);
    assert_eq!(all.first().expect("newest").height, BLOCK_COUNT as u64);
    assert_eq!(all.last().expect("oldest").height, 1);
}

#[test]
fn block_ancestry_rejects_parent_height_discontinuity() {
    let mut store = initialized_memory_store();
    let genesis = store.load_head().expect("head").expect("initialized");
    let first = commit_for(genesis, 67, 87, 100);
    let first_id = first.block_id;
    let first_head = commit_one(&mut store, first).head;
    let second = commit_for(first_head, 68, 88, 200);
    let second_head = commit_one(&mut store, second).head;
    let third = commit_for(second_head, 69, 89, 300);
    let third_id = third.block_id;
    commit_one(&mut store, third);

    let mut third_block = store
        .load_block(third_id)
        .expect("load third block")
        .expect("third block exists")
        .block;
    third_block.header.parent_block_id = first_id;
    store
        .connection
        .execute(
            "UPDATE finalized_blocks
             SET parent_block_id = ?1, block_bytes = ?2
             WHERE block_id = ?3",
            params![
                first_id.as_bytes().as_slice(),
                to_vec(&third_block).expect("encode discontinuous block"),
                third_id.as_bytes().as_slice(),
            ],
        )
        .expect("inject ancestry discontinuity");

    assert!(matches!(
        store.load_block_ancestry(third_id, None, 3, usize::MAX),
        Err(StoreError::Corrupt(
            "block ancestry is not parent-and-height contiguous"
        ))
    ));
}

#[test]
fn captured_upper_height_bounds_small_ascending_pages_after_later_commits() {
    let mut store = initialized_memory_store();
    for index in 0_u8..40 {
        let head = store.load_head().expect("load head").expect("initialized");
        let block = commit_for(
            head,
            100_u8.checked_add(index).expect("block marker"),
            150_u8.checked_add(index).expect("transaction marker"),
            1_000 + u128::from(index),
        );
        commit_one(&mut store, block);
    }
    let upper_height = store
        .load_head()
        .expect("load captured head")
        .expect("captured head exists")
        .height;
    assert_eq!(upper_height, 40);

    for index in 0_u8..5 {
        let head = store.load_head().expect("load head").expect("initialized");
        let block = commit_for(
            head,
            200_u8.checked_add(index).expect("block marker"),
            210_u8.checked_add(index).expect("transaction marker"),
            2_000 + u128::from(index),
        );
        commit_one(&mut store, block);
    }
    assert_eq!(
        store
            .load_head()
            .expect("load advanced head")
            .expect("advanced head exists")
            .height,
        45,
    );

    let newest_page = store
        .load_recent_chain_page(upper_height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX)
        .expect("load newest bounded page");
    assert_eq!(newest_page.len(), RECENT_CHAIN_PAGE_SIZE);
    assert_eq!(newest_page.first().expect("first page block").height, 9);
    assert_eq!(newest_page.last().expect("last page block").height, 40);
    assert!(
        newest_page
            .windows(2)
            .all(|pair| pair[0].height < pair[1].height)
    );
    assert!(newest_page.iter().all(|block| block.height <= upper_height));

    let older_page = store
        .load_recent_chain_page(
            upper_height,
            Some(newest_page.first().expect("page starts").height),
            RECENT_CHAIN_PAGE_SIZE,
            usize::MAX,
        )
        .expect("load older bounded page");
    assert_eq!(
        older_page
            .iter()
            .map(|block| block.height)
            .collect::<Vec<_>>(),
        (1_u64..=8).collect::<Vec<_>>(),
    );
    assert!(
        store
            .load_recent_chain_page(upper_height, Some(1), RECENT_CHAIN_PAGE_SIZE, usize::MAX,)
            .expect("load exhausted page")
            .is_empty()
    );

    let exclusive_boundary = store
        .load_recent_chain_page(
            upper_height,
            Some(upper_height),
            RECENT_CHAIN_PAGE_SIZE,
            usize::MAX,
        )
        .expect("load exclusive boundary page");
    assert_eq!(
        exclusive_boundary
            .last()
            .expect("exclusive page block")
            .height,
        upper_height - 1,
    );
    assert!(
        store
            .load_recent_chain_page(0, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX)
            .expect("load genesis boundary")
            .is_empty()
    );
    assert!(
        store
            .load_recent_chain_page(upper_height, Some(0), RECENT_CHAIN_PAGE_SIZE, usize::MAX)
            .expect("zero exclusive boundary")
            .is_empty()
    );
    for before_height in [
        upper_height + 1,
        u64::try_from(i64::MAX).expect("positive SQLite maximum"),
    ] {
        assert_eq!(
            store
                .load_recent_chain_page(
                    upper_height,
                    Some(before_height),
                    RECENT_CHAIN_PAGE_SIZE,
                    usize::MAX,
                )
                .expect("exclusive bound above captured upper height"),
            newest_page,
        );
    }
    for (upper, before, field) in [
        (u64::MAX, None, "recent-chain upper height"),
        (u64::MAX, Some(0), "recent-chain upper height"),
        (
            upper_height,
            Some(u64::MAX),
            "recent-chain exclusive height",
        ),
    ] {
        assert!(matches!(
            store.load_recent_chain_page(upper, before, RECENT_CHAIN_PAGE_SIZE, usize::MAX),
            Err(StoreError::IntegerRange(actual)) if actual == field
        ));
    }
}

#[test]
fn recent_chain_stops_at_a_checkpoint_gap_instead_of_joining_old_rows() {
    let mut store = initialized_memory_store();
    for marker in 70..=72 {
        let head = store.load_head().expect("load head").expect("initialized");
        commit_one(
            &mut store,
            commit_for(head, marker, marker.wrapping_add(20), u128::from(marker)),
        );
    }
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let checkpoint = Head {
        height: 10,
        block_id: BlockId::new([0xc0; 32]),
        state_root: Hash32::new([0xc1; 32]),
    };
    store
        .install_checkpoint_state(&CheckpointStateInstall {
            expected,
            target: checkpoint,
            last_contiguous_slot: checkpoint.height,
            state: execution::StateSnapshot::empty()
                .apply_batch([ChangedAccount {
                    address: Address32::new([9; 32]),
                    balance: Balance::new(900),
                    next_nonce: Nonce::new(9),
                }])
                .unwrap(),
            snapshot: CheckpointSnapshotRecord {
                snapshot_id: Hash32::new([0xc2; 32]),
                anchor_block_id: checkpoint.block_id,
                height: checkpoint.height,
                state_root: checkpoint.state_root,
                canonical_bytes: vec![0xc3],
            },
            max_retained_snapshots: 4,
        })
        .expect("install checkpoint gap");

    assert!(
        store
            .load_recent_chain_page(checkpoint.height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX,)
            .expect("checkpoint boundary page")
            .is_empty()
    );

    let after_checkpoint = commit_for(checkpoint, 73, 93, 1_000);
    let after_checkpoint_id = after_checkpoint.block_id;
    let cursor = commit_one(&mut store, after_checkpoint);
    let newest = store
        .load_recent_chain_page(cursor.head.height, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX)
        .expect("post-checkpoint suffix");
    assert_eq!(
        newest
            .iter()
            .map(|block| (block.height, block.block_id))
            .collect::<Vec<_>>(),
        vec![(checkpoint.height + 1, after_checkpoint_id)]
    );
    assert!(
        store
            .load_recent_chain_page(
                cursor.head.height,
                Some(newest.first().expect("suffix block").height),
                RECENT_CHAIN_PAGE_SIZE,
                usize::MAX,
            )
            .expect("page below checkpoint suffix")
            .is_empty()
    );
}

#[test]
fn recent_chain_stops_at_parent_mismatch_and_rejects_cross_page_fork() {
    let mut store = initialized_memory_store();
    let genesis = store.load_head().expect("head").expect("initialized");
    let first = commit_for(genesis, 74, 94, 200);
    let first_id = first.block_id;
    let first_head = commit_one(&mut store, first).head;
    let second = commit_for(first_head, 75, 95, 300);
    let second_id = second.block_id;
    let second_head = commit_one(&mut store, second).head;
    let third = commit_for(second_head, 76, 96, 400);
    let third_id = third.block_id;
    commit_one(&mut store, third);

    let mut third_block = store
        .load_block(third_id)
        .expect("load third block")
        .expect("third block exists")
        .block;
    third_block.header.parent_block_id = first_id;
    let third_bytes = to_vec(&third_block).expect("encode forked third block");
    store
        .connection
        .execute(
            "UPDATE finalized_blocks
             SET parent_block_id = ?1, block_bytes = ?2
             WHERE height = 3",
            params![first_id.as_bytes().as_slice(), third_bytes],
        )
        .expect("inject parent mismatch");

    let suffix = store
        .load_recent_chain_page(3, None, RECENT_CHAIN_PAGE_SIZE, usize::MAX)
        .expect("load maximal fork suffix");
    assert_eq!(
        suffix
            .iter()
            .map(|block| (block.height, block.block_id))
            .collect::<Vec<_>>(),
        vec![(3, third_id)]
    );
    assert!(
        store
            .load_recent_chain_page(3, Some(3), RECENT_CHAIN_PAGE_SIZE, usize::MAX)
            .expect("cross-page parent boundary")
            .is_empty()
    );
    assert!(store.load_block(second_id).expect("second block").is_some());
}

#[test]
fn protocol_state_delta_is_ordered_atomic_and_persistent() {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("store.sqlite");
    {
        let mut store = Store::open(StoreMode::default_at(&path)).expect("open store");
        store.initialize(&initial_state(1)).expect("initialize");
        store
            .apply_protocol_state(
                1,
                &[
                    ProtocolStateMutation::Put {
                        key: b"a".to_vec(),
                        value: vec![1],
                    },
                    ProtocolStateMutation::Put {
                        key: b"b".to_vec(),
                        value: vec![2],
                    },
                ],
                &ProtocolBlockUpdate::default(),
            )
            .expect("first delta");
        store
            .apply_protocol_state(
                2,
                &[
                    ProtocolStateMutation::Put {
                        key: b"a".to_vec(),
                        value: vec![3],
                    },
                    ProtocolStateMutation::Delete { key: b"b".to_vec() },
                ],
                &ProtocolBlockUpdate::default(),
            )
            .expect("second delta");
    }
    let reopened = Store::open(StoreMode::default_at(&path)).expect("reopen store");
    assert_eq!(
        reopened.load_protocol_state().expect("load state"),
        Some(StoredProtocolState {
            lifecycle_generation: 2,
            entries: vec![(b"a".to_vec(), vec![3])],
        })
    );
}

#[test]
fn protocol_state_rejects_bad_order_and_generation_without_mutation() {
    let mut store = initialized_memory_store();
    store
        .apply_protocol_state(
            2,
            &[ProtocolStateMutation::Put {
                key: b"a".to_vec(),
                value: vec![1],
            }],
            &ProtocolBlockUpdate::default(),
        )
        .expect("initial delta");
    let baseline = store.load_protocol_state().expect("baseline");
    assert!(matches!(
        store.apply_protocol_state(
            2,
            &[
                ProtocolStateMutation::Delete { key: b"b".to_vec() },
                ProtocolStateMutation::Delete { key: b"a".to_vec() },
            ],
            &ProtocolBlockUpdate::default(),
        ),
        Err(StoreError::ProtocolStateOrder)
    ));
    assert!(matches!(
        store.apply_protocol_state(1, &[], &ProtocolBlockUpdate::default()),
        Err(StoreError::ProtocolStateGenerationRegression)
    ));
    assert_eq!(store.load_protocol_state().expect("unchanged"), baseline);
}

#[test]
fn empty_protocol_state_delta_does_not_create_or_advance_metadata() {
    let mut store = initialized_memory_store();
    store
        .apply_protocol_state(1, &[], &ProtocolBlockUpdate::default())
        .expect("empty initial delta");
    assert_eq!(store.load_protocol_state().expect("no projection"), None);

    store
        .apply_protocol_state(
            2,
            &[ProtocolStateMutation::Put {
                key: b"stable".to_vec(),
                value: vec![1],
            }],
            &ProtocolBlockUpdate::default(),
        )
        .expect("non-empty delta");
    let baseline = store.load_protocol_state().expect("baseline projection");
    store
        .apply_protocol_state(9, &[], &ProtocolBlockUpdate::default())
        .expect("empty later delta");
    assert_eq!(
        store.load_protocol_state().expect("unchanged projection"),
        baseline
    );
}

#[test]
fn restart_bodies_commit_and_roll_back_with_private_state() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("restart.sqlite");
    let mut store = Store::open(StoreMode::default_at(&path)).unwrap();
    store.initialize(&initial_state(1)).unwrap();
    let mutations = [ProtocolStateMutation::Put {
        key: b"lock".to_vec(),
        value: vec![1],
    }];
    let body = ProtocolBlock {
        block_id: BlockId([9; 32]),
        height: 1,
        canonical_bytes: Arc::from([7_u8]),
    };
    let update = ProtocolBlockUpdate {
        inserted: vec![body.clone()],
        removed: Vec::new(),
    };
    store.apply_protocol_state(1, &mutations, &update).unwrap();
    let saved = store.load_protocol_state().unwrap();
    // Duplicate body insertion fails after applying the key change inside the transaction.
    let deletion = [ProtocolStateMutation::Delete {
        key: b"lock".to_vec(),
    }];
    assert!(store.apply_protocol_state(2, &deletion, &update).is_err());
    assert_eq!(store.load_protocol_state().unwrap(), saved);
    drop(store);
    let mut reopened = Store::open(StoreMode::default_at(&path)).unwrap();
    assert_eq!(reopened.load_protocol_blocks().unwrap(), vec![body.clone()]);
    reopened
        .apply_protocol_state(
            2,
            &deletion,
            &ProtocolBlockUpdate {
                inserted: Vec::new(),
                removed: vec![body.block_id],
            },
        )
        .unwrap();
    assert_eq!(
        reopened.load_protocol_blocks().unwrap(),
        [] as [ProtocolBlock; 0]
    );
    reopened
        .apply_protocol_state(2, &mutations, &ProtocolBlockUpdate::default())
        .unwrap();
    let saved = reopened.load_protocol_state().unwrap();
    // The already referenced body may arrive later, with no private-state delta.
    reopened.apply_protocol_state(2, &[], &update).unwrap();
    assert_eq!(reopened.load_protocol_state().unwrap(), saved);
    assert_eq!(reopened.load_protocol_blocks().unwrap(), vec![body]);
}

fn initialized_memory_store() -> Store {
    let mut store = Store::open(StoreMode::Debug).expect("open store");
    store
        .initialize(&initial_state(1))
        .expect("initialize store");
    store
}

fn initial_state(marker: u8) -> InitialState {
    let genesis_block_id = BlockId::new([marker; 32]);
    InitialState {
        domain: StoreDomain {
            genesis_hash: Hash32::new([marker.wrapping_add(2); 32]),
            genesis_block_id,
        },
        head: Head {
            height: 0,
            block_id: genesis_block_id,
            state_root: Hash32::new([marker.wrapping_add(1); 32]),
        },
        accounts: vec![ChangedAccount {
            address: Address32::new([9; 32]),
            balance: Balance::new(100),
            next_nonce: Nonce::new(0),
        }],
    }
}

fn commit_one(store: &mut Store, block: CommitBatch) -> FinalizedCursor {
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).expect("one logical slot"),
            blocks: vec![block],
        })
        .expect("commit one finalized block")
}

fn head_after(batch: &CommitBatch) -> Head {
    Head {
        height: batch.block.header.height,
        block_id: batch.block_id,
        state_root: batch.block.header.state_root,
    }
}

fn assert_invalid_finality_records(block_count: usize, configure: impl FnOnce(&mut [CommitBatch])) {
    let mut store = initialized_memory_store();
    let expected = store
        .load_finalized_cursor()
        .expect("load cursor")
        .expect("initialized cursor");
    let mut parent = expected.head;
    let mut blocks = Vec::with_capacity(block_count);
    for index in 0..block_count {
        let marker = u8::try_from(index).expect("small test index");
        let block = commit_for(
            parent,
            80_u8.checked_add(marker).expect("test block marker"),
            100_u8.checked_add(marker).expect("test transaction marker"),
            1_000_u128 + u128::from(marker),
        );
        parent = head_after(&block);
        blocks.push(block);
    }
    configure(&mut blocks);
    let block_ids = blocks
        .iter()
        .map(|block| block.block_id)
        .collect::<Vec<_>>();
    let delivered_slots =
        NonZeroU64::new(u64::try_from(block_count).expect("test finalized block count fits u64"))
            .expect("invalid-record test has at least one block");

    assert!(matches!(
        store.commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots,
            blocks,
        }),
        Err(StoreError::InvalidFinalityRecord(_))
    ));
    assert_eq!(
        store.load_finalized_cursor().expect("unchanged cursor"),
        Some(expected)
    );
    for block_id in block_ids {
        assert!(
            store
                .load_block(block_id)
                .expect("query rejected block")
                .is_none()
        );
    }
}

fn refresh_canonical_block_bytes(batch: &mut CommitBatch) {
    batch.canonical_block_bytes = to_vec(batch.block.as_ref())
        .expect("canonical block bytes")
        .into();
}

fn wide_commit_for(
    parent: Head,
    block_marker: u8,
    transaction_count: usize,
    account_count: usize,
    transaction_offset: u64,
) -> CommitBatch {
    let transactions = (0..transaction_count)
        .map(|index| {
            signed_transfer(
                block_marker.wrapping_add(u8::try_from(index % 127).expect("marker fits u8")),
            )
        })
        .collect::<Vec<_>>();
    let body = BlockBody(transactions);
    let body_bytes = u32::try_from(to_vec(&body).expect("encode wide block body").len())
        .expect("wide body length fits u32");
    let state_root = Hash32::new([block_marker.wrapping_add(1); 32]);
    let block = Arc::new(FullBlock {
        header: BlockHeader {
            chain_id: ChainId::new([3; 32]),
            genesis_hash: Hash32::new([4; 32]),
            epoch: 1,
            height: parent.height + 1,
            parent_block_id: parent.block_id,
            tx_count: u32::try_from(transaction_count).expect("transaction count fits u32"),
            tx_root: Hash32::new([block_marker.wrapping_add(2); 32]),
            state_root,
            body_bytes,
        },
        body,
    });
    let canonical_block_bytes = to_vec(block.as_ref())
        .expect("canonical block bytes")
        .into();
    CommitBatch {
        protocol_objects: Box::default(),
        expected_parent: parent,
        block_id: BlockId::new([block_marker; 32]),
        block,
        canonical_block_bytes,
        certificate: Some(FinalityRecord::Inline(vec![block_marker])),
        account_updates: (0..account_count)
            .map(|index| ChangedAccount {
                address: indexed_address(u64::try_from(index).expect("account index fits u64")),
                balance: Balance::new(
                    u128::try_from(index)
                        .expect("account index fits u128")
                        .saturating_add(1),
                ),
                next_nonce: Nonce::new(parent.height + 1),
            })
            .collect::<Vec<_>>()
            .into(),
        transaction_metadata: (0..transaction_count)
            .map(|index| {
                let index = transaction_offset
                    .checked_add(u64::try_from(index).expect("transaction index fits u64"))
                    .expect("transaction index does not overflow");
                ExecutedTransaction {
                    tx_id: indexed_tx_id(index),
                    result_code: 0,
                    result_digest: Hash32::new(indexed_bytes(index)),
                }
            })
            .collect::<Vec<_>>()
            .into(),
    }
}

fn indexed_address(index: u64) -> Address32 {
    Address32::new(indexed_bytes(index))
}

fn indexed_tx_id(index: u64) -> TxId {
    TxId::new(indexed_bytes(index))
}

fn indexed_bytes(index: u64) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn commit_for(parent: Head, block_marker: u8, tx_marker: u8, account_balance: u128) -> CommitBatch {
    let transaction = signed_transfer(tx_marker);
    let body = BlockBody(vec![transaction]);
    let body_bytes = u32::try_from(to_vec(&body).expect("encode block body").len())
        .expect("body length fits u32");
    let state_root = Hash32::new([block_marker.wrapping_add(1); 32]);
    let block = Arc::new(FullBlock {
        header: BlockHeader {
            chain_id: ChainId::new([3; 32]),
            genesis_hash: Hash32::new([4; 32]),
            epoch: 1,
            height: parent.height + 1,
            parent_block_id: parent.block_id,
            tx_count: 1,
            tx_root: Hash32::new([tx_marker; 32]),
            state_root,
            body_bytes,
        },
        body,
    });
    let canonical_block_bytes = to_vec(block.as_ref())
        .expect("canonical block bytes")
        .into();
    CommitBatch {
        protocol_objects: Box::default(),
        expected_parent: parent,
        block_id: BlockId::new([block_marker; 32]),
        block,
        canonical_block_bytes,
        certificate: Some(FinalityRecord::Inline(vec![block_marker, tx_marker])),
        account_updates: vec![ChangedAccount {
            address: Address32::new([9; 32]),
            balance: Balance::new(account_balance),
            next_nonce: Nonce::new(parent.height + 1),
        }]
        .into(),
        transaction_metadata: vec![ExecutedTransaction {
            tx_id: TxId::new([tx_marker; 32]),
            result_code: 0,
            result_digest: Hash32::new([tx_marker.wrapping_add(7); 32]),
        }]
        .into(),
    }
}

fn signed_transfer(marker: u8) -> SignedTransfer {
    SignedTransfer {
        unsigned: UnsignedTransfer {
            chain_id: ChainId::new([3; 32]),
            sender_public_key: Ed25519PublicKey::new([marker; 32]),
            recipient: Address32::new([marker.wrapping_add(1); 32]),
            amount: Amount::new(1),
            nonce: Nonce::new(u64::from(marker)),
            valid_until_height: 100,
            memo: vec![marker],
        },
        signature: Ed25519Signature::new([marker; 64]),
    }
}

#[test]
fn public_protocol_objects_commit_atomically_and_survive_reopen() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("archive.sqlite3");
    let mut store = Store::open(StoreMode::default_at(&path)).unwrap();
    store.initialize(&initial_state(7)).unwrap();
    let expected = store.load_finalized_cursor().unwrap().unwrap();
    let object = types::ContentAttachment {
        object_kind: types::ActionObjectKind::ProtocolObject,
        object_id: Hash32([2; 32]),
        canonical_bytes: vec![7; 128],
    };
    let first =
        commit_for(expected.head, 81, 101, 1_001).with_protocol_objects(vec![object.clone()]);
    let cursor = store
        .commit_finalized_batch(&FinalizedBatch {
            expected,
            delivered_slots: NonZeroU64::new(1).unwrap(),
            blocks: vec![first],
        })
        .unwrap();
    drop(store);
    let mut store = Store::open(StoreMode::default_at(&path)).unwrap();
    assert_eq!(
        store
            .load_public_protocol_object(object.object_id, 128)
            .unwrap(),
        Some(object.canonical_bytes.clone())
    );
    assert!(
        store
            .load_public_protocol_object(object.object_id, 127)
            .is_err()
    );
    assert_eq!(
        store
            .load_public_protocol_object(Hash32([9; 32]), 128)
            .unwrap(),
        None
    );
    let new_object = types::ContentAttachment {
        object_id: Hash32([1; 32]),
        ..object.clone()
    };
    let mut collision = object.clone();
    collision.canonical_bytes[0] ^= 1;
    let second = commit_for(cursor.head, 82, 102, 1_002)
        .with_protocol_objects(vec![new_object.clone(), collision]);
    let second_id = second.block_id();
    assert!(
        store
            .commit_finalized_batch(&FinalizedBatch {
                expected: cursor,
                delivered_slots: NonZeroU64::new(1).unwrap(),
                blocks: vec![second],
            })
            .is_err()
    );
    assert_eq!(store.load_finalized_cursor().unwrap(), Some(cursor));
    assert!(store.load_block(second_id).unwrap().is_none());
    assert!(
        store
            .load_public_protocol_object(new_object.object_id, 128)
            .unwrap()
            .is_none()
    );
    let second =
        commit_for(cursor.head, 82, 102, 1_002).with_protocol_objects(vec![object.clone()]);
    store
        .commit_finalized_batch(&FinalizedBatch {
            expected: cursor,
            delivered_slots: NonZeroU64::new(1).unwrap(),
            blocks: vec![second],
        })
        .unwrap();
    assert_eq!(
        store
            .load_public_protocol_object(object.object_id, 128)
            .unwrap(),
        Some(object.canonical_bytes)
    );
}
