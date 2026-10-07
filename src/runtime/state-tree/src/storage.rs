//! Bounded, disposable backing for immutable execution-state versions.

use super::{AccountState, Address32, Hash32, PatriciaNode, StateError};
use borsh::{BorshDeserialize, BorshSerialize};
use rusqlite::{Connection, params};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, mpsc},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub(super) struct NodeDescriptor {
    pub key: Hash32,
    pub depth: u16,
    pub representative: Address32,
    pub hash: Hash32,
}

#[derive(BorshSerialize, BorshDeserialize)]
enum NodeRecord {
    Leaf {
        address: Address32,
        balance: types::Balance,
        nonce: types::Nonce,
    },
    Branch {
        depth: u16,
        left: NodeDescriptor,
        right: NodeDescriptor,
    },
}

struct StorageInner {
    connection: Connection,
    cache: BTreeMap<Hash32, (u64, Arc<PatriciaNode>)>,
    cache_order: BTreeMap<u64, Hash32>,
    clock: u64,
    roots: BTreeMap<Hash32, usize>,
    max_cache_nodes: usize,
    gc_at: u64,
    gc_step: u64,
    inserted_bytes: u64,
    collecting: bool,
    collection_error: Option<String>,
}

impl StorageInner {
    fn next_cache_age(&mut self) -> u64 {
        if self.clock == u64::MAX {
            self.cache.clear();
            self.cache_order.clear();
            self.clock = 0;
        }
        self.clock += 1;
        self.clock
    }
}

/// Disposable public execution data. The ledger remains the restart authority.
/// SQLite pages and the resident node cache have independent hard bounds.
pub struct StateStorage {
    inner: Mutex<StorageInner>,
    collection: Mutex<()>,
    collection_requests: mpsc::SyncSender<()>,
    _path: tempfile::TempPath,
}

impl std::fmt::Debug for StateStorage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StateStorage")
            .finish_non_exhaustive()
    }
}

pub(super) struct RootLease {
    storage: Arc<StateStorage>,
    key: Hash32,
}

impl std::fmt::Debug for RootLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("RootLease").field(&self.key).finish()
    }
}

impl Drop for RootLease {
    fn drop(&mut self) {
        let mut inner = self
            .storage
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = inner.roots.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                inner.roots.remove(&self.key);
            }
        }
    }
}

impl StateStorage {
    /// Creates a bounded temporary state index in the node data directory.
    /// # Errors
    /// Rejects unusable bounds or filesystem/database failures.
    pub fn temporary(
        directory: &Path,
        max_cache_nodes: usize,
        max_bytes: u64,
    ) -> Result<Arc<Self>, StateError> {
        if max_cache_nodes == 0 || max_bytes < 1_048_576 {
            return Err(storage_error("invalid state storage limits"));
        }
        let path = tempfile::Builder::new()
            .prefix("state-")
            .suffix(".sqlite3")
            .tempfile_in(directory)
            .map_err(storage_error)?
            .into_temp_path();
        let connection = Connection::open(&path).map_err(storage_error)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF;
            PRAGMA cache_size=-1024; PRAGMA temp_store=FILE;
            CREATE TABLE nodes (key BLOB PRIMARY KEY, body BLOB NOT NULL) WITHOUT ROWID;
            CREATE TABLE live_nodes (key BLOB PRIMARY KEY, visited INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
            CREATE INDEX pending_nodes ON live_nodes(visited,key);",
            )
            .map_err(storage_error)?;
        connection
            .pragma_update(None, "max_page_count", max_bytes / 4096)
            .map_err(storage_error)?;
        let (collection_requests, requests) = mpsc::sync_channel(1);
        let storage = Arc::new(Self {
            inner: Mutex::new(StorageInner {
                connection,
                cache: BTreeMap::new(),
                roots: BTreeMap::new(),
                cache_order: BTreeMap::new(),
                clock: 0,
                max_cache_nodes,
                gc_at: max_bytes / 3,
                gc_step: max_bytes / 6,
                inserted_bytes: 0,
                collecting: false,
                collection_error: None,
            }),
            collection: Mutex::new(()),
            collection_requests,
            _path: path,
        });
        let weak = Arc::downgrade(&storage);
        std::thread::Builder::new()
            .name("guppy-state-collection".to_owned())
            .spawn(move || {
                while requests.recv().is_ok() {
                    let Some(storage) = weak.upgrade() else { break };
                    if let Err(error) = storage.collect() {
                        storage
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .collection_error = Some(error.to_string());
                    }
                }
            })
            .map_err(storage_error)?;
        Ok(storage)
    }

    pub(super) fn load(
        self: &Arc<Self>,
        descriptor: NodeDescriptor,
    ) -> Result<Arc<PatriciaNode>, StateError> {
        self.load_with(descriptor, || {})
    }

    fn load_with(
        self: &Arc<Self>,
        descriptor: NodeDescriptor,
        after_read: impl FnOnce(),
    ) -> Result<Arc<PatriciaNode>, StateError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = inner.next_cache_age();
        if let Some((old_age, node)) = inner.cache.remove(&descriptor.key) {
            check_descriptor(&node, descriptor)?;
            inner.cache_order.remove(&old_age);
            inner.cache_order.insert(age, descriptor.key);
            inner.cache.insert(descriptor.key, (age, Arc::clone(&node)));
            return Ok(node);
        }
        let bytes: Vec<u8> = inner
            .connection
            .query_row(
                "SELECT body FROM nodes WHERE key=?1",
                [descriptor.key.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        // Pin this node while decoding outside the database/cache lock. A
        // collector already in progress must also discover the transient root.
        if inner.collecting {
            inner
                .connection
                .execute(
                    "INSERT OR IGNORE INTO live_nodes(key) VALUES(?1)",
                    [descriptor.key.as_bytes().as_slice()],
                )
                .map_err(storage_error)?;
        }
        *inner.roots.entry(descriptor.key).or_default() += 1;
        let _lease = RootLease {
            storage: Arc::clone(self),
            key: descriptor.key,
        };
        drop(inner);
        after_read();
        if crypto::domain_hash("runtime/state-node", &bytes)? != descriptor.key {
            return Err(storage_error("state node content commitment mismatch"));
        }
        let record: NodeRecord = borsh::from_slice(&bytes).map_err(storage_error)?;
        let node = match record {
            NodeRecord::Leaf {
                address,
                balance,
                nonce,
            } => PatriciaNode::leaf(
                address,
                AccountState {
                    balance,
                    next_nonce: nonce,
                },
                crypto::state_account_leaf_hash(address, balance, nonce)?,
            ),
            NodeRecord::Branch { depth, left, right } => PatriciaNode::branch(
                depth,
                Arc::new(PatriciaNode::Stored(left)),
                Arc::new(PatriciaNode::Stored(right)),
            )?,
        };
        check_descriptor(&node, descriptor)?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = inner.next_cache_age();
        if let Some((old_age, cached)) = inner.cache.remove(&descriptor.key) {
            inner.cache_order.remove(&old_age);
            inner.cache_order.insert(age, descriptor.key);
            inner
                .cache
                .insert(descriptor.key, (age, Arc::clone(&cached)));
            return Ok(cached);
        }
        if inner.cache.len() == inner.max_cache_nodes
            && let Some((_, key)) = inner.cache_order.pop_first()
        {
            inner.cache.remove(&key);
        }
        inner.cache_order.insert(age, descriptor.key);
        inner.cache.insert(descriptor.key, (age, Arc::clone(&node)));
        Ok(node)
    }

    pub(super) fn persist(
        self: &Arc<Self>,
        tree: &Arc<PatriciaNode>,
    ) -> Result<(Arc<PatriciaNode>, RootLease), StateError> {
        let mut records = Vec::new();
        let descriptor = encode_nodes(tree, &mut records)?;
        self.collect_if_needed()?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let added = match insert_records(&mut inner, descriptor, &records) {
            Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
                // The failed transaction rolled back. Finish collection before
                // retrying the same immutable version once under storage pressure.
                drop(inner);
                self.collect()?;
                inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                insert_records(&mut inner, descriptor, &records).map_err(storage_error)?
            }
            result => result.map_err(storage_error)?,
        };
        inner.inserted_bytes = inner.inserted_bytes.saturating_add(added);
        *inner.roots.entry(descriptor.key).or_default() += 1;
        Ok((
            Arc::new(PatriciaNode::Stored(descriptor)),
            RootLease {
                storage: Arc::clone(self),
                key: descriptor.key,
            },
        ))
    }

    /// Reclaims nodes unreachable from any live immutable snapshot.
    /// # Errors
    /// Returns a database or malformed-node error without deleting reachable data.
    pub fn collect(&self) -> Result<(), StateError> {
        let _collection = self
            .collection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.collect_batches(std::thread::yield_now)
    }

    /// Returns the number of cached decoded nodes for resource verification.
    #[must_use]
    pub fn cached_nodes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cache
            .len()
    }
}

fn insert_records(
    inner: &mut StorageInner,
    descriptor: NodeDescriptor,
    records: &[(Hash32, Vec<u8>)],
) -> rusqlite::Result<u64> {
    let collecting = inner.collecting;
    let transaction = inner.connection.transaction()?;
    let mut added = 0_u64;
    {
        let mut insert =
            transaction.prepare("INSERT OR IGNORE INTO nodes(key,body) VALUES(?1,?2)")?;
        for (key, bytes) in records {
            if insert.execute(params![key.as_bytes().as_slice(), bytes])? != 0 {
                added = added.saturating_add(bytes.len() as u64 + 64);
            }
        }
    }
    if collecting {
        transaction.execute(
            "INSERT OR IGNORE INTO live_nodes(key) VALUES(?1)",
            [descriptor.key.as_bytes().as_slice()],
        )?;
    }
    transaction.commit()?;
    Ok(added)
}

fn encode_nodes(
    node: &PatriciaNode,
    records: &mut Vec<(Hash32, Vec<u8>)>,
) -> Result<NodeDescriptor, StateError> {
    let record = match node {
        PatriciaNode::Stored(descriptor) => return Ok(*descriptor),
        PatriciaNode::Leaf { address, state, .. } => NodeRecord::Leaf {
            address: *address,
            balance: state.balance,
            nonce: state.next_nonce,
        },
        PatriciaNode::Branch {
            depth, left, right, ..
        } => NodeRecord::Branch {
            depth: *depth,
            left: encode_nodes(left, records)?,
            right: encode_nodes(right, records)?,
        },
    };
    let bytes = borsh::to_vec(&record).map_err(storage_error)?;
    let key = crypto::domain_hash("runtime/state-node", &bytes)?;
    records.push((key, bytes));
    Ok(NodeDescriptor {
        key,
        depth: node.depth(),
        representative: node.representative(),
        hash: node.hash(),
    })
}

fn check_descriptor(node: &PatriciaNode, descriptor: NodeDescriptor) -> Result<(), StateError> {
    if node.depth() != descriptor.depth
        || node.hash() != descriptor.hash
        || node.representative() != descriptor.representative
    {
        return Err(storage_error("state node descriptor mismatch"));
    }
    Ok(())
}

mod gc;

fn storage_error(error: impl std::fmt::Display) -> StateError {
    StateError::Storage(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateSnapshot;

    #[test]
    fn stored_branches_reject_noncanonical_shape_before_caching() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (left, _left_lease) = persist_leaf(&storage, 0);
        let (right, _right_lease) = persist_leaf(&storage, 128);
        let (foreign_prefix, _foreign_lease) = persist_leaf(&storage, 192);
        let invalid = [
            (256, left, right),
            (1, left, right),
            // Correct split-side bits but different prefixes above that split.
            (1, left, foreign_prefix),
            (0, right, left),
            (0, left, left),
            (0, NodeDescriptor { depth: 0, ..left }, right),
            (
                0,
                left,
                NodeDescriptor {
                    depth: 257,
                    ..right
                },
            ),
        ];
        for (depth, left, right) in invalid {
            let bytes = borsh::to_vec(&NodeRecord::Branch { depth, left, right }).unwrap();
            let key = crypto::domain_hash("runtime/state-node", &bytes).unwrap();
            storage
                .inner
                .lock()
                .unwrap()
                .connection
                .execute(
                    "INSERT INTO nodes(key,body) VALUES(?1,?2)",
                    params![key.as_bytes().as_slice(), bytes],
                )
                .unwrap();
            let descriptor = NodeDescriptor {
                key,
                depth,
                representative: left.representative,
                hash: Hash32::ZERO,
            };
            assert!(matches!(
                storage.load(descriptor),
                Err(StateError::Crypto(crypto::CryptoError::ProjectionMismatch))
            ));
            assert!(!storage.inner.lock().unwrap().cache.contains_key(&key));
        }
    }

    #[test]
    fn decoding_releases_the_cache_lock_and_pins_the_node_through_collection() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (live, _live_lease) = persist_leaf(&storage, 1);
        let cached = storage.load(live).unwrap();
        let (loading, lease) = persist_leaf(&storage, 2);
        let (paused, pause) = mpsc::sync_channel(1);
        let (release, resume) = mpsc::sync_channel(1);
        let reader = Arc::clone(&storage);
        let thread = std::thread::spawn(move || {
            reader.load_with(loading, || {
                paused.send(()).unwrap();
                resume
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            })
        });
        pause
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        assert!(Arc::ptr_eq(&cached, &storage.load(live).unwrap()));
        drop(lease);
        storage.collect().unwrap();
        release.send(()).unwrap();
        check_descriptor(&thread.join().unwrap().unwrap(), loading).unwrap();
        storage.collect().unwrap();
        assert!(storage.load(loading).is_err());
        assert!(Arc::ptr_eq(&cached, &storage.load(live).unwrap()));
    }

    #[test]
    fn automatic_collection_does_not_block_persist_on_the_collector() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 4, 1_048_576).unwrap();
        let held = storage.collection.lock().unwrap();
        storage.inner.lock().unwrap().gc_at = 0;
        let (done, completed) = std::sync::mpsc::sync_channel(1);
        let writer = Arc::clone(&storage);
        let thread = std::thread::spawn(move || {
            let snapshot = StateSnapshot::empty()
                .backed_by(writer)
                .unwrap()
                .apply_batch([(Address32([1; 32]), AccountState::default())]);
            done.send(snapshot).unwrap();
        });
        let result = completed.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        thread.join().unwrap();
        let snapshot = result
            .expect("persist waited for the collection lock")
            .unwrap();
        storage.collect().unwrap();
        assert_eq!(snapshot.try_iter_accounts(false).count(), 1);
    }

    #[test]
    fn collector_does_not_retain_idle_storage_after_the_last_owner() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 4, 1_048_576).unwrap();
        let weak = Arc::downgrade(&storage);
        drop(storage);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn automatic_collection_failure_is_reported_to_subsequent_writes() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (live, _lease) = persist_leaf(&storage, 1);
        {
            let mut inner = storage.inner.lock().unwrap();
            inner
                .connection
                .execute(
                    "UPDATE nodes SET body=x'00' WHERE key=?1",
                    [live.key.as_bytes().as_slice()],
                )
                .unwrap();
            inner.gc_at = 0;
        }
        storage.collect_if_needed().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while storage.inner.lock().unwrap().collection_error.is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "collector did not report failure"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let next = StateSnapshot::new([(Address32([2; 32]), AccountState::default())]).unwrap();
        let error = next.backed_by(Arc::clone(&storage)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("state node changed during collection")
        );
        let inner = storage.inner.lock().unwrap();
        let rows: u64 = inner
            .connection
            .query_row("SELECT count(*) FROM nodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "failed collection must not admit another version");
        assert_eq!(inner.roots.len(), 1);
    }

    #[test]
    fn hard_capacity_pressure_collects_and_retries_the_same_version() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (live, _lease) = persist_leaf(&storage, 0);
        for address in 1..=250 {
            drop(persist_leaf(&storage, address));
        }
        let next = StateSnapshot::new(
            (1..=64).map(|address| (Address32([address; 32]), AccountState::default())),
        )
        .unwrap();
        let tree = next.inner.tree.as_ref().unwrap();
        let mut records = Vec::new();
        let descriptor = encode_nodes(tree, &mut records).unwrap();
        {
            let mut inner = storage.inner.lock().unwrap();
            inner.gc_at = u64::MAX;
            let pages: u64 = inner
                .connection
                .pragma_query_value(None, "page_count", |row| row.get(0))
                .unwrap();
            inner
                .connection
                .pragma_update(None, "max_page_count", pages)
                .unwrap();
            let error = insert_records(&mut inner, descriptor, &records).unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DiskFull)
            );
        }
        let stored = next.backed_by(Arc::clone(&storage)).unwrap();
        assert_eq!(stored.root(), next.root());
        assert_eq!(
            stored
                .try_iter_accounts(false)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .len(),
            64
        );
        storage.load(live).unwrap();
        assert_eq!(storage.inner.lock().unwrap().roots.len(), 2);
    }

    fn persist_leaf(storage: &Arc<StateStorage>, address: u8) -> (NodeDescriptor, RootLease) {
        let address = Address32([address; 32]);
        let state = AccountState::default();
        let leaf = PatriciaNode::leaf(
            address,
            state,
            crypto::state_account_leaf_hash(address, state.balance, state.next_nonce).unwrap(),
        );
        let (node, lease) = storage.persist(&leaf).unwrap();
        let PatriciaNode::Stored(descriptor) = node.as_ref() else {
            panic!("stored leaf")
        };
        (*descriptor, lease)
    }

    #[test]
    fn collection_keeps_live_cached_nodes_and_their_lru_ages() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (dead, dead_lease) = persist_leaf(&storage, 1);
        let (live, live_lease) = persist_leaf(&storage, 2);
        storage.load(dead).unwrap();
        let cached = storage.load(live).unwrap();
        let age = storage.inner.lock().unwrap().cache[&live.key].0;
        drop(dead_lease);
        storage.collect().unwrap();
        {
            let inner = storage.inner.lock().unwrap();
            assert_eq!(inner.cache.len(), 1);
            assert_eq!(inner.cache[&live.key].0, age);
            assert_eq!(inner.cache_order, BTreeMap::from([(age, live.key)]));
        }
        assert!(storage.load(dead).is_err());
        assert!(Arc::ptr_eq(&cached, &storage.load(live).unwrap()));
        drop(live_lease);
        storage.collect().unwrap();
        assert_eq!(storage.cached_nodes(), 0);
        assert!(storage.load(live).is_err());
    }

    #[test]
    fn collection_still_validates_cached_live_nodes_and_rolls_back_on_error() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let (dead, dead_lease) = persist_leaf(&storage, 1);
        let (live, _live_lease) = persist_leaf(&storage, 2);
        storage.load(dead).unwrap();
        storage.load(live).unwrap();
        drop(dead_lease);
        let prior_order = {
            let inner = storage.inner.lock().unwrap();
            inner
                .connection
                .execute(
                    "UPDATE nodes SET body=x'00' WHERE key=?1",
                    [live.key.as_bytes().as_slice()],
                )
                .unwrap();
            inner.cache_order.clone()
        };
        assert!(storage.collect().is_err());
        let inner = storage.inner.lock().unwrap();
        assert_eq!(inner.cache.len(), 2);
        assert_eq!(inner.cache_order, prior_order);
        let rows: u64 = inner
            .connection
            .query_row("SELECT count(*) FROM nodes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 2, "failed collection must not delete nodes");
    }

    #[test]
    fn collection_releases_storage_between_batches_and_protects_concurrent_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 4, 1_048_576).unwrap();
        let base = StateSnapshot::empty()
            .backed_by(Arc::clone(&storage))
            .unwrap()
            .apply_batch((0..96).map(|byte| (Address32([byte; 32]), AccountState::default())))
            .unwrap();
        for byte in 128..=250 {
            drop(persist_leaf(&storage, byte));
        }
        let node_count = || {
            storage
                .inner
                .lock()
                .unwrap()
                .connection
                .query_row("SELECT count(*) FROM nodes", [], |row| row.get::<_, u64>(0))
                .unwrap()
        };
        let initial = node_count();
        let expected = base
            .apply_batch([(Address32([97; 32]), AccountState::default())])
            .unwrap()
            .root();
        let mut concurrent = None;
        let mut batches = 0;
        {
            let _collection = storage.collection.lock().unwrap();
            storage
                .collect_batches(|| {
                    assert!(
                        storage.inner.try_lock().is_ok(),
                        "shared lock spans batches"
                    );
                    batches += 1;
                    if concurrent.is_none() && node_count() < initial {
                        // A writer must still complete after sweeping has started.
                        concurrent = Some(std::thread::scope(|scope| {
                            scope
                                .spawn(|| {
                                    let accounts = base
                                        .try_iter_accounts(false)
                                        .collect::<Result<Vec<_>, _>>()
                                        .unwrap();
                                    assert_eq!(accounts.len(), 96);
                                    base.apply_batch([(
                                        Address32([97; 32]),
                                        AccountState::default(),
                                    )])
                                    .unwrap()
                                })
                                .join()
                                .unwrap()
                        }));
                    }
                })
                .unwrap();
        }
        assert!(batches > 4);
        let concurrent = concurrent.expect("writer ran during sweep");
        assert_eq!(concurrent.root(), expected);
        assert_eq!(
            concurrent
                .try_iter_accounts(false)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .len(),
            97
        );
        assert_eq!(
            base.try_iter_accounts(false)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .len(),
            96
        );
        {
            let inner = storage.inner.lock().unwrap();
            let bytes: u64 = inner
                .connection
                .query_row(
                    "SELECT coalesce(sum(length(body)+64),0) FROM nodes",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(inner.inserted_bytes, bytes);
            assert!(!inner.collecting);
        }
        drop(base);
        drop(concurrent);
        storage.collect().unwrap();
        assert_eq!(node_count(), 0);
        assert_eq!(storage.cached_nodes(), 0);
        assert_eq!(storage.inner.lock().unwrap().inserted_bytes, 0);
    }

    #[test]
    fn failed_backing_write_preserves_the_previous_version_and_pins() {
        let directory = tempfile::tempdir().unwrap();
        let storage = StateStorage::temporary(directory.path(), 2, 1_048_576).unwrap();
        let old = StateSnapshot::empty()
            .backed_by(Arc::clone(&storage))
            .unwrap()
            .apply_batch([(Address32([1; 32]), AccountState::default())])
            .unwrap();
        let old_root = old.root();
        storage.inner.lock().unwrap().connection.execute_batch(
            "CREATE TRIGGER reject_node BEFORE INSERT ON nodes BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;"
        ).unwrap();
        let result = old.apply_batch([(Address32([2; 32]), AccountState::default())]);
        assert!(matches!(result, Err(StateError::Storage(_))));
        storage.collect().unwrap();
        assert_eq!(old.root(), old_root);
        assert_eq!(
            old.try_iter_accounts(false)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(storage.inner.lock().unwrap().roots.len(), 1);
    }
}
