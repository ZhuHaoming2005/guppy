//! Content-addressed, paged public snapshots with bounded staging ownership.

use anyhow::{Context, Result, ensure};
use execution::{AccountState, StateSnapshot, StateStorage};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, Weak},
};
use types::{
    ActionObjectKind, ActionObjectRef, ExecutionSnapshotManifest, ExecutionSnapshotPage, Hash32,
    SNAPSHOT_PAGE_ACCOUNTS, StateSnapshotAccount,
};

const ARCHIVE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS objects (
    id BLOB PRIMARY KEY, child BLOB, bytes BLOB NOT NULL, retained INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS live_objects (id BLOB PRIMARY KEY) WITHOUT ROWID;";

pub(crate) const SNAPSHOT_WRITE_BATCH_BYTES: usize = 256 * 1024;
pub(crate) const SNAPSHOT_WRITE_BATCH_PAGES: usize = 64;

struct ArchiveObject {
    id: Hash32,
    child: Option<Hash32>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Pins {
    stages: BTreeMap<Hash32, usize>,
    content: BTreeMap<Hash32, Vec<Weak<[u8]>>>,
    sources: BTreeMap<types::NodeId, SourcePin>,
    completed_pages: BTreeMap<types::NodeId, CompletedSourcePage>,
}

// One chain per authenticated committee peer. Each verified page request renews
// the idle lease. Completion frees the chain slot and retains only its last page.
struct SourcePin {
    root: Hash32,
    authorization: Hash32,
    next: Option<Hash32>,
    last: Option<Hash32>,
    expires: std::time::Instant,
}
struct CompletedSourcePage {
    id: Hash32,
    authorization: Hash32,
    expires: std::time::Instant,
}
const SOURCE_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

pub(crate) fn decode_manifest(
    reference: &ActionObjectRef,
    bytes: &[u8],
    chain_id: types::ChainId,
    genesis_hash: Hash32,
    maximum: usize,
) -> Result<ExecutionSnapshotManifest> {
    ensure!(
        reference.object_kind == ActionObjectKind::ExecutionSnapshot,
        "unexpected snapshot object kind"
    );
    let manifest: ExecutionSnapshotManifest = types::strict_decode(bytes, maximum)?;
    ensure!(
        Hash32(crypto::execution_snapshot_manifest_id(&manifest)?.into_bytes())
            == reference.object_id
            && manifest.chain_id == chain_id
            && manifest.genesis_hash == genesis_hash,
        "snapshot manifest ID or chain domain mismatch"
    );
    Ok(manifest)
}

struct ArchiveInner {
    connection: Connection,
    bytes: u64,
    collect_at: u64,
}

/// Public snapshot data is separate from private engine restart projections.
pub(crate) struct SnapshotArchive {
    inner: Mutex<ArchiveInner>,
    pins: Mutex<Pins>,
    max_bytes: u64,
}

impl std::fmt::Debug for SnapshotArchive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotArchive")
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct SnapshotLease {
    archive: Arc<SnapshotArchive>,
    root: Hash32,
}

impl Drop for SnapshotLease {
    fn drop(&mut self) {
        let mut pins = self
            .archive
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = pins.stages.get_mut(&self.root) {
            *count -= 1;
            if *count == 0 {
                pins.stages.remove(&self.root);
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct ArchivedSnapshot {
    pub record: store::CheckpointSnapshotRecord,
    pub lease: SnapshotLease,
}

impl SnapshotArchive {
    pub fn open(path: &Path, memory_only: bool, max_bytes: u64) -> Result<Arc<Self>> {
        ensure!(
            max_bytes >= 1_048_576,
            "snapshot archive limit is smaller than one MiB"
        );
        let connection = if memory_only {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        connection.execute_batch(ARCHIVE_SCHEMA)?;
        connection.execute_batch("PRAGMA cache_size=-1024; PRAGMA temp_store=FILE;")?;
        if !memory_only {
            connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        }
        connection.pragma_update(None, "max_page_count", max_bytes / 4096)?;
        let bytes = connection.query_row(
            "SELECT coalesce(sum(length(bytes)+96),0) FROM objects",
            [],
            |row| row.get(0),
        )?;
        Ok(Arc::new(Self {
            inner: Mutex::new(ArchiveInner {
                connection,
                bytes,
                collect_at: max_bytes / 2,
            }),
            pins: Mutex::new(Pins::default()),
            max_bytes,
        }))
    }

    pub fn serve_manifest(
        &self,
        request: &types::SyncRequestCore,
        root: Hash32,
        manifest: &ExecutionSnapshotManifest,
    ) -> Result<()> {
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        pins.sources.retain(|_, pin| pin.expires > now);
        if let Some(pin) = pins.sources.get_mut(&request.scope.requester) {
            ensure!(
                pin.root == root && pin.authorization == request.authorization_digest,
                "peer already owns an active snapshot transfer"
            );
            // A retried manifest restarts the same bounded chain.
            pin.next = manifest.first_page;
            pin.last = None;
            pin.expires = now + SOURCE_IDLE;
        } else if manifest.first_page.is_some() {
            pins.sources.insert(
                request.scope.requester,
                SourcePin {
                    root,
                    authorization: request.authorization_digest,
                    next: manifest.first_page,
                    last: None,
                    expires: now + SOURCE_IDLE,
                },
            );
        }
        Ok(())
    }

    pub fn serve_page(
        &self,
        request: &types::SyncRequestCore,
        id: Hash32,
        maximum: usize,
    ) -> Result<Vec<u8>> {
        // Use the same database -> pins lock order as collection. The page is
        // copied under its source pin, so expiry/collection cannot race a read.
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        let peer = request.scope.requester;
        pins.sources.retain(|_, pin| pin.expires > now);
        pins.completed_pages.retain(|_, page| page.expires > now);
        let active = pins.sources.get(&peer).is_some_and(|pin| {
            pin.authorization == request.authorization_digest
                && (pin.next == Some(id) || pin.last == Some(id))
        });
        let completed = pins.completed_pages.get(&peer).is_some_and(|page| {
            page.authorization == request.authorization_digest && page.id == id
        });
        ensure!(
            active || completed,
            "snapshot page is outside the active transfer"
        );
        let bytes: Vec<u8> = inner.connection.query_row(
            "SELECT bytes FROM objects WHERE id=?1",
            [id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let page: ExecutionSnapshotPage = types::strict_decode(&bytes, maximum)?;
        ensure!(
            crypto::execution_snapshot_page_id(&page)? == id,
            "stored snapshot page ID mismatch"
        );
        if active {
            if page.next_page.is_none() {
                pins.sources.remove(&peer);
                pins.completed_pages.insert(
                    peer,
                    CompletedSourcePage {
                        id,
                        authorization: request.authorization_digest,
                        expires: now + SOURCE_IDLE,
                    },
                );
            } else {
                let pin = pins.sources.get_mut(&peer).expect("active source checked");
                pin.next = page.next_page;
                pin.last = Some(id);
                pin.expires = now + SOURCE_IDLE;
            }
        } else {
            ensure!(
                page.next_page.is_none(),
                "completed source page has a successor"
            );
            pins.completed_pages
                .get_mut(&peer)
                .expect("completed source checked")
                .expires = now + SOURCE_IDLE;
        }
        Ok(bytes)
    }

    pub fn pin(self: &Arc<Self>, root: Hash32) -> SnapshotLease {
        *self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stages
            .entry(root)
            .or_default() += 1;
        SnapshotLease {
            archive: Arc::clone(self),
            root,
        }
    }

    /// Registers existing content ownership without database work on the actor.
    pub fn pin_content(&self, reference: &ActionObjectRef, bytes: &Arc<[u8]>) {
        if reference.object_kind != ActionObjectKind::ExecutionSnapshot {
            return;
        }
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pins.content.retain(|_, values| {
            values.retain(|value| value.strong_count() > 0);
            !values.is_empty()
        });
        let values = pins.content.entry(reference.object_id).or_default();
        let weak = Arc::downgrade(bytes);
        if !values.iter().any(|value| value.ptr_eq(&weak)) {
            values.push(weak);
        }
    }

    /// Read and apply the ledger's bounded catalog under one serialization point.
    /// The loader must only access the ledger, never reenter the archive.
    pub fn refresh_catalog(&self, load: impl FnOnce() -> Result<Vec<Hash32>>) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ids = load()?;
        let transaction = inner.connection.transaction()?;
        transaction.execute("UPDATE objects SET retained=0 WHERE retained=1", [])?;
        for id in ids {
            transaction.execute(
                "UPDATE objects SET retained=1 WHERE id=?1",
                [id.as_bytes().as_slice()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Pins a ledger record's complete page chain before GC may run again.
    /// Response capacity was reserved outside this lock by the ledger handle.
    pub fn read_snapshot(
        self: &Arc<Self>,
        read: crate::ledger::ReservedSnapshotRead,
    ) -> Result<crate::LedgerReadResponse<Option<ArchivedSnapshot>>> {
        self.read_snapshot_with(|| Ok(read.read()?))
    }

    fn read_snapshot_with(
        self: &Arc<Self>,
        load: impl FnOnce()
            -> Result<crate::LedgerReadResponse<Option<store::CheckpointSnapshotRecord>>>,
    ) -> Result<crate::LedgerReadResponse<Option<ArchivedSnapshot>>> {
        let _guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let response = load()?;
        Ok(response.map(|record| {
            record.map(|record| ArchivedSnapshot {
                lease: self.pin(record.snapshot_id),
                record,
            })
        }))
    }

    fn insert(&self, id: Hash32, child: Option<Hash32>, bytes: Vec<u8>) -> Result<()> {
        self.insert_batch(&[ArchiveObject { id, child, bytes }])
    }

    fn insert_batch(&self, objects: &[ArchiveObject]) -> Result<()> {
        let bytes = objects
            .iter()
            .map(|object| object.bytes.len())
            .sum::<usize>();
        ensure!(
            objects.len() <= SNAPSHOT_WRITE_BATCH_PAGES && bytes <= SNAPSHOT_WRITE_BATCH_BYTES,
            "snapshot write batch exceeds staging capacity"
        );
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let charge = bytes as u64 + objects.len() as u64 * 96;
        if inner.bytes.saturating_add(charge) > inner.collect_at {
            self.collect_locked(&mut inner)?;
        }
        let transaction = inner.connection.transaction()?;
        let mut added = 0_u64;
        {
            let mut existing =
                transaction.prepare_cached("SELECT bytes FROM objects WHERE id=?1")?;
            let mut insert = transaction
                .prepare_cached("INSERT INTO objects(id,child,bytes) VALUES(?1,?2,?3)")?;
            for object in objects {
                let found: Option<Vec<u8>> = existing
                    .query_row([object.id.as_bytes().as_slice()], |row| row.get(0))
                    .optional()?;
                if let Some(found) = found {
                    ensure!(found == object.bytes, "snapshot object identity collision");
                } else {
                    insert.execute(params![
                        object.id.as_bytes().as_slice(),
                        object.child.map(|id| id.into_bytes().to_vec()),
                        &object.bytes
                    ])?;
                    added += object.bytes.len() as u64 + 96;
                }
            }
        }
        transaction.commit()?;
        inner.bytes = inner.bytes.saturating_add(added);
        Ok(())
    }

    /// Validates and atomically stores one bounded download batch.
    pub fn put_pages(&self, pages: Vec<(Hash32, Vec<u8>)>, maximum: usize) -> Result<()> {
        ensure!(
            pages.len() <= SNAPSHOT_WRITE_BATCH_PAGES
                && pages.iter().map(|(_, bytes)| bytes.len()).sum::<usize>()
                    <= SNAPSHOT_WRITE_BATCH_BYTES,
            "snapshot write batch exceeds staging capacity"
        );
        let mut objects = Vec::with_capacity(pages.len());
        for (id, bytes) in pages {
            let page: ExecutionSnapshotPage = types::strict_decode(&bytes, maximum)?;
            ensure!(
                crypto::execution_snapshot_page_id(&page)? == id,
                "snapshot page ID mismatch"
            );
            objects.push(ArchiveObject {
                id,
                child: page.next_page,
                bytes,
            });
        }
        self.insert_batch(&objects)
    }

    pub fn page(&self, id: Hash32) -> Result<Option<Vec<u8>>> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .connection
            .query_row(
                "SELECT bytes FROM objects WHERE id=?1",
                [id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    #[cfg(test)]
    pub fn put_page(
        &self,
        id: Hash32,
        canonical: &[u8],
        max_object_bytes: usize,
    ) -> Result<ExecutionSnapshotPage> {
        let page: ExecutionSnapshotPage = types::strict_decode(canonical, max_object_bytes)?;
        ensure!(
            crypto::execution_snapshot_page_id(&page)? == id,
            "snapshot page ID mismatch"
        );
        self.insert(id, page.next_page, canonical.to_vec())?;
        Ok(page)
    }

    pub fn publish(
        self: &Arc<Self>,
        manifest: &ExecutionSnapshotManifest,
    ) -> Result<ArchivedSnapshot> {
        let id = Hash32(crypto::execution_snapshot_manifest_id(manifest)?.into_bytes());
        let lease = self.pin(id);
        let bytes = types::strict_encode(manifest)?;
        self.insert(id, manifest.first_page, bytes.clone())?;
        Ok(ArchivedSnapshot {
            record: store::CheckpointSnapshotRecord {
                snapshot_id: id,
                anchor_block_id: manifest.anchor_block_id,
                height: manifest.height,
                state_root: manifest.state_root,
                canonical_bytes: bytes,
            },
            lease,
        })
    }

    pub fn materialize(
        self: &Arc<Self>,
        chain_id: types::ChainId,
        genesis_hash: Hash32,
        anchor_block_id: types::BlockId,
        height: u64,
        state: &StateSnapshot,
        max_object_bytes: usize,
    ) -> Result<ArchivedSnapshot> {
        ensure!(
            (state.account_count() as u64)
                .checked_mul(56)
                .is_some_and(|bytes| bytes <= self.max_bytes / 2),
            "snapshot exceeds local staging capacity"
        );
        // Borsh: optional successor (at most 33 bytes), vector length (4),
        // and fixed-width account records (32 + 16 + 8 bytes).
        let page_accounts = SNAPSHOT_PAGE_ACCOUNTS.min(max_object_bytes.saturating_sub(37) / 56);
        ensure!(
            page_accounts > 0,
            "snapshot page exceeds the configured object capacity"
        );
        let pages_per_batch = (SNAPSHOT_WRITE_BATCH_BYTES / (page_accounts * 56 + 37))
            .min(SNAPSHOT_WRITE_BATCH_PAGES);
        let mut accounts = state.try_iter_accounts(true);
        let mut next_page = None;
        let mut previous_lease = None;
        loop {
            let mut objects = Vec::with_capacity(pages_per_batch);
            for _ in 0..pages_per_batch {
                let mut page_accounts = accounts
                    .by_ref()
                    .take(page_accounts)
                    .map(|account| {
                        account.map(|(address, state)| StateSnapshotAccount {
                            address,
                            balance: state.balance,
                            next_nonce: state.next_nonce,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if page_accounts.is_empty() {
                    break;
                }
                page_accounts.reverse();
                let page = ExecutionSnapshotPage {
                    next_page,
                    accounts: page_accounts,
                };
                let bytes = types::strict_encode(&page)?;
                ensure!(
                    bytes.len() <= max_object_bytes,
                    "snapshot page exceeds max_sync_object_bytes"
                );
                let id = crypto::execution_snapshot_page_id(&page)?;
                objects.push(ArchiveObject {
                    id,
                    child: next_page,
                    bytes,
                });
                next_page = Some(id);
            }
            if objects.is_empty() {
                break;
            }
            let lease = self.pin(next_page.expect("nonempty batch has a root"));
            // Keep the prior committed chain pinned while GC cannot yet follow
            // the new batch's root. All new links become visible atomically.
            self.insert_batch(&objects)?;
            previous_lease = Some(lease);
        }
        let manifest = ExecutionSnapshotManifest {
            chain_id,
            genesis_hash,
            anchor_block_id,
            height,
            state_root: state.root(),
            account_count: u64::try_from(state.account_count())?,
            page_accounts: u16::try_from(page_accounts)?,
            first_page: next_page,
        };
        ensure!(
            types::strict_encode(&manifest)?.len() <= max_object_bytes,
            "snapshot manifest exceeds object limit"
        );
        let archived = self.publish(&manifest)?;
        drop(previous_lease);
        Ok(archived)
    }

    pub fn validate_capacity(&self, manifest: &ExecutionSnapshotManifest) -> Result<()> {
        ensure!(
            manifest
                .account_count
                .checked_mul(56)
                .is_some_and(|bytes| bytes <= self.max_bytes / 2),
            "snapshot exceeds local staging capacity"
        );
        Ok(())
    }

    /// Reconstructs a fresh version, checking every range, successor and leaf.
    /// The caller publishes it only through the existing final install gate.
    pub fn reconstruct(
        &self,
        manifest: &ExecutionSnapshotManifest,
        max_object_bytes: usize,
        storage: Option<Arc<StateStorage>>,
    ) -> Result<StateSnapshot> {
        types::Validate::validate(manifest)?;
        self.validate_capacity(manifest)?;
        let mut state = StateSnapshot::empty();
        if let Some(storage) = storage {
            state = state.backed_by(storage)?;
        }
        let mut cursor = PageCursor::new(manifest);
        while let Some(id) = cursor.next_page {
            let bytes = self.page(id)?.context("snapshot page is unavailable")?;
            let page: ExecutionSnapshotPage = types::strict_decode(&bytes, max_object_bytes)?;
            cursor.accept(id, &page)?;
            state = state.apply_batch(page.accounts.into_iter().map(|account| {
                (
                    account.address,
                    AccountState {
                        balance: account.balance,
                        next_nonce: account.next_nonce,
                    },
                )
            }))?;
        }
        cursor.finish()?;
        ensure!(
            state.root() == manifest.state_root,
            "snapshot state root differs from its pages"
        );
        Ok(state)
    }

    fn collect_locked(&self, inner: &mut ArchiveInner) -> Result<()> {
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pins.content.retain(|_, values| {
            values.retain(|value| value.strong_count() > 0);
            !values.is_empty()
        });
        pins.sources
            .retain(|_, pin| pin.expires > std::time::Instant::now());
        pins.completed_pages
            .retain(|_, page| page.expires > std::time::Instant::now());
        let roots = pins
            .stages
            .keys()
            .chain(pins.content.keys())
            .copied()
            .chain(pins.sources.values().map(|pin| pin.root))
            .chain(pins.completed_pages.values().map(|page| page.id))
            .collect::<Vec<_>>();
        let transaction = inner.connection.transaction()?;
        transaction.execute("DELETE FROM live_objects", [])?;
        transaction.execute(
            "INSERT INTO live_objects SELECT id FROM objects WHERE retained=1",
            [],
        )?;
        for id in roots {
            transaction.execute(
                "INSERT OR IGNORE INTO live_objects(id) VALUES(?1)",
                [id.as_bytes().as_slice()],
            )?;
        }
        // The recursive result is kept in SQLite, not an account-sized Rust set.
        transaction.execute("WITH RECURSIVE reachable(id) AS (
            SELECT id FROM live_objects UNION SELECT child FROM objects JOIN reachable USING(id) WHERE child IS NOT NULL
        ) INSERT OR IGNORE INTO live_objects SELECT id FROM reachable", [])?;
        transaction.execute(
            "DELETE FROM objects WHERE id NOT IN (SELECT id FROM live_objects)",
            [],
        )?;
        let bytes = transaction.query_row(
            "SELECT coalesce(sum(length(bytes)+96),0) FROM objects",
            [],
            |row| row.get(0),
        )?;
        transaction.commit()?;
        inner.bytes = bytes;
        inner.collect_at = bytes.saturating_add(self.max_bytes / 8);
        drop(pins);
        Ok(())
    }
}

pub(crate) struct PageCursor {
    pub next_page: Option<Hash32>,
    remaining: u64,
    previous_address: Option<types::Address32>,
    first: bool,
    page_accounts: u64,
}

impl PageCursor {
    pub fn new(manifest: &ExecutionSnapshotManifest) -> Self {
        Self {
            next_page: manifest.first_page,
            remaining: manifest.account_count,
            previous_address: None,
            first: true,
            page_accounts: u64::from(manifest.page_accounts),
        }
    }

    pub fn accept(&mut self, id: Hash32, page: &ExecutionSnapshotPage) -> Result<()> {
        ensure!(
            self.next_page == Some(id) && crypto::execution_snapshot_page_id(page)? == id,
            "unexpected snapshot page"
        );
        let expected = if self.first {
            (self.remaining.saturating_sub(1) % self.page_accounts) + 1
        } else {
            self.page_accounts
        };
        ensure!(
            page.accounts.len() as u64 == expected && expected <= self.remaining,
            "snapshot page range length mismatch"
        );
        ensure!(
            self.previous_address
                .is_none_or(|previous| previous < page.accounts[0].address),
            "snapshot ranges overlap or are reordered"
        );
        let remaining = self.remaining - expected;
        ensure!(
            (remaining == 0) == page.next_page.is_none(),
            "snapshot page chain length mismatch"
        );
        self.previous_address = page.accounts.last().map(|account| account.address);
        self.remaining = remaining;
        self.next_page = page.next_page;
        self.first = false;
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        ensure!(
            self.remaining == 0 && self.next_page.is_none(),
            "incomplete snapshot page chain"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
