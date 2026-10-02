//! Cooperative collection: each transaction visits at most one bounded page.

use super::{Hash32, NodeRecord, StateError, StateStorage, StorageInner, storage_error};
use rusqlite::{OptionalExtension, params};
use std::sync::{PoisonError, mpsc::TrySendError};

const GC_BATCH_NODES: usize = 64;

impl StateStorage {
    pub(super) fn collect_if_needed(&self) -> Result<(), StateError> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(error) = &inner.collection_error {
            return Err(storage_error(error));
        }
        if inner.inserted_bytes < inner.gc_at || inner.collecting {
            return Ok(());
        }
        // Coalesce requests without waiting for a full collection.
        match self.collection_requests.try_send(()) {
            Ok(()) | Err(TrySendError::Full(())) => Ok(()),
            Err(TrySendError::Disconnected(())) => Err(storage_error("state collector stopped")),
        }
    }

    // The separate collection lock serializes collectors, never readers or
    // writers. The callback runs only with the shared storage lock released.
    pub(super) fn collect_batches(
        &self,
        mut between_batches: impl FnMut(),
    ) -> Result<(), StateError> {
        let result = self.run_collection(&mut between_batches);
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .collecting = false;
        result
    }

    fn run_collection(&self, between_batches: &mut impl FnMut()) -> Result<(), StateError> {
        loop {
            let removed = self
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .connection
                .execute(
                    "DELETE FROM live_nodes WHERE key IN (SELECT key FROM live_nodes LIMIT ?1)",
                    [GC_BATCH_NODES],
                )
                .map_err(storage_error)?;
            if removed == 0 {
                break;
            }
            between_batches();
        }
        let roots = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.collecting = true;
            // Roots dropped during this cycle remain marked until the next one.
            inner.roots.keys().copied().collect::<Vec<_>>()
        };
        for batch in roots.chunks(GC_BATCH_NODES) {
            {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let transaction = inner.connection.transaction().map_err(storage_error)?;
                {
                    let mut insert = transaction
                        .prepare("INSERT OR IGNORE INTO live_nodes(key) VALUES(?1)")
                        .map_err(storage_error)?;
                    for key in batch {
                        insert
                            .execute([key.as_bytes().as_slice()])
                            .map_err(storage_error)?;
                    }
                }
                transaction.commit().map_err(storage_error)?;
            }
            between_batches();
        }
        let mut cursor = None;
        loop {
            {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                // Persist queues new roots in the same transaction as their
                // bodies. Finish their marking before another sweep page.
                if !mark_batch(&mut inner)? && !sweep_batch(&mut inner, &mut cursor)? {
                    inner.gc_at = inner.inserted_bytes.saturating_add(inner.gc_step);
                    return Ok(());
                }
            }
            between_batches();
        }
    }
}

fn mark_batch(inner: &mut StorageInner) -> Result<bool, StateError> {
    let transaction = inner.connection.transaction().map_err(storage_error)?;
    let keys = {
        let mut pending = transaction
            .prepare("SELECT key FROM live_nodes WHERE visited=0 ORDER BY key LIMIT ?1")
            .map_err(storage_error)?;
        pending
            .query_map([GC_BATCH_NODES], |row| row.get::<_, Vec<u8>>(0))
            .map_err(storage_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage_error)?
    };
    if keys.is_empty() {
        return Ok(false);
    }
    {
        let mut read = transaction
            .prepare("SELECT body FROM nodes WHERE key=?1")
            .map_err(storage_error)?;
        let mut mark = transaction
            .prepare("UPDATE live_nodes SET visited=1 WHERE key=?1")
            .map_err(storage_error)?;
        let mut queue = transaction
            .prepare("INSERT OR IGNORE INTO live_nodes(key) VALUES(?1)")
            .map_err(storage_error)?;
        for key in keys {
            let bytes: Option<Vec<u8>> = read
                .query_row([&key], |row| row.get(0))
                .optional()
                .map_err(storage_error)?;
            let bytes = bytes.ok_or_else(|| storage_error("live state root is missing"))?;
            if crypto::domain_hash("runtime/state-node", &bytes)?
                .as_bytes()
                .as_slice()
                != key
            {
                return Err(storage_error("state node changed during collection"));
            }
            if let NodeRecord::Branch { left, right, .. } =
                borsh::from_slice(&bytes).map_err(storage_error)?
            {
                queue
                    .execute([left.key.as_bytes().as_slice()])
                    .map_err(storage_error)?;
                queue
                    .execute([right.key.as_bytes().as_slice()])
                    .map_err(storage_error)?;
            }
            mark.execute([&key]).map_err(storage_error)?;
        }
    }
    transaction.commit().map_err(storage_error)?;
    Ok(true)
}

fn sweep_batch(inner: &mut StorageInner, cursor: &mut Option<Vec<u8>>) -> Result<bool, StateError> {
    let transaction = inner.connection.transaction().map_err(storage_error)?;
    let rows = {
        // Distinct first/next queries keep subsequent pages as indexed seeks.
        let sql = if cursor.is_some() {
            "SELECT n.key,length(n.body)+64,l.key IS NOT NULL FROM nodes n LEFT JOIN live_nodes l ON l.key=n.key WHERE n.key>?1 ORDER BY n.key LIMIT ?2"
        } else {
            "SELECT n.key,length(n.body)+64,l.key IS NOT NULL FROM nodes n LEFT JOIN live_nodes l ON l.key=n.key WHERE ?1 IS NULL ORDER BY n.key LIMIT ?2"
        };
        let mut read = transaction.prepare(sql).map_err(storage_error)?;
        read.query_map(params![cursor.as_deref(), GC_BATCH_NODES], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, u64>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })
        .map_err(storage_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage_error)?
    };
    let Some((last, _, _)) = rows.last() else {
        return Ok(false);
    };
    let next = last.clone();
    let mut deleted = Vec::new();
    let mut reclaimed = 0_u64;
    {
        let mut remove = transaction
            .prepare("DELETE FROM nodes WHERE key=?1")
            .map_err(storage_error)?;
        for (key, bytes, live) in rows {
            if !live {
                let id = Hash32(key.as_slice().try_into().map_err(storage_error)?);
                remove.execute([&key]).map_err(storage_error)?;
                deleted.push(id);
                reclaimed = reclaimed.saturating_add(bytes);
            }
        }
    }
    transaction.commit().map_err(storage_error)?;
    for key in deleted {
        if let Some((age, _)) = inner.cache.remove(&key) {
            inner.cache_order.remove(&age);
        }
    }
    inner.inserted_bytes = inner.inserted_bytes.saturating_sub(reclaimed);
    *cursor = Some(next);
    Ok(true)
}
