//! Content work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockId, CoordinatorCommand, CoordinatorHandle, Result,
    SyncObjectSelector, SyncResolvePlan,
};
use anyhow::{Context, ensure};
use types::Validate;

#[derive(Default)]
pub(in crate::runtime::coordinator) struct PreparedBlockCache {
    pub(in crate::runtime::coordinator) blocks:
        std::collections::VecDeque<Arc<CachedPreparedBlock>>,
    pending: std::collections::BTreeMap<(u64, BlockId), Vec<PendingSidecar>>,
    fetches: std::collections::BTreeMap<(u64, BlockId), std::sync::Weak<tokio::sync::Mutex<()>>>,
    executions: std::collections::BTreeMap<(u64, BlockId), std::sync::Weak<tokio::sync::Mutex<()>>>,
    #[cfg(test)]
    pub(in crate::runtime::coordinator) validation_jobs_started: usize,
}

fn block_lock(
    locks: &mut std::collections::BTreeMap<(u64, BlockId), std::sync::Weak<tokio::sync::Mutex<()>>>,
    generation: u64,
    block_id: BlockId,
) -> Arc<tokio::sync::Mutex<()>> {
    locks.retain(|_, lock| lock.strong_count() != 0);
    if let Some(lock) = locks
        .get(&(generation, block_id))
        .and_then(std::sync::Weak::upgrade)
    {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert((generation, block_id), Arc::downgrade(&lock));
    lock
}

struct PendingSidecar {
    canonical_bytes: Arc<[u8]>,
    completion: tokio::sync::watch::Receiver<()>,
}

// A sender closes on success, rejection, or unwind. Waiters never depend on
// the ingress caller remaining alive, and an abandoned job cannot poison a key.
struct PreparingBlock {
    cache: Arc<std::sync::Mutex<PreparedBlockCache>>,
    key: (u64, BlockId),
    canonical_bytes: Arc<[u8]>,
    resources: Option<(
        tokio::sync::OwnedSemaphorePermit,
        super::super::BytePermit,
        Option<runtime_host::PendingIngress>,
    )>,
    _completion: tokio::sync::watch::Sender<()>,
}

impl Drop for PreparingBlock {
    fn drop(&mut self) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Release and retire under the same lock as registration: completion
        // exposes free bytes, and pending keys cannot outgrow the worker bound.
        let pending = cache
            .pending
            .get_mut(&self.key)
            .expect("registered sidecar");
        pending.retain(|job| !Arc::ptr_eq(&job.canonical_bytes, &self.canonical_bytes));
        if pending.is_empty() {
            cache.pending.remove(&self.key);
        }
        drop(self.resources.take());
    }
}

pub(in crate::runtime::coordinator) struct CachedPreparedBlock {
    pub(in crate::runtime::coordinator) block: execution::PreparedBlock,
    lifecycle_generation: u64,
    _permit: super::super::BytePermit,
}

impl CoordinatorHandle {
    pub(in crate::runtime) fn validation_fetch_lock(
        &self,
        generation: u64,
        block_id: BlockId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut cache = self
            .prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        block_lock(&mut cache.fetches, generation, block_id)
    }

    pub(in crate::runtime::coordinator) fn validation_execution_lock(
        &self,
        generation: u64,
        block_id: BlockId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut cache = self
            .prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        block_lock(&mut cache.executions, generation, block_id)
    }

    pub(in crate::runtime::coordinator) fn cached_prepared_block(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Option<Arc<CachedPreparedBlock>> {
        let mut cache = self
            .prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = cache.blocks.iter().position(|cached| {
            cached.lifecycle_generation == lifecycle_generation
                && cached.block.block_id() == block_id
        })?;
        let block = cache.blocks.remove(index)?;
        cache.blocks.push_back(Arc::clone(&block));
        Some(block)
    }

    pub(in crate::runtime::coordinator) fn remember_prepared_block(
        &self,
        lifecycle_generation: u64,
        block: execution::PreparedBlock,
    ) {
        let charge = block
            .retained_cache_bytes()
            .saturating_add(std::mem::size_of::<CachedPreparedBlock>())
            .saturating_add(2 * std::mem::size_of::<usize>());
        let mut cached = self
            .prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cached.blocks.retain(|entry| {
            entry.lifecycle_generation == lifecycle_generation
                && entry.block.block_id() != block.block_id()
        });
        // Match the bounded validation window; bytes remain charged while any
        // executing validation holds an evicted entry.
        while cached.blocks.len() >= 8 {
            cached.blocks.pop_front();
        }
        loop {
            if let Some(permit) = self.read_cache_budget.try_acquire(charge) {
                cached.blocks.push_back(Arc::new(CachedPreparedBlock {
                    block,
                    lifecycle_generation,
                    _permit: permit,
                }));
                break;
            }
            if cached.blocks.pop_front().is_none() {
                break;
            }
        }
    }

    pub(in crate::runtime) async fn wait_for_sidecar(&self, generation: u64, block_id: BlockId) {
        loop {
            let pending = {
                let cache = self
                    .prepared_block
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(pending) = cache.pending.get(&(generation, block_id)) else {
                    return;
                };
                pending
                    .iter()
                    .map(|job| job.completion.clone())
                    .collect::<Vec<_>>()
            };
            for mut completion in pending {
                let _ = completion.changed().await;
            }
            // Another variant may have arrived while earlier jobs were running.
        }
    }

    pub(in crate::runtime) async fn cached_block_content(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Result<Option<Arc<[u8]>>> {
        // Validation must wait for queue capacity instead of failing the worker.
        self.call_async(false, |reply| CoordinatorCommand::CachedBlockContent {
            lifecycle_generation,
            block_id,
            reply,
        })
        .await
    }

    pub(in crate::runtime) async fn cached_sync_blocks(
        &self,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
    ) -> Result<Vec<AvailableObject>> {
        selector.validate()?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let (mut block_id, stop, limit) = match &selector {
                SyncObjectSelector::Block { block_id } => (*block_id, None, 1),
                SyncObjectSelector::BlockAncestry {
                    head_block_id,
                    stop_block_id_exclusive,
                    max_blocks,
                } => (
                    *head_block_id,
                    *stop_block_id_exclusive,
                    *max_blocks as usize,
                ),
                _ => return Ok(Vec::new()),
            };
            // Capture executed ancestry once; its immutable metadata already
            // binds the canonical bytes. Opaque cached bodies still need decoding.
            let mut capture_selector = selector;
            if let SyncObjectSelector::BlockAncestry { max_blocks, .. } = &mut capture_selector {
                // Bound Arc handles even for an arbitrarily large requested count.
                // One extra minimum-sized block detects an over-budget response;
                // the ordinary loop still checks the full original request.
                let minimum = usize::try_from(types::CANONICAL_BLOCK_HEADER_BYTES)? + 4;
                *max_blocks = (*max_blocks).min(
                    u32::try_from(this.peer_max_canonical_bytes / minimum + 1).unwrap_or(u32::MAX),
                );
            }
            let SyncResolvePlan::Blocks(plan) =
                this.call(true, |reply| CoordinatorCommand::CaptureSync {
                    lifecycle_generation,
                    selector: capture_selector,
                    reply,
                })?
            else {
                return Ok(Vec::new());
            };
            let mut retained = plan.captured_head_first.into_iter();
            let mut objects = Vec::new();
            let mut total_bytes = 0_usize;
            for _ in 0..limit {
                if Some(block_id) == stop {
                    break;
                }
                let (bytes, parent) = if let Some(block) = retained.next() {
                    (
                        block
                            .canonical_bytes
                            .context("captured block sync body is not resident")?,
                        Some(block.value.parent_block_id),
                    )
                } else {
                    let cached =
                        this.call(true, |reply| CoordinatorCommand::CachedBlockContent {
                            lifecycle_generation,
                            block_id,
                            reply,
                        })?;
                    let bytes = match cached {
                        Some(bytes) => Some(bytes),
                        None => this.load_committed_block(block_id)?,
                    };
                    let Some(bytes) = bytes else {
                        return Ok(Vec::new());
                    };
                    (bytes, None)
                };
                total_bytes = total_bytes
                    .checked_add(bytes.len())
                    .context("cached SYNC byte overflow")?;
                if total_bytes > this.peer_max_canonical_bytes {
                    return Ok(Vec::new());
                }
                ensure!(
                    bytes.len() <= this.peer_max_object_bytes,
                    "cached block exceeds max_sync_object_bytes"
                );
                let parent = if let Some(parent) = parent {
                    parent
                } else {
                    let block: types::FullBlock =
                        types::strict_decode(&bytes, this.peer_max_object_bytes)?;
                    block.header.parent_block_id
                };
                objects.push(AvailableObject {
                    object_ref: super::super::regular_block_ref(block_id),
                    canonical_bytes: bytes.as_ref().to_vec(),
                });
                block_id = parent;
                if Some(block_id) == stop || block_id == this.genesis_block_id {
                    break;
                }
            }
            Ok(objects)
        })
        .await?
    }

    // Optional data must never wait for cache space or occupy an unbounded CPU queue.
    pub(in crate::runtime) fn start_sidecar(
        &self,
        lifecycle_generation: u64,
        sidecar: runtime_transport::ProtocolContentSidecar,
        ingress: Option<runtime_host::PendingIngress>,
    ) -> bool {
        if sidecar.object_ref.object_kind != types::ActionObjectKind::RegularBlock
            || sidecar.canonical_bytes.is_empty()
            || sidecar.canonical_bytes.len() > self.peer_max_object_bytes
        {
            return false;
        }
        let key = (
            lifecycle_generation,
            BlockId(sidecar.object_ref.object_id.0),
        );
        let mut cache = self
            .prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = cache
            .blocks
            .iter()
            .find(|entry| entry.lifecycle_generation == key.0 && entry.block.block_id() == key.1)
        {
            return cached.block.canonical_block_bytes().as_ref()
                == sidecar.canonical_bytes.as_ref();
        }
        // The claimed block ID is untrusted until preparation succeeds. Only
        // identical bytes may share work; variants use separate bounded slots.
        if cache.pending.get(&key).is_some_and(|pending| {
            pending
                .iter()
                .any(|job| job.canonical_bytes == sidecar.canonical_bytes)
        }) {
            return true;
        }
        let Ok(worker) = Arc::clone(&self.sidecar_workers).try_acquire_owned() else {
            return false;
        };
        let Some(bytes) = self.peer_budget.try_acquire(sidecar.canonical_bytes.len()) else {
            return false;
        };
        let (completion, pending) = tokio::sync::watch::channel(());
        cache.pending.entry(key).or_default().push(PendingSidecar {
            canonical_bytes: Arc::clone(&sidecar.canonical_bytes),
            completion: pending,
        });
        let preparing = PreparingBlock {
            cache: Arc::clone(&self.prepared_block),
            key,
            canonical_bytes: Arc::clone(&sidecar.canonical_bytes),
            resources: Some((worker, bytes, ingress)),
            _completion: completion,
        };
        drop(cache);
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let _preparing = preparing;
            let Ok(prepared) = this.consensus_verifier.prepare_canonical_block(
                BlockId(sidecar.object_ref.object_id.0),
                sidecar.canonical_bytes,
            ) else {
                return false;
            };
            let accepted = this
                .call(true, |reply| CoordinatorCommand::CacheBlockContent {
                    lifecycle_generation,
                    prepared: prepared.clone(),
                    reply,
                })
                .unwrap_or(false);
            if accepted {
                this.remember_prepared_block(lifecycle_generation, prepared);
            }
            accepted
        });
        true
    }
}
