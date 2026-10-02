//! Content work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockId, CoordinatorCommand, CoordinatorHandle, Result,
    SyncObjectSelector, SyncResolvePlan,
};
use anyhow::{Context, ensure};
use types::Validate;

pub(in crate::runtime::coordinator) struct CachedPreparedBlock {
    pub(in crate::runtime::coordinator) block: execution::PreparedBlock,
    lifecycle_generation: u64,
    _permit: super::super::BytePermit,
}

impl CoordinatorHandle {
    pub(in crate::runtime::coordinator) fn cached_prepared_block(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Option<Arc<CachedPreparedBlock>> {
        self.prepared_block
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|cached| {
                cached.lifecycle_generation == lifecycle_generation
                    && cached.block.block_id() == block_id
            })
            .cloned()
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
        // ponytail: one recent block; use a bounded LRU if concurrent proposals churn it.
        *cached = None;
        if let Some(permit) = self.read_cache_budget.try_acquire(charge) {
            *cached = Some(Arc::new(CachedPreparedBlock {
                block,
                lifecycle_generation,
                _permit: permit,
            }));
        }
    }

    pub(in crate::runtime) async fn cached_block_content(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Result<Option<Arc<[u8]>>> {
        self.call_async(true, |reply| CoordinatorCommand::CachedBlockContent {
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
                    (block.canonical_bytes, Some(block.value.parent_block_id))
                } else {
                    let Some(bytes) =
                        this.call(true, |reply| CoordinatorCommand::CachedBlockContent {
                            lifecycle_generation,
                            block_id,
                            reply,
                        })?
                    else {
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
    pub(in crate::runtime) async fn cache_sidecar(
        &self,
        lifecycle_generation: u64,
        sidecar: runtime_transport::ProtocolContentSidecar,
    ) -> bool {
        if sidecar.object_ref.object_kind != types::ActionObjectKind::RegularBlock
            || sidecar.canonical_bytes.is_empty()
            || sidecar.canonical_bytes.len() > self.peer_max_object_bytes
        {
            return false;
        }
        let Ok(worker) = Arc::clone(&self.sidecar_workers).try_acquire_owned() else {
            return false;
        };
        let Some(bytes) = self.peer_budget.try_acquire(sidecar.canonical_bytes.len()) else {
            return false;
        };
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let (_worker, _bytes) = (worker, bytes);
            let Ok(block) =
                types::strict_decode(&sidecar.canonical_bytes, this.peer_max_object_bytes)
            else {
                return false;
            };
            let Ok(prepared) = this
                .consensus_verifier
                .prepare_block_content(BlockId(sidecar.object_ref.object_id.0), block)
            else {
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
        })
        .await
        .unwrap_or(false)
    }
}
