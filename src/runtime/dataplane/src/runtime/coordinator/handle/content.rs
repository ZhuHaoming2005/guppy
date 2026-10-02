//! Content work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockId, CoordinatorCommand, CoordinatorHandle, Result,
    SyncObjectSelector,
};
use anyhow::Context;
use types::Validate;

impl CoordinatorHandle {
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
            let (mut block_id, stop, limit) = match selector {
                SyncObjectSelector::Block { block_id } => (block_id, None, 1),
                SyncObjectSelector::BlockAncestry {
                    head_block_id,
                    stop_block_id_exclusive,
                    max_blocks,
                } => (head_block_id, stop_block_id_exclusive, max_blocks as usize),
                _ => return Ok(Vec::new()),
            };
            let mut objects = Vec::new();
            let mut total_bytes = 0_usize;
            for _ in 0..limit {
                let Some(bytes) =
                    this.call(true, |reply| CoordinatorCommand::CachedBlockContent {
                        lifecycle_generation,
                        block_id,
                        reply,
                    })?
                else {
                    return Ok(Vec::new());
                };
                total_bytes = total_bytes
                    .checked_add(bytes.len())
                    .context("cached SYNC byte overflow")?;
                if total_bytes > this.peer_max_canonical_bytes {
                    return Ok(Vec::new());
                }
                let block: types::FullBlock =
                    types::strict_decode(&bytes, this.peer_max_object_bytes)?;
                objects.push(AvailableObject {
                    object_ref: super::super::regular_block_ref(block_id),
                    canonical_bytes: bytes.as_ref().to_vec(),
                });
                block_id = block.header.parent_block_id;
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
            this.call(true, |reply| CoordinatorCommand::CacheBlockContent {
                lifecycle_generation,
                prepared,
                reply,
            })
            .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }
}
