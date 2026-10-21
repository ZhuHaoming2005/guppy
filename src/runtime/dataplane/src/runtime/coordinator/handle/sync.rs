//! Sync work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockSyncResolvePlan, BytePermit, CoordinatorCommand, CoordinatorHandle,
    ExecutedBlock, HostHandle, ImportedSyncObjects, ParentReplayResult, ParentState, PeerBlockPlan,
    Result, SPECULATIVE_CACHE_FULL, SyncObjectSelector, SyncResolvePlan, anyhow, bail, ensure,
    peer_input_charge, prepare_peer_blocks,
};
use anyhow::Context;
use types::Validate;

impl CoordinatorHandle {
    pub(super) fn load_committed_block(
        &self,
        block_id: types::BlockId,
    ) -> Result<Option<Arc<[u8]>>> {
        let mut objects = self.materialize_block_sync(BlockSyncResolvePlan {
            block_id,
            captured: None,
        })?;
        Ok(objects
            .pop()
            .map(|object| Arc::from(object.canonical_bytes)))
    }

    pub(in crate::runtime) async fn with_engine_protocol_object(
        &self,
        host: &HostHandle,
        lifecycle_generation: u64,
        selector: &SyncObjectSelector,
        objects: Vec<AvailableObject>,
    ) -> Result<Vec<AvailableObject>> {
        if !objects.is_empty() {
            return Ok(objects);
        }
        let SyncObjectSelector::ProtocolObject {
            protocol_object_kind,
            object_id,
        } = selector
        else {
            return Ok(objects);
        };
        let maximum = self
            .peer_max_object_bytes
            .min(self.peer_max_canonical_bytes);
        let _permit = self
            .peer_budget
            .try_acquire(maximum)
            .ok_or(crate::LedgerSubmitError::Overloaded)?;
        let Some(bytes) = host
            .public_protocol_object(
                lifecycle_generation,
                *protocol_object_kind,
                *object_id,
                maximum,
            )
            .await?
        else {
            return Ok(objects);
        };
        let kind = self
            .protocol_bundle
            .codec()
            .identify_protocol_object(*object_id, &bytes)?;
        ensure!(
            kind == *protocol_object_kind,
            "engine protocol object kind differs from selector"
        );
        Ok(vec![AvailableObject {
            object_ref: types::ActionObjectRef {
                object_kind: types::ActionObjectKind::ProtocolObject,
                object_id: *object_id,
            },
            canonical_bytes: bytes,
        }])
    }

    pub(in crate::runtime) async fn resolve_sync(
        &self,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
    ) -> Result<Vec<AvailableObject>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.resolve_sync_blocking(lifecycle_generation, selector, || {})
        })
        .await?
    }

    pub(in crate::runtime) async fn resolve_sync_request(
        &self,
        generation: u64,
        request: types::SyncRequestCore,
    ) -> Result<Vec<AvailableObject>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.resolve_sync_request_blocking(generation, request.selector.clone(), || {})
        })
        .await?
    }

    pub(in crate::runtime) fn resolve_sync_blocking(
        &self,
        generation: u64,
        selector: SyncObjectSelector,
        before_materialize: impl FnOnce(),
    ) -> Result<Vec<AvailableObject>> {
        self.resolve_sync_request_blocking(generation, selector, before_materialize)
    }

    fn resolve_sync_request_blocking(
        &self,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        before_materialize: impl FnOnce(),
    ) -> Result<Vec<AvailableObject>> {
        selector.validate()?;
        let plan = self.call(false, |reply| CoordinatorCommand::CaptureSync {
            lifecycle_generation,
            selector,
            reply,
        })?;
        before_materialize();
        match plan {
            SyncResolvePlan::Immediate(objects) => Ok(objects),
            SyncResolvePlan::Blocks(plan) => self.materialize_block_sync(plan),
        }
    }

    pub(in crate::runtime) fn materialize_block_sync(
        &self,
        plan: BlockSyncResolvePlan,
    ) -> Result<Vec<AvailableObject>> {
        let BlockSyncResolvePlan { block_id, captured } = plan;
        let canonical_bytes = if let Some(block) = captured {
            ensure!(
                block.value.block_id == block_id,
                "captured block sync differs from its selector"
            );
            block
                .canonical_bytes
                .context("captured block sync body is not resident")?
                .to_vec()
        } else {
            let mut response = self
                .ledger
                .try_load_sync_block(block_id, self.peer_max_canonical_bytes)?
                .wait()??;
            let Some(stored) = response.take() else {
                return Ok(Vec::new());
            };
            ensure!(
                stored.block_id == block_id
                    && stored.parent_block_id == stored.block.header.parent_block_id
                    && stored.height == stored.block.header.height
                    && stored.state_root == stored.block.header.state_root,
                "stored block sync projection differs from its block"
            );
            ensure!(
                crypto::block_id(&stored.block.header)? == block_id,
                "block sync object ID differs from its block"
            );
            types::strict_encode(&stored.block)?
        };
        ensure!(
            !canonical_bytes.is_empty() && canonical_bytes.len() <= self.peer_max_object_bytes,
            "block sync object exceeds max_sync_object_bytes"
        );
        ensure!(
            canonical_bytes.len() <= self.peer_max_canonical_bytes,
            "block sync response exceeds max_sync_session_bytes"
        );
        Ok(vec![AvailableObject {
            object_ref: super::super::regular_block_ref(block_id),
            canonical_bytes,
        }])
    }

    pub(in crate::runtime) async fn import_peer_sync(
        &self,
        host: Option<HostHandle>,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        objects: Vec<AvailableObject>,
    ) -> Result<ImportedSyncObjects> {
        let this = self.clone();
        if !matches!(selector, SyncObjectSelector::Block { .. }) {
            return tokio::task::spawn_blocking(move || {
                if let SyncObjectSelector::ProtocolObject {
                    protocol_object_kind,
                    object_id,
                } = &selector
                {
                    let [object] = objects.as_slice() else {
                        bail!("protocol SYNC must return one object");
                    };
                    ensure!(
                        object.object_ref.object_kind == types::ActionObjectKind::ProtocolObject
                            && object.object_ref.object_id == *object_id,
                        "peer protocol object does not match selector"
                    );
                    ensure!(
                        this.protocol_bundle
                            .codec()
                            .identify_protocol_object(*object_id, &object.canonical_bytes)?
                            == *protocol_object_kind,
                        "peer protocol object kind differs from selector"
                    );
                }
                this.call(false, |reply| CoordinatorCommand::ImportPeerObject {
                    lifecycle_generation,
                    selector,
                    objects,
                    reply,
                })
                .map(|objects| ImportedSyncObjects {
                    objects,
                    execution: None,
                })
            })
            .await?;
        }
        let permit = self.peer_block_input_permit(&objects)?;
        tokio::task::spawn_blocking(move || {
            let prepared = prepare_peer_blocks(selector, objects, permit)?;
            let _replayed_parent = match this.ensure_parent_blocking(
                host.as_ref(),
                lifecycle_generation,
                prepared.block.header.parent_block_id,
            )? {
                ParentReplayResult::Ready(execution) => execution,
                ParentReplayResult::Retry | ParentReplayResult::Unavailable => None,
            };
            let mut plan = this.call(false, |reply| CoordinatorCommand::CapturePeerBlocks {
                lifecycle_generation,
                prepared,
                reply,
            })?;
            let objects = std::mem::take(&mut plan.objects);
            let mut parent = plan.base_parent.clone();
            let mut staged_parent_first = Vec::with_capacity(plan.decoded_parent_first.len());
            for (claimed_block_id, block) in std::mem::take(&mut plan.decoded_parent_first) {
                let executed = this
                    .consensus_verifier
                    .execute_and_validate_block(&parent, claimed_block_id, block)
                    .map_err(|error| anyhow!(error.to_string()))?;
                parent = ParentState {
                    block_id: executed.block_id(),
                    height: executed.block().header.height,
                    state: executed.post_state().clone(),
                };
                staged_parent_first.push(Arc::new(executed));
            }
            let execution = this
                .install_peer_execution_blocking(
                    host.as_ref(),
                    &Arc::new(plan),
                    &staged_parent_first,
                )?
                .context("peer block parent changed during validation")?;
            Ok(ImportedSyncObjects {
                objects,
                execution: Some(execution),
            })
        })
        .await?
    }

    pub(super) fn peer_block_input_permit(
        &self,
        objects: &[AvailableObject],
    ) -> Result<BytePermit> {
        let canonical_bytes = objects.iter().try_fold(0_usize, |total, object| {
            ensure!(
                object.canonical_bytes.len() <= self.peer_max_object_bytes,
                "peer block exceeds max_sync_object_bytes"
            );
            total
                .checked_add(object.canonical_bytes.len())
                .context("peer block response byte charge overflow")
        })?;
        ensure!(
            canonical_bytes <= self.peer_max_canonical_bytes,
            "peer block response exceeds the sync-session byte limit"
        );
        self.peer_budget
            .try_acquire(peer_input_charge(objects)?)
            .context("peer block preparation byte budget is full")
    }

    pub(in crate::runtime) async fn import_block_content(
        &self,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        objects: Vec<AvailableObject>,
    ) -> Result<Vec<AvailableObject>> {
        let permit = self.peer_block_input_permit(&objects)?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let page = prepare_peer_blocks(selector, objects, permit)?;
            let prepared = vec![
                this.consensus_verifier
                    .prepare_block_content(page.block_id, page.block)
                    .map_err(|error| anyhow!(error.to_string()))?,
            ];
            this.call(false, |reply| CoordinatorCommand::CachePeerBlockContent {
                lifecycle_generation,
                prepared,
                reply,
            })?;
            Ok(page.objects)
        })
        .await?
    }

    pub(super) fn install_peer_execution_blocking(
        &self,
        host: Option<&HostHandle>,
        plan: &Arc<PeerBlockPlan>,
        staged_parent_first: &[Arc<ExecutedBlock>],
    ) -> Result<Option<Arc<ExecutedBlock>>> {
        tokio::runtime::Handle::current().block_on(self.install_peer_execution(
            host,
            plan,
            staged_parent_first,
        ))
    }

    pub(super) async fn install_peer_execution(
        &self,
        host: Option<&HostHandle>,
        plan: &Arc<PeerBlockPlan>,
        staged_parent_first: &[Arc<ExecutedBlock>],
    ) -> Result<Option<Arc<ExecutedBlock>>> {
        let mut reclaimed = false;
        loop {
            let result = self
                .call_async(false, |reply| CoordinatorCommand::InstallPeerBlocks {
                    plan: Arc::clone(plan),
                    staged_parent_first: staged_parent_first.to_vec(),
                    reply,
                })
                .await;
            if !matches!(&result, Err(error) if error.to_string() == SPECULATIVE_CACHE_FULL) {
                return result;
            }
            let Some(host) = host else {
                return result;
            };
            if reclaimed {
                return result;
            }
            self.reclaim_speculative(host, plan.lifecycle_generation, staged_parent_first.len())
                .await?;
            reclaimed = true;
        }
    }
}
