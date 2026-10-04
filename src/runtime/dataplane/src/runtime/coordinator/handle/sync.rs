//! Sync work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockSyncResolvePlan, BytePermit, CheckpointSnapshotRecord,
    CoordinatorCommand, CoordinatorHandle, ExecutedBlock, ExecutionSnapshotResolvePlan, HostHandle,
    ImportedSyncObjects, ParentReplayResult, ParentState, PeerBlockPlan, Result,
    SPECULATIVE_CACHE_FULL, SyncObjectSelector, SyncResolvePlan, anyhow, bail,
    checkpoint_snapshot_object, ensure, materialize_block_sync_objects, peer_input_charge,
    prepare_peer_blocks,
};
use anyhow::Context;
use types::Validate;

impl CoordinatorHandle {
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
            this.resolve_sync_request_blocking(
                generation,
                request.selector.clone(),
                Some(&request),
                || {},
            )
        })
        .await?
    }

    pub(in crate::runtime) fn resolve_sync_blocking(
        &self,
        generation: u64,
        selector: SyncObjectSelector,
        before_materialize: impl FnOnce(),
    ) -> Result<Vec<AvailableObject>> {
        self.resolve_sync_request_blocking(generation, selector, None, before_materialize)
    }

    fn resolve_sync_request_blocking(
        &self,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        request: Option<&types::SyncRequestCore>,
        before_materialize: impl FnOnce(),
    ) -> Result<Vec<AvailableObject>> {
        selector.validate()?;
        if let SyncObjectSelector::ContentObject {
            content_object_kind: 9,
            object_id,
        } = selector
        {
            let bytes = if let Some(request) = request {
                self.snapshot_archive()?.serve_page(
                    request,
                    object_id,
                    self.peer_max_object_bytes,
                )?
            } else {
                let Some(bytes) = self.snapshot_archive()?.page(object_id)? else {
                    return Ok(Vec::new());
                };
                bytes
            };
            return Ok(vec![AvailableObject {
                object_ref: types::ActionObjectRef {
                    object_kind: types::ActionObjectKind::ExecutionSnapshotPage,
                    object_id,
                },
                canonical_bytes: bytes,
            }]);
        }
        let archive_selector = match &selector {
            SyncObjectSelector::ProtocolObject {
                protocol_object_kind,
                object_id,
            } => Some((*protocol_object_kind, *object_id)),
            _ => None,
        };
        let plan = self.call(false, |reply| CoordinatorCommand::CaptureSync {
            lifecycle_generation,
            selector,
            reply,
        })?;
        before_materialize();
        match plan {
            SyncResolvePlan::Immediate(objects) => {
                if !objects.is_empty() {
                    return Ok(objects);
                }
                if let Some((protocol_object_kind, object_id)) = archive_selector {
                    let mut response = self
                        .ledger
                        .try_load_public_protocol_object(
                            object_id,
                            self.peer_max_object_bytes
                                .min(self.peer_max_canonical_bytes),
                        )?
                        .wait()??;
                    let Some(bytes) = response.take() else {
                        return Ok(Vec::new());
                    };
                    let kind = self
                        .protocol_bundle
                        .codec()
                        .identify_protocol_object(object_id, &bytes)?;
                    ensure!(
                        kind == protocol_object_kind,
                        "archived protocol object kind differs from selector"
                    );
                    return Ok(vec![AvailableObject {
                        object_ref: types::ActionObjectRef {
                            object_kind: types::ActionObjectKind::ProtocolObject,
                            object_id,
                        },
                        canonical_bytes: bytes,
                    }]);
                }
                Ok(objects)
            }
            SyncResolvePlan::Blocks(plan) => self.materialize_block_sync(plan),
            SyncResolvePlan::ExecutionSnapshot(plan) => {
                self.materialize_execution_snapshot_sync(&plan, request)
            }
        }
    }

    pub(in crate::runtime) fn materialize_block_sync(
        &self,
        plan: BlockSyncResolvePlan,
    ) -> Result<Vec<AvailableObject>> {
        let BlockSyncResolvePlan {
            selector,
            captured_head_first,
            durable_head,
            durable_max_blocks,
        } = plan;
        let stop_block_id_exclusive = match &selector {
            SyncObjectSelector::Block { .. } => None,
            SyncObjectSelector::BlockAncestry {
                stop_block_id_exclusive,
                ..
            } => *stop_block_id_exclusive,
            _ => bail!("block sync plan has a non-block selector"),
        };
        let captured_bytes = captured_head_first
            .iter()
            .try_fold(0_usize, |total, block| {
                total
                    .checked_add(block.canonical_bytes.len())
                    .ok_or_else(|| "captured block sync byte charge overflowed".to_owned())
            })
            .map_err(anyhow::Error::msg)?;
        let durable_response_bytes = self
            .peer_max_canonical_bytes
            .checked_sub(captured_bytes)
            .context("captured blocks exceed max_sync_session_bytes")?;
        let stored = if let Some(head_block_id) = durable_head {
            Some(
                self.ledger
                    .try_load_block_ancestry(
                        head_block_id,
                        stop_block_id_exclusive,
                        durable_max_blocks,
                        durable_response_bytes,
                    )?
                    .wait()??,
            )
        } else {
            None
        };
        let stored_head_first = stored
            .as_ref()
            .map_or(&[][..], |response| response.as_slice());
        materialize_block_sync_objects(
            &selector,
            &captured_head_first,
            stored_head_first,
            self.peer_max_object_bytes,
            self.peer_max_canonical_bytes,
        )
        .map_err(anyhow::Error::msg)
    }

    pub(in crate::runtime) fn materialize_execution_snapshot_sync(
        &self,
        plan: &ExecutionSnapshotResolvePlan,
        request: Option<&types::SyncRequestCore>,
    ) -> Result<Vec<AvailableObject>> {
        let read = self.ledger.reserve_checkpoint_snapshot_read_by_anchor(
            plan.anchor_block_id,
            plan.height,
            plan.state_root,
            self.peer_max_object_bytes,
        );
        let mut stored = self.snapshot_archive()?.read_snapshot(read)?;
        if let Some(crate::snapshots::ArchivedSnapshot {
            record,
            lease: _lease,
        }) = stored.take()
        {
            ensure!(
                record.anchor_block_id == plan.anchor_block_id
                    && record.height == plan.height
                    && record.state_root == plan.state_root,
                "stored execution snapshot differs from its requested anchor"
            );
            let object = plan
                .codec
                .validate_snapshot_record(record)
                .map_err(anyhow::Error::msg)?;
            self.retain_source_manifest(request, &object)?;
            return Ok(vec![object]);
        }
        let Some(state) = &plan.captured_state else {
            return Ok(Vec::new());
        };
        let archived = plan
            .codec
            .materialize_snapshot_record(plan.anchor_block_id, plan.height, state)
            .map_err(anyhow::Error::msg)?;
        let crate::snapshots::ArchivedSnapshot {
            record,
            lease: _lease,
        } = archived;
        ensure!(
            record.anchor_block_id == plan.anchor_block_id
                && record.height == plan.height
                && record.state_root == plan.state_root,
            "materialized execution snapshot differs from its requested anchor"
        );
        let record = self
            .store_checkpoint_snapshot_blocking(record, plan.max_retained_snapshots)
            .map_err(|error| anyhow!(error.to_string()))?;
        let object = checkpoint_snapshot_object(record);
        self.retain_source_manifest(request, &object)?;
        Ok(vec![object])
    }

    fn retain_source_manifest(
        &self,
        request: Option<&types::SyncRequestCore>,
        object: &AvailableObject,
    ) -> Result<()> {
        if let Some(request) = request {
            let manifest = crate::snapshots::decode_manifest(
                &object.object_ref,
                &object.canonical_bytes,
                request.scope.chain_id,
                request.scope.genesis_hash,
                self.peer_max_object_bytes,
            )?;
            self.snapshot_archive()?.serve_manifest(
                request,
                object.object_ref.object_id,
                &manifest,
            )?;
        }
        Ok(())
    }

    pub(in crate::runtime) async fn import_peer_sync(
        &self,
        host: Option<HostHandle>,
        lifecycle_generation: u64,
        selector: SyncObjectSelector,
        objects: Vec<AvailableObject>,
    ) -> Result<ImportedSyncObjects> {
        if matches!(selector, SyncObjectSelector::BlockAncestry { .. }) {
            return self
                .import_block_content(lifecycle_generation, selector, objects)
                .await
                .map(|objects| ImportedSyncObjects {
                    objects,
                    execution: None,
                });
        }
        let this = self.clone();
        if matches!(selector, SyncObjectSelector::ExecutionSnapshot { .. }) {
            let permit = self
                .peer_budget
                .try_acquire(peer_input_charge(&objects)?)
                .context("peer snapshot preparation byte budget is full")?;
            return tokio::task::spawn_blocking(move || {
                let _permit = permit;
                ensure!(objects.len() == 1, "snapshot SYNC must return one object");
                let plan = this.call(false, |reply| CoordinatorCommand::CaptureSync {
                    lifecycle_generation,
                    selector,
                    reply,
                })?;
                let SyncResolvePlan::ExecutionSnapshot(plan) = plan else {
                    bail!("snapshot SYNC captured a non-snapshot plan");
                };
                let object = objects.into_iter().next().expect("snapshot count checked");
                object.object_ref.validate()?;
                let manifest = plan
                    .codec
                    .validate_snapshot_object(
                        &object,
                        plan.anchor_block_id,
                        plan.height,
                        plan.state_root,
                    )
                    .map_err(anyhow::Error::msg)?;
                // Peer data is fully checked before it enters the durable catalog.
                plan.codec.archive.reconstruct(
                    &manifest,
                    plan.codec.max_object_bytes,
                    plan.codec.storage.clone(),
                )?;
                let _archived = this.snapshot_archive()?.publish(&manifest)?;
                let record = this.store_checkpoint_snapshot_blocking(
                    CheckpointSnapshotRecord {
                        snapshot_id: object.object_ref.object_id,
                        anchor_block_id: plan.anchor_block_id,
                        height: plan.height,
                        state_root: plan.state_root,
                        canonical_bytes: object.canonical_bytes,
                    },
                    plan.max_retained_snapshots,
                )?;
                let object = checkpoint_snapshot_object(record);
                this.call(false, |reply| CoordinatorCommand::PublishSnapshotExport {
                    lifecycle_generation,
                    object: object.clone(),
                    reply,
                })?;
                Ok(ImportedSyncObjects {
                    objects: vec![object],
                    execution: None,
                })
            })
            .await?;
        }
        if !matches!(
            selector,
            SyncObjectSelector::Block { .. } | SyncObjectSelector::BlockAncestry { .. }
        ) {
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
            let prepared = prepare_peer_blocks(this.genesis_block_id, selector, objects, permit)?;
            let _replayed_parent = if let Some((_, first)) = prepared.decoded_head_first.last() {
                match this.ensure_parent_blocking(
                    host.as_ref(),
                    lifecycle_generation,
                    first.header.parent_block_id,
                )? {
                    ParentReplayResult::Ready(execution) => execution,
                    ParentReplayResult::Retry | ParentReplayResult::Unavailable => None,
                }
            } else {
                None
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
            let page = prepare_peer_blocks(this.genesis_block_id, selector, objects, permit)?;
            let prepared = page
                .decoded_head_first
                .into_iter()
                .map(|(block_id, block)| {
                    this.consensus_verifier
                        .prepare_block_content(block_id, block)
                        .map_err(|error| anyhow!(error.to_string()))
                })
                .collect::<Result<Vec<_>>>()?;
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
                .with_protocol_write_async(async || {
                    self.call_async(false, |reply| CoordinatorCommand::InstallPeerBlocks {
                        plan: Arc::clone(plan),
                        staged_parent_first: staged_parent_first.to_vec(),
                        reply,
                    })
                    .await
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
