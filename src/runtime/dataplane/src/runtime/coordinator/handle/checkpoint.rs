//! Checkpoint work outside the coordinator owner.

use super::{
    ActionObjectRef, Arc, AvailableObject, CheckpointSnapshotRecord, CheckpointStateInstall,
    CoordinatorCommand, CoordinatorHandle, Hash32, Head, HistoricalLedgerRange,
    MaterializedSnapshotExport, MaterializedSnapshotInstall, Result, SnapshotExportPlan,
    SnapshotExportResult, SnapshotInstallPlan, WorkSubject, anyhow, checkpoint_snapshot_object,
};

impl CoordinatorHandle {
    pub(crate) fn snapshot_archive(&self) -> Result<&Arc<crate::snapshots::SnapshotArchive>> {
        self.snapshot_archive
            .as_ref()
            .ok_or_else(|| anyhow!("account snapshots are disabled"))
    }

    pub(super) fn refresh_snapshot_catalog(&self) -> Result<()> {
        self.snapshot_archive()?
            .refresh_catalog(|| Ok(self.ledger.checkpoint_snapshot_ids()?))
    }

    pub(super) fn store_checkpoint_snapshot_blocking(
        &self,
        record: CheckpointSnapshotRecord,
        max_retained: usize,
    ) -> Result<CheckpointSnapshotRecord> {
        let record = self
            .ledger
            .store_checkpoint_snapshot_blocking(record, max_retained)?;
        self.refresh_snapshot_catalog()?;
        Ok(record)
    }

    pub(in crate::runtime) async fn export_snapshot(
        &self,
        lifecycle_generation: u64,
        range: HistoricalLedgerRange,
        expected_snapshot_id: Option<Hash32>,
    ) -> Result<SnapshotExportResult> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.export_snapshot_blocking(lifecycle_generation, range, expected_snapshot_id, || {})
        })
        .await?
    }

    pub(in crate::runtime) fn export_snapshot_blocking(
        &self,
        lifecycle_generation: u64,
        range: HistoricalLedgerRange,
        expected_snapshot_id: Option<Hash32>,
        before_materialize: impl FnOnce(),
    ) -> Result<SnapshotExportResult> {
        let plan = self.call(false, |reply| CoordinatorCommand::CaptureSnapshotExport {
            lifecycle_generation,
            range,
            expected_snapshot_id,
            reply,
        })?;
        before_materialize();
        match self.materialize_snapshot_export(&plan)? {
            MaterializedSnapshotExport::Ready {
                lifecycle_generation,
                object,
                read_guard,
                archive_lease,
            } => {
                let installed =
                    self.call(false, |reply| CoordinatorCommand::PublishSnapshotExport {
                        lifecycle_generation,
                        object,
                        reply,
                    });
                drop(read_guard);
                drop(archive_lease);
                installed
            }
            MaterializedSnapshotExport::SourceUnavailable => {
                Ok(SnapshotExportResult::SourceUnavailable)
            }
            MaterializedSnapshotExport::Overloaded => Ok(SnapshotExportResult::Overloaded),
        }
    }

    pub(in crate::runtime) fn materialize_snapshot_export(
        &self,
        plan: &SnapshotExportPlan,
    ) -> Result<MaterializedSnapshotExport> {
        if plan.range.end_anchor.genesis_hash != plan.codec.genesis_hash {
            return Ok(MaterializedSnapshotExport::SourceUnavailable);
        }
        let read = if let Some(snapshot_id) = plan.expected_snapshot_id {
            self.ledger
                .reserve_checkpoint_snapshot_read(snapshot_id, self.peer_max_object_bytes)
        } else {
            self.ledger.reserve_checkpoint_snapshot_read_by_anchor(
                plan.range.end_anchor.block_id,
                plan.range.end_anchor.height,
                plan.range.end_anchor.state_root,
                self.peer_max_object_bytes,
            )
        };
        let mut stored = self.snapshot_archive()?.read_snapshot(read)?;
        if let Some(crate::snapshots::ArchivedSnapshot { record, lease }) = stored.take() {
            let Some(object) = Self::validated_snapshot_export_object(plan, record)? else {
                return Ok(MaterializedSnapshotExport::SourceUnavailable);
            };
            return Ok(MaterializedSnapshotExport::Ready {
                lifecycle_generation: plan.lifecycle_generation,
                archive_lease: lease,
                object,
                read_guard: Some(stored.map(drop)),
            });
        }
        let Some(state) = plan.captured_state.as_ref() else {
            return Ok(MaterializedSnapshotExport::SourceUnavailable);
        };
        if state.root() != plan.range.end_anchor.state_root {
            return Ok(MaterializedSnapshotExport::SourceUnavailable);
        }
        let archived = match plan.codec.materialize_snapshot_record(
            plan.range.end_anchor.block_id,
            plan.range.end_anchor.height,
            state,
        ) {
            Ok(record) => record,
            Err(error)
                if error.contains("exceeds the configured object capacity")
                    || error.contains("local staging capacity") =>
            {
                return Ok(MaterializedSnapshotExport::Overloaded);
            }
            Err(error) => return Err(anyhow::Error::msg(error)),
        };
        let crate::snapshots::ArchivedSnapshot { record, lease } = archived;
        if plan
            .expected_snapshot_id
            .is_some_and(|snapshot_id| snapshot_id != record.snapshot_id)
        {
            return Ok(MaterializedSnapshotExport::SourceUnavailable);
        }
        let record = self
            .store_checkpoint_snapshot_blocking(record, plan.max_retained_snapshots)
            .map_err(|error| anyhow!(error.to_string()))?;
        Ok(MaterializedSnapshotExport::Ready {
            lifecycle_generation: plan.lifecycle_generation,
            object: checkpoint_snapshot_object(record),
            read_guard: None,
            archive_lease: lease,
        })
    }

    pub(in crate::runtime) fn validated_snapshot_export_object(
        plan: &SnapshotExportPlan,
        record: CheckpointSnapshotRecord,
    ) -> Result<Option<AvailableObject>> {
        if record.anchor_block_id != plan.range.end_anchor.block_id
            || record.height != plan.range.end_anchor.height
            || record.state_root != plan.range.end_anchor.state_root
            || plan
                .expected_snapshot_id
                .is_some_and(|snapshot_id| snapshot_id != record.snapshot_id)
        {
            return Ok(None);
        }
        let object = plan
            .codec
            .validate_snapshot_record(record)
            .map_err(anyhow::Error::msg)?;
        Ok(Some(object))
    }

    pub(in crate::runtime) async fn materialize_snapshot_install(
        &self,
        lifecycle_generation: u64,
        snapshot_ref: ActionObjectRef,
        last_contiguous_slot: u64,
        subject: WorkSubject,
        supplied_bytes: Option<Arc<[u8]>>,
    ) -> Result<Option<MaterializedSnapshotInstall>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.materialize_snapshot_install_blocking(
                lifecycle_generation,
                snapshot_ref,
                last_contiguous_slot,
                subject,
                supplied_bytes,
                || {},
            )
        })
        .await?
    }

    pub(in crate::runtime) async fn commit_snapshot_install(
        &self,
        materialized: MaterializedSnapshotInstall,
    ) -> Result<bool> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.commit_snapshot_install_blocking(materialized, || {})
        })
        .await?
    }

    pub(in crate::runtime) fn materialize_snapshot_install_blocking(
        &self,
        lifecycle_generation: u64,
        snapshot_ref: ActionObjectRef,
        last_contiguous_slot: u64,
        subject: WorkSubject,
        supplied_bytes: Option<Arc<[u8]>>,
        before_materialize: impl FnOnce(),
    ) -> Result<Option<MaterializedSnapshotInstall>> {
        let Some(plan) = self.call(false, |reply| CoordinatorCommand::CaptureSnapshotInstall {
            lifecycle_generation,
            snapshot_ref,
            last_contiguous_slot,
            subject,
            reply,
        })?
        else {
            return Ok(None);
        };
        before_materialize();
        self.materialize_snapshot_install_plan(&plan, supplied_bytes)
    }

    pub(in crate::runtime) fn materialize_snapshot_install_plan(
        &self,
        plan: &SnapshotInstallPlan,
        supplied_bytes: Option<Arc<[u8]>>,
    ) -> Result<Option<MaterializedSnapshotInstall>> {
        let mut stored_bytes = None;
        let (canonical_bytes, archive_lease) =
            if let Some(bytes) = supplied_bytes.or(plan.cached_bytes.clone()) {
                (
                    bytes,
                    self.snapshot_archive()?.pin(plan.snapshot_ref.object_id),
                )
            } else {
                let read = self.ledger.reserve_checkpoint_snapshot_read(
                    plan.snapshot_ref.object_id,
                    self.peer_max_object_bytes,
                );
                let mut response = self.snapshot_archive()?.read_snapshot(read)?;
                let Some(archived) = response.take() else {
                    return Ok(None);
                };
                stored_bytes = Some(response.map(drop));
                (Arc::from(archived.record.canonical_bytes), archived.lease)
            };
        let Ok((snapshot, state)) = plan
            .codec
            .decode_snapshot_bytes(&plan.snapshot_ref, canonical_bytes.as_ref())
        else {
            return Ok(None);
        };
        if snapshot.anchor_block_id != plan.anchor_block_id
            || snapshot.height > plan.last_contiguous_slot
            || plan.last_contiguous_slot < plan.stamp.cursor.last_contiguous_slot
            || snapshot.height < plan.stamp.cursor.head.height
            || (snapshot.height == plan.stamp.cursor.head.height
                && (snapshot.anchor_block_id != plan.stamp.cursor.head.block_id
                    || snapshot.state_root != plan.stamp.cursor.head.state_root))
        {
            return Ok(None);
        }
        let target = Head {
            height: snapshot.height,
            block_id: snapshot.anchor_block_id,
            state_root: snapshot.state_root,
        };
        let install = CheckpointStateInstall {
            expected: plan.stamp.cursor,
            target,
            last_contiguous_slot: plan.last_contiguous_slot,
            state: state.clone(),
            snapshot: CheckpointSnapshotRecord {
                snapshot_id: plan.snapshot_ref.object_id,
                anchor_block_id: snapshot.anchor_block_id,
                height: snapshot.height,
                state_root: snapshot.state_root,
                canonical_bytes: canonical_bytes.as_ref().to_vec(),
            },
            max_retained_snapshots: plan.max_retained_snapshots,
        };
        Ok(Some(MaterializedSnapshotInstall {
            stamp: plan.stamp,
            snapshot_id: plan.snapshot_ref.object_id,
            target,
            last_contiguous_slot: plan.last_contiguous_slot,
            canonical_bytes,
            state,
            install,
            archive_lease,
            read_guard: stored_bytes,
        }))
    }

    pub(in crate::runtime) fn commit_snapshot_install_blocking(
        &self,
        materialized: MaterializedSnapshotInstall,
        before_store_install: impl FnOnce(),
    ) -> Result<bool> {
        let MaterializedSnapshotInstall {
            stamp,
            snapshot_id,
            target,
            last_contiguous_slot,
            canonical_bytes,
            state,
            install,
            archive_lease,
            read_guard,
        } = materialized;
        let Some(authorization) = self.call(false, |reply| {
            CoordinatorCommand::AuthorizeSnapshotInstall {
                stamp,
                snapshot_id,
                target,
                last_contiguous_slot,
                canonical_bytes: Arc::clone(&canonical_bytes),
                reply,
            }
        })?
        else {
            return Ok(false);
        };
        before_store_install();
        let cursor = match self.ledger.install_checkpoint_blocking(install) {
            Ok(cursor) => cursor,
            Err(error) => {
                let _ = self.call(false, |reply| CoordinatorCommand::CancelSnapshotInstall {
                    authorization,
                    reply,
                });
                return Err(anyhow!(error.to_string()));
            }
        };
        let completed = self.call(false, |reply| CoordinatorCommand::CompleteSnapshotInstall {
            authorization,
            cursor,
            state,
            reply,
        });
        self.refresh_snapshot_catalog()?;
        drop(read_guard);
        drop(archive_lease);
        completed
    }
}
