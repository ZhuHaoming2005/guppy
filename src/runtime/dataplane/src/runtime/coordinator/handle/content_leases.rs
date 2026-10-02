//! Content leases work outside the coordinator owner.

use super::{
    ActionObjectRef, Arc, CoordinatorCommand, CoordinatorHandle, HOST_BACKPRESSURE_RETRY_DELAY,
    Result, SharedContentAttachment, anyhow, ensure,
};
use anyhow::Context;

impl CoordinatorHandle {
    pub(in crate::runtime) async fn acquire_content(
        &self,
        lifecycle_generation: u64,
        mut attachments: Arc<[SharedContentAttachment]>,
        declared_refs: Arc<[ActionObjectRef]>,
    ) -> Result<Vec<ActionObjectRef>> {
        if attachments.is_empty() && declared_refs.is_empty() {
            return Ok(Vec::new());
        }
        // Keep loaded bytes charged until the cache takes ownership. A full
        // cache retries only the short pin operation, never SQLite or hashing.
        let mut snapshot_reads = Vec::new();
        loop {
            let available = Arc::clone(&attachments);
            let declared_refs = Arc::clone(&declared_refs);
            let result = self
                .call_async(false, |reply| CoordinatorCommand::IngestContent {
                    lifecycle_generation,
                    attachments: available,
                    declared_refs,
                    reply,
                })
                .await;
            match result {
                Ok(super::super::ContentAcquisition::Acquired(leased_refs)) => {
                    return Ok(leased_refs);
                }
                Ok(super::super::ContentAcquisition::Backpressured) => {
                    tokio::time::sleep(HOST_BACKPRESSURE_RETRY_DELAY).await;
                }
                Ok(super::super::ContentAcquisition::MissingSnapshots { codec, refs }) => {
                    let ledger = self.ledger.clone();
                    let (loaded, reads) = tokio::task::spawn_blocking(move || {
                        let mut loaded = Vec::new();
                        let mut reads = Vec::new();
                        for object_ref in refs {
                            let read = ledger.reserve_checkpoint_snapshot_read(
                                object_ref.object_id,
                                codec.max_object_bytes,
                            );
                            let mut response = codec.archive.read_snapshot(read)?;
                            let archived = response
                                .take()
                                .context("declared checkpoint snapshot is unavailable")?;
                            let crate::snapshots::ArchivedSnapshot {
                                record,
                                lease: _archive_lease,
                            } = archived;
                            let object = codec
                                .validate_snapshot_record(record)
                                .map_err(anyhow::Error::msg)?;
                            ensure!(
                                object.object_ref == object_ref,
                                "declared checkpoint snapshot reference changed"
                            );
                            let bytes: Arc<[u8]> = Arc::from(object.canonical_bytes);
                            codec.archive.pin_content(&object_ref, &bytes);
                            loaded.push(SharedContentAttachment {
                                object_kind: object_ref.object_kind,
                                object_id: object_ref.object_id,
                                canonical_bytes: bytes,
                            });
                            reads.push(response.map(drop));
                        }
                        Ok::<_, anyhow::Error>((loaded, reads))
                    })
                    .await??;
                    let mut available = attachments.to_vec();
                    available.extend(loaded);
                    attachments = available.into();
                    snapshot_reads.extend(reads);
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(in crate::runtime) async fn release_content(
        &self,
        lifecycle_generation: u64,
        leased_refs: Vec<ActionObjectRef>,
    ) -> Result<()> {
        if leased_refs.is_empty() {
            return Ok(());
        }
        let command = CoordinatorCommand::ReleaseContent {
            lifecycle_generation,
            leased_refs,
        };
        match self.sender.try_send(command) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(command)) => {
                let sender = self.sender.clone();
                tokio::spawn(async move { sender.send(command).await })
                    .await
                    .map_err(|error| anyhow!("content release enqueue failed: {error}"))?
                    .map_err(|_| anyhow!("data-plane coordinator is closed"))
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err(anyhow!("data-plane coordinator is closed"))
            }
        }
    }
}
