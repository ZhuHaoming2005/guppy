//! Content leases work outside the coordinator owner.

use super::{
    ActionObjectRef, Arc, CoordinatorCommand, CoordinatorHandle, HOST_BACKPRESSURE_RETRY_DELAY,
    Result, SharedContentAttachment, anyhow,
};

impl CoordinatorHandle {
    pub(in crate::runtime) async fn acquire_content(
        &self,
        lifecycle_generation: u64,
        attachments: Arc<[SharedContentAttachment]>,
        declared_refs: Arc<[ActionObjectRef]>,
    ) -> Result<Vec<ActionObjectRef>> {
        if attachments.is_empty() && declared_refs.is_empty() {
            return Ok(Vec::new());
        }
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
