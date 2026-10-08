//! Validation work outside the coordinator owner.

use super::{
    Arc, AvailableObject, BlockValidationCapture, BlockValidationResult, BlockValue,
    CoordinatorCommand, CoordinatorHandle, HostHandle, ParentReplayResult, ParentStamp,
    PeerBlockPlan, Result, SPECULATIVE_CACHE_FULL, SyncObjectSelector, ensure,
};
use anyhow::Context;
use runtime_host::ActionTicket;

impl CoordinatorHandle {
    pub(in crate::runtime) async fn execute_block_validation(
        &self,
        host: HostHandle,
        ticket: ActionTicket,
        value: BlockValue,
        supplied_bytes: Option<Arc<[u8]>>,
        mut available: bool,
    ) -> Result<BlockValidationResult> {
        let this = self.clone();
        tokio::spawn(async move {
            let result = this
                .execute_block_validation_attempt(
                    &host,
                    ticket,
                    value,
                    supplied_bytes,
                    &mut available,
                )
                .await;
            if available
                && matches!(
                    result,
                    Ok(BlockValidationResult::MissingContent | BlockValidationResult::Unavailable)
                )
            {
                host.validation_availability(ticket, false).await?;
            }
            result
        })
        .await?
    }

    async fn execute_block_validation_attempt(
        &self,
        host: &HostHandle,
        ticket: ActionTicket,
        value: BlockValue,
        supplied_bytes: Option<Arc<[u8]>>,
        available: &mut bool,
    ) -> Result<BlockValidationResult> {
        let started = self.mode.is_debug().then(std::time::Instant::now);
        let lifecycle_generation = ticket.lifecycle_generation;
        // Preparation is registered before protocol dispatch. Keep validation
        // available while joining it instead of fetching content already here.
        self.wait_for_sidecar(lifecycle_generation, value.block_id)
            .await;
        let capture = async || {
            self.call_async(false, |reply| CoordinatorCommand::CaptureBlockValidation {
                lifecycle_generation,
                value: value.clone(),
                reply,
            })
            .await
        };
        let mut captured = capture().await?;
        let _replayed_parent = if matches!(
            captured,
            BlockValidationCapture::Complete(BlockValidationResult::Unavailable)
        ) {
            match self
                .ensure_parent(
                    Some(host),
                    lifecycle_generation,
                    value.parent_block_id,
                    Some((ticket, available)),
                )
                .await?
            {
                ParentReplayResult::Ready(execution) => {
                    captured = capture().await?;
                    execution
                }
                ParentReplayResult::Retry | ParentReplayResult::Unavailable => {
                    return Ok(BlockValidationResult::Unavailable);
                }
            }
        } else {
            None
        };
        let (parent, parent_execution, cached_bytes) = match captured {
            BlockValidationCapture::Complete(result) => return Ok(result),
            BlockValidationCapture::Execute {
                parent,
                parent_execution,
                canonical_bytes,
            } => (parent, parent_execution, canonical_bytes),
        };
        let prepared = self.cached_prepared_block(lifecycle_generation, value.block_id);
        let Some(bytes) = supplied_bytes.or(cached_bytes).or_else(|| {
            prepared
                .as_ref()
                .map(|cached| cached.block.canonical_block_bytes())
        }) else {
            return Ok(BlockValidationResult::MissingContent);
        };
        ensure!(
            bytes.len() <= self.peer_max_object_bytes,
            "validation block exceeds max_sync_object_bytes"
        );
        if !*available {
            host.validation_availability(ticket, true).await?;
            *available = true;
        }
        // Distinct protocol actions may validate the same public block. Recheck
        // installed execution after joining its owner, but complete each ticket.
        let lock = self.validation_execution_lock(lifecycle_generation, value.block_id);
        let _execution = lock.lock().await;
        if !host.validation_is_live(ticket).await? {
            return Ok(BlockValidationResult::Retired);
        }
        if let BlockValidationCapture::Complete(result) = capture().await? {
            return Ok(result);
        }
        let Some(permit) = self.peer_budget.try_acquire(
            bytes
                .len()
                .checked_add(std::mem::size_of::<AvailableObject>())
                .context("validation block byte charge overflow")?,
        ) else {
            return Ok(BlockValidationResult::Unavailable);
        };
        let cpu = self.clone();
        let prepare_us = started.map_or(0, |at| at.elapsed().as_micros());
        let execution_started = started.map(|_| std::time::Instant::now());
        let execution_parent = parent.clone();
        let execution_value = value.clone();
        let executed =
            tokio::task::spawn_blocking(move || -> Result<Option<execution::ExecutedBlock>> {
                #[cfg(test)]
                {
                    cpu.prepared_block.lock().unwrap().validation_jobs_started += 1;
                }
                if let Some(prepared) = prepared
                    && prepared.block.canonical_block_bytes().as_ref() == bytes.as_ref()
                {
                    if prepared.block.block().header.parent_block_id
                        != execution_value.parent_block_id
                        || prepared.block.block().header.height != execution_value.height
                    {
                        return Ok(None);
                    }
                    return match cpu
                        .consensus_verifier
                        .execute_prepared_block(&execution_parent, &prepared.block)
                    {
                        Ok(executed) => Ok(Some(executed)),
                        Err(error @ execution::ExecutionError::State(_)) => Err(error.into()),
                        Err(_) => Ok(None),
                    };
                }
                let Ok(prepared) = cpu
                    .consensus_verifier
                    .prepare_canonical_block(execution_value.block_id, bytes)
                else {
                    return Ok(None);
                };
                let block = prepared.block();
                if block.header.parent_block_id != execution_value.parent_block_id
                    || block.header.height != execution_value.height
                {
                    return Ok(None);
                }
                match cpu
                    .consensus_verifier
                    .execute_prepared_block(&execution_parent, &prepared)
                {
                    Ok(executed) => Ok(Some(executed)),
                    Err(error @ execution::ExecutionError::State(_)) => Err(error.into()),
                    Err(_) => Ok(None),
                }
            })
            .await??;
        if started.is_some() {
            tracing::debug!(target: "debug_diagnostics", event = "validation_stages",
            block_id = ?value.block_id, height = value.height,
            prepare_us = %prepare_us, execution_us = %execution_started.map_or(0, |at| at.elapsed().as_micros()),
            total_us = %started.map_or(0, |at| at.elapsed().as_micros()), valid = executed.is_some());
        }
        let Some(executed) = executed else {
            return Ok(BlockValidationResult::Invalid);
        };
        let plan = Arc::new(PeerBlockPlan {
            _parent_execution: parent_execution,
            lifecycle_generation,
            base_stamp: ParentStamp::from_parent(&parent),
            base_parent: parent,
            selector: SyncObjectSelector::Block {
                block_id: value.block_id,
            },
            objects: Vec::new(),
            pending_block_ids: vec![value.block_id],
            decoded_parent_first: Vec::new(),
            _byte_permit: permit,
        });
        match self
            .install_peer_execution(Some(host), &plan, &[Arc::new(executed)])
            .await
        {
            Ok(Some(execution)) => Ok(BlockValidationResult::Valid {
                block_value: value,
                execution: Some(execution),
            }),
            Ok(None) => Ok(BlockValidationResult::Unavailable),
            Err(error) if error.to_string() == SPECULATIVE_CACHE_FULL => {
                Ok(BlockValidationResult::Unavailable)
            }
            Err(error) => Err(error),
        }
    }
}
