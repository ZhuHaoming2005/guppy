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
        let lifecycle_generation = ticket.lifecycle_generation;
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
            BlockValidationCapture::Finalized => {
                // A different completion may already have delivered this
                // exact block and retired its speculative parent. Only an
                // authoritative finalized row can replace replay here.
                let request = self.ledger.try_load_recent_chain_page(
                    value.height,
                    None,
                    1,
                    self.max_chain_page_bytes,
                );
                if matches!(&request, Err(crate::LedgerSubmitError::Overloaded)) {
                    return Ok(BlockValidationResult::Unavailable);
                }
                let stored = request?.wait_async().await??;
                return Ok(match stored.first() {
                    Some(block)
                        if block.block_id == value.block_id
                            && block.parent_block_id == value.parent_block_id
                            && block.height == value.height =>
                    {
                        BlockValidationResult::Valid {
                            block_value: value,
                            execution: None,
                        }
                    }
                    Some(block) if block.height == value.height => BlockValidationResult::Invalid,
                    _ => BlockValidationResult::Unavailable,
                });
            }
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
        let Some(permit) = self.peer_budget.try_acquire(
            bytes
                .len()
                .checked_add(std::mem::size_of::<AvailableObject>())
                .context("validation block byte charge overflow")?,
        ) else {
            return Ok(BlockValidationResult::Unavailable);
        };
        let cpu = self.clone();
        if !*available {
            host.validation_availability(ticket, true).await?;
            *available = true;
        }
        let execution_parent = parent.clone();
        let execution_value = value.clone();
        let executed =
            tokio::task::spawn_blocking(move || -> Result<Option<execution::ExecutedBlock>> {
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
                let Ok(block) =
                    types::strict_decode::<types::FullBlock>(&bytes, cpu.peer_max_object_bytes)
                else {
                    return Ok(None);
                };
                if block.header.parent_block_id != execution_value.parent_block_id
                    || block.header.height != execution_value.height
                {
                    return Ok(None);
                }
                match cpu.consensus_verifier.execute_and_validate_block(
                    &execution_parent,
                    execution_value.block_id,
                    block,
                ) {
                    Ok(executed) => Ok(Some(executed)),
                    Err(error @ execution::ExecutionError::State(_)) => Err(error.into()),
                    Err(_) => Ok(None),
                }
            })
            .await??;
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
