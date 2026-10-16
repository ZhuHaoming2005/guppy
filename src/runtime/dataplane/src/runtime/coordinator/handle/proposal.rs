//! Proposal work outside the coordinator owner.

use super::{
    Arc, BlockId, CoordinatorCommand, CoordinatorHandle, Duration, ExecutionError, HostHandle,
    ParentReplayCapture, ParentReplayResult, ParentState, ProposalExecution, ProposalFollowup,
    ProposalPlan, ProposalResult, Result, SPECULATIVE_CACHE_FULL, TxId, anyhow, block_value,
    ensure,
};
use anyhow::Context;

impl CoordinatorHandle {
    pub(in crate::runtime) async fn build_proposal(
        &self,
        host: Option<HostHandle>,
        lifecycle_generation: u64,
        parent_block_id: BlockId,
        target_height: u64,
        max_tx_count: u32,
        max_block_bytes: u32,
    ) -> Result<ProposalResult> {
        let this = self.clone();
        tokio::spawn(async move {
            let started = this.mode.is_debug().then(std::time::Instant::now);
            let capture = async || {
                this.call_async(false, |reply| CoordinatorCommand::CaptureProposal {
                    lifecycle_generation,
                    parent_block_id,
                    target_height,
                    max_tx_count,
                    max_block_bytes,
                    reply,
                })
                .await
            };
            let mut plan = capture().await?;
            let _parent_execution = if plan.is_none() {
                let execution = match this
                    .ensure_parent(host.as_ref(), lifecycle_generation, parent_block_id, None)
                    .await?
                {
                    ParentReplayResult::Ready(execution) => execution,
                    ParentReplayResult::Retry => return Ok(ProposalResult::Retry),
                    ParentReplayResult::Unavailable => return Ok(ProposalResult::Retired),
                };
                plan = capture().await?;
                execution
            } else {
                None
            };
            let capture_us = started.map_or(0, |at| at.elapsed().as_micros());
            let cpu = this.clone();
            let execution_started = started.map(|_| std::time::Instant::now());
            let prepared =
                tokio::task::spawn_blocking(move || cpu.materialize_proposal(plan, || {}))
                    .await??;
            let execution_us = execution_started.map_or(0, |at| at.elapsed().as_micros());
            let install_started = started.map(|_| std::time::Instant::now());
            let result = this.install_proposal(host.as_ref(), prepared).await;
            if started.is_some() {
                tracing::debug!(target: "debug_diagnostics", event = "proposal_stages",
                target_height, ?parent_block_id, capture_us = %capture_us,
                execution_us = %execution_us, install_us = %install_started.map_or(0, |at| at.elapsed().as_micros()),
                total_us = %started.map_or(0, |at| at.elapsed().as_micros()));
            }
            result
        })
        .await?
    }

    pub(in crate::runtime) async fn proposal_followup(
        &self,
        followup: ProposalFollowup,
    ) -> Result<Option<TxId>> {
        self.call_async(false, |reply| CoordinatorCommand::ProposalFollowup {
            followup,
            reply,
        })
        .await
    }

    pub(super) fn materialize_proposal(
        &self,
        plan: Option<ProposalPlan>,
        before_execute: impl FnOnce(),
    ) -> Result<ProposalExecution> {
        let Some(plan) = plan else {
            return Ok(ProposalExecution::Complete(Box::new(
                ProposalResult::Retired,
            )));
        };
        before_execute();
        let execution_pool = self.consensus_verifier.execution_pool();
        let result = execution::build_block_from_indexed_verified_with_pool(
            plan.execution,
            &plan.parent,
            &plan.candidates,
            (plan.max_tx_count, plan.max_block_bytes),
            plan.allow_empty,
            &execution_pool,
            &plan.candidate_index,
        );
        let executed = match result {
            Ok(executed) => executed,
            Err(ExecutionError::NoExecutableTransactions) => {
                let followup = plan.followup;
                return Ok(ProposalExecution::Complete(Box::new(
                    ProposalResult::Unavailable(followup),
                )));
            }
            Err(error) => return Err(anyhow!(error.to_string())),
        };
        let plan = Arc::new(plan);
        let executed = Arc::new(executed);
        Ok(ProposalExecution::Ready { plan, executed })
    }

    pub(super) async fn install_proposal(
        &self,
        host: Option<&HostHandle>,
        prepared: ProposalExecution,
    ) -> Result<ProposalResult> {
        let ProposalExecution::Ready { plan, executed } = prepared else {
            let ProposalExecution::Complete(result) = prepared else {
                unreachable!()
            };
            return Ok(*result);
        };
        let mut reclaimed = false;
        loop {
            let result = self
                .call_async(false, |reply| CoordinatorCommand::InstallProposal {
                    plan: Arc::clone(&plan),
                    executed: Arc::clone(&executed),
                    reply,
                })
                .await;
            if !matches!(&result, Err(error) if error.to_string() == SPECULATIVE_CACHE_FULL) {
                return result;
            }
            if let Some(host) = host
                && !reclaimed
            {
                self.reclaim_speculative(host, plan.lifecycle_generation, 1)
                    .await?;
                reclaimed = true;
                continue;
            }
            // All entries may still be live. Leave room for validation and
            // delivery workers; retry demand instead of faulting or holding
            // this local-work lane indefinitely.
            let mut followup = plan.followup;
            followup.more_resident_after_ready = true;
            return Ok(ProposalResult::Unavailable(followup));
        }
    }

    pub(super) async fn reclaim_speculative(
        &self,
        host: &HostHandle,
        lifecycle_generation: u64,
        required: usize,
    ) -> Result<()> {
        let mut guard = host.guard_block_cache().await?;
        if guard.lifecycle_generation != lifecycle_generation {
            return Ok(());
        }
        let reclaimed = self
            .call_async(false, |reply| CoordinatorCommand::ReclaimSpeculative {
                lifecycle_generation,
                roots: std::mem::take(&mut guard.roots),
                required,
                reply,
            })
            .await?;
        drop(guard);
        if reclaimed == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }

    pub(in crate::runtime) fn ensure_parent_blocking(
        &self,
        host: Option<&HostHandle>,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Result<ParentReplayResult> {
        tokio::runtime::Handle::current().block_on(self.ensure_parent(
            host,
            lifecycle_generation,
            block_id,
            None,
        ))
    }

    pub(super) async fn ensure_parent(
        &self,
        host: Option<&HostHandle>,
        lifecycle_generation: u64,
        block_id: BlockId,
        validation: Option<(runtime_host::ActionTicket, &mut bool)>,
    ) -> Result<ParentReplayResult> {
        let capture = async || {
            self.call_async(false, |reply| CoordinatorCommand::CaptureParentReplay {
                lifecycle_generation,
                block_id,
                reply,
            })
            .await
        };
        let plan = match capture().await? {
            ParentReplayCapture::Ready(execution) => {
                return Ok(ParentReplayResult::Ready(execution));
            }
            ParentReplayCapture::Unavailable => return Ok(ParentReplayResult::Unavailable),
            ParentReplayCapture::Replay(plan) => plan,
        };
        let generation = plan.lifecycle_generation;
        // Retained parent bodies are available work. Local replay must hold
        // the same timed drain as execution of the requested child block.
        if let Some((ticket, available)) = validation
            && !*available
            && let Some(host) = host
        {
            host.validation_availability(ticket, true).await?;
            *available = true;
        }
        let cursor = plan.cursor;
        let cpu = self.clone();
        let executed = tokio::task::spawn_blocking(move || {
            let mut parent = plan.parent;
            let mut last = None;
            for block in plan.blocks {
                let bytes = if let Some(bytes) = &block.canonical_bytes {
                    Arc::clone(bytes)
                } else {
                    cpu.load_committed_block(block.value.block_id)?
                        .context("committed replay block is absent from the ledger")?
                };
                let prepared = cpu
                    .consensus_verifier
                    .prepare_canonical_block(block.value.block_id, bytes)?;
                let executed = cpu
                    .consensus_verifier
                    .execute_prepared_block(&parent, &prepared)?;
                ensure!(
                    block_value(&executed) == block.value
                        && executed.post_state().root() == block.state_root,
                    "replayed parent differs from its retained block"
                );
                parent = ParentState {
                    block_id: executed.block_id(),
                    height: executed.block().header.height,
                    state: executed.post_state().clone(),
                };
                last = Some(executed);
            }
            Ok::<_, anyhow::Error>(Arc::new(last.context("parent replay has no blocks")?))
        })
        .await?;
        let executed = match executed {
            Err(error)
                if matches!(
                    error.downcast_ref::<crate::LedgerSubmitError>(),
                    Some(crate::LedgerSubmitError::Overloaded)
                ) =>
            {
                return Ok(ParentReplayResult::Retry);
            }
            result => result?,
        };
        for attempt in 0..2 {
            let installed = self
                .call_async(false, |reply| CoordinatorCommand::InstallParentReplay {
                    lifecycle_generation: generation,
                    cursor,
                    executed: Arc::clone(&executed),
                    reply,
                })
                .await;
            match installed {
                Ok(true) => return Ok(ParentReplayResult::Ready(Some(executed))),
                Ok(false) => {
                    return Ok(match capture().await? {
                        ParentReplayCapture::Ready(execution) => {
                            ParentReplayResult::Ready(execution)
                        }
                        ParentReplayCapture::Unavailable => ParentReplayResult::Unavailable,
                        ParentReplayCapture::Replay(_) => ParentReplayResult::Retry,
                    });
                }
                Err(error) if error.to_string() == SPECULATIVE_CACHE_FULL => {}
                Err(error) => return Err(error),
            }
            let Some(host) = host.filter(|_| attempt == 0) else {
                return Ok(ParentReplayResult::Retry);
            };
            self.reclaim_speculative(host, lifecycle_generation, 1)
                .await?;
        }
        Ok(ParentReplayResult::Retry)
    }
}
