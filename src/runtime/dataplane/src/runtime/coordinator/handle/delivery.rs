//! Delivery work outside the coordinator owner.

#[cfg(feature = "performance")]
use super::CommittedBlockMeasurement;
#[cfg(feature = "performance")]
use super::Instant;
use super::{
    Address32, BTreeMap, CoordinatorCommand, CoordinatorHandle, DeliveryIntent, DeliveryResult,
    ExecutedBlock, FinalizationPlan, FinalizationUpdate, FinalizedBatch, LedgerFinalization, Nonce,
    ParentState, PreparedFinalization, Result, VecDeque, ensure, prepare_finalization,
};

impl CoordinatorHandle {
    pub(in crate::runtime) async fn prepare_delivery(
        &self,
        authority_operation_id: types::AuthorityOperationId,
        intent: DeliveryIntent,
    ) -> Result<PreparedFinalization> {
        tokio::task::spawn_blocking(move || {
            prepare_finalization(authority_operation_id, intent).map_err(anyhow::Error::msg)
        })
        .await?
    }

    pub(in crate::runtime) async fn finalize_prepared(
        &self,
        lifecycle_generation: u64,
        prepared: PreparedFinalization,
    ) -> Result<DeliveryResult> {
        let this = self.clone();
        // Retain capture -> durable acknowledgement -> completion even if the
        // action waiter is cancelled by a lifecycle change or runtime shutdown.
        tokio::spawn(async move {
            let plan = this
                .call_async(false, |reply| CoordinatorCommand::CaptureFinalization {
                    lifecycle_generation,
                    prepared: Box::new(prepared),
                    reply,
                })
                .await?;
            let authorization = plan.authorization;
            let cpu = this.clone();
            let finalized: Result<_> = async {
                let prepared =
                    tokio::task::spawn_blocking(move || cpu.materialize_finalization(plan))
                        .await??;
                let cursor = this.ledger.commit_finalized(prepared.batch).await?;
                #[cfg(feature = "performance")]
                this.performance_metrics
                    .record_committed_blocks(&prepared.measured_blocks, Instant::now());
                Ok((cursor, prepared.update))
            }
            .await;
            let (cursor, update) = match finalized {
                Ok(value) => value,
                Err(error) => {
                    let _ = this
                        .call_async(false, |reply| CoordinatorCommand::CancelFinalization {
                            authorization,
                            reply,
                        })
                        .await;
                    return Err(error);
                }
            };
            this.call_async(false, |reply| CoordinatorCommand::CompleteFinalization {
                update: Box::new(update),
                cursor,
                reply,
            })
            .await
        })
        .await?
    }

    pub(super) fn materialize_finalization(
        &self,
        plan: FinalizationPlan,
    ) -> Result<LedgerFinalization> {
        let FinalizationPlan {
            authorization,
            authority_operation_id,
            expected,
            delivered_slots,
            finalized_parent,
            max_cached_states,
            blocks,
            protocol_objects: archive_objects,
        } = plan;
        let has_blocks = !blocks.is_empty();
        let mut parent = finalized_parent;
        let mut expected_parent = expected.head;
        let mut finalized_ids = Vec::new();
        let mut consumed_senders = BTreeMap::<Address32, Nonce>::new();
        let mut finalized_states = VecDeque::with_capacity(max_cached_states.min(blocks.len()));
        let mut store_blocks = Vec::with_capacity(blocks.len());
        #[cfg(feature = "performance")]
        let mut measured_blocks = Vec::with_capacity(blocks.len());
        for super::super::FinalizationBlock {
            block,
            execution,
            certificate,
        } in blocks
        {
            let executed = if let Some(executed) = execution {
                ExecutedBlock::clone(executed.as_ref())
            } else {
                let decoded =
                    types::strict_decode(&block.canonical_bytes, self.peer_max_object_bytes)?;
                self.consensus_verifier.execute_and_validate_block(
                    &parent,
                    block.value.block_id,
                    decoded,
                )?
            };
            ensure!(
                super::super::block_value(&executed) == block.value
                    && executed.block().header.state_root == block.state_root,
                "finalization execution differs from its captured body"
            );
            finalized_ids.extend(
                executed
                    .transactions()
                    .iter()
                    .map(|transaction| transaction.tx_id),
            );
            for account in executed.account_updates() {
                consumed_senders
                    .entry(account.address)
                    .and_modify(|nonce| *nonce = (*nonce).max(account.next_nonce))
                    .or_insert(account.next_nonce);
            }
            parent = ParentState {
                block_id: block.value.block_id,
                height: block.value.height,
                state: executed.post_state().clone(),
            };
            if max_cached_states > 0 {
                if finalized_states.len() == max_cached_states {
                    finalized_states.pop_front();
                }
                finalized_states.push_back((
                    parent.block_id,
                    parent.height,
                    block.state_root,
                    parent.state.clone(),
                ));
            }
            #[cfg(feature = "performance")]
            measured_blocks.push(CommittedBlockMeasurement {
                block_id: parent.block_id,
                height: parent.height,
                transaction_count: executed.block().header.tx_count,
            });
            let mut protocol_objects = Vec::new();
            if let Some(store::FinalityRecord::Inline(bytes)) = &certificate {
                let record =
                    super::super::BlockFinalityRecord::decode(bytes).map_err(anyhow::Error::msg)?;
                protocol_objects = self
                    .protocol_bundle
                    .codec()
                    .extract_delivery_objects(&record.decision_evidence, &archive_objects)?;
                for object in &protocol_objects {
                    ensure!(
                        object.object_kind == types::ActionObjectKind::ProtocolObject,
                        "delivery projected a non-protocol object"
                    );
                    ensure!(
                        object.canonical_bytes.len() <= self.peer_max_object_bytes,
                        "delivery protocol object exceeds the object bound"
                    );
                }
            }
            let commit = store::CommitBatch::from_executed(expected_parent, executed, certificate)
                .with_protocol_objects(protocol_objects);
            expected_parent = commit.head();
            store_blocks.push(commit);
        }
        let batch = FinalizedBatch {
            expected,
            delivered_slots,
            blocks: store_blocks,
        };
        let update = FinalizationUpdate {
            authorization,
            authority_operation_id,
            delivery_batch_id: authorization.delivery_batch_id,
            finalized_ids,
            consumed_senders: consumed_senders.into_iter().collect(),
            finalized_states: finalized_states.into(),
            next_finalized_parent: has_blocks.then_some(parent),
        };
        Ok(LedgerFinalization {
            batch,
            update,
            #[cfg(feature = "performance")]
            measured_blocks,
        })
    }
}
