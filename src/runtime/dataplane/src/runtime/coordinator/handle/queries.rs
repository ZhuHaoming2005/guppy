//! Queries work outside the coordinator owner.

use super::{
    Address32, Arc, COMPACT_CHAIN_RESPONSE_BASE_BYTES, COORDINATOR_SNAPSHOT_TIMEOUT,
    CompactChainBlock, CoordinatorCommand, CoordinatorHandle, Result, RuntimeSnapshot, TxId,
    VecDeque,
};
use anyhow::Context;

impl CoordinatorHandle {
    pub(in crate::runtime) async fn snapshot(&self) -> Result<RuntimeSnapshot> {
        self.call_bounded_async(COORDINATOR_SNAPSHOT_TIMEOUT, |reply| {
            CoordinatorCommand::Snapshot { reply }
        })
        .await
    }

    pub(in crate::runtime) async fn startup_snapshot(&self) -> Result<RuntimeSnapshot> {
        // An accepted lifecycle operation waits for its state; the short
        // interactive-query deadline is not a consensus failure boundary.
        self.call_async(false, |reply| CoordinatorCommand::Snapshot { reply })
            .await
    }

    pub(in crate::runtime) async fn pending_transaction(&self, tx_id: TxId) -> Result<bool> {
        self.call_async(false, |reply| CoordinatorCommand::PendingTransaction {
            tx_id,
            reply,
        })
        .await
    }

    pub(in crate::runtime) async fn finalized_receipt(
        &self,
        tx_id: TxId,
        node_id: types::NodeId,
        signing_key: Arc<crypto::Ed25519KeyPair>,
        native_proof_policy: types::ClientNativeProofPolicy,
    ) -> Result<Option<crate::runtime::TransactionLookup>> {
        let Some(finalized) = self
            .ledger
            .try_load_finalized_transaction(tx_id)?
            .wait_async()
            .await??
        else {
            return Ok(None);
        };
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            // Decode, hash, and sign on this existing query worker, never on
            // the asynchronous protocol/session executor or the ledger owner.
            let cached = this
                .receipt_block
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let prepared = if let Some(prepared) = cached.filter(|cached| {
                cached.block == finalized.block && cached.native_proof_policy == native_proof_policy
            }) {
                prepared
            } else {
                let mut prepared =
                    super::super::PreparedReceiptBlock::new(finalized.block, native_proof_policy)
                        .map_err(anyhow::Error::msg)?;
                let charge = prepared.retained_cache_bytes();
                let mut cached = this
                    .receipt_block
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // shortcut: one block's evidence; use a bounded LRU if historical queries churn it.
                *cached = None;
                prepared.permit = this.read_cache_budget.try_acquire(charge);
                let prepared = Arc::new(prepared);
                if prepared.permit.is_some() {
                    *cached = Some(Arc::clone(&prepared));
                }
                prepared
            };
            let (receipt, decision_evidence) = prepared
                .build(
                    &super::super::ReceiptSigningContext {
                        node_id,
                        signing_key: signing_key.as_ref(),
                        native_proof_policy,
                    },
                    &finalized.transaction,
                    finalized.ledger_revision,
                )
                .map_err(anyhow::Error::msg)?;
            Ok(Some(crate::runtime::TransactionLookup::Finalized {
                height: finalized.transaction.block_height,
                resolved_receipt_set: types::ResolvedReceiptSet {
                    receipts: vec![receipt],
                    decision_evidence_objects: vec![decision_evidence],
                },
            }))
        })
        .await?
    }

    pub(in crate::runtime) async fn account(
        &self,
        address: Address32,
    ) -> Result<Option<store::StoredAccount>> {
        Ok(self
            .ledger
            .try_load_account(address)?
            .wait_async()
            .await??)
    }

    pub(in crate::runtime) async fn recent_chain(
        &self,
        upper_height: u64,
        limit: usize,
    ) -> Result<Vec<CompactChainBlock>> {
        let ledger = self.ledger.clone();
        let max_response_bytes = self.max_chain_response_bytes;
        let max_page_bytes = self.max_chain_page_bytes;
        let mut compact = VecDeque::new();
        let mut remaining_bytes =
            max_response_bytes.saturating_sub(COMPACT_CHAIN_RESPONSE_BASE_BYTES);
        let mut before_height = None;
        while compact.len() < limit && remaining_bytes >= store::RECENT_CHAIN_BLOCK_BYTES {
            let page_blocks = limit.saturating_sub(compact.len());
            let page_bytes = remaining_bytes.min(max_page_bytes);
            let mut page = ledger
                .try_load_recent_chain_page(upper_height, before_height, page_blocks, page_bytes)?
                .wait_async()
                .await??;
            let Some(oldest) = page.first() else {
                break;
            };
            let oldest_height = oldest.height;
            remaining_bytes = remaining_bytes
                .checked_sub(page.charged_bytes)
                .context("store exceeded compact-chain response byte budget")?;
            for block in page.blocks.drain(..).rev() {
                compact.push_front(block);
            }
            before_height = Some(oldest_height);
        }
        Ok(compact.into_iter().collect())
    }
}
