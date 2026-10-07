//! Atomic bounded admission and deterministic proposal selection.

#[cfg(feature = "performance")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

use execution::{ExecutionConfig, ExecutionError, VerifiedTransaction};
use thiserror::Error;
use types::{Address32, Nonce, TxId};

/// Hard limits for one admission call and for the resident mempool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_field_names)]
pub struct AdmissionLimits {
    pub max_pool_items: usize,
    pub max_pool_bytes: usize,
    pub max_batch_items: usize,
    pub max_batch_bytes: usize,
    pub max_candidates_per_spend_key: usize,
}

impl AdmissionLimits {
    /// Creates positive, internally consistent pool limits.
    ///
    /// # Errors
    /// Returns [`AdmissionError::InvalidLimits`] for a zero limit or a per-batch
    /// item/byte limit larger than the resident pool.
    pub const fn new(
        max_pool_items: usize,
        max_pool_bytes: usize,
        max_batch_items: usize,
        max_batch_bytes: usize,
        max_candidates_per_spend_key: usize,
    ) -> Result<Self, AdmissionError> {
        if max_pool_items == 0
            || max_pool_bytes == 0
            || max_batch_items == 0
            || max_batch_bytes == 0
            || max_candidates_per_spend_key == 0
            || max_batch_items > max_pool_items
            || max_batch_bytes > max_pool_bytes
        {
            return Err(AdmissionError::InvalidLimits);
        }
        Ok(Self {
            max_pool_items,
            max_pool_bytes,
            max_batch_items,
            max_batch_bytes,
            max_candidates_per_spend_key,
        })
    }
}

/// Independent bounds used by proposal-selection calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchLimits {
    pub max_items: usize,
    pub max_bytes: usize,
}

impl BatchLimits {
    #[must_use]
    pub const fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            max_items,
            max_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionStatus {
    Accepted,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionItemOutcome {
    pub tx_id: TxId,
    pub status: AdmissionStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionBatchOutcome {
    pub items: Vec<AdmissionItemOutcome>,
    pub accepted_items: usize,
    pub accepted_bytes: usize,
}

/// A deterministic batch of verified transactions and its encoded byte charge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedBatch {
    items: Vec<Arc<VerifiedTransaction>>,
    bytes: usize,
}

impl PreparedBatch {
    #[cfg(test)]
    #[must_use]
    pub fn items(&self) -> &[Arc<VerifiedTransaction>] {
        &self.items
    }

    #[cfg(test)]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn into_items(self) -> Vec<Arc<VerifiedTransaction>> {
        self.items
    }
}

/// One bounded proposal capture and the number of resident entries inspected.
///
/// `inspected` includes entries omitted from the prepared batch because they
/// did not fit its expanded byte budget. Callers use it to account for a
/// complete bounded sweep without inferring progress from cloned items.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProposalWindow {
    batch: PreparedBatch,
    inspected: usize,
}

impl ProposalWindow {
    #[must_use]
    pub const fn inspected(&self) -> usize {
        self.inspected
    }

    #[must_use]
    pub fn into_batch(self) -> PreparedBatch {
        self.batch
    }
}

#[derive(Debug, Error)]
pub enum AdmissionError {
    #[error("admission limits are zero or internally inconsistent")]
    InvalidLimits,
    #[error("the submitted batch exceeds its configured item or byte limit")]
    BatchTooLarge,
    #[error("the bounded mempool has insufficient item, byte, or spend-key capacity")]
    Overloaded,
    #[error("a transaction ID resolves to different prepared transactions")]
    TransactionIdCollision,
    #[error("transaction verification failed: {0}")]
    Validation(#[from] ExecutionError),
}

/// Single-owner admission state with no hidden or expanding queue.
pub struct AdmissionPool {
    limits: AdmissionLimits,
    config: ExecutionConfig,
    entries: BTreeMap<TxId, Arc<VerifiedTransaction>>,
    gossip: BTreeMap<TxId, crate::gossip::GossipItem>,
    spend_key_counts: BTreeMap<(Address32, Nonce), usize>,
    sender_index: execution::ProposalIndex,
    expiry_index: BTreeMap<u64, BTreeSet<TxId>>,
    proposal_cursor: Option<TxId>,
    resident_bytes: usize,
    #[cfg(feature = "performance")]
    pending_count: Arc<AtomicUsize>,
}

impl AdmissionPool {
    /// Creates bounded admission state for one verified execution domain.
    ///
    /// # Errors
    /// Returns an invalid-limit or execution-configuration error.
    pub fn new(config: ExecutionConfig, limits: AdmissionLimits) -> Result<Self, AdmissionError> {
        let limits = AdmissionLimits::new(
            limits.max_pool_items,
            limits.max_pool_bytes,
            limits.max_batch_items,
            limits.max_batch_bytes,
            limits.max_candidates_per_spend_key,
        )?;
        Ok(Self {
            limits,
            config: config.validate()?,
            entries: BTreeMap::new(),
            gossip: BTreeMap::new(),
            spend_key_counts: BTreeMap::new(),
            sender_index: execution::ProposalIndex::new(),
            expiry_index: BTreeMap::new(),
            proposal_cursor: None,
            resident_bytes: 0,
            #[cfg(feature = "performance")]
            pending_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn proposal_index(&self) -> execution::ProposalIndex {
        self.sender_index.clone()
    }

    #[cfg(feature = "performance")]
    pub(crate) fn pending_count(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.pending_count)
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    /// Returns a retained parse-once/verify-once capability by transaction ID.
    #[must_use]
    pub fn get_prepared(&self, transaction_id: &TxId) -> Option<&Arc<VerifiedTransaction>> {
        self.entries.get(transaction_id)
    }

    /// Iterates retained capabilities in deterministic transaction-ID order.
    #[must_use]
    pub fn iter_prepared(&self) -> impl ExactSizeIterator<Item = &Arc<VerifiedTransaction>> {
        self.entries.values()
    }

    /// Iterates retained capabilities from an inclusive transaction-ID cursor
    /// without walking or copying the preceding portion of the bounded pool.
    pub fn iter_gossip_from(
        &self,
        first_transaction_id: TxId,
    ) -> impl Iterator<Item = &crate::gossip::GossipItem> {
        self.gossip
            .range(first_transaction_id..)
            .map(|(_, transaction)| transaction)
    }

    pub(crate) fn gossip_item(&self, id: &TxId) -> Option<&crate::gossip::GossipItem> {
        self.gossip.get(id)
    }

    /// Atomically admits verified candidates within item, byte and spend-key limits.
    pub(crate) fn admit_prepared(
        &mut self,
        prepared: Vec<Arc<VerifiedTransaction>>,
    ) -> Result<AdmissionBatchOutcome, AdmissionError> {
        if prepared
            .iter()
            .any(|transaction| transaction.config() != self.config)
        {
            return Err(AdmissionError::Validation(
                ExecutionError::TransactionDomain,
            ));
        }
        let input_bytes = charged_bytes(
            prepared
                .iter()
                .map(|transaction| transaction.canonical_len()),
        )?;
        if prepared.len() > self.limits.max_batch_items || input_bytes > self.limits.max_batch_bytes
        {
            return Err(AdmissionError::BatchTooLarge);
        }

        let mut additions = BTreeMap::<TxId, Arc<VerifiedTransaction>>::new();
        let mut outcomes = Vec::with_capacity(prepared.len());
        for transaction in prepared {
            let tx_id = transaction.tx_id();
            let existing = self.entries.get(&tx_id).or_else(|| additions.get(&tx_id));
            if let Some(existing) = existing {
                if existing.canonical_bytes() != transaction.canonical_bytes() {
                    return Err(AdmissionError::TransactionIdCollision);
                }
                outcomes.push(AdmissionItemOutcome {
                    tx_id,
                    status: AdmissionStatus::Duplicate,
                });
            } else {
                outcomes.push(AdmissionItemOutcome {
                    tx_id,
                    status: AdmissionStatus::Accepted,
                });
                additions.insert(tx_id, transaction);
            }
        }

        let addition_bytes = charged_bytes(
            additions
                .values()
                .map(|transaction| transaction.canonical_len()),
        )?;
        let mut additional_spend_keys = BTreeMap::<(Address32, Nonce), usize>::new();
        for transaction in additions.values() {
            let key = spend_key_index(transaction);
            *additional_spend_keys.entry(key).or_default() += 1;
        }
        if self
            .entries
            .len()
            .checked_add(additions.len())
            .is_none_or(|items| items > self.limits.max_pool_items)
            || self
                .resident_bytes
                .checked_add(addition_bytes)
                .is_none_or(|bytes| bytes > self.limits.max_pool_bytes)
            || additional_spend_keys.iter().any(|(key, additions)| {
                self.spend_key_counts
                    .get(key)
                    .copied()
                    .unwrap_or_default()
                    .checked_add(*additions)
                    .is_none_or(|count| count > self.limits.max_candidates_per_spend_key)
            })
        {
            return Err(AdmissionError::Overloaded);
        }

        let accepted_items = additions.len();
        for (key, additions) in additional_spend_keys {
            *self.spend_key_counts.entry(key).or_default() += additions;
        }
        for (tx_id, transaction) in &additions {
            self.gossip.insert(*tx_id, transaction.clone().into());
            let (sender, nonce) = spend_key_index(transaction);
            self.expiry_index
                .entry(transaction.transaction().unsigned.valid_until_height)
                .or_default()
                .insert(*tx_id);
            self.sender_index
                .entry(sender)
                .or_default()
                .insert((nonce, *tx_id));
        }
        self.entries.extend(additions);
        self.resident_bytes += addition_bytes;
        #[cfg(feature = "performance")]
        self.update_pool_gauge();
        Ok(AdmissionBatchOutcome {
            items: outcomes,
            accepted_items,
            accepted_bytes: addition_bytes,
        })
    }

    /// Clones one rotating, deterministic proposal window without removing it.
    ///
    /// The block limits are expanded by the bounded number of conflicting
    /// candidates retained per spend key. Both budgets saturate on overflow and
    /// are capped by resident pool usage. Every inspected entry advances the
    /// cursor, including an entry that does not fit the expanded byte budget.
    /// `inspection_cap` additionally bounds this capture so a caller can stop
    /// exactly at the remaining budget of its current full-pool sweep.
    #[must_use]
    pub fn select_proposal_window(
        &mut self,
        block_limits: BatchLimits,
        inspection_cap: usize,
    ) -> ProposalWindow {
        if self.entries.is_empty() {
            self.proposal_cursor = None;
            return ProposalWindow::default();
        }

        let candidate_factor = self.limits.max_candidates_per_spend_key;
        let max_inspected = block_limits
            .max_items
            .saturating_mul(candidate_factor)
            .min(self.entries.len())
            .min(inspection_cap);
        let max_cloned_bytes = block_limits
            .max_bytes
            .saturating_mul(candidate_factor)
            .min(self.resident_bytes);
        let initial_cursor = if let Some(cursor) = self.proposal_cursor {
            cursor
        } else if let Some((last_tx_id, _)) = self.entries.last_key_value() {
            *last_tx_id
        } else {
            self.proposal_cursor = None;
            return ProposalWindow::default();
        };

        let mut items = Vec::with_capacity(max_inspected);
        let mut bytes = 0_usize;
        let mut inspected = 0_usize;
        let mut last_inspected = None;
        for (tx_id, transaction) in self
            .entries
            .range((Excluded(initial_cursor), Unbounded))
            .chain(self.entries.range(..=initial_cursor))
            .take(max_inspected)
        {
            inspected += 1;
            last_inspected = Some(*tx_id);
            if let Some(next_bytes) = bytes.checked_add(transaction.canonical_len())
                && next_bytes <= max_cloned_bytes
            {
                bytes = next_bytes;
                items.push(transaction.clone());
            }
        }
        if let Some(last_inspected) = last_inspected {
            self.proposal_cursor = Some(last_inspected);
        }
        ProposalWindow {
            batch: PreparedBatch { items, bytes },
            inspected,
        }
    }

    /// Retires resident candidates whose sender nonce is below the supplied
    /// post-state nonce. Only the consumed prefixes of named senders are inspected.
    pub fn retire_consumed_senders(
        &mut self,
        senders: impl IntoIterator<Item = (Address32, Nonce)>,
    ) -> Vec<TxId> {
        let mut consumed = Vec::new();
        for (sender, next_nonce) in senders {
            let Some(ids) = self.sender_index.get(&sender) else {
                continue;
            };
            consumed.extend(
                ids.range(..(next_nonce, TxId::ZERO))
                    .map(|(_, tx_id)| *tx_id),
            );
        }
        self.remove_ids(&consumed);
        consumed
    }

    /// Removes finalized or otherwise retired IDs in one deterministic pass.
    pub fn remove_ids(&mut self, transaction_ids: &[TxId]) -> usize {
        let mut removed = 0;
        for tx_id in transaction_ids {
            if self.remove_entry(tx_id).is_some() {
                removed += 1;
            }
        }
        #[cfg(feature = "performance")]
        self.update_pool_gauge();
        removed
    }

    /// Retires transactions that cannot be valid in the next block after the
    /// supplied finalized height. The expiry index is bounded by resident pool
    /// ownership and avoids rescanning every candidate on each proposal.
    pub fn retire_expired(&mut self, finalized_height: u64) -> Vec<TxId> {
        let heights = self
            .expiry_index
            .range(..=finalized_height)
            .map(|(height, _)| *height)
            .collect::<Vec<_>>();
        let expired = heights
            .iter()
            .filter_map(|height| self.expiry_index.get(height))
            .flat_map(BTreeSet::iter)
            .copied()
            .collect::<Vec<_>>();
        for tx_id in &expired {
            let removed = self.remove_entry(tx_id);
            debug_assert!(removed.is_some());
        }
        #[cfg(feature = "performance")]
        self.update_pool_gauge();
        expired
    }

    #[cfg(feature = "performance")]
    fn update_pool_gauge(&self) {
        self.pending_count
            .store(self.entries.len(), Ordering::Relaxed);
    }

    fn remove_entry(&mut self, transaction_id: &TxId) -> Option<Arc<VerifiedTransaction>> {
        let transaction = self.entries.remove(transaction_id)?;
        self.gossip.remove(transaction_id);
        self.resident_bytes -= transaction.canonical_len();
        let key = spend_key_index(&transaction);
        let remove_key = {
            let count = self
                .spend_key_counts
                .get_mut(&key)
                .expect("resident transaction has a spend-key count");
            *count -= 1;
            *count == 0
        };
        if remove_key {
            self.spend_key_counts.remove(&key);
        }
        let (sender, nonce) = key;
        let remove_sender = {
            let ids = self
                .sender_index
                .get_mut(&sender)
                .expect("resident transaction has a sender index entry");
            ids.remove(&(nonce, *transaction_id));
            ids.is_empty()
        };
        if remove_sender {
            self.sender_index.remove(&sender);
        }
        let expiry = transaction.transaction().unsigned.valid_until_height;
        let remove_expiry = {
            let ids = self
                .expiry_index
                .get_mut(&expiry)
                .expect("resident transaction has an expiry index entry");
            ids.remove(transaction_id);
            ids.is_empty()
        };
        if remove_expiry {
            self.expiry_index.remove(&expiry);
        }
        if self.entries.is_empty() {
            self.proposal_cursor = None;
        }
        Some(transaction)
    }
}

fn spend_key_index(transaction: &VerifiedTransaction) -> (Address32, Nonce) {
    (
        transaction.sender(),
        transaction.transaction().unsigned.nonce,
    )
}

fn charged_bytes(lengths: impl IntoIterator<Item = usize>) -> Result<usize, AdmissionError> {
    lengths.into_iter().try_fold(0_usize, |total, length| {
        total
            .checked_add(length)
            .ok_or(AdmissionError::BatchTooLarge)
    })
}
