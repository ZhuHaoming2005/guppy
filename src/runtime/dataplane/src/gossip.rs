//! Per-peer batch coalescing with a bounded in-flight window and rescan state.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use execution::VerifiedTransaction;
use thiserror::Error;
use types::{NodeId, TxId};

/// Delivery knowledge belongs to a resident admission entry, not a wire batch.
/// Clones share it across local notifications, rescans, retries and reconnects.
/// The pool and bounded in-flight queues are its only owners.
#[derive(Clone, Debug)]
pub struct GossipItem {
    transaction: Arc<VerifiedTransaction>,
    progress: Arc<Mutex<GossipProgress>>,
}

#[derive(Debug, Default)]
struct GossipProgress {
    requested: bool,
    delivered: BTreeSet<NodeId>,
}

impl From<Arc<VerifiedTransaction>> for GossipItem {
    fn from(transaction: Arc<VerifiedTransaction>) -> Self {
        Self {
            transaction,
            progress: Arc::default(),
        }
    }
}

impl std::ops::Deref for GossipItem {
    type Target = Arc<VerifiedTransaction>;

    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}

impl PartialEq for GossipItem {
    fn eq(&self, other: &Self) -> bool {
        self.transaction == other.transaction
    }
}
impl Eq for GossipItem {}

impl GossipItem {
    pub(crate) fn delivered_to(&self, peer: NodeId) -> bool {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .delivered
            .contains(&peer)
    }

    pub(crate) fn request(&self) {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requested = true;
    }

    pub(crate) fn needs_delivery(&self, peer: NodeId) -> bool {
        let progress = self
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.requested && !progress.delivered.contains(&peer)
    }

    fn mark_delivered(&self, peer: NodeId) {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .delivered
            .insert(peer);
    }
}

/// Fixed per-peer queue and wire-batch limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GossipConfig {
    pub max_peers: usize,
    pub max_pending_items_per_peer: usize,
    pub max_pending_bytes_per_peer: usize,
    pub max_batch_items: usize,
    pub max_batch_bytes: usize,
    pub max_in_flight_batches: usize,
    pub flush_interval: Duration,
}

impl GossipConfig {
    /// Checks that every queue is positive and every wire batch fits its peer queue.
    ///
    /// # Errors
    /// Returns [`GossipError::InvalidLimits`] for unusable limits.
    pub const fn validate(self) -> Result<Self, GossipError> {
        if self.max_peers == 0
            || self.max_pending_items_per_peer == 0
            || self.max_pending_bytes_per_peer == 0
            || self.max_batch_items == 0
            || self.max_batch_bytes == 0
            || self.max_in_flight_batches == 0
            || self.max_batch_items > self.max_pending_items_per_peer
            || self.max_batch_bytes > self.max_pending_bytes_per_peer
        {
            return Err(GossipError::InvalidLimits);
        }
        Ok(self)
    }
}

/// One bounded batch with an independently acknowledged sequence.
#[derive(Clone, Debug)]
pub struct GossipBatch {
    pub peer: NodeId,
    pub sequence: u64,
    items: Vec<GossipItem>,
    bytes: usize,
    encoded: Arc<Mutex<Option<runtime_transport::CanonicalTransactionBatch>>>,
}

struct CachedBatchEncoding {
    transactions: Vec<Weak<VerifiedTransaction>>,
    encoded: Weak<Mutex<Option<runtime_transport::CanonicalTransactionBatch>>>,
}

impl PartialEq for GossipBatch {
    fn eq(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.sequence == other.sequence
            && self.items == other.items
            && self.bytes == other.bytes
    }
}
impl Eq for GossipBatch {}

impl GossipBatch {
    pub(crate) fn prepare(
        &self,
        max_item_bytes: usize,
        limits: runtime_transport::TransactionBatchLimits,
    ) -> Result<runtime_transport::CanonicalTransactionBatch, runtime_transport::TransportError>
    {
        let mut encoded = self
            .encoded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(batch) = &*encoded {
            return Ok(batch.clone());
        }
        let candidates = self
            .items
            .iter()
            .map(|item| item.canonical_bytes())
            .collect::<Vec<_>>();
        let batch =
            runtime_transport::CanonicalTransactionBatch::new(&candidates, max_item_bytes, limits)?;
        *encoded = Some(batch.clone());
        Ok(batch)
    }
    #[must_use]
    pub fn items(&self) -> &[GossipItem] {
        &self.items
    }

    #[cfg(test)]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// A generation-tagged bounded pointer for resuming a mempool rescan.
///
/// The generation changes for every overload observation, even when the
/// minimum rejected transaction ID is unchanged. Callers must compare the
/// complete token before consuming an asynchronously loaded page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GossipRetryCursor {
    pub first_rejected: TxId,
    pub generation: u128,
}

/// Remaining resident capacity available to a peer rescan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GossipEnqueueCapacity {
    pub items: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipDisposition {
    Delivered,
    Retry,
    RetrySplit,
    Rejected,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum GossipError {
    #[error("gossip limits are zero or internally inconsistent")]
    InvalidLimits,
    #[error("the bounded peer catalog is full")]
    TooManyPeers,
    #[error("one transaction cannot fit in a configured gossip batch")]
    ItemTooLarge,
    #[error("the peer's bounded item or byte queue is full")]
    Overloaded,
    #[error("the completion does not match the peer's in-flight sequence")]
    StaleCompletion,
    #[error("the per-peer gossip sequence overflowed")]
    SequenceOverflow,
    #[error("the global gossip retry ticket overflowed")]
    RetryTicketOverflow,
}

#[derive(Debug, Default)]
struct PeerQueue {
    pending: VecDeque<GossipItem>,
    pending_bytes: usize,
    held_ids: BTreeSet<TxId>,
    in_flight: BTreeMap<u64, Arc<GossipBatch>>,
    next_sequence: u64,
    deadline: Option<Instant>,
    retry_cursor: Option<GossipRetryCursor>,
    learned_batch_items: Option<usize>,
}

impl PeerQueue {
    fn held_items(&self) -> usize {
        self.pending.len()
            + self
                .in_flight
                .values()
                .map(|batch| batch.items.len())
                .sum::<usize>()
    }

    fn held_bytes(&self) -> usize {
        self.pending_bytes
            + self
                .in_flight
                .values()
                .map(|batch| batch.bytes)
                .sum::<usize>()
    }
}

/// Bounded, deterministic coalescer for transaction gossip.
pub struct GossipCoalescer {
    config: GossipConfig,
    peers: BTreeMap<NodeId, PeerQueue>,
    retry_generation: u128,
    batch_cache: BTreeMap<(TxId, usize, usize), CachedBatchEncoding>,
}

impl GossipCoalescer {
    /// Creates a coalescer with fixed limits.
    ///
    /// # Errors
    /// Returns [`GossipError::InvalidLimits`] for an unusable configuration.
    pub fn new(config: GossipConfig) -> Result<Self, GossipError> {
        Ok(Self {
            config: config.validate()?,
            peers: BTreeMap::new(),
            retry_generation: 0,
            batch_cache: BTreeMap::new(),
        })
    }

    #[cfg(test)]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Registers a bounded peer queue before a session is established.
    ///
    /// Keeping the queue independent from a live transport session lets callers
    /// retain already-admitted gossip across a transient disconnect.
    ///
    /// # Errors
    /// Returns [`GossipError::TooManyPeers`] when the configured peer catalog is
    /// already full.
    pub fn ensure_peer(&mut self, peer: NodeId) -> Result<(), GossipError> {
        if self.peers.contains_key(&peer) {
            return Ok(());
        }
        if self.peers.len() == self.config.max_peers {
            return Err(GossipError::TooManyPeers);
        }
        self.peers.insert(peer, PeerQueue::default());
        Ok(())
    }

    /// Returns registered peers in deterministic ascending order.
    #[must_use]
    pub fn peers(&self) -> Vec<NodeId> {
        self.peers.keys().copied().collect()
    }

    #[cfg(test)]
    #[must_use]
    pub fn held_items(&self, peer: NodeId) -> usize {
        self.peers.get(&peer).map_or(0, PeerQueue::held_items)
    }

    #[cfg(test)]
    #[must_use]
    pub fn held_bytes(&self, peer: NodeId) -> usize {
        self.peers.get(&peer).map_or(0, PeerQueue::held_bytes)
    }

    /// Returns the exact item and byte headroom currently available to a
    /// registered peer queue.
    #[must_use]
    pub fn enqueue_capacity(&self, peer: NodeId) -> Option<GossipEnqueueCapacity> {
        let queue = self.peers.get(&peer)?;
        Some(GossipEnqueueCapacity {
            items: self
                .config
                .max_pending_items_per_peer
                .saturating_sub(queue.held_items()),
            bytes: self
                .config
                .max_pending_bytes_per_peer
                .saturating_sub(queue.held_bytes()),
        })
    }

    /// Atomically appends new items to one peer while preserving caller order.
    ///
    /// Already-held IDs are coalesced. On overload, no new item is appended and the
    /// optional cursor consumes only one fixed-size slot.
    ///
    /// # Errors
    /// Returns a peer/item/capacity error without growing any queue.
    pub fn try_enqueue(
        &mut self,
        peer: NodeId,
        items: impl IntoIterator<Item = impl Into<GossipItem>>,
        now: Instant,
    ) -> Result<(), GossipError> {
        let collection_bound = self
            .config
            .max_pending_items_per_peer
            .checked_add(1)
            .ok_or(GossipError::InvalidLimits)?;
        let incoming = items
            .into_iter()
            .take(collection_bound)
            .map(Into::into)
            .collect::<Vec<_>>();
        if incoming.is_empty() {
            return Ok(());
        }
        if incoming.len() > self.config.max_pending_items_per_peer {
            return Err(GossipError::Overloaded);
        }
        if incoming
            .iter()
            .any(|item| item.canonical_len() > self.config.max_batch_bytes)
        {
            return Err(GossipError::ItemTooLarge);
        }
        self.ensure_peer(peer)?;

        let queue = self.peers.entry(peer).or_default();
        let mut seen = BTreeSet::new();
        let mut additions = Vec::new();
        let mut addition_bytes = 0_usize;
        for item in incoming {
            let tx_id = item.tx_id();
            if item.delivered_to(peer) || queue.held_ids.contains(&tx_id) || !seen.insert(tx_id) {
                continue;
            }
            addition_bytes = addition_bytes
                .checked_add(item.canonical_len())
                .ok_or(GossipError::Overloaded)?;
            additions.push(item);
        }
        if additions.is_empty() {
            return Ok(());
        }

        let next_items = queue
            .held_items()
            .checked_add(additions.len())
            .ok_or(GossipError::Overloaded)?;
        let next_bytes = queue
            .held_bytes()
            .checked_add(addition_bytes)
            .ok_or(GossipError::Overloaded)?;
        if next_items > self.config.max_pending_items_per_peer
            || next_bytes > self.config.max_pending_bytes_per_peer
        {
            let Some(first_rejected) = additions
                .iter()
                .map(|transaction| transaction.tx_id())
                .min()
            else {
                return Err(GossipError::InvalidLimits);
            };
            let generation = next_retry_generation(&mut self.retry_generation)?;
            remember_retry_cursor(queue, first_rejected, generation);
            return Err(GossipError::Overloaded);
        }

        for item in additions {
            queue.held_ids.insert(item.tx_id());
            queue.pending.push_back(item);
        }
        queue.pending_bytes += addition_bytes;
        if queue.deadline.is_none() {
            queue.deadline = Some(deadline_after(now, self.config.flush_interval));
        }
        Ok(())
    }

    /// Whether queue, acknowledgement or rescan work needs retry observation.
    pub(crate) fn has_pending_work(&self) -> bool {
        self.peers.values().any(|queue| {
            !queue.pending.is_empty() || !queue.in_flight.is_empty() || queue.retry_cursor.is_some()
        })
    }

    /// Earliest pending flush with room in the in-flight window.
    #[must_use]
    pub(crate) fn next_flush_deadline(&self) -> Option<Instant> {
        self.peers
            .values()
            .filter(|queue| {
                !queue.pending.is_empty()
                    && queue.in_flight.len() < self.config.max_in_flight_batches
            })
            .filter_map(|queue| queue.deadline)
            .min()
    }

    /// Emits one batch when item, byte, or time thresholds are reached.
    ///
    /// # Errors
    /// Returns only if the peer sequence overflows.
    pub fn poll_peer(
        &mut self,
        peer: NodeId,
        now: Instant,
    ) -> Result<Option<Arc<GossipBatch>>, GossipError> {
        self.take_batch(peer, now, false)
    }

    /// Explicitly emits one non-empty peer batch regardless of its deadline.
    ///
    /// # Errors
    /// Returns only if the peer sequence overflows.
    #[cfg(test)]
    pub fn flush_peer(
        &mut self,
        peer: NodeId,
        now: Instant,
    ) -> Result<Option<Arc<GossipBatch>>, GossipError> {
        self.take_batch(peer, now, true)
    }

    /// Returns the oldest bounded in-flight batch without advancing sequence.
    #[cfg(test)]
    #[must_use]
    pub fn retry_batch(&self, peer: NodeId) -> Option<Arc<GossipBatch>> {
        self.peers
            .get(&peer)
            .and_then(|queue| queue.in_flight.first_key_value().map(|(_, batch)| batch))
            .cloned()
    }

    pub(crate) fn batches(&self, peer: NodeId) -> Vec<Arc<GossipBatch>> {
        self.peers.get(&peer).map_or_else(Vec::new, |queue| {
            queue.in_flight.values().cloned().collect()
        })
    }

    /// Completes exactly the current peer sequence.
    ///
    /// Retry keeps the same batch in flight. Delivery and deterministic rejection
    /// free its bounded memory.
    ///
    /// # Errors
    /// Returns [`GossipError::StaleCompletion`] for a wrong peer or sequence.
    pub fn complete(
        &mut self,
        peer: NodeId,
        sequence: u64,
        disposition: GossipDisposition,
    ) -> Result<(), GossipError> {
        let queue = self
            .peers
            .get_mut(&peer)
            .ok_or(GossipError::StaleCompletion)?;
        let in_flight = queue
            .in_flight
            .get(&sequence)
            .ok_or(GossipError::StaleCompletion)?;
        if disposition == GossipDisposition::Retry {
            return Ok(());
        }

        if disposition == GossipDisposition::RetrySplit {
            if in_flight.items.len() == 1 {
                return Ok(());
            }
            let reduced_items = (in_flight.items.len() / 2).max(1);
            queue.learned_batch_items = Some(
                queue
                    .learned_batch_items
                    .map_or(reduced_items, |current| current.min(reduced_items)),
            );
            let batch = queue
                .in_flight
                .remove(&sequence)
                .ok_or(GossipError::StaleCompletion)?;
            queue.pending_bytes = queue
                .pending_bytes
                .checked_add(batch.bytes)
                .ok_or(GossipError::InvalidLimits)?;
            for item in batch.items.iter().rev() {
                queue.pending.push_front(item.clone());
            }
            if queue.deadline.is_none() {
                queue.deadline = Some(Instant::now());
            }
            return Ok(());
        }

        if let Some(current) = queue.learned_batch_items {
            let increased = current.saturating_add(1).min(self.config.max_batch_items);
            queue.learned_batch_items =
                (increased < self.config.max_batch_items).then_some(increased);
        }

        for item in &in_flight.items {
            item.mark_delivered(peer);
            queue.held_ids.remove(&item.tx_id());
        }
        queue.in_flight.remove(&sequence);
        Ok(())
    }

    /// Takes and clears the peer's one bounded rescan cursor.
    #[cfg(test)]
    pub fn take_retry_cursor(&mut self, peer: NodeId) -> Option<GossipRetryCursor> {
        self.peers
            .get_mut(&peer)
            .and_then(|queue| queue.retry_cursor.take())
    }

    /// Returns the current bounded rescan cursor without consuming it.
    #[must_use]
    pub fn retry_cursor(&self, peer: NodeId) -> Option<GossipRetryCursor> {
        self.peers.get(&peer).and_then(|queue| queue.retry_cursor)
    }

    /// Replaces an unchanged cursor after one bounded rescan page has been
    /// accepted. A concurrent overload always changes the generation, so even
    /// an equal or greater transaction ID cannot be overwritten by a stale page.
    pub fn advance_retry_cursor(
        &mut self,
        peer: NodeId,
        expected: GossipRetryCursor,
        next: Option<TxId>,
    ) -> bool {
        let Some(queue) = self.peers.get_mut(&peer) else {
            return false;
        };
        if queue.retry_cursor != Some(expected) {
            return false;
        }
        if expected.generation == u128::MAX {
            return false;
        }
        if let Some(first_rejected) = next {
            let Some(generation) = self.retry_generation.checked_add(1) else {
                return false;
            };
            self.retry_generation = generation;
            queue.retry_cursor = Some(GossipRetryCursor {
                first_rejected,
                generation,
            });
        } else {
            queue.retry_cursor = None;
        }
        true
    }

    /// Removes all queued and in-flight state for one peer.
    #[cfg(test)]
    pub fn remove_peer(&mut self, peer: NodeId) -> bool {
        self.peers.remove(&peer).is_some()
    }

    fn take_batch(
        &mut self,
        peer: NodeId,
        now: Instant,
        force: bool,
    ) -> Result<Option<Arc<GossipBatch>>, GossipError> {
        let Some(queue) = self.peers.get_mut(&peer) else {
            return Ok(None);
        };
        if queue.in_flight.len() >= self.config.max_in_flight_batches || queue.pending.is_empty() {
            return Ok(None);
        }
        let batch_item_limit = queue
            .learned_batch_items
            .map_or(self.config.max_batch_items, |learned| {
                learned.min(self.config.max_batch_items)
            });
        let threshold_reached = queue.pending.len() >= batch_item_limit
            || queue.pending_bytes >= self.config.max_batch_bytes
            || queue.deadline.is_some_and(|deadline| now >= deadline);
        if !force && !threshold_reached {
            return Ok(None);
        }

        let sequence = queue.next_sequence;
        queue.next_sequence = queue
            .next_sequence
            .checked_add(1)
            .ok_or(GossipError::SequenceOverflow)?;
        let mut items = Vec::with_capacity(batch_item_limit);
        let mut bytes = 0_usize;
        while items.len() < batch_item_limit {
            let Some(next) = queue.pending.front() else {
                break;
            };
            let Some(next_bytes) = bytes.checked_add(next.canonical_len()) else {
                break;
            };
            if next_bytes > self.config.max_batch_bytes {
                break;
            }
            let Some(item) = queue.pending.pop_front() else {
                break;
            };
            queue.pending_bytes -= item.canonical_len();
            bytes = next_bytes;
            items.push(item);
        }
        if queue.pending.is_empty() {
            queue.deadline = None;
        } else {
            queue.deadline = Some(deadline_after(now, self.config.flush_interval));
        }
        let cache_key = (items[0].tx_id(), items.len(), bytes);
        let cached = self
            .batch_cache
            .get(&cache_key)
            .filter(|entry| {
                entry.transactions.len() == items.len()
                    && entry
                        .transactions
                        .iter()
                        .zip(&items)
                        .all(|(a, b)| a.as_ptr() == Arc::as_ptr(&b.transaction))
            })
            .and_then(|entry| entry.encoded.upgrade());
        let fresh_encoding = cached.is_none();
        let encoded = cached.unwrap_or_default();
        let batch = Arc::new(GossipBatch {
            peer,
            sequence,
            items,
            bytes,
            encoded,
        });
        let cache_capacity = self
            .config
            .max_peers
            .saturating_mul(self.config.max_in_flight_batches);
        if fresh_encoding && self.batch_cache.len() >= cache_capacity {
            self.batch_cache
                .retain(|_, entry| entry.encoded.strong_count() != 0);
        }
        if fresh_encoding
            && (self.batch_cache.len() < cache_capacity
                || self.batch_cache.contains_key(&cache_key))
        {
            self.batch_cache.insert(
                cache_key,
                CachedBatchEncoding {
                    transactions: batch
                        .items
                        .iter()
                        .map(|item| Arc::downgrade(&item.transaction))
                        .collect(),
                    encoded: Arc::downgrade(&batch.encoded),
                },
            );
        }
        queue.in_flight.insert(sequence, Arc::clone(&batch));
        Ok(Some(batch))
    }
}

fn next_retry_generation(generation: &mut u128) -> Result<u128, GossipError> {
    let next = generation
        .checked_add(1)
        .ok_or(GossipError::RetryTicketOverflow)?;
    *generation = next;
    Ok(next)
}

fn remember_retry_cursor(queue: &mut PeerQueue, first_rejected: TxId, generation: u128) {
    queue.retry_cursor = Some(GossipRetryCursor {
        first_rejected: queue.retry_cursor.map_or(first_rejected, |cursor| {
            cursor.first_rejected.min(first_rejected)
        }),
        generation,
    });
}

fn deadline_after(now: Instant, interval: Duration) -> Instant {
    now.checked_add(interval).unwrap_or(now)
}

#[cfg(test)]
mod encoding_tests {
    use super::*;

    #[test]
    fn shared_encoding_survives_fast_peer_completion_and_releases_with_last_owner() {
        let mut gossip = GossipCoalescer::new(GossipConfig {
            max_peers: 3,
            max_pending_items_per_peer: 8,
            max_pending_bytes_per_peer: 8192,
            max_batch_items: 2,
            max_batch_bytes: 4096,
            max_in_flight_batches: 2,
            flush_interval: Duration::from_millis(1),
        })
        .unwrap();
        let now = Instant::now();
        let items = crate::tests::prepared_transactions(2);
        for peer in [NodeId(1), NodeId(2), NodeId(3)] {
            gossip
                .try_enqueue(peer, items.iter().cloned(), now)
                .unwrap();
        }
        let slow = gossip.poll_peer(NodeId(1), now).unwrap().unwrap();
        let fast = gossip.poll_peer(NodeId(2), now).unwrap().unwrap();
        slow.prepare(
            4096,
            runtime_transport::TransactionBatchLimits {
                max_transactions: 2,
                max_transaction_bytes: 4096,
            },
        )
        .unwrap();
        gossip
            .complete(NodeId(2), fast.sequence, GossipDisposition::Delivered)
            .unwrap();
        drop(fast);
        let later = gossip.poll_peer(NodeId(3), now).unwrap().unwrap();
        assert!(Arc::ptr_eq(&slow.encoded, &later.encoded));
        assert!(later.encoded.lock().unwrap().is_some());
        let key = (items[0].tx_id(), items.len(), slow.bytes);
        gossip
            .complete(NodeId(1), slow.sequence, GossipDisposition::Delivered)
            .unwrap();
        gossip
            .complete(NodeId(3), later.sequence, GossipDisposition::Delivered)
            .unwrap();
        drop(slow);
        drop(later);
        assert!(gossip.batch_cache[&key].encoded.upgrade().is_none());
        assert!(items.iter().all(|item| Arc::strong_count(item) == 1));
    }

    #[test]
    fn peers_share_only_exact_ordered_batches_and_keep_independent_completion() {
        let mut gossip = GossipCoalescer::new(GossipConfig {
            max_peers: 3,
            max_pending_items_per_peer: 8,
            max_pending_bytes_per_peer: 8192,
            max_batch_items: 2,
            max_batch_bytes: 4096,
            max_in_flight_batches: 2,
            flush_interval: Duration::from_millis(1),
        })
        .unwrap();
        let now = Instant::now();
        let items = crate::tests::prepared_transactions(4);
        for peer in [NodeId(1), NodeId(2)] {
            gossip
                .try_enqueue(peer, items.iter().cloned(), now)
                .unwrap();
        }
        let first = gossip.poll_peer(NodeId(1), now).unwrap().unwrap();
        let later = gossip.poll_peer(NodeId(1), now).unwrap().unwrap();
        let second = gossip.poll_peer(NodeId(2), now).unwrap().unwrap();
        assert!(Arc::ptr_eq(&first.encoded, &second.encoded));
        assert!(!Arc::ptr_eq(&first.encoded, &later.encoded));
        let limits = runtime_transport::TransactionBatchLimits {
            max_transactions: 2,
            max_transaction_bytes: 4096,
        };
        first.prepare(4096, limits).unwrap();
        assert!(second.encoded.lock().unwrap().is_some());
        gossip
            .complete(NodeId(1), first.sequence, GossipDisposition::Delivered)
            .unwrap();
        assert_eq!(gossip.held_items(NodeId(2)), 4);
        assert_eq!(gossip.held_items(NodeId(1)), 2);
        gossip
            .try_enqueue(NodeId(3), items[..2].iter().rev().cloned(), now)
            .unwrap();
        let reversed = gossip.poll_peer(NodeId(3), now).unwrap().unwrap();
        assert!(!Arc::ptr_eq(&second.encoded, &reversed.encoded));
        assert!(gossip.batch_cache.len() <= 6);
    }
}
