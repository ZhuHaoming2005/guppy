//! Bounded, process-local Performance measurements, without HTTP or storage.

use serde::Serialize;
use std::sync::Arc;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, PoisonError},
    time::Instant,
};
use types::{ActionObjectKind, ActionObjectRef, BlockId};

pub const PERFORMANCE_SAMPLE_CAPACITY: usize = 262_144;
pub const PERFORMANCE_QUERY_LIMIT: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommittedBlockMeasurement {
    pub block_id: BlockId,
    pub height: u64,
    pub transaction_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LocalProposalMeasurement {
    latency_started_at_ns: Option<u64>,
    latency_ended_at_ns: Option<u64>,
    build_started_at_ns: Option<u64>,
    proposal_ready_at_ns: u64,
    proposed_at_ns: u64,
    height: u64,
    transaction_count: u32,
    pending_transactions: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LocalProposalCandidate {
    build_started_at_ns: Option<u64>,
    proposal_ready_at_ns: u64,
    height: u64,
    transaction_count: u32,
    pending_transactions: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedBlockMeasurement {
    sequence: u64,
    block_id: BlockId,
    height: u64,
    transaction_count: u32,
    committed_at_ns: u64,
    local_proposal: Option<LocalProposalMeasurement>,
}

#[derive(Debug)]
struct SequencedEntry<T> {
    ordinal: u128,
    value: T,
}

/// Hash lookup plus a bounded insertion-order queue. Removals leave cheap
/// tombstones in the queue; each tombstone is skipped once, and the queue is
/// compacted when its slack reaches one additional capacity. Thus lookup and
/// removal are expected O(1), while eviction and compaction are amortized O(1).
#[derive(Debug)]
struct BoundedSequenceMap<T> {
    capacity: usize,
    next_ordinal: u128,
    entries: HashMap<BlockId, SequencedEntry<T>>,
    order: VecDeque<(u128, BlockId)>,
}

impl<T> BoundedSequenceMap<T> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            next_ordinal: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn contains_key(&self, block_id: &BlockId) -> bool {
        self.entries.contains_key(block_id)
    }

    fn get_mut(&mut self, block_id: &BlockId) -> Option<&mut T> {
        self.entries.get_mut(block_id).map(|entry| &mut entry.value)
    }

    fn remove(&mut self, block_id: &BlockId) -> Option<T> {
        self.entries.remove(block_id).map(|entry| entry.value)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Inserts a key known to be absent and returns whether one live entry was
    /// evicted to preserve the configured capacity.
    fn insert_new(&mut self, block_id: BlockId, value: T) -> bool {
        debug_assert!(!self.entries.contains_key(&block_id));
        let evicted = if self.entries.len() >= self.capacity {
            self.evict_oldest();
            true
        } else {
            false
        };
        self.compact_order_if_needed();
        let ordinal = self.allocate_ordinal();
        self.entries
            .insert(block_id, SequencedEntry { ordinal, value });
        self.order.push_back((ordinal, block_id));
        evicted
    }

    fn evict_oldest(&mut self) {
        loop {
            let (ordinal, block_id) = self
                .order
                .pop_front()
                .expect("a full bounded sequence map has a live order entry");
            let is_current = self
                .entries
                .get(&block_id)
                .is_some_and(|entry| entry.ordinal == ordinal);
            if is_current {
                self.entries.remove(&block_id);
                return;
            }
        }
    }

    fn compact_order_if_needed(&mut self) {
        let maximum_order_len = self.capacity.saturating_mul(2);
        if self.order.len() < maximum_order_len {
            return;
        }
        let entries = &self.entries;
        self.order.retain(|(ordinal, block_id)| {
            entries
                .get(block_id)
                .is_some_and(|entry| entry.ordinal == *ordinal)
        });
    }

    fn allocate_ordinal(&mut self) -> u128 {
        if self.next_ordinal == u128::MAX {
            self.resequence();
        }
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        ordinal
    }

    fn resequence(&mut self) {
        let entries = &self.entries;
        self.order.retain(|(ordinal, block_id)| {
            entries
                .get(block_id)
                .is_some_and(|entry| entry.ordinal == *ordinal)
        });
        for (index, (ordinal, block_id)) in self.order.iter_mut().enumerate() {
            *ordinal = u128::try_from(index).expect("usize ordinal fits u128");
            self.entries
                .get_mut(block_id)
                .expect("compacted order entry remains resident")
                .ordinal = *ordinal;
        }
        self.next_ordinal = u128::try_from(self.order.len()).expect("usize order length fits u128");
    }
}

#[derive(Debug)]
struct ProposalState {
    proposal_candidates: BoundedSequenceMap<LocalProposalCandidate>,
    local_proposals: BoundedSequenceMap<LocalProposalMeasurement>,
    proposal_overwrite_count: u64,
}

impl ProposalState {
    fn new(capacity: usize) -> Self {
        Self {
            proposal_candidates: BoundedSequenceMap::new(capacity),
            local_proposals: BoundedSequenceMap::new(capacity),
            proposal_overwrite_count: 0,
        }
    }
}

#[derive(Debug, Default)]
struct CommittedState {
    next_sequence: u64,
    committed: VecDeque<Arc<RetainedBlockMeasurement>>,
    sample_overwrite_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PerformanceBlockSample {
    pub latency_started_at_ns: Option<String>,
    pub latency_ns: Option<String>,
    pub sequence: String,
    pub block_id: String,
    pub height: String,
    pub transaction_count: u32,
    pub committed_at_ns: String,
    pub locally_proposed: bool,
    pub build_started_at_ns: Option<String>,
    pub proposal_ready_at_ns: Option<String>,
    pub proposed_at_ns: Option<String>,
    pub proposal_build_ns: Option<String>,
    pub proposal_ready_to_send_ns: Option<String>,
    pub build_start_to_commit_ns: Option<String>,
    pub pending_transactions_at_proposal: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PerformanceSnapshot {
    pub ready: bool,
    pub clock: &'static str,
    pub build_boundary: &'static str,
    pub proposal_ready_boundary: &'static str,
    pub proposal_boundary: &'static str,
    pub commit_boundary: &'static str,
    pub latency_end_boundary: &'static str,
    pub now_ns: String,
    pub current_sequence: String,
    pub retention_floor_sequence: String,
    pub samples_lost: bool,
    pub has_more: bool,
    pub pending_transactions: String,
    pub established_peer_count: Option<String>,
    pub retained_local_proposals: String,
    pub sample_overwrite_count: String,
    pub proposal_overwrite_count: String,
    pub samples: Vec<PerformanceBlockSample>,
}

/// Low-overhead, bounded boot-local collector.
#[derive(Debug)]
pub struct PerformanceMetrics {
    origin: Instant,
    capacity: usize,
    local_confirmation: std::sync::atomic::AtomicBool,
    proposals: Mutex<ProposalState>,
    committed: Mutex<CommittedState>,
}

impl Default for PerformanceMetrics {
    fn default() -> Self {
        Self::new(PERFORMANCE_SAMPLE_CAPACITY)
    }
}

impl consensus_api::LocalConfirmationObserver for PerformanceMetrics {
    fn confirmed(&self, block_id: BlockId) {
        self.record_local_confirmation(block_id, Instant::now());
    }
}

impl PerformanceMetrics {
    pub fn use_local_confirmation(&self, enabled: bool) {
        self.local_confirmation
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    fn record_local_confirmation(&self, block_id: BlockId, at: Instant) {
        let mut state = self
            .proposals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(proposal) = state.local_proposals.get_mut(&block_id) {
            proposal
                .latency_ended_at_ns
                .get_or_insert(self.timestamp_ns(at));
        }
    }

    /// Creates a bounded boot-local collector.
    ///
    /// # Panics
    /// Panics when `capacity` is zero.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "performance sample capacity must be positive");
        Self {
            origin: Instant::now(),
            local_confirmation: std::sync::atomic::AtomicBool::new(false),
            capacity,
            proposals: Mutex::new(ProposalState::new(capacity)),
            committed: Mutex::new(CommittedState::default()),
        }
    }

    pub fn stage_local_proposal(
        &self,
        block_id: BlockId,
        height: u64,
        transaction_count: u32,
        pending_transactions: Option<u64>,
        build_started_at: Option<Instant>,
    ) {
        self.stage_local_proposal_at(
            block_id,
            height,
            transaction_count,
            pending_transactions,
            build_started_at,
            Instant::now(),
        );
    }

    fn stage_local_proposal_at(
        &self,
        block_id: BlockId,
        height: u64,
        transaction_count: u32,
        pending_transactions: Option<u64>,
        build_started_at: Option<Instant>,
        proposal_ready_at: Instant,
    ) {
        let build_started_at_ns = build_started_at.map(|value| self.timestamp_ns(value));
        let proposal_ready_at_ns = self.timestamp_ns(proposal_ready_at);
        let mut state = self
            .proposals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.local_proposals.contains_key(&block_id) {
            return;
        }
        if let Some(candidate) = state.proposal_candidates.get_mut(&block_id) {
            if candidate.height == height
                && candidate.transaction_count == transaction_count
                && pending_transactions.is_some()
            {
                candidate.pending_transactions = pending_transactions;
            }
            return;
        }
        if state.proposal_candidates.insert_new(
            block_id,
            LocalProposalCandidate {
                build_started_at_ns,
                proposal_ready_at_ns,
                height,
                transaction_count,
                pending_transactions,
            },
        ) {
            state.proposal_overwrite_count = state.proposal_overwrite_count.saturating_add(1);
        }
    }

    /// Confirms the exact proposal boundary after a regular-block SEND has
    /// been accepted by the node's dispatcher.
    pub fn confirm_local_proposal(&self, block_id: BlockId) -> bool {
        let now = Instant::now();
        self.confirm_local_proposal_at(block_id, now, Some(now))
    }

    fn confirm_local_proposal_at(
        &self,
        block_id: BlockId,
        timestamp: Instant,
        latency_start: Option<Instant>,
    ) -> bool {
        let proposed_at_ns = self.timestamp_ns(timestamp);
        let latency_started_at_ns = latency_start
            .filter(|start| self.origin <= *start && *start <= timestamp)
            .map(|start| self.timestamp_ns(start));
        let mut state = self
            .proposals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.local_proposals.contains_key(&block_id) {
            return false;
        }
        let Some(candidate) = state.proposal_candidates.remove(&block_id) else {
            return false;
        };
        if state.local_proposals.insert_new(
            block_id,
            LocalProposalMeasurement {
                latency_started_at_ns,
                latency_ended_at_ns: None,
                build_started_at_ns: candidate.build_started_at_ns,
                proposal_ready_at_ns: candidate.proposal_ready_at_ns,
                proposed_at_ns,
                height: candidate.height,
                transaction_count: candidate.transaction_count,
                pending_transactions: candidate.pending_transactions,
            },
        ) {
            state.proposal_overwrite_count = state.proposal_overwrite_count.saturating_add(1);
        }
        true
    }

    /// Confirms regular-block references without decoding a concrete protocol payload.
    #[must_use]
    pub fn confirm_declared_block_refs(
        &self,
        references: &[ActionObjectRef],
        latency_start: Option<Instant>,
    ) -> usize {
        let timestamp = Instant::now();
        references
            .iter()
            .filter(|reference| reference.object_kind == ActionObjectKind::RegularBlock)
            .filter(|reference| {
                self.confirm_local_proposal_at(
                    BlockId(reference.object_id.0),
                    timestamp,
                    latency_start,
                )
            })
            .count()
    }

    pub fn record_committed_blocks(
        &self,
        blocks: &[CommittedBlockMeasurement],
        committed_at: Instant,
    ) {
        if blocks.is_empty() {
            return;
        }
        let committed_at_ns = self.timestamp_ns(committed_at);
        let local_confirmation = self
            .local_confirmation
            .load(std::sync::atomic::Ordering::Relaxed);
        let local_proposals = {
            let mut state = self
                .proposals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            blocks
                .iter()
                .map(|block| {
                    state.proposal_candidates.remove(&block.block_id);
                    state
                        .local_proposals
                        .remove(&block.block_id)
                        .filter(|proposal| {
                            proposal.height == block.height
                                && proposal.transaction_count == block.transaction_count
                                && proposal.proposed_at_ns <= committed_at_ns
                        })
                        .map(|mut proposal| {
                            if !local_confirmation {
                                proposal.latency_ended_at_ns = Some(committed_at_ns);
                            }
                            proposal
                        })
                })
                .collect::<Vec<_>>()
        };
        let mut state = self
            .committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (block, local_proposal) in blocks.iter().zip(local_proposals) {
            state.next_sequence = state.next_sequence.saturating_add(1);
            let measurement = RetainedBlockMeasurement {
                sequence: state.next_sequence,
                block_id: block.block_id,
                height: block.height,
                transaction_count: block.transaction_count,
                committed_at_ns,
                local_proposal,
            };
            if state.committed.len() >= self.capacity {
                state.committed.pop_front();
                state.sample_overwrite_count = state.sample_overwrite_count.saturating_add(1);
            }
            state.committed.push_back(Arc::new(measurement));
        }
    }

    #[must_use]
    /// # Panics
    /// Panics if an internally computed retained-sample index violates its bounds.
    pub fn snapshot(
        &self,
        after_sequence: u64,
        limit: usize,
        pending_transactions: usize,
        ready: bool,
        established_peer_count: Option<usize>,
    ) -> PerformanceSnapshot {
        self.snapshot_with_hook(
            after_sequence,
            limit,
            pending_transactions,
            ready,
            established_peer_count,
            || {},
        )
    }

    fn snapshot_with_hook(
        &self,
        after_sequence: u64,
        limit: usize,
        pending_transactions: usize,
        ready: bool,
        established_peer_count: Option<usize>,
        before_committed_lock: impl FnOnce(),
    ) -> PerformanceSnapshot {
        let limit = limit.min(PERFORMANCE_QUERY_LIMIT);
        before_committed_lock();
        let (
            now_ns,
            current_sequence,
            retention_floor,
            samples_lost,
            has_more,
            sample_overwrite_count,
            retained,
        ) = {
            let state = self
                .committed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // A boundary's time and sequence must describe the same committed
            // prefix, even when a large batch arrives while this reader waits.
            let now_ns = self.timestamp_ns(Instant::now());
            let window = retained_window(&state, after_sequence, limit);
            let retained = (window.start..window.end)
                .map(|index| {
                    state
                        .committed
                        .get(index)
                        .expect("computed committed window remains in bounds")
                        .clone()
                })
                .collect::<Vec<_>>();
            (
                now_ns,
                state.next_sequence,
                window.retention_floor,
                window.samples_lost,
                window.has_more,
                state.sample_overwrite_count,
                retained,
            )
        };
        let (retained_local_proposals, proposal_overwrite_count) = {
            let state = self
                .proposals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (state.local_proposals.len(), state.proposal_overwrite_count)
        };

        PerformanceSnapshot {
            ready,
            clock: "PROCESS_MONOTONIC",
            build_boundary: "LOCAL_PROPOSAL_BUILD_STARTED",
            proposal_ready_boundary: "PROPOSAL_INSTALLED_IN_MEMORY",
            proposal_boundary: "CONSENSUS_PROPOSAL_SEND_DISPATCHED",
            commit_boundary: "AUTHORITATIVE_LEDGER_COMMIT_RETURNED",
            latency_end_boundary: if self
                .local_confirmation
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                "LOCAL_FAST_CONFIRMATION"
            } else {
                "AUTHORITATIVE_LEDGER_COMMIT_RETURNED"
            },
            now_ns: now_ns.to_string(),
            current_sequence: current_sequence.to_string(),
            retention_floor_sequence: retention_floor.to_string(),
            samples_lost,
            has_more,
            pending_transactions: pending_transactions.to_string(),
            established_peer_count: established_peer_count.map(|count| count.to_string()),
            retained_local_proposals: retained_local_proposals.to_string(),
            sample_overwrite_count: sample_overwrite_count.to_string(),
            proposal_overwrite_count: proposal_overwrite_count.to_string(),
            samples: retained
                .into_iter()
                .map(|sample| project_sample(sample.as_ref()))
                .collect(),
        }
    }

    fn timestamp_ns(&self, timestamp: Instant) -> u64 {
        u64::try_from(timestamp.saturating_duration_since(self.origin).as_nanos())
            .unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetainedWindow {
    retention_floor: u64,
    samples_lost: bool,
    start: usize,
    end: usize,
    has_more: bool,
}

fn retained_window(state: &CommittedState, after_sequence: u64, limit: usize) -> RetainedWindow {
    let len = state.committed.len();
    let retention_floor = state.committed.front().map_or_else(
        || state.next_sequence.saturating_add(1),
        |sample| sample.sequence,
    );
    let samples_lost = after_sequence.saturating_add(1) < retention_floor;
    let effective_after = if samples_lost {
        retention_floor.saturating_sub(1)
    } else {
        after_sequence
    };
    let start = if len == 0 || effective_after >= state.next_sequence {
        len
    } else {
        let first_requested = effective_after
            .checked_add(1)
            .expect("an in-range sequence below current cannot overflow");
        usize::try_from(first_requested.saturating_sub(retention_floor))
            .unwrap_or(len)
            .min(len)
    };
    let end = start.saturating_add(limit).min(len);
    RetainedWindow {
        retention_floor,
        samples_lost,
        start,
        end,
        has_more: end < len,
    }
}

fn project_sample(sample: &RetainedBlockMeasurement) -> PerformanceBlockSample {
    let latency_started_at_ns = sample
        .local_proposal
        .as_ref()
        .and_then(|proposal| proposal.latency_started_at_ns);
    let latency_ns = latency_started_at_ns.and_then(|start| {
        sample
            .local_proposal
            .as_ref()?
            .latency_ended_at_ns?
            .checked_sub(start)
    });
    let build_started_at_ns = sample
        .local_proposal
        .as_ref()
        .and_then(|proposal| proposal.build_started_at_ns);
    let proposal_ready_at_ns = sample
        .local_proposal
        .as_ref()
        .map(|proposal| proposal.proposal_ready_at_ns);
    let proposed_at_ns = sample
        .local_proposal
        .as_ref()
        .map(|proposal| proposal.proposed_at_ns);
    let proposal_build_ns = build_started_at_ns
        .and_then(|started| proposal_ready_at_ns.and_then(|ready| ready.checked_sub(started)));
    let proposal_ready_to_send_ns = proposal_ready_at_ns
        .and_then(|ready| proposed_at_ns.and_then(|proposed| proposed.checked_sub(ready)));
    let build_start_to_commit_ns =
        build_started_at_ns.and_then(|started| sample.committed_at_ns.checked_sub(started));
    PerformanceBlockSample {
        latency_started_at_ns: latency_started_at_ns.map(|value| value.to_string()),
        latency_ns: latency_ns.map(|value| value.to_string()),
        sequence: sample.sequence.to_string(),
        block_id: hex::encode(sample.block_id.0),
        height: sample.height.to_string(),
        transaction_count: sample.transaction_count,
        committed_at_ns: sample.committed_at_ns.to_string(),
        locally_proposed: sample.local_proposal.is_some(),
        build_started_at_ns: build_started_at_ns.map(|value| value.to_string()),
        proposal_ready_at_ns: proposal_ready_at_ns.map(|value| value.to_string()),
        proposed_at_ns: proposed_at_ns.map(|value| value.to_string()),
        proposal_build_ns: proposal_build_ns.map(|value| value.to_string()),
        proposal_ready_to_send_ns: proposal_ready_to_send_ns.map(|value| value.to_string()),
        build_start_to_commit_ns: build_start_to_commit_ns.map(|value| value.to_string()),
        pending_transactions_at_proposal: sample
            .local_proposal
            .as_ref()
            .and_then(|proposal| proposal.pending_transactions)
            .map(|value| value.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, mpsc},
        thread,
        time::Duration,
    };

    use types::Hash32;

    use super::*;

    fn block(value: u8, height: u64, transactions: u32) -> CommittedBlockMeasurement {
        CommittedBlockMeasurement {
            block_id: BlockId([value; 32]),
            height,
            transaction_count: transactions,
        }
    }

    #[test]
    fn local_confirmation_ends_latency_without_changing_commit_time() {
        let metrics = PerformanceMetrics::new(8);
        metrics.use_local_confirmation(true);
        let start = metrics.origin;
        for id in [1, 2] {
            metrics.stage_local_proposal_at(
                BlockId([id; 32]),
                u64::from(id),
                10,
                Some(40),
                Some(start),
                start,
            );
            assert!(metrics.confirm_local_proposal_at(BlockId([id; 32]), start, Some(start)));
        }
        metrics.record_local_confirmation(BlockId([1; 32]), start + Duration::from_millis(201));
        metrics.record_local_confirmation(BlockId([1; 32]), start + Duration::from_millis(250));
        metrics.record_committed_blocks(
            &[block(1, 1, 10), block(2, 2, 10)],
            start + Duration::from_millis(301),
        );
        let snapshot = metrics.snapshot(0, 8, 30, true, Some(3));
        assert_eq!(snapshot.latency_end_boundary, "LOCAL_FAST_CONFIRMATION");
        assert_eq!(snapshot.samples[0].latency_ns.as_deref(), Some("201000000"));
        assert_eq!(snapshot.samples[0].committed_at_ns, "301000000");
        assert_eq!(snapshot.samples[1].latency_ns, None);
    }

    #[test]
    fn local_proposal_latency_uses_one_monotonic_clock() {
        let metrics = PerformanceMetrics::new(8);
        let build_started = metrics.origin + Duration::from_millis(1);
        let ready = metrics.origin + Duration::from_millis(5);
        let proposed = metrics.origin + Duration::from_millis(7);
        let committed = metrics.origin + Duration::from_millis(17);
        metrics.stage_local_proposal_at(
            BlockId([1; 32]),
            1,
            10,
            Some(40),
            Some(build_started),
            ready,
        );
        assert!(metrics.confirm_local_proposal_at(BlockId([1; 32]), proposed, Some(proposed)));
        metrics.record_committed_blocks(&[block(1, 1, 10)], committed);

        let snapshot = metrics.snapshot(0, 8, 30, true, Some(3));
        assert_eq!(snapshot.established_peer_count.as_deref(), Some("3"));
        assert_eq!(snapshot.samples.len(), 1);
        assert_eq!(snapshot.samples[0].latency_ns.as_deref(), Some("10000000"));
        assert_eq!(
            snapshot.samples[0].proposal_build_ns.as_deref(),
            Some("4000000")
        );
        assert_eq!(
            snapshot.samples[0].proposal_ready_to_send_ns.as_deref(),
            Some("2000000")
        );
        assert_eq!(
            snapshot.samples[0].build_start_to_commit_ns.as_deref(),
            Some("16000000")
        );
        assert_eq!(
            snapshot.samples[0]
                .pending_transactions_at_proposal
                .as_deref(),
            Some("40")
        );
        assert_eq!(snapshot.pending_transactions, "30");
        assert!(!snapshot.samples_lost);
    }

    #[test]
    fn scheduled_latency_includes_build_and_publication_without_moving_the_slot() {
        let metrics = PerformanceMetrics::new(8);
        for (value, start_ms, commit_ms) in [(1, 10, 1518), (2, 1010, 1523)] {
            let start = metrics.origin + Duration::from_millis(start_ms);
            metrics.stage_local_proposal_at(
                BlockId([value; 32]),
                u64::from(value),
                1000,
                Some(8000),
                Some(start + Duration::from_millis(2)),
                start + Duration::from_millis(48),
            );
            assert!(metrics.confirm_local_proposal_at(
                BlockId([value; 32]),
                start + Duration::from_millis(54),
                Some(start),
            ));
            // A repeated SEND must not reset either timestamp.
            assert!(!metrics.confirm_local_proposal_at(
                BlockId([value; 32]),
                start + Duration::from_millis(60),
                Some(start),
            ));
            metrics.record_committed_blocks(
                &[block(value, u64::from(value), 1000)],
                metrics.origin + Duration::from_millis(commit_ms),
            );
        }
        let samples = metrics.snapshot(0, 8, 0, true, None).samples;
        assert_eq!(samples[0].latency_ns.as_deref(), Some("1508000000"));
        assert_eq!(samples[1].latency_ns.as_deref(), Some("513000000"));
    }

    #[test]
    fn snapshot_boundary_follows_a_batch_committed_before_its_lock() {
        let metrics = PerformanceMetrics::new(512);
        let committed = (1..=200_u64)
            .map(|height| {
                let mut id = [0; 32];
                id[..8].copy_from_slice(&height.to_le_bytes());
                CommittedBlockMeasurement {
                    block_id: BlockId(id),
                    height,
                    transaction_count: 1,
                }
            })
            .collect::<Vec<_>>();
        let boundary = metrics.snapshot_with_hook(0, 512, 0, true, None, || {
            metrics.record_committed_blocks(&committed, Instant::now());
        });
        let boundary_ns = boundary.now_ns.parse::<u64>().expect("boundary timestamp");
        assert_eq!(boundary.current_sequence, "200");
        assert_eq!(boundary.samples.len(), 200);
        assert!(boundary.samples.iter().all(|sample| {
            sample
                .committed_at_ns
                .parse::<u64>()
                .expect("commit timestamp")
                <= boundary_ns
        }));

        metrics.record_committed_blocks(&[block(201, 201, 1)], Instant::now());
        let subsequent = metrics.snapshot(200, 512, 0, true, None);
        assert_eq!(subsequent.samples.len(), 1);
        assert_eq!(subsequent.samples[0].sequence, "201");
        assert!(!subsequent.samples_lost);
    }

    #[test]
    fn unconfirmed_proposal_candidate_does_not_create_latency() {
        let metrics = PerformanceMetrics::new(8);
        metrics.stage_local_proposal_at(
            BlockId([4; 32]),
            4,
            10,
            Some(40),
            None,
            metrics.origin + Duration::from_millis(5),
        );
        metrics.record_committed_blocks(
            &[block(4, 4, 10)],
            metrics.origin + Duration::from_millis(17),
        );

        let snapshot = metrics.snapshot(0, 8, 0, true, None);
        assert!(!snapshot.samples[0].locally_proposed);
        assert_eq!(snapshot.samples[0].latency_ns, None);
        assert_eq!(snapshot.retained_local_proposals, "0");
    }

    #[test]
    fn retention_loss_is_explicit_and_pagination_is_stable() {
        let metrics = PerformanceMetrics::new(2);
        for value in 1..=3 {
            metrics.record_committed_blocks(
                &[block(value, u64::from(value), 1)],
                metrics.origin + Duration::from_millis(u64::from(value)),
            );
        }

        let first = metrics.snapshot(0, 1, 0, true, None);
        assert!(first.samples_lost);
        assert!(first.has_more);
        assert_eq!(first.retention_floor_sequence, "2");
        assert_eq!(first.sample_overwrite_count, "1");
        assert_eq!(first.samples[0].sequence, "2");
        let second = metrics.snapshot(2, 1, 0, true, None);
        assert!(!second.samples_lost);
        assert!(!second.has_more);
        assert_eq!(second.samples[0].sequence, "3");
    }

    #[test]
    fn declared_regular_block_refs_confirm_once_without_payload_decoding() {
        let metrics = PerformanceMetrics::new(4);
        metrics.stage_local_proposal(BlockId([7; 32]), 7, 3, Some(9), None);
        let references = [
            ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([7; 32]),
            },
            ActionObjectRef {
                object_kind: ActionObjectKind::DecisionEvidence,
                object_id: Hash32([8; 32]),
            },
        ];
        assert_eq!(metrics.confirm_declared_block_refs(&references, None), 1);
        assert_eq!(metrics.confirm_declared_block_refs(&references, None), 0);
        metrics.record_committed_blocks(&[block(7, 7, 3)], Instant::now());
        let sample = &metrics.snapshot(0, 4, 0, true, None).samples[0];
        assert!(sample.proposed_at_ns.is_some());
        assert_eq!(sample.latency_ns, None);
    }

    #[test]
    fn proposal_tracking_is_bounded_and_reports_eviction() {
        let metrics = PerformanceMetrics::new(1);
        metrics.stage_local_proposal(BlockId([1; 32]), 1, 1, Some(2), None);
        metrics.stage_local_proposal(BlockId([2; 32]), 2, 1, Some(2), None);
        assert!(!metrics.confirm_local_proposal(BlockId([1; 32])));
        assert!(metrics.confirm_local_proposal(BlockId([2; 32])));
        assert_eq!(
            metrics
                .snapshot(0, 0, 0, true, Some(0))
                .proposal_overwrite_count,
            "1"
        );
    }

    #[test]
    fn lazy_proposal_order_tombstones_remain_bounded() {
        let mut proposals = BoundedSequenceMap::new(2);
        let retained = BlockId([1; 32]);
        let transient = BlockId([2; 32]);
        assert!(!proposals.insert_new(retained, ()));
        for _ in 0..10_000 {
            assert!(!proposals.insert_new(transient, ()));
            assert_eq!(proposals.remove(&transient), Some(()));
        }
        assert!(proposals.contains_key(&retained));
        assert_eq!(proposals.len(), 1);
        assert!(proposals.order.len() <= proposals.capacity.saturating_mul(2));
    }

    #[test]
    fn query_after_max_sequence_reads_no_retained_samples() {
        let metrics = PerformanceMetrics::new(1_024);
        for value in 1..=1_024_u64 {
            let mut id = [0_u8; 32];
            id[..8].copy_from_slice(&value.to_le_bytes());
            metrics.record_committed_blocks(
                &[CommittedBlockMeasurement {
                    block_id: BlockId(id),
                    height: value,
                    transaction_count: 1,
                }],
                metrics.origin + Duration::from_nanos(value),
            );
        }
        let state = metrics
            .committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let window = retained_window(&state, u64::MAX, PERFORMANCE_QUERY_LIMIT);
        assert_eq!(window.start, state.committed.len());
        assert_eq!(window.end, state.committed.len());
        assert!(!window.has_more);
        drop(state);

        let snapshot = metrics.snapshot(u64::MAX, PERFORMANCE_QUERY_LIMIT, 0, true, None);
        assert_eq!(snapshot.samples, [] as [PerformanceBlockSample; 0]);
        assert!(!snapshot.has_more);
    }

    #[test]
    fn proposal_hook_does_not_wait_for_committed_query_lock() {
        let metrics = Arc::new(PerformanceMetrics::new(4));
        let committed_guard = metrics
            .committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let worker_metrics = Arc::clone(&metrics);
        let (completed, observed) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            worker_metrics.stage_local_proposal(BlockId([9; 32]), 9, 1, None, None);
            completed.send(()).expect("report hook completion");
        });
        observed
            .recv_timeout(Duration::from_secs(1))
            .expect("proposal hook uses an independent lock");
        drop(committed_guard);
        worker.join().expect("proposal hook worker");
    }
}
