//! Deterministic virtual network.

use std::collections::BTreeMap;

use super::{BTreeSet, NodeId, Ordering, SimulationError};

/// A deterministic envelope ordered by `(deliver_at, sequence)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduledEnvelope<T> {
    pub deliver_at_ms: u64,
    pub sequence: u64,
    pub sender: NodeId,
    pub recipient: NodeId,
    pub payload: T,
}

impl<T: Eq> Ord for ScheduledEnvelope<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.deliver_at_ms, self.sequence).cmp(&(other.deliver_at_ms, other.sequence))
    }
}

impl<T: Eq> PartialOrd for ScheduledEnvelope<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Per-link envelopes ordered by delivery time and sequence.
type LinkQueue<T> = BTreeMap<(u64, u64), ScheduledEnvelope<T>>;

/// Single-threaded virtual network with explicit partition and duplication.
#[derive(Clone, Debug)]
pub struct VirtualNetwork<T> {
    now_ms: u64,
    next_sequence: u64,
    queue: BTreeMap<(NodeId, NodeId), LinkQueue<T>>,
    blocked: BTreeSet<(NodeId, NodeId)>,
}

impl<T> Default for VirtualNetwork<T> {
    fn default() -> Self {
        Self {
            now_ms: 0,
            next_sequence: 0,
            queue: BTreeMap::new(),
            blocked: BTreeSet::new(),
        }
    }
}

impl<T: Clone + Eq> VirtualNetwork<T> {
    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn partition(&mut self, left: NodeId, right: NodeId) {
        self.blocked.insert((left, right));
        self.blocked.insert((right, left));
    }

    pub fn heal(&mut self, left: NodeId, right: NodeId) {
        self.blocked.remove(&(left, right));
        self.blocked.remove(&(right, left));
    }

    /// Enqueues one message using checked virtual-time arithmetic.
    ///
    /// # Errors
    /// Returns an error if the virtual clock or sequence space is exhausted.
    pub fn send(
        &mut self,
        sender: NodeId,
        recipient: NodeId,
        delay_ms: u64,
        payload: T,
    ) -> Result<u64, SimulationError> {
        let deliver_at_ms = self
            .now_ms
            .checked_add(delay_ms)
            .ok_or(SimulationError::ClockOverflow)?;
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(SimulationError::SequenceOverflow)?;
        self.queue.entry((sender, recipient)).or_default().insert(
            (deliver_at_ms, sequence),
            ScheduledEnvelope {
                deliver_at_ms,
                sequence,
                sender,
                recipient,
                payload,
            },
        );
        Ok(sequence)
    }

    /// Adds a byte-for-byte duplicate with a distinct deterministic sequence.
    ///
    /// # Errors
    /// Returns an error for an unknown sequence or exhausted clock/sequence.
    pub fn duplicate(
        &mut self,
        sequence: u64,
        extra_delay_ms: u64,
    ) -> Result<u64, SimulationError> {
        let original = self
            .queue
            .values()
            .flat_map(std::collections::BTreeMap::values)
            .find(|envelope| envelope.sequence == sequence)
            .cloned()
            .ok_or(SimulationError::UnknownEnvelope(sequence))?;
        let delay = original
            .deliver_at_ms
            .checked_add(extra_delay_ms)
            .ok_or(SimulationError::ClockOverflow)?;
        let duplicate_sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(SimulationError::SequenceOverflow)?;
        self.queue
            .entry((original.sender, original.recipient))
            .or_default()
            .insert(
                (delay, duplicate_sequence),
                ScheduledEnvelope {
                    deliver_at_ms: delay,
                    sequence: duplicate_sequence,
                    ..original
                },
            );
        Ok(duplicate_sequence)
    }

    /// Advances to an absolute instant and returns all deliverable messages in
    /// stable order. Partitioned messages stay queued so healing is explicit.
    ///
    /// # Errors
    /// Returns an error if `target_ms` is earlier than the current virtual time.
    pub fn advance_to(
        &mut self,
        target_ms: u64,
    ) -> Result<Vec<ScheduledEnvelope<T>>, SimulationError> {
        if target_ms < self.now_ms {
            return Err(SimulationError::ClockReversal);
        }
        self.now_ms = target_ms;
        let mut delivered = Vec::new();
        for (link, pending) in &mut self.queue {
            if self.blocked.contains(link) {
                continue;
            }
            while pending
                .first_key_value()
                .is_some_and(|((at, _), _)| *at <= self.now_ms)
            {
                if let Some((_, envelope)) = pending.pop_first() {
                    delivered.push(envelope);
                }
            }
        }
        self.queue.retain(|_, pending| !pending.is_empty());
        delivered.sort_unstable();
        Ok(delivered)
    }

    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.values().map(BTreeMap::len).sum()
    }
}
