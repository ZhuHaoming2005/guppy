use runtime_transport::AuthenticatedProtocol;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, Weak},
};
use types::{ConsensusPosition, Hash32};

type Key = (u16, Hash32);

#[derive(Clone, Copy, Default)]
struct Counts {
    received: u64,
    suppressed: u64,
    bytes: u64,
}

struct Accepted {
    bytes: Arc<[u8]>,
    position: ConsensusPosition,
    arrival: u64,
}

#[derive(Default)]
struct Entries {
    values: BTreeMap<Key, Accepted>,
    order: VecDeque<Key>,
    bytes: usize,
}

/// Successful host admission only; envelope authentication remains upstream.
pub(super) struct IngressCache {
    capacity: usize,
    max_bytes: usize,
    entries: Mutex<Entries>,
    flights: Mutex<BTreeMap<Key, Weak<tokio::sync::Mutex<()>>>>,
    debug: bool,
    counters: Mutex<BTreeMap<(u16, u64), Counts>>,
}

impl IngressCache {
    pub(super) fn new(capacity: usize, max_bytes: usize, debug: bool) -> Self {
        Self {
            capacity: capacity.max(1),
            max_bytes,
            entries: Mutex::default(),
            flights: Mutex::default(),
            debug,
            counters: Mutex::default(),
        }
    }

    fn eligible(protocol: &AuthenticatedProtocol) -> bool {
        protocol.relay_payload
            && protocol.sidecar.is_none()
            && protocol.message.core.recipient.is_none()
    }

    pub(super) async fn flight(
        &self,
        protocol: &AuthenticatedProtocol,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if !Self::eligible(protocol) {
            return None;
        }
        let key = (
            protocol.message.core.payload_kind,
            protocol.message.core.payload_hash,
        );
        let flight = {
            let mut flights = self.flights.lock().ok()?;
            if let Some(flight) = flights.get(&key).and_then(Weak::upgrade) {
                flight
            } else {
                if flights.len() >= self.capacity {
                    flights.retain(|_, flight| flight.strong_count() != 0);
                }
                if flights.len() >= self.capacity {
                    return None;
                }
                let flight = Arc::new(tokio::sync::Mutex::new(()));
                flights.insert(key, Arc::downgrade(&flight));
                flight
            }
        };
        Some(flight.lock_owned().await)
    }

    pub(super) fn duplicate(&self, protocol: &AuthenticatedProtocol, arrival: u64) -> bool {
        let core = &protocol.message.core;
        let duplicate = Self::eligible(protocol)
            && self.entries.lock().is_ok_and(|entries| {
                entries
                    .values
                    .get(&(core.payload_kind, core.payload_hash))
                    .is_some_and(|known| {
                        known.bytes == protocol.message.payload_borsh
                            && known.position == core.consensus_position
                            && known.arrival <= arrival
                    })
            });
        if self.debug
            && let Ok(mut counters) = self.counters.lock()
        {
            while let Some(expired) = counters
                .keys()
                .find(|(_, slot)| slot.saturating_add(1) < core.consensus_position.index)
                .copied()
            {
                if let Some(count) = counters.remove(&expired) {
                    Self::report(expired, count, true);
                }
            }
            let key = (core.payload_kind, core.consensus_position.index);
            if counters.len() >= self.capacity && !counters.contains_key(&key) {
                let oldest = counters.keys().next().copied();
                if let Some(oldest) = oldest
                    && let Some(count) = counters.remove(&oldest)
                {
                    Self::report(oldest, count, true);
                }
            }
            let count = counters.entry(key).or_default();
            count.received += 1;
            count.suppressed += u64::from(duplicate);
            count.bytes += protocol.message.payload_borsh.len() as u64;
            if count.received.is_power_of_two() {
                Self::report(key, *count, false);
            }
        }
        duplicate
    }

    fn report(key: (u16, u64), count: Counts, complete: bool) {
        tracing::debug!(target: "debug_diagnostics", event="protocol_ingress_duplicates", kind=key.0, slot=key.1,
            received=count.received, suppressed=count.suppressed, logical_bytes=count.bytes, complete);
    }

    pub(super) fn admitted(&self, protocol: &AuthenticatedProtocol, arrival: u64) {
        if !Self::eligible(protocol) {
            return;
        }
        let bytes = &protocol.message.payload_borsh;
        if bytes.len() > self.max_bytes {
            return;
        }
        let key = (
            protocol.message.core.payload_kind,
            protocol.message.core.payload_hash,
        );
        if let Ok(mut entries) = self.entries.lock() {
            if let Some(known) = entries.values.get_mut(&key) {
                if known.bytes == *bytes {
                    known.arrival = known.arrival.min(arrival);
                }
                return;
            }
            while entries.values.len() >= self.capacity
                || bytes.len() > self.max_bytes - entries.bytes
            {
                let Some(oldest) = entries.order.pop_front() else {
                    break;
                };
                if let Some(old) = entries.values.remove(&oldest) {
                    entries.bytes -= old.bytes.len();
                }
            }
            entries.bytes += bytes.len();
            entries.order.push_back(key);
            entries.values.insert(
                key,
                Accepted {
                    bytes: Arc::clone(bytes),
                    position: protocol.message.core.consensus_position.clone(),
                    arrival,
                },
            );
        }
    }
}

impl Drop for IngressCache {
    fn drop(&mut self) {
        if self.debug
            && let Ok(counters) = self.counters.get_mut()
        {
            for (&key, &count) in counters.iter() {
                Self::report(key, count, true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        AuthKind, ChainId, ConsensusPositionKind, Epoch, MessageId, NodeId, ProtocolId,
        ProtocolMessage, ProtocolMessageCore,
    };

    fn payload(bytes: &[u8]) -> AuthenticatedProtocol {
        AuthenticatedProtocol {
            message_id: MessageId([1; 32]),
            relay_payload: true,
            sidecar: None,
            message: ProtocolMessage {
                message_id: MessageId([1; 32]),
                auth_tag: vec![],
                payload_borsh: Arc::from(bytes),
                core: ProtocolMessageCore {
                    chain_id: ChainId([1; 32]),
                    genesis_hash: Hash32([2; 32]),
                    protocol_id: ProtocolId(8),
                    epoch: Epoch(0),
                    membership_hash: Hash32([3; 32]),
                    sender: NodeId(1),
                    recipient: None,
                    payload_kind: 1,
                    auth_kind: AuthKind::Ed25519,
                    consensus_position: ConsensusPosition {
                        position_kind: ConsensusPositionKind::Slot,
                        instance: 0,
                        index: 1,
                    },
                    payload_hash: crypto::payload_hash(bytes).unwrap(),
                },
            },
        }
    }

    #[tokio::test]
    async fn concurrent_copies_admit_once_and_ineligible_frames_remain_visible() {
        let cache = Arc::new(IngressCache::new(8, 64, false));
        let mut tasks = Vec::new();
        for _ in 0..41 {
            let cache = Arc::clone(&cache);
            tasks.push(tokio::spawn(async move {
                let protocol = payload(&[4]);
                let _flight = cache.flight(&protocol).await;
                if cache.duplicate(&protocol, 10) {
                    return 0;
                }
                tokio::task::yield_now().await;
                cache.admitted(&protocol, 10);
                1
            }));
        }
        let mut admitted = 0;
        for task in tasks {
            admitted += task.await.unwrap();
        }
        assert_eq!(admitted, 1);
        let mut unicast = payload(&[4]);
        unicast.message.core.recipient = Some(NodeId(2));
        assert!(!cache.duplicate(&unicast, 10));
        assert!(cache.flight(&unicast).await.is_none());
        let mut sidecar = payload(&[4]);
        sidecar.sidecar = Some(runtime_transport::ProtocolContentSidecar {
            object_ref: types::ActionObjectRef {
                object_kind: types::ActionObjectKind::RegularBlock,
                object_id: Hash32([9; 32]),
            },
            canonical_bytes: Arc::from([9]),
        });
        assert!(!cache.duplicate(&sidecar, 10));
        assert!(cache.flight(&sidecar).await.is_none());
        let mut not_relay = payload(&[4]);
        not_relay.relay_payload = false;
        assert!(!cache.duplicate(&not_relay, 10));
        assert!(cache.flight(&not_relay).await.is_none());
    }

    #[tokio::test]
    async fn only_committed_exact_payloads_with_no_earlier_receipt_are_suppressed() {
        let cache = IngressCache::new(1, 64, false);
        let mut protocol = payload(&[4]);
        assert!(!cache.duplicate(&protocol, 10));
        let first = cache.flight(&protocol).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), cache.flight(&protocol))
                .await
                .is_err()
        );
        cache.admitted(&protocol, 10);
        drop(first);
        assert!(cache.duplicate(&protocol, 11));
        assert!(!cache.duplicate(&protocol, 9));
        protocol.message.payload_borsh = Arc::from([5]);
        assert!(!cache.duplicate(&protocol, 11));
        cache.admitted(&payload(&[6]), 12);
        assert!(!cache.duplicate(&payload(&[4]), 13));
        assert!(cache.counters.lock().unwrap().is_empty());
    }

    #[test]
    fn debug_counts_close_completed_slots_and_keep_exact_duplicate_totals() {
        let cache = IngressCache::new(8, 64, true);
        let mut protocol = payload(&[4]);
        assert!(!cache.duplicate(&protocol, 10));
        cache.admitted(&protocol, 10);
        for _ in 0..40 {
            assert!(cache.duplicate(&protocol, 10));
        }
        let count = cache.counters.lock().unwrap()[&(1, 1)];
        assert_eq!(
            (count.received, count.suppressed, count.bytes),
            (41, 40, 41)
        );
        protocol.message.core.consensus_position.index = 2;
        assert!(!cache.duplicate(&protocol, 10));
        assert!(cache.counters.lock().unwrap().contains_key(&(1, 1)));
        protocol.message.core.consensus_position.index = 3;
        assert!(!cache.duplicate(&protocol, 10));
        assert!(!cache.counters.lock().unwrap().contains_key(&(1, 1)));
        assert!(cache.counters.lock().unwrap().contains_key(&(1, 2)));
    }
}
