use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};

use types::{MessageId, ProtocolMessage};

/// Bounded memoization of successful verification for exact messages.
/// Keep each cache private to one immutable codec/domain; clones share entries.
/// The verifier must check all message bytes and must not depend on engine state.
#[derive(Clone, Debug)]
pub struct MessageVerificationCache<T>(
    Arc<Mutex<Entries<T>>>,
    crypto::VerificationFlights<MessageId>,
);

#[derive(Debug)]
struct Entries<T> {
    capacity: usize,
    messages: BTreeMap<MessageId, (ProtocolMessage, T)>,
    order: VecDeque<MessageId>,
}

impl<T: Clone> MessageVerificationCache<T> {
    /// Retains at most `capacity` messages, with a minimum capacity of one.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self(
            Arc::new(Mutex::new(Entries {
                capacity: capacity.max(1),
                messages: BTreeMap::new(),
                order: VecDeque::new(),
            })),
            crypto::VerificationFlights::new(capacity.max(1)),
        )
    }

    /// Reuses only a byte-identical message; verifies misses outside the lock.
    /// Cache poisoning disables reuse without bypassing verification.
    ///
    /// # Errors
    /// Returns verification errors without caching them.
    pub fn get_or_verify<E>(
        &self,
        message: &ProtocolMessage,
        verify: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if let Ok(entries) = self.0.lock()
            && let Some((cached, value)) = entries.messages.get(&message.message_id)
            && same_message(cached, message)
        {
            return Ok(value.clone());
        }
        let _flight = self.1.acquire(message.message_id);
        if let Ok(entries) = self.0.lock()
            && let Some((cached, value)) = entries.messages.get(&message.message_id)
            && same_message(cached, message)
        {
            return Ok(value.clone());
        }
        let value = verify()?;
        if let Ok(mut entries) = self.0.lock() {
            if !entries.messages.contains_key(&message.message_id) {
                if entries.messages.len() == entries.capacity
                    && let Some(oldest) = entries.order.pop_front()
                {
                    entries.messages.remove(&oldest);
                }
                entries.order.push_back(message.message_id);
            }
            entries
                .messages
                .insert(message.message_id, (message.clone(), value.clone()));
        }
        Ok(value)
    }
}

fn same_message(a: &ProtocolMessage, b: &ProtocolMessage) -> bool {
    a.message_id == b.message_id
        && a.core == b.core
        && a.auth_tag == b.auth_tag
        && (Arc::ptr_eq(&a.payload_borsh, &b.payload_borsh) || a.payload_borsh == b.payload_borsh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use types::{
        AuthKind, ChainId, ConsensusPosition, ConsensusPositionKind, Epoch, Hash32, NodeId,
        ProtocolId, ProtocolMessageCore,
    };

    fn message(id: u8) -> ProtocolMessage {
        ProtocolMessage {
            message_id: MessageId([id; 32]),
            core: ProtocolMessageCore {
                chain_id: ChainId([0; 32]),
                genesis_hash: Hash32([1; 32]),
                protocol_id: ProtocolId(1),
                epoch: Epoch(0),
                membership_hash: Hash32([2; 32]),
                consensus_position: ConsensusPosition {
                    position_kind: ConsensusPositionKind::Chain,
                    instance: 0,
                    index: 0,
                },
                sender: NodeId(0),
                recipient: None,
                payload_kind: 1,
                auth_kind: AuthKind::Ed25519,
                payload_hash: Hash32([3; 32]),
            },
            payload_borsh: vec![id].into(),
            auth_tag: vec![id; 64],
        }
    }

    #[test]
    fn exact_messages_are_shared_and_reverified_after_fifo_eviction() {
        let cache = MessageVerificationCache::new(2);
        let clone = cache.clone();
        let passes = Cell::new(0);
        let verify = || {
            passes.set(passes.get() + 1);
            Ok::<_, ()>(passes.get())
        };
        assert_eq!(cache.get_or_verify(&message(1), verify), Ok(1));
        assert_eq!(clone.get_or_verify(&message(2), verify), Ok(2));
        assert_eq!(clone.get_or_verify(&message(1), verify), Ok(1));
        assert_eq!(cache.get_or_verify(&message(3), verify), Ok(3));
        assert_eq!(clone.get_or_verify(&message(1), verify), Ok(4));
        assert_eq!(passes.get(), 4);
        assert_eq!(cache.0.lock().unwrap().messages.len(), 2);
    }

    #[test]
    fn changed_fields_and_failed_verifications_are_never_reused() {
        let cache = MessageVerificationCache::new(2);
        let original = message(1);
        assert_eq!(cache.get_or_verify(&original, || Ok::<_, ()>(1)), Ok(1));
        for field in 0..4 {
            let mut changed = original.clone();
            match field {
                0 => changed.message_id = MessageId([2; 32]),
                1 => changed.core.genesis_hash = Hash32([4; 32]),
                2 => changed.payload_borsh = vec![2].into(),
                _ => changed.auth_tag[0] ^= 1,
            }
            for _ in 0..2 {
                assert_eq!(cache.get_or_verify(&changed, || Err(())), Err(()));
            }
        }
        assert_eq!(cache.get_or_verify(&original, || Err(())), Ok(1));
        assert_eq!(cache.get_or_verify(&message(2), || Ok::<_, ()>(2)), Ok(2));
    }

    #[test]
    fn poisoned_cache_always_runs_verification() {
        let cache = MessageVerificationCache::new(2);
        assert_eq!(cache.get_or_verify(&message(1), || Ok::<_, ()>(1)), Ok(1));
        let clone = cache.clone();
        let _ = std::thread::spawn(move || {
            let _guard = clone.0.lock().unwrap();
            panic!("poison verification cache");
        })
        .join();
        assert_eq!(cache.get_or_verify(&message(1), || Err(())), Err(()));
        assert_eq!(cache.get_or_verify(&message(1), || Ok::<_, ()>(2)), Ok(2));
        assert_eq!(cache.get_or_verify(&message(1), || Err(())), Err(()));
    }
}
