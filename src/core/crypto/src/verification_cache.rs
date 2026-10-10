//! Bounded reuse of exact successful signed-statement verifications.

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

use crate::ThresholdSignature;
use types::{Hash32, NodeId};

type StatementKey = (NodeId, Hash32, ThresholdSignature);

/// Each instance must have fixed keys, domain and verification predicate.
/// Clones share verdicts; independent predicates require independent instances.
/// Eviction and lock poisoning cause revalidation, never rejection. Mutable
/// application validity and protocol eligibility must not be cached here.
#[derive(Clone, Debug)]
pub struct VerifiedStatementCache(Arc<Mutex<Cache>>, crate::VerificationFlights<StatementKey>);

#[derive(Debug)]
struct Cache {
    capacity: usize,
    entries: BTreeSet<StatementKey>,
    order: VecDeque<StatementKey>,
}

impl VerifiedStatementCache {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self(
            Arc::new(Mutex::new(Cache {
                capacity,
                entries: BTreeSet::new(),
                order: VecDeque::new(),
            })),
            crate::VerificationFlights::new(capacity),
        )
    }

    pub fn verify<E>(
        &self,
        sender: NodeId,
        digest: Hash32,
        signature: ThresholdSignature,
        verify: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let key = (sender, digest, signature);
        if self
            .0
            .lock()
            .is_ok_and(|cache| cache.entries.contains(&key))
        {
            return Ok(());
        }
        let _flight = self.1.acquire(key);
        if self
            .0
            .lock()
            .is_ok_and(|cache| cache.entries.contains(&key))
        {
            return Ok(());
        }
        // Different statements verify concurrently outside the cache lock.
        verify()?;
        if let Ok(mut cache) = self.0.lock()
            && cache.capacity != 0
            && !cache.entries.contains(&key)
        {
            if cache.entries.len() == cache.capacity
                && let Some(oldest) = cache.order.pop_front()
            {
                cache.entries.remove(&oldest);
            }
            cache.entries.insert(key);
            cache.order.push_back(key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn concurrent_duplicates_share_one_verification_and_distinct_keys_do_not_serialize() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };
        let cache = VerifiedStatementCache::new(64);
        let calls = AtomicUsize::new(0);
        let start = Barrier::new(32);
        std::thread::scope(|scope| {
            for _ in 0..32 {
                scope.spawn(|| {
                    start.wait();
                    cache
                        .verify(NodeId(1), Hash32([2; 32]), [3; 96], || {
                            calls.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            Ok::<(), ()>(())
                        })
                        .unwrap();
                });
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let independent = Barrier::new(2);
        std::thread::scope(|scope| {
            for sender in [NodeId(2), NodeId(3)] {
                let cache = &cache;
                let independent = &independent;
                scope.spawn(move || {
                    cache
                        .verify(sender, Hash32([2; 32]), [3; 96], || {
                            independent.wait();
                            Ok::<(), ()>(())
                        })
                        .unwrap();
                });
            }
        });
    }

    #[test]
    fn exact_successes_are_shared_but_failures_and_changed_inputs_are_reverified() {
        let cache = VerifiedStatementCache::new(64);
        let calls = Cell::new(0);
        let check = |cache: &VerifiedStatementCache, sender, digest, signature, valid| {
            cache.verify(sender, digest, signature, || {
                calls.set(calls.get() + 1);
                if valid { Ok(()) } else { Err(()) }
            })
        };
        let key = (NodeId(1), Hash32([2; 32]), [3; 96]);
        check(&cache, key.0, key.1, key.2, true).unwrap();
        check(&cache.clone(), key.0, key.1, key.2, true).unwrap();
        assert_eq!(calls.get(), 1);
        for changed in [
            (NodeId(2), key.1, key.2),
            (key.0, Hash32([4; 32]), key.2),
            (key.0, key.1, [4; 96]),
        ] {
            for _ in 0..2 {
                assert!(check(&cache, changed.0, changed.1, changed.2, false).is_err());
            }
        }
        assert_eq!(calls.get(), 7);
        check(&cache, key.0, key.1, key.2, true).unwrap();
        assert_eq!(calls.get(), 7, "failures cannot displace a success");
        check(&VerifiedStatementCache::new(64), key.0, key.1, key.2, true).unwrap();
        assert_eq!(
            calls.get(),
            8,
            "independent predicates have independent caches"
        );
        let disabled = VerifiedStatementCache::new(0);
        for _ in 0..2 {
            check(&disabled, key.0, key.1, key.2, true).unwrap();
        }
        assert_eq!(calls.get(), 10);
    }

    #[test]
    fn eviction_and_poisoning_only_add_verification_outside_the_lock() {
        let cache = VerifiedStatementCache::new(64);
        let calls = Cell::new(0);
        let check = |slot: u8| {
            cache
                .verify(NodeId(1), Hash32([slot; 32]), [3; 96], || {
                    assert!(
                        cache.0.try_lock().is_ok(),
                        "verification must not serialize peers"
                    );
                    calls.set(calls.get() + 1);
                    Ok::<(), ()>(())
                })
                .unwrap();
        };
        for slot in 0..65 {
            check(slot);
        }
        assert_eq!(calls.get(), 65);
        check(64);
        assert_eq!(calls.get(), 65);
        check(0);
        assert_eq!(
            calls.get(),
            66,
            "eviction must still accept valid signatures"
        );
        let state = cache.0.lock().unwrap();
        assert_eq!(state.entries.len(), 64);
        assert_eq!(state.order.len(), 64);
        drop(state);

        assert!(
            std::panic::catch_unwind(|| {
                let _lock = cache.0.lock().unwrap();
                panic!("poison cache lock");
            })
            .is_err()
        );
        for _ in 0..2 {
            cache
                .verify(NodeId(1), Hash32([0; 32]), [3; 96], || {
                    calls.set(calls.get() + 1);
                    Ok::<(), ()>(())
                })
                .unwrap();
        }
        assert_eq!(calls.get(), 68, "poisoning must disable cached verdicts");
    }
}
