//! Bounded coordination of concurrent immutable verification misses.

use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex},
    thread::{self, ThreadId},
};

#[derive(Clone, Debug)]
pub struct VerificationFlights<K> {
    entries: Arc<Mutex<BTreeMap<K, Arc<Flight>>>>,
    capacity: usize,
}

#[derive(Debug)]
struct Flight {
    owner: ThreadId,
    done: Mutex<bool>,
    changed: Condvar,
}

pub struct VerificationFlight<K: Ord> {
    entries: Arc<Mutex<BTreeMap<K, Arc<Flight>>>>,
    key: K,
    flight: Arc<Flight>,
}

impl<K: Ord + Clone> VerificationFlights<K> {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(BTreeMap::new())),
            capacity,
        }
    }

    /// Recheck the exact success cache after acquiring. Saturation, poisoning
    /// and recursive verification fall back to independent verification.
    #[must_use]
    pub fn acquire(&self, key: K) -> Option<VerificationFlight<K>> {
        let mut entries = self.entries.lock().ok()?;
        if let Some(flight) = entries.get(&key).cloned() {
            if flight.owner == thread::current().id() {
                return None;
            }
            drop(entries);
            let mut done = flight.done.lock().ok()?;
            while !*done {
                done = flight.changed.wait(done).ok()?;
            }
            // A failed leader must not turn hostile duplicates into serial work.
            // Followers recheck success, then independently validate a miss.
            return None;
        }
        if entries.len() >= self.capacity {
            return None;
        }
        let flight = Arc::new(Flight {
            owner: thread::current().id(),
            done: Mutex::new(false),
            changed: Condvar::new(),
        });
        entries.insert(key.clone(), flight.clone());
        Some(VerificationFlight {
            entries: self.entries.clone(),
            key,
            flight,
        })
    }
}

impl<K: Ord> Drop for VerificationFlight<K> {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&self.key);
        }
        // Unwinding verification must also release every waiter.
        *self
            .flight
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.flight.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn followers_recheck_once_without_serializing_failed_verifications() {
        let flights = VerificationFlights::new(1);
        let leader = flights.acquire(1).unwrap();
        std::thread::scope(|scope| {
            let workers = (0..8)
                .map(|_| scope.spawn(|| flights.acquire(1).is_none()))
                .collect::<Vec<_>>();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while Arc::strong_count(&leader.flight) != 10 && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
            let waiting = Arc::strong_count(&leader.flight) == 10;
            drop(leader);
            assert!(waiting, "waiters reached the flight");
            assert!(workers.into_iter().all(|worker| worker.join().unwrap()));
        });
        assert!(flights.acquire(1).is_some());
    }

    #[test]
    fn capacity_recursion_and_unwinding_do_not_block_other_work() {
        let flights = VerificationFlights::new(1);
        let first = flights.acquire(1).unwrap();
        assert!(flights.acquire(1).is_none());
        assert!(flights.acquire(2).is_none());
        drop(first);
        let other = flights.clone();
        assert!(
            std::thread::spawn(move || {
                let _flight = other.acquire(1).unwrap();
                panic!("verification panic");
            })
            .join()
            .is_err()
        );
        assert!(flights.acquire(1).is_some());
        assert!(VerificationFlights::new(0).acquire(1).is_none());
    }
}
