use crate::CodecError;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use types::Hash32;

/// Successful immutable payload validation, shared only within one codec domain.
#[derive(Clone, Debug)]
pub struct PayloadVerificationCache<T>(
    Arc<Mutex<Entries<T>>>,
    crypto::VerificationFlights<(u16, Hash32)>,
);
type CachedPayload<T> = (Arc<[u8]>, T);

#[derive(Debug)]
struct Entries<T> {
    values: BTreeMap<(u16, Hash32), CachedPayload<T>>,
    order: VecDeque<(u16, Hash32)>,
    bytes: usize,
    capacity: usize,
    max_bytes: usize,
}

impl<T: Clone> PayloadVerificationCache<T> {
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self(
            Arc::new(Mutex::new(Entries {
                values: BTreeMap::new(),
                order: VecDeque::new(),
                bytes: 0,
                capacity: max_entries.max(1),
                max_bytes,
            })),
            crypto::VerificationFlights::new(max_entries.max(1)),
        )
    }

    /// Checks kind and exact bytes; misses and poisoned locks still run validation.
    /// # Panics
    /// Panics if the private FIFO and byte accounting are inconsistent.
    /// # Errors
    /// Returns validation errors without caching failures.
    pub fn get_or_verify(
        &self,
        kind: u16,
        payload: &crypto::HashedProtocolPayload<'_>,
        verify: impl FnOnce() -> Result<T, CodecError>,
    ) -> Result<(Arc<[u8]>, T), CodecError> {
        let bytes = payload.bytes();
        let key = (kind, payload.hash());
        if let Ok(entries) = self.0.lock()
            && let Some((cached, value)) = entries.values.get(&key)
            && cached.as_ref() == bytes
        {
            return Ok((cached.clone(), value.clone()));
        }
        let _flight = self.1.acquire(key);
        if let Ok(entries) = self.0.lock()
            && let Some((cached, value)) = entries.values.get(&key)
            && cached.as_ref() == bytes
        {
            return Ok((cached.clone(), value.clone()));
        }
        let value = verify()?;
        let canonical: Arc<[u8]> = bytes.into();
        if let Ok(mut entries) = self.0.lock()
            && bytes.len() <= entries.max_bytes
            && !entries.values.contains_key(&key)
        {
            while entries.values.len() >= entries.capacity
                || bytes.len() > entries.max_bytes - entries.bytes
            {
                let oldest = entries.order.pop_front().expect("nonempty payload cache");
                entries.bytes -= entries
                    .values
                    .remove(&oldest)
                    .expect("cached payload")
                    .0
                    .len();
            }
            entries.bytes += bytes.len();
            entries.order.push_back(key);
            entries
                .values
                .insert(key, (canonical.clone(), value.clone()));
        }
        Ok((canonical, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn simultaneous_peers_validate_once_and_share_canonical_allocation() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };
        let cache = PayloadVerificationCache::new(64, 4096);
        let start = Barrier::new(32);
        let calls = AtomicUsize::new(0);
        let values = std::thread::scope(|scope| {
            let workers = (0..32)
                .map(|_| {
                    scope.spawn(|| {
                        let payload = crypto::HashedProtocolPayload::new(&[7; 1024]).unwrap();
                        start.wait();
                        cache
                            .get_or_verify(1, &payload, || {
                                calls.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(std::time::Duration::from_millis(10));
                                Ok(19)
                            })
                            .unwrap()
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            values
                .iter()
                .all(|(bytes, value)| Arc::ptr_eq(bytes, &values[0].0) && *value == 19)
        );
    }

    #[test]
    fn exact_payloads_share_validation_but_kind_errors_and_eviction_reverify() {
        let cache = PayloadVerificationCache::new(2, 16);
        let calls = Cell::new(0);
        let verify = || {
            calls.set(calls.get() + 1);
            Ok(calls.get())
        };
        assert_eq!(
            cache
                .get_or_verify(
                    1,
                    &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                    verify
                )
                .unwrap()
                .1,
            1
        );
        assert_eq!(
            cache
                .clone()
                .get_or_verify(
                    1,
                    &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                    verify
                )
                .unwrap()
                .1,
            1
        );
        assert!(
            cache
                .get_or_verify(
                    2,
                    &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                    || Err(CodecError::NonCanonical)
                )
                .is_err()
        );
        assert_eq!(
            cache
                .get_or_verify(
                    1,
                    &crypto::HashedProtocolPayload::new(&[2]).unwrap(),
                    verify
                )
                .unwrap()
                .1,
            2
        );
        cache
            .get_or_verify(
                1,
                &crypto::HashedProtocolPayload::new(&[3]).unwrap(),
                verify,
            )
            .unwrap();
        assert_eq!(
            cache
                .get_or_verify(
                    1,
                    &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                    verify
                )
                .unwrap()
                .1,
            4
        );
        cache
            .get_or_verify(
                1,
                &crypto::HashedProtocolPayload::new(&[4; 15]).unwrap(),
                verify,
            )
            .unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 16);
        cache
            .get_or_verify(
                1,
                &crypto::HashedProtocolPayload::new(&[5; 9]).unwrap(),
                verify,
            )
            .unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 9);
        cache
            .get_or_verify(
                1,
                &crypto::HashedProtocolPayload::new(&[6; 17]).unwrap(),
                verify,
            )
            .unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 9);
    }

    #[test]
    fn poisoned_cache_still_validates_every_request() {
        let cache = PayloadVerificationCache::new(1, 16);
        cache
            .get_or_verify(
                1,
                &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                || Ok(1),
            )
            .unwrap();
        let poisoned = cache.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = poisoned.0.lock().unwrap();
                panic!("poison cache");
            })
            .join()
            .is_err()
        );
        assert!(
            cache
                .get_or_verify(
                    1,
                    &crypto::HashedProtocolPayload::new(&[1]).unwrap(),
                    || Err(CodecError::NonCanonical)
                )
                .is_err()
        );
    }
}
