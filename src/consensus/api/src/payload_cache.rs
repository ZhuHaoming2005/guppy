use crate::CodecError;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use types::Hash32;

/// Successful immutable payload validation, shared only within one codec domain.
#[derive(Clone, Debug)]
pub struct PayloadVerificationCache<T>(Arc<Mutex<Entries<T>>>);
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
        Self(Arc::new(Mutex::new(Entries {
            values: BTreeMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            capacity: max_entries.max(1),
            max_bytes,
        })))
    }

    /// Checks kind and exact bytes; misses and poisoned locks still run validation.
    /// # Panics
    /// Panics if the private FIFO and byte accounting are inconsistent.
    /// # Errors
    /// Returns hashing or validation errors without caching failures.
    pub fn get_or_verify(
        &self,
        kind: u16,
        bytes: &[u8],
        verify: impl FnOnce() -> Result<T, CodecError>,
    ) -> Result<T, CodecError> {
        let key = (
            kind,
            crypto::payload_hash(bytes).map_err(|e| CodecError::Decode(e.to_string()))?,
        );
        if let Ok(entries) = self.0.lock()
            && let Some((cached, value)) = entries.values.get(&key)
            && cached.as_ref() == bytes
        {
            return Ok(value.clone());
        }
        let value = verify()?;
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
            entries.values.insert(key, (bytes.into(), value.clone()));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn exact_payloads_share_validation_but_kind_errors_and_eviction_reverify() {
        let cache = PayloadVerificationCache::new(2, 16);
        let calls = Cell::new(0);
        let verify = || {
            calls.set(calls.get() + 1);
            Ok(calls.get())
        };
        assert_eq!(cache.get_or_verify(1, &[1], verify).unwrap(), 1);
        assert_eq!(cache.clone().get_or_verify(1, &[1], verify).unwrap(), 1);
        assert!(
            cache
                .get_or_verify(2, &[1], || Err(CodecError::NonCanonical))
                .is_err()
        );
        assert_eq!(cache.get_or_verify(1, &[2], verify).unwrap(), 2);
        cache.get_or_verify(1, &[3], verify).unwrap();
        assert_eq!(cache.get_or_verify(1, &[1], verify).unwrap(), 4);
        cache.get_or_verify(1, &[4; 15], verify).unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 16);
        cache.get_or_verify(1, &[5; 9], verify).unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 9);
        cache.get_or_verify(1, &[6; 17], verify).unwrap();
        assert_eq!(cache.0.lock().unwrap().bytes, 9);
    }

    #[test]
    fn poisoned_cache_still_validates_every_request() {
        let cache = PayloadVerificationCache::new(1, 16);
        cache.get_or_verify(1, &[1], || Ok(1)).unwrap();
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
                .get_or_verify(1, &[1], || Err(CodecError::NonCanonical))
                .is_err()
        );
    }
}
