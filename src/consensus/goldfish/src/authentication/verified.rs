use consensus_api::CodecError;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};
use types::{Hash32, NodeId};

type SignatureKey = (NodeId, Hash32, crypto::ThresholdSignature);

/// Exact signed-statement verdicts shared across callers. Each cache instance
/// has one verification predicate and fixed domain/keys. Application validity
/// and mutable protocol eligibility are never cached.
#[derive(Clone, Debug)]
pub(super) struct VerifiedStatements(Arc<Mutex<Cache>>);

#[derive(Debug)]
struct Cache {
    capacity: usize,
    #[cfg(test)]
    verifications: usize,
    entries: BTreeSet<SignatureKey>,
    order: VecDeque<SignatureKey>,
}

impl VerifiedStatements {
    pub(super) fn new(members: usize) -> Self {
        Self(Arc::new(Mutex::new(Cache {
            // An optimization budget, not a message/history limit. Evicted
            // signatures go through ordinary verification on their next use.
            capacity: members.saturating_mul(64),
            #[cfg(test)]
            verifications: 0,
            entries: BTreeSet::new(),
            order: VecDeque::new(),
        })))
    }

    #[cfg(all(test, feature = "engine"))]
    pub(super) fn verification_count(&self) -> usize {
        self.0.lock().unwrap().verifications
    }

    pub(super) fn verify(
        &self,
        sender: NodeId,
        digest: Hash32,
        signature: crypto::ThresholdSignature,
        verify: impl FnOnce() -> Result<(), CodecError>,
    ) -> Result<(), CodecError> {
        let key = (sender, digest, signature);
        if self
            .0
            .lock()
            .is_ok_and(|cache| cache.entries.contains(&key))
        {
            return Ok(());
        }
        // Never hold the cache lock during the expensive pairing operation.
        // Concurrent misses can verify independently; only successes are saved.
        #[cfg(test)]
        {
            self.0.lock().unwrap().verifications += 1;
        }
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
mod tests;
