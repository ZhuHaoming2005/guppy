use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::{HostError, event_unix_ms};

#[derive(Default)]
pub(super) struct IngressTracker {
    pending: Mutex<BTreeMap<u64, usize>>,
}

/// Keeps authenticated ingress visible while it waits outside/inside a mailbox.
/// Clones share one registration, so cancelling a submitting task cannot hide
/// its already-enqueued command. Drop the caller's guard after dispatch or when
/// abandoning a rejected input, never between backpressure retries.
#[derive(Clone)]
pub struct PendingIngress(Arc<Registration>);

struct Registration {
    tracker: Arc<IngressTracker>,
    received_unix_ms: u64,
}

impl PendingIngress {
    #[must_use]
    pub fn received_unix_ms(&self) -> u64 {
        self.0.received_unix_ms
    }
    pub(super) fn belongs_to(&self, tracker: &Arc<IngressTracker>) -> bool {
        Arc::ptr_eq(&self.0.tracker, tracker)
    }
}

impl IngressTracker {
    pub(super) fn begin(self: &Arc<Self>) -> Result<PendingIngress, HostError> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Registration and sampling the closed prefix share this lock. An
        // ingress timestamp cannot fall behind a concurrently observed prefix.
        let received_unix_ms = event_unix_ms()?;
        *pending.entry(received_unix_ms).or_default() += 1;
        Ok(PendingIngress(Arc::new(Registration {
            tracker: Arc::clone(self),
            received_unix_ms,
        })))
    }

    pub(super) fn observe(&self) -> Result<(u64, Option<u64>), HostError> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observed = event_unix_ms()?;
        let first_open = pending
            .first_key_value()
            .map_or(observed, |(&at, _)| at.min(observed));
        Ok((observed, first_open.checked_sub(1)))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut pending = self
            .tracker
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = pending
            .get_mut(&self.received_unix_ms)
            .expect("live ingress registration");
        *count -= 1;
        if *count == 0 {
            pending.remove(&self.received_unix_ms);
        }
    }
}
