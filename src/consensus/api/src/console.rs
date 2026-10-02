use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

use types::{MessageId, NodeId, RecoverySessionId};

const RECENT_MESSAGES: usize = 4096;
type LogKey = (MessageId, LogTarget);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LogTarget {
    Received,
    Sent(NodeId),
    #[cfg(feature = "engine-support")]
    Broadcast,
}

/// Bounded, shared display-only suppression. Never use this to accept messages.
#[derive(Clone, Debug, Default)]
pub struct ConsoleDedup(Arc<Mutex<RecentMessages>>);

#[derive(Debug, Default)]
struct RecentMessages {
    scope: (u64, Option<RecoverySessionId>),
    keys: BTreeSet<LogKey>,
    order: VecDeque<LogKey>,
}

/// Direction and peer of a diagnostic message observation.
#[cfg(feature = "engine-support")]
#[derive(Clone, Copy, Debug)]
pub enum ConsoleDirection {
    Received(NodeId),
    Sent(NodeId),
    Broadcast,
}

/// Protocol-owned display metadata; never used for message validation.
#[cfg(feature = "engine-support")]
#[derive(Clone, Copy)]
pub struct ConsoleMessage {
    pub protocol: &'static str,
    pub local: NodeId,
    pub kind: &'static str,
    pub view: Option<u64>,
    pub slot: Option<u64>,
}

/// Whether consensus message display is enabled by any output.
#[cfg(feature = "engine-support")]
#[must_use]
pub fn console_enabled() -> bool {
    tracing::enabled!(target: "consensus_console", tracing::Level::INFO)
}

#[cfg(feature = "engine-support")]
struct Coordinate(Option<u64>);

#[cfg(feature = "engine-support")]
impl std::fmt::Display for Coordinate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(value) => write!(f, "{value}"),
            None => f.write_str("-"),
        }
    }
}

impl ConsoleDedup {
    /// Suppresses recent observations by message/direction/recipient.
    /// Metadata is evaluated only for enabled, fresh observations. Callers own
    /// admission timing; this display cache must never authorize a transition.
    #[cfg(feature = "engine-support")]
    pub fn log_message(
        &self,
        message: MessageId,
        direction: ConsoleDirection,
        describe: impl FnOnce() -> Option<ConsoleMessage>,
    ) {
        if !console_enabled() {
            return;
        }
        let target = match direction {
            ConsoleDirection::Received(_) => LogTarget::Received,
            ConsoleDirection::Sent(peer) => LogTarget::Sent(peer),
            ConsoleDirection::Broadcast => LogTarget::Broadcast,
        };
        if !self.mark((message, target)) {
            return;
        }
        let Some(event) = describe() else {
            return;
        };
        match direction {
            ConsoleDirection::Broadcast => {
                tracing::info!(target: "consensus_console",
                    "{} node {} broadcast {} (view={}, slot={})",
                    event.protocol, event.local.0, event.kind,
                    Coordinate(event.view), Coordinate(event.slot));
            }
            ConsoleDirection::Received(peer) | ConsoleDirection::Sent(peer) => {
                let (verb, preposition) = if matches!(direction, ConsoleDirection::Received(_)) {
                    ("received", "from")
                } else {
                    ("sending", "to")
                };
                tracing::info!(target: "consensus_console",
                    "{} node {} {} {} {} node {} (view={}, slot={})",
                    event.protocol, event.local.0, verb, event.kind, preposition, peer.0,
                    Coordinate(event.view), Coordinate(event.slot));
            }
        }
    }

    pub fn rotate(&self, generation: u64, session: Option<RecoverySessionId>) {
        if let Ok(mut recent) = self.0.lock()
            && recent.scope != (generation, session)
        {
            recent.keys.clear();
            recent.order.clear();
            recent.scope = (generation, session);
        }
    }

    #[must_use]
    pub fn mark_received(&self, message: MessageId) -> bool {
        self.mark((message, LogTarget::Received))
    }

    #[must_use]
    pub fn mark_sent(&self, message: MessageId, recipient: NodeId) -> bool {
        self.mark((message, LogTarget::Sent(recipient)))
    }

    #[must_use]
    pub fn contains_received(&self, message: &MessageId) -> bool {
        self.0
            .lock()
            .is_ok_and(|recent| recent.keys.contains(&(*message, LogTarget::Received)))
    }

    fn mark(&self, key: LogKey) -> bool {
        let Ok(mut recent) = self.0.lock() else {
            return true;
        };
        if recent.keys.contains(&key) {
            return false;
        }
        if recent.order.len() == RECENT_MESSAGES
            && let Some(oldest) = recent.order.pop_front()
        {
            recent.keys.remove(&oldest);
        }
        recent.keys.insert(key);
        recent.order.push_back(key);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "engine-support")]
    #[test]
    fn message_output_is_lazy_deduplicated_and_preserves_coordinates() {
        use std::{cell::Cell, io};
        use tracing_subscriber::{Layer as _, layer::SubscriberExt as _};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let cache = ConsoleDedup::default();
        let id = MessageId([0; 32]);
        let descriptions = Cell::new(0);
        let describe = || {
            descriptions.set(descriptions.get() + 1);
            Some(ConsoleMessage {
                protocol: "TEST",
                local: NodeId(1),
                kind: "VOTE",
                view: Some(7),
                slot: None,
            })
        };
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(tracing_subscriber::filter::LevelFilter::OFF),
            || {
                cache.log_message(id, ConsoleDirection::Received(NodeId(2)), describe);
            },
        );
        assert_eq!(descriptions.get(), 0);
        assert!(!cache.contains_received(&id));

        let output = Capture::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .without_time()
                .with_ansi(false)
                .with_target(false)
                .with_level(false)
                .with_writer(move || writer.clone())
                .with_filter(tracing_subscriber::filter::LevelFilter::INFO),
        );
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..2 {
                cache.log_message(id, ConsoleDirection::Received(NodeId(2)), describe);
                cache.log_message(id, ConsoleDirection::Sent(NodeId(2)), describe);
                cache.log_message(id, ConsoleDirection::Sent(NodeId(3)), describe);
                cache.log_message(id, ConsoleDirection::Broadcast, describe);
            }
            cache.rotate(1, None);
            cache.log_message(id, ConsoleDirection::Received(NodeId(2)), || {
                Some(ConsoleMessage {
                    slot: Some(9),
                    view: None,
                    ..describe().unwrap()
                })
            });
        });
        assert_eq!(descriptions.get(), 5);
        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            text,
            concat!(
                "TEST node 1 received VOTE from node 2 (view=7, slot=-)\n",
                "TEST node 1 sending VOTE to node 2 (view=7, slot=-)\n",
                "TEST node 1 sending VOTE to node 3 (view=7, slot=-)\n",
                "TEST node 1 broadcast VOTE (view=7, slot=-)\n",
                "TEST node 1 received VOTE from node 2 (view=-, slot=9)\n"
            )
        );
    }

    #[test]
    fn console_dedup_is_bounded_shared_scoped_and_fail_open() {
        let cache = ConsoleDedup::default();
        let clone = cache.clone();
        let id = MessageId([0; 32]);
        assert!(cache.mark_received(id));
        assert!(!clone.mark_received(id));
        assert!(clone.mark_sent(id, NodeId(1)));
        for value in 1..=RECENT_MESSAGES {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(value as u64).to_le_bytes());
            assert!(cache.mark_received(MessageId(bytes)));
        }
        assert_eq!(cache.0.lock().unwrap().keys.len(), RECENT_MESSAGES);
        assert!(cache.mark_received(id));
        cache.rotate(1, None);
        assert!(clone.mark_received(id));
        cache.rotate(1, None);
        assert!(!clone.mark_received(id));
        cache.rotate(1, Some(RecoverySessionId([1; 32])));
        assert!(clone.mark_received(id));
        let _ = std::thread::spawn(move || {
            let _guard = clone.0.lock().unwrap();
            panic!("poison display cache");
        })
        .join();
        assert!(cache.mark_received(id));
    }
}
