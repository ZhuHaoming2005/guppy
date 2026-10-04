//! Opt-in one-shot startup filter for Debug message-loss experiments.

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use tokio::time::Instant;
use types::{Hash32, MessageAck, TxGossipResult, TxGossipResultCode, TxId};

use crate::{
    ControlEvent, InboundEvent, PeerOutboundSender, TransportError, transaction_result_batch_body,
};

/// Fixed experiment-only startup ignore interval.
pub const DEBUG_STARTUP_IGNORE_DURATION: Duration = Duration::from_millis(500);

/// Node-wide, cloneable one-shot startup-ignore state.
///
/// `Default` is disabled. For Debug experiments, construct one value with
/// [`Self::debug_once`] and clone that same value into every peer-session
/// configuration. The first established session arms the deadline. Because
/// the deadline remains stored after expiry, reconnects cannot restart it.
#[derive(Clone, Default)]
pub struct StartupIgnore {
    inner: Option<Arc<StartupIgnoreInner>>,
}

type TransactionIdResolver = dyn Fn(&[u8]) -> Option<TxId> + Send + Sync;

struct StartupIgnoreInner {
    deadline: OnceLock<Instant>,
    transaction_id_resolver: Arc<TransactionIdResolver>,
}

impl core::fmt::Debug for StartupIgnore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StartupIgnore")
            .field("enabled", &self.is_enabled())
            .field("armed", &self.is_armed())
            .field("active", &self.is_active())
            .finish()
    }
}

impl StartupIgnore {
    /// Creates disabled normal-operation state.
    #[must_use]
    pub const fn disabled() -> Self {
        Self { inner: None }
    }

    /// Creates shared Debug one-shot state with a canonical transaction-ID
    /// resolver owned by node composition.
    ///
    /// Transport never parses candidate bodies. An unresolved candidate emits
    /// retryable overload with `TxId::ZERO` during the temporary ignore interval.
    #[must_use]
    pub fn debug_once<R>(transaction_id_resolver: R) -> Self
    where
        R: Fn(&[u8]) -> Option<TxId> + Send + Sync + 'static,
    {
        Self {
            inner: Some(Arc::new(StartupIgnoreInner {
                deadline: OnceLock::new(),
                transaction_id_resolver: Arc::new(transaction_id_resolver),
            })),
        }
    }

    /// Whether the experiment-only behavior was explicitly enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Whether any established session has already consumed the one-shot arm.
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.deadline.get().is_some())
    }

    /// Whether the already-armed deadline has not yet elapsed.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.inner
            .as_ref()
            .and_then(|inner| inner.deadline.get())
            .is_some_and(|deadline| Instant::now() < *deadline)
    }

    pub(crate) fn arm_on_first_session(&self) {
        if let Some(inner) = &self.inner {
            inner
                .deadline
                .get_or_init(|| Instant::now() + DEBUG_STARTUP_IGNORE_DURATION);
        }
    }

    pub(crate) fn apply(
        &self,
        event: &InboundEvent,
        response_sender: &PeerOutboundSender,
    ) -> Result<StartupIgnoreDecision, TransportError> {
        let Some(inner) = &self.inner else {
            return Ok(StartupIgnoreDecision::Forward);
        };
        let Some(deadline) = inner.deadline.get() else {
            return Ok(StartupIgnoreDecision::Forward);
        };
        if Instant::now() >= *deadline {
            return Ok(StartupIgnoreDecision::Forward);
        }

        match event {
            InboundEvent::Protocol(protocol) => {
                // Explicit Debug fault injection is the sole exception to the
                // normal admission-ACK contract: acknowledge and discard so a
                // sender cannot repair the intended protocol-message loss.
                Ok(StartupIgnoreDecision::AcknowledgeAndIgnore(MessageAck {
                    message_id: Hash32(protocol.message_id.0),
                    retry: false,
                }))
            }
            InboundEvent::TransactionCandidates(candidates) => {
                let results = candidates
                    .iter()
                    .map(|candidate| TxGossipResult {
                        tx_id: (inner.transaction_id_resolver)(candidate).unwrap_or(TxId::ZERO),
                        result_code: TxGossipResultCode::OVERLOADED,
                    })
                    .collect::<Vec<_>>();
                ignore_queue_saturation(
                    response_sender
                        .try_send(transaction_result_batch_body(&results, results.len())?),
                )?;
                Ok(StartupIgnoreDecision::Ignored)
            }
            InboundEvent::Control(ControlEvent::Close(close)) => Ok(
                StartupIgnoreDecision::Terminate(TransportError::RemoteClose(close.close_code.0)),
            ),
            InboundEvent::Control(ControlEvent::Error(error)) => Ok(
                StartupIgnoreDecision::Terminate(TransportError::RemoteError(error.error_code.0)),
            ),
            // Admission ACKs retire exact SEND ownership. Dropping one on an
            // otherwise healthy session strands the sender's bounded ACK slot
            // because active sessions deliberately do not retransmit.
            InboundEvent::Control(ControlEvent::MessageAck(_)) => {
                Ok(StartupIgnoreDecision::Forward)
            }
            InboundEvent::TransactionResults(_)
            | InboundEvent::Sync(_)
            | InboundEvent::Control(_) => Ok(StartupIgnoreDecision::Ignored),
        }
    }
}

fn ignore_queue_saturation(result: Result<(), TransportError>) -> Result<(), TransportError> {
    match result {
        Ok(()) | Err(TransportError::QueueFull) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) enum StartupIgnoreDecision {
    Forward,
    AcknowledgeAndIgnore(MessageAck),
    Ignored,
    Terminate(TransportError),
}
