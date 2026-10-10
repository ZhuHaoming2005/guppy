//! Transport-only DTOs for the GUPPY peer stream.
//!
//! Domain-independent DTOs carry canonical consensus data as strict Borsh bytes.

#![forbid(unsafe_code)]

use std::fmt;

/// The maximum encoded handshake frame size accepted before allocation.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;

/// A top-level frame on a validator connection.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct ConnectionFrame {
    /// Exactly one frame body must be present.
    #[prost(oneof = "connection_frame::Body", tags = "1, 2")]
    pub body: Option<connection_frame::Body>,
}

/// The mutually exclusive top-level frame bodies.
pub mod connection_frame {
    /// The mutually exclusive top-level frame bodies.
    #[derive(Clone, Eq, PartialEq, prost::Oneof)]
    pub enum Body {
        /// A frame used before a transport session is established.
        #[prost(message, tag = "1")]
        Handshake(super::HandshakeFrame),
        /// A frame used after a transport session is established.
        #[prost(message, tag = "2")]
        Session(super::SessionFrame),
    }
}

/// Stable convenience alias for the generated-style nested oneof.
pub use connection_frame::Body as ConnectionBody;

/// A signed pre-session handshake frame.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct HandshakeFrame {
    /// Required, checked-narrowed to a known `u8` step by the network layer.
    #[prost(uint32, optional, tag = "1")]
    pub step: Option<u32>,
    /// Strict canonical Borsh bytes for the selected handshake step.
    #[prost(bytes = "vec", tag = "2")]
    pub core_borsh: Vec<u8>,
    /// A fixed-size Ed25519 signature.
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// An established-session frame.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct SessionFrame {
    /// Required 32-byte transport session identifier.
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    /// Required, direction-local, strictly increasing frame sequence.
    #[prost(uint64, optional, tag = "4")]
    pub frame_seq: Option<u64>,
    /// Exactly one semantic body must be present.
    #[prost(oneof = "session_frame::Body", tags = "10, 11, 12, 13, 14")]
    pub body: Option<session_frame::Body>,
}

/// The mutually exclusive established-session frame bodies.
pub mod session_frame {
    /// The mutually exclusive established-session frame bodies.
    #[derive(Clone, Eq, PartialEq, prost::Oneof)]
    pub enum Body {
        /// A consensus protocol message.
        #[prost(message, tag = "10")]
        Protocol(super::ProtocolFrame),
        /// Transaction gossip or gossip result.
        #[prost(message, tag = "11")]
        Transaction(super::TransactionFrame),
        /// Content synchronization control or data.
        #[prost(message, tag = "12")]
        Sync(super::SyncFrame),
        /// Transport-only acknowledgement/liveness/close/error control.
        #[prost(message, tag = "13")]
        Control(super::TransportControl),
        /// One bounded piece of a larger body, multiplexed between traffic lanes.
        #[prost(message, tag = "14")]
        Fragment(super::FrameFragment),
    }
}

/// Stable convenience alias for the generated-style nested oneof.
pub use session_frame::Body as SessionBody;

/// Encoding of one reassembled session body; nested fragments are rejected.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct FrameContent {
    #[prost(oneof = "session_frame::Body", tags = "10, 11, 12, 13, 14")]
    pub body: Option<SessionBody>,
}

/// Each lane has at most one incomplete body in an authenticated session.
/// Every piece still carries the exact next outer session sequence.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct FrameFragment {
    #[prost(uint32, tag = "1")]
    pub lane: u32,
    #[prost(uint32, tag = "2")]
    pub total_bytes: u32,
    #[prost(uint32, tag = "3")]
    pub offset: u32,
    #[prost(bytes = "bytes", tag = "4")]
    pub body_bytes: prost::bytes::Bytes,
    /// Zero for literal content; otherwise the exact bounded delta output size.
    #[prost(uint32, tag = "5")]
    pub decoded_bytes: u32,
}

/// A transport wrapper for a canonical semantic protocol message.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct ProtocolFrame {
    /// Canonical `ProtocolMessageCore` bytes.
    #[prost(bytes = "bytes", tag = "1")]
    pub message_core_borsh: prost::bytes::Bytes,
    /// Canonical protocol-private payload bytes.
    #[prost(bytes = "bytes", tag = "2")]
    pub payload_borsh: prost::bytes::Bytes,
    /// Ed25519 (64-byte) or pairwise HMAC-SHA256 (32-byte) tag.
    #[prost(bytes = "vec", tag = "3")]
    pub auth_tag: Vec<u8>,
    /// Optional host/transport proposal block sidecar. Empty when unused.
    #[prost(bytes = "bytes", tag = "4")]
    pub content_attachment: prost::bytes::Bytes,
    /// Sidecar object kind; zero when unused.
    #[prost(uint32, optional, tag = "5")]
    pub content_object_kind: Option<u32>,
    /// Sidecar object ID; empty when unused.
    #[prost(bytes = "vec", tag = "6")]
    pub content_object_id: Vec<u8>,
}

/// A transaction gossip wrapper.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct TransactionFrame {
    /// Required transaction batch (`1`) or transaction-result batch (`2`).
    #[prost(uint32, optional, tag = "1")]
    pub kind: Option<u32>,
    /// Strict canonical body bytes for `kind`.
    #[prost(bytes = "bytes", tag = "2")]
    pub body_borsh: prost::bytes::Bytes,
}

/// A synchronization wrapper.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct SyncFrame {
    /// Required `REQUEST=1` through `ERROR=6` discriminant.
    #[prost(uint32, optional, tag = "1")]
    pub kind: Option<u32>,
    /// Strict canonical body bytes for `kind`.
    #[prost(bytes = "vec", tag = "2")]
    pub body_borsh: Vec<u8>,
}

/// A transport-only control wrapper.
#[derive(Clone, Eq, PartialEq, prost::Message)]
pub struct TransportControl {
    /// Required `MESSAGE_ACK=1` through `ERROR=5` discriminant.
    #[prost(uint32, optional, tag = "1")]
    pub kind: Option<u32>,
    /// Strict canonical body bytes for `kind`.
    #[prost(bytes = "vec", tag = "2")]
    pub body_borsh: Vec<u8>,
}

/// Per-chain allocation limits applied before semantic decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireAllocationLimits {
    /// Maximum protocol-private payload bytes.
    pub max_protocol_payload_bytes: usize,
    /// Maximum canonical coalesced transaction-batch body bytes.
    pub max_transaction_batch_bytes: usize,
    /// Maximum canonical coalesced transaction-result body bytes.
    pub max_transaction_result_batch_bytes: usize,
    /// Maximum synchronization chunk bytes.
    pub max_sync_chunk_bytes: usize,
}

/// The connection phase used to reject pre-session/session frame mixing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionPhase {
    /// Only handshake frames are legal.
    Handshaking,
    /// Only session frames are legal.
    Established,
}

/// A structural wire rejection that is safe before domain decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireValidationError {
    /// A required optional scalar or oneof was absent.
    MissingField(&'static str),
    /// A `uint32` does not fit the contract's `u8`/`u16` domain.
    ScalarOutOfRange(&'static str),
    /// A fixed-size byte field has the wrong length.
    InvalidLength {
        /// Field name.
        field: &'static str,
        /// Required byte count.
        expected: usize,
        /// Received byte count.
        actual: usize,
    },
    /// A required semantic Borsh body is empty.
    EmptyBody(&'static str),
    /// A frame body is not legal in the current connection phase.
    WrongPhase,
    /// A declared variable-length payload exceeds the chain allocation limit.
    AllocationLimitExceeded(&'static str),
    /// An unknown transport-level discriminant was supplied.
    UnknownKind(&'static str, u8),
}

impl fmt::Display for WireValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for WireValidationError {}

impl ConnectionFrame {
    /// Performs all structural and pre-allocation checks that do not require
    /// importing domain types.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing/unknown body, wrong connection phase,
    /// absent required scalar, invalid fixed length, or allocation overflow.
    pub fn validate(
        &self,
        phase: ConnectionPhase,
        limits: WireAllocationLimits,
    ) -> Result<(), WireValidationError> {
        let body = self
            .body
            .as_ref()
            .ok_or(WireValidationError::MissingField("connection.body"))?;
        match (phase, body) {
            (ConnectionPhase::Handshaking, ConnectionBody::Handshake(frame)) => frame.validate(),
            (ConnectionPhase::Established, ConnectionBody::Session(frame)) => {
                frame.validate(limits)
            }
            _ => Err(WireValidationError::WrongPhase),
        }
    }
}

impl HandshakeFrame {
    /// Validates required fields and fixed lengths for a handshake frame.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing/unknown step, empty core, or a signature
    /// whose length is not exactly 64 bytes.
    pub fn validate(&self) -> Result<(), WireValidationError> {
        let step = checked_u8(
            self.step
                .ok_or(WireValidationError::MissingField("handshake.step"))?,
            "handshake.step",
        )?;
        if !(1..=4).contains(&step) {
            return Err(WireValidationError::UnknownKind("handshake.step", step));
        }
        require_non_empty("handshake.core_borsh", &self.core_borsh)?;
        require_len("handshake.signature", &self.signature, 64)
    }
}

impl SessionFrame {
    /// Validates required framing fields and the selected semantic body.
    ///
    /// # Errors
    ///
    /// Returns an error for absent framing fields, invalid fixed lengths,
    /// unknown kinds, empty semantic bodies, or allocation-limit violations.
    pub fn validate(&self, limits: WireAllocationLimits) -> Result<(), WireValidationError> {
        require_len("session.session_id", &self.session_id, 32)?;
        self.frame_seq
            .ok_or(WireValidationError::MissingField("session.frame_seq"))?;
        let body = self
            .body
            .as_ref()
            .ok_or(WireValidationError::MissingField("session.body"))?;
        body.validate(limits)
    }
}

impl SessionBody {
    /// Validates an established-session semantic body by shared reference.
    ///
    /// This is useful before queue admission because validation does not need
    /// to clone ownership of a potentially large protocol or transaction body.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown kinds, empty required bodies, invalid
    /// authentication-tag lengths, or allocation-limit violations.
    pub fn validate(&self, limits: WireAllocationLimits) -> Result<(), WireValidationError> {
        match self {
            SessionBody::Protocol(frame) => frame.validate(limits),
            SessionBody::Transaction(frame) => frame.validate(limits),
            SessionBody::Sync(frame) => frame.validate(limits),
            SessionBody::Control(frame) => frame.validate(),
            SessionBody::Fragment(frame) => {
                if frame.lane >= 3
                    || frame.total_bytes == 0
                    || frame.body_bytes.is_empty()
                    || frame.body_bytes.len() > limits.max_sync_chunk_bytes.min(16 * 1024)
                    || (frame.offset as usize)
                        .checked_add(frame.body_bytes.len())
                        .is_none_or(|end| end > frame.total_bytes as usize)
                {
                    return Err(WireValidationError::AllocationLimitExceeded(
                        "fragment bounds",
                    ));
                }
                Ok(())
            }
        }
    }
}

impl ProtocolFrame {
    fn validate(&self, limits: WireAllocationLimits) -> Result<(), WireValidationError> {
        require_non_empty("protocol.message_core_borsh", &self.message_core_borsh)?;
        require_non_empty("protocol.payload_borsh", &self.payload_borsh)?;
        if self.payload_borsh.len() > limits.max_protocol_payload_bytes {
            return Err(WireValidationError::AllocationLimitExceeded(
                "protocol.payload_borsh",
            ));
        }
        if !matches!(self.auth_tag.len(), 0 | 32 | 64) {
            return Err(WireValidationError::InvalidLength {
                field: "protocol.auth_tag",
                expected: 32,
                actual: self.auth_tag.len(),
            });
        }
        if !self.content_attachment.is_empty() {
            if self.content_attachment.len()
                > limits
                    .max_sync_chunk_bytes
                    .saturating_mul(64)
                    .max(limits.max_protocol_payload_bytes)
            {
                return Err(WireValidationError::AllocationLimitExceeded(
                    "protocol.content_attachment",
                ));
            }
            if self.content_object_id.len() != 32 {
                return Err(WireValidationError::InvalidLength {
                    field: "protocol.content_object_id",
                    expected: 32,
                    actual: self.content_object_id.len(),
                });
            }
        }
        Ok(())
    }
}

impl TransactionFrame {
    fn validate(&self, limits: WireAllocationLimits) -> Result<(), WireValidationError> {
        let kind = checked_kind(self.kind, "transaction.kind", 1..=2)?;
        require_non_empty("transaction.body_borsh", &self.body_borsh)?;
        let maximum = match kind {
            1 => limits.max_transaction_batch_bytes,
            2 => limits.max_transaction_result_batch_bytes,
            _ => unreachable!("transaction kind checked above"),
        };
        if self.body_borsh.len() > maximum {
            return Err(WireValidationError::AllocationLimitExceeded(
                "transaction.body_borsh",
            ));
        }
        Ok(())
    }
}

impl SyncFrame {
    fn validate(&self, limits: WireAllocationLimits) -> Result<(), WireValidationError> {
        let kind = checked_kind(self.kind, "sync.kind", 1..=6)?;
        require_non_empty("sync.body_borsh", &self.body_borsh)?;
        if kind == 3 && self.body_borsh.len() > limits.max_sync_chunk_bytes.saturating_add(4096) {
            return Err(WireValidationError::AllocationLimitExceeded(
                "sync.body_borsh",
            ));
        }
        Ok(())
    }
}

impl TransportControl {
    fn validate(&self) -> Result<(), WireValidationError> {
        checked_kind(self.kind, "control.kind", 1..=5)?;
        require_non_empty("control.body_borsh", &self.body_borsh)
    }
}

fn checked_kind(
    value: Option<u32>,
    field: &'static str,
    allowed: std::ops::RangeInclusive<u8>,
) -> Result<u8, WireValidationError> {
    let value = checked_u8(
        value.ok_or(WireValidationError::MissingField(field))?,
        field,
    )?;
    if !allowed.contains(&value) {
        return Err(WireValidationError::UnknownKind(field, value));
    }
    Ok(value)
}

fn checked_u8(value: u32, field: &'static str) -> Result<u8, WireValidationError> {
    u8::try_from(value).map_err(|_| WireValidationError::ScalarOutOfRange(field))
}

fn require_non_empty(field: &'static str, bytes: &[u8]) -> Result<(), WireValidationError> {
    if bytes.is_empty() {
        Err(WireValidationError::EmptyBody(field))
    } else {
        Ok(())
    }
}

fn require_len(
    field: &'static str,
    bytes: &[u8],
    expected: usize,
) -> Result<(), WireValidationError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(WireValidationError::InvalidLength {
            field,
            expected,
            actual: bytes.len(),
        })
    }
}

#[cfg(test)]
mod tests;
