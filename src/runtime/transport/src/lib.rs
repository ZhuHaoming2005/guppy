//! Lightweight, protocol-opaque validator transport core.
//!
//! This crate deliberately stops at an authenticated, ordered frame boundary.
//! The raw-rustls adapter supplies mutually authenticated byte I/O and the
//! observed peer certificate fingerprint; consensus and persistence stay
//! outside the transport.

#![forbid(unsafe_code)]

mod bridge;
mod codec;
mod delta;
mod handshake;
mod multiplex;
mod session;
mod startup_ignore;
mod sync;
mod tls;

pub use bridge::*;
pub use codec::*;
pub use handshake::*;
pub use session::*;
pub use startup_ignore::*;
pub use sync::*;
pub use tls::*;

use thiserror::Error;

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support.rs"]
pub mod test_support;

/// A terminal candidate-connection or established-session rejection.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Outer protobuf framing or allocation checks failed.
    #[error("invalid wire frame: {0}")]
    Wire(#[from] wire::WireValidationError),
    /// Strict canonical Borsh decoding or encoding failed.
    #[error("invalid canonical body: {0}")]
    Strict(#[from] types::StrictBorshError),
    /// A domain object did not satisfy its semantic contract.
    #[error("invalid domain object: {0}")]
    Validation(#[from] types::ValidationError),
    /// Cryptographic authentication or a domain hash failed.
    #[error("authentication failed: {0}")]
    Crypto(#[from] crypto::CryptoError),
    /// The selected consensus codec rejected the private payload.
    #[error("protocol codec rejected payload: {0}")]
    Codec(#[from] consensus_api::CodecError),
    /// The frame is for a different chain, peer, session, or direction.
    #[error("transport domain mismatch: {0}")]
    Domain(&'static str),
    /// A signed handshake step was missing or out of order.
    #[error("expected handshake step {expected}, received {received:?}")]
    HandshakeStep { expected: u8, received: Option<u32> },
    /// The exact next sequence was not received.
    #[error("frame sequence mismatch: expected {expected}, received {received}")]
    Sequence { expected: u64, received: u64 },
    /// The outbound sequence cannot be incremented.
    #[error("frame sequence exhausted")]
    SequenceExhausted,
    /// A configured batch or body limit was exceeded.
    #[error("transport limit exceeded: {0}")]
    Limit(&'static str),
    /// The per-peer outbound queue is full; no sequence was consumed.
    #[error("peer outbound queue is full")]
    QueueFull,
    /// The unique per-peer writer has closed.
    #[error("peer outbound queue is closed")]
    QueueClosed,
    /// A bounded transport send did not complete before its deadline.
    #[error("transport adapter would block")]
    WouldBlock,
    /// The authenticated connection reached EOF.
    #[error("transport adapter is closed")]
    IoClosed,
    /// TCP, TLS stream, or length-delimited frame I/O failed.
    #[error("transport I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// PEM material or TLS policy is invalid.
    #[error("invalid mTLS configuration: {0}")]
    TlsConfiguration(&'static str),
    /// The authenticated remote peer sent a terminal close during filtering.
    #[error("remote peer closed the session with code {0}")]
    RemoteClose(u16),
    /// The authenticated remote peer sent a terminal transport error.
    #[error("remote peer reported transport error code {0}")]
    RemoteError(u16),
}

#[cfg(test)]
mod tests;
