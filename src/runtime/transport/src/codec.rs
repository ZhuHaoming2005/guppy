//! Bounded protobuf envelope codec for authenticated socket frames.

use prost::Message;
use wire::{ConnectionFrame, ConnectionPhase, WireAllocationLimits};

use crate::TransportError;

/// Maximum accepted encoded connection-frame bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameLimits {
    /// Maximum complete protobuf envelope bytes.
    pub max_frame_bytes: usize,
    /// Semantic allocation limits delegated to `wire`.
    pub wire: WireAllocationLimits,
}

impl FrameLimits {
    /// Creates limits from trusted genesis limits and a local envelope bound.
    #[must_use]
    pub fn from_genesis(genesis: &types::GenesisContext, max_frame_bytes: usize) -> Self {
        let limits = &genesis.genesis.consensus_critical_limits;
        Self {
            max_frame_bytes,
            wire: WireAllocationLimits {
                max_protocol_payload_bytes: limits.max_protocol_payload_bytes as usize,
                // Transaction kind 1 is a transport-owned coalesced batch. Its
                // semantic decoder enforces exact count and byte budgets; the
                // outer gate uses the trusted block-byte ceiling.
                max_transaction_batch_bytes: (limits.max_block_bytes as usize)
                    .saturating_add((limits.max_transactions_per_block as usize).saturating_mul(8))
                    .saturating_add(16),
                max_transaction_result_batch_bytes: (limits.max_transactions_per_block as usize)
                    .saturating_mul(40)
                    .saturating_add(16),
                max_sync_chunk_bytes: limits.max_sync_chunk_bytes as usize,
            },
        }
    }
}

/// Encodes one already-constructed frame after phase and allocation checks.
///
/// # Errors
///
/// Returns an error for a malformed body or an envelope larger than the local
/// frame limit.
pub fn encode_frame(
    frame: &ConnectionFrame,
    phase: ConnectionPhase,
    limits: FrameLimits,
) -> Result<Vec<u8>, TransportError> {
    validated_frame_len(frame, phase, limits)?;
    Ok(frame.encode_to_vec())
}

pub(crate) fn validated_frame_len(
    frame: &ConnectionFrame,
    phase: ConnectionPhase,
    limits: FrameLimits,
) -> Result<usize, TransportError> {
    frame.validate(phase, limits.wire)?;
    let length = frame.encoded_len();
    if length == 0 || length > limits.max_frame_bytes {
        return Err(TransportError::Limit("connection frame bytes"));
    }
    Ok(length)
}

/// Decodes one complete protobuf message with a pre-allocation byte bound and
/// then applies all phase-specific structural checks.
///
/// # Errors
///
/// Returns an error before protobuf decoding when the supplied message exceeds
/// the frame limit, or when protobuf/structural validation fails.
pub fn decode_frame(
    bytes: impl prost::bytes::Buf,
    phase: ConnectionPhase,
    limits: FrameLimits,
) -> Result<ConnectionFrame, TransportError> {
    if bytes.remaining() > limits.max_frame_bytes {
        return Err(TransportError::Limit("connection frame bytes"));
    }
    let frame = ConnectionFrame::decode(bytes).map_err(|_| TransportError::Domain("protobuf"))?;
    frame.validate(phase, limits.wire)?;
    Ok(frame)
}
