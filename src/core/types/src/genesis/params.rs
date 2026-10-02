use super::{BorshDeserialize, BorshSerialize, ValidationError};
use crate::{StrictBorshError, Validate, ensure_limit, ensure_non_empty};
use borsh::{from_slice, to_vec};

pub const MAX_PROTOCOL_CONFIG_BYTES: usize = 64 * 1024;

/// Bounded canonical protocol-private genesis parameters.
///
/// The common domain validates only the envelope. The selected protocol must
/// strictly decode the bytes and enforce its quorum and timing invariants.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolConfig {
    pub canonical_bytes: Vec<u8>,
}

impl Validate for ProtocolConfig {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_non_empty(&self.canonical_bytes, "ProtocolConfig.canonical_bytes")?;
        ensure_limit(
            self.canonical_bytes.len(),
            MAX_PROTOCOL_CONFIG_BYTES,
            "ProtocolConfig.canonical_bytes",
        )
    }
}

impl ProtocolConfig {
    /// Canonically encodes one protocol-private parameter value.
    ///
    /// # Errors
    ///
    /// Returns an error for an encoding failure or an object larger than the
    /// common protocol-configuration envelope.
    pub fn from_params<T: BorshSerialize>(params: &T) -> Result<Self, StrictBorshError> {
        let config = Self {
            canonical_bytes: to_vec(params).map_err(StrictBorshError::Encode)?,
        };
        config.validate()?;
        Ok(config)
    }

    /// Strictly decodes and reproduces one protocol-private parameter value.
    /// Protocol-specific semantic validation remains the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid envelope, malformed Borsh, or bytes
    /// which do not reproduce exactly after decoding.
    pub fn decode_params<T>(&self) -> Result<T, StrictBorshError>
    where
        T: BorshDeserialize + BorshSerialize,
    {
        self.validate()?;
        let params = from_slice(&self.canonical_bytes).map_err(StrictBorshError::Decode)?;
        let canonical = to_vec(&params).map_err(StrictBorshError::Encode)?;
        if canonical != self.canonical_bytes {
            return Err(StrictBorshError::NonCanonical);
        }
        Ok(params)
    }
}

/// Protocol-independent absolute-scheduler assumptions which the node host
/// must prove before enabling an absolute-deadline engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsoluteSchedulerContract {
    pub schedule_origin_unix_ms: u64,
    pub view_period_ms: u64,
    pub max_clock_error_ms: u64,
    pub clock_guard_ms: u64,
    pub max_network_delay_ms: u64,
    pub max_local_path_delay_ms: u64,
}
