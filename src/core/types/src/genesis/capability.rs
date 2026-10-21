use super::{
    BorshDeserialize, BorshSerialize, Epoch, Hash32, ProtocolConfig, ProtocolId, Validate,
    ValidationError,
};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SchedulerKind {
    Relative = 1,
    Absolute = 2,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ClientAcceptanceKind {
    FPlusOneMatchReceipts = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CapabilityCore {
    pub protocol_message_auth_bits: u16,
    pub lifecycle_mode_bits: u16,
    pub scheduler_kind: SchedulerKind,
    pub sync_mode_bits: u16,
    pub client_acceptance_kind: ClientAcceptanceKind,
}

/// Trusted protocol semantics supplied by a compile-time registration.
///
/// The type is generic; concrete values belong to protocol crates. Common
/// code accepts a value only from the selected registry entry and never maps
/// a numeric protocol ID to semantics on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolSemantics {
    pub protocol_id: ProtocolId,
    pub capability: CapabilityCore,
}

impl Validate for ProtocolSemantics {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_id.0 == 0 {
            return Err(ValidationError::Zero {
                field: "ProtocolSemantics.protocol_id",
            });
        }
        self.capability.validate()
    }
}

impl Validate for CapabilityCore {
    fn validate(&self) -> Result<(), ValidationError> {
        const KNOWN_AUTH: u16 = 0x0007;
        const KNOWN_LIFECYCLE: u16 = 0x0007;
        const KNOWN_SYNC: u16 = 0x001f;
        if self.protocol_message_auth_bits == 0
            || self.protocol_message_auth_bits & !KNOWN_AUTH != 0
            || self.lifecycle_mode_bits & !KNOWN_LIFECYCLE != 0
            || self.sync_mode_bits & !KNOWN_SYNC != 0
        {
            return Err(ValidationError::Invalid {
                field: "CapabilityCore bit fields",
                reason: "unknown or empty required capability bits",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ConsensusManifest {
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub expected_n: u32,
    pub fault_bound_f: u32,
    pub sleep_bound_s: u32,
    pub payload_catalog_hash: Hash32,
    pub protocol_config: ProtocolConfig,
}

impl Validate for ConsensusManifest {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_id.0 == 0 || self.expected_n == 0 {
            return Err(ValidationError::Zero {
                field: "ConsensusManifest protocol/n",
            });
        }
        self.protocol_config.validate()
    }
}
