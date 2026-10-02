use borsh::{BorshDeserialize, BorshSerialize};
use types::{AuthKind, ProtocolSemantics, Validate, ValidationError, ensure_strictly_sorted_by};

pub use types::{CapabilityCore, NativeProofDescriptor, PayloadDescriptor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadSpec {
    pub kind: u16,
    pub name: &'static str,
    pub auth_kind: AuthKind,
    pub quorum_countable: bool,
    pub max_nesting: u16,
    pub object_ref_extractor_kind: u8,
}

impl PayloadSpec {
    #[must_use]
    pub const fn descriptor(self, max_bytes: u32) -> PayloadDescriptor {
        PayloadDescriptor {
            kind: self.kind,
            max_bytes,
            max_nesting: self.max_nesting,
            auth_kind: self.auth_kind,
            quorum_countable: self.quorum_countable,
            object_ref_extractor_kind: self.object_ref_extractor_kind,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeProofSpec {
    pub kind: u16,
    pub name: &'static str,
    pub max_nesting: u16,
}

impl NativeProofSpec {
    #[must_use]
    pub const fn descriptor(self, max_proof_bytes: u32) -> NativeProofDescriptor {
        NativeProofDescriptor {
            native_proof_kind: self.kind,
            max_proof_bytes,
            max_nesting: self.max_nesting,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProtocolStateRetention {
    None = 0,
    DurableOnly = 1,
    OpenedRuntimeOnly = 2,
    AllModes = 3,
}

impl ProtocolStateRetention {
    #[must_use]
    pub const fn retains(self, durable: bool) -> bool {
        match (self, durable) {
            (Self::AllModes, _) | (Self::DurableOnly, true) | (Self::OpenedRuntimeOnly, false) => {
                true
            }
            (Self::None | Self::DurableOnly | Self::OpenedRuntimeOnly, _) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolDescriptor {
    pub semantics: ProtocolSemantics,
    pub state_retention: ProtocolStateRetention,
    /// Whether an empty admission pool may produce a regular empty block.
    pub allow_empty_proposals: bool,
    /// Whether `LedgerFinalized` must include the public ordered-delivery cursor.
    pub report_finalized_cursor: bool,
    /// Whether the host retains historical states and serves account snapshots.
    pub execution_snapshots: bool,
    pub payload_catalog: Vec<PayloadDescriptor>,
    pub native_proof_catalog: Vec<NativeProofDescriptor>,
}

impl ProtocolDescriptor {
    #[must_use]
    pub const fn retains_protocol_state(&self, durable: bool) -> bool {
        self.state_retention.retains(durable)
    }
}

impl Validate for ProtocolDescriptor {
    fn validate(&self) -> Result<(), ValidationError> {
        self.semantics.validate()?;
        ensure_strictly_sorted_by(&self.payload_catalog, "payload_catalog", |item| item.kind)?;
        ensure_strictly_sorted_by(&self.native_proof_catalog, "native_proof_catalog", |item| {
            item.native_proof_kind
        })?;
        for descriptor in &self.payload_catalog {
            descriptor.validate()?;
        }
        for descriptor in &self.native_proof_catalog {
            descriptor.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        ClientAcceptanceKind, ClientNativeProofPolicy, DecisionModel, ProtocolId,
        RecoveryEvidencePolicy, SchedulerKind,
    };

    fn descriptor(protocol_id: ProtocolId, persist_protocol_state: bool) -> ProtocolDescriptor {
        ProtocolDescriptor {
            semantics: ProtocolSemantics {
                protocol_id,
                capability: CapabilityCore {
                    decision_model: DecisionModel::SlotBlockOrNoop,
                    protocol_message_auth_bits: 1,
                    lifecycle_mode_bits: 0,
                    restore_projection_bits: 0,
                    scheduler_kind: SchedulerKind::Relative,
                    sync_mode_bits: 0,
                    client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
                    client_native_proof_policy: ClientNativeProofPolicy::OptionalVerify,
                    recovery_evidence_policy: RecoveryEvidencePolicy::None,
                },
                decision_evidence_uses_prefix: false,
                adapter_only_finality: false,
            },
            state_retention: if persist_protocol_state {
                ProtocolStateRetention::DurableOnly
            } else {
                ProtocolStateRetention::None
            },
            allow_empty_proposals: false,
            report_finalized_cursor: false,
            execution_snapshots: false,
            payload_catalog: Vec::new(),
            native_proof_catalog: Vec::new(),
        }
    }

    #[test]
    fn protocol_state_retention_is_an_opaque_engine_contract() {
        let durable = descriptor(ProtocolId(1), true);
        durable.validate().expect("durable state contract");
        assert!(durable.retains_protocol_state(true));
        assert!(!durable.retains_protocol_state(false));

        let volatile = ProtocolDescriptor {
            state_retention: ProtocolStateRetention::OpenedRuntimeOnly,
            ..descriptor(ProtocolId(3), false)
        };
        volatile.validate().expect("volatile state contract");
        assert!(!volatile.retains_protocol_state(true));
        assert!(volatile.retains_protocol_state(false));

        let all_modes = ProtocolDescriptor {
            state_retention: ProtocolStateRetention::AllModes,
            ..descriptor(ProtocolId(3), false)
        };
        all_modes.validate().expect("all-mode state contract");
        assert!(all_modes.retains_protocol_state(true));
        assert!(all_modes.retains_protocol_state(false));
    }
}
