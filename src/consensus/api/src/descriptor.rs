use borsh::{BorshDeserialize, BorshSerialize};
use types::{AuthKind, ProtocolSemantics, Validate, ValidationError, ensure_strictly_sorted_by};

pub use types::{CapabilityCore, PayloadDescriptor};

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

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProtocolDescriptor {
    pub semantics: ProtocolSemantics,
    pub payload_catalog: Vec<PayloadDescriptor>,
}

impl Validate for ProtocolDescriptor {
    fn validate(&self) -> Result<(), ValidationError> {
        self.semantics.validate()?;
        ensure_strictly_sorted_by(&self.payload_catalog, "payload_catalog", |item| item.kind)?;
        for descriptor in &self.payload_catalog {
            descriptor.validate()?;
        }
        Ok(())
    }
}
