use crate::{
    FactoryError, GenesisContext, Hash32, NativeProofSpec, NodeId, PayloadSpec, ProtocolFactory,
    ProtocolVerifierBundle,
};
use types::{AbsoluteSchedulerContract, ProtocolConfig, ProtocolSemantics};

pub type ProtocolFactoryConstructor =
    fn(NodeId, GenesisContext) -> Result<Box<dyn ProtocolFactory>, FactoryError>;

pub type ProtocolVerifierConstructor =
    fn(GenesisContext) -> Result<Box<dyn ProtocolVerifierBundle>, FactoryError>;

pub type ProtocolCatalogDeriver = fn(&GenesisContext) -> Result<(Hash32, Hash32), FactoryError>;

pub type HumanProtocolConfigParser = fn(&str) -> Result<ProtocolConfig, FactoryError>;

pub type AbsoluteSchedulerContractDeriver =
    fn(&ProtocolConfig) -> Result<AbsoluteSchedulerContract, FactoryError>;

/// Compile-time registration exported by one concrete protocol crate.
///
/// An isolated verifier-only build leaves the engine constructor absent.
/// Cargo feature unification means a joint build that also enables the engine
/// is not an isolated verifier-only artifact.
#[derive(Clone, Copy)]
pub struct ProtocolRegistration {
    pub semantics: ProtocolSemantics,
    pub diagnostic_name: &'static str,
    pub manifest_json: &'static str,
    /// Protocol-owned local experiment preset, never a source of voting rules.
    /// Human configuration builds expose it to generic experiment tooling.
    pub experiment_json: Option<&'static str>,
    pub payload_specs: &'static [PayloadSpec],
    pub native_proof_specs: &'static [NativeProofSpec],
    pub create_factory: Option<ProtocolFactoryConstructor>,
    pub create_verifier: ProtocolVerifierConstructor,
    pub derive_catalog_hashes: ProtocolCatalogDeriver,
    /// Optional human-facing configuration parser. Isolated verifier-only
    /// builds omit it and consume canonical opaque protocol configuration.
    pub parse_human_config: Option<HumanProtocolConfigParser>,
    pub derive_absolute_scheduler_contract: Option<AbsoluteSchedulerContractDeriver>,
}

/// Parses one canonical unsigned decimal field used by a protocol's human
/// genesis projection.
///
/// # Errors
///
/// Rejects empty, signed, zero-padded, non-decimal, and out-of-range values.
pub fn parse_canonical_u64(value: &str, field: &str) -> Result<u64, FactoryError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(FactoryError::InvalidConfig(format!(
            "{field} must be a canonical unsigned decimal string"
        )));
    }
    value
        .parse()
        .map_err(|_| FactoryError::InvalidConfig(format!("{field} is outside the u64 range")))
}
