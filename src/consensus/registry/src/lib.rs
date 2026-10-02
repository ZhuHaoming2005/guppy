//! The sole consensus protocol registry.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use consensus_api::{
    FactoryError, GenesisContext, Hash32, NodeId, ProtocolFactory, ProtocolRegistration,
    ProtocolVerifierBundle,
};
use thiserror::Error;
use types::{AbsoluteSchedulerContract, ProtocolConfig, ProtocolSemantics};

const REGISTRATIONS: &[ProtocolRegistration] = &[
    #[cfg(any(feature = "consensus-guppy", feature = "verifier-only-guppy"))]
    consensus_guppy::REGISTRATION,
    #[cfg(any(feature = "consensus-goldfish", feature = "verifier-only-goldfish"))]
    consensus_goldfish::REGISTRATION,
];

static COMPILED_ENGINE_PROTOCOL_IDS: OnceLock<Vec<u16>> = OnceLock::new();
static COMPILED_VERIFIER_PROTOCOL_IDS: OnceLock<Vec<u16>> = OnceLock::new();

/// Registered, compiled protocol surfaces in catalog order.
#[must_use]
pub const fn compiled_registrations() -> &'static [ProtocolRegistration] {
    REGISTRATIONS
}

/// Registry construction failed without substituting another protocol.
#[derive(Debug, Error)]
pub enum RegistryError {
    /// The requested full engine was physically omitted from this build.
    #[error("PROTOCOL_ENGINE_NOT_COMPILED: protocol {protocol_id}")]
    EngineNotCompiled { protocol_id: u16 },
    /// The requested engine-free verifier was physically omitted from this build.
    #[error("PROTOCOL_VERIFIER_NOT_COMPILED: protocol {protocol_id}")]
    VerifierNotCompiled { protocol_id: u16 },
    /// The exact protocol constructor rejected its genesis/configuration.
    #[error("protocol construction failed: {0}")]
    Factory(#[from] FactoryError),
    /// The verifier is linked but its optional human configuration adapter is not.
    #[error("PROTOCOL_HUMAN_CONFIG_NOT_COMPILED: protocol {protocol_id}")]
    HumanConfigNotCompiled { protocol_id: u16 },
    /// The selected protocol could not derive its exact descriptor catalogs.
    #[error("protocol {protocol_id} catalog derivation failed: {reason}")]
    Catalog { protocol_id: u16, reason: String },
}

/// Returns protocol IDs whose voting engine code is physically linked.
#[must_use]
pub fn compiled_engine_protocol_ids() -> &'static [u16] {
    COMPILED_ENGINE_PROTOCOL_IDS.get_or_init(|| {
        REGISTRATIONS
            .iter()
            .filter(|registration| registration.create_factory.is_some())
            .map(|registration| registration.semantics.protocol_id.0)
            .collect()
    })
}

/// Returns protocol IDs whose engine-free verification code is physically linked.
#[must_use]
pub fn compiled_verifier_protocol_ids() -> &'static [u16] {
    COMPILED_VERIFIER_PROTOCOL_IDS.get_or_init(|| {
        REGISTRATIONS
            .iter()
            .map(|registration| registration.semantics.protocol_id.0)
            .collect()
    })
}

/// Returns the frozen capability manifest exported by one compiled verifier.
///
/// # Errors
///
/// Returns [`RegistryError::VerifierNotCompiled`] when the protocol is absent.
pub fn protocol_manifest_json(protocol_id: u16) -> Result<&'static str, RegistryError> {
    registration(protocol_id)
        .map(|entry| entry.manifest_json)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })
}

fn registration(protocol_id: u16) -> Option<&'static ProtocolRegistration> {
    REGISTRATIONS
        .iter()
        .find(|entry| entry.semantics.protocol_id.0 == protocol_id)
}

/// Returns the exact trusted semantics exported by one compiled verifier.
///
/// # Errors
///
/// Returns [`RegistryError::VerifierNotCompiled`] when the protocol is absent.
pub fn protocol_semantics(protocol_id: u16) -> Result<ProtocolSemantics, RegistryError> {
    registration(protocol_id)
        .map(|entry| entry.semantics)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })
}

/// Delegates a human protocol-parameter object to the selected protocol.
///
/// # Errors
///
/// Returns a not-compiled error when the protocol is absent, or the selected
/// protocol's exact parsing error. The registry does not interpret the object.
pub fn parse_human_protocol_config(
    protocol_id: u16,
    human_json: &str,
) -> Result<ProtocolConfig, RegistryError> {
    let parse = registration(protocol_id)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })?
        .parse_human_config
        .ok_or(RegistryError::HumanConfigNotCompiled { protocol_id })?;
    parse(human_json).map_err(RegistryError::Factory)
}

/// Derives the selected protocol's optional absolute-scheduler contract.
///
/// # Errors
///
/// Returns a not-compiled error when the protocol is absent, or the selected
/// protocol's exact configuration error.
pub fn absolute_scheduler_contract(
    genesis: &GenesisContext,
) -> Result<Option<AbsoluteSchedulerContract>, RegistryError> {
    let protocol_id = genesis.manifest.protocol_id.0;
    let derive = registration(protocol_id)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })?
        .derive_absolute_scheduler_contract;
    match derive {
        Some(derive) => derive(&genesis.manifest.protocol_config)
            .map(Some)
            .map_err(RegistryError::Factory),
        None => Ok(None),
    }
}

/// Requires the exact voting engine to be physically present.
///
/// # Errors
///
/// Returns [`RegistryError::EngineNotCompiled`] instead of falling back.
pub fn require_engine_compiled(protocol_id: u16) -> Result<(), RegistryError> {
    if registration(protocol_id).is_some_and(|entry| entry.create_factory.is_some()) {
        Ok(())
    } else {
        Err(RegistryError::EngineNotCompiled { protocol_id })
    }
}

/// Requires the exact engine-free verifier to be physically present.
///
/// # Errors
///
/// Returns [`RegistryError::VerifierNotCompiled`] instead of falling back.
pub fn require_verifier_compiled(protocol_id: u16) -> Result<(), RegistryError> {
    if registration(protocol_id).is_some() {
        Ok(())
    } else {
        Err(RegistryError::VerifierNotCompiled { protocol_id })
    }
}

/// Constructs the exact full engine factory selected by trusted genesis.
///
/// # Errors
///
/// Returns a not-compiled error for a physically absent engine or the exact
/// protocol constructor error. It never substitutes another protocol.
pub fn create_protocol_factory(
    local_node_id: NodeId,
    genesis: GenesisContext,
) -> Result<Box<dyn ProtocolFactory>, RegistryError> {
    let protocol_id = genesis.manifest.protocol_id.0;
    let constructor = registration(protocol_id)
        .and_then(|entry| entry.create_factory)
        .ok_or(RegistryError::EngineNotCompiled { protocol_id })?;
    constructor(local_node_id, genesis).map_err(RegistryError::Factory)
}

/// Constructs the exact genesis-bound verifier surface selected by trusted
/// genesis without constructing or calling a voting engine.
///
/// # Errors
///
/// Returns a not-compiled error for a physically absent verifier or the exact
/// protocol constructor error. Artifact-level engine omission requires an
/// isolated verifier-only Cargo invocation.
pub fn create_verifier_bundle(
    genesis: GenesisContext,
) -> Result<Box<dyn ProtocolVerifierBundle>, RegistryError> {
    let protocol_id = genesis.manifest.protocol_id.0;
    let constructor = registration(protocol_id)
        .map(|entry| entry.create_verifier)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })?;
    constructor(genesis).map_err(RegistryError::Factory)
}

/// Derives the exact payload/native-proof catalog hashes from the selected
/// protocol codec and the human genesis shape. This remains in the sole
/// protocol registry so generic config and node runtime code never branch on a
/// concrete protocol.
///
/// # Errors
///
/// Returns a not-compiled error when the selected verifier/codec is absent,
/// or [`RegistryError::Catalog`] when the committee/limits cannot produce the
/// published protocol descriptors.
pub fn derive_genesis_catalog_hashes(
    genesis: &GenesisContext,
) -> Result<(Hash32, Hash32), RegistryError> {
    let protocol_id = genesis.manifest.protocol_id.0;
    let derive = registration(protocol_id)
        .map(|entry| entry.derive_catalog_hashes)
        .ok_or(RegistryError::VerifierNotCompiled { protocol_id })?;
    derive(genesis).map_err(|error| catalog_error(protocol_id, error))
}

fn catalog_error(protocol_id: u16, error: impl std::fmt::Display) -> RegistryError {
    RegistryError::Catalog {
        protocol_id,
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use types::Validate;

    const CAPABILITY_MANIFEST_SCHEMA: &str = include_str!("../../../../manifests/schema.json");

    fn required_keys(schema: &Value) -> BTreeSet<String> {
        schema["required"]
            .as_array()
            .expect("required field array")
            .iter()
            .map(|value| value.as_str().expect("required field name").to_owned())
            .collect()
    }

    fn object_keys(value: &Value) -> BTreeSet<String> {
        value
            .as_object()
            .expect("JSON object")
            .keys()
            .cloned()
            .collect()
    }

    const fn manifest_auth_kind(auth_kind: types::AuthKind) -> &'static str {
        match auth_kind {
            types::AuthKind::Ed25519 => "ED25519",
            types::AuthKind::PairwiseHmacSha256 => "PAIRWISE_HMAC_SHA256",
            types::AuthKind::AuthenticatedChannel => "AUTHENTICATED_CHANNEL",
        }
    }

    #[test]
    fn engine_and_verifier_sets_are_derived_from_registrations() {
        let expected_engines = REGISTRATIONS
            .iter()
            .filter(|entry| entry.create_factory.is_some())
            .map(|entry| entry.semantics.protocol_id.0)
            .collect::<Vec<_>>();
        let expected_verifiers = REGISTRATIONS
            .iter()
            .map(|entry| entry.semantics.protocol_id.0)
            .collect::<Vec<_>>();
        let engines = compiled_engine_protocol_ids();
        let verifiers = compiled_verifier_protocol_ids();
        assert_eq!(engines, expected_engines);
        assert_eq!(verifiers, expected_verifiers);
        assert!(engines.iter().all(|id| verifiers.contains(id)));

        for &protocol_id in verifiers {
            if expected_engines.contains(&protocol_id) {
                assert!(require_engine_compiled(protocol_id).is_ok());
            } else {
                let error = require_engine_compiled(protocol_id).unwrap_err();
                assert!(matches!(
                    &error,
                    RegistryError::EngineNotCompiled {
                        protocol_id: missing
                    } if *missing == protocol_id
                ));
                assert_eq!(
                    error.to_string(),
                    format!("PROTOCOL_ENGINE_NOT_COMPILED: protocol {protocol_id}")
                );
            }

            assert!(require_verifier_compiled(protocol_id).is_ok());
        }
    }

    #[test]
    fn registrations_have_unique_ids_and_are_self_consistent() {
        let mut ids = BTreeSet::new();
        for registration in REGISTRATIONS {
            registration.semantics.validate().expect("valid semantics");
            assert!(ids.insert(registration.semantics.protocol_id));
            assert!(!registration.diagnostic_name.is_empty());
            assert!(!registration.manifest_json.is_empty());
            assert!(
                registration
                    .payload_specs
                    .windows(2)
                    .all(|pair| pair[0].kind < pair[1].kind)
            );
            assert!(
                registration
                    .native_proof_specs
                    .windows(2)
                    .all(|pair| pair[0].kind < pair[1].kind)
            );
            assert_eq!(
                registration.payload_specs.len(),
                registration
                    .payload_specs
                    .iter()
                    .map(|spec| spec.name)
                    .collect::<BTreeSet<_>>()
                    .len()
            );
            assert_eq!(
                registration.native_proof_specs.len(),
                registration
                    .native_proof_specs
                    .iter()
                    .map(|spec| spec.name)
                    .collect::<BTreeSet<_>>()
                    .len()
            );
            for spec in registration.payload_specs {
                spec.descriptor(1).validate().expect("valid payload spec");
            }
            for spec in registration.native_proof_specs {
                spec.descriptor(1).validate().expect("valid proof spec");
            }
            assert_eq!(
                registration.create_factory.is_some(),
                registration.parse_human_config.is_some(),
                "protocol {} must expose human configuration only with its engine",
                registration.semantics.protocol_id.0
            );
            assert_eq!(
                registration.derive_absolute_scheduler_contract.is_some(),
                matches!(
                    registration.semantics.capability.scheduler_kind,
                    types::SchedulerKind::Absolute
                )
            );
        }
    }

    #[test]
    fn unknown_protocol_never_falls_back() {
        assert!(matches!(
            require_engine_compiled(u16::MAX),
            Err(RegistryError::EngineNotCompiled {
                protocol_id: u16::MAX
            })
        ));
        assert!(matches!(
            require_verifier_compiled(u16::MAX),
            Err(RegistryError::VerifierNotCompiled {
                protocol_id: u16::MAX
            })
        ));
    }

    #[test]
    fn capability_manifest_contract_is_present_and_structurally_closed() {
        let schema: Value =
            serde_json::from_str(CAPABILITY_MANIFEST_SCHEMA).expect("capability JSON schema");
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["title"], "GUPPY protocol capability manifest");
        assert_eq!(schema["additionalProperties"], false);
        assert!(schema.get("oneOf").is_none());
        assert_eq!(
            schema["properties"]["capability"]["additionalProperties"],
            false
        );
        assert_eq!(
            schema["properties"]["payload_catalog"]["items"]["additionalProperties"],
            false
        );
        assert_eq!(
            schema["properties"]["native_proof_catalog"]["items"]["additionalProperties"],
            false
        );
        assert_eq!(
            schema["properties"]["payload_catalog"]["items"]["properties"]["kind"]["maximum"],
            u64::from(u16::MAX)
        );
        assert_eq!(
            schema["properties"]["native_proof_catalog"]["items"]["properties"]["kind"]["maximum"],
            u64::from(u16::MAX)
        );
        assert_eq!(
            schema["properties"]["payload_catalog"]["items"]["properties"]["name"]["pattern"],
            "^[A-Z][A-Z0-9_-]*$"
        );

        let root_required = required_keys(&schema);
        let capability_required = required_keys(&schema["properties"]["capability"]);
        let payload_required = required_keys(&schema["properties"]["payload_catalog"]["items"]);
        let proof_required = required_keys(&schema["properties"]["native_proof_catalog"]["items"]);
        for registration in REGISTRATIONS {
            let manifest: Value = serde_json::from_str(registration.manifest_json)
                .expect("valid capability manifest JSON");
            assert_eq!(object_keys(&manifest), root_required);
            assert_eq!(object_keys(&manifest["capability"]), capability_required);
            for payload in manifest["payload_catalog"]
                .as_array()
                .expect("payload catalog array")
            {
                assert_eq!(object_keys(payload), payload_required);
                let name = payload["name"].as_str().expect("payload name");
                let mut characters = name.chars();
                assert!(
                    characters
                        .next()
                        .is_some_and(|character| character.is_ascii_uppercase())
                        && characters.all(|character| {
                            character.is_ascii_uppercase()
                                || character.is_ascii_digit()
                                || matches!(character, '_' | '-')
                        }),
                    "payload name is outside the schema alphabet: {name}"
                );
            }
            for proof in manifest["native_proof_catalog"]
                .as_array()
                .expect("native proof catalog array")
            {
                assert_eq!(object_keys(proof), proof_required);
            }
        }
    }

    #[test]
    fn machine_manifests_match_registration_contract() {
        for registration in REGISTRATIONS {
            let protocol_id = registration.semantics.protocol_id.0;
            let value: Value =
                serde_json::from_str(registration.manifest_json).expect("valid capability JSON");
            assert_eq!(value["protocol_id"], u64::from(protocol_id));
            assert_eq!(value["diagnostic_name"], registration.diagnostic_name);

            let capability = &value["capability"];
            let semantics = registration.semantics.capability;
            for (field, expected_value) in [
                ("decision_model", u64::from(semantics.decision_model as u8)),
                (
                    "protocol_message_auth_bits",
                    u64::from(semantics.protocol_message_auth_bits),
                ),
                (
                    "lifecycle_mode_bits",
                    u64::from(semantics.lifecycle_mode_bits),
                ),
                (
                    "restore_projection_bits",
                    u64::from(semantics.restore_projection_bits),
                ),
                ("scheduler_kind", u64::from(semantics.scheduler_kind as u8)),
                ("sync_mode_bits", u64::from(semantics.sync_mode_bits)),
                (
                    "client_acceptance_kind",
                    u64::from(semantics.client_acceptance_kind as u8),
                ),
                (
                    "client_native_proof_policy",
                    u64::from(semantics.client_native_proof_policy as u8),
                ),
                (
                    "recovery_evidence_policy",
                    u64::from(semantics.recovery_evidence_policy as u8),
                ),
            ] {
                assert_eq!(
                    capability[field], expected_value,
                    "protocol {protocol_id} {field}"
                );
            }

            let payloads = value["payload_catalog"]
                .as_array()
                .expect("payload catalog array");
            assert_eq!(payloads.len(), registration.payload_specs.len());
            for (payload, spec) in payloads.iter().zip(registration.payload_specs) {
                assert_eq!(payload["kind"], u64::from(spec.kind));
                assert_eq!(payload["name"], spec.name);
                assert_eq!(payload["auth_kind"], manifest_auth_kind(spec.auth_kind));
                assert_eq!(payload["quorum_countable"], spec.quorum_countable);
            }

            let proofs = value["native_proof_catalog"]
                .as_array()
                .expect("native proof catalog array");
            assert_eq!(proofs.len(), registration.native_proof_specs.len());
            for (proof, spec) in proofs.iter().zip(registration.native_proof_specs) {
                assert_eq!(proof["kind"], u64::from(spec.kind));
                assert_eq!(proof["name"], spec.name);
            }
        }
    }
}
