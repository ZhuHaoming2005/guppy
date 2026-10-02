use consensus_api::{
    FactoryError, GenesisContext, PayloadSpec, ProtocolRegistration, ProtocolVerifierBundle,
};
use types::{
    AuthKind, CapabilityCore, ClientAcceptanceKind, ClientNativeProofPolicy, DecisionModel,
    ProtocolSemantics, RecoveryEvidencePolicy, SchedulerKind,
};

pub(crate) const PAYLOADS: [PayloadSpec; 5] = [
    PayloadSpec {
        kind: crate::PROPOSE,
        name: "PROPOSE",
        auth_kind: AuthKind::Ed25519,
        quorum_countable: false,
        max_nesting: 3,
        object_ref_extractor_kind: 1,
    },
    PayloadSpec {
        kind: crate::VOTE,
        name: "VOTE",
        auth_kind: AuthKind::Ed25519,
        quorum_countable: true,
        max_nesting: 1,
        object_ref_extractor_kind: 1,
    },
    PayloadSpec {
        kind: crate::READY,
        name: "READY",
        auth_kind: AuthKind::Ed25519,
        quorum_countable: true,
        max_nesting: 2,
        object_ref_extractor_kind: 1,
    },
    PayloadSpec {
        kind: crate::BLOCK,
        name: "BLOCK",
        auth_kind: AuthKind::Ed25519,
        quorum_countable: false,
        max_nesting: 1,
        object_ref_extractor_kind: 1,
    },
    PayloadSpec {
        kind: crate::PROPOSAL_PART,
        name: "PROPOSAL_PART",
        auth_kind: AuthKind::Ed25519,
        quorum_countable: false,
        max_nesting: 3,
        object_ref_extractor_kind: 1,
    },
];
pub const SEMANTICS: ProtocolSemantics = ProtocolSemantics {
    protocol_id: crate::PROTOCOL_ID,
    capability: CapabilityCore {
        decision_model: DecisionModel::SequentialSlotBlock,
        protocol_message_auth_bits: 1,
        lifecycle_mode_bits: 3,
        restore_projection_bits: 3,
        scheduler_kind: SchedulerKind::Absolute,
        sync_mode_bits: 22,
        client_acceptance_kind: ClientAcceptanceKind::FPlusOneMatchReceipts,
        client_native_proof_policy: ClientNativeProofPolicy::None,
        recovery_evidence_policy: RecoveryEvidencePolicy::None,
    },
    decision_evidence_uses_prefix: true,
    adapter_only_finality: true,
};
fn verifier(context: GenesisContext) -> Result<Box<dyn ProtocolVerifierBundle>, FactoryError> {
    Ok(Box::new(crate::VerifierBundle::new(context)?))
}
#[cfg(feature = "engine")]
fn factory(
    local: types::NodeId,
    context: GenesisContext,
) -> Result<Box<dyn consensus_api::ProtocolFactory>, FactoryError> {
    Ok(Box::new(crate::Factory::new(local, context)?))
}

pub const REGISTRATION: ProtocolRegistration = ProtocolRegistration {
    semantics: SEMANTICS,
    diagnostic_name: "GUPPY",
    manifest_json: include_str!("../../../../manifests/guppy.json"),
    experiment_json: if cfg!(feature = "human-config") {
        Some(include_str!("../experiment.json"))
    } else {
        None
    },
    payload_specs: &PAYLOADS,
    native_proof_specs: &[],
    create_factory: {
        #[cfg(feature = "engine")]
        {
            Some(factory)
        }
        #[cfg(not(feature = "engine"))]
        {
            None
        }
    },
    create_verifier: verifier,
    derive_catalog_hashes: crate::VerifierBundle::derive_manifest_catalog_hashes,
    parse_human_config: {
        #[cfg(feature = "human-config")]
        {
            Some(crate::params::parse_human_config)
        }
        #[cfg(not(feature = "human-config"))]
        {
            None
        }
    },
    derive_absolute_scheduler_contract: Some(crate::params::derive_absolute_scheduler_contract),
};
