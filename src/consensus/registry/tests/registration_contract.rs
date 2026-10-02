use std::collections::BTreeSet;

use consensus_registry::RegistryError;

#[test]
fn compiled_registrations_are_consistent_through_the_public_api() {
    let verifiers = consensus_registry::compiled_verifier_protocol_ids();
    let engines = consensus_registry::compiled_engine_protocol_ids();

    assert_eq!(
        verifiers.len(),
        verifiers.iter().copied().collect::<BTreeSet<_>>().len()
    );
    assert!(engines.iter().all(|id| verifiers.contains(id)));

    for &protocol_id in verifiers {
        consensus_registry::require_verifier_compiled(protocol_id)
            .expect("listed verifier must be available");
        let semantics =
            consensus_registry::protocol_semantics(protocol_id).expect("listed semantics");
        assert_eq!(semantics.protocol_id.0, protocol_id);

        let manifest: serde_json::Value = serde_json::from_str(
            consensus_registry::protocol_manifest_json(protocol_id).expect("listed manifest"),
        )
        .expect("valid manifest JSON");
        assert_eq!(manifest["protocol_id"], u64::from(protocol_id));
        assert!(
            manifest["diagnostic_name"]
                .as_str()
                .is_some_and(|name| !name.is_empty())
        );

        if engines.contains(&protocol_id) {
            consensus_registry::require_engine_compiled(protocol_id)
                .expect("listed engine must be available");
        } else {
            assert!(matches!(
                consensus_registry::require_engine_compiled(protocol_id),
                Err(RegistryError::EngineNotCompiled {
                    protocol_id: missing
                }) if missing == protocol_id
            ));
        }
    }
}

#[test]
fn an_uncompiled_protocol_never_falls_back() {
    let protocol_id = (0..=u16::MAX)
        .find(|candidate| !consensus_registry::compiled_verifier_protocol_ids().contains(candidate))
        .expect("the registry cannot contain every possible protocol ID");

    assert!(matches!(
        consensus_registry::require_verifier_compiled(protocol_id),
        Err(RegistryError::VerifierNotCompiled {
            protocol_id: missing
        }) if missing == protocol_id
    ));
    assert!(matches!(
        consensus_registry::require_engine_compiled(protocol_id),
        Err(RegistryError::EngineNotCompiled {
            protocol_id: missing
        }) if missing == protocol_id
    ));
    assert!(matches!(
        consensus_registry::protocol_semantics(protocol_id),
        Err(RegistryError::VerifierNotCompiled {
            protocol_id: missing
        }) if missing == protocol_id
    ));
    assert!(matches!(
        consensus_registry::protocol_manifest_json(protocol_id),
        Err(RegistryError::VerifierNotCompiled {
            protocol_id: missing
        }) if missing == protocol_id
    ));
}
