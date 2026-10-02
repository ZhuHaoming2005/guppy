use super::*;
use consensus_api::{
    ProtocolSafetyEvidence, ProtocolSafetyEvidenceSummary, ProtocolVerifierBundle,
    SafetyEvidenceVerificationError,
};

fn diagnostic() -> crate::ProtocolSafetyFault {
    crate::ProtocolSafetyFault {
        evidence: ProtocolSafetyEvidence {
            chain_id: ChainId([1; 32]),
            genesis_hash: Hash32([2; 32]),
            protocol_id: ProtocolId(1),
            epoch: Epoch(0),
            membership_hash: Hash32([3; 32]),
            evidence_kind: 1,
            canonical_evidence_bytes: vec![7; 4096],
        },
        claimed_summary: ProtocolSafetyEvidenceSummary {
            evidence_digest: Hash32([4; 32]),
            chain_id: ChainId([1; 32]),
            genesis_hash: Hash32([2; 32]),
            protocol_id: ProtocolId(1),
            epoch: Epoch(0),
            membership_hash: Hash32([3; 32]),
            evidence_kind: 1,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: 1,
            },
            first_view: Some(0),
            second_view: Some(0),
            first_value_digest: Hash32([5; 32]),
            second_value_digest: Hash32([6; 32]),
            first_signers: vec![NodeId(1)],
            second_signers: vec![NodeId(1)],
        },
    }
}

struct FaultEngine(Option<crate::ProtocolSafetyFault>);

impl ConsensusEngine for FaultEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        _: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        self.on_event(event).map(Some)
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }

    fn on_event(&mut self, _: EngineEvent) -> Result<EngineTransition, EngineError> {
        let fault = self
            .0
            .take()
            .expect("fault engine cannot receive another event");
        Err(EngineError::ProtocolSafetyEvidence {
            evidence: Box::new(fault.evidence),
            claimed_summary: Box::new(fault.claimed_summary),
        })
    }
}

#[tokio::test]
async fn fault_is_shared_before_mailbox_close_and_survives_actor_teardown() {
    let fault = diagnostic();
    let original_bytes = fault.evidence.canonical_evidence_bytes.as_ptr();
    let running = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(FaultEngine(Some(fault))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    assert!(running.handle.protocol_safety_fault().is_none());
    let error = running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap_err();
    let HostError::ProtocolSafetyEvidence(reply) = error else {
        panic!("lost typed fault")
    };
    let retained = running
        .handle
        .protocol_safety_fault()
        .expect("published before reply");
    assert!(Arc::ptr_eq(&reply, &retained));
    assert_eq!(
        retained.evidence.canonical_evidence_bytes.as_ptr(),
        original_bytes
    );
    let HostError::ProtocolSafetyEvidence(task) = running.task.await.unwrap().unwrap_err() else {
        panic!("host did not fail closed with evidence")
    };
    assert!(Arc::ptr_eq(&task, &retained));
    assert_eq!(
        running.handle.status().await.unwrap_err(),
        HostError::MailboxClosed
    );
    assert_eq!(
        *running.handle.protocol_safety_fault().unwrap(),
        diagnostic()
    );
    assert!(running.lanes.send.is_empty());
    assert!(running.lanes.delivery.is_empty());
}

struct VerificationProbe(Result<ProtocolSafetyEvidenceSummary, SafetyEvidenceVerificationError>);

impl ProtocolVerifierBundle for VerificationProbe {
    fn genesis_context(&self) -> &types::GenesisContext {
        unreachable!()
    }
    fn descriptor(&self) -> &consensus_api::ProtocolDescriptor {
        unreachable!()
    }
    fn codec(&self) -> &dyn consensus_api::ProtocolCodec {
        unreachable!()
    }
    fn finality_verifier(&self) -> &dyn consensus_api::FinalityVerifier {
        unreachable!()
    }
    fn client_acceptance_policy(&self) -> &dyn consensus_api::ClientAcceptancePolicy {
        unreachable!()
    }
    fn verify_protocol_safety_evidence(
        &self,
        evidence: &ProtocolSafetyEvidence,
    ) -> Result<ProtocolSafetyEvidenceSummary, SafetyEvidenceVerificationError> {
        assert_eq!(*evidence, diagnostic().evidence);
        self.0.clone()
    }
}

#[test]
fn engine_claim_requires_successful_independent_verification_and_exact_summary() {
    let mut fault = diagnostic();
    let verifier = VerificationProbe(Ok(fault.claimed_summary.clone()));
    assert_eq!(fault.verify(&verifier).unwrap(), fault.claimed_summary);
    fault.claimed_summary.second_signers.push(NodeId(2));
    assert_eq!(
        fault.verify(&verifier),
        Err(SafetyEvidenceVerificationError::ProjectionMismatch)
    );
    let unsupported = VerificationProbe(Err(SafetyEvidenceVerificationError::Unsupported));
    assert_eq!(
        fault.verify(&unsupported),
        Err(SafetyEvidenceVerificationError::Unsupported)
    );
}
