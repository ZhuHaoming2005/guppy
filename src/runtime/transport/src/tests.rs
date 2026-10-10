use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use consensus_api::{CodecError, ProtocolCodec};
use crypto::{
    Ed25519KeyPair, X25519Secret, membership_hash, payload_hash, protocol_manifest_hash, state_root,
};
use types::{
    ActionObjectKind, ActionObjectRef, AuthKind, BootId, Catalog, ChainId, Committee,
    ConsensusCriticalLimits, ConsensusManifest, ConsensusPosition, ConsensusPositionKind, Epoch,
    GenesisContext, GenesisCore, Hash32, InitialAccount, Member, MessageAck, NativeProofDescriptor,
    NodeId, PayloadDescriptor, ProtocolConfig, ProtocolId, ProtocolMessageCore, SessionId,
    SyncCancel, SyncScope, TxId,
};
use wire::{ConnectionBody, SessionBody, TransactionFrame};

use crate::test_support::{TestMtlsPki, generate_localhost_mtls_pki};

use super::*;

struct TestCodec;
struct RelayCodec;

impl ProtocolCodec for RelayCodec {
    fn extract_object_refs(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        TestCodec.extract_object_refs(kind, bytes)
    }
    fn validate_message_projection(
        &self,
        core: &ProtocolMessageCore,
        bytes: &[u8],
    ) -> Result<(), CodecError> {
        TestCodec.validate_message_projection(core, bytes)
    }
    fn payload_descriptors(&self) -> &[PayloadDescriptor] {
        TestCodec.payload_descriptors()
    }
    fn native_proof_descriptors(&self) -> &[NativeProofDescriptor] {
        TestCodec.native_proof_descriptors()
    }
    fn is_relay_payload(&self, kind: u16) -> bool {
        kind == 1
    }
    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        TestCodec.strict_decode_and_reencode_payload(kind, bytes)
    }
    fn strict_decode_and_reencode_proof(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        TestCodec.strict_decode_and_reencode_proof(kind, bytes)
    }
    fn extract_native_proof_signers(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<NodeId>, CodecError> {
        TestCodec.extract_native_proof_signers(kind, bytes)
    }
}

#[tokio::test]
async fn relay_ownership_requires_authenticated_receipt_and_is_scoped_to_session() {
    let fixture = fixture();
    for _ in 0..2 {
        let (dial, accept) = established_transports(&fixture).await;
        let mut handles = Vec::new();
        let mut receivers = Vec::new();
        for ((transport, handshake), local, remote, signing, agreement) in [
            (
                dial,
                NodeId(1),
                NodeId(2),
                &fixture.signing_a,
                &fixture.agreement_a,
            ),
            (
                accept,
                NodeId(2),
                NodeId(1),
                &fixture.signing_b,
                &fixture.agreement_b,
            ),
        ] {
            let (events, receiver) = tokio::sync::mpsc::channel(4);
            let handle = spawn_peer_session(
                transport,
                PeerSessionConfig {
                    cpu_slots: Arc::new(PeerCpuSlots::new(2)),
                    genesis: Arc::clone(&fixture.genesis),
                    handshake,
                    authenticator: SessionAuthenticator::new(
                        Arc::clone(&fixture.genesis),
                        local,
                        remote,
                        Arc::clone(signing),
                        agreement,
                    )
                    .unwrap(),
                    codec: Arc::new(RelayCodec),
                    transaction_batch_limits: TransactionBatchLimits {
                        max_transactions: 8,
                        max_transaction_bytes: 32 * 1024,
                    },
                    max_frame_bytes: wire::MAX_HANDSHAKE_FRAME_BYTES,
                    outbound_queue_bound: 4,
                    max_pending_protocol_sends_per_peer: 4,
                    startup_ignore: StartupIgnore::default(),
                },
                Arc::new(TestPeerIngress { sender: events }),
            )
            .unwrap();
            handle.activate();
            handles.push(handle);
            receivers.push(receiver);
        }
        let core = protocol_core(&fixture, AuthKind::Ed25519);
        let send = canonical_send(&core, b"payload".to_vec(), &RelayCodec).unwrap();
        let mut forwarded_core = core.clone();
        forwarded_core.sender = NodeId(2);
        let forwarded = canonical_send(&forwarded_core, b"payload".to_vec(), &RelayCodec).unwrap();
        assert!(!handles[1].sender().knows_relay_payload(&forwarded));
        handles[0]
            .sender()
            .send_protocol_tracked(&send)
            .await
            .unwrap();
        let (_, event) = tokio::time::timeout(Duration::from_secs(1), receivers[1].recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, InboundEvent::Protocol(_)));
        assert!(handles[1].sender().knows_relay_payload(&forwarded));
        assert!(!handles[1].sender().knows_relay_payload(
            &canonical_send(&forwarded_core, b"payload".to_vec(), &TestCodec).unwrap()
        ));
        assert!(
            !handles[1]
                .sender()
                .knows_relay_payload(&forwarded.with_sidecar(ProtocolContentSidecar {
                    object_ref: ActionObjectRef {
                        object_kind: ActionObjectKind::RegularBlock,
                        object_id: Hash32([0x11; 32])
                    },
                    canonical_bytes: Arc::from([1; 4]),
                }))
        );
        let old_sender = handles[1].sender();
        for handle in handles {
            handle.abort();
            let _ = handle.wait().await;
        }
        assert!(!old_sender.knows_relay_payload(&send));
    }
}
static SIDECAR_PROBE_EXTRACTIONS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn canonical_send_shares_wire_buffers_and_rejects_invalid_candidates() {
    use prost::Message;
    #[derive(prost::Message)]
    struct FrameFixture {
        #[prost(bytes = "vec", tag = "1")]
        core: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        payload: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        tag: Vec<u8>,
    }
    let fixture = fixture();
    let (auth, _, _, _) = sessions(&fixture);
    let core = protocol_core(&fixture, AuthKind::Ed25519);
    let core_bytes: Arc<[u8]> = types::strict_encode(&core).unwrap().into();
    let payload: Arc<[u8]> = Arc::from(b"payload".as_slice());
    assert!(
        CanonicalProtocolSend::new(Arc::clone(&core_bytes), Arc::clone(&payload), &TestCodec, 6)
            .is_err()
    );
    assert!(
        CanonicalProtocolSend::new(
            Arc::clone(&core_bytes),
            Arc::from(b"invalid".as_slice()),
            &TestCodec,
            4096
        )
        .is_err()
    );
    let mut malformed_core = core.clone();
    malformed_core.payload_kind = 0;
    assert!(matches!(
        CanonicalProtocolSend::new(
            borsh::to_vec(&malformed_core).unwrap().into(),
            Arc::clone(&payload),
            &TestCodec,
            4096,
        ),
        Err(TransportError::Strict(types::StrictBorshError::Validation(
            _
        )))
    ));
    let send = CanonicalProtocolSend::new(
        Arc::clone(&core_bytes),
        Arc::clone(&payload),
        &TestCodec,
        4096,
    )
    .unwrap();
    assert!(send.shares_bytes(&core_bytes, &payload));
    let sidecar = ProtocolContentSidecar {
        object_ref: ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32([0x11; 32]),
        },
        canonical_bytes: Arc::from(vec![7_u8; 4]),
    };
    assert!(
        send.clone()
            .with_sidecar(sidecar)
            .without_sidecar()
            .sidecar()
            .is_none()
    );
    let SessionBody::Protocol(frame) = auth.protocol_body(&send).unwrap() else {
        panic!("protocol frame")
    };
    assert_eq!(frame.message_core_borsh.as_ptr(), core_bytes.as_ptr());
    assert_eq!(frame.payload_borsh.as_ptr(), payload.as_ptr());
    assert_eq!(
        frame.encode_to_vec(),
        FrameFixture {
            core: core_bytes.to_vec(),
            payload: payload.to_vec(),
            tag: frame.auth_tag.clone()
        }
        .encode_to_vec()
    );
    let weak = Arc::downgrade(&payload);
    drop(payload);
    drop(send);
    assert!(
        weak.upgrade().is_some(),
        "wire frame retains the shared allocation"
    );
    drop(frame);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn broadcast_content_encoding_is_shared_and_sidecar_variants_are_isolated() {
    let fixture = fixture();
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    core.payload_hash = crypto::payload_hash(b"proposal").unwrap();
    let plain = canonical_send(&core, b"proposal".to_vec(), &TestCodec).unwrap();
    let send = plain.clone().with_sidecar(ProtocolContentSidecar {
        object_ref: ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32([0x11; 32]),
        },
        canonical_bytes: Arc::from(vec![7; 48 * 1024]),
    });
    let content = send.shared_frame_content().unwrap();
    assert!(content.get().is_none());
    let mut pointer = None;
    for _ in 0..2 {
        let (auth, mut session, sender, mut receiver) = sessions(&fixture);
        let permit = sender.reserve_protocol(true).await.unwrap();
        let body = auth.protocol_body(&send).unwrap();
        sender.validate_protocol(&body).unwrap();
        permit.send(crate::session::QueuedBody {
            body,
            content: send.shared_frame_content(),
            delta: send.use_delta(),
        });
        let mut delivered = 0;
        while let Some(frame) = receiver.try_recv().unwrap() {
            if let Some(InboundEvent::Protocol(message)) =
                session.accept_inbound(frame, &TestCodec).unwrap()
            {
                assert_eq!(message.message.core, core);
                assert_eq!(
                    message.sidecar.unwrap().canonical_bytes,
                    send.sidecar().unwrap().canonical_bytes
                );
                delivered += 1;
            }
        }
        assert_eq!(delivered, 1);
        let current = content
            .get()
            .expect("selected lane encoded content")
            .as_ptr();
        if let Some(previous) = pointer {
            assert_eq!(previous, current);
        }
        pointer = Some(current);
    }
    assert!(plain.shared_frame_content().unwrap().get().is_none());
    let removed = send.clone().without_sidecar();
    assert!(!Arc::ptr_eq(
        &content,
        &removed.shared_frame_content().unwrap()
    ));
    let pairwise = canonical_send(
        &protocol_core(&fixture, AuthKind::PairwiseHmacSha256),
        b"payload".to_vec(),
        &TestCodec,
    )
    .unwrap();
    assert!(pairwise.shared_frame_content().is_none());
}

fn canonical_send(
    core: &ProtocolMessageCore,
    payload: Vec<u8>,
    codec: &dyn ProtocolCodec,
) -> Result<CanonicalProtocolSend, TransportError> {
    CanonicalProtocolSend::new(
        types::strict_encode(core)?.into(),
        payload.into(),
        codec,
        4096,
    )
}

async fn enqueue_protocol(
    sender: &RemotePeerSender,
    send: &CanonicalProtocolSend,
) -> Result<(), TransportError> {
    sender.send_protocol_tracked(send).await.map(drop)
}

impl SessionAuthenticator {
    fn test_protocol_body(
        &self,
        core: &ProtocolMessageCore,
        payload: Vec<u8>,
        codec: &dyn ProtocolCodec,
    ) -> Result<SessionBody, TransportError> {
        self.protocol_body(&canonical_send(core, payload, codec)?)
    }
}

impl LocalProtocolAuthenticator {
    fn test_authenticate(
        &self,
        core: &ProtocolMessageCore,
        payload: Vec<u8>,
        codec: &dyn ProtocolCodec,
    ) -> Result<AuthenticatedProtocol, TransportError> {
        self.authenticate(&canonical_send(core, payload, codec)?)
    }
}

impl RemotePeerSender {
    async fn test_send_protocol(
        &self,
        core: &ProtocolMessageCore,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send_protocol_tracked(&canonical_send(core, payload, &TestCodec)?)
            .await
            .map(drop)
    }

    fn try_send_transaction_candidates(
        &self,
        candidates: &[&[u8]],
    ) -> Result<FrameWriteReceipt, TransportError> {
        self.try_send_transaction_candidates_with(|max_item_bytes, limits| {
            CanonicalTransactionBatch::new(candidates, max_item_bytes, limits)
        })
    }
}

struct OffRuntimeCodec(std::thread::ThreadId);

impl ProtocolCodecProvider for OffRuntimeCodec {
    fn codec(&self) -> &dyn ProtocolCodec {
        assert_ne!(
            std::thread::current().id(),
            self.0,
            "codec must not run on the Tokio network thread"
        );
        &TestCodec
    }
}

struct TestPeerIngress {
    sender: tokio::sync::mpsc::Sender<(NodeId, InboundEvent)>,
}

struct BlockingCandidateIngress {
    registration_entered: Arc<tokio::sync::Notify>,
    registrations: Arc<AtomicUsize>,
    sender: tokio::sync::mpsc::Sender<(NodeId, InboundEvent)>,
    candidate_entered: Arc<tokio::sync::Notify>,
    candidate_release: Arc<tokio::sync::Semaphore>,
}

struct TestRegisteredIngress {
    sender: tokio::sync::mpsc::Sender<(NodeId, InboundEvent)>,
    registrations: Arc<AtomicUsize>,
}

impl Drop for TestRegisteredIngress {
    fn drop(&mut self) {
        self.registrations.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl RegisteredProtocolIngress for TestRegisteredIngress {
    async fn accept(
        self: Box<Self>,
        protocol: AuthenticatedProtocol,
    ) -> Result<(), PeerIngressError> {
        self.sender
            .send((
                protocol.message.core.sender,
                InboundEvent::Protocol(protocol),
            ))
            .await
            .map_err(|_| PeerIngressError::Rejected("test receiver closed"))
    }
}

struct BlockingProtocolIngress {
    sender: tokio::sync::mpsc::Sender<(NodeId, InboundEvent)>,
    protocol_entered: Arc<tokio::sync::Notify>,
    protocol_release: Arc<tokio::sync::Semaphore>,
    blocked_message_id: Arc<std::sync::Mutex<Option<Hash32>>>,
    entries: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
}

struct ActiveProtocolIngress(Arc<AtomicUsize>);

impl Drop for ActiveProtocolIngress {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[async_trait::async_trait]
impl PeerIngress for TestPeerIngress {
    async fn accept(
        &self,
        remote_node_id: NodeId,
        _: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        self.sender
            .send((remote_node_id, event))
            .await
            .map_err(|_| PeerIngressError::Rejected("test receiver closed"))
    }
}

#[async_trait::async_trait]
impl PeerIngress for BlockingCandidateIngress {
    async fn register_protocol(
        &self,
    ) -> Result<Option<Box<dyn RegisteredProtocolIngress>>, PeerIngressError> {
        self.registrations.fetch_add(1, Ordering::SeqCst);
        self.registration_entered.notify_one();
        Ok(Some(Box::new(TestRegisteredIngress {
            sender: self.sender.clone(),
            registrations: Arc::clone(&self.registrations),
        })))
    }

    async fn accept(
        &self,
        remote_node_id: NodeId,
        _: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        assert_eq!(
            self.registrations.load(Ordering::SeqCst),
            0,
            "non-protocol dispatch must not retain the consensus ingress barrier"
        );
        if matches!(event, InboundEvent::TransactionCandidates(_)) {
            self.candidate_entered.notify_one();
            self.candidate_release
                .acquire()
                .await
                .map_err(|_| PeerIngressError::Rejected("candidate release closed"))?
                .forget();
        }
        self.sender
            .send((remote_node_id, event))
            .await
            .map_err(|_| PeerIngressError::Rejected("test receiver closed"))
    }
}

#[async_trait::async_trait]
impl PeerIngress for BlockingProtocolIngress {
    async fn accept(
        &self,
        remote_node_id: NodeId,
        _: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        if let InboundEvent::Protocol(protocol) = &event {
            self.entries.fetch_add(1, Ordering::AcqRel);
            let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
            self.max_active.fetch_max(active, Ordering::AcqRel);
            let _active = ActiveProtocolIngress(Arc::clone(&self.active));
            let message_id = Hash32(protocol.message_id.0);
            let blocked = *self
                .blocked_message_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if blocked.is_none_or(|blocked| blocked == message_id) {
                self.protocol_entered.notify_one();
                self.protocol_release
                    .acquire()
                    .await
                    .map_err(|_| PeerIngressError::Rejected("protocol release closed"))?
                    .forget();
            }
        }
        self.sender
            .send((remote_node_id, event))
            .await
            .map_err(|_| PeerIngressError::Rejected("test receiver closed"))
    }
}

impl ProtocolCodec for TestCodec {
    fn payload_descriptors(&self) -> &[PayloadDescriptor] {
        &[]
    }

    fn native_proof_descriptors(&self) -> &[NativeProofDescriptor] {
        &[]
    }

    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        if kind == 1
            && (matches!(canonical_bytes, b"payload" | b"proposal" | b"sidecar-probe")
                || (canonical_bytes.len() == 3072
                    && canonical_bytes
                        .iter()
                        .enumerate()
                        .all(|(index, byte)| usize::from(*byte) == index % 251))
                || ((canonical_bytes.len() == 3072
                    || (15000..=16384).contains(&canonical_bytes.len()))
                    && canonical_bytes.starts_with(b"cold-raw")))
        {
            Ok(canonical_bytes.to_vec())
        } else {
            Err(CodecError::UnknownPayload { kind })
        }
    }

    fn strict_decode_and_reencode_proof(
        &self,
        _kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        Ok(canonical_bytes.to_vec())
    }

    fn extract_native_proof_signers(
        &self,
        kind: u16,
        _canonical_bytes: &[u8],
    ) -> Result<Vec<NodeId>, CodecError> {
        Err(CodecError::UnknownProof { kind })
    }

    fn extract_object_refs(
        &self,
        _kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        if canonical_bytes == b"sidecar-probe" {
            SIDECAR_PROBE_EXTRACTIONS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(if canonical_bytes == b"proposal" {
            vec![ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([0x11; 32]),
            }]
        } else {
            Vec::new()
        })
    }

    fn validate_message_projection(
        &self,
        core: &ProtocolMessageCore,
        canonical_payload: &[u8],
    ) -> Result<(), CodecError> {
        self.strict_decode_and_reencode_payload(core.payload_kind, canonical_payload)?;
        Ok(())
    }
}

struct Fixture {
    genesis: Arc<GenesisContext>,
    signing_a: Arc<Ed25519KeyPair>,
    signing_b: Arc<Ed25519KeyPair>,
    agreement_a: Arc<X25519Secret>,
    agreement_b: Arc<X25519Secret>,
}

fn fixture() -> Fixture {
    let signing_a = Arc::new(Ed25519KeyPair::from_seed([1; 32]).expect("key a"));
    let signing_b = Arc::new(Ed25519KeyPair::from_seed([2; 32]).expect("key b"));
    let signing_c = Ed25519KeyPair::from_seed([8; 32]).expect("key c");
    let signing_d = Ed25519KeyPair::from_seed([9; 32]).expect("key d");
    let agreement_a = Arc::new(X25519Secret::from_bytes([3; 32]));
    let agreement_b = Arc::new(X25519Secret::from_bytes([4; 32]));
    let agreement_c = X25519Secret::from_bytes([6; 32]);
    let agreement_d = X25519Secret::from_bytes([7; 32]);
    let committee = Committee {
        chain_id: ChainId([5; 32]),
        epoch: Epoch(7),
        members: vec![
            Member {
                node_id: NodeId(1),
                ed25519_public_key: signing_a.public_key(),
                x25519_public_key: agreement_a.public_key(),
            },
            Member {
                node_id: NodeId(2),
                ed25519_public_key: signing_b.public_key(),
                x25519_public_key: agreement_b.public_key(),
            },
            Member {
                node_id: NodeId(3),
                ed25519_public_key: signing_c.public_key(),
                x25519_public_key: agreement_c.public_key(),
            },
            Member {
                node_id: NodeId(4),
                ed25519_public_key: signing_d.public_key(),
                x25519_public_key: agreement_d.public_key(),
            },
        ],
    };
    let payloads = vec![PayloadDescriptor {
        kind: 1,
        max_bytes: 1_024,
        max_nesting: 4,
        auth_kind: AuthKind::Ed25519,
        quorum_countable: true,
        object_ref_extractor_kind: 1,
    }];
    let proofs = vec![NativeProofDescriptor {
        native_proof_kind: 1,
        max_proof_bytes: 1_024,
        max_nesting: 4,
    }];
    let catalog = Catalog {
        payloads: payloads.clone(),
        native_proofs: proofs.clone(),
    };
    types::Validate::validate(&catalog).expect("catalog");
    let manifest = ConsensusManifest {
        protocol_id: ProtocolId(1),
        epoch: Epoch(7),
        expected_n: 4,
        fault_bound_f: 1,
        sleep_bound_s: 0,
        payload_catalog_hash: crypto::payload_catalog_hash(&payloads).expect("payload hash"),
        native_proof_catalog_hash: crypto::native_proof_catalog_hash(&proofs).expect("proof hash"),
        protocol_config: ProtocolConfig::from_params(&0_u8).unwrap(),
    };
    let limits = ConsensusCriticalLimits {
        max_tx_bytes: 4_096,
        max_memo_bytes: 128,
        max_transactions_per_block: 32,
        max_block_bytes: 1 << 20,
        max_tx_lifetime_blocks: 100,
        max_certificate_signers: 4,
        max_protocol_payload_bytes: 4_096,
        max_sync_object_bytes: (1 << 20) + 2,
        max_sync_session_bytes: 1 << 21,
        max_sync_chunk_bytes: 4_096,
        max_recovery_manifest_entries: 16,
    };
    let accounts: Vec<InitialAccount> = Vec::new();
    let mut genesis = GenesisCore {
        chain_id: committee.chain_id,
        membership_hash: membership_hash(&committee).expect("membership"),
        protocol_manifest_hash: protocol_manifest_hash(&manifest).expect("manifest"),
        initial_accounts: accounts,
        initial_state_root: Hash32::ZERO,
        consensus_critical_limits: limits,
    };
    genesis.initial_state_root = state_root(&genesis.initial_accounts).expect("state root");
    Fixture {
        genesis: Arc::new(GenesisContext {
            genesis,
            committee,
            manifest,
        }),
        signing_a,
        signing_b,
        agreement_a,
        agreement_b,
    }
}

fn handshakes(fixture: &Fixture) -> (EstablishedHandshake, EstablishedHandshake) {
    let dialer = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        BootId([11; 32]),
        3,
        Hash32([21; 32]),
        Hash32([22; 32]),
        Arc::clone(&fixture.signing_a),
    )
    .expect("dialer");
    let acceptor = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        BootId([12; 32]),
        4,
        Hash32([22; 32]),
        Hash32([21; 32]),
        Arc::clone(&fixture.signing_b),
    )
    .expect("acceptor");
    let (dial, dial_frame) = dialer.make_dial_hello([31; 32]).expect("dial");
    assert_eq!(acceptor.verify_dial_hello(&dial_frame).unwrap(), dial);
    let (accept, accept_frame) = acceptor.make_accept_hello(&dial, [32; 32]).expect("accept");
    assert_eq!(
        dialer.verify_accept_hello(&dial, &accept_frame).unwrap(),
        accept
    );
    let (finish, finish_frame) = dialer.make_finish(&dial, &accept).expect("finish");
    assert_eq!(
        acceptor
            .verify_finish(&dial, &accept, &finish_frame)
            .unwrap(),
        finish
    );
    let (ack, ack_frame) = acceptor
        .make_session_ack(&dial, &accept, &finish)
        .expect("ack");
    let dial_established = dialer
        .verify_session_ack(&dial, &accept, &finish, &ack_frame)
        .expect("established");
    let accept_established = EstablishedHandshake {
        local_node_id: NodeId(2),
        remote_node_id: NodeId(1),
        session_id: ack.session_id,
    };
    (dial_established, accept_established)
}

fn tls_identity(pki: &TestMtlsPki, index: usize) -> MtlsIdentityPem {
    let identity = pki.identity(index).expect("generated TLS leaf");
    MtlsIdentityPem {
        trust_anchor_pem: identity.trust_anchor_pem,
        certificate_chain_pem: identity.certificate_chain_pem,
        private_key_pem: identity.private_key_pem,
    }
}

fn sessions(
    fixture: &Fixture,
) -> (
    SessionAuthenticator,
    EstablishedSession,
    PeerOutboundSender,
    PeerOutboundReceiver,
) {
    let (dial_handshake, accept_handshake) = handshakes(fixture);
    let dial_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
    )
    .expect("dial auth");
    let accept_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        Arc::clone(&fixture.signing_b),
        fixture.agreement_b.as_ref(),
    )
    .expect("accept auth");
    let session = EstablishedSession::new(
        Arc::clone(&fixture.genesis),
        accept_handshake,
        accept_auth,
        TransactionBatchLimits {
            max_transactions: 8,
            max_transaction_bytes: 32 * 1_024,
        },
        128 * 1_024,
    )
    .expect("session");
    let (sender, receiver) =
        peer_outbound_queue(dial_handshake, session.frame_limits(), 4).expect("outbound queue");
    (dial_auth, session, sender, receiver)
}

fn take_session_frame(receiver: &mut PeerOutboundReceiver) -> wire::SessionFrame {
    let frame = receiver.try_recv().unwrap().unwrap();
    let Some(ConnectionBody::Session(session)) = frame.body else {
        panic!("expected established-session response")
    };
    session
}

fn take_session_body(receiver: &mut PeerOutboundReceiver) -> SessionBody {
    take_session_frame(receiver)
        .body
        .expect("session response body")
}

fn sync_cancel(fixture: &Fixture) -> SyncCancel {
    SyncCancel {
        scope: SyncScope {
            chain_id: fixture.genesis.genesis.chain_id,
            genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).unwrap(),
            protocol_id: fixture.genesis.manifest.protocol_id,
            epoch: fixture.genesis.manifest.epoch.0,
            membership_hash: fixture.genesis.genesis.membership_hash,
            requester: NodeId(1),
            responder: NodeId(2),
            sync_request_id: Hash32([51; 32]),
            sync_session_id: Hash32([52; 32]),
        },
        reason_code: 1,
    }
}

fn protocol_core(fixture: &Fixture, auth_kind: AuthKind) -> ProtocolMessageCore {
    let recipient = match auth_kind {
        AuthKind::Ed25519 => None,
        AuthKind::PairwiseHmacSha256 | AuthKind::AuthenticatedChannel => Some(NodeId(2)),
    };
    ProtocolMessageCore {
        chain_id: fixture.genesis.genesis.chain_id,
        genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).expect("genesis hash"),
        protocol_id: fixture.genesis.manifest.protocol_id,
        epoch: fixture.genesis.manifest.epoch,
        membership_hash: fixture.genesis.genesis.membership_hash,
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        },
        sender: NodeId(1),
        recipient,
        payload_kind: 1,
        auth_kind,
        payload_hash: payload_hash(b"payload").expect("payload hash"),
    }
}

#[test]
fn signed_handshake_rejects_tampering() {
    let fixture = fixture();
    let dialer = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        BootId([11; 32]),
        3,
        Hash32([21; 32]),
        Hash32([22; 32]),
        Arc::clone(&fixture.signing_a),
    )
    .unwrap();
    let acceptor = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        BootId([12; 32]),
        4,
        Hash32([22; 32]),
        Hash32([21; 32]),
        Arc::clone(&fixture.signing_b),
    )
    .unwrap();
    let (_, mut frame) = dialer.make_dial_hello([31; 32]).unwrap();
    frame.core_borsh[10] ^= 1;
    assert!(acceptor.verify_dial_hello(&frame).is_err());
}

async fn established_transports(
    fixture: &Fixture,
) -> (
    (AuthenticatedFrameTransport, EstablishedHandshake),
    (AuthenticatedFrameTransport, EstablishedHandshake),
) {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let dialer_identity = tls_identity(&pki, 0);
    let acceptor_identity = tls_identity(&pki, 1);
    let dialer_tls_leaf = dialer_identity.local_leaf_sha256().unwrap();
    let acceptor_tls_leaf = acceptor_identity.local_leaf_sha256().unwrap();
    let dialer = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        BootId([11; 32]),
        7,
        dialer_tls_leaf,
        acceptor_tls_leaf,
        Arc::clone(&fixture.signing_a),
    )
    .unwrap();
    let acceptor = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        BootId([12; 32]),
        9,
        acceptor_tls_leaf,
        dialer_tls_leaf,
        Arc::clone(&fixture.signing_b),
    )
    .unwrap();
    let listener = MtlsFrameListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        &acceptor_identity,
        wire::MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        let established = drive_acceptor_handshake(&mut transport, &acceptor, [42; 32])
            .await
            .unwrap();
        (transport, established)
    });

    let mut transport = connect_mtls(
        address,
        "localhost",
        &dialer_identity,
        wire::MAX_HANDSHAKE_FRAME_BYTES,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let dial_established = drive_dialer_handshake(&mut transport, &dialer, [41; 32])
        .await
        .unwrap();
    ((transport, dial_established), server.await.unwrap())
}

#[tokio::test]
async fn four_step_signed_handshake_runs_over_authenticated_tls_frames() {
    let fixture = fixture();
    let ((_, dial_established), (_, accept_established)) = established_transports(&fixture).await;
    assert_eq!(dial_established.session_id, accept_established.session_id);
    assert_eq!(dial_established.local_node_id, NodeId(1));
    assert_eq!(accept_established.local_node_id, NodeId(2));
}

#[tokio::test(flavor = "current_thread")]
async fn abort_before_first_poll_closes_all_frame_write_receipts() {
    let fixture = fixture();
    let ((transport, handshake), (_remote_transport, _)) = established_transports(&fixture).await;
    let authenticator = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
    )
    .unwrap();
    let (events, _received) = tokio::sync::mpsc::channel(4);
    let handle = spawn_peer_session(
        transport,
        PeerSessionConfig {
            cpu_slots: Arc::new(PeerCpuSlots::new(2)),
            genesis: Arc::clone(&fixture.genesis),
            handshake,
            authenticator,
            codec: Arc::new(TestCodec),
            transaction_batch_limits: TransactionBatchLimits {
                max_transactions: 8,
                max_transaction_bytes: 32 * 1_024,
            },
            max_frame_bytes: wire::MAX_HANDSHAKE_FRAME_BYTES,
            outbound_queue_bound: 4,
            max_pending_protocol_sends_per_peer: 4,
            startup_ignore: StartupIgnore::default(),
        },
        Arc::new(TestPeerIngress { sender: events }),
    )
    .unwrap();
    // Ready queue admission does not yield on this single-threaded runtime,
    // so the session cannot create an in-body guard or flush either frame.
    handle.activate();
    let sender = handle.sender();
    let protocol = sender
        .send_protocol_tracked(
            &canonical_send(
                &protocol_core(&fixture, AuthKind::Ed25519),
                b"payload".to_vec(),
                &TestCodec,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let candidate = sender
        .try_send_transaction_candidates(&[b"candidate".as_slice()])
        .unwrap();
    let sync = sender
        .try_send_sync(&SyncEvent::Cancel(sync_cancel(&fixture)))
        .unwrap();
    assert!(!protocol.is_written());
    assert!(!candidate.is_written());
    assert!(!sync.is_written());
    handle.abort();
    let error = tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("aborted session joins")
        .expect_err("unpolled session was cancelled");
    assert!(matches!(
        error,
        PeerSessionWaitError::Task(error) if error.is_cancelled()
    ));
    for receipt in [protocol, candidate, sync] {
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), receipt.wait_for_write())
                .await
                .expect("unpolled session closes its receipts"),
            Err(TransportError::QueueClosed)
        ));
        assert!(!receipt.is_written());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn two_node_peer_bridge_routes_protocol_and_opaque_transaction_batch() {
    let mut fixture = fixture();
    Arc::make_mut(&mut fixture.genesis)
        .genesis
        .consensus_critical_limits
        .max_sync_chunk_bytes = 32 * 1024;
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let dialer_identity = tls_identity(&pki, 0);
    let acceptor_identity = tls_identity(&pki, 1);
    let dialer_tls_leaf = dialer_identity.local_leaf_sha256().unwrap();
    let acceptor_tls_leaf = acceptor_identity.local_leaf_sha256().unwrap();
    let dialer = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        BootId([11; 32]),
        7,
        dialer_tls_leaf,
        acceptor_tls_leaf,
        Arc::clone(&fixture.signing_a),
    )
    .unwrap();
    let acceptor = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        BootId([12; 32]),
        9,
        acceptor_tls_leaf,
        dialer_tls_leaf,
        Arc::clone(&fixture.signing_b),
    )
    .unwrap();
    let max_frame_bytes = 128 * 1_024;
    let listener = MtlsFrameListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        &acceptor_identity,
        max_frame_bytes,
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        let handshake = drive_acceptor_handshake(&mut transport, &acceptor, [42; 32])
            .await
            .unwrap();
        (transport, handshake)
    });
    let mut dial_transport = connect_mtls(
        address,
        "localhost",
        &dialer_identity,
        max_frame_bytes,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let dial_handshake = drive_dialer_handshake(&mut dial_transport, &dialer, [41; 32])
        .await
        .unwrap();
    let (accept_transport, accept_handshake) = server.await.unwrap();

    let dial_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
    )
    .unwrap();
    let accept_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        Arc::clone(&fixture.signing_b),
        fixture.agreement_b.as_ref(),
    )
    .unwrap();
    let batch_limits = TransactionBatchLimits {
        max_transactions: 8,
        max_transaction_bytes: 32 * 1_024,
    };
    let (dial_events, mut dial_rx) = tokio::sync::mpsc::channel(4);
    let (accept_events, mut accept_rx) = tokio::sync::mpsc::channel(4);
    let candidate_entered = Arc::new(tokio::sync::Notify::new());
    let candidate_release = Arc::new(tokio::sync::Semaphore::new(0));
    let dial_handle = spawn_peer_session(
        dial_transport,
        PeerSessionConfig {
            cpu_slots: Arc::new(PeerCpuSlots::new(2)),
            genesis: Arc::clone(&fixture.genesis),
            handshake: dial_handshake,
            authenticator: dial_auth,
            codec: Arc::new(TestCodec),
            transaction_batch_limits: batch_limits,
            max_frame_bytes,
            outbound_queue_bound: 4,
            max_pending_protocol_sends_per_peer: 4,
            startup_ignore: StartupIgnore::default(),
        },
        Arc::new(TestPeerIngress {
            sender: dial_events,
        }),
    )
    .unwrap();
    let registration_entered = Arc::new(tokio::sync::Notify::new());
    let registrations = Arc::new(AtomicUsize::new(0));
    let cpu_slots = Arc::new(PeerCpuSlots::new(1));
    let paused_decoder = cpu_slots.clone().acquire_owned().await.unwrap();
    let accept_handle = spawn_peer_session(
        accept_transport,
        PeerSessionConfig {
            cpu_slots: Arc::clone(&cpu_slots),
            genesis: Arc::clone(&fixture.genesis),
            handshake: accept_handshake,
            authenticator: accept_auth,
            codec: Arc::new(OffRuntimeCodec(std::thread::current().id())),
            transaction_batch_limits: batch_limits,
            max_frame_bytes,
            outbound_queue_bound: 4,
            max_pending_protocol_sends_per_peer: 4,
            startup_ignore: StartupIgnore::default(),
        },
        Arc::new(BlockingCandidateIngress {
            registration_entered: Arc::clone(&registration_entered),
            registrations: Arc::clone(&registrations),
            sender: accept_events,
            candidate_entered: Arc::clone(&candidate_entered),
            candidate_release: Arc::clone(&candidate_release),
        }),
    )
    .unwrap();
    dial_handle.activate();
    accept_handle.activate();

    dial_handle
        .sender()
        .test_send_protocol(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), registration_entered.notified())
        .await
        .expect("arrival must be registered before waiting for CPU");
    assert_eq!(registrations.load(Ordering::SeqCst), 1);
    assert!(
        accept_rx.try_recv().is_err(),
        "unverified input must not be dispatched"
    );
    drop(paused_decoder);
    let (peer, event) = tokio::time::timeout(std::time::Duration::from_secs(1), accept_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registrations.load(Ordering::SeqCst), 0);
    assert_eq!(peer, NodeId(1));
    assert!(matches!(event, InboundEvent::Protocol(_)));
    let (_, acknowledgement) =
        tokio::time::timeout(std::time::Duration::from_secs(1), dial_rx.recv())
            .await
            .unwrap()
            .unwrap();
    let InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) = acknowledgement else {
        panic!("protocol host admission must emit MessageAck")
    };
    assert_eq!(
        acknowledgement.message_id,
        Hash32(
            crypto::message_id(&protocol_core(&fixture, AuthKind::Ed25519))
                .unwrap()
                .0
        )
    );

    let sync = SyncEvent::Cancel(SyncCancel {
        scope: SyncScope {
            chain_id: fixture.genesis.genesis.chain_id,
            genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).unwrap(),
            protocol_id: fixture.genesis.manifest.protocol_id,
            epoch: fixture.genesis.manifest.epoch.0,
            membership_hash: fixture.genesis.genesis.membership_hash,
            requester: NodeId(1),
            responder: NodeId(2),
            sync_request_id: Hash32([51; 32]),
            sync_session_id: Hash32([52; 32]),
        },
        reason_code: 1,
    });
    let mut invalid_sync = sync_cancel(&fixture);
    invalid_sync.reason_code = 0;
    assert!(matches!(
        dial_handle
            .sender()
            .try_send_sync(&SyncEvent::Cancel(invalid_sync)),
        Err(TransportError::Strict(types::StrictBorshError::Validation(
            _
        )))
    ));
    for _ in 0..2 {
        let sync_receipt = dial_handle.sender().try_send_sync(&sync).unwrap();
        let (peer, event) = tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, NodeId(1));
        assert_eq!(event, InboundEvent::Sync(sync.clone()));
        tokio::time::timeout(Duration::from_secs(1), sync_receipt.wait_for_write())
            .await
            .expect("failed SYNC build must not leave a receipt token behind")
            .expect("sync frame reached TLS writer");
    }

    let mut scope = sync_cancel(&fixture).scope;
    scope.requester = NodeId(2);
    scope.responder = NodeId(1);
    let large_sync = SyncEvent::Chunk(types::SyncChunk {
        scope,
        manifest_id: Hash32([61; 32]),
        object_id: Hash32([62; 32]),
        chunk_index: 0,
        chunk_hash: crypto::sync_chunk_hash(Hash32([62; 32]), 0, &vec![7; 20 * 1024]).unwrap(),
        chunk_bytes: vec![7; 20 * 1024],
    });
    dial_handle.sender().try_send_sync(&large_sync).unwrap();
    let (_, event) = tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event, InboundEvent::Sync(large_sync));

    let blocked_batches = [
        b"candidate-one".as_slice(),
        b"candidate-two",
        b"candidate-three",
        b"candidate-four",
        b"candidate-five",
        b"candidate-six",
    ];
    let first_receipt = dial_handle
        .sender()
        .try_send_transaction_candidates(&[blocked_batches[0]])
        .expect("first candidate write");
    // No await since enqueue: the sole bulk slot is still occupied. Later
    // successful receipts must remain aligned after this failed enqueue.
    assert!(matches!(
        dial_handle
            .sender()
            .try_send_transaction_candidates(&[blocked_batches[1]]),
        Err(TransportError::QueueFull)
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        candidate_entered.notified(),
    )
    .await
    .expect("first candidate entered slow admission");
    let mut receipts = vec![first_receipt];
    for candidate in &blocked_batches[1..] {
        let receipt = dial_handle
            .sender()
            .try_send_transaction_candidates(&[*candidate])
            .expect("bounded candidate write");
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !receipt.is_written() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("candidate write completed");
        receipts.push(receipt);
    }
    assert!(receipts.iter().all(FrameWriteReceipt::is_written));
    dial_handle
        .sender()
        .test_send_protocol(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
        )
        .await
        .expect("protocol behind candidates");
    let (_, event) = tokio::time::timeout(std::time::Duration::from_secs(1), accept_rx.recv())
        .await
        .expect("protocol must bypass slow admission")
        .expect("accept ingress remains open");
    assert!(matches!(event, InboundEvent::Protocol(_)));
    let (_, acknowledgement) =
        tokio::time::timeout(std::time::Duration::from_secs(1), dial_rx.recv())
            .await
            .expect("protocol admission acknowledgement timeout")
            .expect("dial ingress remains open");
    assert!(matches!(
        acknowledgement,
        InboundEvent::Control(ControlEvent::MessageAck(_))
    ));

    let received_batches = 1 + MAX_TRANSACTION_GOSSIP_WINDOW;
    candidate_release.add_permits(received_batches);
    for expected in &blocked_batches[..received_batches] {
        let (_, event) = tokio::time::timeout(std::time::Duration::from_secs(1), accept_rx.recv())
            .await
            .expect("bounded candidate FIFO")
            .expect("accept ingress remains open");
        assert_eq!(
            event,
            InboundEvent::TransactionCandidates(vec![expected.to_vec()])
        );
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), accept_rx.recv())
            .await
            .is_err(),
        "one processing plus a full sender window is the session bound"
    );

    let opaque = b"not-a-canonical-signed-transfer".as_slice();
    let write_receipt = accept_handle
        .sender()
        .try_send_transaction_candidates(&[opaque])
        .unwrap();
    let (peer, event) = tokio::time::timeout(std::time::Duration::from_secs(1), dial_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, NodeId(2));
    assert_eq!(
        event,
        InboundEvent::TransactionCandidates(vec![opaque.to_vec()])
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while !write_receipt.is_written() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("local writer completion watermark");

    let paused_decoder = cpu_slots.clone().acquire_owned().await.unwrap();
    dial_handle
        .sender()
        .test_send_protocol(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while registrations.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("queued verification owns an ingress registration");
    assert!(accept_rx.try_recv().is_err());
    let unwritten_sync = dial_handle
        .sender()
        .try_send_sync(&sync)
        .expect("queue sync before abort");
    dial_handle.abort();
    assert!(matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            unwritten_sync.wait_for_write(),
        )
        .await
        .expect("aborted sync receipt must resolve"),
        Err(TransportError::QueueClosed)
    ));
    accept_handle.abort();
    let dial_error = tokio::time::timeout(Duration::from_secs(1), dial_handle.wait())
        .await
        .expect("aborted dial session join timeout")
        .expect_err("aborted dial session must report cancellation");
    assert!(matches!(
        dial_error,
        PeerSessionWaitError::Task(error) if error.is_cancelled()
    ));
    let _ = tokio::time::timeout(Duration::from_secs(1), accept_handle.wait())
        .await
        .expect("aborted accept session join timeout");
    assert_eq!(
        registrations.load(Ordering::SeqCst),
        0,
        "cancellation releases ingress"
    );
    drop(paused_decoder);
}

#[tokio::test]
async fn protocol_dispatch_preserves_wire_fifo_and_cancels_at_its_bound() {
    let fixture = fixture();
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let dialer_identity = tls_identity(&pki, 0);
    let acceptor_identity = tls_identity(&pki, 1);
    let dialer_tls_leaf = dialer_identity.local_leaf_sha256().unwrap();
    let acceptor_tls_leaf = acceptor_identity.local_leaf_sha256().unwrap();
    let dialer = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        BootId([11; 32]),
        7,
        dialer_tls_leaf,
        acceptor_tls_leaf,
        Arc::clone(&fixture.signing_a),
    )
    .unwrap();
    let acceptor = HandshakeParty::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        BootId([12; 32]),
        9,
        acceptor_tls_leaf,
        dialer_tls_leaf,
        Arc::clone(&fixture.signing_b),
    )
    .unwrap();
    let max_frame_bytes = 128 * 1_024;
    let listener = MtlsFrameListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        &acceptor_identity,
        max_frame_bytes,
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        let handshake = drive_acceptor_handshake(&mut transport, &acceptor, [42; 32])
            .await
            .unwrap();
        (transport, handshake)
    });
    let mut dial_transport = connect_mtls(
        address,
        "localhost",
        &dialer_identity,
        max_frame_bytes,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let dial_handshake = drive_dialer_handshake(&mut dial_transport, &dialer, [41; 32])
        .await
        .unwrap();
    let (accept_transport, accept_handshake) = server.await.unwrap();
    let dial_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
    )
    .unwrap();
    let accept_auth = SessionAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        Arc::clone(&fixture.signing_b),
        fixture.agreement_b.as_ref(),
    )
    .unwrap();
    let batch_limits = TransactionBatchLimits {
        max_transactions: 8,
        max_transaction_bytes: 32 * 1_024,
    };
    let (dial_events, mut dial_rx) = tokio::sync::mpsc::channel(4);
    let (accept_events, mut accept_rx) = tokio::sync::mpsc::channel(8);
    let protocol_entered = Arc::new(tokio::sync::Notify::new());
    let protocol_release = Arc::new(tokio::sync::Semaphore::new(0));
    let protocol_entries = Arc::new(AtomicUsize::new(0));
    let protocol_active = Arc::new(AtomicUsize::new(0));
    let protocol_max_active = Arc::new(AtomicUsize::new(0));
    let first_core = protocol_core(&fixture, AuthKind::Ed25519);
    let first_message_id = Hash32(crypto::message_id(&first_core).unwrap().0);
    let blocked_message_id = Arc::new(std::sync::Mutex::new(Some(first_message_id)));
    let dial_handle = spawn_peer_session(
        dial_transport,
        PeerSessionConfig {
            cpu_slots: Arc::new(PeerCpuSlots::new(2)),
            genesis: Arc::clone(&fixture.genesis),
            handshake: dial_handshake,
            authenticator: dial_auth,
            codec: Arc::new(TestCodec),
            transaction_batch_limits: batch_limits,
            max_frame_bytes,
            outbound_queue_bound: 4,
            max_pending_protocol_sends_per_peer: 4,
            startup_ignore: StartupIgnore::default(),
        },
        Arc::new(TestPeerIngress {
            sender: dial_events,
        }),
    )
    .unwrap();
    let accept_handle = spawn_peer_session(
        accept_transport,
        PeerSessionConfig {
            cpu_slots: Arc::new(PeerCpuSlots::new(2)),
            genesis: Arc::clone(&fixture.genesis),
            handshake: accept_handshake,
            authenticator: accept_auth,
            codec: Arc::new(TestCodec),
            transaction_batch_limits: batch_limits,
            max_frame_bytes,
            outbound_queue_bound: 4,
            max_pending_protocol_sends_per_peer: 4,
            startup_ignore: StartupIgnore::default(),
        },
        Arc::new(BlockingProtocolIngress {
            sender: accept_events,
            protocol_entered: Arc::clone(&protocol_entered),
            protocol_release: Arc::clone(&protocol_release),
            blocked_message_id: Arc::clone(&blocked_message_id),
            entries: Arc::clone(&protocol_entries),
            active: Arc::clone(&protocol_active),
            max_active: Arc::clone(&protocol_max_active),
        }),
    )
    .unwrap();
    dial_handle.activate();
    accept_handle.activate();

    dial_handle
        .sender()
        .test_send_protocol(&first_core, b"payload".to_vec())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), protocol_entered.notified())
        .await
        .expect("protocol entered slow ingress");

    let sender = dial_handle.sender();
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    for index in 2..=4 {
        core.consensus_position.index = index;
        enqueue_protocol(
            &sender,
            &canonical_send(&core, b"payload".to_vec(), &TestCodec).unwrap(),
        )
        .await
        .expect("fill protocol resident FIFO");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(25), accept_rx.recv())
            .await
            .is_err(),
        "later Protocol frames cannot pass the blocked FIFO head"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), dial_rx.recv())
            .await
            .is_err(),
        "neither the blocked head nor later Protocol frames may be ACKed"
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        // Control shares the outbound priority FIFO. Observing this marker
        // proves every preceding protocol frame reached the resident bound;
        // neither control nor SYNC waits for the slow protocol sink.
        let marker = ControlEvent::Ping(types::Ping { nonce: 71 });
        sender.send_control(&marker).await.unwrap();
        let sync = SyncEvent::Cancel(SyncCancel {
            scope: SyncScope {
                chain_id: fixture.genesis.genesis.chain_id,
                genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).unwrap(),
                protocol_id: fixture.genesis.manifest.protocol_id,
                epoch: fixture.genesis.manifest.epoch.0,
                membership_hash: fixture.genesis.genesis.membership_hash,
                requester: NodeId(1),
                responder: NodeId(2),
                sync_request_id: Hash32([51; 32]),
                sync_session_id: Hash32([52; 32]),
            },
            reason_code: 1,
        });
        let sync_receipt = sender.try_send_sync(&sync).unwrap();
        let mut saw_control = false;
        let mut saw_sync = false;
        while !saw_control || !saw_sync {
            let (remote, event) = accept_rx.recv().await.expect("bypass event");
            assert_eq!(remote, NodeId(1));
            saw_control |= event == InboundEvent::Control(marker.clone());
            saw_sync |= event == InboundEvent::Sync(sync.clone());
        }
        sync_receipt
            .wait_for_write()
            .await
            .expect("sync frame reached TLS writer");
    })
    .await
    .expect("control and SYNC must bypass saturated protocol ingress");
    assert_eq!(protocol_entries.load(Ordering::Acquire), 1);
    assert_eq!(protocol_active.load(Ordering::Acquire), 1);
    assert_eq!(protocol_max_active.load(Ordering::Acquire), 1);

    // One more authenticated protocol frame cannot be admitted. The receiver
    // ends the session explicitly; the higher P2P layer observes no ACK and
    // resends this exact message after reconnect.
    core.consensus_position.index = 5;
    let _ = enqueue_protocol(
        &sender,
        &canonical_send(&core, b"payload".to_vec(), &TestCodec).unwrap(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while accept_handle.sender().is_ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("overflow must stop the receiver before its resident FIFO drains");

    protocol_release.add_permits(1);
    for expected in 1..=4 {
        let (_, event) = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .expect("resident protocol admission timeout")
            .expect("accept ingress remains open while draining");
        let InboundEvent::Protocol(protocol) = event else {
            panic!("expected resident protocol event")
        };
        assert_eq!(protocol.message.core.consensus_position.index, expected);

        let (_, event) = tokio::time::timeout(Duration::from_secs(2), dial_rx.recv())
            .await
            .expect("resident protocol acknowledgement timeout")
            .expect("dial ingress remains open while draining");
        let InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) = event else {
            panic!("expected resident protocol acknowledgement")
        };
        let mut acknowledged_core = protocol_core(&fixture, AuthKind::Ed25519);
        acknowledged_core.consensus_position.index = expected;
        assert_eq!(
            acknowledgement.message_id,
            Hash32(crypto::message_id(&acknowledged_core).unwrap().0)
        );
    }
    let error = tokio::time::timeout(Duration::from_secs(2), accept_handle.wait())
        .await
        .expect("saturated session must terminate")
        .expect_err("dispatch saturation cannot be silent");
    assert!(matches!(
        error,
        PeerSessionWaitError::Transport(TransportError::QueueFull)
    ));
    assert_eq!(
        protocol_active.load(Ordering::Acquire),
        0,
        "terminal session must finish every resident protocol dispatch"
    );
    assert_eq!(protocol_entries.load(Ordering::Acquire), 4);
    assert_eq!(protocol_max_active.load(Ordering::Acquire), 1);
    assert!(
        !matches!(
            tokio::time::timeout(Duration::from_millis(25), dial_rx.recv()).await,
            Ok(Some((
                _,
                InboundEvent::Control(ControlEvent::MessageAck(_))
            )))
        ),
        "the overflowing frame must remain unacknowledged"
    );
    dial_handle.abort();
}

#[tokio::test]
async fn smaller_receiver_window_drains_monotonic_ack_chunks_across_reconnects() {
    const SENDER_WINDOW: usize = 11;
    const RECEIVER_WINDOW: usize = 5;

    let fixture = fixture();
    let messages = (1..=SENDER_WINDOW)
        .map(|index| {
            let mut core = protocol_core(&fixture, AuthKind::Ed25519);
            core.consensus_position.index = u64::try_from(index).unwrap();
            let message_id = Hash32(crypto::message_id(&core).unwrap().0);
            let send = canonical_send(&core, b"payload".to_vec(), &TestCodec).unwrap();
            (core.consensus_position.index, message_id, send)
        })
        .collect::<Vec<_>>();
    let mut acknowledged = 0;
    let mut admitted = Vec::new();
    let mut chunks = Vec::new();

    while acknowledged < messages.len() {
        let ((dial_transport, dial_handshake), (accept_transport, accept_handshake)) =
            established_transports(&fixture).await;
        let dial_auth = SessionAuthenticator::new(
            Arc::clone(&fixture.genesis),
            NodeId(1),
            NodeId(2),
            Arc::clone(&fixture.signing_a),
            fixture.agreement_a.as_ref(),
        )
        .unwrap();
        let accept_auth = SessionAuthenticator::new(
            Arc::clone(&fixture.genesis),
            NodeId(2),
            NodeId(1),
            Arc::clone(&fixture.signing_b),
            fixture.agreement_b.as_ref(),
        )
        .unwrap();
        let batch_limits = TransactionBatchLimits {
            max_transactions: 8,
            max_transaction_bytes: 32 * 1_024,
        };
        let (dial_events, mut dial_rx) = tokio::sync::mpsc::channel(8);
        let (accept_events, mut accept_rx) = tokio::sync::mpsc::channel(8);
        let protocol_entered = Arc::new(tokio::sync::Notify::new());
        let protocol_release = Arc::new(tokio::sync::Semaphore::new(0));
        let dial_handle = spawn_peer_session(
            dial_transport,
            PeerSessionConfig {
                cpu_slots: Arc::new(PeerCpuSlots::new(2)),
                genesis: Arc::clone(&fixture.genesis),
                handshake: dial_handshake,
                authenticator: dial_auth,
                codec: Arc::new(TestCodec),
                transaction_batch_limits: batch_limits,
                max_frame_bytes: wire::MAX_HANDSHAKE_FRAME_BYTES,
                outbound_queue_bound: 24,
                max_pending_protocol_sends_per_peer: SENDER_WINDOW,
                startup_ignore: StartupIgnore::default(),
            },
            Arc::new(TestPeerIngress {
                sender: dial_events,
            }),
        )
        .unwrap();
        let accept_handle = spawn_peer_session(
            accept_transport,
            PeerSessionConfig {
                cpu_slots: Arc::new(PeerCpuSlots::new(2)),
                genesis: Arc::clone(&fixture.genesis),
                handshake: accept_handshake,
                authenticator: accept_auth,
                codec: Arc::new(TestCodec),
                transaction_batch_limits: batch_limits,
                max_frame_bytes: wire::MAX_HANDSHAKE_FRAME_BYTES,
                outbound_queue_bound: 24,
                max_pending_protocol_sends_per_peer: RECEIVER_WINDOW,
                startup_ignore: StartupIgnore::default(),
            },
            Arc::new(BlockingProtocolIngress {
                sender: accept_events,
                protocol_entered: Arc::clone(&protocol_entered),
                protocol_release: Arc::clone(&protocol_release),
                blocked_message_id: Arc::new(std::sync::Mutex::new(Some(messages[acknowledged].1))),
                entries: Arc::new(AtomicUsize::new(0)),
                active: Arc::new(AtomicUsize::new(0)),
                max_active: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .unwrap();
        dial_handle.activate();
        accept_handle.activate();

        let sender = dial_handle.sender();
        for (_, _, message) in &messages[acknowledged..] {
            enqueue_protocol(&sender, message).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), protocol_entered.notified())
            .await
            .expect("first message must enter the blocked host");

        let remaining = messages.len() - acknowledged;
        let chunk_len = remaining.min(RECEIVER_WINDOW);
        let overflowed = remaining > RECEIVER_WINDOW;
        if overflowed {
            tokio::time::timeout(Duration::from_secs(2), async {
                while accept_handle.sender().is_ready() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("receiver must stop after consuming the first unqueued frame");
        }

        protocol_release.add_permits(1);
        let mut chunk = Vec::with_capacity(chunk_len);
        for expected in &messages[acknowledged..acknowledged + chunk_len] {
            let (_, event) = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
                .await
                .expect("host admission timeout")
                .expect("receiver ingress remains open while draining");
            let InboundEvent::Protocol(protocol) = event else {
                panic!("expected protocol admission")
            };
            assert_eq!(protocol.message.core.consensus_position.index, expected.0);
            admitted.push(expected.0);

            let (_, event) = tokio::time::timeout(Duration::from_secs(2), dial_rx.recv())
                .await
                .expect("message acknowledgement timeout")
                .expect("sender ingress remains open while draining");
            let InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) = event else {
                panic!("expected message acknowledgement")
            };
            assert_eq!(acknowledgement.message_id, expected.1);
            chunk.push(expected.0);
        }
        chunks.push(chunk);
        acknowledged += chunk_len;

        if overflowed {
            let error = tokio::time::timeout(Duration::from_secs(2), accept_handle.wait())
                .await
                .expect("overflowed receiver session must finish")
                .expect_err("overflowed receiver session must report saturation");
            assert!(matches!(
                error,
                PeerSessionWaitError::Transport(TransportError::QueueFull)
            ));
            assert!(
                !matches!(
                    tokio::time::timeout(Duration::from_millis(25), dial_rx.recv()).await,
                    Ok(Some((
                        _,
                        InboundEvent::Control(ControlEvent::MessageAck(_))
                    )))
                ),
                "only the drained resident prefix may be acknowledged"
            );
        } else {
            accept_handle.abort();
        }
        dial_handle.abort();
    }

    assert_eq!(admitted, (1..=11).collect::<Vec<_>>());
    assert_eq!(
        chunks,
        vec![(1..=5).collect(), (6..=10).collect(), vec![11]]
    );
}

#[tokio::test(start_paused = true)]
async fn debug_startup_ignore_is_shared_one_shot_and_emits_bounded_overload() {
    let fixture = fixture();
    let (auth, mut inbound_session, inbound_sender, mut inbound_receiver) = sessions(&fixture);
    let body = auth
        .test_protocol_body(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
            &TestCodec,
        )
        .unwrap();
    inbound_sender.try_send(body).unwrap();
    let protocol = inbound_session
        .accept_inbound(inbound_receiver.try_recv().unwrap().unwrap(), &TestCodec)
        .unwrap()
        .unwrap();

    let (_, response_handshake) = handshakes(&fixture);
    let (response_sender, mut response_receiver) =
        peer_outbound_queue(response_handshake, inbound_session.frame_limits(), 4).unwrap();
    let startup_ignore = StartupIgnore::debug_once(|candidate: &[u8]| {
        candidate.first().map(|first| TxId([*first; 32]))
    });
    let shared_for_reconnect = startup_ignore.clone();
    assert!(startup_ignore.is_enabled());
    assert!(!startup_ignore.is_armed());
    assert!(matches!(
        startup_ignore.apply(&protocol, &response_sender).unwrap(),
        StartupIgnoreDecision::Forward
    ));

    startup_ignore.arm_on_first_session();
    assert!(startup_ignore.is_armed());
    assert!(startup_ignore.is_active());
    let StartupIgnoreDecision::AcknowledgeAndIgnore(acknowledgement) =
        startup_ignore.apply(&protocol, &response_sender).unwrap()
    else {
        panic!("protocol discard must require MessageAck admission")
    };
    assert_eq!(
        acknowledgement.message_id,
        Hash32(
            crypto::message_id(&protocol_core(&fixture, AuthKind::Ed25519))
                .unwrap()
                .0
        )
    );
    assert!(response_receiver.try_recv().unwrap().is_none());

    let (full_sender, mut full_receiver) =
        peer_outbound_queue(response_handshake, inbound_session.frame_limits(), 4).unwrap();
    loop {
        match full_sender
            .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 17 })).unwrap())
        {
            Ok(()) => {}
            Err(TransportError::QueueFull) => break,
            Err(error) => panic!("priority fill failed: {error}"),
        }
    }
    let mut ack_admission = Box::pin(
        full_sender.send(control_body(&ControlEvent::MessageAck(acknowledgement)).unwrap()),
    );
    tokio::select! {
        biased;
        result = &mut ack_admission => panic!("full control lane admitted ACK early: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert!(
        full_receiver.try_recv().unwrap().is_some(),
        "test must free one priority slot"
    );
    ack_admission
        .await
        .expect("fault-injection ACK waits for bounded control capacity");

    assert!(matches!(
        shared_for_reconnect
            .apply(
                &InboundEvent::TransactionCandidates(vec![vec![7, 8, 9], Vec::new()]),
                &response_sender,
            )
            .unwrap(),
        StartupIgnoreDecision::Ignored
    ));
    let SessionBody::Transaction(result_frame) = take_session_body(&mut response_receiver) else {
        panic!("transaction discard must emit retryable overload")
    };
    let overload: TransactionResultBatch =
        types::strict_decode(&result_frame.body_borsh, 128).unwrap();
    assert_eq!(result_frame.kind, Some(2));
    assert_eq!(overload.results.len(), 2);
    assert_eq!(overload.results[0].tx_id, TxId([7; 32]));
    assert_eq!(overload.results[1].tx_id, TxId::ZERO);
    assert_eq!(
        overload.results[0].result_code,
        types::TxGossipResultCode::OVERLOADED
    );
    assert_eq!(
        overload.results[1].result_code,
        types::TxGossipResultCode::OVERLOADED
    );

    let admission_ack = InboundEvent::Control(ControlEvent::MessageAck(MessageAck {
        message_id: Hash32([91; 32]),
        retry: false,
    }));
    assert!(matches!(
        startup_ignore
            .apply(&admission_ack, &response_sender)
            .unwrap(),
        StartupIgnoreDecision::Forward
    ));

    let ping = InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 3 }));
    assert!(matches!(
        startup_ignore.apply(&ping, &response_sender).unwrap(),
        StartupIgnoreDecision::Ignored
    ));
    assert!(response_receiver.try_recv().unwrap().is_none());

    let sync = SyncEvent::Cancel(SyncCancel {
        scope: SyncScope {
            chain_id: fixture.genesis.genesis.chain_id,
            genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).unwrap(),
            protocol_id: fixture.genesis.manifest.protocol_id,
            epoch: fixture.genesis.manifest.epoch.0,
            membership_hash: fixture.genesis.genesis.membership_hash,
            requester: NodeId(1),
            responder: NodeId(2),
            sync_request_id: Hash32([61; 32]),
            sync_session_id: Hash32([62; 32]),
        },
        reason_code: 1,
    });
    assert!(matches!(
        startup_ignore
            .apply(&InboundEvent::Sync(sync), &response_sender)
            .unwrap(),
        StartupIgnoreDecision::Ignored
    ));
    assert!(response_receiver.try_recv().unwrap().is_none());

    assert!(matches!(
        startup_ignore
            .apply(
                &InboundEvent::Control(ControlEvent::Close(types::Close {
                    close_code: types::TransportCloseCode::NORMAL,
                })),
                &response_sender,
            )
            .unwrap(),
        StartupIgnoreDecision::Terminate(TransportError::RemoteClose(1))
    ));
    assert!(matches!(
        startup_ignore
            .apply(
                &InboundEvent::Control(ControlEvent::Error(types::TransportError {
                    error_code: types::TransportErrorCode::AUTH_FAILED,
                    retryable: false,
                    related_id: None,
                })),
                &response_sender,
            )
            .unwrap(),
        StartupIgnoreDecision::Terminate(TransportError::RemoteError(code))
            if code == types::TransportErrorCode::AUTH_FAILED.0
    ));

    tokio::time::advance(std::time::Duration::from_millis(499)).await;
    assert!(startup_ignore.is_active());
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    assert!(!startup_ignore.is_active());
    shared_for_reconnect.arm_on_first_session();
    assert!(!startup_ignore.is_active());
    assert!(matches!(
        startup_ignore
            .apply(
                &InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 4 })),
                &response_sender,
            )
            .unwrap(),
        StartupIgnoreDecision::Forward
    ));

    let disabled = StartupIgnore::default();
    disabled.arm_on_first_session();
    assert!(!disabled.is_enabled());
    assert!(!disabled.is_active());
}

#[test]
fn protocol_authentication_accepts_signature_and_rejects_bad_tag() {
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let body = auth
        .test_protocol_body(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
            &TestCodec,
        )
        .unwrap();
    sender.try_send(body.clone()).unwrap();
    let frame = receiver.try_recv().unwrap().unwrap();
    assert!(matches!(
        session.accept_inbound(frame, &TestCodec).unwrap().unwrap(),
        InboundEvent::Protocol(_)
    ));

    let SessionBody::Protocol(mut bad) = body else {
        panic!("protocol body")
    };
    bad.auth_tag[0] ^= 1;
    for sidecar_bytes in [0, 48 * 1024] {
        let (_, mut bad_session, bad_sender, mut bad_receiver) = sessions(&fixture);
        bad.content_attachment = vec![7; sidecar_bytes].into();
        if sidecar_bytes > 0 {
            bad.content_object_kind = Some(u32::from(ActionObjectKind::RegularBlock as u8));
            bad.content_object_id = vec![0x11; 32];
        }
        bad_sender
            .try_send(SessionBody::Protocol(bad.clone()))
            .unwrap();
        let mut rejected = false;
        while let Some(frame) = bad_receiver.try_recv().unwrap() {
            match bad_session.accept_inbound(frame, &TestCodec) {
                Ok(None) => {}
                Ok(Some(_)) => panic!("invalid signature reached ingress"),
                Err(_) => {
                    rejected = true;
                    break;
                }
            }
        }
        assert!(rejected, "reassembly must preserve authentication");
    }
}

#[test]
fn small_protocol_overtakes_started_sidecar_with_separate_exact_completions() {
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    core.payload_hash = crypto::payload_hash(b"proposal").unwrap();
    let large = canonical_send(&core, b"proposal".to_vec(), &TestCodec)
        .unwrap()
        .with_sidecar(ProtocolContentSidecar {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([0x11; 32]),
            },
            canonical_bytes: Arc::from(vec![7; 48 * 1024]),
        });
    sender
        .try_send(auth.protocol_body(&large).unwrap())
        .unwrap();
    let first = receiver.try_recv().unwrap().unwrap();
    assert!(receiver.take_write_completion().is_none());
    let deadline = receiver.write_deadline().expect("whole message deadline");
    assert!(session.accept_inbound(first, &TestCodec).unwrap().is_none());
    let small = canonical_send(
        &protocol_core(&fixture, AuthKind::Ed25519),
        b"payload".to_vec(),
        &TestCodec,
    )
    .unwrap();
    sender
        .try_send(auth.protocol_body(&small).unwrap())
        .unwrap();
    let mut messages = Vec::new();
    let mut completions = Vec::new();
    while let Some(frame) = receiver.try_recv().unwrap() {
        if let Some(current_deadline) = receiver.write_deadline() {
            assert_eq!(current_deadline, deadline);
        }
        if let Some(completion) = receiver.take_write_completion() {
            completions.push(completion);
        }
        if let Some(InboundEvent::Protocol(message)) =
            session.accept_inbound(frame, &TestCodec).unwrap()
        {
            messages.push(message);
        }
    }
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].message_id, small.message_id());
    assert_eq!(messages[1].message_id, large.message_id());
    assert_eq!(
        messages[1].sidecar.as_ref().unwrap().canonical_bytes,
        large.sidecar().unwrap().canonical_bytes
    );
    assert!(matches!(
        completions.as_slice(),
        [
            crate::multiplex::WriteCompletion::Protocol,
            crate::multiplex::WriteCompletion::ProtocolData
        ]
    ));
}

#[test]
fn sidecar_must_be_referenced_by_the_authenticated_payload() {
    let fixture = fixture();
    for (marker, accepted) in [(0x11, true), (0x22, false)] {
        let (auth, mut session, sender, mut receiver) = sessions(&fixture);
        let mut core = protocol_core(&fixture, AuthKind::Ed25519);
        core.payload_hash = crypto::payload_hash(b"proposal").unwrap();
        let send = canonical_send(&core, b"proposal".to_vec(), &TestCodec)
            .unwrap()
            .with_sidecar(ProtocolContentSidecar {
                object_ref: ActionObjectRef {
                    object_kind: ActionObjectKind::RegularBlock,
                    object_id: Hash32([marker; 32]),
                },
                canonical_bytes: Arc::from([1_u8, 2, 3].as_slice()),
            });
        sender.try_send(auth.protocol_body(&send).unwrap()).unwrap();
        let InboundEvent::Protocol(event) = session
            .accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec)
            .unwrap()
            .unwrap()
        else {
            panic!("protocol ingress remains valid")
        };
        assert_eq!(event.sidecar.is_some(), accepted);
        assert_eq!(
            event.message.core, core,
            "an unrelated attachment cannot suppress the authenticated message"
        );
    }
}

#[test]
fn foreign_sidecar_metadata_skips_payload_ref_extraction() {
    SIDECAR_PROBE_EXTRACTIONS.store(0, Ordering::Relaxed);
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    core.payload_hash = crypto::payload_hash(b"sidecar-probe").unwrap();
    let send = canonical_send(&core, b"sidecar-probe".to_vec(), &TestCodec)
        .unwrap()
        .with_sidecar(ProtocolContentSidecar {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::ExecutionSnapshot,
                object_id: Hash32([0x11; 32]),
            },
            canonical_bytes: Arc::from([1_u8, 2, 3].as_slice()),
        });
    sender.try_send(auth.protocol_body(&send).unwrap()).unwrap();
    let InboundEvent::Protocol(event) = session
        .accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec)
        .unwrap()
        .unwrap()
    else {
        panic!("protocol ingress remains valid")
    };
    assert!(event.sidecar.is_none());
    assert_eq!(SIDECAR_PROBE_EXTRACTIONS.load(Ordering::Relaxed), 0);
}

#[test]
fn protocol_authentication_precedes_private_payload_decoding() {
    let fixture = fixture();
    let (auth, _session, _, _) = sessions(&fixture);
    let body = auth
        .test_protocol_body(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
            &TestCodec,
        )
        .expect("valid signed protocol body");
    let SessionBody::Protocol(mut forged) = body else {
        panic!("protocol body")
    };
    forged.payload_borsh = b"codec-must-not-see-this".to_vec().into();
    forged.auth_tag[0] ^= 1;

    let (_, mut forged_session, forged_sender, mut forged_receiver) = sessions(&fixture);
    forged_sender
        .try_send(SessionBody::Protocol(forged))
        .expect("bounded forged frame");
    assert!(matches!(
        forged_session.accept_inbound(forged_receiver.try_recv().unwrap().unwrap(), &TestCodec),
        Err(TransportError::Crypto(
            crypto::CryptoError::InvalidEd25519Signature
        ))
    ));

    let valid_auth = auth
        .test_protocol_body(
            &protocol_core(&fixture, AuthKind::Ed25519),
            b"payload".to_vec(),
            &TestCodec,
        )
        .expect("valid signed protocol body");
    let SessionBody::Protocol(mut corrupted_payload) = valid_auth else {
        panic!("protocol body")
    };
    corrupted_payload.payload_borsh = b"authenticated-core-wrong-payload".to_vec().into();
    let (_, mut payload_session, payload_sender, mut payload_receiver) = sessions(&fixture);
    payload_sender
        .try_send(SessionBody::Protocol(corrupted_payload))
        .expect("bounded corrupted payload frame");
    assert!(matches!(
        payload_session.accept_inbound(payload_receiver.try_recv().unwrap().unwrap(), &TestCodec),
        Err(TransportError::Domain("protocol payload hash"))
    ));
}

#[test]
fn incomplete_fragments_keep_sequence_checks_and_authenticate_only_at_completion() {
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let core = protocol_core(&fixture, AuthKind::Ed25519);
    let send = canonical_send(&core, b"payload".to_vec(), &TestCodec)
        .unwrap()
        .with_sidecar(ProtocolContentSidecar {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([0x11; 32]),
            },
            canonical_bytes: Arc::from(vec![7; 48 * 1024]),
        });
    let SessionBody::Protocol(mut forged) = auth.protocol_body(&send).unwrap() else {
        panic!("protocol body")
    };
    forged.auth_tag[0] ^= 1;
    sender.try_send(SessionBody::Protocol(forged)).unwrap();
    let first = receiver.try_recv().unwrap().unwrap();
    let mut reordered = first.clone();
    let Some(ConnectionBody::Session(frame)) = &mut reordered.body else {
        panic!("session frame")
    };
    frame.frame_seq = Some(1);
    assert!(matches!(
        session.accept_inbound_deferred_candidates(reordered, &TestCodec),
        Err(TransportError::Sequence {
            expected: 0,
            received: 1
        })
    ));
    assert!(matches!(
        session
            .accept_inbound_deferred_candidates(first, &TestCodec)
            .unwrap(),
        AcceptedInbound::Pending
    ));
    let mut pending = 1;
    while let Some(frame) = receiver.try_recv().unwrap() {
        match session.accept_inbound_deferred_candidates(frame, &TestCodec) {
            Ok(AcceptedInbound::Pending) => pending += 1,
            Err(TransportError::Crypto(crypto::CryptoError::InvalidEd25519Signature)) => {
                assert!(pending >= 2);
                return;
            }
            _ => panic!("forged fragmented protocol must not reach ingress"),
        }
    }
    panic!("missing authenticated final fragment")
}

#[test]
fn pairwise_keys_are_derived_once_per_direction_and_reused_for_messages() {
    let fixture = fixture();
    let derivations = AtomicUsize::new(0);
    let (dial_handshake, accept_handshake) = handshakes(&fixture);
    let dial_auth = SessionAuthenticator::new_counting_pairwise_derivations(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
        || {
            derivations.fetch_add(1, Ordering::Relaxed);
        },
    )
    .expect("dial authenticator");
    let accept_auth = SessionAuthenticator::new_counting_pairwise_derivations(
        Arc::clone(&fixture.genesis),
        NodeId(2),
        NodeId(1),
        Arc::clone(&fixture.signing_b),
        fixture.agreement_b.as_ref(),
        || {
            derivations.fetch_add(1, Ordering::Relaxed);
        },
    )
    .expect("accept authenticator");
    assert_eq!(derivations.load(Ordering::Relaxed), 4);

    let mut session = EstablishedSession::new(
        Arc::clone(&fixture.genesis),
        accept_handshake,
        accept_auth,
        TransactionBatchLimits {
            max_transactions: 8,
            max_transaction_bytes: 32 * 1_024,
        },
        128 * 1_024,
    )
    .expect("accept session");
    let (sender, mut receiver) =
        peer_outbound_queue(dial_handshake, session.frame_limits(), 4).expect("outbound queue");
    let mut core = protocol_core(&fixture, AuthKind::PairwiseHmacSha256);
    core.recipient = Some(NodeId(2));
    let expected_key = crypto::derive_pairwise_hmac_key(
        &fixture.agreement_a,
        &fixture.agreement_b.public_key(),
        crypto::PairwiseDomain {
            genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).unwrap(),
            membership_hash: fixture.genesis.genesis.membership_hash,
            epoch: fixture.genesis.manifest.epoch,
            protocol_id: fixture.genesis.manifest.protocol_id,
            sender: NodeId(1),
            recipient: NodeId(2),
        },
    )
    .expect("independent direction vector");
    let expected_tag = expected_key.sign(&crypto::message_id(&core).unwrap());

    for iteration in 0..3 {
        let body = dial_auth
            .test_protocol_body(&core, b"payload".to_vec(), &TestCodec)
            .expect("cached outbound MAC");
        if iteration == 0 {
            let SessionBody::Protocol(frame) = &body else {
                panic!("protocol body")
            };
            assert_eq!(frame.auth_tag, expected_tag);
        }
        sender.try_send(body).expect("queue pairwise frame");
        assert!(matches!(
            session
                .accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec)
                .expect("cached inbound MAC")
                .unwrap(),
            InboundEvent::Protocol(_)
        ));
    }
    assert_eq!(
        derivations.load(Ordering::Relaxed),
        4,
        "message traffic must perform only HMAC with cached direction keys"
    );

    let channel_core = protocol_core(&fixture, AuthKind::AuthenticatedChannel);
    let channel_body = dial_auth
        .test_protocol_body(&channel_core, b"payload".to_vec(), &TestCodec)
        .expect("mTLS-authenticated protocol body");
    let SessionBody::Protocol(channel_frame) = &channel_body else {
        panic!("protocol body")
    };
    assert!(
        channel_frame.auth_tag.is_empty(),
        "authenticated-channel messages retain the empty-tag rule"
    );
    sender
        .try_send(channel_body)
        .expect("queue authenticated-channel frame");
    assert!(matches!(
        session
            .accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec)
            .expect("mTLS-authenticated frame")
            .unwrap(),
        InboundEvent::Protocol(_)
    ));
    assert_eq!(derivations.load(Ordering::Relaxed), 4);

    let _reconnected = SessionAuthenticator::new_counting_pairwise_derivations(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        NodeId(2),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
        || {
            derivations.fetch_add(1, Ordering::Relaxed);
        },
    )
    .expect("reconnected authenticator");
    assert_eq!(
        derivations.load(Ordering::Relaxed),
        6,
        "a new peer session rebuilds both direction keys"
    );
}

#[tokio::test]
async fn full_priority_lane_waits_for_capacity_and_cancelled_reservations_are_released() {
    let fixture = fixture();
    let (auth, _session, sender, mut receiver) = sessions(&fixture);
    let ping = control_body(&ControlEvent::Ping(types::Ping { nonce: 17 })).unwrap();
    sender.try_send(ping.clone()).expect("first priority slot");
    sender.try_send(ping).expect("second priority slot");

    let send = canonical_send(
        &protocol_core(&fixture, AuthKind::Ed25519),
        b"payload".to_vec(),
        &TestCodec,
    )
    .unwrap();
    let mut pending = Box::pin(sender.reserve_protocol(false));
    tokio::select! {
        _ = &mut pending => panic!("full priority lane must wait"),
        () = tokio::task::yield_now() => {}
    }
    drop(pending);
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(0));
    drop(sender.reserve_protocol(false).await.unwrap());
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 18 })).unwrap())
        .expect("cancelled reservation releases its priority permit");
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(1));
    let body = auth.protocol_body(&send).unwrap();
    sender.validate_protocol(&body).unwrap();
    sender
        .reserve_protocol(false)
        .await
        .unwrap()
        .send(body.into());
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(2));
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(3));
}

#[test]
fn full_transaction_lane_does_not_build_and_failure_releases_reservation() {
    let fixture = fixture();
    let (_, _, sender, mut receiver) = sessions(&fixture);
    let builds = AtomicUsize::new(0);
    let limits = TransactionBatchLimits {
        max_transactions: 4,
        max_transaction_bytes: 4096,
    };
    let batch = || CanonicalTransactionBatch::new(&[b"candidate"], 1024, limits).unwrap();
    let shared = batch();
    let first = shared.queued_for(1024, limits).unwrap();
    let second = shared.clone().queued_for(1024, limits).unwrap();
    assert!(Arc::ptr_eq(
        first.content.as_ref().unwrap(),
        second.content.as_ref().unwrap()
    ));
    let (SessionBody::Transaction(first), SessionBody::Transaction(second)) =
        (first.body, second.body)
    else {
        panic!("candidates");
    };
    assert_eq!(first.body_borsh.as_ptr(), second.body_borsh.as_ptr());
    sender
        .try_send_candidates_with(|| batch().queued_for(1024, limits))
        .unwrap();
    assert!(matches!(
        sender.try_send_candidates_with(|| {
            builds.fetch_add(1, Ordering::Relaxed);
            Err(TransportError::Domain("builder"))
        }),
        Err(TransportError::QueueFull)
    ));
    assert_eq!(builds.load(Ordering::Relaxed), 0);
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(0));
    assert!(matches!(
        sender.try_send_candidates_with(|| Err(TransportError::Domain("builder"))),
        Err(TransportError::Domain("builder"))
    ));
    sender
        .try_send_candidates_with(|| batch().queued_for(1024, limits))
        .unwrap();
    assert_eq!(take_session_frame(&mut receiver).frame_seq, Some(1));
    assert!(batch().queued_for(1, limits).is_err());
}

#[test]
fn local_protocol_authenticator_closes_all_three_auth_paths() {
    let fixture = fixture();
    let local = LocalProtocolAuthenticator::new(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
    )
    .expect("local authenticator");
    for (kind, tag_bytes) in [
        (AuthKind::Ed25519, 64),
        (AuthKind::PairwiseHmacSha256, 32),
        (AuthKind::AuthenticatedChannel, 0),
    ] {
        let mut core = protocol_core(&fixture, kind);
        if kind != AuthKind::Ed25519 {
            core.recipient = Some(NodeId(1));
        }
        let payload: Arc<[u8]> = Arc::from(b"payload".as_slice());
        let send = CanonicalProtocolSend::new(
            types::strict_encode(&core).unwrap().into(),
            Arc::clone(&payload),
            &TestCodec,
            4096,
        )
        .unwrap();
        let authenticated = local
            .authenticate(&send)
            .expect("local SEND authentication");
        assert_eq!(authenticated.message.core, core);
        assert_eq!(authenticated.message.auth_tag.len(), tag_bytes);
        assert_eq!(authenticated.message_id, authenticated.message.message_id);
        assert!(Arc::ptr_eq(&payload, &authenticated.message.payload_borsh));
    }

    let foreign_recipient = protocol_core(&fixture, AuthKind::AuthenticatedChannel);
    assert!(
        local
            .test_authenticate(&foreign_recipient, b"payload".to_vec(), &TestCodec)
            .is_err()
    );
}

#[test]
fn local_pairwise_key_is_derived_once_and_reused_for_sign_and_verify() {
    let fixture = fixture();
    let derivations = AtomicUsize::new(0);
    let local = LocalProtocolAuthenticator::new_counting_pairwise_derivations(
        Arc::clone(&fixture.genesis),
        NodeId(1),
        Arc::clone(&fixture.signing_a),
        fixture.agreement_a.as_ref(),
        || {
            derivations.fetch_add(1, Ordering::Relaxed);
        },
    )
    .expect("local authenticator");
    assert_eq!(derivations.load(Ordering::Relaxed), 1);
    let mut core = protocol_core(&fixture, AuthKind::PairwiseHmacSha256);
    core.recipient = Some(NodeId(1));
    for _ in 0..3 {
        local
            .test_authenticate(&core, b"payload".to_vec(), &TestCodec)
            .expect("cached self MAC");
    }
    assert_eq!(
        derivations.load(Ordering::Relaxed),
        1,
        "self SEND signing and verification must share the cached key"
    );
}

#[test]
fn replay_gap_and_queue_backpressure_are_explicit_and_ordered() {
    let fixture = fixture();
    let (_, mut session, sender, mut receiver) = sessions(&fixture);
    let ping = control_body(&ControlEvent::Ping(types::Ping { nonce: 7 })).unwrap();
    sender.try_send(ping.clone()).unwrap();
    sender.try_send(ping.clone()).unwrap();
    assert!(matches!(
        sender.try_send(ping.clone()),
        Err(TransportError::QueueFull)
    ));
    let first = receiver.try_recv().unwrap().unwrap();
    let replay = first.clone();
    let second = receiver.try_recv().unwrap().unwrap();
    for (frame, sequence) in [(&first, 0), (&second, 1)] {
        let Some(ConnectionBody::Session(frame)) = &frame.body else {
            panic!("session frame")
        };
        assert_eq!(frame.frame_seq, Some(sequence));
    }
    assert!(matches!(
        session.accept_inbound(first, &TestCodec).unwrap().unwrap(),
        InboundEvent::Control(ControlEvent::Ping(_))
    ));
    assert!(matches!(
        session.accept_inbound(replay, &TestCodec),
        Err(TransportError::Sequence {
            expected: 1,
            received: 0
        })
    ));
    assert!(session.accept_inbound(second, &TestCodec).is_ok());
    sender.try_send(ping).unwrap();
    let third = receiver.try_recv().unwrap().unwrap();
    let Some(ConnectionBody::Session(third)) = third.body else {
        panic!("session frame")
    };
    assert_eq!(third.frame_seq, Some(2));
}

#[test]
fn outbound_queue_reserves_three_lanes_and_sequences_selected_order() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let handshake = handshakes(&fixture).0;
    assert!(matches!(
        peer_outbound_queue(handshake, session.frame_limits(), 1),
        Err(TransportError::Limit("peer outbound queue"))
    ));
    assert!(matches!(
        peer_outbound_queue(handshake, session.frame_limits(), 2),
        Err(TransportError::Limit("peer outbound queue"))
    ));

    let (sender, mut receiver) =
        peer_outbound_queue(handshake, session.frame_limits(), 3).expect("three lanes");
    sender
        .try_send(SessionBody::Transaction(wire::TransactionFrame {
            kind: Some(1),
            body_borsh: vec![1].into(),
        }))
        .expect("bulk lane");
    sender
        .try_send(SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![2],
        }))
        .expect("sync lane");
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 9 })).unwrap())
        .expect("priority lane remains available");

    let first = receiver.try_recv().unwrap().unwrap();
    let second = receiver.try_recv().unwrap().unwrap();
    let third = receiver.try_recv().unwrap().unwrap();
    let bodies = [first, second, third].map(|frame| match frame.body.expect("connection body") {
        ConnectionBody::Session(session) => (
            session.frame_seq.expect("sequence"),
            session.body.expect("body"),
        ),
        ConnectionBody::Handshake(_) => panic!("established body"),
    });
    assert!(matches!(bodies[0], (0, SessionBody::Control(_))));
    assert!(matches!(bodies[1], (1, SessionBody::Sync(_))));
    assert!(matches!(bodies[2], (2, SessionBody::Transaction(_))));
}

#[test]
fn outbound_queue_fragments_large_frames_without_starving_other_lanes() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let handshake = handshakes(&fixture).0;
    let (sender, mut receiver) =
        peer_outbound_queue(handshake, session.frame_limits(), 6).expect("byte-fair lanes");

    sender
        .try_send(SessionBody::Control(wire::TransportControl {
            kind: Some(1),
            body_borsh: vec![1; 48 * 1_024],
        }))
        .expect("large priority frame");
    sender
        .try_send(SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![2; 64],
        }))
        .expect("small sync frame");
    sender
        .try_send(SessionBody::Transaction(wire::TransactionFrame {
            kind: Some(1),
            body_borsh: vec![3; 64].into(),
        }))
        .expect("small bulk frame");

    let mut incoming = crate::multiplex::InboundFragments::default();
    let mut completed = Vec::new();
    let mut sequence = 0;
    while let Some(frame) = receiver.try_recv().unwrap() {
        let Some(ConnectionBody::Session(frame)) = frame.body else {
            panic!("session frame")
        };
        assert_eq!(frame.frame_seq, Some(sequence));
        sequence += 1;
        if let Some(body) = incoming
            .accept(frame.body.unwrap(), session.frame_limits())
            .unwrap()
        {
            completed.push(body);
        }
    }
    assert!(sequence > 3);
    assert!(matches!(completed[0], SessionBody::Sync(_)));
    assert!(matches!(completed[1], SessionBody::Transaction(_)));
    assert!(matches!(completed[2], SessionBody::Control(_)));
}

#[test]
fn priority_frame_does_not_prepare_another_lanes_large_body() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let (sender, mut receiver) =
        peer_outbound_queue(handshakes(&fixture).0, session.frame_limits(), 6).unwrap();
    sender
        .try_send(SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![2; 48 * 1024],
        }))
        .unwrap();
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 17 })).unwrap())
        .unwrap();
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 18 })).unwrap())
        .unwrap();
    let frame = take_session_frame(&mut receiver);
    assert!(matches!(frame.body, Some(SessionBody::Control(_))));
    assert_eq!(
        receiver.prepared_lane_count(),
        0,
        "unselected large bodies must remain unencoded"
    );
    let ready = receiver.try_recv_priority().unwrap().unwrap();
    let Some(ConnectionBody::Session(ready)) = ready.body else {
        panic!("session");
    };
    assert_eq!(ready.frame_seq, Some(1));
    assert!(matches!(ready.body, Some(SessionBody::Control(_))));
    assert!(receiver.try_recv_priority().unwrap().is_none());
    assert_eq!(receiver.prepared_lane_count(), 0);
    let frame = take_session_frame(&mut receiver);
    assert!(matches!(frame.body, Some(SessionBody::Fragment(_))));
    assert_eq!(receiver.prepared_lane_count(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn large_outbound_preparation_waits_for_cpu_budget_and_keeps_exact_sequences() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let (sender, mut receiver) =
        peer_outbound_queue(handshakes(&fixture).0, session.frame_limits(), 6).unwrap();
    let large = SessionBody::Sync(wire::SyncFrame {
        kind: Some(6),
        body_borsh: vec![17; 48 * 1024],
    });
    sender.try_send(large.clone()).unwrap();
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 42 })).unwrap())
        .unwrap();
    let slots = Arc::new(PeerCpuSlots::new(1));
    let held = slots.clone().acquire_owned().await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), receiver.recv_with_cpu_slots(&slots))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Some(ConnectionBody::Session(first)) = first.body else {
        unreachable!()
    };
    assert_eq!(first.frame_seq, Some(0));
    assert!(matches!(first.body, Some(SessionBody::Control(_))));
    assert!(receiver.try_recv_prepared().unwrap().is_none());
    tokio::select! {
        value = receiver.recv_with_cpu_slots(&slots) => panic!("large preparation bypassed its CPU budget: {value:?}"),
        () = tokio::task::yield_now() => {}
    }
    drop(held);
    let mut incoming = crate::multiplex::InboundFragments::default();
    let mut sequence = 1;
    loop {
        let frame = receiver.recv_with_cpu_slots(&slots).await.unwrap().unwrap();
        let Some(ConnectionBody::Session(frame)) = frame.body else {
            unreachable!()
        };
        assert_eq!(frame.frame_seq, Some(sequence));
        sequence += 1;
        if let Some(body) = incoming
            .accept(frame.body.unwrap(), session.frame_limits())
            .unwrap()
        {
            assert_eq!(body, large);
            break;
        }
    }
    assert_eq!(slots.available_permits(), 1);
    assert!(receiver.try_recv_prepared().unwrap().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn late_priority_frames_bypass_cpu_wait_and_closed_queues_drain_in_order() {
    for wait_bulk in [true, false] {
        let fixture = fixture();
        let (_, session, _, _) = sessions(&fixture);
        let (sender, mut receiver) =
            peer_outbound_queue(handshakes(&fixture).0, session.frame_limits(), 6).unwrap();
        let first = SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![17; 48 * 1024],
        });
        let second = SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![17; 32 * 1024],
        });
        let slots = Arc::new(PeerCpuSlots::new(2));
        let held_bulk = if wait_bulk {
            Some(slots.bulk_permit().await.unwrap())
        } else {
            None
        };
        let mut held_cpu = vec![slots.clone().acquire_owned().await.unwrap()];
        if !wait_bulk {
            held_cpu.push(slots.clone().acquire_owned().await.unwrap());
        }
        sender.try_send(first.clone()).unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(25),
                receiver.recv_with_cpu_slots(&slots),
            )
            .await
            .is_err(),
            "preparation must wait for its CPU budget"
        );
        sender.try_send(second.clone()).unwrap();
        sender
            .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 42 })).unwrap())
            .unwrap();
        let control =
            tokio::time::timeout(Duration::from_secs(1), receiver.recv_with_cpu_slots(&slots))
                .await
                .expect("late control bypasses the pending CPU job")
                .unwrap()
                .unwrap();
        let Some(ConnectionBody::Session(control)) = control.body else {
            unreachable!()
        };
        assert_eq!(control.frame_seq, Some(0));
        assert!(matches!(control.body, Some(SessionBody::Control(_))));
        receiver.close();
        drop(held_bulk);
        drop(held_cpu);
        let mut incoming = crate::multiplex::InboundFragments::default();
        let mut completed = Vec::new();
        let mut sequence = 1;
        loop {
            let next =
                tokio::time::timeout(Duration::from_secs(1), receiver.recv_with_cpu_slots(&slots))
                    .await
                    .expect("closed queues drain with their preparation task")
                    .unwrap();
            let Some(next) = next else {
                break;
            };
            let Some(ConnectionBody::Session(next)) = next.body else {
                unreachable!()
            };
            assert_eq!(next.frame_seq, Some(sequence));
            sequence += 1;
            if let Some(body) = incoming
                .accept(next.body.unwrap(), session.frame_limits())
                .unwrap()
            {
                completed.push(body);
            }
        }
        assert_eq!(completed, vec![first, second]);
        assert_eq!(slots.available_permits(), 2);
    }
}

#[test]
fn protocol_lane_prediction_matches_complete_protobuf_body_at_quantum_boundary() {
    let fixture = fixture();
    let (auth, _, _, _) = sessions(&fixture);
    for auth_kind in [AuthKind::Ed25519, AuthKind::PairwiseHmacSha256] {
        for sidecar_bytes in [None, Some(128)] {
            let build = |payload_bytes| {
                let mut payload = vec![17; payload_bytes];
                payload[..8].copy_from_slice(b"cold-raw");
                let mut core = protocol_core(&fixture, auth_kind);
                core.payload_hash = crypto::payload_hash(&payload).unwrap();
                let send = CanonicalProtocolSend::new(
                    types::strict_encode(&core).unwrap().into(),
                    payload.into(),
                    &TestCodec,
                    16_384,
                )
                .unwrap();
                if let Some(bytes) = sidecar_bytes {
                    send.with_sidecar(ProtocolContentSidecar {
                        object_ref: ActionObjectRef {
                            object_kind: ActionObjectKind::RegularBlock,
                            object_id: Hash32([81; 32]),
                        },
                        canonical_bytes: vec![7; bytes].into(),
                    })
                } else {
                    send
                }
            };
            let baseline = build(15000);
            let overhead = auth.protocol_body(&baseline).unwrap().encoded_len() - 15000;
            let boundary = crate::multiplex::MESSAGE_QUANTUM - overhead;
            for payload_bytes in [3072, 15000, boundary - 1, boundary, boundary + 1, 16384] {
                let send = build(payload_bytes);
                let body = auth.protocol_body(&send).unwrap();
                let large = body.encoded_len() > crate::multiplex::MESSAGE_QUANTUM;
                assert_eq!(send.is_large(), large);
                assert_eq!(crate::multiplex::lane(&body), usize::from(large));
                if payload_bytes == boundary {
                    assert_eq!(body.encoded_len(), crate::multiplex::MESSAGE_QUANTUM);
                }
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn boundary_sized_protocol_preparation_does_not_block_late_control() {
    for auth_kind in [AuthKind::Ed25519, AuthKind::PairwiseHmacSha256] {
        let mut fixture = fixture();
        Arc::make_mut(&mut fixture.genesis)
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes = 16_384;
        let (auth, mut session, sender, mut receiver) = sessions(&fixture);
        let mut payload = vec![17; 16_312];
        payload[..8].copy_from_slice(b"cold-raw");
        let mut core = protocol_core(&fixture, auth_kind);
        core.payload_hash = crypto::payload_hash(&payload).unwrap();
        let send = CanonicalProtocolSend::new(
            types::strict_encode(&core).unwrap().into(),
            payload.clone().into(),
            &TestCodec,
            16_384,
        )
        .unwrap();
        let body = auth.protocol_body(&send).unwrap();
        assert!(body.encoded_len() > crate::multiplex::MESSAGE_QUANTUM);
        assert!(send.is_large());
        assert_eq!(crate::multiplex::lane(&body), 1);
        let slots = Arc::new(PeerCpuSlots::new(2));
        let held_bulk = slots.bulk_permit().await.unwrap();
        sender
            .reserve_protocol(send.is_large())
            .await
            .unwrap()
            .send(crate::session::QueuedBody {
                body,
                content: send.shared_frame_content(),
                delta: send.use_delta(),
            });
        assert!(
            tokio::time::timeout(
                Duration::from_millis(25),
                receiver.recv_with_cpu_slots(&slots)
            )
            .await
            .is_err()
        );
        assert_eq!(slots.available_permits(), 2);
        sender
            .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 42 })).unwrap())
            .unwrap();
        let control =
            tokio::time::timeout(Duration::from_secs(1), receiver.recv_with_cpu_slots(&slots))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert!(matches!(
            session.accept_inbound(control, &TestCodec).unwrap(),
            Some(InboundEvent::Control(ControlEvent::Ping(_)))
        ));
        receiver.close();
        drop(held_bulk);
        let mut delivered = 0;
        let mut completed = 0;
        while let Some(frame) =
            tokio::time::timeout(Duration::from_secs(1), receiver.recv_with_cpu_slots(&slots))
                .await
                .unwrap()
                .unwrap()
        {
            if let Some(completion) = receiver.take_write_completion() {
                assert!(matches!(
                    completion,
                    crate::multiplex::WriteCompletion::ProtocolData
                ));
                completed += 1;
            }
            if let Some(InboundEvent::Protocol(message)) =
                session.accept_inbound(frame, &TestCodec).unwrap()
            {
                assert_eq!(message.message.core, core);
                assert_eq!(message.message.payload_borsh.as_ref(), payload);
                delivered += 1;
            }
        }
        assert_eq!((delivered, completed), (1, 1));
        assert_eq!(slots.available_permits(), 2);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_receiver_cancels_cpu_wait_and_releases_its_bulk_permit() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let (sender, mut receiver) =
        peer_outbound_queue(handshakes(&fixture).0, session.frame_limits(), 6).unwrap();
    let slots = Arc::new(PeerCpuSlots::new(2));
    let held_cpu = [
        slots.clone().acquire_owned().await.unwrap(),
        slots.clone().acquire_owned().await.unwrap(),
    ];
    sender
        .try_send(SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![17; 48 * 1024],
        }))
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(25),
            receiver.recv_with_cpu_slots(&slots)
        )
        .await
        .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), slots.bulk_permit())
            .await
            .is_err(),
        "preparation owns bulk capacity while it waits for CPU"
    );
    drop(receiver);
    let bulk = tokio::time::timeout(Duration::from_secs(1), slots.bulk_permit())
        .await
        .expect("receiver drop cancels its queued preparation")
        .unwrap();
    drop(bulk);
    drop(held_cpu);
    assert_eq!(slots.available_permits(), 2);
}

#[tokio::test]
async fn repeated_small_evidence_uses_deltas_and_priority_payloads_stay_literal() {
    use prost::Message;
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let payload = (0..3072)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<_>>();
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    core.payload_hash = crypto::payload_hash(&payload).unwrap();
    let mut literal_bytes = 0;
    let mut delta_bytes = 0;
    for round in 0..16 {
        core.consensus_position.index = round + 1;
        let send = canonical_send(&core, payload.clone(), &TestCodec).unwrap();
        assert!(!send.is_large() && send.use_delta());
        let body = auth.protocol_body(&send).unwrap();
        literal_bytes += wire::ConnectionFrame {
            body: Some(ConnectionBody::Session(wire::SessionFrame {
                session_id: handshakes(&fixture).0.session_id.0.to_vec(),
                frame_seq: Some(round),
                body: Some(body.clone()),
            })),
        }
        .encoded_len()
            + 4;
        sender
            .reserve_protocol(false)
            .await
            .unwrap()
            .send(crate::session::QueuedBody {
                body,
                content: send.shared_frame_content(),
                delta: send.use_delta(),
            });
        let mut delivered = 0;
        while let Some(frame) = receiver.try_recv().unwrap() {
            delta_bytes += frame.encoded_len() + 4;
            let Some(ConnectionBody::Session(wire::SessionFrame {
                body: Some(body), ..
            })) = &frame.body
            else {
                panic!("session");
            };
            if round == 0 {
                assert!(matches!(body, SessionBody::Protocol(_)));
                assert!(send.shared_frame_content().unwrap().get().is_none());
            } else {
                let SessionBody::Fragment(fragment) = body else {
                    panic!("repeated evidence fragment");
                };
                assert_ne!(fragment.decoded_bytes, 0);
            }
            if let Some(InboundEvent::Protocol(received)) =
                session.accept_inbound(frame, &TestCodec).unwrap()
            {
                assert_eq!(received.message.core, core);
                assert_eq!(received.message.payload_borsh.as_ref(), payload);
                delivered += 1;
            }
        }
        assert_eq!(delivered, 1);
    }
    assert!(
        delta_bytes < literal_bytes / 3,
        "literal={literal_bytes} delta={delta_bytes}"
    );
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let send = canonical_send(&core, payload.clone(), &TestCodec).unwrap();
    sender
        .reserve_protocol(false)
        .await
        .unwrap()
        .send(crate::session::QueuedBody {
            body: auth.protocol_body(&send).unwrap(),
            content: send.shared_frame_content(),
            delta: send.use_delta(),
        });
    let frame = receiver.try_recv().unwrap().unwrap();
    assert!(
        matches!(
            &frame.body,
            Some(ConnectionBody::Session(wire::SessionFrame {
                body: Some(SessionBody::Protocol(_)),
                ..
            }))
        ),
        "reconnect starts with ordinary frames"
    );
    assert!(matches!(
        session.accept_inbound(frame, &TestCodec).unwrap(),
        Some(InboundEvent::Protocol(_))
    ));
    core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Control,
        instance: 0,
        index: 0,
    };
    let priority = canonical_send(&core, payload, &TestCodec).unwrap();
    assert!(priority.is_priority() && !priority.use_delta());
    sender
        .try_send(auth.protocol_body(&priority).unwrap())
        .unwrap();
    let frame = take_session_frame(&mut receiver);
    assert!(matches!(frame.body, Some(SessionBody::Protocol(_))));
}

#[tokio::test]
async fn cold_small_protocols_keep_ordinary_framing_and_skip_content_encoding() {
    use prost::Message;
    for payload_bytes in [3072, 15000] {
        let mut fixture = fixture();
        Arc::make_mut(&mut fixture.genesis)
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes = 16_384;
        let (auth, mut session, sender, mut receiver) = sessions(&fixture);
        let mut core = protocol_core(&fixture, AuthKind::Ed25519);
        for round in 0_u64..32 {
            let mut payload = vec![0; payload_bytes];
            payload[..8].copy_from_slice(b"cold-raw");
            payload[payload_bytes - 8..].copy_from_slice(&round.to_le_bytes());
            core.payload_hash = crypto::payload_hash(&payload).unwrap();
            core.consensus_position.index = round + 1;
            let send = CanonicalProtocolSend::new(
                types::strict_encode(&core).unwrap().into(),
                payload.clone().into(),
                &TestCodec,
                16_384,
            )
            .unwrap();
            let body = auth.protocol_body(&send).unwrap();
            let ordinary_len = wire::ConnectionFrame {
                body: Some(ConnectionBody::Session(wire::SessionFrame {
                    session_id: handshakes(&fixture).0.session_id.0.to_vec(),
                    frame_seq: Some(round),
                    body: Some(body.clone()),
                })),
            }
            .encoded_len();
            sender
                .reserve_protocol(false)
                .await
                .unwrap()
                .send(crate::session::QueuedBody {
                    body,
                    content: send.shared_frame_content(),
                    delta: send.use_delta(),
                });
            let frame = receiver.try_recv().unwrap().unwrap();
            assert_eq!(frame.encoded_len(), ordinary_len);
            assert!(matches!(
                &frame.body,
                Some(ConnectionBody::Session(wire::SessionFrame {
                    body: Some(SessionBody::Protocol(_)),
                    ..
                }))
            ));
            assert!(send.shared_frame_content().unwrap().get().is_none());
            let Some(InboundEvent::Protocol(accepted)) =
                session.accept_inbound(frame, &TestCodec).unwrap()
            else {
                panic!("protocol");
            };
            assert_eq!(accepted.message.payload_borsh.as_ref(), payload);
            assert!(receiver.try_recv().unwrap().is_none());
        }
    }
}

#[test]
fn repeated_fragmented_protocols_revalidate_authentication_and_reset_history_on_reconnect() {
    let fixture = fixture();
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let mut core = protocol_core(&fixture, AuthKind::Ed25519);
    core.payload_hash = crypto::payload_hash(b"proposal").unwrap();
    let sidecar = ProtocolContentSidecar {
        object_ref: ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32([0x11; 32]),
        },
        canonical_bytes: Arc::from(vec![7; 48 * 1024]),
    };
    let mut encoded_bytes = 0;
    for round in 0..20 {
        core.consensus_position.index = round + 1;
        let send = canonical_send(&core, b"proposal".to_vec(), &TestCodec)
            .unwrap()
            .with_sidecar(sidecar.clone());
        sender.try_send(auth.protocol_body(&send).unwrap()).unwrap();
        sender
            .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: round })).unwrap())
            .unwrap();
        let mut events = 0;
        while let Some(frame) = receiver.try_recv().unwrap() {
            if let Some(ConnectionBody::Session(wire::SessionFrame {
                body: Some(SessionBody::Fragment(fragment)),
                ..
            })) = &frame.body
            {
                encoded_bytes += fragment.body_bytes.len();
                assert_eq!(fragment.decoded_bytes != 0, round > 0);
            }
            match session.accept_inbound(frame, &TestCodec).unwrap() {
                Some(InboundEvent::Protocol(protocol)) => {
                    assert_eq!(protocol.message.core, core);
                    assert_eq!(
                        protocol.sidecar.unwrap().canonical_bytes,
                        sidecar.canonical_bytes
                    );
                    events += 1;
                }
                Some(InboundEvent::Control(ControlEvent::Ping(ping))) => {
                    assert_eq!(ping.nonce, round);
                    events += 1;
                }
                None => {}
                _ => panic!("unexpected decoded event"),
            }
        }
        assert_eq!(events, 2);
    }
    assert!(encoded_bytes < 2 * sidecar.canonical_bytes.len());

    // A replacement session must send a literal before referencing its own history.
    let (auth, mut session, sender, mut receiver) = sessions(&fixture);
    let send = canonical_send(&core, b"proposal".to_vec(), &TestCodec)
        .unwrap()
        .with_sidecar(sidecar);
    sender.try_send(auth.protocol_body(&send).unwrap()).unwrap();
    let mut events = false;
    while let Some(frame) = receiver.try_recv().unwrap() {
        if let Some(ConnectionBody::Session(wire::SessionFrame {
            body: Some(SessionBody::Fragment(fragment)),
            ..
        })) = &frame.body
        {
            assert_eq!(fragment.decoded_bytes, 0);
        }
        events |= session.accept_inbound(frame, &TestCodec).unwrap().is_some();
    }
    assert!(events);
}

#[test]
fn outbound_queue_sustains_four_two_one_byte_shares_without_starvation() {
    let fixture = fixture();
    let (_, session, _, _) = sessions(&fixture);
    let handshake = handshakes(&fixture).0;
    let (sender, mut receiver) =
        peer_outbound_queue(handshake, session.frame_limits(), 96).expect("byte-fair lanes");

    for _ in 0..48 {
        sender
            .try_send(SessionBody::Control(wire::TransportControl {
                kind: Some(1),
                body_borsh: vec![1; 1_024],
            }))
            .expect("priority backlog");
    }
    for _ in 0..24 {
        sender
            .try_send(SessionBody::Sync(wire::SyncFrame {
                kind: Some(6),
                body_borsh: vec![2; 1_024],
            }))
            .expect("sync backlog");
    }
    for _ in 0..24 {
        sender
            .try_send(SessionBody::Transaction(wire::TransactionFrame {
                kind: Some(1),
                body_borsh: vec![3; 1_024].into(),
            }))
            .expect("bulk backlog");
    }

    let mut counts = [0_usize; 3];
    for _ in 0..84 {
        match take_session_body(&mut receiver) {
            SessionBody::Protocol(_) | SessionBody::Control(_) => counts[0] += 1,
            SessionBody::Sync(_) => counts[1] += 1,
            SessionBody::Transaction(_) => counts[2] += 1,
            SessionBody::Fragment(_) => panic!("small fairness fixtures must not fragment"),
        }
    }
    assert!(counts[0] >= 44, "priority byte share: {counts:?}");
    assert!(counts[1] >= 21, "sync byte share: {counts:?}");
    assert!(
        (9..=17).contains(&counts[2]),
        "bulk remains live without taking a frame-count share: {counts:?}"
    );
}

#[test]
fn strict_session_boundaries_reject_malformed_structures() {
    let fixture = fixture();
    let close = types::Close {
        close_code: types::TransportCloseCode(0),
    };
    assert!(matches!(
        control_body(&ControlEvent::Close(close.clone())),
        Err(TransportError::Strict(types::StrictBorshError::Validation(
            _
        )))
    ));
    let result = types::TxGossipResult {
        tx_id: TxId([1; 32]),
        result_code: types::TxGossipResultCode(0),
    };
    assert!(matches!(
        transaction_result_batch_body(std::slice::from_ref(&result), 8),
        Err(TransportError::Strict(types::StrictBorshError::Validation(
            _
        )))
    ));
    let mut cancel = sync_cancel(&fixture);
    cancel.reason_code = 0;
    let sync_auth =
        SyncAuthenticator::new(Arc::clone(&fixture.genesis), handshakes(&fixture).0).unwrap();
    assert!(matches!(
        sync_auth.outbound_body(&SyncEvent::Cancel(cancel.clone())),
        Err(TransportError::Strict(types::StrictBorshError::Validation(
            _
        )))
    ));
    // Bypass strict encoding to exercise the real inbound structural boundary.
    let malformed = [
        SessionBody::Control(wire::TransportControl {
            kind: Some(4),
            body_borsh: borsh::to_vec(&close).unwrap(),
        }),
        SessionBody::Transaction(TransactionFrame {
            kind: Some(2),
            body_borsh: borsh::to_vec(&TransactionResultBatch {
                results: vec![result],
            })
            .unwrap()
            .into(),
        }),
        SessionBody::Sync(wire::SyncFrame {
            kind: Some(5),
            body_borsh: borsh::to_vec(&cancel).unwrap(),
        }),
    ];
    for body in malformed {
        let (_, mut session, sender, mut receiver) = sessions(&fixture);
        sender.try_send(body).unwrap();
        assert!(matches!(
            session.accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec),
            Err(TransportError::Strict(types::StrictBorshError::Validation(
                _
            )))
        ));
    }
}

#[test]
fn result_batch_uses_one_kind_2_frame() {
    let fixture = fixture();
    let (_, mut session, sender, mut receiver) = sessions(&fixture);
    let results = vec![
        types::TxGossipResult {
            tx_id: TxId([1; 32]),
            result_code: types::TxGossipResultCode::ADMITTED,
        },
        types::TxGossipResult {
            tx_id: TxId([2; 32]),
            result_code: types::TxGossipResultCode::DUPLICATE,
        },
    ];
    sender
        .try_send(transaction_result_batch_body(&results, 8).unwrap())
        .expect("one coalesced result frame");
    let event = session
        .accept_inbound(receiver.try_recv().unwrap().unwrap(), &TestCodec)
        .expect("coalesced result decode")
        .unwrap();
    assert_eq!(event, InboundEvent::TransactionResults(results.clone()));
    assert!(receiver.try_recv().unwrap().is_none());
}

#[test]
fn transaction_candidates_remain_unparsed_for_the_cached_admission_verifier() {
    let fixture = fixture();
    let (_, mut session, sender, mut receiver) = sessions(&fixture);
    let outbound = EstablishedSession::new(
        Arc::clone(&fixture.genesis),
        handshakes(&fixture).0,
        SessionAuthenticator::new(
            Arc::clone(&fixture.genesis),
            NodeId(1),
            NodeId(2),
            Arc::clone(&fixture.signing_a),
            fixture.agreement_a.as_ref(),
        )
        .unwrap(),
        TransactionBatchLimits {
            max_transactions: 8,
            max_transaction_bytes: 64,
        },
        128 * 1_024,
    )
    .unwrap();
    let first = b"not-canonical-signed-transfer".as_slice();
    let second = b"still-not-borsh".as_slice();
    let body = outbound.transaction_batch_body(&[first, second]).unwrap();
    let SessionBody::Transaction(frame) = &body else {
        panic!("transaction candidate frame")
    };
    let owned = TransactionBatch {
        transactions_borsh: vec![first.to_vec(), second.to_vec()],
    };
    assert_eq!(frame.kind, Some(1));
    assert_eq!(frame.body_borsh, types::strict_encode(&owned).unwrap());
    sender.try_send(body).unwrap();
    let AcceptedInbound::TransactionCandidates(candidates) = session
        .accept_inbound_deferred_candidates(receiver.try_recv().unwrap().unwrap(), &TestCodec)
        .unwrap()
    else {
        panic!("transaction candidates were decoded on the ordered reader")
    };
    let InboundEvent::TransactionCandidates(candidates) = candidates.decode().unwrap() else {
        panic!("deferred transaction candidates")
    };
    assert_eq!(candidates, vec![first.to_vec(), second.to_vec()]);
    for candidate in candidates {
        assert!(types::strict_decode::<types::SignedTransfer>(&candidate, 4_096).is_err());
    }

    assert!(outbound.transaction_batch_body(&[]).is_err());
    assert!(outbound.transaction_batch_body(&[b"".as_slice()]).is_err());
    assert!(
        outbound
            .transaction_batch_body(&[vec![7_u8; 4_097].as_slice()])
            .is_err()
    );
    let too_many = [b"x".as_slice(); 9];
    assert!(outbound.transaction_batch_body(&too_many).is_err());
    let aggregate_left = [1_u8; 40];
    let aggregate_right = [2_u8; 40];
    assert!(
        outbound
            .transaction_batch_body(&[&aggregate_left, &aggregate_right])
            .is_err()
    );
    assert!(
        outbound
            .transaction_batch_body(&[b"12345678".as_slice(); 8])
            .is_ok(),
        "the exact count and aggregate-byte limits remain inclusive"
    );
}

#[test]
fn malformed_inner_candidate_batch_is_rejected_only_by_the_deferred_worker() {
    let fixture = fixture();
    let (_, mut session, sender, mut receiver) = sessions(&fixture);
    sender
        .try_send(SessionBody::Transaction(TransactionFrame {
            kind: Some(1),
            body_borsh: vec![0xff].into(),
        }))
        .expect("outer-valid raw candidate frame");
    let accepted = session
        .accept_inbound_deferred_candidates(receiver.try_recv().unwrap().unwrap(), &TestCodec)
        .expect("ordered reader must not parse the inner candidate batch");
    let AcceptedInbound::TransactionCandidates(candidates) = accepted else {
        panic!("raw candidate frame was not deferred")
    };
    assert!(candidates.decode().is_err());
}

#[test]
fn complete_frame_codec_round_trip_preserves_session_input() {
    let fixture = fixture();
    let (_, mut session, sender, mut receiver) = sessions(&fixture);
    sender
        .try_send(control_body(&ControlEvent::Ping(types::Ping { nonce: 9 })).unwrap())
        .unwrap();
    let frame = receiver.try_recv().unwrap().unwrap();
    let limits = session.frame_limits();
    let bytes = encode_frame(&frame, wire::ConnectionPhase::Established, limits).unwrap();
    let decoded =
        decode_frame(bytes.as_slice(), wire::ConnectionPhase::Established, limits).unwrap();
    assert!(matches!(
        session
            .accept_inbound(decoded, &TestCodec)
            .unwrap()
            .unwrap(),
        InboundEvent::Control(ControlEvent::Ping(types::Ping { nonce: 9 }))
    ));
}
