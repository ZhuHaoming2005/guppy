use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc as std_mpsc,
    },
    time::Duration,
};
use types::ProtocolMessageCore;

use crate::TransactionVerifier;
use consensus_api::{AvailableObject, CodecError, ProtocolCodec};
use crypto::{
    Ed25519KeyPair, X25519Secret, membership_hash, payload_hash, protocol_manifest_hash, state_root,
};
use execution::ExecutionConfig;
use runtime_transport::MtlsIdentityPem;
use runtime_transport::test_support::{TestMtlsPki, generate_localhost_mtls_pki};
use tokio::sync::mpsc;
use types::{
    ActionObjectKind, ActionObjectRef, Address32, Amount, AuthKind, BlockId, Catalog, ChainId,
    Committee, ConsensusCriticalLimits, ConsensusManifest, ConsensusPosition,
    ConsensusPositionKind, Epoch, GenesisContext, GenesisCore, Hash32, InitialAccount, Member,
    NativeProofDescriptor, Nonce, PayloadDescriptor, ProtocolConfig, ProtocolId,
    SyncObjectSelector, UnsignedTransfer, WorkClass, WorkSubject,
};

use super::network::*;
use super::*;

const GOSSIP_FLUSH_INTERVAL: Duration = Duration::from_millis(1);

#[path = "tests/slow_peer.rs"]
pub(crate) mod slow_peer;

#[path = "tests/sync_feedback.rs"]
mod sync_feedback;

pub(crate) struct TestCodec {
    relay: bool,
}
const TEST_CODEC: TestCodec = TestCodec { relay: false };
pub(crate) const RELAY_CODEC: TestCodec = TestCodec { relay: true };

#[tokio::test]
async fn known_relay_skips_wire_and_retires_duplicate_fifo_reservations() {
    let mut peer = slow_peer::PausedPeer::with_relay().await;
    let ordinary = peer.protocol_send();
    let relay = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(ordinary.core()).unwrap().into(),
        Arc::from(b"payload\0".as_slice()),
        &TestCodec { relay: true },
        4096,
    )
    .unwrap();
    let mut remote_core = relay.core().clone();
    remote_core.sender = NodeId(2);
    let incoming = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&remote_core).unwrap().into(),
        Arc::from(b"payload\0".as_slice()),
        &TestCodec { relay: true },
        4096,
    )
    .unwrap();
    peer.resume();
    peer.remote_sender
        .send_protocol_tracked(&incoming)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !peer.sender.knows_relay_payload(&relay) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(peer.peers.knows_protocol_payload(NodeId(2), &relay));
    assert!(!peer.peers.knows_protocol_payload(NodeId(3), &relay));
    assert!(!peer.peers.knows_protocol_payload(NodeId(2), &ordinary));
    assert!(
        protocol_send_state_is_empty(&peer.peers, NodeId(2)),
        "early knowledge checks allocate no FIFO/ACK slots"
    );
    let mut occupied = Vec::new();
    loop {
        match peer.peers.reserve_protocol_send(NodeId(2), &relay) {
            Ok(reservation) => occupied.push(reservation),
            Err(P2pSendError::Transport(TransportError::WouldBlock)) => break,
            Err(error) => panic!("unexpected reservation failure: {error}"),
        }
    }
    assert!(!occupied.is_empty());
    assert!(
        peer.peers.knows_protocol_payload(NodeId(2), &relay),
        "exact knowledge remains usable when ACK capacity is full"
    );
    drop(occupied);
    assert!(protocol_send_state_is_empty(&peer.peers, NodeId(2)));
    let first = peer.peers.reserve_protocol_send(NodeId(2), &relay).unwrap();
    let duplicate = peer.peers.reserve_protocol_send(NodeId(2), &relay).unwrap();
    let next_send = peer.protocol_send_variant(1);
    let next = peer
        .peers
        .reserve_protocol_send(NodeId(2), &next_send)
        .unwrap();
    let results = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            peer.peers.send_reserved_protocol(&first, &relay),
            peer.peers.send_reserved_protocol(&duplicate, &relay),
            peer.peers.send_reserved_protocol(&next, &next_send)
        )
    })
    .await
    .expect("skipped echoes must release FIFO turns without a wire ACK");
    assert!(!results.0.unwrap());
    assert!(!results.1.unwrap());
    assert!(results.2.unwrap());
    assert_eq!(
        *peer.received_protocol_ids.lock().unwrap(),
        vec![Hash32(next_send.message_id().0)]
    );
    drop((first, duplicate, next));
    assert!(protocol_send_state_is_empty(&peer.peers, NodeId(2)));
    peer.peers.fail_supervisor_for_test();
    assert!(!peer.peers.knows_protocol_payload(NodeId(2), &relay));
}

impl ProtocolCodec for TestCodec {
    fn sidecar_policy(
        &self,
        _: &ProtocolMessageCore,
        _: &[u8],
    ) -> std::result::Result<consensus_api::SidecarPolicy, CodecError> {
        Ok(if self.relay {
            consensus_api::SidecarPolicy::Omit
        } else {
            consensus_api::SidecarPolicy::FirstDeclaredBlock
        })
    }

    fn is_relay_payload(&self, kind: u16) -> bool {
        self.relay && kind == 1
    }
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
    ) -> std::result::Result<Vec<u8>, CodecError> {
        if kind == 1
            && (canonical_bytes == b"payload"
                || (canonical_bytes.len() == 8 && canonical_bytes.starts_with(b"payload")))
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
    ) -> std::result::Result<Vec<u8>, CodecError> {
        Ok(canonical_bytes.to_vec())
    }

    fn extract_native_proof_signers(
        &self,
        kind: u16,
        _canonical_bytes: &[u8],
    ) -> std::result::Result<Vec<NodeId>, CodecError> {
        Err(CodecError::UnknownProof { kind })
    }

    fn extract_object_refs(
        &self,
        _kind: u16,
        _canonical_bytes: &[u8],
    ) -> std::result::Result<Vec<ActionObjectRef>, CodecError> {
        Ok(Vec::new())
    }

    fn validate_message_projection(
        &self,
        core: &ProtocolMessageCore,
        canonical_payload: &[u8],
    ) -> std::result::Result<(), CodecError> {
        self.strict_decode_and_reencode_payload(core.payload_kind, canonical_payload)?;
        Ok(())
    }
}

pub(crate) struct Fixture {
    pub(crate) genesis: Arc<GenesisContext>,
    pub(crate) signing_a: Arc<Ed25519KeyPair>,
    signing_b: Arc<Ed25519KeyPair>,
    pub(crate) agreement_a: Arc<X25519Secret>,
    agreement_b: Arc<X25519Secret>,
}

pub(crate) fn fixture() -> Fixture {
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
    catalog.validate().expect("catalog");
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
    let initial_accounts: Vec<InitialAccount> = Vec::new();
    let mut genesis = GenesisCore {
        chain_id: committee.chain_id,
        membership_hash: membership_hash(&committee).expect("membership"),
        protocol_manifest_hash: protocol_manifest_hash(&manifest).expect("manifest"),
        initial_accounts,
        initial_state_root: Hash32::ZERO,
        consensus_critical_limits: limits,
    };
    genesis.initial_state_root = state_root(&genesis.initial_accounts).expect("root");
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

fn resources() -> ResourceLimits {
    ResourceLimits {
        network: crate::config::NetworkTuning::default(),
        execution_workers: None,
        runtime_workers: None,
        state_storage: crate::config::StateStorageLimits::default(),
        max_pending_transactions: 64,
        max_candidates_per_spend_key: 4,
        max_delivery_items_per_batch: 16,
        max_pending_protocol_sends_per_peer: 8,
        p2p_outbound_queue_bound: 32,
        p2p_inbound_connection_limit: 8,
        p2p_inbound_connection_limit_per_peer: 2,
        max_chain_items: 1_024,
        api_concurrency_limit: 8,
    }
}

fn prepared_transactions(fixture: &Fixture, count: usize) -> Vec<crate::gossip::GossipItem> {
    let limits = fixture.genesis.genesis.consensus_critical_limits.clone();
    let execution = ExecutionConfig {
        chain_id: fixture.genesis.genesis.chain_id,
        genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).expect("genesis hash"),
        epoch: fixture.genesis.manifest.epoch.0,
        max_tx_bytes: limits.max_tx_bytes,
        max_memo_bytes: limits.max_memo_bytes,
        max_transactions_per_block: limits.max_transactions_per_block,
        max_block_bytes: limits.max_block_bytes,
        max_tx_lifetime_blocks: limits.max_tx_lifetime_blocks,
    };
    let verifier = TransactionVerifier::new(execution, 1, count).expect("test verifier");
    let candidates = (0..count)
        .map(|index| {
            let marker = u8::try_from(index + 21).expect("small transaction marker");
            let key = Ed25519KeyPair::from_seed([marker; 32]).expect("transaction key");
            types::strict_encode(
                &key.sign_transfer(UnsignedTransfer {
                    chain_id: fixture.genesis.genesis.chain_id,
                    sender_public_key: key.public_key(),
                    recipient: Address32::new([marker.wrapping_add(64); 32]),
                    amount: Amount::new(1),
                    nonce: Nonce::new(0),
                    valid_until_height: 10,
                    memo: vec![marker],
                })
                .expect("signed transaction"),
            )
            .expect("canonical transaction")
        })
        .collect::<Vec<_>>();
    let mut prepared = verifier
        .prepare_canonical_batch_with_limits(&candidates, count.max(1), 1 << 20)
        .expect("prepare transactions");
    prepared.sort_unstable_by_key(|transaction| transaction.tx_id());
    prepared.into_iter().map(Into::into).collect()
}

fn tls_identity(pki: &TestMtlsPki, index: usize) -> MtlsIdentityPem {
    let identity = pki.identity(index).expect("generated mTLS identity");
    MtlsIdentityPem {
        trust_anchor_pem: identity.trust_anchor_pem,
        certificate_chain_pem: identity.certificate_chain_pem,
        private_key_pem: identity.private_key_pem,
    }
}

#[derive(Clone, Copy)]
struct TestRemotePeer {
    node_id: NodeId,
    endpoint: SocketAddr,
    tls_leaf_sha256: Hash32,
}

fn peer_config(
    fixture: &Fixture,
    local_node_id: NodeId,
    signing_key: Arc<Ed25519KeyPair>,
    agreement_secret: Arc<X25519Secret>,
    identity: MtlsIdentityPem,
    remote: TestRemotePeer,
) -> Arc<PeerRuntimeConfig> {
    let local_tls_leaf_sha256 = identity.local_leaf_sha256().expect("local TLS leaf");
    let routes = BTreeMap::from([(
        remote.node_id,
        LoadedPeerRoute {
            node_id: remote.node_id,
            endpoint: remote.endpoint,
            tls_server_name: "localhost".to_owned(),
            tls_leaf_sha256: remote.tls_leaf_sha256,
        },
    )]);
    Arc::new(PeerRuntimeConfig {
        cpu_slots: Arc::new(runtime_transport::PeerCpuSlots::new(2)),
        local_node_id,
        genesis: Arc::clone(&fixture.genesis),
        signing_key,
        agreement_secret,
        local_tls_leaf_sha256,
        boot_id: BootId(
            [u8::try_from(local_node_id.0).expect("test node ID fits in one byte"); 32],
        ),
        connection_generation: AtomicU64::new(1),
        codec: Arc::new(TEST_CODEC),
        identity: Arc::new(identity),
        routes: Arc::new(routes),
        routes_by_tls_leaf: Arc::new(BTreeMap::from([(remote.tls_leaf_sha256, remote.node_id)])),
        transaction_batch_limits: TransactionBatchLimits {
            max_transactions: 32,
            max_transaction_bytes: 1 << 20,
        },
        max_frame_bytes: 128 * 1_024,
        outbound_queue_bound: 32,
        max_pending_protocol_sends_per_peer: 8,
        inbound_connection_limit_per_peer: 2,
        inbound_connections_per_peer: Mutex::new(BTreeMap::new()),
        startup_ignore: StartupIgnore::default(),
    })
}

struct MockRuntime {
    protocols: mpsc::Sender<AuthenticatedProtocol>,
    transactions: Option<mpsc::Sender<Vec<Vec<u8>>>>,
    return_transaction_results: Arc<AtomicBool>,
    sync_requests: mpsc::Sender<SyncObjectSelector>,
    sync_object: Option<AvailableObject>,
    sync_resolution_started: Option<mpsc::Sender<()>>,
    sync_resolution_release: Option<Arc<Notify>>,
    resolve_count: AtomicUsize,
}

#[async_trait]
impl NodeRuntimeIngress for MockRuntime {
    fn is_live(&self) -> bool {
        true
    }

    async fn submit_authenticated_protocol(&self, protocol: AuthenticatedProtocol) -> Result<()> {
        self.protocols
            .send(protocol)
            .await
            .context("mock protocol receiver closed")
    }

    async fn admit_remote(&self, candidates: Vec<Vec<u8>>) -> Result<Vec<TxGossipResult>> {
        let results = candidates
            .iter()
            .map(|candidate| TxGossipResult {
                tx_id: canonical_transaction_id(candidate).unwrap_or(TxId::ZERO),
                result_code: TxGossipResultCode::ADMITTED,
            })
            .collect::<Vec<_>>();
        if let Some(transactions) = &self.transactions {
            transactions
                .send(candidates)
                .await
                .context("mock transaction receiver closed")?;
        }
        if self.return_transaction_results.load(Ordering::Acquire) {
            Ok(results)
        } else {
            Ok(Vec::new())
        }
    }

    async fn resolve_peer_sync(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<Vec<AvailableObject>> {
        self.resolve_count.fetch_add(1, Ordering::Relaxed);
        self.sync_requests
            .send(selector)
            .await
            .context("mock sync request receiver closed")?;
        if let Some(started) = &self.sync_resolution_started {
            started
                .send(())
                .await
                .context("mock sync start receiver closed")?;
        }
        if let Some(release) = &self.sync_resolution_release {
            release.notified().await;
        }
        Ok(self.sync_object.clone().into_iter().collect())
    }
}

fn protocol_core(fixture: &Fixture) -> ProtocolMessageCore {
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
        recipient: None,
        payload_kind: 1,
        auth_kind: AuthKind::Ed25519,
        payload_hash: payload_hash(b"payload").expect("payload hash"),
    }
}

fn sync_scope(fixture: &Fixture, session_byte: u8) -> SyncScope {
    SyncScope {
        chain_id: fixture.genesis.genesis.chain_id,
        genesis_hash: crypto::genesis_hash(&fixture.genesis.genesis).expect("genesis hash"),
        protocol_id: fixture.genesis.manifest.protocol_id,
        epoch: fixture.genesis.manifest.epoch.0,
        membership_hash: fixture.genesis.genesis.membership_hash,
        requester: NodeId(1),
        responder: NodeId(2),
        sync_request_id: Hash32([51; 32]),
        sync_session_id: Hash32([session_byte; 32]),
    }
}

#[test]
fn large_legal_sync_manifest_fits_the_frame_bound_and_overlimits_are_rejected() {
    let mut fixture = fixture();
    let genesis = Arc::make_mut(&mut fixture.genesis);
    let limits = &mut genesis.genesis.consensus_critical_limits;
    limits.max_tx_bytes = 512;
    limits.max_transactions_per_block = 1;
    limits.max_block_bytes = 1_024;
    limits.max_protocol_payload_bytes = 65_536;
    limits.max_sync_chunk_bytes = 1_024;
    limits.max_sync_object_bytes = 65_536;
    limits.max_sync_session_bytes = 8 * 1_024 * 1_024;
    limits.max_recovery_manifest_entries = 4_096;
    crypto::validate_genesis_context(&fixture.genesis).expect("legal large-manifest genesis");
    let limits = &fixture.genesis.genesis.consensus_critical_limits;
    let (batch_limits, max_frame_bytes) = peer_frame_limits(limits).expect("P2P frame bound");
    assert_eq!(
        max_frame_bytes,
        sync_control_max_bytes(limits).unwrap() + FRAME_HEADROOM_BYTES
    );

    let manifest = types::SyncManifestCore {
        scope: sync_scope(&fixture, 0x34),
        selector: SyncObjectSelector::BlockAncestry {
            head_block_id: BlockId([0x35; 32]),
            stop_block_id_exclusive: None,
            max_blocks: limits.max_recovery_manifest_entries,
        },
        entries: (0..limits.max_recovery_manifest_entries)
            .map(|ordinal| {
                let mut object_id = [1; 32];
                object_id[..4].copy_from_slice(&ordinal.to_le_bytes());
                types::SyncObjectManifestEntry {
                    ordinal,
                    object_kind: types::SyncManifestObjectKind::Block,
                    object_id: Hash32(object_id),
                    total_bytes: 1_024,
                    chunk_size: 1_024,
                    chunk_count: 1,
                    full_hash: Hash32([0x36; 32]),
                }
            })
            .collect(),
    };
    let canonical = types::strict_encode(&manifest).expect("canonical manifest");
    let chunk_only_bound = 65_536 + FRAME_HEADROOM_BYTES;
    assert!(canonical.len() > chunk_only_bound);
    let outbound = runtime_transport::EstablishedHandshake {
        local_node_id: NodeId(2),
        remote_node_id: NodeId(1),
        session_id: types::SessionId([0x37; 32]),
    };
    let authenticator =
        runtime_transport::SyncAuthenticator::new(Arc::clone(&fixture.genesis), outbound)
            .expect("manifest sender");
    let body = authenticator
        .outbound_body(&SyncEvent::Manifest(manifest.clone()))
        .expect("encode the legal manifest");
    let (too_small, _receiver) = runtime_transport::peer_outbound_queue(
        outbound,
        runtime_transport::FrameLimits::from_genesis(&fixture.genesis, chunk_only_bound),
        4,
    )
    .expect("bounded queue");
    assert!(matches!(
        too_small.try_send(body.clone()),
        Err(TransportError::Limit("connection frame bytes"))
    ));
    let mut receiver = runtime_transport::EstablishedSession::new(
        Arc::clone(&fixture.genesis),
        runtime_transport::EstablishedHandshake {
            local_node_id: NodeId(1),
            remote_node_id: NodeId(2),
            ..outbound
        },
        SessionAuthenticator::new(
            Arc::clone(&fixture.genesis),
            NodeId(1),
            NodeId(2),
            Arc::clone(&fixture.signing_a),
            fixture.agreement_a.as_ref(),
        )
        .expect("manifest receiver authenticator"),
        batch_limits,
        max_frame_bytes,
    )
    .expect("manifest receiver");
    let (sender, mut frames) =
        runtime_transport::peer_outbound_queue(outbound, receiver.frame_limits(), 4)
            .expect("P2P-sized queue");
    sender
        .try_send(body)
        .expect("queue the complete manifest frame");
    let event = loop {
        let frame = frames
            .try_recv()
            .expect("frame dequeue")
            .expect("manifest fragment");
        if let Some(event) = receiver
            .accept_inbound(frame, &TEST_CODEC)
            .expect("authenticate manifest fragment")
        {
            break event;
        }
    };
    let InboundEvent::Sync(SyncEvent::Manifest(decoded)) = event else {
        panic!("expected manifest frame")
    };
    assert_eq!(decoded, manifest);

    let mut oversized = manifest;
    let mut extra = oversized.entries[0].clone();
    extra.ordinal = limits.max_recovery_manifest_entries;
    oversized.entries.push(extra);
    assert!(matches!(
        authenticator.outbound_body(&SyncEvent::Manifest(oversized)),
        Err(TransportError::Validation(
            types::ValidationError::LimitExceeded {
                field: "SyncManifestCore.entries",
                ..
            }
        ))
    ));
    let mut unrepresentable = limits.clone();
    unrepresentable.max_recovery_manifest_entries = u32::MAX;
    assert!(peer_frame_limits(&unrepresentable).is_err());
}

#[tokio::test]
async fn cancelling_a_sync_request_releases_its_pending_session() {
    let peer = slow_peer::PausedPeer::new().await;
    let mut fixture = fixture();
    fixture.genesis = Arc::clone(&peer.genesis);
    let peers = &peer.peers;
    let scope = sync_scope(&fixture, 0x35);
    let request = SyncRequestCore {
        scope: scope.clone(),
        selector: SyncObjectSelector::ProtocolObject {
            protocol_object_kind: 1,
            object_id: Hash32([0x36; 32]),
        },
        class: WorkClass::Normal,
        subject: WorkSubject::Block {
            block_id: BlockId([0x37; 32]),
        },
        authorization_digest: Hash32([0x38; 32]),
    };
    let mut pending = Box::pin(peers.request_sync(NodeId(2), request));
    tokio::select! {
        biased;
        _ = &mut pending => panic!("request must await a response"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(
        peers
            .inner
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
    drop(pending);
    assert!(
        peers
            .inner
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "cancellation must return the local SYNC session budget"
    );
}

#[test]
fn protocol_send_reservation_keeps_progress_headroom_and_shared_exact_ack() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers
        .configure_control_send_reserve(fixture.genesis.committee.members.len())
        .unwrap();
    assert_eq!(peers.max_pending_non_control_sends_per_peer(), 4);
    let mut chain_core = protocol_core(&fixture);
    chain_core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let chain = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&chain_core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let mut progress_core = protocol_core(&fixture);
    progress_core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Control,
        instance: 0,
        index: 0,
    };
    let progress = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&progress_core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();

    let chains = (0..4)
        .map(|_| {
            peers
                .reserve_protocol_send(NodeId(2), &chain)
                .expect("configured non-Control window")
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        peers.reserve_protocol_send(NodeId(2), &chain),
        Err(P2pSendError::Transport(TransportError::WouldBlock))
    ));
    let progress_reservations = (0..4)
        .map(|_| {
            peers
                .reserve_protocol_send(NodeId(2), &progress)
                .expect("reserved progress headroom")
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        peers.reserve_protocol_send(NodeId(2), &progress),
        Err(P2pSendError::Transport(TransportError::WouldBlock))
    ));

    let first = &chains[0].acknowledgement;
    let duplicate = &chains[1].acknowledgement;
    assert!(Arc::ptr_eq(
        &first.acknowledgement,
        &duplicate.acknowledgement
    ));
    first.acknowledgement.bind_registration(2);
    first.acknowledgement.bind_registration(1);
    first.acknowledgement.acknowledge(1, false);
    assert!(
        !first.is_acknowledged(),
        "a delayed old-session waiter cannot replace the reconnect binding"
    );
    first.acknowledgement.acknowledge(2, false);
    first.acknowledgement.acknowledge(2, false);
    assert!(
        first.is_acknowledged(),
        "duplicate acknowledgement is idempotent for the active SEND"
    );
    drop((chains, progress_reservations));
    assert!(
        peers
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
}

#[test]
fn zero_control_reserve_opens_the_full_exact_ack_window_to_normal_sends() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers.configure_control_send_reserve(0).unwrap();
    assert_eq!(peers.max_pending_non_control_sends_per_peer(), 8);
    let mut chain_core = protocol_core(&fixture);
    chain_core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let chain = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&chain_core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let reservations = (0..8)
        .map(|_| {
            peers
                .reserve_protocol_send(NodeId(2), &chain)
                .expect("ordinary exact-ACK window")
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        peers.reserve_protocol_send(NodeId(2), &chain),
        Err(P2pSendError::Transport(TransportError::WouldBlock))
    ));
    peers
        .configure_control_send_reserve(0)
        .expect("same factory policy is idempotent");
    assert!(peers.configure_control_send_reserve(4).is_err());
    drop(reservations);
}

#[test]
fn factory_reserve_must_leave_one_ordinary_exact_send_slot() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_protocol_sends_per_peer = fixture.genesis.manifest.expected_n;
    let peers = P2pHandle::new(&fixture.genesis, &constrained)
        .expect("construction does not guess a protocol Control reserve");
    let error = peers
        .configure_control_send_reserve(fixture.genesis.committee.members.len())
        .expect_err("factory reserve must leave ordinary exact-SEND capacity");
    assert!(error.to_string().contains("leaves no ordinary"));
}

#[test]
fn zero_control_reserve_accepts_a_one_slot_multi_validator_window() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_protocol_sends_per_peer = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained).unwrap();
    peers.configure_control_send_reserve(0).unwrap();
    assert_eq!(peers.max_pending_non_control_sends_per_peer(), 1);
}

#[test]
fn p2p_construction_rejects_a_zero_exact_send_window() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_protocol_sends_per_peer = 0;
    let error = P2pHandle::new(&fixture.genesis, &constrained)
        .expect_err("zero exact-SEND capacity is invalid");
    assert!(error.to_string().contains("must be positive"));
}

#[test]
fn single_node_protocol_window_of_one_needs_no_remote_progress_headroom() {
    let mut fixture = fixture();
    let genesis = Arc::make_mut(&mut fixture.genesis);
    genesis.committee.members.truncate(1);
    genesis.manifest.expected_n = 1;
    genesis.manifest.fault_bound_f = 0;
    genesis.genesis.membership_hash = membership_hash(&genesis.committee).unwrap();
    genesis.genesis.protocol_manifest_hash = protocol_manifest_hash(&genesis.manifest).unwrap();
    genesis
        .genesis
        .consensus_critical_limits
        .max_certificate_signers = 1;

    let mut constrained = resources();
    constrained.max_pending_protocol_sends_per_peer = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained)
        .expect("single-node runtime has no remote protocol progress to reserve");
    assert_eq!(peers.inner.max_pending_protocol_acks_per_peer, 1);
    assert_eq!(peers.max_pending_non_control_sends_per_peer(), 1);
    assert!(peers.is_ready());
}

#[tokio::test]
async fn stale_registration_cannot_rewind_the_protocol_write_cursor() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    let make_send = |index| {
        let mut core = protocol_core(&fixture);
        core.consensus_position.index = index;
        runtime_transport::CanonicalProtocolSend::new(
            types::strict_encode(&core).unwrap().into(),
            Arc::from(b"payload".as_slice()),
            &TEST_CODEC,
            4096,
        )
        .unwrap()
    };
    let first = peers
        .reserve_protocol_send(NodeId(2), &make_send(1))
        .unwrap();
    let second = peers
        .reserve_protocol_send(NodeId(2), &make_send(2))
        .unwrap();

    first.acquire_write_turn(2).await.admit();
    let current = first.acquire_write_turn(3).await;
    let mut stale = Box::pin(second.acquire_write_turn(2));
    tokio::select! {
        biased;
        _ = &mut stale => panic!("retired registration acquired a write turn"),
        () = std::future::ready(()) => {}
    }
    {
        let orders = peers
            .inner
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let order = orders.get(&NodeId(2)).expect("peer write order");
        assert_eq!(order.write_registration, Some(3));
        assert_eq!(order.write_sequence[0], Some(first.sequence));
        assert_eq!(
            order
                .entries
                .get(&first.sequence)
                .and_then(|entry| entry.writing_registration),
            Some(3)
        );
    }

    drop(stale);
    current.admit();
    second.acquire_write_turn(3).await.admit();
    let orders = peers
        .inner
        .protocol_write_order
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let order = orders.get(&NodeId(2)).expect("peer write order");
    assert_eq!(order.write_registration, Some(3));
    assert_eq!(order.write_sequence, [None; 2]);
}

#[tokio::test]
async fn priority_send_bypasses_a_blocked_data_write_turn_without_releasing_it() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    let make_send = |priority, index| {
        let mut core = protocol_core(&fixture);
        core.consensus_position.index = if priority { 0 } else { index };
        core.consensus_position.position_kind = if priority {
            ConsensusPositionKind::Control
        } else {
            ConsensusPositionKind::Slot
        };
        runtime_transport::CanonicalProtocolSend::new(
            types::strict_encode(&core).unwrap().into(),
            Arc::from(b"payload".as_slice()),
            &TEST_CODEC,
            4096,
        )
        .unwrap()
    };
    let data = peers
        .reserve_protocol_send(NodeId(2), &make_send(false, 1))
        .unwrap();
    let later_data = peers
        .reserve_protocol_send(NodeId(2), &make_send(false, 2))
        .unwrap();
    let priority = peers
        .reserve_protocol_send(NodeId(2), &make_send(true, 3))
        .unwrap();
    let held_data = data.acquire_write_turn(1).await;
    tokio::time::timeout(Duration::from_secs(1), priority.acquire_write_turn(1))
        .await
        .expect("priority is independent of blocked data queue")
        .admit();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), later_data.acquire_write_turn(1))
            .await
            .is_err()
    );
    held_data.admit();
    later_data.acquire_write_turn(1).await.admit();
}

#[test]
fn gossip_window_never_exceeds_the_transport_receive_capacity() {
    let fixture = fixture();
    let mut config = resources();
    config.p2p_outbound_queue_bound = 64;
    config.network.gossip_window = std::num::NonZeroUsize::new(64).unwrap();
    let peers = P2pHandle::new(&fixture.genesis, &config).unwrap();
    assert_eq!(
        peers.inner.gossip_window,
        runtime_transport::MAX_TRANSACTION_GOSSIP_WINDOW
    );
}

#[test]
fn gossip_window_accepts_out_of_order_results_and_retries_only_retired_session_flights() {
    let fixture = fixture();
    let mut config = resources();
    config.network.gossip_window = std::num::NonZeroUsize::new(3).unwrap();
    let peers = P2pHandle::new(&fixture.genesis, &config).unwrap();
    let peer = NodeId(2);
    peers.register_gossip_targets([peer]).unwrap();
    let transactions = prepared_transactions(&fixture, 3);
    let mut now = gossip_now();
    for (sequence, transaction) in transactions.iter().enumerate() {
        peers.gossip(std::slice::from_ref(transaction)).unwrap();
        now = gossip_now() + GOSSIP_FLUSH_INTERVAL;
        peers
            .drive_gossip_peer_with_completion_at(peer, now, |batch| {
                assert_eq!(batch.sequence, sequence as u64);
                Ok(GossipWriteCompletion::Manual {
                    written: Arc::new(AtomicBool::new(true)),
                    registration: if sequence == 2 { 2 } else { 1 },
                })
            })
            .unwrap();
    }
    let slot = peers.gossip_flight_slot(peer);
    assert_eq!(slot.lock().unwrap().len(), 3);
    let result = TxGossipResult {
        tx_id: transactions[1].tx_id(),
        result_code: TxGossipResultCode::ADMITTED,
    };
    assert_eq!(
        peers.accept_gossip_results_for_registration(
            peer,
            std::slice::from_ref(&result),
            now,
            Some(2)
        ),
        GossipResultOutcome::Ignored
    );
    assert_eq!(
        peers.accept_gossip_results_for_registration(peer, &[result], now, Some(1)),
        GossipResultOutcome::Delivered
    );
    assert_eq!(slot.lock().unwrap().len(), 2);
    peers.retry_session_gossip(peer, 1);
    assert_eq!(
        slot.lock().unwrap().keys().copied().collect::<Vec<_>>(),
        vec![2]
    );
    peers
        .drive_gossip_peer_with_at(peer, now, |batch| {
            assert_eq!(batch.sequence, 0);
            Ok(())
        })
        .unwrap();
    assert_eq!(slot.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn protocol_send_capacity_waits_for_an_exact_reservation_release() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers
        .configure_control_send_reserve(fixture.genesis.committee.members.len())
        .unwrap();
    let mut core = protocol_core(&fixture);
    core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let mut reservations = (0..4)
        .map(|_| peers.reserve_protocol_send(NodeId(2), &send).unwrap())
        .collect::<Vec<_>>();
    let waiter = tokio::spawn({
        let peers = peers.clone();
        async move { peers.wait_protocol_send_capacity(NodeId(2), false).await }
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    drop(reservations.pop());
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("capacity waiter did not observe reservation release")
        .expect("capacity waiter task")
        .expect("protocol SEND capacity");
}

#[tokio::test]
async fn protocol_send_capacity_wait_observes_supervisor_stop() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers
        .configure_control_send_reserve(fixture.genesis.committee.members.len())
        .unwrap();
    let mut core = protocol_core(&fixture);
    core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let _reservations = (0..4)
        .map(|_| peers.reserve_protocol_send(NodeId(2), &send).unwrap())
        .collect::<Vec<_>>();
    let waiter = tokio::spawn({
        let peers = peers.clone();
        async move { peers.wait_protocol_send_capacity(NodeId(2), false).await }
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());

    peers.fail_supervisor_for_test();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("capacity waiter ignored supervisor stop")
            .expect("capacity waiter task"),
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
}

#[tokio::test]
async fn protocol_send_capacity_release_only_notifies_the_affected_peer() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers
        .configure_control_send_reserve(fixture.genesis.committee.members.len())
        .unwrap();
    let mut core = protocol_core(&fixture);
    core.consensus_position = ConsensusPosition {
        position_kind: ConsensusPositionKind::Chain,
        instance: 0,
        index: 0,
    };
    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&core).unwrap().into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let mut peer_two = (0..4)
        .map(|_| peers.reserve_protocol_send(NodeId(2), &send).unwrap())
        .collect::<Vec<_>>();
    let mut peer_three = (0..4)
        .map(|_| peers.reserve_protocol_send(NodeId(3), &send).unwrap())
        .collect::<Vec<_>>();
    let (peer_two_changed, peer_three_changed) = {
        let orders = peers
            .inner
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            Arc::clone(&orders.get(&NodeId(2)).unwrap().capacity_changed),
            Arc::clone(&orders.get(&NodeId(3)).unwrap().capacity_changed),
        )
    };
    let peer_two_notified = peer_two_changed.notified();
    let peer_three_notified = peer_three_changed.notified();
    tokio::pin!(peer_two_notified);
    tokio::pin!(peer_three_notified);
    peer_two_notified.as_mut().enable();
    peer_three_notified.as_mut().enable();

    drop(peer_two.pop());
    tokio::time::timeout(Duration::from_secs(1), peer_two_notified.as_mut())
        .await
        .expect("peer two capacity release notification");
    assert!(
        tokio::time::timeout(Duration::from_millis(10), peer_three_notified.as_mut())
            .await
            .is_err(),
        "peer two release woke peer three capacity waiters"
    );

    drop(peer_three.pop());
    tokio::time::timeout(Duration::from_secs(1), peer_three_notified.as_mut())
        .await
        .expect("peer three capacity release notification");
}

#[tokio::test(start_paused = true)]
async fn protocol_send_cancellation_and_supervisor_stop_release_ack_capacity() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&protocol_core(&fixture))
            .unwrap()
            .into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let message_id = Hash32(send.message_id().0);
    let mut pending = Box::pin(peers.send_protocol(NodeId(2), &send));
    tokio::select! {
        biased;
        result = &mut pending => panic!("missing session must not complete immediately: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert!(
        peers
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&(NodeId(2), message_id))
    );
    drop(pending);
    assert!(
        peers
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "cancelled SEND must release its acknowledgement slot"
    );
    assert!(
        peers
            .inner
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&NodeId(2))
            .is_none_or(|order| order.entries.is_empty()),
        "cancelled SEND must release its FIFO reservation"
    );

    let pending = peers.send_protocol(NodeId(2), &send);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        result = &mut pending => panic!("missing session must remain pending: {result:?}"),
        () = std::future::ready(()) => {}
    }
    peers.fail_supervisor_for_test();
    assert!(matches!(
        pending.await,
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
    assert!(
        peers
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "supervisor failure before queue ownership must release its acknowledgement slot"
    );
    assert!(
        peers
            .inner
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&NodeId(2))
            .is_none_or(|order| order.entries.is_empty()),
        "supervisor cancellation must release its FIFO reservation"
    );
}

fn fill_paused_peer_priority_queue(peer: &slow_peer::PausedPeer) {
    for nonce in 0_u64..128 {
        match peer
            .sender
            .try_send_control(&ControlEvent::Ping(Ping { nonce }))
        {
            Ok(()) => {}
            Err(TransportError::QueueFull) => return,
            Err(error) => panic!("failed to fill paused peer priority queue: {error}"),
        }
    }
    panic!("paused peer priority queue did not reach its configured bound");
}

fn protocol_write_state(peers: &P2pHandle, peer: NodeId) -> Option<(Option<u64>, bool)> {
    peers
        .inner
        .protocol_write_order
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&peer)
        .and_then(|order| {
            order.entries.values().next().map(|entry| {
                (
                    order.write_registration,
                    entry.writing_registration.is_some(),
                )
            })
        })
}

fn protocol_send_state_is_empty(peers: &P2pHandle, peer: NodeId) -> bool {
    let ack_empty = peers
        .inner
        .pending_protocol_acks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .all(|(pending_peer, _)| *pending_peer != peer);
    let order_empty = peers
        .inner
        .protocol_write_order
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&peer)
        .is_none_or(|order| order.entries.is_empty());
    ack_empty && order_empty
}

#[tokio::test]
async fn full_protocol_queue_observes_supervisor_stop_and_releases_fifo_turn() {
    let peer = slow_peer::PausedPeer::new().await;
    fill_paused_peer_priority_queue(&peer);
    let send = peer.protocol_send();
    let peers = peer.peers.clone();
    let task = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !protocol_write_state(&peers, NodeId(2)).is_some_and(|(_, writing)| writing) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SEND did not block while owning the full-queue write turn");
    peers.fail_supervisor_for_test();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("full-queue SEND ignored supervisor stop")
            .expect("full-queue SEND task"),
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
}

#[tokio::test]
async fn duplicate_ack_interrupts_a_send_blocked_on_protocol_queue_capacity() {
    let peer = slow_peer::PausedPeer::new().await;
    fill_paused_peer_priority_queue(&peer);
    let send = peer.protocol_send();
    let message_id = Hash32(send.message_id().0);
    let peers = peer.peers.clone();
    let task = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !protocol_write_state(&peers, NodeId(2)).is_some_and(|(_, writing)| writing) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SEND did not block on the full protocol queue");
    peers.accept_protocol_ack(NodeId(2), peer.sender.session_id(), message_id, false);
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("duplicate ACK did not interrupt queue reservation")
        .expect("duplicate-ACK SEND task")
        .expect("duplicate ACK must complete the shared exact SEND");
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
    assert_eq!(peer.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn paused_protocol_writer_observes_supervisor_stop_after_queue_admission() {
    let peer = slow_peer::PausedPeer::new().await;
    let send = peer.protocol_send();
    let peers = peer.peers.clone();
    let task = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !protocol_write_state(&peers, NodeId(2))
            .is_some_and(|(registration, writing)| registration.is_some() && !writing)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SEND did not enter the paused authenticated writer");
    peers.fail_supervisor_for_test();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("paused-writer SEND ignored supervisor stop")
            .expect("paused-writer SEND task"),
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
}

#[tokio::test]
async fn written_protocol_ack_wait_observes_supervisor_stop() {
    let mut peer = slow_peer::PausedPeer::with_blocked_ack().await;
    let send = peer.protocol_send();
    let peers = peer.peers.clone();
    let task = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    peer.resume();
    tokio::time::timeout(Duration::from_secs(1), async {
        while peer.blocked_ack_entries() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("written SEND did not reach its blocked ACK wait");
    peers.fail_supervisor_for_test();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("written SEND ignored supervisor stop")
            .expect("written SEND task"),
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
    peer.release_acks(1);
}

#[tokio::test]
async fn debug_startup_filter_forwards_ack_and_releases_exact_send_ownership() {
    let mut peer = slow_peer::PausedPeer::with_debug_startup_ignore().await;
    assert!(
        peer.startup_ignore_is_active(),
        "test ACK must arrive inside the active startup filter window"
    );
    let send = peer.protocol_send();
    let peers = peer.peers.clone();
    let sending = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    peer.resume();
    tokio::time::timeout(Duration::from_secs(2), sending)
        .await
        .expect("startup-filtered ACK stranded exact SEND ownership")
        .expect("protocol SEND task")
        .expect("protocol SEND completion");
    assert_eq!(peer.received.load(Ordering::Acquire), 1);
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
}

#[tokio::test]
async fn refused_protocol_frame_retries_at_fifo_tail_on_the_same_session() {
    let mut peer = slow_peer::PausedPeer::with_retrying_ingress().await;
    let peers = peer.peers.clone();
    let first = peer.protocol_send();
    let first_id = Hash32(first.message_id().0);
    let next = peer.protocol_send_variant(1);
    let next_id = Hash32(next.message_id().0);
    let first_reservation = peers.reserve_protocol_send(NodeId(2), &first).unwrap();
    let duplicate = peers.reserve_protocol_send(NodeId(2), &first).unwrap();
    let next_reservation = peers.reserve_protocol_send(NodeId(2), &next).unwrap();
    let session = peer.sender.session_id();
    peer.resume();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            peers.send_reserved_protocol(&first_reservation, &first),
        )
        .await
        .expect("retry feedback must release the sender"),
        Err(P2pSendError::RemoteBackpressured(NodeId(2)))
    ));
    drop(first_reservation);
    let retry = peers.reserve_protocol_send(NodeId(2), &first).unwrap();
    assert!(!Arc::ptr_eq(
        &duplicate.acknowledgement.acknowledgement,
        &retry.acknowledgement.acknowledgement,
    ));
    drop(duplicate);
    tokio::time::timeout(Duration::from_secs(2), async {
        let (next_result, retry_result) = tokio::join!(
            peers.send_reserved_protocol(&next_reservation, &next),
            peers.send_reserved_protocol(&retry, &first),
        );
        next_result.unwrap();
        retry_result.unwrap();
    })
    .await
    .expect("a refused frame must not block subsequent input");
    assert_eq!(peer.sender.session_id(), session);
    assert_eq!(peers.sender(NodeId(2)).unwrap().session_id(), session);
    assert_eq!(
        *peer.received_protocol_ids.lock().unwrap(),
        vec![first_id, next_id, first_id],
        "retry must preserve the exact original message after the queued dependency"
    );
    drop((retry, next_reservation));
    assert!(protocol_send_state_is_empty(&peers, NodeId(2)));
}

#[tokio::test]
async fn unacknowledged_protocol_send_reconnects_and_rejects_stale_session_ack() {
    let old_peer = slow_peer::PausedPeer::new().await;
    let mut replacement = slow_peer::PausedPeer::new().await;
    let peers = old_peer.peers.clone();
    let send = old_peer.protocol_send();
    let message_id = Hash32(send.message_id().0);
    let old_session_id = old_peer.sender.session_id();
    let sending = {
        let peers = peers.clone();
        let send = send.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if peers
                .inner
                .pending_protocol_acks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&(NodeId(2), message_id))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("protocol ACK reservation");

    drop(old_peer);
    tokio::time::timeout(Duration::from_secs(1), async {
        while peers.registered_sender(NodeId(2)).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old session removal");
    peers
        .install(NodeId(2), replacement.sender.clone(), || {})
        .expect("replacement session registration");

    peers.accept_protocol_ack(NodeId(2), old_session_id, message_id, true);
    tokio::task::yield_now().await;
    assert!(
        !sending.is_finished(),
        "an ACK from the retired session must not complete the resend"
    );

    replacement.resume();
    tokio::time::timeout(Duration::from_secs(2), async {
        while replacement.received.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("exact protocol resend reached replacement session");
    peers.accept_protocol_ack(
        NodeId(2),
        replacement.sender.session_id(),
        message_id,
        false,
    );
    tokio::time::timeout(Duration::from_secs(1), sending)
        .await
        .expect("replacement admission ACK timeout")
        .expect("protocol send task")
        .expect("protocol send completion");
    assert!(
        peers
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "completed resend must release its bounded ACK slot"
    );
}

#[tokio::test]
async fn replacement_installed_before_old_close_is_observed_resends_without_a_notification() {
    let mut old_peer = slow_peer::PausedPeer::with_blocked_ack().await;
    let peers = old_peer.peers.clone();
    let send = old_peer.protocol_send();
    let expected = Hash32(send.message_id().0);
    let (old_registration, _) = peers
        .registered_sender(NodeId(2))
        .expect("old session registration");
    old_peer.resume();
    let sending = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while old_peer.blocked_ack_entries() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old session did not write before its ACK was blocked");

    let mut replacement = slow_peer::PausedPeer::with_ack_target(peers.clone()).await;
    peers.remove(NodeId(2), old_registration);
    peers
        .install(NodeId(2), replacement.sender.clone(), || {})
        .expect("replacement installed before old receipt close");
    // Closing the retired transport after the replacement notification has
    // already fired reproduces the lost-notification ordering exactly.
    drop(old_peer);

    replacement.resume();
    tokio::time::timeout(Duration::from_secs(2), sending)
        .await
        .expect("replacement resend waited for a notification that already fired")
        .expect("replacement SEND task")
        .expect("replacement SEND completion");
    assert_eq!(
        *replacement
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![expected]
    );
}

#[tokio::test]
async fn admitted_send_without_ack_reconnects_and_resends_over_the_replacement_tls_session() {
    let mut old_peer = slow_peer::PausedPeer::with_rejected_ingress().await;
    let peers = old_peer.peers.clone();
    let send = old_peer.protocol_send();
    let expected = Hash32(send.message_id().0);
    old_peer.resume();
    let sending = {
        let peers = peers.clone();
        tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let admitted = old_peer
                .received_protocol_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice()
                == [expected];
            if admitted && peers.registered_sender(NodeId(2)).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old session did not close after losing its admission ACK");
    assert!(!sending.is_finished());

    let mut replacement = slow_peer::PausedPeer::with_ack_target(peers.clone()).await;
    peers
        .install(NodeId(2), replacement.sender.clone(), || {})
        .expect("replacement session registration");
    replacement.resume();
    tokio::time::timeout(Duration::from_secs(2), sending)
        .await
        .expect("replacement admission ACK timeout")
        .expect("replacement SEND task")
        .expect("replacement SEND completion");
    assert_eq!(
        *replacement
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![expected]
    );
}

#[tokio::test]
async fn same_peer_protocol_pipeline_preserves_fifo_without_waiting_for_ack_rtt() {
    let mut peer = slow_peer::PausedPeer::with_blocked_ack().await;
    let mut tasks = Vec::new();
    let mut expected = Vec::new();
    let mut sends = Vec::new();
    for marker in 1..=8 {
        let send = peer.protocol_send_variant(marker);
        expected.push(Hash32(send.message_id().0));
        let reservation = peer
            .peers
            .reserve_protocol_send(NodeId(2), &send)
            .expect("same-peer FIFO reservation");
        sends.push((send, reservation));
    }
    peer.resume();
    // Start the futures in reverse order: frame FIFO must come from the
    // synchronous reservations, never from Tokio's task scheduling order.
    for (send, reservation) in sends.into_iter().rev() {
        let peers = peer.peers.clone();
        tasks.push(tokio::spawn(async move {
            peers.send_reserved_protocol(&reservation, &send).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            < expected.len()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("same-peer frames did not pipeline before the first ACK");
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer.blocked_ack_entries() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first ACK did not reach its deliberate barrier");
    assert_eq!(
        *peer
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        expected,
        "authenticated writer reordered caller FIFO reservations"
    );
    assert_eq!(peer.blocked_ack_entries(), 1);
    assert!(tasks.iter().all(|task| !task.is_finished()));
    peer.release_acks(expected.len());
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("same-peer SEND ACK timeout")
            .expect("same-peer SEND task")
            .expect("same-peer SEND completion");
    }
    assert_eq!(
        *peer
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        expected
    );
}

#[tokio::test]
async fn slow_host_ingress_does_not_resend_on_the_live_authenticated_session() {
    let mut peer = slow_peer::PausedPeer::with_blocked_ingress().await;
    let send = peer.protocol_send();
    let expected = Hash32(send.message_id().0);
    peer.resume();
    let peers = peer.peers.clone();
    let task = tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while peer.ingress_entries() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("protocol reached slow host ingress");

    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(peer.ingress_entries(), 1);
    assert!(
        !task.is_finished(),
        "SEND completed before host admission ACK"
    );

    peer.release_ingress(8);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("slow ingress ACK timeout")
        .expect("slow ingress SEND task")
        .expect("slow ingress SEND completion");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        peer.ingress_entries(),
        1,
        "live session retransmitted the SEND"
    );
    assert_eq!(
        *peer
            .received_protocol_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![expected]
    );
}

#[tokio::test]
async fn slow_session_writer_keeps_the_exact_send_owned_past_five_seconds() {
    let mut peer = slow_peer::PausedPeer::new().await;
    let send = peer.protocol_send();
    let peers = peer.peers.clone();
    let mut task = tokio::spawn(async move { peers.send_protocol(NodeId(2), &send).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(5_200), &mut task)
            .await
            .is_err(),
        "SEND failed before the live session writer resolved its frame"
    );
    assert!(peer.sender.is_ready());
    peer.resume();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("slow writer completion timeout")
        .expect("slow writer SEND task")
        .expect("slow writer SEND completion");
}

#[tokio::test(start_paused = true)]
async fn sync_timeout_tracks_idle_progress_and_separates_local_validation() {
    let (completion, receiver) = oneshot::channel();
    let progress = Arc::new(Notify::new());
    let waiter = tokio::spawn(await_sync_completion(
        receiver,
        Arc::clone(&progress),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
        Duration::from_secs(10),
        Duration::from_secs(30),
    ));
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(9)).await;
    progress.notify_one();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(completion.send(Err("remote marker".to_owned())).is_ok());

    let result = waiter.await.expect("sync waiter");
    let Err(error) = result else {
        panic!("remote marker is an expected terminal response")
    };
    assert!(error.to_string().contains("remote marker"));

    let (completion, receiver) = oneshot::channel();
    let progress = Arc::new(Notify::new());
    let validation_started = Arc::new(AtomicBool::new(false));
    let network_deadline = Arc::new(Mutex::new(Some(
        tokio::time::Instant::now() + Duration::from_secs(11),
    )));
    let waiter = tokio::spawn(await_sync_completion(
        receiver,
        Arc::clone(&progress),
        Arc::clone(&validation_started),
        network_deadline,
        Duration::from_secs(10),
        Duration::from_secs(30),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(9)).await;
    validation_started.store(true, Ordering::Release);
    progress.notify_one();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(20)).await;
    assert!(completion.send(Err("validated marker".to_owned())).is_ok());
    let result = waiter.await.expect("validation waiter");
    let Err(error) = result else {
        panic!("validated marker is an expected terminal response")
    };
    assert!(error.to_string().contains("validated marker"));

    let (_completion, receiver) = oneshot::channel();
    let waiter = tokio::spawn(await_sync_completion(
        receiver,
        Arc::new(Notify::new()),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
        Duration::from_secs(10),
        Duration::from_secs(30),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(11)).await;
    let result = waiter.await.expect("idle sync waiter");
    let Err(error) = result else {
        panic!("idle sync must time out")
    };
    assert!(error.to_string().contains("made no progress"));

    let (_completion, receiver) = oneshot::channel();
    let progress = Arc::new(Notify::new());
    let hard_deadline = Arc::new(Mutex::new(Some(
        tokio::time::Instant::now() + Duration::from_secs(25),
    )));
    let waiter = tokio::spawn(await_sync_completion(
        receiver,
        Arc::clone(&progress),
        Arc::new(AtomicBool::new(false)),
        hard_deadline,
        Duration::from_secs(10),
        Duration::from_secs(30),
    ));
    tokio::task::yield_now().await;
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(9)).await;
        progress.notify_one();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(8)).await;
    let result = waiter.await.expect("slow-drip waiter");
    let Err(error) = result else {
        panic!("slow progress must not extend the hard receive deadline")
    };
    assert!(error.to_string().contains("receive deadline exceeded"));
}

#[tokio::test(start_paused = true)]
async fn outbound_materialization_timeout_releases_worker_and_byte_budgets() {
    let peer_two = slow_peer::PausedPeer::new().await;
    let peer_three = slow_peer::PausedPeer::with_remote(NodeId(3)).await;
    let mut fixture = fixture();
    fixture.genesis = Arc::clone(&peer_two.genesis);
    assert_eq!(peer_two.genesis, peer_three.genesis);
    let peers = peer_two.peers.clone();
    peers
        .install(NodeId(3), peer_three.sender.clone(), || {})
        .expect("register the second authenticated peer");
    let (protocols, _protocol_rx) = mpsc::channel(1);
    let (sync_requests, _sync_request_rx) = mpsc::channel(2);
    let (resolution_started, mut resolution_started_rx) = mpsc::channel(2);
    let resolution_release = Arc::new(Notify::new());
    let runtime: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests,
        sync_object: None,
        sync_resolution_started: Some(resolution_started),
        sync_resolution_release: Some(Arc::clone(&resolution_release)),
        resolve_count: AtomicUsize::new(0),
    });
    let ingress = NodePeerIngress {
        runtime,
        peers: peers.clone(),
    };
    let mut scope = sync_scope(&fixture, 0x4a);
    scope.requester = NodeId(2);
    scope.responder = NodeId(1);
    let request = SyncRequestCore {
        scope,
        selector: SyncObjectSelector::ProtocolObject {
            protocol_object_kind: 1,
            object_id: Hash32([0x4b; 32]),
        },
        class: WorkClass::Normal,
        subject: WorkSubject::Block {
            block_id: BlockId([0x4c; 32]),
        },
        authorization_digest: Hash32([0x4d; 32]),
    };
    let mut second_request = request.clone();
    second_request.scope.requester = NodeId(3);
    second_request.scope.sync_request_id = Hash32([0x4e; 32]);
    second_request.scope.sync_session_id = Hash32([0x4f; 32]);

    ingress
        .accept(
            NodeId(2),
            SessionId([2; 32]),
            InboundEvent::Sync(SyncEvent::Request(request)),
        )
        .await
        .expect("spawn bounded responder");
    ingress
        .accept(
            NodeId(3),
            SessionId([3; 32]),
            InboundEvent::Sync(SyncEvent::Request(second_request)),
        )
        .await
        .expect("spawn second bounded responder");
    for _ in 0..2 {
        resolution_started_rx
            .recv()
            .await
            .expect("local resolution started");
    }
    let per_session = fixture
        .genesis
        .genesis
        .consensus_critical_limits
        .max_sync_session_bytes;
    assert_eq!(
        peers.inner.outbound_sync_byte_budget.reserved_bytes(),
        per_session * 2
    );
    assert_eq!(peers.inner.sync_response_workers.available_permits(), 1);
    for peer in [NodeId(2), NodeId(3)] {
        assert!(peers.try_acquire_sync_response(peer).is_none());
    }

    tokio::time::advance(SYNC_VALIDATION_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..100 {
        if peers.inner.outbound_sync_byte_budget.reserved_bytes() == 0
            && peers.inner.sync_response_workers.available_permits() == 3
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(peers.inner.outbound_sync_byte_budget.reserved_bytes(), 0);
    assert_eq!(peers.inner.sync_response_workers.available_permits(), 3);
    for peer in [NodeId(2), NodeId(3)] {
        assert!(peers.try_acquire_sync_response(peer).is_some());
    }
    let replacement = peers
        .try_reserve_outgoing_sync_bytes(NodeId(4))
        .expect("timed out local work releases capacity");
    drop(replacement);
}

#[tokio::test(start_paused = true)]
async fn timed_out_sync_write_keeps_bytes_charged_until_writer_completion() {
    let per_session = 1_024;
    let budget = Arc::new(SyncByteBudget::new(per_session).expect("test byte budget"));
    let lease = budget
        .try_reserve(NodeId(2), per_session)
        .expect("initial response lease");
    let (write_complete, write_waiter) = oneshot::channel::<()>();
    let holder = tokio::spawn(hold_sync_bytes_until_write(
        async move { write_waiter.await.map_err(|_| TransportError::QueueClosed) },
        tokio::time::Instant::now() + Duration::from_secs(10),
        lease,
    ));

    tokio::time::advance(Duration::from_secs(11)).await;
    let error = holder
        .await
        .expect("write deadline task")
        .expect_err("stalled writer must exceed its response deadline");
    assert!(error.to_string().contains("transfer deadline exceeded"));
    assert_eq!(budget.reserved_bytes(), per_session);
    assert!(
        budget.try_reserve(NodeId(3), per_session).is_none(),
        "queued response bytes must prevent budget reuse"
    );

    write_complete.send(()).expect("release stalled writer");
    for _ in 0..100 {
        if budget.reserved_bytes() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(budget.reserved_bytes(), 0);
    let replacement = budget
        .try_reserve(NodeId(3), per_session)
        .expect("writer completion releases response bytes");
    drop(replacement);
}

#[tokio::test]
async fn an_exited_p2p_task_marks_the_supervisor_unhealthy() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    assert!(peers.supervisor_alive());
    let waiting_peers = peers.clone();
    let stopped_a = tokio::spawn(async move {
        waiting_peers.wait_supervisor_stopped().await;
    });
    let waiting_peers = peers.clone();
    let stopped_b = tokio::spawn(async move {
        waiting_peers.wait_supervisor_stopped().await;
    });
    tokio::task::yield_now().await;

    drop(P2pTaskLiveness::new(peers.clone()));

    for stopped in [stopped_a, stopped_b] {
        tokio::time::timeout(Duration::from_secs(1), stopped)
            .await
            .expect("supervisor stop notification")
            .expect("supervisor waiter");
    }
    assert!(!peers.supervisor_alive());

    let explicit = P2pHandle::new(&fixture.genesis, &resources()).expect("test registry");
    explicit.fail_supervisor_for_test();
    assert!(!explicit.supervisor_alive());
}

#[test]
fn gossip_residency_is_capped_to_a_small_number_of_target_batches() {
    let fixture = fixture();
    let mut oversized = resources();
    oversized.max_pending_transactions = 10_000;
    let peers = P2pHandle::new(&fixture.genesis, &oversized).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");

    let capacity = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .enqueue_capacity(peer)
        .expect("known peer capacity");
    assert_eq!(
        capacity.items,
        usize::try_from(
            fixture
                .genesis
                .genesis
                .consensus_critical_limits
                .max_transactions_per_block
        )
        .expect("block item bound")
            * GOSSIP_RESIDENT_BATCHES_PER_PEER
    );
    assert_eq!(
        capacity.bytes,
        usize::try_from(
            fixture
                .genesis
                .genesis
                .consensus_critical_limits
                .max_block_bytes
        )
        .expect("block byte bound")
        .min(oversized.network.gossip_batch_bytes.get())
            * GOSSIP_RESIDENT_BATCHES_PER_PEER
    );
}

#[tokio::test(start_paused = true)]
async fn oversized_admission_batch_gossips_every_transaction_after_bounded_rescan() {
    let fixture = fixture();
    let mut limits = resources();
    limits.max_pending_transactions = 10_000;
    for count in [129, 130] {
        let peers = P2pHandle::new(&fixture.genesis, &limits).expect("registry");
        let peer = NodeId(2);
        peers.register_gossip_targets([peer]).expect("gossip peer");
        let pool = prepared_transactions(&fixture, count)
            .into_iter()
            .map(|transaction| (transaction.tx_id(), transaction))
            .collect::<BTreeMap<_, _>>();
        // The smallest ID is last, including beyond the resident-limit + 1
        // collection prefix when count is 130.
        let admitted = pool.values().rev().cloned().collect::<Vec<_>>();
        peers.gossip(&admitted).expect("admitted batch propagation");
        {
            let gossip = peers
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(gossip.held_items(peer), 128);
            assert_eq!(
                gossip
                    .retry_cursor(peer)
                    .expect("bounded rescan cursor")
                    .first_rejected,
                *pool.first_key_value().expect("nonempty pool").0
            );
        }

        let mut sent = BTreeSet::new();
        for _ in 0..count {
            peers
                .refill_gossip_cursor_with(peer, true, |first, max_items, max_bytes| {
                    let mut remaining = pool.range(first..);
                    let items = remaining
                        .by_ref()
                        .take(max_items)
                        .map(|(_, transaction)| transaction.clone())
                        .collect::<Vec<_>>();
                    assert!(
                        items
                            .iter()
                            .map(|transaction| transaction.canonical_len())
                            .sum::<usize>()
                            <= max_bytes
                    );
                    let next = remaining.next().map(|(tx_id, _)| *tx_id);
                    async move { Ok(Some(GossipRescanPage { items, next })) }
                })
                .await
                .expect("bounded pool rescan");
            tokio::time::advance(GOSSIP_FLUSH_INTERVAL).await;
            let now = gossip_now();
            let mut results = Vec::new();
            let outcome = peers
                .drive_gossip_peer_with_at(peer, now, |batch| {
                    for item in batch.items() {
                        sent.insert(item.tx_id());
                        results.push(TxGossipResult {
                            tx_id: item.tx_id(),
                            result_code: TxGossipResultCode::ADMITTED,
                        });
                    }
                    Ok(())
                })
                .expect("send resident or rescanned batch");
            if outcome == GossipDriveOutcome::Idle {
                break;
            }
            assert_eq!(outcome, GossipDriveOutcome::AwaitingAck);
            assert_eq!(
                peers.accept_gossip_results_at(peer, &results, now),
                GossipResultOutcome::Delivered
            );
        }
        assert_eq!(sent, pool.keys().copied().collect());
        let gossip = peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(gossip.held_items(peer), 0);
        assert_eq!(gossip.retry_cursor(peer), None);
    }
}

async fn wait_for_pair(a: &P2pHandle, b: &P2pHandle) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while a.established_peer_count() != 1 || b.established_peer_count() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("authenticated peer pair did not establish");
}

async fn wait_for_sync_response_budget(peers: &P2pHandle, remote: NodeId) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while peers.inner.outbound_sync_byte_budget.reserved_bytes() != 0
            || peers.try_acquire_sync_response(remote).is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("written response must release worker and byte budgets without terminal feedback");
}

#[tokio::test]
async fn one_tls_peer_cannot_hold_multiple_slow_dialhello_slots() {
    let fixture = fixture();
    let tls = generate_localhost_mtls_pki(2).expect("ephemeral two-node mTLS PKI");
    let server_identity = tls_identity(&tls, 0);
    let client_identity = tls_identity(&tls, 1);
    let client_leaf = Hash32(tls.leaves[1].leaf_sha256);
    let listener = MtlsFrameListener::bind(
        "127.0.0.1:0".parse().expect("localhost"),
        &server_identity,
        128 * 1_024,
    )
    .await
    .expect("mTLS listener");
    let endpoint = listener.local_addr().expect("listener address");
    let mut config = peer_config(
        &fixture,
        NodeId(2),
        Arc::clone(&fixture.signing_b),
        Arc::clone(&fixture.agreement_b),
        server_identity,
        TestRemotePeer {
            node_id: NodeId(1),
            endpoint,
            tls_leaf_sha256: client_leaf,
        },
    );
    Arc::get_mut(&mut config)
        .expect("unique test config")
        .inbound_connection_limit_per_peer = 1;
    let registry = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let (protocols, _protocol_rx) = mpsc::channel(1);
    let (sync_requests, _sync_request_rx) = mpsc::channel(1);
    let runtime: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests,
        sync_object: None,
        sync_resolution_started: None,
        sync_resolution_release: None,
        resolve_count: AtomicUsize::new(0),
    });
    let ingress: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
        runtime,
        peers: registry.clone(),
    });

    let (server_a, _client_a) = tokio::join!(
        listener.accept(HANDSHAKE_TIMEOUT),
        connect_mtls(
            endpoint,
            "localhost",
            &client_identity,
            128 * 1_024,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_TIMEOUT,
        ),
    );
    let (server_b, _client_b) = tokio::join!(
        listener.accept(HANDSHAKE_TIMEOUT),
        connect_mtls(
            endpoint,
            "localhost",
            &client_identity,
            128 * 1_024,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_TIMEOUT,
        ),
    );
    let first_config = Arc::clone(&config);
    let first_registry = registry.clone();
    let first_ingress = Arc::clone(&ingress);
    let first = tokio::spawn(async move {
        accept_authenticated_once(
            server_a.expect("first server TLS"),
            &first_config,
            &first_registry,
            first_ingress,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let occupied = config
                .inbound_connections_per_peer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&NodeId(1))
                .copied();
            if occupied == Some(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first slow DialHello occupied its peer slot");

    let error = tokio::time::timeout(
        Duration::from_secs(1),
        accept_authenticated_once(
            server_b.expect("second server TLS"),
            &config,
            &registry,
            Arc::clone(&ingress),
        ),
    )
    .await
    .expect("same-leaf connection must be rejected before waiting for DialHello")
    .expect_err("same TLS peer exceeded its early connection limit");
    assert!(error.to_string().contains("per-peer inbound"));

    first.abort();
    assert!(
        first
            .await
            .expect_err("slow DialHello task aborted")
            .is_cancelled()
    );
    assert!(
        config
            .inbound_connections_per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "cancelling the slow claim releases its early peer permit"
    );
}

#[tokio::test]
async fn out_of_direction_tls_peer_releases_minimum_capacity_before_dialhello() {
    let fixture = fixture();
    let tls = generate_localhost_mtls_pki(2).expect("ephemeral two-node mTLS PKI");
    let server_identity = tls_identity(&tls, 0);
    let client_identity = tls_identity(&tls, 1);
    let client_leaf = Hash32(tls.leaves[1].leaf_sha256);
    let listener = Arc::new(
        MtlsFrameListener::bind(
            "127.0.0.1:0".parse().expect("localhost"),
            &server_identity,
            128 * 1_024,
        )
        .await
        .expect("mTLS listener"),
    );
    let endpoint = listener.local_addr().expect("listener address");
    let config = peer_config(
        &fixture,
        NodeId(1),
        Arc::clone(&fixture.signing_a),
        Arc::clone(&fixture.agreement_a),
        server_identity,
        TestRemotePeer {
            node_id: NodeId(2),
            endpoint,
            tls_leaf_sha256: client_leaf,
        },
    );
    let registry = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let (protocols, _protocol_rx) = mpsc::channel(1);
    let (sync_requests, _sync_request_rx) = mpsc::channel(1);
    let runtime: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests,
        sync_object: None,
        sync_resolution_started: None,
        sync_resolution_release: None,
        resolve_count: AtomicUsize::new(0),
    });
    let ingress: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
        runtime,
        peers: registry.clone(),
    });
    let global_connections = Arc::new(Semaphore::new(1));
    let accept_task = tokio::spawn(accept_loop(
        Arc::clone(&listener),
        Arc::clone(&config),
        registry,
        ingress,
        Arc::clone(&global_connections),
    ));

    let _client_transport = connect_mtls(
        endpoint,
        "localhost",
        &client_identity,
        128 * 1_024,
        HANDSHAKE_TIMEOUT,
        HANDSHAKE_TIMEOUT,
    )
    .await
    .expect("authenticated client transport");
    tokio::time::timeout(Duration::from_secs(1), async {
        while global_connections.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("out-of-direction TLS peer must not wait for DialHello");
    assert!(
        config
            .inbound_connections_per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "out-of-direction TLS peer must not acquire a per-peer permit"
    );

    accept_task.abort();
    assert!(
        accept_task
            .await
            .expect_err("accept loop aborted")
            .is_cancelled()
    );
}

#[tokio::test]
async fn aborting_accept_loop_releases_owned_connection_tasks_and_permits() {
    let fixture = fixture();
    let tls = generate_localhost_mtls_pki(2).expect("ephemeral two-node mTLS PKI");
    let server_identity = tls_identity(&tls, 0);
    let client_identity = tls_identity(&tls, 1);
    let client_leaf = Hash32(tls.leaves[1].leaf_sha256);
    let listener = Arc::new(
        MtlsFrameListener::bind(
            "127.0.0.1:0".parse().expect("localhost"),
            &server_identity,
            128 * 1_024,
        )
        .await
        .expect("mTLS listener"),
    );
    let endpoint = listener.local_addr().expect("listener address");
    let config = peer_config(
        &fixture,
        NodeId(2),
        Arc::clone(&fixture.signing_b),
        Arc::clone(&fixture.agreement_b),
        server_identity,
        TestRemotePeer {
            node_id: NodeId(1),
            endpoint,
            tls_leaf_sha256: client_leaf,
        },
    );
    let registry = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let (protocols, _protocol_rx) = mpsc::channel(1);
    let (sync_requests, _sync_request_rx) = mpsc::channel(1);
    let runtime: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests,
        sync_object: None,
        sync_resolution_started: None,
        sync_resolution_release: None,
        resolve_count: AtomicUsize::new(0),
    });
    let ingress: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
        runtime,
        peers: registry.clone(),
    });
    let global_connections = Arc::new(Semaphore::new(1));
    let accept_task = tokio::spawn(accept_loop(
        Arc::clone(&listener),
        Arc::clone(&config),
        registry.clone(),
        ingress,
        Arc::clone(&global_connections),
    ));

    let _client_transport = connect_mtls(
        endpoint,
        "localhost",
        &client_identity,
        128 * 1_024,
        HANDSHAKE_TIMEOUT,
        HANDSHAKE_TIMEOUT,
    )
    .await
    .expect("authenticated client transport");
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let per_peer = config
                .inbound_connections_per_peer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&NodeId(1))
                .copied();
            if global_connections.available_permits() == 0 && per_peer == Some(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("inbound child acquired both connection permits");

    accept_task.abort();
    assert!(
        accept_task
            .await
            .expect_err("accept loop aborted")
            .is_cancelled()
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let per_peer_empty = config
                .inbound_connections_per_peer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty();
            if global_connections.available_permits() == 1 && per_peer_empty {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("owned inbound child released both permits");
    assert_eq!(registry.established_peer_count(), 0);
}

#[tokio::test]
async fn two_node_mtls_bridge_routes_protocol_and_complete_sync_round_trip() {
    let fixture = fixture();
    let resources = resources();
    let peer_a = P2pHandle::new(&fixture.genesis, &resources).expect("peer a registry");
    let peer_b = P2pHandle::new(&fixture.genesis, &resources).expect("peer b registry");
    let tls = generate_localhost_mtls_pki(2).expect("ephemeral two-node mTLS PKI");
    let identity_a = tls_identity(&tls, 0);
    let identity_b = tls_identity(&tls, 1);
    let tls_leaf_a = Hash32(tls.leaves[0].leaf_sha256);
    let tls_leaf_b = Hash32(tls.leaves[1].leaf_sha256);
    let listener = Arc::new(
        MtlsFrameListener::bind(
            "127.0.0.1:0".parse().expect("localhost"),
            &identity_b,
            128 * 1_024,
        )
        .await
        .expect("mTLS listener"),
    );
    let endpoint = listener.local_addr().expect("listener address");
    let config_a = peer_config(
        &fixture,
        NodeId(1),
        Arc::clone(&fixture.signing_a),
        Arc::clone(&fixture.agreement_a),
        identity_a,
        TestRemotePeer {
            node_id: NodeId(2),
            endpoint,
            tls_leaf_sha256: tls_leaf_b,
        },
    );
    let config_b = peer_config(
        &fixture,
        NodeId(2),
        Arc::clone(&fixture.signing_b),
        Arc::clone(&fixture.agreement_b),
        identity_b,
        TestRemotePeer {
            node_id: NodeId(1),
            endpoint,
            tls_leaf_sha256: tls_leaf_a,
        },
    );

    let canonical_bytes = vec![0x5a; 9_000];
    let protocol_object_kind = 9;
    let object_id = Hash32(
        crypto::protocol_object_id(
            fixture.genesis.manifest.protocol_id,
            fixture.genesis.manifest.epoch,
            protocol_object_kind,
            &canonical_bytes,
        )
        .expect("protocol object ID")
        .0,
    );
    let available = AvailableObject {
        object_ref: ActionObjectRef {
            object_kind: ActionObjectKind::ProtocolObject,
            object_id,
        },
        canonical_bytes: canonical_bytes.clone(),
    };
    let (protocol_a_tx, _protocol_a_rx) = mpsc::channel(4);
    let (sync_a_tx, mut sync_a_rx) = mpsc::channel(4);
    let runtime_a: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols: protocol_a_tx,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests: sync_a_tx,
        sync_object: Some(available.clone()),
        sync_resolution_started: None,
        sync_resolution_release: None,
        resolve_count: AtomicUsize::new(0),
    });
    let (protocol_b_tx, mut protocol_b_rx) = mpsc::channel(4);
    let (sync_b_tx, mut sync_b_rx) = mpsc::channel(4);
    let (transactions_b_tx, mut transactions_b_rx) = mpsc::channel(4);
    let return_transaction_results = Arc::new(AtomicBool::new(true));
    let runtime_b: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols: protocol_b_tx,
        transactions: Some(transactions_b_tx),
        return_transaction_results: Arc::clone(&return_transaction_results),
        sync_requests: sync_b_tx,
        sync_object: Some(available.clone()),
        sync_resolution_started: None,
        sync_resolution_release: None,
        resolve_count: AtomicUsize::new(0),
    });
    let ingress_a: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
        runtime: runtime_a,
        peers: peer_a.clone(),
    });
    let ingress_b: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
        runtime: runtime_b,
        peers: peer_b.clone(),
    });

    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&protocol_core(&fixture))
            .unwrap()
            .into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    let parked = peer_a.send_protocol(NodeId(2), &send);
    tokio::pin!(parked);
    tokio::select! {
        biased;
        result = &mut parked => panic!("missing session must park: {result:?}"),
        () = std::future::ready(()) => {}
    }

    let accepted_listener = Arc::clone(&listener);
    let accepted_config = Arc::clone(&config_b);
    let accepted_registry = peer_b.clone();
    let accepted_ingress = Arc::clone(&ingress_b);
    let accept_task = tokio::spawn(async move {
        let transport = accepted_listener.accept(HANDSHAKE_TIMEOUT).await?;
        accept_authenticated_once(
            transport,
            &accepted_config,
            &accepted_registry,
            accepted_ingress,
        )
        .await
    });
    let dialed_config = Arc::clone(&config_a);
    let dialed_registry = peer_a.clone();
    let dialed_ingress = Arc::clone(&ingress_a);
    let dial_task = tokio::spawn(async move {
        dial_once(NodeId(2), &dialed_config, &dialed_registry, dialed_ingress).await
    });
    wait_for_pair(&peer_a, &peer_b).await;

    let prepared = prepared_transactions(&fixture, 1)
        .pop()
        .expect("prepared gossip transaction");
    peer_a
        .gossip(std::slice::from_ref(&prepared))
        .expect("bounded gossip enqueue");
    let gossip_registry = peer_a.clone();
    let gossip_task = tokio::spawn(async move {
        gossip_retry_loop(gossip_registry, None).await;
    });
    let received_transactions =
        tokio::time::timeout(Duration::from_secs(2), transactions_b_rx.recv())
            .await
            .expect("gossip retry pump delivery timeout")
            .expect("gossip candidate receiver");
    assert_eq!(
        received_transactions,
        vec![prepared.canonical_bytes().to_vec()]
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let held = peer_a
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .held_items(NodeId(2));
            if held == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("real transaction result did not retire gossip");

    parked
        .await
        .expect("session installation wakes the parked protocol send");
    assert!(
        peer_a
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "remote host admission ACK must retire the exact pending send"
    );
    let authenticated = tokio::time::timeout(Duration::from_secs(2), protocol_b_rx.recv())
        .await
        .expect("protocol delivery timeout")
        .expect("protocol receiver");
    assert_eq!(authenticated.message.core.sender, NodeId(1));
    assert_eq!(authenticated.message.payload_borsh.as_ref(), b"payload");

    let selector = SyncObjectSelector::ProtocolObject {
        protocol_object_kind,
        object_id,
    };
    let request = SyncRequestCore {
        scope: sync_scope(&fixture, 52),
        selector: selector.clone(),
        class: WorkClass::Normal,
        subject: WorkSubject::Block {
            block_id: BlockId([61; 32]),
        },
        authorization_digest: Hash32([62; 32]),
    };
    let mut reciprocal_request = request.clone();
    reciprocal_request.scope = sync_scope(&fixture, 53);
    reciprocal_request.scope.requester = NodeId(2);
    reciprocal_request.scope.responder = NodeId(1);
    reciprocal_request.scope.sync_request_id = Hash32([53; 32]);
    let (reassembled, reciprocal_reassembled) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_a.request_sync(NodeId(2), request.clone()),
        ),
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_b.request_sync(NodeId(1), reciprocal_request),
        ),
    );
    let reassembled = reassembled
        .expect("sync round trip timeout")
        .expect("sync response");
    let reciprocal_reassembled = reciprocal_reassembled
        .expect("reciprocal sync round trip timeout")
        .expect("reciprocal sync response");
    assert_eq!(
        sync_b_rx.recv().await.expect("sync request projection"),
        selector
    );
    assert_eq!(
        sync_a_rx
            .recv()
            .await
            .expect("reciprocal sync request projection"),
        selector
    );
    assert_eq!(reassembled.objects, vec![available.clone()]);
    assert_eq!(reciprocal_reassembled.objects, vec![available.clone()]);
    let completed_scope = reassembled.scope.clone();
    let completed_manifest_id = reassembled.manifest_id;
    let completed_object_ids = reassembled
        .objects
        .iter()
        .map(|object| object.object_ref.object_id)
        .collect();
    drop(reassembled);
    drop(reciprocal_reassembled);
    for (peers, remote) in [(&peer_a, NodeId(2)), (&peer_b, NodeId(1))] {
        wait_for_sync_response_budget(peers, remote).await;
        assert_eq!(peers.inner.inbound_sync_byte_budget.reserved_bytes(), 0);
        assert_eq!(peers.inner.outbound_sync_byte_budget.reserved_bytes(), 0);
    }

    let unanswered_terminals = peer_b.inner.max_sync_sessions * 2;
    for index in 0..unanswered_terminals {
        let session_byte = u8::try_from(index + 54).expect("bounded repeated sync session ID");
        let mut repeated_request = request.clone();
        repeated_request.scope = sync_scope(&fixture, session_byte);
        let repeated = tokio::time::timeout(
            Duration::from_secs(3),
            peer_a.request_sync(NodeId(2), repeated_request),
        )
        .await
        .expect("repeated sync round trip timeout")
        .expect("repeated sync response");
        assert_eq!(
            sync_b_rx
                .recv()
                .await
                .expect("repeated sync request projection"),
            selector
        );
        assert_eq!(repeated.objects, vec![available.clone()]);
        wait_for_sync_response_budget(&peer_b, NodeId(1)).await;
    }

    peer_a
        .try_complete_sync(
            NodeId(2),
            completed_scope,
            completed_manifest_id,
            completed_object_ids,
        )
        .expect("late SYNC COMPLETE queue");

    let reconnect_transaction = prepared_transactions(&fixture, 2)
        .pop()
        .expect("prepared reconnect transaction");
    return_transaction_results.store(false, Ordering::Release);
    peer_a
        .gossip(std::slice::from_ref(&reconnect_transaction))
        .expect("enqueue before missing ACK");
    let unacknowledged_delivery =
        tokio::time::timeout(Duration::from_secs(2), transactions_b_rx.recv())
            .await
            .expect("unacknowledged gossip delivery timeout")
            .expect("unacknowledged gossip candidate receiver");
    assert_eq!(
        unacknowledged_delivery,
        vec![reconnect_transaction.canonical_bytes().to_vec()]
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let awaiting = peer_a.gossip_flight_is_active(NodeId(2));
            if awaiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("queued gossip did not enter ACK wait");
    peer_b
        .try_send_control(
            NodeId(1),
            &ControlEvent::Close(types::Close {
                close_code: types::TransportCloseCode::NORMAL,
            }),
        )
        .expect("close peer session");
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer_a.established_peer_count() != 0 || peer_b.established_peer_count() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("authenticated peer pair did not disconnect");
    assert_eq!(
        peer_a
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(NodeId(2)),
        1,
        "disconnect must retain bounded gossip"
    );
    assert!(
        !peer_a.gossip_flight_is_queued_or_awaiting(NodeId(2)),
        "disconnect must clear the session-bound ACK wait; a paced disconnected retry is allowed"
    );

    return_transaction_results.store(true, Ordering::Release);
    let accepted_listener = Arc::clone(&listener);
    let accepted_config = Arc::clone(&config_b);
    let accepted_registry = peer_b.clone();
    let accepted_ingress = Arc::clone(&ingress_b);
    let reconnect_accept_task = tokio::spawn(async move {
        let transport = accepted_listener.accept(HANDSHAKE_TIMEOUT).await?;
        accept_authenticated_once(
            transport,
            &accepted_config,
            &accepted_registry,
            accepted_ingress,
        )
        .await
    });
    let dialed_config = Arc::clone(&config_a);
    let dialed_registry = peer_a.clone();
    let dialed_ingress = Arc::clone(&ingress_a);
    let reconnect_dial_task = tokio::spawn(async move {
        dial_once(NodeId(2), &dialed_config, &dialed_registry, dialed_ingress).await
    });
    wait_for_pair(&peer_a, &peer_b).await;
    let received_transactions =
        tokio::time::timeout(Duration::from_secs(2), transactions_b_rx.recv())
            .await
            .expect("reconnected gossip retry timeout")
            .expect("reconnected gossip candidate receiver");
    assert_eq!(
        received_transactions,
        vec![reconnect_transaction.canonical_bytes().to_vec()]
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let held = peer_a
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .held_items(NodeId(2));
            if held == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("reconnected transaction result did not retire gossip");

    gossip_task.abort();
    let _ = gossip_task.await;
    for task in [dial_task, accept_task] {
        task.abort();
        let _ = task.await;
    }
    reconnect_accept_task.abort();
    assert!(
        reconnect_accept_task
            .await
            .expect_err("acceptor session owner aborted")
            .is_cancelled()
    );
    let remote_result = tokio::time::timeout(Duration::from_secs(1), reconnect_dial_task)
        .await
        .expect("remote reader must observe aborted acceptor socket")
        .expect("remote dial owner task");
    assert!(
        remote_result.is_err(),
        "remote reader must terminate on accepted-session cancellation"
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while peer_a.established_peer_count() != 0 || peer_b.established_peer_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled session owners must clear exact registry entries");
    assert!(matches!(
        peer_a.sender(NodeId(2)),
        Err(P2pSendError::Unavailable(NodeId(2)))
    ));
    assert!(matches!(
        peer_b.sender(NodeId(1)),
        Err(P2pSendError::Unavailable(NodeId(1)))
    ));
    assert!(
        config_b
            .inbound_connections_per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty(),
        "cancelled acceptor session must release its per-peer permit"
    );
}

#[tokio::test(start_paused = true)]
async fn gossip_pump_coalesces_until_flush_deadline_before_retry_tick() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers.register_gossip_targets([peer]).expect("gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    let started_at = tokio::time::Instant::now();
    peers.gossip(&prepared[..1]).expect("first admission");
    let pump = tokio::spawn(gossip_retry_loop(peers.clone(), None));
    tokio::task::yield_now().await;
    assert!(
        !peers.gossip_flight_is_active(peer),
        "an admission wakeup must not force a partial batch out"
    );

    tokio::time::advance(GOSSIP_FLUSH_INTERVAL / 2).await;
    peers.gossip(&prepared[1..]).expect("second admission");
    tokio::task::yield_now().await;
    assert!(!peers.gossip_flight_is_active(peer));
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_flush_deadline(),
        Some(started_at.into_std() + GOSSIP_FLUSH_INTERVAL),
        "new arrivals must not postpone the first transaction's deadline"
    );

    // Allow timer-wheel rounding while staying below the gossip retry interval.
    tokio::time::advance(GOSSIP_FLUSH_INTERVAL + GOSSIP_FLUSH_INTERVAL / 2).await;
    for _ in 0..100 {
        if peers.gossip_flight_is_active(peer) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(tokio::time::Instant::now() - started_at < GOSSIP_RETRY_INTERVAL);
    let batch = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retry_batch(peer)
        .expect("the real pump attempted a send at the flush deadline");
    assert_eq!(
        batch
            .items()
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>(),
        prepared
            .iter()
            .map(|transaction| transaction.tx_id())
            .collect::<Vec<_>>()
    );
    assert!(
        peers.gossip_flight_is_active(peer),
        "without a live session the attempted batch remains in bounded retry"
    );
    pump.abort();
    let _ = pump.await;
}

#[test]
fn writer_stall_keeps_one_queued_gossip_copy_and_delays_ack_deadline() {
    let fixture = fixture();
    let mut resources = resources();
    resources.network.gossip_window = std::num::NonZeroUsize::new(1).unwrap();
    let peers = P2pHandle::new(&fixture.genesis, &resources).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    let first = &prepared[0];
    let tx_id = first.tx_id();
    peers
        .gossip(std::slice::from_ref(first))
        .expect("enqueue gossip");
    let next_flush_deadline = || {
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_flush_deadline()
    };

    let written = Arc::new(AtomicBool::new(false));
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    let mut sends = 0_usize;
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(peer, sent_at, |batch| {
                sends += 1;
                assert_eq!(batch.items()[0].tx_id(), tx_id);
                Ok(GossipWriteCompletion::Manual {
                    written: Arc::clone(&written),
                    registration: TEST_GOSSIP_REGISTRATION,
                })
            })
            .expect("initial writer queue"),
        GossipDriveOutcome::WriteQueued
    );
    assert_eq!(sends, 1);
    peers.gossip(&prepared[1..]).expect("enqueue behind writer");
    let pending_deadline_upper_bound = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    assert_eq!(
        next_flush_deadline(),
        None,
        "queued writer blocks pending flush"
    );

    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::OVERLOADED,
            },
            sent_at + GOSSIP_ACK_TIMEOUT,
        ),
        GossipResultOutcome::Ignored,
        "a stale retry result must not release a writer-stalled copy"
    );
    for elapsed in [GOSSIP_ACK_TIMEOUT, GOSSIP_ACK_TIMEOUT.saturating_mul(8)] {
        assert_eq!(
            peers
                .drive_gossip_peer_with_completion_at(peer, sent_at + elapsed, |_| panic!(
                    "writer stall must not enqueue a duplicate"
                ),)
                .expect("stalled writer drive"),
            GossipDriveOutcome::WriteQueued
        );
    }
    assert_eq!(sends, 1);
    assert_eq!(
        next_flush_deadline(),
        None,
        "expired pending deadline stays parked"
    );

    written.store(true, Ordering::Release);
    let observed_written_at = sent_at + GOSSIP_ACK_TIMEOUT.saturating_mul(9);
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(peer, observed_written_at, |_| {
                panic!("write completion only starts the ACK deadline")
            })
            .expect("observe writer completion"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(next_flush_deadline(), None, "ACK wait blocks pending flush");
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(
                peer,
                (observed_written_at + GOSSIP_ACK_TIMEOUT)
                    .checked_sub(Duration::from_nanos(1))
                    .expect("positive ACK deadline"),
                |_| panic!("ACK deadline must start after write observation"),
            )
            .expect("pre-ACK-timeout drive"),
        GossipDriveOutcome::AwaitingAck
    );

    let retry_written = Arc::new(AtomicBool::new(false));
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(
                peer,
                observed_written_at + GOSSIP_ACK_TIMEOUT + Duration::from_nanos(1),
                |batch| {
                    sends += 1;
                    assert_eq!(batch.items()[0].tx_id(), tx_id);
                    Ok(GossipWriteCompletion::Manual {
                        written: Arc::clone(&retry_written),
                        registration: TEST_GOSSIP_REGISTRATION,
                    })
                },
            )
            .expect("ACK timeout retry"),
        GossipDriveOutcome::WriteQueued
    );
    assert_eq!(sends, 2);
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(
                peer,
                observed_written_at + GOSSIP_ACK_TIMEOUT.saturating_mul(4),
                |_| panic!("retry writer stall must retain exactly one queued copy"),
            )
            .expect("stalled retry drive"),
        GossipDriveOutcome::WriteQueued
    );
    assert_eq!(sends, 2);

    retry_written.store(true, Ordering::Release);
    let overloaded_at = observed_written_at + GOSSIP_ACK_TIMEOUT.saturating_mul(5);
    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::OVERLOADED,
            },
            overloaded_at,
        ),
        GossipResultOutcome::RetryPending
    );
    assert_eq!(
        next_flush_deadline(),
        None,
        "retry backoff blocks pending flush"
    );
    let retry_at = overloaded_at + GOSSIP_RETRY_INTERVAL;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, retry_at, |_| Ok(()))
            .expect("retry after overload"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::ADMITTED,
            },
            retry_at,
        ),
        GossipResultOutcome::Delivered
    );
    assert!(
        next_flush_deadline().is_some_and(|deadline| deadline <= pending_deadline_upper_bound),
        "terminal ACK makes the original pending deadline eligible again"
    );
}

#[test]
fn blocked_gossip_send_for_one_peer_does_not_serialize_other_peers() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let blocked_peer = NodeId(2);
    let ready_peer = NodeId(3);
    peers
        .register_gossip_targets([blocked_peer, ready_peer])
        .expect("register gossip peers");
    let prepared = prepared_transactions(&fixture, 1)
        .pop()
        .expect("prepared gossip transaction");
    peers
        .gossip(std::slice::from_ref(&prepared))
        .expect("enqueue gossip");

    let (entered_sender, entered_receiver) = std_mpsc::sync_channel(0);
    let (release_sender, release_receiver) = std_mpsc::sync_channel(0);
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    let blocked_registry = peers.clone();
    let blocked = std::thread::spawn(move || {
        blocked_registry.drive_gossip_peer_with_completion_at(blocked_peer, sent_at, |_| {
            entered_sender.send(()).expect("observe blocked send");
            release_receiver.recv().expect("release blocked send");
            Ok(GossipWriteCompletion::Immediate)
        })
    });
    entered_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("blocked peer entered send");

    let (ready_sender, ready_receiver) = std_mpsc::sync_channel(1);
    let ready_registry = peers.clone();
    let ready = std::thread::spawn(move || {
        let outcome =
            ready_registry.drive_gossip_peer_with_completion_at(ready_peer, sent_at, |_| {
                Ok(GossipWriteCompletion::Immediate)
            });
        ready_sender.send(outcome).expect("report ready peer send");
    });
    let ready_outcome = ready_receiver.recv_timeout(Duration::from_secs(1));
    release_sender.send(()).expect("release blocked peer");
    let blocked_outcome = blocked.join().expect("blocked peer worker");
    ready.join().expect("ready peer worker");

    assert_eq!(
        ready_outcome
            .expect("unrelated peer must not wait for the blocked send")
            .expect("ready peer drive"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        blocked_outcome.expect("blocked peer drive"),
        GossipDriveOutcome::AwaitingAck
    );
}

#[test]
fn reconnect_backoff_resets_only_after_a_stable_session() {
    let mut backoff = ReconnectBackoff::new();
    let short_session = STABLE_SESSION_WINDOW.saturating_sub(Duration::from_millis(1));
    let stable_session = STABLE_SESSION_WINDOW;
    let observed = [
        None,
        None,
        Some(short_session),
        Some(short_session),
        Some(stable_session),
        None,
    ]
    .map(|established_for| {
        backoff.next_delay_after(
            established_for.is_some_and(|elapsed| elapsed >= STABLE_SESSION_WINDOW),
        )
    });
    assert_eq!(
        observed,
        [
            INITIAL_RECONNECT_DELAY,
            INITIAL_RECONNECT_DELAY.saturating_mul(2),
            INITIAL_RECONNECT_DELAY.saturating_mul(4),
            INITIAL_RECONNECT_DELAY.saturating_mul(8),
            INITIAL_RECONNECT_DELAY,
            INITIAL_RECONNECT_DELAY.saturating_mul(2),
        ],
        "short-lived sessions must preserve exponential pacing; a stable session resets it"
    );
}

#[test]
fn stale_session_cleanup_cannot_release_a_new_writer_flight() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 1)
        .pop()
        .expect("prepared gossip transaction");
    peers
        .gossip(std::slice::from_ref(&prepared))
        .expect("enqueue gossip");

    let written = Arc::new(AtomicBool::new(false));
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(peer, sent_at, |_| {
                Ok(GossipWriteCompletion::Manual {
                    written: Arc::clone(&written),
                    registration: 12,
                })
            })
            .expect("new-session writer queue"),
        GossipDriveOutcome::WriteQueued
    );
    peers.retry_session_gossip(peer, 11);
    assert_eq!(
        peers
            .drive_gossip_peer_with_completion_at(
                peer,
                sent_at + GOSSIP_ACK_TIMEOUT.saturating_mul(4),
                |_| panic!("stale session cleanup must not duplicate a new-session flight"),
            )
            .expect("new-session flight survived stale cleanup"),
        GossipDriveOutcome::WriteQueued
    );

    peers.retry_session_gossip(peer, 12);
    assert_eq!(
        peers
            .drive_gossip_peer_with(peer, |batch| {
                assert_eq!(batch.items()[0].tx_id(), prepared.tx_id());
                Ok(())
            })
            .expect("matching session cleanup released the flight"),
        GossipDriveOutcome::AwaitingAck
    );
}

#[test]
fn gossip_requires_all_remote_results_before_delivery() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    let expected_ids = prepared
        .iter()
        .map(|transaction| transaction.tx_id())
        .collect::<Vec<_>>();
    peers.gossip(&prepared).expect("enqueue gossip");

    let rejected_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    let rejected = peers
        .drive_gossip_peer_with_at(peer, rejected_at, |batch| {
            assert_eq!(
                batch
                    .items()
                    .iter()
                    .map(|transaction| transaction.tx_id())
                    .collect::<Vec<_>>(),
                expected_ids
            );
            Err(P2pSendError::Transport(TransportError::QueueFull))
        })
        .expect("retry disposition");
    assert_eq!(rejected, GossipDriveOutcome::RetryPending);
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        prepared.len()
    );

    let mut sequence = None;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, rejected_at + GOSSIP_RETRY_INTERVAL / 2, |_| panic!(
                "transport retry must honor bounded backoff"
            ),)
            .expect("paced retry"),
        GossipDriveOutcome::RetryPending
    );
    let queued = peers
        .drive_gossip_peer_with_at(peer, rejected_at + GOSSIP_RETRY_INTERVAL, |batch| {
            sequence = Some(batch.sequence);
            assert_eq!(
                batch
                    .items()
                    .iter()
                    .map(|transaction| transaction.tx_id())
                    .collect::<Vec<_>>(),
                expected_ids
            );
            Ok(())
        })
        .expect("retry queue");
    assert_eq!(queued, GossipDriveOutcome::AwaitingAck);
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        prepared.len(),
        "local transport enqueue is not remote delivery"
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with(peer, |_| panic!("must not resend before ACK timeout"))
            .expect("ACK wait"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: TxId([99; 32]),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Ignored,
        "unknown results are stale no-ops"
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: expected_ids[0],
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::AwaitingAck
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        prepared.len(),
        "a partial ACK must retain the whole in-flight batch"
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: expected_ids[1],
                result_code: TxGossipResultCode::DUPLICATE,
            },
        ),
        GossipResultOutcome::Delivered
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        0
    );
    assert_eq!(sequence, Some(0));
}

#[test]
fn overloaded_or_timed_out_ack_retries_the_same_sequence() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 1)
        .pop()
        .expect("prepared gossip transaction");
    let tx_id = prepared.tx_id();
    peers
        .gossip(std::slice::from_ref(&prepared))
        .expect("enqueue gossip");
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    let mut sequence = None;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, sent_at, |batch| {
                sequence = Some(batch.sequence);
                Ok(())
            })
            .expect("initial queue"),
        GossipDriveOutcome::AwaitingAck
    );
    let overloaded_at = sent_at + Duration::from_millis(1);
    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::OVERLOADED,
            },
            overloaded_at,
        ),
        GossipResultOutcome::RetryPending
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, overloaded_at + GOSSIP_RETRY_INTERVAL / 2, |_| panic!(
                "overload notification must not bypass retry pacing"
            ),)
            .expect("paced overload retry"),
        GossipDriveOutcome::RetryPending
    );
    let retry_at = overloaded_at + GOSSIP_RETRY_INTERVAL;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, retry_at, |batch| {
                assert_eq!(Some(batch.sequence), sequence);
                Ok(())
            })
            .expect("overload retry"),
        GossipDriveOutcome::AwaitingAck
    );
    let second_overloaded_at = retry_at + Duration::from_millis(1);
    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::NODE_NOT_READY,
            },
            second_overloaded_at,
        ),
        GossipResultOutcome::RetryPending
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(
                peer,
                second_overloaded_at + GOSSIP_RETRY_INTERVAL,
                |_| panic!("second retry must use exponential pacing"),
            )
            .expect("second paced retry"),
        GossipDriveOutcome::RetryPending
    );
    let second_retry_at = second_overloaded_at + GOSSIP_RETRY_INTERVAL.saturating_mul(2);
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, second_retry_at, |batch| {
                assert_eq!(Some(batch.sequence), sequence);
                Ok(())
            })
            .expect("second overload retry"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, second_retry_at + GOSSIP_ACK_TIMEOUT / 2, |_| {
                panic!("must not resend before ACK timeout")
            },)
            .expect("pre-timeout pump"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(
                peer,
                second_retry_at + GOSSIP_ACK_TIMEOUT + Duration::from_millis(1),
                |batch| {
                    assert_eq!(Some(batch.sequence), sequence);
                    Ok(())
                },
            )
            .expect("ACK timeout retry"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id,
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );
}

#[test]
fn overloaded_multi_item_batch_is_backed_off_and_split() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    peers.gossip(&prepared).expect("enqueue gossip batch");
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    let mut initial_sequence = None;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, sent_at, |batch| {
                initial_sequence = Some(batch.sequence);
                assert_eq!(batch.items().len(), 2);
                Ok(())
            })
            .expect("initial batch"),
        GossipDriveOutcome::AwaitingAck
    );
    let overloaded_at = sent_at + Duration::from_millis(1);
    assert_eq!(
        peers.accept_gossip_result_at(
            peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::OVERLOADED,
            },
            overloaded_at,
        ),
        GossipResultOutcome::RetryPending
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, overloaded_at + GOSSIP_RETRY_INTERVAL / 2, |_| panic!(
                "split must respect retry backoff"
            ),)
            .expect("split backoff"),
        GossipDriveOutcome::RetryPending
    );
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, overloaded_at + GOSSIP_RETRY_INTERVAL, |batch| {
                assert_ne!(Some(batch.sequence), initial_sequence);
                assert_eq!(batch.items().len(), 1);
                Ok(())
            },)
            .expect("split retry"),
        GossipDriveOutcome::AwaitingAck
    );
}

#[test]
fn rejected_ack_retires_batch_and_unblocks_the_next_sequence() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 3);
    peers
        .gossip(&prepared[..2])
        .expect("enqueue mixed-result gossip batch");
    let sent_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, sent_at, |batch| {
                assert_eq!(batch.sequence, 0);
                assert_eq!(
                    batch
                        .items()
                        .iter()
                        .map(|transaction| transaction.tx_id())
                        .collect::<Vec<_>>(),
                    vec![prepared[0].tx_id(), prepared[1].tx_id()]
                );
                Ok(())
            })
            .expect("queue first batch"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::REJECTED,
            },
        ),
        GossipResultOutcome::AwaitingAck
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        2,
        "one terminal result must not retire unacknowledged batch members"
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: prepared[1].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Rejected
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        0,
        "all terminal results retire the mixed batch"
    );
    peers
        .gossip(std::slice::from_ref(&prepared[2]))
        .expect("enqueue transaction after rejected batch");
    let next_at = gossip_now() + GOSSIP_FLUSH_INTERVAL;
    assert_eq!(
        peers
            .drive_gossip_peer_with_at(peer, next_at, |batch| {
                assert_eq!(batch.sequence, 1);
                assert_eq!(batch.items()[0].tx_id(), prepared[2].tx_id());
                Ok(())
            })
            .expect("queue next sequence"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: prepared[2].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_items(peer),
        0
    );
}

#[test]
fn overloaded_peer_is_accepted_then_rescanned_after_capacity_returns() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_transactions = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained).expect("registry");
    let overloaded_peer = NodeId(2);
    let healthy_peer = NodeId(3);
    peers
        .register_gossip_targets([overloaded_peer, healthy_peer])
        .expect("register gossip peers");
    let prepared = prepared_transactions(&fixture, 2);
    peers
        .gossip(std::slice::from_ref(&prepared[0]))
        .expect("fill both peer queues");
    assert_eq!(
        peers
            .drive_gossip_peer_with(healthy_peer, |_| Ok(()))
            .expect("drain healthy peer"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            healthy_peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );

    peers
        .gossip(std::slice::from_ref(&prepared[1]))
        .expect("local admission is not rolled back by propagation overload");
    let mut gossip = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        gossip.retry_cursor(overloaded_peer),
        Some(crate::GossipRetryCursor {
            first_rejected: prepared[1].tx_id(),
            generation: 1,
        })
    );
    assert_eq!(gossip.held_items(healthy_peer), 1);
    let healthy_batch = gossip
        .flush_peer(healthy_peer, Instant::now())
        .expect("healthy peer flush")
        .expect("healthy peer received second transaction");
    assert_eq!(healthy_batch.items()[0].tx_id(), prepared[1].tx_id());
    drop(gossip);

    assert_eq!(
        peers
            .drive_gossip_peer_with(overloaded_peer, |_| Ok(()))
            .expect("send resident overloaded-peer item"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            overloaded_peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );
    let cursor = GossipRetryCursor {
        first_rejected: prepared[1].tx_id(),
        generation: 1,
    };
    assert!(
        !peers
            .install_gossip_rescan_page(
                overloaded_peer,
                cursor,
                GossipRescanPage {
                    items: Vec::new(),
                    next: Some(cursor.first_rejected),
                },
            )
            .expect("same-cursor empty page is no progress")
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retry_cursor(overloaded_peer),
        Some(cursor)
    );
    assert!(
        peers
            .install_gossip_rescan_page(
                overloaded_peer,
                cursor,
                GossipRescanPage {
                    items: vec![prepared[1].clone()],
                    next: None,
                },
            )
            .expect("install bounded rescan page")
    );
    let mut gossip = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(gossip.retry_cursor(overloaded_peer), None);
    let rescanned = gossip
        .flush_peer(overloaded_peer, Instant::now())
        .expect("rescan flush")
        .expect("rescanned item was re-enqueued");
    assert_eq!(rescanned.items()[0].tx_id(), prepared[1].tx_id());
}

#[test]
fn stale_rescan_page_cannot_clear_a_concurrent_equal_cursor_update() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_transactions = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    peers
        .gossip(std::slice::from_ref(&prepared[0]))
        .expect("fill peer queue");
    peers
        .gossip(std::slice::from_ref(&prepared[1]))
        .expect("record first overload");
    let observed = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retry_cursor(peer)
        .expect("observed retry token");

    peers
        .gossip(std::slice::from_ref(&prepared[1]))
        .expect("record concurrent equal-ID overload");
    let updated = peers
        .inner
        .gossip
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retry_cursor(peer)
        .expect("updated retry token");
    assert_eq!(updated.first_rejected, observed.first_rejected);
    assert!(updated.generation > observed.generation);
    assert!(
        !peers
            .install_gossip_rescan_page(
                peer,
                observed,
                GossipRescanPage {
                    items: vec![prepared[1].clone()],
                    next: None,
                },
            )
            .expect("stale page is a safe no-op")
    );
    assert_eq!(
        peers
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retry_cursor(peer),
        Some(updated)
    );
}

#[tokio::test]
async fn sustained_full_or_disconnected_peer_does_not_hot_scan_coordinator() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_transactions = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained).expect("registry");
    let peer = NodeId(2);
    peers
        .register_gossip_targets([peer])
        .expect("register gossip peer");
    let prepared = prepared_transactions(&fixture, 2);
    peers
        .gossip(std::slice::from_ref(&prepared[0]))
        .expect("fill peer queue");
    peers
        .gossip(std::slice::from_ref(&prepared[1]))
        .expect("record retry cursor");

    let fetches = AtomicUsize::new(0);
    for _ in 0..100 {
        assert_eq!(
            peers
                .refill_gossip_cursor_with(peer, true, |_, _, _| {
                    fetches.fetch_add(1, Ordering::Relaxed);
                    async { Ok::<_, anyhow::Error>(None) }
                })
                .await
                .expect("full queue preflight"),
            GossipRescanOutcome::Deferred
        );
    }
    assert_eq!(fetches.load(Ordering::Relaxed), 0);

    assert_eq!(
        peers
            .drive_gossip_peer_with(peer, |_| Ok(()))
            .expect("drain resident transaction"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );
    for _ in 0..100 {
        assert_eq!(
            peers
                .refill_gossip_cursor_with(peer, false, |_, _, _| {
                    fetches.fetch_add(1, Ordering::Relaxed);
                    async { Ok::<_, anyhow::Error>(None) }
                })
                .await
                .expect("disconnected preflight"),
            GossipRescanOutcome::Deferred
        );
    }
    assert_eq!(fetches.load(Ordering::Relaxed), 0);

    let now = Instant::now();
    let mut state = None;
    for _ in 0..16 {
        state = Some(GossipRescanBackoff::after_no_progress(state, now));
    }
    assert_eq!(
        state.expect("bounded retry state").delay,
        GOSSIP_RESCAN_MAX_BACKOFF
    );
}

#[tokio::test]
async fn slow_low_id_rescan_does_not_block_high_id_send() {
    let fixture = fixture();
    let mut constrained = resources();
    constrained.max_pending_transactions = 1;
    let peers = P2pHandle::new(&fixture.genesis, &constrained).expect("registry");
    let low_peer = NodeId(2);
    let high_peer = NodeId(3);
    peers
        .register_gossip_targets([low_peer, high_peer])
        .expect("register gossip peers");
    let prepared = prepared_transactions(&fixture, 2);
    peers
        .gossip(std::slice::from_ref(&prepared[0]))
        .expect("fill resident queues");
    peers
        .gossip(std::slice::from_ref(&prepared[1]))
        .expect("record rescan cursors");
    assert_eq!(
        peers
            .drive_gossip_peer_with(low_peer, |_| Ok(()))
            .expect("send low resident item"),
        GossipDriveOutcome::AwaitingAck
    );
    assert_eq!(
        peers.accept_gossip_result(
            low_peer,
            &TxGossipResult {
                tx_id: prepared[0].tx_id(),
                result_code: TxGossipResultCode::ADMITTED,
            },
        ),
        GossipResultOutcome::Delivered
    );

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let task_peers = peers.clone();
    let task_started = Arc::clone(&started);
    let task_release = Arc::clone(&release);
    let slow_rescan = tokio::spawn(async move {
        task_peers
            .refill_gossip_cursor_with(low_peer, true, move |_, _, _| async move {
                task_started.notify_one();
                task_release.notified().await;
                Ok(None)
            })
            .await
    });
    started.notified().await;
    assert_eq!(
        peers
            .drive_gossip_peer_with(high_peer, |_| Ok(()))
            .expect("high peer drive remains independent"),
        GossipDriveOutcome::AwaitingAck
    );
    release.notify_one();
    assert_eq!(
        slow_rescan
            .await
            .expect("rescan task joined")
            .expect("slow rescan result"),
        GossipRescanOutcome::NoProgress
    );
}

#[test]
fn sync_responder_reserves_one_fair_slot_per_authenticated_peer() {
    let fixture = fixture();
    let mut resources = resources();
    resources.max_pending_protocol_sends_per_peer = 5;
    let peers = P2pHandle::new(&fixture.genesis, &resources).expect("registry");
    assert_eq!(peers.inner.max_sync_sessions, 15);
    let peer_two = peers
        .try_acquire_sync_response(NodeId(2))
        .expect("first request from peer two");
    assert!(
        peers.try_acquire_sync_response(NodeId(2)).is_none(),
        "one peer cannot monopolize the global responder pool"
    );
    let peer_three = peers
        .try_acquire_sync_response(NodeId(3))
        .expect("a different peer retains its fair slot");
    let peer_four = peers
        .try_acquire_sync_response(NodeId(4))
        .expect("every authenticated remote retains its fair slot");
    assert_eq!(peers.inner.sync_response_workers.available_permits(), 0);
    drop(peer_two);
    assert_eq!(peers.inner.sync_response_workers.available_permits(), 1);
    assert!(peers.try_acquire_sync_response(NodeId(2)).is_some());
    drop((peer_three, peer_four));
    assert_eq!(peers.inner.sync_response_workers.available_permits(), 3);
}

#[test]
fn remote_admission_uses_typed_failure_classes_without_message_matching() {
    // Malformed bytes must not manufacture a transaction identity.
    let candidates = vec![vec![1, 0, 0xff]];
    let overloaded = project_transaction_results(
        &candidates,
        Err(AdmissionFailure::Overloaded(
            "message deliberately contains no overload keyword".to_owned(),
        )),
    );
    assert_eq!(overloaded.len(), 1);
    assert_eq!(overloaded[0].tx_id, TxId::ZERO);
    assert_eq!(overloaded[0].result_code, TxGossipResultCode::OVERLOADED);

    let rejected = project_transaction_results(
        &candidates,
        Err(AdmissionFailure::Rejected(
            "message deliberately contains full and overloaded".to_owned(),
        )),
    );
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].result_code, TxGossipResultCode::REJECTED);

    let unavailable = project_transaction_results(
        &candidates,
        Err(AdmissionFailure::Unavailable(
            "message deliberately contains overloaded".to_owned(),
        )),
    );
    assert_eq!(unavailable.len(), 1);
    assert_eq!(
        unavailable[0].result_code,
        TxGossipResultCode::NODE_NOT_READY
    );

    let internal = project_transaction_results(
        &candidates,
        Err(AdmissionFailure::Internal(
            "message deliberately contains full".to_owned(),
        )),
    );
    assert_eq!(internal.len(), 1);
    assert_eq!(internal[0].result_code, TxGossipResultCode::NODE_NOT_READY);
}

#[test]
fn p2p_send_error_preserves_display_and_source_chain() {
    use std::error::Error as _;

    let unavailable = P2pSendError::Unavailable(NodeId(2));
    assert_eq!(
        unavailable.to_string(),
        "peer NodeId(2) has no established session"
    );
    assert!(unavailable.source().is_none());

    let full = P2pSendError::Transport(TransportError::QueueFull);
    assert_eq!(full.to_string(), "peer outbound queue is full");
    let source = full.source().expect("transport source");
    assert!(matches!(
        source.downcast_ref::<TransportError>(),
        Some(TransportError::QueueFull)
    ));
    assert!(source.source().is_none());

    let io = P2pSendError::Transport(TransportError::Io(std::io::Error::other(
        "test I/O failure",
    )));
    assert_eq!(io.to_string(), "transport I/O failed: test I/O failure");
    let source = io.source().expect("transport source");
    assert!(matches!(
        source.downcast_ref::<TransportError>(),
        Some(TransportError::Io(_))
    ));
    let cause = source.source().expect("underlying I/O source");
    assert!(cause.downcast_ref::<std::io::Error>().is_some());
    assert_eq!(cause.to_string(), "test I/O failure");
    assert!(cause.source().is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_gossip_pump_sleeps_until_admission_wakes_it() {
    let fixture = fixture();
    let peers = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    peers.register_gossip_targets([NodeId(2)]).unwrap();
    let pump = tokio::spawn(gossip_retry_loop(peers.clone(), None));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(
        peers.inner.gossip_flight_slots.lock().unwrap().is_empty(),
        "idle peers must not be visited by the retry pump"
    );
    peers.gossip(&prepared_transactions(&fixture, 1)).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(GOSSIP_RETRY_INTERVAL).await;
    tokio::task::yield_now().await;
    assert!(
        !peers.inner.gossip_flight_slots.lock().unwrap().is_empty(),
        "admission must wake the sleeping pump"
    );
    pump.abort();
    let _ = pump.await;
}
