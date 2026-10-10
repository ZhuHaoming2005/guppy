use super::*;

/// Real authenticated sessions on a separate current-thread executor. Once
/// established, stop polling that executor to hold the live outbound queue full.
pub(crate) struct PausedPeer {
    pub(crate) genesis: Arc<GenesisContext>,
    pub(crate) peers: P2pHandle,
    pub(crate) sender: RemotePeerSender,
    pub(crate) remote_sender: RemotePeerSender,
    pub(crate) received: Arc<AtomicUsize>,
    pub(crate) received_protocol_ids: Arc<Mutex<Vec<Hash32>>>,
    ingress_gate: Option<Arc<IngressGate>>,
    ack_gate: Option<Arc<IngressGate>>,
    startup_ignore: Option<StartupIgnore>,
    resume: Option<std_mpsc::Sender<()>>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct PausedPeerOptions {
    genesis: Option<GenesisContext>,
    ingress: ProtocolIngressBehavior,
    block_ack: bool,
    debug_startup_ignore: bool,
    ack_target: Option<P2pHandle>,
    protocol_window: Option<usize>,
    relay: bool,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum ProtocolIngressBehavior {
    #[default]
    Accept,
    Block,
    Reject,
    RetryOnce,
}

impl PausedPeer {
    pub(crate) async fn with_relay_genesis(genesis: GenesisContext) -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                genesis: Some(genesis),
                relay: true,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_relay() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                relay: true,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }
    pub(crate) async fn with_genesis(genesis: GenesisContext) -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                genesis: Some(genesis),
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn new() -> Self {
        Self::with_remote(NodeId(2)).await
    }

    pub(super) async fn with_remote(remote: NodeId) -> Self {
        Self::with_options(remote, PausedPeerOptions::default()).await
    }

    pub(crate) async fn with_blocked_ingress() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                ingress: ProtocolIngressBehavior::Block,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_blocked_ack() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                block_ack: true,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_rejected_ingress() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                ingress: ProtocolIngressBehavior::Reject,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_retrying_ingress() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                ingress: ProtocolIngressBehavior::RetryOnce,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_ack_target(target: P2pHandle) -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                ack_target: Some(target),
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn with_debug_startup_ignore() -> Self {
        Self::with_options(
            NodeId(2),
            PausedPeerOptions {
                debug_startup_ignore: true,
                ..PausedPeerOptions::default()
            },
        )
        .await
    }

    async fn with_options(remote: NodeId, options: PausedPeerOptions) -> Self {
        let PausedPeerOptions {
            genesis: supplied_genesis,
            ingress,
            block_ack,
            debug_startup_ignore,
            ack_target,
            protocol_window,
            relay,
        } = options;
        let block_ingress = ingress == ProtocolIngressBehavior::Block;
        let reject_protocol = ingress == ProtocolIngressBehavior::Reject;
        let retry_protocol = ingress == ProtocolIngressBehavior::RetryOnce;
        tokio::task::spawn_blocking(move || {
            let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std_mpsc::channel();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let thread = std::thread::spawn(move || {
                let executor = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let ready = executor.block_on(async {
                    let mut fixture = fixture();
                    if let Some(genesis) = supplied_genesis {
                        fixture.genesis = Arc::new(genesis);
                    }
                    let genesis = Arc::make_mut(&mut fixture.genesis);
                    genesis
                        .genesis
                        .consensus_critical_limits
                        .max_protocol_payload_bytes = 1 << 20;
                    genesis
                        .genesis
                        .consensus_critical_limits
                        .max_recovery_manifest_entries = 32;
                    let (remote_signing, remote_agreement) = match remote {
                        NodeId(2) => (
                            Arc::clone(&fixture.signing_b),
                            Arc::clone(&fixture.agreement_b),
                        ),
                        NodeId(3) => (
                            Arc::new(Ed25519KeyPair::from_seed([8; 32]).unwrap()),
                            Arc::new(X25519Secret::from_bytes([6; 32])),
                        ),
                        _ => panic!("paused fixture requires committee peer two or three"),
                    };
                    let mut peer_resources = resources();
                    if let Some(protocol_window) = protocol_window {
                        peer_resources.max_pending_protocol_sends_per_peer =
                            u32::try_from(protocol_window).unwrap();
                    }
                    let a = P2pHandle::new(&fixture.genesis, &peer_resources).unwrap();
                    let b = P2pHandle::new(&fixture.genesis, &peer_resources).unwrap();
                    let tls = generate_localhost_mtls_pki(2).unwrap();
                    let identity_b = tls_identity(&tls, 1);
                    let listener = MtlsFrameListener::bind(
                        "127.0.0.1:0".parse().unwrap(),
                        &identity_b,
                        128 * 1024,
                    )
                    .await
                    .unwrap();
                    let endpoint = listener.local_addr().unwrap();
                    let mut config_a = peer_config(
                        &fixture,
                        NodeId(1),
                        Arc::clone(&fixture.signing_a),
                        Arc::clone(&fixture.agreement_a),
                        tls_identity(&tls, 0),
                        TestRemotePeer {
                            node_id: remote,
                            endpoint,
                            tls_leaf_sha256: Hash32(tls.leaves[1].leaf_sha256),
                        },
                    );
                    let mut config_b = peer_config(
                        &fixture,
                        remote,
                        remote_signing,
                        remote_agreement,
                        identity_b,
                        TestRemotePeer {
                            node_id: NodeId(1),
                            endpoint,
                            tls_leaf_sha256: Hash32(tls.leaves[0].leaf_sha256),
                        },
                    );
                    Arc::get_mut(&mut config_a).unwrap().outbound_queue_bound = 8;
                    if relay {
                        Arc::get_mut(&mut config_a).unwrap().codec =
                            Arc::new(TestCodec { relay: true });
                        Arc::get_mut(&mut config_b).unwrap().codec =
                            Arc::new(TestCodec { relay: true });
                    }
                    if let Some(protocol_window) = protocol_window {
                        Arc::get_mut(&mut config_a)
                            .unwrap()
                            .max_pending_protocol_sends_per_peer = protocol_window;
                        Arc::get_mut(&mut config_b)
                            .unwrap()
                            .max_pending_protocol_sends_per_peer = protocol_window;
                    }
                    let startup_ignore =
                        debug_startup_ignore.then(|| StartupIgnore::debug_once(|_: &[u8]| None));
                    if let Some(startup_ignore) = &startup_ignore {
                        Arc::get_mut(&mut config_a).unwrap().startup_ignore =
                            startup_ignore.clone();
                    }
                    let received = Arc::new(AtomicUsize::new(0));
                    let receive_count = Arc::clone(&received);
                    let received_protocol_ids = Arc::new(Mutex::new(Vec::new()));
                    let protocol_id_sink = Arc::clone(&received_protocol_ids);
                    let ingress_gate = block_ingress.then(|| Arc::new(IngressGate::new()));
                    let receive_ingress_gate = ingress_gate.clone();
                    let ack_gate = block_ack.then(|| Arc::new(IngressGate::new()));
                    let receive_ack_gate = ack_gate.clone();
                    let accepted = b.clone();
                    tokio::spawn(async move {
                        let transport = listener.accept(HANDSHAKE_TIMEOUT).await.unwrap();
                        let _ = accept_authenticated_once(
                            transport,
                            &config_b,
                            &accepted,
                            Arc::new(DiscardIngress {
                                count: receive_count,
                                protocol_ids: protocol_id_sink,
                                gate: receive_ingress_gate,
                                reject_protocol,
                                retry_protocol: AtomicBool::new(retry_protocol),
                            }),
                        )
                        .await;
                    });
                    let dialed = a.clone();
                    let acknowledgements = ack_target.unwrap_or_else(|| a.clone());
                    tokio::spawn(async move {
                        let _ = dial_once(
                            remote,
                            &config_a,
                            &dialed,
                            Arc::new(ProtocolAckIngress {
                                target: acknowledgements,
                                gate: receive_ack_gate,
                            }),
                        )
                        .await;
                    });
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        while a.established_peer_count() != 1 || b.established_peer_count() != 1 {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                    let sender = a.sender(remote).unwrap();
                    let remote_sender = b.sender(NodeId(1)).unwrap();
                    (
                        fixture.genesis,
                        a,
                        sender,
                        remote_sender,
                        received,
                        received_protocol_ids,
                        ingress_gate,
                        ack_gate,
                        startup_ignore,
                    )
                });
                ready_tx.send(ready).unwrap();
                if resume_rx.recv().is_ok() {
                    executor.block_on(async {
                        let _ = shutdown_rx.await;
                    });
                }
            });
            let (
                genesis,
                peers,
                sender,
                remote_sender,
                received,
                received_protocol_ids,
                ingress_gate,
                ack_gate,
                startup_ignore,
            ) = ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            Self {
                genesis,
                peers,
                sender,
                remote_sender,
                received,
                received_protocol_ids,
                ingress_gate,
                ack_gate,
                startup_ignore,
                resume: Some(resume_tx),
                shutdown: Some(shutdown_tx),
                thread: Some(thread),
            }
        })
        .await
        .unwrap()
    }

    pub(crate) fn pending_sync_count(&self) -> usize {
        self.peers
            .inner
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub(crate) fn protocol_send(&self) -> runtime_transport::CanonicalProtocolSend {
        self.protocol_send_variant(0)
    }

    pub(crate) fn protocol_send_variant(
        &self,
        marker: u8,
    ) -> runtime_transport::CanonicalProtocolSend {
        let mut payload = b"payload".to_vec();
        payload.push(marker);
        let core = ProtocolMessageCore {
            chain_id: self.genesis.genesis.chain_id,
            genesis_hash: crypto::genesis_hash(&self.genesis.genesis).unwrap(),
            protocol_id: self.genesis.manifest.protocol_id,
            epoch: self.genesis.manifest.epoch,
            membership_hash: self.genesis.genesis.membership_hash,
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: 1,
            },
            sender: NodeId(1),
            recipient: None,
            payload_kind: 1,
            auth_kind: AuthKind::Ed25519,
            payload_hash: crypto::payload_hash(&payload).unwrap(),
        };
        runtime_transport::CanonicalProtocolSend::new(
            types::strict_encode(&core).unwrap().into(),
            payload.into(),
            &TEST_CODEC,
            self.genesis
                .genesis
                .consensus_critical_limits
                .max_protocol_payload_bytes
                .try_into()
                .unwrap(),
        )
        .unwrap()
    }

    pub(crate) fn resume(&mut self) {
        if let Some(resume) = self.resume.take() {
            resume.send(()).unwrap();
        }
    }

    pub(crate) fn ingress_entries(&self) -> usize {
        self.ingress_gate
            .as_ref()
            .map_or(0, |gate| gate.entered.load(Ordering::Acquire))
    }

    pub(crate) fn release_ingress(&self, permits: usize) {
        self.ingress_gate
            .as_ref()
            .expect("blocked ingress fixture")
            .permits
            .add_permits(permits);
    }

    pub(crate) fn blocked_ack_entries(&self) -> usize {
        self.ack_gate
            .as_ref()
            .map_or(0, |gate| gate.entered.load(Ordering::Acquire))
    }

    pub(crate) fn startup_ignore_is_active(&self) -> bool {
        self.startup_ignore
            .as_ref()
            .is_some_and(StartupIgnore::is_active)
    }

    pub(crate) fn release_acks(&self, permits: usize) {
        self.ack_gate
            .as_ref()
            .expect("blocked ACK fixture")
            .permits
            .add_permits(permits);
    }
}

impl Drop for PausedPeer {
    fn drop(&mut self) {
        self.resume.take();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) struct DiscardIngress {
    count: Arc<AtomicUsize>,
    protocol_ids: Arc<Mutex<Vec<Hash32>>>,
    gate: Option<Arc<IngressGate>>,
    reject_protocol: bool,
    retry_protocol: AtomicBool,
}

struct IngressGate {
    entered: AtomicUsize,
    permits: Semaphore,
}

impl IngressGate {
    fn new() -> Self {
        Self {
            entered: AtomicUsize::new(0),
            permits: Semaphore::new(0),
        }
    }
}

struct ProtocolAckIngress {
    target: P2pHandle,
    gate: Option<Arc<IngressGate>>,
}

#[async_trait]
impl PeerIngress for ProtocolAckIngress {
    async fn accept(
        &self,
        remote: NodeId,
        session_id: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        if let InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) = event {
            if let Some(gate) = &self.gate {
                gate.entered.fetch_add(1, Ordering::Release);
                gate.permits
                    .acquire()
                    .await
                    .map_err(|_| PeerIngressError::Rejected("protocol ACK gate closed"))?
                    .forget();
            }
            self.target.accept_protocol_ack(
                remote,
                session_id,
                acknowledgement.message_id,
                acknowledgement.retry,
            );
        }
        Ok(())
    }
}

#[async_trait]
impl PeerIngress for DiscardIngress {
    async fn accept(
        &self,
        _: NodeId,
        _: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        if matches!(event, InboundEvent::Protocol(_))
            && let Some(gate) = &self.gate
        {
            gate.entered.fetch_add(1, Ordering::Release);
            gate.permits
                .acquire()
                .await
                .map_err(|_| PeerIngressError::Rejected("protocol ingress gate closed"))?
                .forget();
        }
        self.count.fetch_add(1, Ordering::SeqCst);
        if let InboundEvent::Protocol(protocol) = event {
            self.protocol_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Hash32(protocol.message_id.0));
            if self.reject_protocol {
                return Err(PeerIngressError::Rejected("deliberate protocol ACK loss"));
            }
            if self.retry_protocol.swap(false, Ordering::AcqRel) {
                return Err(PeerIngressError::Retry);
            }
        }
        Ok(())
    }
}
