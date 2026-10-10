use super::{
    Arc, AtomicU64, AuthenticatedFrameTransport, AuthenticatedProtocol, BTreeMap, BootId, Context,
    ControlEvent, GOSSIP_RETRY_INTERVAL, GossipRescanBackoff, GossipRescanOutcome,
    HANDSHAKE_TIMEOUT, HandshakeParty, Hash32, INITIAL_RECONNECT_DELAY, InboundEvent, Instant,
    JoinHandle, JoinSet, LoadedP2pConfig, LoadedPeerRoute, MtlsFrameListener, Mutex, NodeId,
    Ordering, P2pHandle, PeerIngress, PeerIngressError, PeerSessionConfig, Ping, Pong,
    ProtocolCodec, ProtocolCodecProvider, ProtocolVerifierBundle, ReconnectBackoff, ResourceLimits,
    Result, STABLE_SESSION_WINDOW, SYNC_VALIDATION_TIMEOUT, Semaphore, SessionAuthenticator,
    SessionId, SessionRegistrationGuard, StartupIgnore, SyncEvent, SyncObjectSelector,
    TransactionBatchLimits, TxGossipResult, ValidatorRuntime, Weak, anyhow, async_trait,
    canonical_transaction_id, connect_mtls, drive_acceptor_handshake_from_claim,
    drive_dialer_handshake, ensure, fresh_nonce, gossip_now, peer_frame_limits,
    receive_dial_hello_claim, spawn_peer_session,
};

pub struct P2pNetwork {
    tasks: Vec<JoinHandle<()>>,
}

pub(super) struct P2pTaskLiveness {
    registry: P2pHandle,
}

impl P2pTaskLiveness {
    pub(super) fn new(registry: P2pHandle) -> Self {
        Self { registry }
    }
}

impl Drop for P2pTaskLiveness {
    fn drop(&mut self) {
        self.registry.mark_supervisor_stopped();
    }
}

impl Drop for P2pNetwork {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(super) struct SelectedCodecProvider {
    pub(super) bundle: Arc<dyn ProtocolVerifierBundle>,
}

impl ProtocolCodecProvider for SelectedCodecProvider {
    fn codec(&self) -> &dyn ProtocolCodec {
        self.bundle.codec()
    }
}

pub(super) struct PeerRuntimeConfig {
    pub(super) local_node_id: NodeId,
    pub(super) genesis: Arc<types::GenesisContext>,
    pub(super) signing_key: Arc<crypto::Ed25519KeyPair>,
    pub(super) agreement_secret: Arc<crypto::X25519Secret>,
    pub(super) local_tls_leaf_sha256: Hash32,
    pub(super) boot_id: BootId,
    pub(super) connection_generation: AtomicU64,
    pub(super) codec: Arc<dyn ProtocolCodecProvider>,
    pub(super) cpu_slots: Arc<runtime_transport::PeerCpuSlots>,
    pub(super) identity: Arc<runtime_transport::MtlsIdentityPem>,
    pub(super) routes: Arc<BTreeMap<NodeId, LoadedPeerRoute>>,
    pub(super) routes_by_tls_leaf: Arc<BTreeMap<Hash32, NodeId>>,
    pub(super) transaction_batch_limits: TransactionBatchLimits,
    pub(super) max_frame_bytes: usize,
    pub(super) outbound_queue_bound: usize,
    pub(super) max_pending_protocol_sends_per_peer: usize,
    pub(super) inbound_connection_limit_per_peer: usize,
    pub(super) inbound_connections_per_peer: Mutex<BTreeMap<NodeId, usize>>,
    pub(super) startup_ignore: StartupIgnore,
}

impl PeerRuntimeConfig {
    fn next_connection_generation(&self) -> Result<u64> {
        self.connection_generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| anyhow!("P2P connection generation exhausted"))
    }

    fn party(&self, remote: NodeId) -> Result<HandshakeParty> {
        let route = self.routes.get(&remote).context("peer route is absent")?;
        ensure!(route.node_id == remote, "peer route identity mismatch");
        Ok(HandshakeParty::new(
            Arc::clone(&self.genesis),
            self.local_node_id,
            remote,
            self.boot_id,
            self.next_connection_generation()?,
            self.local_tls_leaf_sha256,
            route.tls_leaf_sha256,
            Arc::clone(&self.signing_key),
        )?)
    }

    fn peer_for_tls_leaf(&self, tls_leaf_sha256: Hash32) -> Result<NodeId> {
        self.routes_by_tls_leaf
            .get(&tls_leaf_sha256)
            .copied()
            .context("authenticated TLS leaf is not a configured peer")
    }

    fn try_acquire_inbound_peer(self: &Arc<Self>, peer: NodeId) -> Result<InboundPeerPermit> {
        let mut connections = self
            .inbound_connections_per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = connections.entry(peer).or_default();
        ensure!(
            *current < self.inbound_connection_limit_per_peer,
            "per-peer inbound P2P connection limit reached"
        );
        *current += 1;
        Ok(InboundPeerPermit {
            config: Arc::clone(self),
            peer,
        })
    }
}

pub(super) struct InboundPeerPermit {
    config: Arc<PeerRuntimeConfig>,
    peer: NodeId,
}

impl Drop for InboundPeerPermit {
    fn drop(&mut self) {
        let mut connections = self
            .config
            .inbound_connections_per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(current) = connections.get_mut(&self.peer) {
            *current = current.saturating_sub(1);
            if *current == 0 {
                connections.remove(&self.peer);
            }
        }
    }
}

impl P2pNetwork {
    #[allow(clippy::too_many_arguments)]
    /// Starts authenticated peer sessions and batch propagation.
    /// # Errors
    /// Returns configuration, listener, or session setup errors.
    pub async fn start(
        loaded: LoadedP2pConfig,
        local_node_id: NodeId,
        genesis: Arc<types::GenesisContext>,
        signing_key: Arc<crypto::Ed25519KeyPair>,
        agreement_secret: Arc<crypto::X25519Secret>,
        resources: &ResourceLimits,
        ignore_reconnect_messages: bool,
        registry: P2pHandle,
        runtime: Weak<ValidatorRuntime>,
        bundle: Arc<dyn ProtocolVerifierBundle>,
    ) -> Result<Self> {
        if loaded.peers.is_empty() {
            return Ok(Self { tasks: Vec::new() });
        }
        let codec: Arc<dyn ProtocolCodecProvider> = Arc::new(SelectedCodecProvider { bundle });
        let limits = &genesis.genesis.consensus_critical_limits;
        let (transaction_batch_limits, max_frame_bytes) = peer_frame_limits(limits)?;
        let startup_ignore = if ignore_reconnect_messages {
            StartupIgnore::debug_once(canonical_transaction_id)
        } else {
            StartupIgnore::default()
        };
        let config = Arc::new(PeerRuntimeConfig {
            local_node_id,
            genesis,
            signing_key,
            agreement_secret,
            local_tls_leaf_sha256: loaded.local_tls_leaf_sha256,
            boot_id: crypto::generate_boot_id()?,
            connection_generation: AtomicU64::new(1),
            codec,
            cpu_slots: Arc::new(runtime_transport::PeerCpuSlots::new(
                resources.runtime_workers.map_or_else(
                    || std::thread::available_parallelism().map_or(1, usize::from),
                    usize::from,
                ),
            )),
            identity: Arc::new(loaded.identity),
            routes: Arc::new(loaded.peers),
            routes_by_tls_leaf: Arc::new(loaded.peers_by_tls_leaf),
            transaction_batch_limits,
            max_frame_bytes,
            outbound_queue_bound: usize::try_from(resources.p2p_outbound_queue_bound)?,
            max_pending_protocol_sends_per_peer: usize::try_from(
                resources.max_pending_protocol_sends_per_peer,
            )?,
            inbound_connection_limit_per_peer: usize::try_from(
                resources.p2p_inbound_connection_limit_per_peer,
            )?,
            inbound_connections_per_peer: Mutex::new(BTreeMap::new()),
            startup_ignore,
        });
        registry.register_gossip_targets(config.routes.keys().copied())?;
        let listener = Arc::new(
            MtlsFrameListener::bind(loaded.listen, &config.identity, max_frame_bytes).await?,
        );
        let gossip_runtime = runtime.clone();
        let ingress: Arc<dyn PeerIngress> = Arc::new(NodePeerIngress {
            runtime: Arc::new(ValidatorRuntimeIngress { runtime }),
            peers: registry.clone(),
        });
        let accept_config = Arc::clone(&config);
        let accept_registry = registry.clone();
        let accept_ingress = Arc::clone(&ingress);
        let inbound_connections = Arc::new(Semaphore::new(usize::try_from(
            resources.p2p_inbound_connection_limit,
        )?));
        let accept_liveness = P2pTaskLiveness::new(registry.clone());
        let accept_task = tokio::spawn(async move {
            let _liveness = accept_liveness;
            accept_loop(
                listener,
                accept_config,
                accept_registry,
                accept_ingress,
                inbound_connections,
            )
            .await;
        });
        let gossip_registry = registry.clone();
        let gossip_liveness = P2pTaskLiveness::new(registry.clone());
        let gossip_task = tokio::spawn(async move {
            let _liveness = gossip_liveness;
            gossip_retry_loop(gossip_registry, Some(gossip_runtime)).await;
        });
        let mut tasks = vec![accept_task, gossip_task];
        for remote in config.routes.keys().copied() {
            if local_node_id < remote {
                let dial_config = Arc::clone(&config);
                let dial_registry = registry.clone();
                let dial_ingress = Arc::clone(&ingress);
                let dial_liveness = P2pTaskLiveness::new(registry.clone());
                tasks.push(tokio::spawn(async move {
                    let _liveness = dial_liveness;
                    dial_loop(remote, dial_config, dial_registry, dial_ingress).await;
                }));
            }
        }
        Ok(Self { tasks })
    }
}

pub(super) async fn gossip_retry_loop(
    registry: P2pHandle,
    runtime: Option<Weak<ValidatorRuntime>>,
) {
    let mut retry_tick = tokio::time::interval(GOSSIP_RETRY_INTERVAL);
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rescan_backoff = BTreeMap::<NodeId, GossipRescanBackoff>::new();
    let mut rescan_tasks = JoinSet::new();
    let mut last_rescan_peer = None;
    loop {
        let (flush_deadline, pending_work) = {
            let gossip = registry
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (gossip.next_flush_deadline(), gossip.has_pending_work())
        };
        tokio::select! {
            _ = retry_tick.tick(), if pending_work => {}
            () = registry.inner.gossip_wakeup.notified() => {}
            () = async {
                match flush_deadline {
                    Some(deadline) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            completion = rescan_tasks.join_next(), if !rescan_tasks.is_empty() => {
                if let Some(completion) = completion {
                    match completion {
                        Ok((peer, Ok(GossipRescanOutcome::Idle))) => {
                            rescan_backoff.remove(&peer);
                        }
                        Ok((peer, Ok(GossipRescanOutcome::Deferred))) => {
                            let _ = peer;
                        }
                        Ok((peer, Ok(GossipRescanOutcome::Progressed))) => {
                            let cursor_remains = registry
                                .inner
                                .gossip
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .retry_cursor(peer)
                                .is_some();
                            if cursor_remains {
                                rescan_backoff.insert(
                                    peer,
                                    GossipRescanBackoff::after_progress(gossip_now()),
                                );
                            } else {
                                rescan_backoff.remove(&peer);
                            }
                        }
                        Ok((peer, Ok(GossipRescanOutcome::NoProgress))) => {
                            let now = gossip_now();
                            let previous = rescan_backoff.get(&peer).copied();
                            rescan_backoff.insert(
                                peer,
                                GossipRescanBackoff::after_no_progress(previous, now),
                            );
                        }
                        Ok((peer, Err(error))) => {
                            let now = gossip_now();
                            let previous = rescan_backoff.get(&peer).copied();
                            rescan_backoff.insert(
                                peer,
                                GossipRescanBackoff::after_no_progress(previous, now),
                            );
                            tracing::error!(target: "dataplane::peers", peer = peer.0, %error, "transaction gossip rescan failed");
                        }
                        Err(error) => {
                            tracing::error!(target: "dataplane::peers", %error, "transaction gossip rescan task failed");
                        }
                    }
                }
            }
        }
        let peers = registry
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peers();
        for peer in &peers {
            let peer = *peer;
            if let Err(error) = registry.drive_gossip_peer(peer) {
                tracing::error!(target: "dataplane::peers", peer = peer.0, %error, "transaction gossip retry pump failed");
            }
        }
        if rescan_tasks.is_empty()
            && let Some(runtime) = runtime.as_ref()
            && let Some(peer) = next_rescan_peer(
                &registry,
                &peers,
                last_rescan_peer,
                &rescan_backoff,
                gossip_now(),
            )
        {
            last_rescan_peer = Some(peer);
            let registry = registry.clone();
            let runtime = runtime.clone();
            rescan_tasks.spawn(async move {
                let result = registry.refill_gossip_cursor(peer, &runtime).await;
                (peer, result)
            });
        }
    }
}

pub(super) fn next_rescan_peer(
    registry: &P2pHandle,
    peers: &[NodeId],
    last_peer: Option<NodeId>,
    backoff: &BTreeMap<NodeId, GossipRescanBackoff>,
    now: Instant,
) -> Option<NodeId> {
    let start = last_peer
        .and_then(|last| peers.iter().position(|peer| *peer > last))
        .unwrap_or(0);
    (0..peers.len()).find_map(|offset| {
        let peer = peers[(start + offset) % peers.len()];
        let due = backoff
            .get(&peer)
            .is_none_or(|state| now >= state.next_attempt);
        if !due {
            return None;
        }
        let resident_capacity = {
            let gossip = registry
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gossip.retry_cursor(peer).is_some()
                && gossip
                    .enqueue_capacity(peer)
                    .is_some_and(|capacity| capacity.items > 0 && capacity.bytes > 0)
        };
        let transport_capacity = registry
            .sender(peer)
            .is_ok_and(|sender| sender.transaction_candidate_capacity() > 0);
        (resident_capacity && transport_capacity).then_some(peer)
    })
}

pub(super) async fn dial_loop(
    remote: NodeId,
    config: Arc<PeerRuntimeConfig>,
    registry: P2pHandle,
    ingress: Arc<dyn PeerIngress>,
) {
    let mut backoff = ReconnectBackoff::new();
    loop {
        let attempt = dial_once_observed(remote, &config, &registry, Arc::clone(&ingress)).await;
        let delay = backoff.next_delay_after(attempt.reset_backoff);
        if let Err(error) = attempt.result {
            tracing::debug!(target: "dataplane::peers", remote = remote.0, %error, retry_ms = delay.as_millis(), "P2P dial/session ended");
        }
        tokio::time::sleep(delay).await;
    }
}

pub(super) struct DialAttemptOutcome {
    reset_backoff: bool,
    result: Result<()>,
}

#[cfg(test)]
pub(super) async fn dial_once(
    remote: NodeId,
    config: &Arc<PeerRuntimeConfig>,
    registry: &P2pHandle,
    ingress: Arc<dyn PeerIngress>,
) -> Result<()> {
    dial_once_observed(remote, config, registry, ingress)
        .await
        .result
}

pub(super) async fn dial_once_observed(
    remote: NodeId,
    config: &Arc<PeerRuntimeConfig>,
    registry: &P2pHandle,
    ingress: Arc<dyn PeerIngress>,
) -> DialAttemptOutcome {
    let connection = async {
        let route = config.routes.get(&remote).context("dial route missing")?;
        let mut transport = connect_mtls(
            route.endpoint,
            &route.tls_server_name,
            &config.identity,
            config.max_frame_bytes,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        let party = config.party(remote)?;
        let established = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            drive_dialer_handshake(&mut transport, &party, fresh_nonce()?),
        )
        .await
        .map_err(|_| anyhow!("dial handshake timed out"))??;
        Ok::<_, anyhow::Error>((transport, established))
    }
    .await;
    let (transport, established) = match connection {
        Ok(established) => established,
        Err(error) => {
            return DialAttemptOutcome {
                reset_backoff: false,
                result: Err(error),
            };
        }
    };
    let established_at = Instant::now();
    let result = run_established(transport, established, config, registry, ingress).await;
    DialAttemptOutcome {
        reset_backoff: established_at.elapsed() >= STABLE_SESSION_WINDOW,
        result,
    }
}

pub(super) async fn accept_loop(
    listener: Arc<MtlsFrameListener>,
    config: Arc<PeerRuntimeConfig>,
    registry: P2pHandle,
    ingress: Arc<dyn PeerIngress>,
    inbound_connections: Arc<Semaphore>,
) {
    let mut connection_tasks = JoinSet::new();
    loop {
        tokio::select! {
            completion = connection_tasks.join_next(), if !connection_tasks.is_empty() => {
                if let Some(Err(error)) = completion {
                    tracing::debug!(target: "dataplane::peers", %error, "inbound P2P connection task failed");
                }
            }
            accepted = listener.accept_pending() => {
                match accepted {
                    Ok(pending) => {
                        let Ok(connection_permit) = Arc::clone(&inbound_connections).try_acquire_owned()
                        else {
                            tracing::debug!(target: "dataplane::peers", "global inbound P2P connection limit reached");
                            continue;
                        };
                        let connection_config = Arc::clone(&config);
                        let connection_registry = registry.clone();
                        let connection_ingress = Arc::clone(&ingress);
                        connection_tasks.spawn(async move {
                            let _connection_permit = connection_permit;
                            match pending.authenticate(HANDSHAKE_TIMEOUT).await {
                                Ok(transport) => {
                                    if let Err(error) = accept_authenticated_once(
                                        transport,
                                        &connection_config,
                                        &connection_registry,
                                        connection_ingress,
                                    )
                                    .await
                                    {
                                        tracing::debug!(target: "dataplane::peers", %error, "accepted P2P session ended");
                                    }
                                }
                                Err(error) => {
                                    tracing::debug!(target: "dataplane::peers", %error, "inbound P2P TLS authentication failed");
                                }
                            }
                        });
                    }
                    Err(error) => {
                        tracing::debug!(target: "dataplane::peers", %error, "P2P TLS accept failed");
                        tokio::time::sleep(INITIAL_RECONNECT_DELAY).await;
                    }
                }
            }
        }
    }
}

pub(super) async fn accept_authenticated_once(
    mut transport: AuthenticatedFrameTransport,
    config: &Arc<PeerRuntimeConfig>,
    registry: &P2pHandle,
    ingress: Arc<dyn PeerIngress>,
) -> Result<()> {
    let certificate_peer = config.peer_for_tls_leaf(transport.remote_leaf_sha256())?;
    ensure!(
        certificate_peer < config.local_node_id,
        "only the lower NodeId may dial a validator pair"
    );
    let _peer_permit = config.try_acquire_inbound_peer(certificate_peer)?;
    let claim = tokio::time::timeout(HANDSHAKE_TIMEOUT, receive_dial_hello_claim(&mut transport))
        .await
        .map_err(|_| anyhow!("DialHello claim timed out"))??;
    let remote = claim.claimed_node_id();
    ensure!(
        remote == certificate_peer,
        "DialHello peer differs from its authenticated TLS leaf"
    );
    ensure!(
        remote < config.local_node_id,
        "only the lower NodeId may dial a validator pair"
    );
    let party = config.party(remote)?;
    let established = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        drive_acceptor_handshake_from_claim(&mut transport, &party, claim, fresh_nonce()?),
    )
    .await
    .map_err(|_| anyhow!("accept handshake timed out"))??;
    run_established(transport, established, config, registry, ingress).await
}

pub(super) async fn run_established(
    transport: AuthenticatedFrameTransport,
    established: runtime_transport::EstablishedHandshake,
    config: &PeerRuntimeConfig,
    registry: &P2pHandle,
    ingress: Arc<dyn PeerIngress>,
) -> Result<()> {
    let remote = established.remote_node_id;
    let authenticator = SessionAuthenticator::new(
        Arc::clone(&config.genesis),
        config.local_node_id,
        remote,
        Arc::clone(&config.signing_key),
        config.agreement_secret.as_ref(),
    )?;
    let handle = spawn_peer_session(
        transport,
        PeerSessionConfig {
            genesis: Arc::clone(&config.genesis),
            handshake: established,
            authenticator,
            codec: Arc::clone(&config.codec),
            cpu_slots: Arc::clone(&config.cpu_slots),
            transaction_batch_limits: config.transaction_batch_limits,
            max_frame_bytes: config.max_frame_bytes,
            outbound_queue_bound: config.outbound_queue_bound,
            max_pending_protocol_sends_per_peer: config.max_pending_protocol_sends_per_peer,
            startup_ignore: config.startup_ignore.clone(),
        },
        ingress,
    )?;
    let registration = match registry.install(remote, handle.sender(), || handle.activate()) {
        Ok(registration) => registration,
        Err(error) => {
            handle.abort();
            return Err(error);
        }
    };
    let _registration = SessionRegistrationGuard::new(registry, remote, registration);
    tracing::info!(target: "dataplane::peers", remote = remote.0, "authenticated P2P session established");
    handle.wait().await.map_err(anyhow::Error::from)
}

#[async_trait]
pub(super) trait NodeRuntimeIngress: Send + Sync {
    async fn register_protocol(
        &self,
    ) -> Result<Option<Box<dyn runtime_transport::RegisteredProtocolIngress>>> {
        Ok(None)
    }

    fn is_live(&self) -> bool;

    async fn submit_authenticated_protocol(&self, protocol: AuthenticatedProtocol) -> Result<()>;

    async fn admit_remote(&self, candidates: Vec<Vec<u8>>) -> Result<Vec<TxGossipResult>>;

    async fn resolve_peer_sync(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<Vec<consensus_api::AvailableObject>>;
    async fn resolve_peer_request(
        &self,
        request: types::SyncRequestCore,
    ) -> Result<Vec<consensus_api::AvailableObject>> {
        self.resolve_peer_sync(request.selector).await
    }
}

pub(super) struct ValidatorRuntimeIngress {
    runtime: Weak<ValidatorRuntime>,
}

#[async_trait]
impl NodeRuntimeIngress for ValidatorRuntimeIngress {
    async fn register_protocol(
        &self,
    ) -> Result<Option<Box<dyn runtime_transport::RegisteredProtocolIngress>>> {
        let registration = self
            .runtime
            .upgrade()
            .context("validator runtime stopped")?
            .register_protocol_ingress()
            .await?;
        Ok(Some(Box::new(registration)))
    }

    fn is_live(&self) -> bool {
        self.runtime.strong_count() > 0
    }

    async fn submit_authenticated_protocol(&self, protocol: AuthenticatedProtocol) -> Result<()> {
        self.runtime
            .upgrade()
            .context("validator runtime stopped")?
            .submit_authenticated_protocol(protocol)
            .await
    }

    async fn admit_remote(&self, candidates: Vec<Vec<u8>>) -> Result<Vec<TxGossipResult>> {
        Ok(self
            .runtime
            .upgrade()
            .context("validator runtime stopped")?
            .admit_remote(candidates)
            .await)
    }

    async fn resolve_peer_sync(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<Vec<consensus_api::AvailableObject>> {
        self.runtime
            .upgrade()
            .context("validator runtime stopped")?
            .resolve_peer_sync(selector)
            .await
    }
    async fn resolve_peer_request(
        &self,
        request: types::SyncRequestCore,
    ) -> Result<Vec<consensus_api::AvailableObject>> {
        self.runtime
            .upgrade()
            .context("validator runtime stopped")?
            .resolve_peer_request(request)
            .await
    }
}

pub(super) struct NodePeerIngress {
    pub(super) runtime: Arc<dyn NodeRuntimeIngress>,
    pub(super) peers: P2pHandle,
}

#[async_trait]
impl PeerIngress for NodePeerIngress {
    async fn register_protocol(
        &self,
    ) -> std::result::Result<
        Option<Box<dyn runtime_transport::RegisteredProtocolIngress>>,
        PeerIngressError,
    > {
        self.runtime
            .register_protocol()
            .await
            .map_err(|_| PeerIngressError::Rejected("protocol ingress registration failed"))
    }

    async fn accept(
        &self,
        remote_node_id: NodeId,
        session_id: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        if !self.runtime.is_live() {
            return Err(PeerIngressError::Rejected("validator runtime stopped"));
        }
        match event {
            InboundEvent::Protocol(protocol) => {
                self.runtime
                    .submit_authenticated_protocol(protocol)
                    .await
                    .map_err(|error| {
                        if matches!(
                            error.downcast_ref::<runtime_host::HostError>(),
                            Some(runtime_host::HostError::IngressBackpressured)
                        ) {
                            PeerIngressError::Retry
                        } else {
                            PeerIngressError::Rejected("consensus protocol ingress rejected")
                        }
                    })?;
            }
            InboundEvent::TransactionCandidates(candidates) => {
                let sender = self
                    .peers
                    .sender(remote_node_id)
                    .map_err(|_| PeerIngressError::Rejected("transaction session closed"))?;
                if sender.session_id() != session_id {
                    return Ok(());
                }
                let results = self
                    .runtime
                    .admit_remote(candidates)
                    .await
                    .map_err(|_| PeerIngressError::Rejected("transaction admission stopped"))?;
                if !results.is_empty() {
                    sender
                        .send_transaction_results(&results)
                        .await
                        .map_err(|_| {
                            PeerIngressError::Rejected("transaction result queue rejected")
                        })?;
                }
            }
            InboundEvent::Sync(SyncEvent::Request(request)) => {
                let scope = request.scope.clone();
                let Some(permit) = self.peers.try_acquire_sync_response(remote_node_id) else {
                    self.peers
                        .try_send_sync_overloaded(remote_node_id, scope)
                        .map_err(|_| {
                            PeerIngressError::Rejected("sync overload response rejected")
                        })?;
                    return Ok(());
                };
                let Some(byte_lease) = self.peers.try_reserve_outgoing_sync_bytes(remote_node_id)
                else {
                    self.peers
                        .try_send_sync_overloaded(remote_node_id, scope)
                        .map_err(|_| {
                            PeerIngressError::Rejected("sync overload response rejected")
                        })?;
                    return Ok(());
                };
                // Capture before detaching object resolution, so a delayed old
                // request cannot attach its response to a replacement session.
                let Ok(sender) = self.peers.sender(remote_node_id) else {
                    self.peers
                        .try_send_sync_overloaded(remote_node_id, scope)
                        .map_err(|_| {
                            PeerIngressError::Rejected("sync overload response rejected")
                        })?;
                    return Ok(());
                };
                let runtime = Arc::clone(&self.runtime);
                let peers = self.peers.clone();
                tokio::spawn(async move {
                    let retry_scope = scope.clone();
                    let _permit = permit;
                    let resolved = tokio::time::timeout(
                        SYNC_VALIDATION_TIMEOUT,
                        runtime.resolve_peer_request(request.clone()),
                    )
                    .await;
                    let response = match resolved {
                        Ok(Ok(objects)) if !objects.is_empty() => {
                            peers
                                .respond_sync(&sender, request, objects, byte_lease)
                                .await
                        }
                        Ok(Ok(_) | Err(_)) | Err(_) => {
                            P2pHandle::send_sync_unavailable(&sender, scope).await
                        }
                    };
                    if let Err(error) = response {
                        if let Err(feedback_error) =
                            P2pHandle::try_send_sync_overloaded_to(&sender, retry_scope)
                        {
                            tracing::debug!(target: "dataplane::peers",
                                remote = remote_node_id.0,
                                %feedback_error,
                                "P2P sync timeout feedback ended"
                            );
                        }
                        tracing::debug!(target: "dataplane::peers", remote = remote_node_id.0, %error, "P2P sync responder ended");
                    }
                });
            }
            InboundEvent::Sync(
                event @ (SyncEvent::Manifest(_) | SyncEvent::Chunk(_) | SyncEvent::Error(_)),
            ) => {
                self.peers
                    .accept_sync_response(remote_node_id, event)
                    .map_err(|_| PeerIngressError::Rejected("sync response correlation failed"))?;
            }
            InboundEvent::Sync(event @ (SyncEvent::Complete(_) | SyncEvent::Cancel(_))) => {
                P2pHandle::accept_sync_terminal(remote_node_id, event);
            }
            InboundEvent::Control(ControlEvent::Ping(Ping { nonce })) => {
                self.peers
                    .send_control_backpressured(remote_node_id, &ControlEvent::Pong(Pong { nonce }))
                    .await
                    .map_err(|_| PeerIngressError::Rejected("PONG queue rejected"))?;
            }
            InboundEvent::Control(ControlEvent::Close(_) | ControlEvent::Error(_)) => {
                return Err(PeerIngressError::Rejected("remote closed the session"));
            }
            InboundEvent::TransactionResults(results) => {
                self.peers
                    .accept_gossip_results(remote_node_id, session_id, &results);
            }
            InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) => {
                self.peers.accept_protocol_ack(
                    remote_node_id,
                    session_id,
                    acknowledgement.message_id,
                    acknowledgement.retry,
                );
            }
            InboundEvent::Control(ControlEvent::Pong(_)) => {}
        }
        Ok(())
    }
}
