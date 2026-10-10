use super::{
    Arc, AtomicBool, AtomicU64, AtomicUsize, BTreeMap, Context, ControlEvent, FrameWriteReceipt,
    Future, GOSSIP_ACK_TIMEOUT, GOSSIP_RESIDENT_BATCHES_PER_PEER, GossipAcknowledgement,
    GossipCoalescer, GossipConfig, GossipDisposition, GossipDriveOutcome, GossipError,
    GossipFlightState, GossipFlights, GossipRescanOutcome, GossipRescanPage, GossipResultOutcome,
    GossipRetryCursor, GossipWriteCompletion, Hash32, Instant, MAX_TRANSACTION_BATCH_ITEMS, Mutex,
    NodeId, Notify, Ordering, P2pHandle, P2pRegistry, P2pSendError, PendingProtocolAckGuard,
    PendingProtocolAcknowledgement, PendingSync, PendingSyncGuard, PendingSyncState,
    ProtocolAcknowledgement, ProtocolSendReservation, ProtocolWriteOrderEntry, ReassembledSync,
    RegisteredPeer, RemotePeerSender, ResourceLimits, Result, RwLock, SYNC_FRAME_QUEUE_TIMEOUT,
    SYNC_IDLE_TIMEOUT, SYNC_QUEUE_RETRY_DELAY, SYNC_VALIDATION_TIMEOUT, Semaphore, SessionId,
    SyncByteBudget, SyncByteLease, SyncCancel, SyncComplete, SyncError, SyncEvent, SyncReassembler,
    SyncRequestCore, SyncResponsePermit, SyncResponsePlan, SyncScope, TransportError,
    TxGossipResult, TxGossipResultCode, TxId, Validate, ValidatorRuntime, Weak, anyhow,
    await_sync_completion, ensure, gossip_now, gossip_retry_delay, hold_sync_bytes_until_write,
    oneshot, sync_scope, sync_transfer_deadline,
};

impl P2pHandle {
    /// Creates bounded session, gossip, and SYNC registries.
    /// # Errors
    /// Rejects invalid or unrepresentable resource bounds.
    pub fn new(genesis: &types::GenesisContext, resources: &ResourceLimits) -> Result<Self> {
        let required_connected_remotes = genesis
            .manifest
            .expected_n
            .checked_sub(genesis.manifest.fault_bound_f)
            .and_then(|value| value.checked_sub(genesis.manifest.sleep_bound_s))
            .and_then(|value| value.checked_sub(1))
            .context("protocol connectivity quorum underflow")?
            as usize;
        let maximum_peers = genesis.committee.members.len().saturating_sub(1).max(1);
        let max_sync_sessions = maximum_peers
            .checked_mul(usize::try_from(
                resources.max_pending_protocol_sends_per_peer,
            )?)
            .context("P2P sync session bound overflow")?;
        let max_pending_protocol_acks_per_peer =
            usize::try_from(resources.max_pending_protocol_sends_per_peer)?;
        ensure!(
            max_pending_protocol_acks_per_peer > 0,
            "protocol SEND window must be positive"
        );
        let sync_fault_slots = u64::from(genesis.manifest.fault_bound_f)
            .checked_add(1)
            .context("P2P sync fault slot overflow")?;
        let sync_direction_byte_budget = genesis
            .genesis
            .consensus_critical_limits
            .max_sync_session_bytes
            .checked_mul(sync_fault_slots)
            .context("P2P directional sync byte budget overflow")?;
        let _total_sync_byte_budget = sync_direction_byte_budget
            .checked_mul(2)
            .context("P2P aggregate sync byte budget overflow")?;
        let configured_pending_items = usize::try_from(resources.max_pending_transactions)?;
        let maximum_transaction_bytes =
            usize::try_from(genesis.genesis.consensus_critical_limits.max_tx_bytes)?;
        let configured_pending_bytes = configured_pending_items
            .checked_mul(maximum_transaction_bytes)
            .context("P2P gossip byte bound overflow")?;
        let maximum_batch_items = usize::try_from(
            genesis
                .genesis
                .consensus_critical_limits
                .max_transactions_per_block
                .min(MAX_TRANSACTION_BATCH_ITEMS),
        )?
        .min(configured_pending_items)
        .max(1);
        let maximum_batch_bytes =
            usize::try_from(genesis.genesis.consensus_critical_limits.max_block_bytes)?
                .min(resources.network.gossip_batch_bytes.get())
                .min(configured_pending_bytes)
                .max(maximum_transaction_bytes);
        let gossip_window = resources
            .network
            .gossip_window
            .get()
            .min(runtime_transport::MAX_TRANSACTION_GOSSIP_WINDOW)
            .min(resources.p2p_outbound_queue_bound as usize)
            .min(configured_pending_items)
            .max(1);
        let resident_batches = GOSSIP_RESIDENT_BATCHES_PER_PEER.max(gossip_window);
        let maximum_pending_items = maximum_batch_items
            .checked_mul(resident_batches)
            .context("P2P gossip resident item bound overflow")?
            .min(configured_pending_items)
            .max(maximum_batch_items);
        let maximum_pending_bytes = maximum_batch_bytes
            .checked_mul(resident_batches)
            .context("P2P gossip resident byte bound overflow")?
            .min(configured_pending_bytes)
            .max(maximum_batch_bytes);
        let gossip = GossipCoalescer::new(GossipConfig {
            max_peers: maximum_peers,
            max_pending_items_per_peer: maximum_pending_items,
            max_pending_bytes_per_peer: maximum_pending_bytes,
            max_batch_items: maximum_batch_items,
            max_batch_bytes: maximum_batch_bytes,
            max_in_flight_batches: gossip_window,
            flush_interval: std::time::Duration::from_micros(resources.network.gossip_flush_micros),
        })?;
        crypto::validate_genesis_context(genesis)?;
        Ok(Self {
            inner: Arc::new(P2pRegistry {
                sessions: RwLock::new(BTreeMap::new()),
                sessions_changed: Notify::new(),
                next_registration: AtomicU64::new(1),
                established_peer_count: AtomicUsize::new(0),
                required_connected_remotes,
                supervisor_alive: AtomicBool::new(true),
                supervisor_stopped: Notify::new(),
                gossip: Mutex::new(gossip),
                gossip_flight_slots: Mutex::new(BTreeMap::new()),
                gossip_window,
                gossip_wakeup: Notify::new(),
                gossip_rescan_max_items: maximum_batch_items,
                gossip_rescan_max_bytes: maximum_batch_bytes,
                sync_limits: genesis.genesis.consensus_critical_limits.clone(),
                inbound_sync_byte_budget: Arc::new(SyncByteBudget::new(
                    sync_direction_byte_budget,
                )?),
                outbound_sync_byte_budget: Arc::new(SyncByteBudget::new(
                    sync_direction_byte_budget,
                )?),
                max_sync_sessions,
                sync_response_workers: Arc::new(Semaphore::new(maximum_peers)),
                sync_validation_workers: Arc::new(Semaphore::new(maximum_peers)),
                sync_response_peer_workers: Mutex::new(BTreeMap::new()),
                pending_sync: Mutex::new(BTreeMap::new()),
                pending_protocol_acks: Mutex::new(BTreeMap::new()),
                protocol_write_order: Mutex::new(BTreeMap::new()),
                max_pending_protocol_acks_per_peer,
                max_pending_non_control_acks_per_peer: AtomicUsize::new(
                    max_pending_protocol_acks_per_peer,
                ),
                control_send_reserve_configured: AtomicBool::new(false),
            }),
        })
    }

    pub(crate) fn configure_control_send_reserve(&self, control_send_reserve: usize) -> Result<()> {
        let maximum_non_control = self
            .inner
            .max_pending_protocol_acks_per_peer
            .checked_sub(control_send_reserve)
            .context("P2P Control SEND reserve exceeds the exact-ACK window")?;
        ensure!(
            maximum_non_control > 0,
            "P2P Control SEND reserve leaves no ordinary exact-ACK capacity"
        );
        let orders = self
            .inner
            .protocol_write_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self
            .inner
            .control_send_reserve_configured
            .load(Ordering::Acquire)
        {
            ensure!(
                self.inner
                    .max_pending_non_control_acks_per_peer
                    .load(Ordering::Acquire)
                    == maximum_non_control,
                "P2P Control SEND reserve changed after configuration"
            );
            return Ok(());
        }
        let pending = self
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            orders.values().all(|order| order.entries.is_empty()) && pending.is_empty(),
            "P2P Control SEND reserve cannot change with active exact-SEND reservations"
        );
        self.inner
            .max_pending_non_control_acks_per_peer
            .store(maximum_non_control, Ordering::Release);
        self.inner
            .control_send_reserve_configured
            .store(true, Ordering::Release);
        Ok(())
    }

    #[must_use]
    pub(crate) fn established_peer_count(&self) -> usize {
        self.inner.established_peer_count.load(Ordering::Acquire)
    }

    #[must_use]
    pub(crate) fn is_ready(&self) -> bool {
        self.supervisor_alive()
            && self.established_peer_count() >= self.inner.required_connected_remotes
    }

    #[must_use]
    pub(crate) fn supervisor_alive(&self) -> bool {
        self.inner.supervisor_alive.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_supervisor_stopped(&self) {
        loop {
            let stopped = self.inner.supervisor_stopped.notified();
            tokio::pin!(stopped);
            stopped.as_mut().enable();
            if !self.supervisor_alive() {
                return;
            }
            stopped.await;
        }
    }

    pub(super) fn mark_supervisor_stopped(&self) {
        if self.inner.supervisor_alive.swap(false, Ordering::AcqRel) {
            self.inner.supervisor_stopped.notify_waiters();
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_supervisor_for_test(&self) {
        self.mark_supervisor_stopped();
    }

    #[cfg(test)]
    pub(crate) fn max_pending_non_control_sends_per_peer(&self) -> usize {
        self.inner
            .max_pending_non_control_acks_per_peer
            .load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) async fn send_protocol(
        &self,
        peer: NodeId,
        send: &runtime_transport::CanonicalProtocolSend,
    ) -> Result<(), P2pSendError> {
        let reservation = self.reserve_protocol_send(peer, send)?;
        self.send_reserved_protocol(&reservation, send)
            .await
            .map(drop)
    }

    pub(crate) fn reserve_protocol_send(
        &self,
        peer: NodeId,
        send: &runtime_transport::CanonicalProtocolSend,
    ) -> Result<ProtocolSendReservation, P2pSendError> {
        if !self.supervisor_alive() {
            return Err(P2pSendError::Unavailable(peer));
        }
        let message_id = Hash32(send.message_id().0);
        let control = send.is_priority();
        let (sequence, write_ready, wake) = {
            let mut peers = self
                .inner
                .protocol_write_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let order = peers.entry(peer).or_default();
            if order.entries.len() >= self.inner.max_pending_protocol_acks_per_peer
                || (!control
                    && order.non_control_entries
                        >= self
                            .inner
                            .max_pending_non_control_acks_per_peer
                            .load(Ordering::Acquire))
            {
                return Err(P2pSendError::Transport(TransportError::WouldBlock));
            }
            let sequence = order
                .next_sequence
                .checked_add(1)
                .ok_or(P2pSendError::Transport(TransportError::Limit(
                    "protocol SEND sequence exhausted",
                )))?;
            order.next_sequence = sequence;
            let write_ready = Arc::new(Notify::new());
            order.entries.insert(
                sequence,
                ProtocolWriteOrderEntry {
                    writing_registration: None,
                    ready: Arc::clone(&write_ready),
                    control,
                },
            );
            let wake = if order.write_sequence[usize::from(control)].is_none() {
                order.write_sequence[usize::from(control)] = Some(sequence);
                order
                    .write_registration
                    .is_some()
                    .then(|| Arc::clone(&write_ready))
            } else {
                None
            };
            if !control {
                order.non_control_entries += 1;
            }
            (sequence, write_ready, wake)
        };
        if let Some(wake) = wake {
            wake.notify_one();
        }
        let acknowledgement = match self.reserve_protocol_ack(peer, message_id) {
            Ok(acknowledgement) => acknowledgement,
            Err(error) => {
                let mut peers = self
                    .inner
                    .protocol_write_order
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let order = peers
                    .get_mut(&peer)
                    .expect("inserted protocol peer write order");
                let (next, capacity_changed) = order.remove(sequence);
                drop(peers);
                if let Some(next) = next {
                    next.notify_one();
                }
                if let Some(capacity_changed) = capacity_changed {
                    capacity_changed.notify_waiters();
                }
                return Err(error);
            }
        };
        Ok(ProtocolSendReservation {
            registry: Arc::clone(&self.inner),
            peer,
            sequence,
            write_ready,
            acknowledgement,
        })
    }

    pub(crate) fn knows_protocol_payload(
        &self,
        peer: NodeId,
        send: &runtime_transport::CanonicalProtocolSend,
    ) -> bool {
        let sessions = self
            .inner
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.supervisor_alive()
            && sessions
                .get(&peer)
                .is_some_and(|registered| registered.sender.knows_relay_payload(send))
    }

    pub(crate) async fn wait_protocol_send_capacity(
        &self,
        peer: NodeId,
        control: bool,
    ) -> Result<(), P2pSendError> {
        loop {
            if !self.supervisor_alive() {
                return Err(P2pSendError::Unavailable(peer));
            }
            let capacity_changed = {
                let peers = self
                    .inner
                    .protocol_write_order
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(order) = peers.get(&peer) else {
                    return Ok(());
                };
                if order.entries.len() < self.inner.max_pending_protocol_acks_per_peer
                    && (control
                        || order.non_control_entries
                            < self
                                .inner
                                .max_pending_non_control_acks_per_peer
                                .load(Ordering::Acquire))
                {
                    return Ok(());
                }
                Arc::clone(&order.capacity_changed)
            };
            let changed = capacity_changed.notified();
            let supervisor_stopped = self.inner.supervisor_stopped.notified();
            tokio::pin!(changed, supervisor_stopped);
            changed.as_mut().enable();
            supervisor_stopped.as_mut().enable();
            if !self.supervisor_alive() {
                return Err(P2pSendError::Unavailable(peer));
            }
            let available = {
                let peers = self
                    .inner
                    .protocol_write_order
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                peers.get(&peer).is_none_or(|order| {
                    order.entries.len() < self.inner.max_pending_protocol_acks_per_peer
                        && (control
                            || order.non_control_entries
                                < self
                                    .inner
                                    .max_pending_non_control_acks_per_peer
                                    .load(Ordering::Acquire))
                })
            };
            if available {
                return Ok(());
            }
            tokio::select! {
                () = &mut changed => {}
                () = &mut supervisor_stopped => {
                    return Err(P2pSendError::Unavailable(peer));
                }
            }
        }
    }

    /// Returns true after a wire ACK, false when the peer already supplied the
    /// exact relayable payload in the active session. Both retire the SEND.
    pub(crate) async fn send_reserved_protocol(
        &self,
        reservation: &ProtocolSendReservation,
        send: &runtime_transport::CanonicalProtocolSend,
    ) -> Result<bool, P2pSendError> {
        if !Arc::ptr_eq(&reservation.registry, &self.inner)
            || reservation.acknowledgement.key != (reservation.peer, Hash32(send.message_id().0))
        {
            return Err(P2pSendError::Transport(TransportError::Domain(
                "protocol SEND reservation",
            )));
        }
        let peer = reservation.peer;
        loop {
            if reservation.is_acknowledged() {
                return reservation.acknowledgement_result().map(|()| true);
            }
            if !self.supervisor_alive() {
                return Err(P2pSendError::Unavailable(peer));
            }
            let session_changed = self.inner.sessions_changed.notified();
            let supervisor_stopped = self.inner.supervisor_stopped.notified();
            tokio::pin!(session_changed, supervisor_stopped);
            session_changed.as_mut().enable();
            supervisor_stopped.as_mut().enable();
            let (registration, sender) = match self.registered_sender(peer) {
                Ok(registered) => registered,
                Err(P2pSendError::Unavailable(_)) => {
                    tokio::select! {
                        () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                        () = &mut session_changed => continue,
                        () = &mut supervisor_stopped => {
                            return Err(P2pSendError::Unavailable(peer));
                        }
                    }
                }
                Err(error) => return Err(error),
            };
            reservation
                .acknowledgement
                .acknowledgement
                .bind_registration(registration);
            let write_turn = tokio::select! {
                turn = reservation.acquire_write_turn(registration) => turn,
                () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                () = &mut session_changed => continue,
                () = &mut supervisor_stopped => {
                    return Err(P2pSendError::Unavailable(peer));
                }
            };
            if sender.knows_relay_payload(send) {
                write_turn.admit();
                return Ok(false);
            }
            let queued = tokio::select! {
                biased;
                () = reservation.wait_for_acknowledgement() => {
                    drop(write_turn);
                    return reservation.acknowledgement_result().map(|()| true);
                }
                () = &mut supervisor_stopped => {
                    drop(write_turn);
                    return Err(P2pSendError::Unavailable(peer));
                }
                result = sender.send_protocol_tracked(send) => result,
            };
            let receipt = match queued {
                Ok(receipt) => {
                    write_turn.admit();
                    receipt
                }
                Err(
                    TransportError::QueueClosed
                    | TransportError::WouldBlock
                    | TransportError::IoClosed,
                ) => {
                    drop(write_turn);
                    tokio::select! {
                        () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                        () = &mut session_changed => {}
                        () = &mut supervisor_stopped => {
                            return Err(P2pSendError::Unavailable(peer));
                        }
                    }
                    continue;
                }
                Err(error) => {
                    drop(write_turn);
                    return Err(P2pSendError::Transport(error));
                }
            };
            let written = tokio::select! {
                biased;
                () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                () = &mut supervisor_stopped => {
                    return Err(P2pSendError::Unavailable(peer));
                }
                result = receipt.wait_for_write() => result,
            };
            if let Err(
                TransportError::QueueClosed | TransportError::WouldBlock | TransportError::IoClosed,
            ) = written
            {
                tokio::select! {
                    () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                    () = &mut session_changed => {}
                    () = &mut supervisor_stopped => {
                        return Err(P2pSendError::Unavailable(peer));
                    }
                }
                continue;
            }
            if let Err(error) = written {
                return Err(P2pSendError::Transport(error));
            }
            tokio::select! {
                biased;
                () = reservation.wait_for_acknowledgement() => return reservation.acknowledgement_result().map(|()| true),
                () = &mut supervisor_stopped => {
                    return Err(P2pSendError::Unavailable(peer));
                }
                () = receipt.wait_for_session_close() => {}
            }
            // Re-arm the change notification before looking up the sender on
            // the next iteration. The old session may be removed and its
            // replacement installed before this close receipt is observed.
        }
    }

    pub(super) fn reserve_protocol_ack(
        &self,
        peer: NodeId,
        message_id: Hash32,
    ) -> Result<PendingProtocolAckGuard, P2pSendError> {
        if !self.supervisor_alive() {
            return Err(P2pSendError::Unavailable(peer));
        }
        let mut pending = self
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (peer, message_id);
        if let Some(existing) = pending.get_mut(&key)
            && existing.acknowledgement.state.load(Ordering::Acquire)
                != ProtocolAcknowledgement::RETRY
        {
            existing.users += 1;
            return Ok(PendingProtocolAckGuard {
                registry: Arc::clone(&self.inner),
                key,
                acknowledgement: Arc::clone(&existing.acknowledgement),
            });
        }
        let acknowledgement = Arc::new(ProtocolAcknowledgement::new());
        pending.insert(
            key,
            PendingProtocolAcknowledgement {
                acknowledgement: Arc::clone(&acknowledgement),
                users: 1,
            },
        );
        Ok(PendingProtocolAckGuard {
            registry: Arc::clone(&self.inner),
            key,
            acknowledgement,
        })
    }

    pub(super) fn accept_protocol_ack(
        &self,
        peer: NodeId,
        session_id: SessionId,
        message_id: Hash32,
        retry: bool,
    ) {
        let Some(registration) = self
            .inner
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .filter(|registered| registered.sender.session_id() == session_id)
            .map(|registered| registered.registration)
        else {
            return;
        };
        if let Some(pending) = self
            .inner
            .pending_protocol_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(peer, message_id))
        {
            pending.acknowledgement.acknowledge(registration, retry);
        }
    }

    #[cfg(test)]
    pub(super) fn try_send_control(
        &self,
        peer: NodeId,
        event: &ControlEvent,
    ) -> Result<(), P2pSendError> {
        self.sender(peer)?
            .try_send_control(event)
            .map_err(P2pSendError::Transport)
    }

    pub(super) async fn send_control_backpressured(
        &self,
        peer: NodeId,
        event: &ControlEvent,
    ) -> Result<(), P2pSendError> {
        self.sender(peer)?
            .send_control(event)
            .await
            .map_err(P2pSendError::Transport)
    }

    pub(super) fn try_send_sync(
        &self,
        peer: NodeId,
        event: &SyncEvent,
    ) -> Result<FrameWriteReceipt, P2pSendError> {
        self.sender(peer)?
            .try_send_sync(event)
            .map_err(P2pSendError::Transport)
    }

    pub(super) async fn send_sync_before(
        sender: &RemotePeerSender,
        event: &SyncEvent,
        hard_deadline: tokio::time::Instant,
    ) -> Result<FrameWriteReceipt> {
        let queue_deadline =
            (tokio::time::Instant::now() + SYNC_FRAME_QUEUE_TIMEOUT).min(hard_deadline);
        loop {
            match sender.try_send_sync(event).map_err(P2pSendError::Transport) {
                Ok(receipt) => return Ok(receipt),
                Err(P2pSendError::Transport(TransportError::QueueFull))
                    if tokio::time::Instant::now() < queue_deadline =>
                {
                    tokio::time::sleep(SYNC_QUEUE_RETRY_DELAY).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub(crate) async fn request_sync(
        &self,
        peer: NodeId,
        request: SyncRequestCore,
    ) -> Result<ReassembledSync> {
        request.validate()?;
        let key = (peer, request.scope.sync_session_id);
        let (completion, receiver) = oneshot::channel();
        let progress = Arc::new(Notify::new());
        let validation_started = Arc::new(AtomicBool::new(false));
        let network_deadline = Arc::new(Mutex::new(None));
        let (registration, sender) = {
            // Publish the request under the same registration whose sender is
            // retained below. Removal takes the registry's write lock first.
            let sessions = self
                .inner
                .sessions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let registered = sessions.get(&peer).ok_or(P2pSendError::Unavailable(peer))?;
            let mut pending = self
                .inner
                .pending_sync
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(
                pending.len() < self.inner.max_sync_sessions,
                "local P2P sync session budget is full"
            );
            ensure!(
                !pending.contains_key(&key),
                "duplicate local P2P sync session"
            );
            pending.insert(
                key,
                PendingSync {
                    registration: registered.registration,
                    request: request.clone(),
                    state: PendingSyncState::AwaitManifest,
                    progress: Arc::clone(&progress),
                    validation_started: Arc::clone(&validation_started),
                    network_deadline: Arc::clone(&network_deadline),
                    completion,
                },
            );
            (registered.registration, registered.sender.clone())
        };
        let mut pending_guard = PendingSyncGuard {
            registry: Arc::clone(&self.inner),
            key,
            registration,
            sender,
            cancel_scope: Some(request.scope.clone()),
        };
        Self::send_sync_before(
            &pending_guard.sender,
            &SyncEvent::Request(request),
            tokio::time::Instant::now() + SYNC_FRAME_QUEUE_TIMEOUT,
        )
        .await?;
        let result = await_sync_completion(
            receiver,
            progress,
            validation_started,
            network_deadline,
            SYNC_IDLE_TIMEOUT,
            SYNC_VALIDATION_TIMEOUT,
        )
        .await;
        if result.is_ok() {
            pending_guard.disarm();
        }
        result
    }

    pub(super) fn accept_sync_response(&self, peer: NodeId, event: SyncEvent) -> Result<()> {
        let scope = sync_scope(&event).clone();
        let key = (peer, scope.sync_session_id);
        let Some(mut pending) = self
            .inner
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key)
        else {
            // A bounded timeout/retry may leave valid frames from an old
            // attempt in flight. The distinct session ID makes them harmless.
            return Ok(());
        };
        ensure!(
            scope == pending.request.scope,
            "P2P sync response scope differs from its request"
        );
        match event {
            SyncEvent::Manifest(manifest) => {
                ensure!(
                    manifest.selector == pending.request.selector,
                    "P2P sync manifest selector differs from its request"
                );
                ensure!(
                    matches!(pending.state, PendingSyncState::AwaitManifest),
                    "duplicate P2P sync manifest"
                );
                let Some(reassembler) = SyncReassembler::try_new(
                    manifest,
                    &self.inner.sync_limits,
                    &self.inner.inbound_sync_byte_budget,
                    peer,
                )?
                else {
                    let _ = pending.completion.send(Err(
                        "local P2P sync canonical-byte budget is full".to_owned(),
                    ));
                    return Ok(());
                };
                let deadline = sync_transfer_deadline(
                    tokio::time::Instant::now(),
                    reassembler.declared_bytes(),
                )?;
                *pending
                    .network_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(deadline);
                pending.state = PendingSyncState::Receiving(Box::new(reassembler));
                pending.progress.notify_one();
                self.reinsert_pending_sync(key, pending)
            }
            SyncEvent::Chunk(chunk) => {
                let deadline = *pending
                    .network_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                    let _ = pending
                        .completion
                        .send(Err("P2P sync network receive deadline exceeded".to_owned()));
                    return Ok(());
                }
                let PendingSyncState::Receiving(mut reassembler) =
                    std::mem::replace(&mut pending.state, PendingSyncState::AwaitManifest)
                else {
                    return Err(anyhow!("P2P sync chunk preceded its manifest"));
                };
                let advanced = reassembler.accept_chunk(&chunk)?;
                if advanced {
                    pending.progress.notify_one();
                }
                if reassembler.is_complete() {
                    let Ok(validation_permit) =
                        Arc::clone(&self.inner.sync_validation_workers).try_acquire_owned()
                    else {
                        let _ = pending.completion.send(Err(
                            "local P2P sync validation worker budget is full".to_owned(),
                        ));
                        return Ok(());
                    };
                    pending.validation_started.store(true, Ordering::Release);
                    pending.progress.notify_one();
                    let request = pending.request;
                    let completion = pending.completion;
                    tokio::task::spawn_blocking(move || {
                        let _validation_permit = validation_permit;
                        let response = reassembler.finish(&request);
                        let _ = completion.send(response.map_err(|error| error.to_string()));
                    });
                    Ok(())
                } else {
                    pending.state = PendingSyncState::Receiving(reassembler);
                    self.reinsert_pending_sync(key, pending)
                }
            }
            SyncEvent::Error(error) => {
                let _ = pending.completion.send(Err(format!(
                    "remote P2P sync error code {} (retryable={})",
                    error.error_code, error.retryable
                )));
                Ok(())
            }
            SyncEvent::Request(_) | SyncEvent::Complete(_) | SyncEvent::Cancel(_) => {
                Err(anyhow!("unexpected requester-directed sync event"))
            }
        }
    }

    pub(super) fn reinsert_pending_sync(
        &self,
        key: (NodeId, Hash32),
        pending: PendingSync,
    ) -> Result<()> {
        let sessions = self
            .inner
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions
            .get(&key.0)
            .is_none_or(|registered| registered.registration != pending.registration)
            || pending.completion.is_closed()
        {
            return Ok(());
        }
        let mut pending_sync = self
            .inner
            .pending_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            !pending_sync.contains_key(&key),
            "P2P sync session collided during reassembly"
        );
        pending_sync.insert(key, pending);
        Ok(())
    }

    pub(super) fn try_reserve_outgoing_sync_bytes(&self, peer: NodeId) -> Option<SyncByteLease> {
        self.inner
            .outbound_sync_byte_budget
            .try_reserve(peer, self.inner.sync_limits.max_sync_session_bytes)
    }

    pub(super) fn try_acquire_sync_response(&self, peer: NodeId) -> Option<SyncResponsePermit> {
        let peer_workers = {
            let mut workers = self
                .inner
                .sync_response_peer_workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !workers.contains_key(&peer) && workers.len() >= self.inner.max_sync_sessions {
                return None;
            }
            Arc::clone(
                workers
                    .entry(peer)
                    .or_insert_with(|| Arc::new(Semaphore::new(1))),
            )
        };
        let peer = peer_workers.try_acquire_owned().ok()?;
        let global = Arc::clone(&self.inner.sync_response_workers)
            .try_acquire_owned()
            .ok()?;
        Some(SyncResponsePermit {
            _peer: peer,
            _global: global,
        })
    }

    pub(super) fn accept_sync_terminal(_peer: NodeId, _event: SyncEvent) {
        // COMPLETE/CANCEL is advisory feedback. The responder's active budget
        // is tied to writing its bounded response, not to requester cooperation.
    }

    pub(super) async fn respond_sync(
        &self,
        sender: &RemotePeerSender,
        request: SyncRequestCore,
        objects: Vec<consensus_api::AvailableObject>,
        mut byte_lease: SyncByteLease,
    ) -> Result<()> {
        let limits = self.inner.sync_limits.clone();
        let plan =
            tokio::task::spawn_blocking(move || SyncResponsePlan::new(&request, objects, &limits))
                .await
                .map_err(|error| anyhow!("P2P sync response planning task failed: {error}"))??;
        byte_lease.shrink_to(plan.total_bytes())?;
        let deadline = sync_transfer_deadline(tokio::time::Instant::now(), plan.total_bytes())?;
        let mut last_receipt = None;
        let mut queue_result = match Self::send_sync_before(
            sender,
            &SyncEvent::Manifest(plan.manifest().clone()),
            deadline,
        )
        .await
        {
            Ok(receipt) => {
                last_receipt = Some(receipt);
                Ok(())
            }
            Err(error) => Err(error),
        };
        if queue_result.is_ok() {
            for chunk in plan.iter_chunks() {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        queue_result = Err(error);
                        break;
                    }
                };
                match Self::send_sync_before(sender, &SyncEvent::Chunk(chunk), deadline).await {
                    Ok(receipt) => last_receipt = Some(receipt),
                    Err(error) => {
                        queue_result = Err(error);
                        break;
                    }
                }
            }
        }
        drop(plan);
        let write_result = match last_receipt {
            Some(receipt) => {
                hold_sync_bytes_until_write(
                    async move { receipt.wait_for_write().await },
                    deadline,
                    byte_lease,
                )
                .await
            }
            None => Ok(()),
        };
        write_result?;
        queue_result
    }

    pub(super) fn try_send_sync_overloaded(&self, peer: NodeId, scope: SyncScope) -> Result<()> {
        Self::try_send_sync_overloaded_to(&self.sender(peer)?, scope)
    }

    pub(super) fn try_send_sync_overloaded_to(
        sender: &RemotePeerSender,
        scope: SyncScope,
    ) -> Result<()> {
        match sender.try_send_sync(&SyncEvent::Error(SyncError {
            scope,
            error_code: 7,
            retryable: true,
        })) {
            // This advisory response must not turn local queue pressure into
            // a session failure. The requester's bounded attempt can time out.
            Ok(_) | Err(TransportError::QueueFull) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn send_sync_unavailable(
        sender: &RemotePeerSender,
        scope: SyncScope,
    ) -> Result<()> {
        Self::send_sync_before(
            sender,
            &SyncEvent::Error(SyncError {
                scope,
                error_code: 6,
                retryable: true,
            }),
            tokio::time::Instant::now() + SYNC_FRAME_QUEUE_TIMEOUT,
        )
        .await
        .map(drop)
    }

    pub(crate) fn try_complete_sync(
        &self,
        peer: NodeId,
        scope: SyncScope,
        manifest_id: Hash32,
        verified_object_ids: Vec<Hash32>,
    ) -> Result<()> {
        // COMPLETE is advisory; publishing a verified result must never wait
        // for this peer's outbound queue.
        self.try_send_sync(
            peer,
            &SyncEvent::Complete(SyncComplete {
                scope,
                manifest_id,
                verified_object_ids,
            }),
        )
        .map(drop)
        .map_err(Into::into)
    }

    pub(crate) fn try_cancel_sync(
        &self,
        peer: NodeId,
        scope: SyncScope,
        reason_code: u16,
    ) -> Result<()> {
        // CANCEL is advisory; local cleanup must not wait for a peer queue.
        self.try_send_sync(peer, &SyncEvent::Cancel(SyncCancel { scope, reason_code }))
            .map(drop)
            .map_err(Into::into)
    }

    /// Enqueues one admitted batch for every configured validator target.
    ///
    /// All targets are attempted even when one is overloaded. Once local
    /// admission succeeds, bounded propagation overload is asynchronous: the
    /// coalescer retains one fixed-size rescan cursor and the retry pump reloads
    /// a bounded page from the authoritative admission pool.
    pub(crate) fn gossip(&self, transactions: &[crate::gossip::GossipItem]) -> Result<()> {
        if transactions.is_empty() {
            return Ok(());
        }
        for item in transactions {
            item.request();
        }
        let peers = self
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peers();
        let mut first_error = None;
        for peer in peers {
            // Admission batches can exceed peer residency. Bound each enqueue
            // and visit every suffix so overload remembers its lowest TxId.
            let mut remaining = transactions;
            while !remaining.is_empty() {
                let mut bytes = 0_usize;
                let count = remaining
                    .iter()
                    .take(self.inner.gossip_rescan_max_items)
                    .take_while(|item| {
                        bytes = bytes.saturating_add(item.canonical_len());
                        bytes <= self.inner.gossip_rescan_max_bytes
                    })
                    .count()
                    .max(1);
                let (chunk, rest) = remaining.split_at(count);
                remaining = rest;
                let items = chunk.iter().cloned();
                let outcome = {
                    let mut gossip = self
                        .inner
                        .gossip
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    gossip.try_enqueue(peer, items, gossip_now())
                };
                if let Err(error) = outcome {
                    if error == GossipError::Overloaded {
                        tracing::trace!(target: "dataplane::peers",
                            peer = peer.0,
                            "transaction gossip scheduled a bounded rescan"
                        );
                    } else {
                        first_error.get_or_insert_with(|| anyhow::Error::new(error));
                    }
                }
            }
            self.inner.gossip_wakeup.notify_one();
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    pub(super) async fn refill_gossip_cursor(
        &self,
        peer: NodeId,
        runtime: &Weak<ValidatorRuntime>,
    ) -> Result<GossipRescanOutcome> {
        let Some(runtime) = runtime.upgrade() else {
            return Ok(GossipRescanOutcome::Deferred);
        };
        let transport_has_capacity = self
            .sender(peer)
            .is_ok_and(|sender| sender.transaction_candidate_capacity() > 0);
        self.refill_gossip_cursor_with(
            peer,
            transport_has_capacity,
            |first_rejected, max_items, max_bytes| {
                let runtime = Arc::clone(&runtime);
                async move {
                    runtime
                        .gossip_rescan(peer, first_rejected, max_items, max_bytes)
                        .await
                }
            },
        )
        .await
    }

    pub(super) async fn refill_gossip_cursor_with<F, Fut>(
        &self,
        peer: NodeId,
        transport_has_capacity: bool,
        fetch: F,
    ) -> Result<GossipRescanOutcome>
    where
        F: FnOnce(TxId, usize, usize) -> Fut,
        Fut: Future<Output = Result<Option<GossipRescanPage>>>,
    {
        let (cursor, max_items, max_bytes) = {
            let gossip = self
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(cursor) = gossip.retry_cursor(peer) else {
                return Ok(GossipRescanOutcome::Idle);
            };
            let Some(capacity) = gossip.enqueue_capacity(peer) else {
                return Ok(GossipRescanOutcome::Idle);
            };
            if capacity.items == 0 || capacity.bytes == 0 {
                return Ok(GossipRescanOutcome::Deferred);
            }
            (
                cursor,
                capacity.items.min(self.inner.gossip_rescan_max_items),
                capacity.bytes.min(self.inner.gossip_rescan_max_bytes),
            )
        };
        if !transport_has_capacity {
            return Ok(GossipRescanOutcome::Deferred);
        }
        let Some(page) = fetch(cursor.first_rejected, max_items, max_bytes).await? else {
            return Ok(GossipRescanOutcome::NoProgress);
        };
        if page.items.is_empty() && page.next == Some(cursor.first_rejected) {
            return Ok(GossipRescanOutcome::NoProgress);
        }
        if self.install_gossip_rescan_page(peer, cursor, page)? {
            Ok(GossipRescanOutcome::Progressed)
        } else {
            Ok(GossipRescanOutcome::NoProgress)
        }
    }

    pub(super) fn install_gossip_rescan_page(
        &self,
        peer: NodeId,
        cursor: GossipRetryCursor,
        page: GossipRescanPage,
    ) -> Result<bool> {
        if page.items.is_empty() && page.next == Some(cursor.first_rejected) {
            return Ok(false);
        }
        let next = page.next;
        let mut gossip = self
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if gossip.retry_cursor(peer) != Some(cursor) {
            return Ok(false);
        }
        if page.items.is_empty() {
            return Ok(gossip.advance_retry_cursor(peer, cursor, next));
        }
        match gossip.try_enqueue(peer, page.items, gossip_now()) {
            Ok(()) => {
                let advanced = gossip.advance_retry_cursor(peer, cursor, next);
                drop(gossip);
                if advanced {
                    self.inner.gossip_wakeup.notify_one();
                }
                Ok(advanced)
            }
            Err(GossipError::Overloaded) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn register_gossip_targets(
        &self,
        peers: impl IntoIterator<Item = NodeId>,
    ) -> Result<()> {
        let mut gossip = self
            .inner
            .gossip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for peer in peers {
            gossip.ensure_peer(peer)?;
        }
        Ok(())
    }

    /// Returns one peer-sharded flight slot. The registry map is held only long
    /// enough to clone the slot, so batch construction and queue admission for
    /// one peer cannot block ACK/result processing for any other peer.
    pub(super) fn gossip_flight_slot(&self, peer: NodeId) -> Arc<Mutex<GossipFlights>> {
        let mut flights = self
            .inner
            .gossip_flight_slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            flights
                .entry(peer)
                .or_insert_with(|| Arc::new(Mutex::new(BTreeMap::new()))),
        )
    }

    #[cfg(test)]
    pub(super) fn gossip_flight_is_active(&self, peer: NodeId) -> bool {
        let slot = self.gossip_flight_slot(peer);
        let flight = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !flight.is_empty()
    }

    #[cfg(test)]
    pub(super) fn gossip_flight_is_queued_or_awaiting(&self, peer: NodeId) -> bool {
        let slot = self.gossip_flight_slot(peer);
        let flight = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        flight.values().any(|state| {
            matches!(
                state,
                GossipFlightState::Queued { .. } | GossipFlightState::Awaiting { .. }
            )
        })
    }

    pub(super) fn drive_gossip_peer(&self, peer: NodeId) -> Result<GossipDriveOutcome> {
        let mut outcome = GossipDriveOutcome::Idle;
        for _ in 0..self.inner.gossip_window {
            let mut sent = false;
            outcome = self.drive_gossip_peer_with_completion_at(peer, gossip_now(), |batch| {
                sent = true;
                let (registration, sender) = self.registered_sender(peer)?;
                sender
                    .try_send_transaction_candidates_with(|max_item_bytes, limits| {
                        batch.prepare(max_item_bytes, limits)
                    })
                    .map(|receipt| GossipWriteCompletion::Transport {
                        receipt,
                        registration,
                    })
                    .map_err(P2pSendError::Transport)
            })?;
            if !sent || outcome == GossipDriveOutcome::RetryPending {
                break;
            }
        }
        Ok(outcome)
    }

    #[cfg(test)]
    pub(super) fn drive_gossip_peer_with(
        &self,
        peer: NodeId,
        send: impl FnOnce(&crate::GossipBatch) -> std::result::Result<(), P2pSendError>,
    ) -> Result<GossipDriveOutcome> {
        self.drive_gossip_peer_with_at(peer, gossip_now(), send)
    }

    #[cfg(test)]
    pub(super) fn drive_gossip_peer_with_at(
        &self,
        peer: NodeId,
        now: Instant,
        send: impl FnOnce(&crate::GossipBatch) -> std::result::Result<(), P2pSendError>,
    ) -> Result<GossipDriveOutcome> {
        self.drive_gossip_peer_with_completion_at(peer, now, |batch| {
            send(batch).map(|()| GossipWriteCompletion::Immediate)
        })
    }

    pub(super) fn drive_gossip_peer_with_completion_at(
        &self,
        peer: NodeId,
        now: Instant,
        send: impl FnOnce(
            &crate::GossipBatch,
        ) -> std::result::Result<GossipWriteCompletion, P2pSendError>,
    ) -> Result<GossipDriveOutcome> {
        // One peer lock serializes selection with ACK processing. No registry
        // lock spans encoding, and every batch keeps its own writer receipt.
        let slot = self.gossip_flight_slot(peer);
        let mut flights = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for flight in flights.values_mut() {
            if matches!(flight, GossipFlightState::Queued { completion, .. } if completion.is_written())
            {
                let GossipFlightState::Queued {
                    acknowledgement, ..
                } = std::mem::replace(
                    flight,
                    GossipFlightState::RetryAfter {
                        retry_attempt: 0,
                        split_batch: false,
                        deadline: now,
                    },
                )
                else {
                    unreachable!("queued receipt inspected under peer lock")
                };
                *flight = GossipFlightState::Awaiting {
                    acknowledgement,
                    deadline: now.checked_add(GOSSIP_ACK_TIMEOUT).unwrap_or(now),
                };
            }
        }
        let expired = flights.iter().find_map(|(sequence, flight)| match flight {
            GossipFlightState::Awaiting {
                acknowledgement,
                deadline,
            } if now >= *deadline => Some((*sequence, acknowledgement.retry_attempt, false)),
            GossipFlightState::RetryAfter {
                retry_attempt,
                split_batch,
                deadline,
                ..
            } if now >= *deadline => Some((*sequence, *retry_attempt, *split_batch)),
            _ => None,
        });
        let batch = {
            let mut gossip = self
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((sequence, _, split)) = expired {
                flights.remove(&sequence);
                gossip.complete(
                    peer,
                    sequence,
                    if split {
                        GossipDisposition::RetrySplit
                    } else {
                        GossipDisposition::Retry
                    },
                )?;
            }
            let retained = gossip
                .batches(peer)
                .into_iter()
                .find(|batch| !flights.contains_key(&batch.sequence));
            match retained {
                Some(batch) => Some(batch),
                None => gossip.poll_peer(peer, now)?,
            }
        };
        let Some(batch) = batch else {
            return Ok(
                if flights
                    .values()
                    .any(|flight| matches!(flight, GossipFlightState::Queued { .. }))
                {
                    GossipDriveOutcome::WriteQueued
                } else if flights
                    .values()
                    .any(|flight| matches!(flight, GossipFlightState::Awaiting { .. }))
                {
                    GossipDriveOutcome::AwaitingAck
                } else if flights.is_empty() {
                    GossipDriveOutcome::Idle
                } else {
                    GossipDriveOutcome::RetryPending
                },
            );
        };
        let retry_attempt = expired
            .filter(|(sequence, _, _)| *sequence == batch.sequence)
            .map_or(0, |(_, attempt, _)| attempt);
        let (flight, outcome) = match send(&batch) {
            Ok(completion) => {
                let acknowledgement = GossipAcknowledgement {
                    sequence: batch.sequence,
                    pending: batch
                        .items()
                        .iter()
                        .map(|transaction| transaction.tx_id())
                        .collect(),
                    rejected: false,
                    retry_attempt,
                    registration: completion.registration(),
                };
                if completion.requires_write_observation() {
                    (
                        GossipFlightState::Queued {
                            acknowledgement,
                            completion,
                        },
                        GossipDriveOutcome::WriteQueued,
                    )
                } else {
                    (
                        GossipFlightState::Awaiting {
                            acknowledgement,
                            deadline: now.checked_add(GOSSIP_ACK_TIMEOUT).unwrap_or(now),
                        },
                        GossipDriveOutcome::AwaitingAck,
                    )
                }
            }
            Err(error) => {
                let retry_attempt = retry_attempt.saturating_add(1);
                tracing::trace!(target: "dataplane::peers", peer = peer.0, %error, "transaction gossip remains queued for retry");
                (
                    GossipFlightState::RetryAfter {
                        retry_attempt,
                        split_batch: false,
                        deadline: now
                            .checked_add(gossip_retry_delay(retry_attempt))
                            .unwrap_or(now),
                    },
                    GossipDriveOutcome::RetryPending,
                )
            }
        };
        flights.insert(batch.sequence, flight);
        Ok(outcome)
    }
    #[cfg(test)]
    pub(super) fn accept_gossip_result(
        &self,
        peer: NodeId,
        result: &TxGossipResult,
    ) -> GossipResultOutcome {
        self.accept_gossip_results_at(peer, std::slice::from_ref(result), gossip_now())
    }

    #[cfg(test)]
    pub(super) fn accept_gossip_result_at(
        &self,
        peer: NodeId,
        result: &TxGossipResult,
        now: Instant,
    ) -> GossipResultOutcome {
        self.accept_gossip_results_at(peer, std::slice::from_ref(result), now)
    }

    pub(super) fn accept_gossip_results(
        &self,
        peer: NodeId,
        session_id: SessionId,
        results: &[TxGossipResult],
    ) -> GossipResultOutcome {
        let Ok((registration, sender)) = self.registered_sender(peer) else {
            return GossipResultOutcome::Ignored;
        };
        if sender.session_id() != session_id {
            return GossipResultOutcome::Ignored;
        }
        self.accept_gossip_results_for_registration(peer, results, gossip_now(), Some(registration))
    }

    #[cfg(test)]
    pub(super) fn accept_gossip_results_at(
        &self,
        peer: NodeId,
        results: &[TxGossipResult],
        now: Instant,
    ) -> GossipResultOutcome {
        self.accept_gossip_results_for_registration(peer, results, now, None)
    }

    pub(super) fn accept_gossip_results_for_registration(
        &self,
        peer: NodeId,
        results: &[TxGossipResult],
        now: Instant,
        registration: Option<u64>,
    ) -> GossipResultOutcome {
        if results.is_empty() {
            return GossipResultOutcome::Ignored;
        }
        let flight_slot = self.gossip_flight_slot(peer);
        let mut flights = flight_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sequences = flights.keys().copied().collect::<Vec<_>>();
        let mut outcome = GossipResultOutcome::Ignored;
        for sequence in sequences {
            if registration.is_some_and(|registration| {
                !matches!(&flights[&sequence],
                    GossipFlightState::Queued { acknowledgement, .. }
                    | GossipFlightState::Awaiting { acknowledgement, .. }
                    if acknowledgement.registration == registration
                )
            }) {
                continue;
            }
            let mut flight = flights.remove(&sequence);
            let result = self.accept_gossip_flight_results(peer, &mut flight, results, now);
            if let Some(flight) = flight {
                flights.insert(sequence, flight);
            }
            if result != GossipResultOutcome::Ignored {
                outcome = result;
            }
        }
        outcome
    }

    fn accept_gossip_flight_results(
        &self,
        peer: NodeId,
        flight: &mut Option<GossipFlightState>,
        results: &[TxGossipResult],
        now: Instant,
    ) -> GossipResultOutcome {
        if matches!(
            flight.as_ref(),
            Some(GossipFlightState::Queued { completion, .. }) if !completion.is_written()
        ) {
            // A stale transient result for an older transmission of the same
            // transaction must not turn a writer-stalled flight into a second
            // queued copy. A genuine result racing the writer watermark will
            // be recovered by the bounded ACK retry after completion.
            return GossipResultOutcome::Ignored;
        }
        let acknowledgement = match flight.as_mut() {
            Some(
                GossipFlightState::Queued {
                    acknowledgement, ..
                }
                | GossipFlightState::Awaiting {
                    acknowledgement, ..
                },
            ) => acknowledgement,
            Some(GossipFlightState::RetryAfter { .. }) | None => {
                return GossipResultOutcome::Ignored;
            }
        };
        let mut observed = false;
        let mut retry = false;
        let mut split_batch = false;
        for result in results {
            if !acknowledgement.pending.contains(&result.tx_id) {
                continue;
            }
            observed = true;
            let admitted = matches!(
                result.result_code,
                TxGossipResultCode::ADMITTED | TxGossipResultCode::DUPLICATE
            );
            let rejected = result.result_code == TxGossipResultCode::REJECTED;
            if admitted || rejected {
                acknowledgement.pending.remove(&result.tx_id);
                acknowledgement.rejected |= rejected;
            } else {
                retry = true;
                split_batch |= result.result_code == TxGossipResultCode::OVERLOADED;
            }
        }
        if !observed {
            return GossipResultOutcome::Ignored;
        }
        if retry {
            let sequence = acknowledgement.sequence;
            let retry_attempt = acknowledgement.retry_attempt.saturating_add(1);
            *flight = Some(GossipFlightState::RetryAfter {
                retry_attempt,
                split_batch,
                deadline: now
                    .checked_add(gossip_retry_delay(retry_attempt))
                    .unwrap_or(now),
            });
            let retained = self
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .complete(peer, sequence, GossipDisposition::Retry)
                .is_ok();
            if retained {
                self.inner.gossip_wakeup.notify_one();
                GossipResultOutcome::RetryPending
            } else {
                GossipResultOutcome::Ignored
            }
        } else if !acknowledgement.pending.is_empty() {
            GossipResultOutcome::AwaitingAck
        } else {
            let sequence = acknowledgement.sequence;
            let disposition = if acknowledgement.rejected {
                GossipDisposition::Rejected
            } else {
                GossipDisposition::Delivered
            };
            let outcome = if acknowledgement.rejected {
                GossipResultOutcome::Rejected
            } else {
                GossipResultOutcome::Delivered
            };
            *flight = None;
            let terminal = self
                .inner
                .gossip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .complete(peer, sequence, disposition)
                .is_ok();
            if terminal {
                self.inner.gossip_wakeup.notify_one();
                outcome
            } else {
                GossipResultOutcome::Ignored
            }
        }
    }

    pub(super) fn retry_session_gossip(&self, peer: NodeId, registration: u64) {
        let slot = self.gossip_flight_slot(peer);
        let mut flights = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = flights.len();
        flights.retain(|_, flight| {
            !matches!(flight,
                GossipFlightState::Queued { acknowledgement, .. }
                | GossipFlightState::Awaiting { acknowledgement, .. }
                if acknowledgement.registration == registration
            )
        });
        // The coalescer retains each removed flight's bytes and exact sequence.
        // Only the retired registration is eligible for immediate retransmission.
        if flights.len() != before {
            self.inner.gossip_wakeup.notify_one();
        }
    }
    pub(super) fn sender(&self, peer: NodeId) -> Result<RemotePeerSender, P2pSendError> {
        self.registered_sender(peer).map(|(_, sender)| sender)
    }

    pub(super) fn registered_sender(
        &self,
        peer: NodeId,
    ) -> Result<(u64, RemotePeerSender), P2pSendError> {
        self.inner
            .sessions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .map(|registered| (registered.registration, registered.sender.clone()))
            .ok_or(P2pSendError::Unavailable(peer))
    }

    pub(super) fn install(
        &self,
        peer: NodeId,
        sender: RemotePeerSender,
        activate: impl FnOnce(),
    ) -> Result<u64> {
        self.register_gossip_targets([peer])?;
        let registration = self
            .inner
            .next_registration
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value
                    .checked_add(1)
                    .filter(|next| *next < ProtocolAcknowledgement::RETRY)
            })
            .map_err(|_| anyhow!("P2P registration sequence exhausted"))?;
        let mut sessions = self
            .inner
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            !sessions.contains_key(&peer),
            "peer already has an established session"
        );
        sessions.insert(
            peer,
            RegisteredPeer {
                registration,
                sender,
            },
        );
        // Activate while the registry write lock is still held. Inbound work
        // that wins the scheduler race blocks on this same registry until the
        // sender is fully published, and outbound lookups cannot observe the
        // inactive handle.
        activate();
        self.inner.sessions_changed.notify_waiters();
        self.inner
            .established_peer_count
            .fetch_add(1, Ordering::Release);
        self.inner.gossip_wakeup.notify_one();
        Ok(registration)
    }

    pub(super) fn remove(&self, peer: NodeId, registration: u64) {
        let mut sessions = self
            .inner
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = if sessions
            .get(&peer)
            .is_some_and(|current| current.registration == registration)
        {
            self.inner
                .established_peer_count
                .fetch_sub(1, Ordering::Release);
            sessions.remove(&peer)
        } else {
            None
        };
        drop(sessions);
        if removed.is_some() {
            self.inner.sessions_changed.notify_waiters();
            // Gossip takes its flight lock before looking up a sender. Do not
            // hold sessions here; SYNC cleanup instead matches exact ownership.
            self.retry_session_gossip(peer, registration);
            // Gossip state is deliberately session-independent. An in-flight
            // batch remains bounded in memory and the reconnect path retries it.
            let disconnected = {
                let mut pending = self
                    .inner
                    .pending_sync
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let pending_keys = pending
                    .iter()
                    .filter(|((pending_peer, _), request)| {
                        *pending_peer == peer && request.registration == registration
                    })
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>();
                pending_keys
                    .into_iter()
                    .filter_map(|key| pending.remove(&key))
                    .collect::<Vec<_>>()
            };
            for session in disconnected {
                let _ = session
                    .completion
                    .send(Err("authenticated P2P session disconnected".to_owned()));
            }
        }
    }
}
