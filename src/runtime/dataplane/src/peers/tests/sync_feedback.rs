use super::*;

struct SaturatedSyncIngress {
    inner: NodePeerIngress,
    results: mpsc::Sender<std::result::Result<(), PeerIngressError>>,
}

struct AcknowledgingIngress {
    peers: P2pHandle,
    received: Arc<AtomicUsize>,
}

#[async_trait]
impl PeerIngress for AcknowledgingIngress {
    async fn accept(
        &self,
        remote: NodeId,
        session_id: SessionId,
        event: InboundEvent,
    ) -> Result<(), PeerIngressError> {
        self.received.fetch_add(1, Ordering::Release);
        if let InboundEvent::Control(ControlEvent::MessageAck(acknowledgement)) = event {
            self.peers.accept_protocol_ack(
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
impl PeerIngress for SaturatedSyncIngress {
    async fn accept(
        &self,
        remote: NodeId,
        session_id: SessionId,
        event: InboundEvent,
    ) -> std::result::Result<(), PeerIngressError> {
        if let InboundEvent::Sync(SyncEvent::Request(request)) = &event {
            let sender = self.inner.peers.sender(remote).unwrap();
            let feedback = SyncEvent::Error(SyncError {
                scope: request.scope.clone(),
                error_code: 7,
                retryable: true,
            });
            // The reader and writer share one session task. Fill the real
            // outbound lane without yielding, so the following ingress call
            // deterministically sees QueueFull rather than a socket-size race.
            loop {
                match sender.try_send_sync(&feedback) {
                    Ok(_) => {}
                    Err(TransportError::QueueFull) => break,
                    Err(error) => panic!("unexpected SYNC queue error: {error}"),
                }
            }

            let mut reciprocal_scope = request.scope.clone();
            std::mem::swap(
                &mut reciprocal_scope.requester,
                &mut reciprocal_scope.responder,
            );
            let completion = self.inner.peers.try_complete_sync(
                remote,
                reciprocal_scope,
                Hash32([81; 32]),
                vec![Hash32([82; 32])],
            );
            assert!(matches!(
                completion.unwrap_err().downcast_ref::<P2pSendError>(),
                Some(P2pSendError::Transport(TransportError::QueueFull))
            ));

            let result = self.inner.accept(remote, session_id, event).await;
            self.results.try_send(result.clone()).unwrap();
            result
        } else {
            self.inner.accept(remote, session_id, event).await
        }
    }
}

#[tokio::test]
async fn saturated_sync_feedback_keeps_the_authenticated_session_alive() {
    let fixture = fixture();
    let peers_a = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    let peers_b = P2pHandle::new(&fixture.genesis, &resources()).unwrap();
    let tls = generate_localhost_mtls_pki(2).unwrap();
    let identity_b = tls_identity(&tls, 1);
    let listener = MtlsFrameListener::bind("127.0.0.1:0".parse().unwrap(), &identity_b, 128 * 1024)
        .await
        .unwrap();
    let endpoint = listener.local_addr().unwrap();
    let config_a = peer_config(
        &fixture,
        NodeId(1),
        Arc::clone(&fixture.signing_a),
        Arc::clone(&fixture.agreement_a),
        tls_identity(&tls, 0),
        TestRemotePeer {
            node_id: NodeId(2),
            endpoint,
            tls_leaf_sha256: Hash32(tls.leaves[1].leaf_sha256),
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
            tls_leaf_sha256: Hash32(tls.leaves[0].leaf_sha256),
        },
    );
    let (protocols, mut protocol_rx) = mpsc::channel(1);
    let (sync_requests, mut sync_request_rx) = mpsc::channel(1);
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
    let (results, mut result_rx) = mpsc::channel(2);
    let ingress: Arc<dyn PeerIngress> = Arc::new(SaturatedSyncIngress {
        inner: NodePeerIngress {
            runtime,
            peers: peers_b.clone(),
        },
        results,
    });
    let accepted = peers_b.clone();
    let accept_task = tokio::spawn(async move {
        let transport = listener.accept(HANDSHAKE_TIMEOUT).await?;
        accept_authenticated_once(transport, &config_b, &accepted, ingress).await
    });
    let dialed = peers_a.clone();
    let feedback_received = Arc::new(AtomicUsize::new(0));
    let received = Arc::clone(&feedback_received);
    let dial_task = tokio::spawn(async move {
        dial_once(
            NodeId(2),
            &config_a,
            &dialed,
            Arc::new(AcknowledgingIngress {
                peers: dialed.clone(),
                received,
            }),
        )
        .await
    });
    wait_for_pair(&peers_a, &peers_b).await;

    // Exercise both overload exits using real worker/byte reservations.
    for hold_worker in [true, false] {
        let worker = hold_worker.then(|| peers_b.try_acquire_sync_response(NodeId(1)).unwrap());
        let bytes =
            (!hold_worker).then(|| peers_b.try_reserve_outgoing_sync_bytes(NodeId(1)).unwrap());
        let request = SyncRequestCore {
            scope: sync_scope(&fixture, if hold_worker { 91 } else { 92 }),
            selector: SyncObjectSelector::ProtocolObject {
                protocol_object_kind: 1,
                object_id: Hash32([93; 32]),
            },
            class: WorkClass::Normal,
            subject: WorkSubject::Block {
                block_id: BlockId([94; 32]),
            },
            authorization_digest: Hash32([95; 32]),
        };
        peers_a
            .try_send_sync(NodeId(2), &SyncEvent::Request(request))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("overloaded ingress must not wait for its outbound queue")
            .expect("session ingress remains alive")
            .expect("overload feedback must not reject the peer");
        drop(worker);
        drop(bytes);
    }
    assert!(sync_request_rx.try_recv().is_err());

    // These are the original sessions: neither task runs a reconnect loop.
    let send = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&protocol_core(&fixture))
            .unwrap()
            .into(),
        Arc::from(b"payload".as_slice()),
        &TEST_CODEC,
        4096,
    )
    .unwrap();
    peers_a.send_protocol(NodeId(2), &send).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), protocol_rx.recv())
        .await
        .expect("protocol input must survive SYNC feedback overload")
        .unwrap();
    assert_eq!(received.message.core, *send.core());
    tokio::time::timeout(Duration::from_secs(2), async {
        while feedback_received.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the original writer must drain its admitted feedback");
    assert!(peers_a.sender(NodeId(2)).unwrap().is_ready());
    assert!(peers_b.sender(NodeId(1)).unwrap().is_ready());
    assert!(!dial_task.is_finished());
    assert!(!accept_task.is_finished());
    dial_task.abort();
    accept_task.abort();
}

#[tokio::test]
async fn cancelled_sync_releases_receive_budget_without_waiting_for_a_full_live_queue() {
    for fail_request in [false, true] {
        let mut peer = slow_peer::PausedPeer::new().await;
        let mut fixture = fixture();
        fixture.genesis = Arc::clone(&peer.genesis);
        let scope = sync_scope(&fixture, 96);
        let object_id = Hash32([97; 32]);
        let request = SyncRequestCore {
            scope: scope.clone(),
            selector: SyncObjectSelector::ProtocolObject {
                protocol_object_kind: 1,
                object_id,
            },
            class: WorkClass::Normal,
            subject: WorkSubject::Block {
                block_id: BlockId([98; 32]),
            },
            authorization_digest: Hash32([99; 32]),
        };
        let mut pending = Box::pin(peer.peers.request_sync(NodeId(2), request.clone()));
        tokio::select! {
            biased;
            _ = &mut pending => panic!("request must await a response"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(peer.pending_sync_count(), 1);
        peer.peers
            .accept_sync_response(
                NodeId(2),
                SyncEvent::Manifest(types::SyncManifestCore {
                    scope: scope.clone(),
                    selector: request.selector,
                    entries: vec![types::SyncObjectManifestEntry {
                        ordinal: 0,
                        object_kind: types::SyncManifestObjectKind::ProtocolObject,
                        object_id,
                        total_bytes: 17,
                        chunk_size: 17,
                        chunk_count: 1,
                        full_hash: Hash32([100; 32]),
                    }],
                }),
            )
            .expect("reserve bounded receive bytes");
        assert_eq!(
            peer.peers.inner.inbound_sync_byte_budget.reserved_bytes(),
            17
        );

        let filler = SyncEvent::Cancel(SyncCancel {
            scope: scope.clone(),
            reason_code: 1,
        });
        let mut expected_frames = peer.received.load(Ordering::SeqCst) + 1;
        loop {
            match peer.sender.try_send_sync(&filler) {
                Ok(_) => expected_frames += 1,
                Err(TransportError::QueueFull) => break,
                Err(error) => panic!("unexpected SYNC queue error: {error}"),
            }
        }
        if fail_request {
            peer.peers
                .accept_sync_response(
                    NodeId(2),
                    SyncEvent::Error(SyncError {
                        scope,
                        error_code: 7,
                        retryable: true,
                    }),
                )
                .expect("complete the failed request");
            tokio::select! {
                biased;
                result = &mut pending => {
                    let Err(error) = result else {
                        panic!("expected remote request failure")
                    };
                    assert!(error.to_string().contains("error code 7"));
                }
                () = std::future::ready(()) => panic!("CANCEL must not delay a completed failure"),
            }
        }
        drop(pending);
        assert_eq!(peer.pending_sync_count(), 0);
        assert_eq!(
            peer.peers.inner.inbound_sync_byte_budget.reserved_bytes(),
            0
        );
        let reused = peer
            .peers
            .inner
            .inbound_sync_byte_budget
            .try_reserve(NodeId(2), 17)
            .expect("cancelled request releases the per-peer byte lease immediately");
        drop(reused);
        assert!(peer.sender.is_ready());

        peer.resume();
        peer.sender
            .send_control(&ControlEvent::Ping(Ping { nonce: 101 }))
            .await
            .expect("full queue must not close the live session");
        expected_frames += 1;
        tokio::time::timeout(Duration::from_secs(2), async {
            while peer.received.load(Ordering::SeqCst) < expected_frames {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the original session drains and accepts new control input");
        assert!(peer.sender.is_ready());
    }
}

#[tokio::test]
async fn delayed_sync_response_keeps_its_original_sender_across_session_replacement() {
    let mut old_peer = slow_peer::PausedPeer::new().await;
    let mut new_peer = slow_peer::PausedPeer::new().await;
    let peers = old_peer.peers.clone();
    let remote = NodeId(2);
    let mut fixture = fixture();
    fixture.genesis = Arc::clone(&old_peer.genesis);
    assert_eq!(old_peer.genesis, new_peer.genesis);
    let canonical_bytes = vec![0x68; 17];
    let object_id = Hash32(
        crypto::protocol_object_id(
            fixture.genesis.manifest.protocol_id,
            fixture.genesis.manifest.epoch,
            9,
            &canonical_bytes,
        )
        .unwrap()
        .0,
    );
    let (protocols, _protocol_rx) = mpsc::channel(1);
    let (sync_requests, _sync_request_rx) = mpsc::channel(2);
    let (resolution_started, mut resolution_started_rx) = mpsc::channel(1);
    let resolution_release = Arc::new(Notify::new());
    let runtime: Arc<dyn NodeRuntimeIngress> = Arc::new(MockRuntime {
        protocols,
        transactions: None,
        return_transaction_results: Arc::new(AtomicBool::new(true)),
        sync_requests,
        sync_object: Some(AvailableObject {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::ProtocolObject,
                object_id,
            },
            canonical_bytes,
        }),
        sync_resolution_started: Some(resolution_started),
        sync_resolution_release: Some(Arc::clone(&resolution_release)),
        resolve_count: AtomicUsize::new(0),
    });
    let ingress = NodePeerIngress {
        runtime,
        peers: peers.clone(),
    };

    for (session_byte, expected_new_frames) in [(0x66, 0), (0x67, 2)] {
        let mut scope = sync_scope(&fixture, session_byte);
        scope.requester = remote;
        scope.responder = NodeId(1);
        ingress
            .accept(
                remote,
                SessionId([session_byte; 32]),
                InboundEvent::Sync(SyncEvent::Request(SyncRequestCore {
                    scope,
                    selector: SyncObjectSelector::ProtocolObject {
                        protocol_object_kind: 9,
                        object_id,
                    },
                    class: WorkClass::Normal,
                    subject: WorkSubject::Block {
                        block_id: BlockId([0x69; 32]),
                    },
                    authorization_digest: Hash32([0x6a; 32]),
                })),
            )
            .await
            .expect("bounded responder accepted");
        tokio::time::timeout(Duration::from_secs(3), resolution_started_rx.recv())
            .await
            .expect("responder started resolving")
            .expect("resolution signal");
        assert_eq!(peers.inner.sync_response_workers.available_permits(), 2);
        assert_eq!(
            peers.inner.outbound_sync_byte_budget.reserved_bytes(),
            peers.inner.sync_limits.max_sync_session_bytes
        );

        if expected_new_frames == 0 {
            let (registration, _) = peers.registered_sender(remote).unwrap();
            peers.remove(remote, registration);
            peers
                .install(remote, new_peer.sender.clone(), || {})
                .unwrap();
            assert!(peers.try_acquire_sync_response(remote).is_none());
            assert!(peers.try_reserve_outgoing_sync_bytes(remote).is_none());
            // Both real mTLS streams stay alive: the delayed response must use
            // the old stream, even though the registry now publishes the new one.
            old_peer.resume();
            new_peer.resume();
        }
        resolution_release.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            while old_peer.received.load(Ordering::SeqCst) < 2
                || new_peer.received.load(Ordering::SeqCst) < expected_new_frames
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("manifest and chunk must reach the request's original session");
        wait_for_sync_response_budget(&peers, remote).await;
        assert_eq!(old_peer.received.load(Ordering::SeqCst), 2);
        assert_eq!(
            new_peer.received.load(Ordering::SeqCst),
            expected_new_frames
        );
        assert_eq!(peers.inner.sync_response_workers.available_permits(), 3);
    }
}

#[tokio::test]
async fn retired_session_cleanup_preserves_reconnected_sync_requests_and_budgets() {
    let old_peer = slow_peer::PausedPeer::new().await;
    let new_peer = slow_peer::PausedPeer::new().await;
    let peers = &old_peer.peers;
    let remote = NodeId(2);
    let (old_registration, _) = peers.registered_sender(remote).expect("old session");
    let mut fixture = fixture();
    fixture.genesis = Arc::clone(&old_peer.genesis);
    assert_eq!(old_peer.genesis, new_peer.genesis);
    let request_for = |session_byte| SyncRequestCore {
        scope: sync_scope(&fixture, session_byte),
        selector: SyncObjectSelector::ProtocolObject {
            protocol_object_kind: 1,
            object_id: Hash32([0x62; 32]),
        },
        class: WorkClass::Normal,
        subject: WorkSubject::Block {
            block_id: BlockId([0x63; 32]),
        },
        authorization_digest: Hash32([0x64; 32]),
    };
    let old_request = request_for(0x60);
    let fresh_request = request_for(0x61);
    let fresh_key = (remote, fresh_request.scope.sync_session_id);
    let manifest_for = |request: &SyncRequestCore| {
        SyncEvent::Manifest(types::SyncManifestCore {
            scope: request.scope.clone(),
            selector: request.selector.clone(),
            entries: vec![types::SyncObjectManifestEntry {
                ordinal: 0,
                object_kind: types::SyncManifestObjectKind::ProtocolObject,
                object_id: Hash32([0x62; 32]),
                total_bytes: 17,
                chunk_size: 17,
                chunk_count: 1,
                full_hash: Hash32([0x65; 32]),
            }],
        })
    };
    let mut old_pending = Box::pin(peers.request_sync(remote, old_request.clone()));
    tokio::select! {
        biased;
        _ = &mut old_pending => panic!("old request must await a response"),
        () = std::future::ready(()) => {}
    }
    peers
        .accept_sync_response(remote, manifest_for(&old_request))
        .unwrap();
    assert_eq!(peers.inner.inbound_sync_byte_budget.reserved_bytes(), 17);
    let mut old_reassembling = Box::pin(peers.request_sync(remote, fresh_request.clone()));
    tokio::select! {
        biased;
        _ = &mut old_reassembling => panic!("second old request must await a response"),
        () = std::future::ready(()) => {}
    }
    // Reassembly temporarily takes its entry out of the registry while checking
    // a frame. Keep that old entry out until the replacement reuses its key.
    let retired_reassembly = peers
        .inner
        .pending_sync
        .lock()
        .unwrap()
        .remove(&fresh_key)
        .unwrap();
    let old_worker = peers.try_acquire_sync_response(remote).unwrap();
    let old_bytes = peers.try_reserve_outgoing_sync_bytes(remote).unwrap();

    // Hold the real gossip flight lock: remove has already unpublished the old
    // sender when it blocks here, but has not started its deferred SYNC cleanup.
    let flight_slot = peers.gossip_flight_slot(remote);
    let (blocked, blocked_rx) = oneshot::channel();
    let (release, release_rx) = std_mpsc::channel();
    let lock_holder = std::thread::spawn(move || {
        let _flight = flight_slot.lock().unwrap();
        blocked.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    });
    blocked_rx.await.unwrap();
    let retiring = peers.clone();
    let removal = tokio::task::spawn_blocking(move || retiring.remove(remote, old_registration));
    tokio::time::timeout(Duration::from_secs(2), async {
        while peers.registered_sender(remote).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old session must be unpublished before deferred cleanup");
    let new_registration = peers
        .install(remote, new_peer.sender.clone(), || {})
        .unwrap();
    assert_ne!(old_registration, new_registration);
    let mut fresh_pending = Box::pin(peers.request_sync(remote, fresh_request.clone()));
    tokio::select! {
        biased;
        _ = &mut fresh_pending => panic!("fresh request must await a response"),
        () = std::future::ready(()) => {}
    }
    assert!(peers.try_acquire_sync_response(remote).is_none());

    release.send(()).unwrap();
    removal.await.expect("retired-session cleanup");
    lock_holder.join().expect("gossip blocker");
    peers
        .reinsert_pending_sync(fresh_key, retired_reassembly)
        .unwrap();
    let Err(error) = old_reassembling.await else {
        panic!("retired reassembly must not continue on the replacement session")
    };
    assert!(error.to_string().contains("channel closed"));
    assert_eq!(old_peer.pending_sync_count(), 1);
    assert_eq!(peers.inner.inbound_sync_byte_budget.reserved_bytes(), 0);
    assert!(peers.try_acquire_sync_response(remote).is_none());
    assert!(peers.try_reserve_outgoing_sync_bytes(remote).is_none());
    assert_eq!(
        peers.inner.outbound_sync_byte_budget.reserved_bytes(),
        peers.inner.sync_limits.max_sync_session_bytes,
        "removal cannot release bytes still owned by an old writer"
    );

    // Reuse the old key on the replacement registration before polling the old
    // failed request. Its pending guard must not remove the replacement entry.
    let mut reused_pending = Box::pin(peers.request_sync(remote, old_request.clone()));
    tokio::select! {
        biased;
        _ = &mut reused_pending => panic!("replacement request must await a response"),
        () = std::future::ready(()) => {}
    }
    peers
        .accept_sync_response(remote, manifest_for(&old_request))
        .unwrap();
    drop((old_worker, old_bytes));
    let new_worker = peers.try_acquire_sync_response(remote).unwrap();
    let new_bytes = peers.try_reserve_outgoing_sync_bytes(remote).unwrap();
    let Err(error) = old_pending.await else {
        panic!("old request must report its disconnected session")
    };
    assert!(error.to_string().contains("disconnected"));
    assert_eq!(old_peer.pending_sync_count(), 2);
    assert_eq!(peers.inner.inbound_sync_byte_budget.reserved_bytes(), 17);
    assert_eq!(
        peers.inner.outbound_sync_byte_budget.reserved_bytes(),
        peers.inner.sync_limits.max_sync_session_bytes
    );
    peers.remove(remote, old_registration);
    assert_eq!(peers.established_peer_count(), 1);
    assert_eq!(old_peer.pending_sync_count(), 2);
    assert!(peers.try_acquire_sync_response(remote).is_none());
    assert!(peers.try_reserve_outgoing_sync_bytes(remote).is_none());

    for request in [&old_request, &fresh_request] {
        peers
            .accept_sync_response(
                remote,
                SyncEvent::Error(SyncError {
                    scope: request.scope.clone(),
                    error_code: 6,
                    retryable: true,
                }),
            )
            .unwrap();
    }
    for pending in [reused_pending, fresh_pending] {
        let Err(error) = pending.await else {
            panic!("replacement request must receive its own terminal response")
        };
        assert!(error.to_string().contains("error code 6"));
    }
    drop((new_worker, new_bytes));
    assert_eq!(old_peer.pending_sync_count(), 0);
    assert!(peers.try_acquire_sync_response(remote).is_some());
    assert_eq!(peers.inner.inbound_sync_byte_budget.reserved_bytes(), 0);
    assert_eq!(peers.inner.outbound_sync_byte_budget.reserved_bytes(), 0);
}
