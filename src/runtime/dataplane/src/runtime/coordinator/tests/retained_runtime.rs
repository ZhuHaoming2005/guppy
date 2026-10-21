use super::*;
use crate::runtime::work::local_work_loop;
use consensus_api::{EngineActionIntent, StableDelta};
use execution::build_block_from_verified_with_pool;
use types::{CanonicalActionBody, LocalWorkBody, WorkClass, WorkSubject};

#[derive(Clone, Default)]
struct Progress {
    validated: Vec<(BlockId, u8)>,
    availability: Vec<(BlockId, bool)>,
}

#[derive(Clone)]
struct ValidationProbe {
    values: VecDeque<BlockValue>,
    active: BTreeMap<BlockId, (WorkAuthorization, usize)>,
    progress: Progress,
    observed: Arc<Mutex<Progress>>,
}

impl ValidationProbe {
    fn new(values: Vec<BlockValue>) -> Self {
        Self {
            values: values.into(),
            active: BTreeMap::new(),
            progress: Progress::default(),
            observed: Arc::new(Mutex::new(Progress::default())),
        }
    }

    fn next_action(&mut self) -> Vec<EngineActionIntent> {
        let Some(value) = self.values.pop_front() else {
            return Vec::new();
        };
        let block_id = value.block_id;
        let auth = WorkAuthorization {
            class: WorkClass::Finalization,
            subject: WorkSubject::Block { block_id },
            authorization_digest: Hash32(block_id.0),
        };
        self.active
            .entry(block_id)
            .and_modify(|(_, count)| *count += 1)
            .or_insert((auth.clone(), 1));
        let body = CanonicalActionBody::LocalWork {
            work: LocalWorkBody::ValidateBlock {
                block_id,
                parent_block_id: value.parent_block_id,
                height: value.height,
                class: auth.class,
                subject: auth.subject,
                authorization_digest: auth.authorization_digest,
            },
        };
        let declared_object_refs = vec![regular_block_ref(block_id)];
        vec![EngineActionIntent::Direct {
            body,
            declared_object_refs,
        }]
    }
}

impl ConsensusEngine for ValidationProbe {
    fn observes_validation_availability(&self) -> bool {
        true
    }
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut candidate = self.clone();
        let transition = candidate.on_event(event)?;
        if !admit(&transition, &candidate.active_work_authorizations()) {
            return Ok(None);
        }
        *candidate.observed.lock().unwrap() = candidate.progress.clone();
        *self = candidate;
        Ok(Some(transition))
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let action_intents = match event.body {
            EngineEventBody::TransactionAvailable { tx_id } if tx_id.0[0] == 0 => {
                self.active.clear();
                Vec::new()
            }
            EngineEventBody::TransactionAvailable { .. } => self.next_action(),
            EngineEventBody::ValidationAvailability {
                subject: WorkSubject::Block { block_id },
                class,
                authorization_digest,
                available,
                ..
            } => {
                let (auth, _) = self.active.get(&block_id).expect("live validation");
                assert_eq!(
                    (class, authorization_digest),
                    (auth.class, auth.authorization_digest)
                );
                self.progress.availability.push((block_id, available));
                Vec::new()
            }
            EngineEventBody::ValidationCompleted {
                subject,
                outcome,
                block_value,
                ..
            } => {
                let WorkSubject::Block { block_id } = subject else {
                    panic!("chain target")
                };
                let (_, count) = self.active.get_mut(&block_id).expect("live validation");
                *count -= 1;
                if *count == 0 {
                    self.active.remove(&block_id);
                }
                if outcome == 1 {
                    assert_eq!(block_value.unwrap().block_id, block_id);
                }
                self.progress.validated.push((block_id, outcome));
                if outcome == 1 {
                    self.next_action()
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        Ok(EngineTransition {
            stable_delta: StableDelta::empty(),
            content_attachments: Vec::new(),
            action_intents,
        })
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.active.values().map(|(auth, _)| auth.clone()).collect()
    }
}

fn coordinator_for(genesis: &GenesisContext) -> (tempfile::TempDir, CoordinatorHandle) {
    coordinator_in_mode(genesis, test_mode())
}

fn coordinator_in_mode(
    genesis: &GenesisContext,
    mode: NodeRunMode,
) -> (tempfile::TempDir, CoordinatorHandle) {
    let directory = tempfile::tempdir().unwrap();
    let coordinator = spawn_coordinator_with_fatal(
        NodeId(1),
        mode,
        genesis,
        crypto::genesis_hash(&genesis.genesis).unwrap(),
        directory.path(),
        &test_resources(),
        Arc::new(RuntimeFailure::new()),
        #[cfg(feature = "benchmark")]
        Arc::new(PerformanceMetrics::default()),
        consensus_registry::create_verifier_bundle(genesis.clone())
            .unwrap()
            .into(),
    )
    .unwrap();
    (directory, coordinator)
}

fn test_resources() -> ResourceLimits {
    ResourceLimits {
        network: crate::config::NetworkTuning::default(),
        execution_workers: std::num::NonZeroUsize::new(2),
        runtime_workers: None,
        state_storage: crate::config::StateStorageLimits::default(),
        max_pending_transactions: 32,
        max_candidates_per_spend_key: 4,
        max_delivery_items_per_batch: 8,
        max_pending_protocol_sends_per_peer: 8,
        p2p_outbound_queue_bound: 8,
        p2p_inbound_connection_limit: 8,
        p2p_inbound_connection_limit_per_peer: 2,
        max_chain_items: 1_024,
        api_concurrency_limit: 8,
    }
}

fn test_mode() -> NodeRunMode {
    #[cfg(not(feature = "performance"))]
    {
        NodeRunMode::Debug
    }
    #[cfg(feature = "performance")]
    {
        NodeRunMode::Performance
    }
}

fn test_host(engine: Box<dyn ConsensusEngine>) -> runtime_host::RunningHost {
    runtime_host::spawn_host(
        HostConfig {
            mode: RunMode::Debug,
            node_id: NodeId(1),
            boot_id: BootId([7; 32]),
            lifecycle_generation: STARTUP_GENERATION,
            engine_mailbox_capacity: 8,
            max_pending_actions: 64,
            max_inflight_attachment_bytes: 2 * 1024 * 1024,
            ingress_attachment_byte_reserve: 1024 * 1024,
            lanes: LaneCapacities::uniform(8),
            ingress_action_reserve: LaneCapacities::uniform(4),
        },
        engine,
    )
    .unwrap()
}

fn empty_chain(genesis: &GenesisContext, count: usize) -> Vec<ExecutedBlock> {
    let genesis_hash = crypto::genesis_hash(&genesis.genesis).unwrap();
    let mut parent = ParentState {
        block_id: crypto::genesis_block_id(&GenesisBlockCore {
            genesis_hash,
            initial_state_root: genesis.genesis.initial_state_root,
        })
        .unwrap(),
        height: 0,
        state: StateSnapshot::from_accounts(&genesis.genesis.initial_accounts).unwrap(),
    };
    (0..count)
        .map(|_| {
            let block = build_block_from_verified_with_pool(
                execution_config(genesis, genesis_hash),
                &parent,
                Vec::<Arc<VerifiedTransaction>>::new(),
                (1, genesis.genesis.consensus_critical_limits.max_block_bytes),
                true,
                &execution::ExecutionPool::global(),
            )
            .unwrap();
            parent = ParentState {
                block_id: block.block_id(),
                height: block.block().header.height,
                state: block.post_state().clone(),
            };
            block
        })
        .collect()
}

fn object(block: &ExecutedBlock) -> AvailableObject {
    AvailableObject {
        object_ref: regular_block_ref(block.block_id()),
        canonical_bytes: block.canonical_block_bytes().to_vec(),
    }
}

#[tokio::test]
async fn local_ingress_retries_pressure_and_preserves_generation() {
    struct PressuredIngress(Arc<std::sync::atomic::AtomicUsize>);

    impl ConsensusEngine for PressuredIngress {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let transition = self.on_event(event)?;
            Ok(admit(&transition, &[]).then_some(transition))
        }

        fn on_event(&mut self, _event: EngineEvent) -> Result<EngineTransition, EngineError> {
            if self.0.fetch_add(1, Ordering::Relaxed) < 2 {
                return Err(EngineError::IngressBackpressured);
            }
            Ok(EngineTransition::empty())
        }

        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
    }

    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let running = test_host(Box::new(PressuredIngress(Arc::clone(&attempts))));
    let body = EngineEventBody::TransactionAvailable {
        tx_id: TxId([1; 32]),
    };
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            submit_local_with_backpressure(
                &running.handle,
                external_event(STARTUP_GENERATION, body.clone()),
            ),
        )
        .await
        .unwrap()
        .unwrap(),
        EventDisposition::Applied
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    assert_eq!(
        submit_local_with_backpressure(
            &running.handle,
            external_event(STARTUP_GENERATION + 1, body),
        )
        .await
        .unwrap(),
        EventDisposition::StaleGeneration
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    running.handle.shutdown().await.unwrap();
    assert!(
        submit_local_with_backpressure(
            &running.handle,
            external_event(
                STARTUP_GENERATION,
                EngineEventBody::TransactionAvailable {
                    tx_id: TxId([1; 32])
                }
            ),
        )
        .await
        .is_err()
    );
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cached_block_lookup_waits_for_queue_capacity_and_preserves_generation() {
    let genesis = retained_genesis();
    let (_directory, mut coordinator) = coordinator_for(&genesis);
    let block = empty_chain(&genesis, 1).pop().unwrap();
    let block_id = block.block_id();
    let bytes = block.canonical_block_bytes();
    coordinator
        .import_block_content(
            STARTUP_GENERATION,
            SyncObjectSelector::Block { block_id },
            vec![object(&block)],
        )
        .await
        .unwrap();
    let owner = coordinator.sender.clone();
    for generation in [STARTUP_GENERATION, STARTUP_GENERATION + 1] {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        sender
            .try_send(CoordinatorCommand::ReleaseContent {
                lifecycle_generation: STARTUP_GENERATION,
                leased_refs: Vec::new(),
            })
            .unwrap();
        coordinator.sender = sender;
        let lookup = coordinator.cached_block_content(generation, block_id);
        tokio::pin!(lookup);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut lookup)
                .await
                .is_err(),
            "a full coordinator queue must wait rather than fail validation"
        );
        let relay = tokio::spawn({
            let owner = owner.clone();
            async move {
                for _ in 0..2 {
                    owner.send(receiver.recv().await.unwrap()).await.unwrap();
                }
            }
        });
        let cached = tokio::time::timeout(Duration::from_secs(1), lookup)
            .await
            .unwrap();
        if generation == STARTUP_GENERATION {
            assert_eq!(cached.unwrap().as_deref(), Some(bytes));
        } else {
            assert_eq!(
                cached.unwrap_err().to_string(),
                "stale lifecycle generation"
            );
        }
        relay.await.unwrap();
    }
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    drop(receiver);
    coordinator.sender = sender;
    assert_eq!(
        coordinator
            .cached_block_content(STARTUP_GENERATION, block_id)
            .await
            .unwrap_err()
            .to_string(),
        "data-plane coordinator is closed"
    );
}

#[tokio::test]
async fn malformed_peer_protocol_object_is_rejected_before_cache_admission() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let object_ref = ActionObjectRef {
        object_kind: ActionObjectKind::ProtocolObject,
        object_id: Hash32([0x61; 32]),
    };
    let selector = SyncObjectSelector::ProtocolObject {
        protocol_object_kind: 4,
        object_id: object_ref.object_id,
    };
    for bytes in [vec![0x62; 200], Vec::new()] {
        assert!(
            coordinator
                .import_peer_sync(
                    None,
                    STARTUP_GENERATION,
                    selector.clone(),
                    vec![AvailableObject {
                        object_ref: object_ref.clone(),
                        canonical_bytes: bytes,
                    }],
                )
                .await
                .is_err()
        );
        assert_eq!(
            coordinator
                .resolve_sync(STARTUP_GENERATION, selector.clone())
                .await
                .unwrap(),
            [] as [consensus_api::AvailableObject; 0]
        );
    }
}

#[tokio::test]
async fn admission_rejects_expired_and_excessive_lifetimes_without_retaining_them() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let horizon = genesis
        .genesis
        .consensus_critical_limits
        .max_tx_lifetime_blocks;
    let key = crypto::Ed25519KeyPair::from_seed([90; 32]).unwrap();
    let transactions = [0, horizon, horizon + 1, u64::MAX]
        .into_iter()
        .enumerate()
        .map(|(nonce, until)| {
            types::strict_encode(
                &key.sign_transfer(types::UnsignedTransfer {
                    chain_id: genesis.genesis.chain_id,
                    sender_public_key: key.public_key(),
                    recipient: Address32([90; 32]),
                    amount: types::Amount(1),
                    nonce: Nonce(u64::try_from(nonce).unwrap()),
                    valid_until_height: until,
                    memo: Vec::new(),
                })
                .unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let reply = coordinator
        .admit_classified(transactions.clone(), |_| {})
        .await
        .unwrap();
    assert!(matches!(
        &reply.results[0],
        AdmissionResult::Rejected {
            code: "TRANSACTION_EXPIRED",
            ..
        }
    ));
    assert!(matches!(&reply.results[1], AdmissionResult::Admitted(_)));
    for result in &reply.results[2..] {
        assert!(matches!(
            result,
            AdmissionResult::Rejected {
                code: "TRANSACTION_LIFETIME_TOO_LONG",
                ..
            }
        ));
    }
    for (index, bytes) in transactions.iter().enumerate() {
        let signed: types::SignedTransfer = types::strict_decode(bytes, bytes.len()).unwrap();
        let id = crypto::transaction_id(&signed).unwrap();
        assert_eq!(
            coordinator.pending_transaction(id).await.unwrap(),
            index == 1
        );
    }
    let duplicate = coordinator
        .admit_classified(vec![transactions[1].clone()], |_| {})
        .await
        .unwrap();
    assert!(matches!(
        &duplicate.results[0],
        AdmissionResult::Duplicate(_)
    ));
}

#[tokio::test]
async fn confirmed_history_remains_replayable_without_changing_the_ledger() {
    let mut genesis = retained_genesis();
    let key = crypto::Ed25519KeyPair::from_seed([91; 32]).unwrap();
    let address = crypto::address_from_public_key(&key.public_key());
    genesis.genesis.initial_accounts = vec![types::InitialAccount {
        address,
        balance: types::Balance::new(100),
        next_nonce: types::Nonce::new(0),
    }];
    genesis.genesis.initial_state_root =
        crypto::state_root(&genesis.genesis.initial_accounts).unwrap();
    let genesis_hash = crypto::genesis_hash(&genesis.genesis).unwrap();
    for mode in [NodeRunMode::Default, test_mode()] {
        let (_directory, coordinator) = coordinator_in_mode(&genesis, mode);
        let parent = ParentState {
            block_id: coordinator.genesis_block_id,
            height: 0,
            state: StateSnapshot::from_accounts(&genesis.genesis.initial_accounts).unwrap(),
        };
        let first = execution::build_block(
            execution_config(&genesis, genesis_hash),
            &parent,
            [key.sign_transfer(types::UnsignedTransfer {
                chain_id: genesis.genesis.chain_id,
                sender_public_key: key.public_key(),
                recipient: Address32([92; 32]),
                amount: types::Amount::new(7),
                nonce: Nonce::new(0),
                valid_until_height: 10,
                memo: Vec::new(),
            })
            .unwrap()],
            1,
            1_000_000,
        )
        .unwrap();
        let mut chain = vec![first];
        for _ in 0..2 {
            let previous = chain.last().unwrap();
            let parent = ParentState {
                block_id: previous.block_id(),
                height: previous.block().header.height,
                state: previous.post_state().clone(),
            };
            chain.push(
                build_block_from_verified_with_pool(
                    execution_config(&genesis, genesis_hash),
                    &parent,
                    [],
                    (1, 1_000_000),
                    true,
                    &execution::ExecutionPool::global(),
                )
                .unwrap(),
            );
        }
        for block in &chain {
            coordinator
                .import_peer_sync(
                    None,
                    STARTUP_GENERATION,
                    SyncObjectSelector::Block {
                        block_id: block.block_id(),
                    },
                    vec![object(block)],
                )
                .await
                .unwrap();
        }
        let head = chain.last().unwrap();
        let decision = types::VerifiedDecisionCore {
            chain_id: genesis.genesis.chain_id,
            genesis_hash,
            protocol_id: genesis.manifest.protocol_id,
            epoch: genesis.manifest.epoch,
            membership_hash: genesis.genesis.membership_hash,
            consensus_position: types::ConsensusPosition {
                position_kind: types::ConsensusPositionKind::Slot,
                instance: 0,
                index: 3,
            },
            decision_value: DecisionValue::Block(block_value(head)),
        };
        let identity = crypto::decision_identity(&decision).unwrap();
        let intent = types::DeliveryIntent {
            protocol_objects: Vec::new(),
            logical_deliveries: chain
                .iter()
                .map(|block| types::DeliveryCore {
                    chain_id: decision.chain_id,
                    genesis_hash: decision.genesis_hash,
                    protocol_id: decision.protocol_id,
                    epoch: decision.epoch,
                    membership_hash: decision.membership_hash,
                    consensus_position: decision.consensus_position.clone(),
                    decision_identity: identity,
                    decision_offset: u32::try_from(3 - block.block().header.height).unwrap(),
                    delivered_value: DecisionValue::Block(block_value(block)),
                })
                .collect(),
            decision_evidence: types::DecisionEvidence {
                verified_decision_core: decision,
                logical_ancestry_headers: chain.iter().map(|b| b.block().header.clone()).collect(),
                native_proof_evidence: None,
            },
        };
        let prepared = coordinator
            .prepare_delivery(types::AuthorityOperationId([91; 32]), intent)
            .await
            .unwrap();
        coordinator
            .finalize_prepared(STARTUP_GENERATION, prepared)
            .await
            .unwrap();
        let confirmed = coordinator.snapshot().await.unwrap().cursor;
        assert_eq!(confirmed.head.height, 3);
        let (send_plan, captured_plan) = tokio::sync::oneshot::channel();
        coordinator
            .sender
            .send(CoordinatorCommand::CaptureParentReplay {
                lifecycle_generation: STARTUP_GENERATION,
                block_id: chain[1].block_id(),
                reply: send_plan,
            })
            .await
            .unwrap();
        let ParentReplayCapture::Replay(replay) = captured_plan.await.unwrap().unwrap() else {
            panic!("committed parent should require replay")
        };
        assert_eq!(replay.blocks.len(), 2);
        assert!(
            replay
                .blocks
                .iter()
                .all(|block| block.canonical_bytes.is_none()),
            "committed bodies must leave the resident history"
        );
        let mut constrained = coordinator.clone();
        constrained.peer_max_canonical_bytes = 0;
        assert!(
            constrained
                .build_proposal(
                    None,
                    STARTUP_GENERATION,
                    chain[1].block_id(),
                    3,
                    1,
                    1_000_000
                )
                .await
                .is_err()
        );
        assert_eq!(coordinator.snapshot().await.unwrap().cursor, confirmed);
        let mut held_reads = Vec::new();
        while let Ok(ticket) = coordinator.ledger.try_load_block_ancestry(
            chain[2].block_id(),
            None,
            1,
            coordinator.peer_max_canonical_bytes,
        ) {
            held_reads.push(ticket.wait_async().await.unwrap().unwrap());
        }
        assert!(!held_reads.is_empty());
        assert!(matches!(
            coordinator
                .build_proposal(
                    None,
                    STARTUP_GENERATION,
                    chain[1].block_id(),
                    3,
                    1,
                    1_000_000,
                )
                .await
                .unwrap(),
            ProposalResult::Retry
        ));
        drop(held_reads);
        let synced = coordinator
            .cached_sync_blocks(
                STARTUP_GENERATION,
                SyncObjectSelector::BlockAncestry {
                    head_block_id: chain[2].block_id(),
                    stop_block_id_exclusive: Some(coordinator.genesis_block_id),
                    max_blocks: 3,
                },
            )
            .await
            .unwrap();
        assert_eq!(synced.len(), 3);
        assert_eq!(synced[2].canonical_bytes, chain[0].canonical_block_bytes());
        let ledger = coordinator.recent_chain(3, 3).await.unwrap();
        let accounts = load_accounts(&coordinator, &genesis).await;
        assert_eq!(
            accounts[0].as_ref().unwrap().balance,
            types::Balance::new(93)
        );
        assert_ne!(
            confirmed.head.state_root,
            genesis.genesis.initial_state_root
        );

        // A valid sibling below the confirmed height must be externally validated
        // against its own historical parent, rather than rejected by ledger lookup.
        let fork = empty_chain(&genesis, 1).pop().unwrap();
        let mut running = test_host(Box::new(ValidationProbe::new(vec![block_value(&fork)])));
        hint(&running.handle, 1).await;
        let task = running.lanes.local_work.recv().await.unwrap();
        let result = coordinator
            .execute_block_validation(
                running.handle.clone(),
                task.context.ticket,
                block_value(&fork),
                Some(fork.canonical_block_bytes().into()),
                false,
            )
            .await
            .unwrap();
        assert!(matches!(result, BlockValidationResult::Valid { .. }));
        assert_eq!(coordinator.snapshot().await.unwrap().cursor, confirmed);
        running.handle.shutdown().await.unwrap();
        running.task.await.unwrap().unwrap();

        // Finalization releases body bytes. Ledger replay keeps the historical parent exact.
        for (parent, height) in [
            (coordinator.genesis_block_id, 1),
            (chain[0].block_id(), 2),
            (chain[1].block_id(), 3),
        ] {
            let result = coordinator
                .build_proposal(
                    None,
                    STARTUP_GENERATION,
                    parent,
                    height,
                    genesis
                        .genesis
                        .consensus_critical_limits
                        .max_transactions_per_block,
                    genesis.genesis.consensus_critical_limits.max_block_bytes,
                )
                .await
                .unwrap();
            let ProposalResult::Ready {
                block_value,
                execution,
                ..
            } = result
            else {
                panic!("historical parent build unavailable: {result:?}");
            };
            assert_eq!(
                (block_value.parent_block_id, block_value.height),
                (parent, height)
            );
            assert_eq!(
                execution.post_state().root(),
                if height == 1 {
                    genesis.genesis.initial_state_root
                } else {
                    confirmed.head.state_root
                }
            );
            assert_eq!(coordinator.snapshot().await.unwrap().cursor, confirmed);
        }
        assert_eq!(coordinator.recent_chain(3, 3).await.unwrap(), ledger);
        assert_eq!(load_accounts(&coordinator, &genesis).await, accounts);
        assert!(
            coordinator
                .build_proposal(
                    None,
                    STARTUP_GENERATION + 1,
                    coordinator.genesis_block_id,
                    1,
                    1,
                    1_000_000
                )
                .await
                .is_err()
        );
    }
}

async fn load_accounts(
    coordinator: &CoordinatorHandle,
    genesis: &GenesisContext,
) -> Vec<Option<store::StoredAccount>> {
    let mut accounts = Vec::new();
    for account in &genesis.genesis.initial_accounts {
        accounts.push(coordinator.account(account.address).await.unwrap());
    }
    accounts
}

async fn wait_progress(observed: &Mutex<Progress>, ready: impl Fn(&Progress) -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if ready(&observed.lock().unwrap()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("real work/SYNC pipeline progresses");
}

async fn hint(host: &HostHandle, marker: u8) {
    host.submit_external(external_event(
        STARTUP_GENERATION,
        EngineEventBody::TransactionAvailable {
            tx_id: TxId([marker; 32]),
        },
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn prepared_sidecar_cache_checks_generation_parent_and_retained_budget() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let block = empty_chain(&genesis, 1).pop().unwrap();
    assert!(coordinator.start_sidecar(
        STARTUP_GENERATION,
        runtime_transport::ProtocolContentSidecar {
            object_ref: regular_block_ref(block.block_id()),
            canonical_bytes: block.canonical_block_bytes().into(),
        },
        None,
    ));
    coordinator
        .wait_for_sidecar(STARTUP_GENERATION, block.block_id())
        .await;
    let cached = coordinator
        .cached_prepared_block(STARTUP_GENERATION, block.block_id())
        .unwrap();
    assert!(
        coordinator
            .cached_prepared_block(STARTUP_GENERATION + 1, block.block_id())
            .is_none()
    );
    let parent = ParentState {
        block_id: coordinator.genesis_block_id,
        height: 0,
        state: StateSnapshot::from_accounts(&genesis.genesis.initial_accounts).unwrap(),
    };
    assert_eq!(
        coordinator
            .consensus_verifier
            .execute_prepared_block(&parent, &cached.block)
            .unwrap()
            .block_id(),
        block.block_id()
    );
    let wrong_parent = ParentState {
        height: 1,
        ..parent
    };
    assert!(
        coordinator
            .consensus_verifier
            .execute_prepared_block(&wrong_parent, &cached.block)
            .is_err()
    );
    let retained = coordinator.read_cache_budget.used();
    assert!(retained >= cached.block.retained_cache_bytes());
    coordinator.prepared_block.lock().unwrap().blocks.clear();
    assert_eq!(coordinator.read_cache_budget.used(), retained);
    drop(cached);
    assert_eq!(coordinator.read_cache_budget.used(), 0);
}

#[test]
fn sidecar_preparation_is_nonblocking_deduplicated_and_survives_waiter_cancellation() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let genesis = retained_genesis();
        let (_directory, coordinator) = coordinator_for(&genesis);
        let chain = empty_chain(&genesis, 2);
        let block = &chain[0];
        let (started, ready) = tokio::sync::oneshot::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = paused.recv();
        });
        ready.await.unwrap();
        let sidecar = runtime_transport::ProtocolContentSidecar {
            object_ref: regular_block_ref(block.block_id()),
            canonical_bytes: block.canonical_block_bytes().into(),
        };
        for _ in 0..32 {
            assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar.clone(), None));
        }
        assert_eq!(coordinator.sidecar_workers.available_permits(), 3);
        assert_eq!(
            coordinator.peer_budget.used(),
            sidecar.canonical_bytes.len()
        );
        assert!(
            coordinator
                .cached_prepared_block(STARTUP_GENERATION, block.block_id())
                .is_none()
        );
        let waiter = coordinator.clone();
        let id = block.block_id();
        let waiter = tokio::spawn(async move {
            waiter.wait_for_sidecar(STARTUP_GENERATION, id).await;
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        waiter.abort();
        resume.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            coordinator.wait_for_sidecar(STARTUP_GENERATION, id),
        )
        .await
        .unwrap();
        let cached = coordinator
            .cached_prepared_block(STARTUP_GENERATION, id)
            .unwrap();
        assert_eq!(coordinator.peer_budget.used(), 0);
        assert_eq!(coordinator.sidecar_workers.available_permits(), 4);
        assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar.clone(), None));
        assert!(Arc::ptr_eq(
            &cached,
            &coordinator
                .cached_prepared_block(STARTUP_GENERATION, id)
                .unwrap()
        ));
        let mut corrupt = sidecar;
        corrupt.canonical_bytes = Arc::<[u8]>::from([0_u8; 8]);
        assert!(!coordinator.start_sidecar(STARTUP_GENERATION, corrupt, None));
        assert!(coordinator.start_sidecar(
            STARTUP_GENERATION,
            runtime_transport::ProtocolContentSidecar {
                object_ref: regular_block_ref(chain[1].block_id()),
                canonical_bytes: chain[1].canonical_block_bytes().into(),
            },
            None
        ));
        coordinator
            .wait_for_sidecar(STARTUP_GENERATION, chain[1].block_id())
            .await;
        assert!(
            coordinator
                .cached_prepared_block(STARTUP_GENERATION, chain[1].block_id())
                .is_some()
        );
        assert!(Arc::ptr_eq(
            &cached,
            &coordinator
                .cached_prepared_block(STARTUP_GENERATION, id)
                .unwrap()
        ));
    });
}

#[tokio::test]
async fn application_fetches_share_a_lock_only_within_the_same_generation_and_block() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let first = coordinator.validation_fetch_lock(STARTUP_GENERATION, types::BlockId([1; 32]));
    let duplicate = coordinator.validation_fetch_lock(STARTUP_GENERATION, types::BlockId([1; 32]));
    assert!(Arc::ptr_eq(&first, &duplicate));
    assert!(!Arc::ptr_eq(
        &first,
        &coordinator.validation_fetch_lock(STARTUP_GENERATION + 1, types::BlockId([1; 32]))
    ));
    assert!(!Arc::ptr_eq(
        &first,
        &coordinator.validation_fetch_lock(STARTUP_GENERATION, types::BlockId([2; 32]))
    ));
    let execution =
        coordinator.validation_execution_lock(STARTUP_GENERATION, types::BlockId([1; 32]));
    assert!(!Arc::ptr_eq(&first, &execution));
    assert!(Arc::ptr_eq(
        &execution,
        &coordinator.validation_execution_lock(STARTUP_GENERATION, types::BlockId([1; 32]))
    ));
}

#[tokio::test]
async fn concurrent_block_validations_reuse_execution_and_keep_exact_block_values() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let block = empty_chain(&genesis, 1).pop().unwrap();
    let value = block_value(&block);
    let probe = ValidationProbe::new(vec![value.clone(), value.clone()]);
    let observed = Arc::clone(&probe.observed);
    let mut running = test_host(Box::new(probe));
    hint(&running.handle, 1).await;
    let first = running.lanes.local_work.recv().await.unwrap();
    hint(&running.handle, 2).await;
    let second = running.lanes.local_work.recv().await.unwrap();
    assert_ne!(first.context.ticket, second.context.ticket);
    let lock = coordinator.validation_execution_lock(STARTUP_GENERATION, value.block_id);
    let barrier = lock.lock().await;
    let validate = |ticket, value| {
        let coordinator = coordinator.clone();
        let host = running.handle.clone();
        let bytes = block.canonical_block_bytes().into();
        tokio::spawn(async move {
            coordinator
                .execute_block_validation(host, ticket, value, Some(bytes), false)
                .await
        })
    };
    let first_validation = validate(first.context.ticket, value.clone());
    let second_validation = validate(second.context.ticket, value.clone());
    tokio::time::timeout(Duration::from_secs(5), async {
        // The test and both requests own the lock after capturing unexecuted content.
        while Arc::strong_count(&lock) != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both validations reach the execution barrier");
    assert_eq!(
        coordinator
            .prepared_block
            .lock()
            .unwrap()
            .validation_jobs_started,
        0
    );
    drop(barrier);
    let (first_result, second_result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(first_validation, second_validation)
    })
    .await
    .expect("both validations finish");
    let execution = |result: Result<BlockValidationResult>| {
        let BlockValidationResult::Valid {
            execution: Some(execution),
            ..
        } = result.unwrap()
        else {
            panic!("valid execution")
        };
        execution
    };
    assert!(Arc::ptr_eq(
        &execution(first_result.unwrap()),
        &execution(second_result.unwrap())
    ));
    assert_eq!(
        coordinator
            .prepared_block
            .lock()
            .unwrap()
            .validation_jobs_started,
        1,
        "duplicate validation must not start another CPU job"
    );
    let wrong = BlockValue {
        height: value.height + 1,
        ..value.clone()
    };
    assert!(matches!(
        validate(first.context.ticket, wrong)
            .await
            .unwrap()
            .unwrap(),
        BlockValidationResult::Invalid
    ));
    for ticket in [first.context.ticket, second.context.ticket] {
        assert!(matches!(
            running
                .handle
                .complete_with_backpressure(ActionCompletion::Validation {
                    ticket,
                    completion: ValidationCompletion::Valid {
                        block_value: Some(value.clone()),
                    },
                })
                .await
                .unwrap(),
            CompletionDisposition::Applied
        ));
    }
    assert_eq!(
        observed.lock().unwrap().validated,
        [(value.block_id, 1), (value.block_id, 1)]
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn failed_sidecar_preparation_releases_key_and_cache_eviction_preserves_leases() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let chain = empty_chain(&genesis, 10);
    let first = chain[0].block_id();
    assert!(coordinator.start_sidecar(
        STARTUP_GENERATION,
        runtime_transport::ProtocolContentSidecar {
            object_ref: regular_block_ref(first),
            canonical_bytes: Arc::<[u8]>::from([0_u8; 8]),
        },
        None
    ));
    coordinator
        .wait_for_sidecar(STARTUP_GENERATION, first)
        .await;
    assert!(
        coordinator
            .cached_prepared_block(STARTUP_GENERATION, first)
            .is_none()
    );
    assert_eq!(coordinator.peer_budget.used(), 0);
    let mut retained = None;
    for block in &chain {
        assert!(coordinator.start_sidecar(
            STARTUP_GENERATION,
            runtime_transport::ProtocolContentSidecar {
                object_ref: regular_block_ref(block.block_id()),
                canonical_bytes: block.canonical_block_bytes().into(),
            },
            None
        ));
        coordinator
            .wait_for_sidecar(STARTUP_GENERATION, block.block_id())
            .await;
        if block.block_id() == first {
            retained = coordinator.cached_prepared_block(STARTUP_GENERATION, first);
        }
        assert!(coordinator.prepared_block.lock().unwrap().blocks.len() <= 8);
    }
    assert!(
        coordinator
            .cached_prepared_block(STARTUP_GENERATION, first)
            .is_none()
    );
    let retained = retained.unwrap();
    coordinator.prepared_block.lock().unwrap().blocks.clear();
    assert!(coordinator.read_cache_budget.used() >= retained.block.retained_cache_bytes());
    drop(retained);
    assert_eq!(coordinator.read_cache_budget.used(), 0);
}

#[test]
fn different_sidecar_bytes_with_one_block_id_are_prepared_within_worker_bounds() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let genesis = retained_genesis();
        let (_directory, coordinator) = coordinator_for(&genesis);
        let block = empty_chain(&genesis, 1).pop().unwrap();
        let id = block.block_id();
        let bytes: Arc<[u8]> = block.canonical_block_bytes().into();
        let sidecar = |variant: u8| {
            let mut canonical_bytes = bytes.to_vec();
            // Same length and claimed ID, but a different chain domain.
            canonical_bytes[0] ^= variant;
            runtime_transport::ProtocolContentSidecar {
                object_ref: regular_block_ref(id),
                canonical_bytes: canonical_bytes.into(),
            }
        };
        let (started, ready) = tokio::sync::oneshot::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = paused.recv();
        });
        ready.await.unwrap();
        assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar(1), None));
        let waiter = coordinator.clone();
        let waiter = tokio::spawn(async move {
            waiter.wait_for_sidecar(STARTUP_GENERATION, id).await;
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        // Stop between the first rejection and the later variants so the
        // waiter must discover work registered after it began waiting.
        let (rejected, first_done) = tokio::sync::oneshot::channel();
        let (resume_variants, paused_variants) = std::sync::mpsc::channel();
        let between = tokio::task::spawn_blocking(move || {
            let _ = rejected.send(());
            let _ = paused_variants.recv();
        });
        assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar(0), None));
        assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar(2), None));
        assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar(3), None));
        // Repeated bytes coalesce even when all worker slots are occupied.
        for _ in 0..8 {
            assert!(coordinator.start_sidecar(STARTUP_GENERATION, sidecar(0), None));
        }
        let rejected_fifth = !coordinator.start_sidecar(STARTUP_GENERATION, sidecar(4), None);
        let used = coordinator.peer_budget.used();
        let workers_left = coordinator.sidecar_workers.available_permits();
        resume.send(()).unwrap();
        blocker.await.unwrap();
        first_done.await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            !waiter.is_finished(),
            "later variants still need preparation"
        );
        assert_eq!(coordinator.peer_budget.used(), 3 * bytes.len());
        assert_eq!(coordinator.sidecar_workers.available_permits(), 1);
        resume_variants.send(()).unwrap();
        between.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        let cached = coordinator
            .cached_block_content(STARTUP_GENERATION, id)
            .await
            .unwrap();
        assert_eq!(cached.as_deref(), Some(bytes.as_ref()));
        assert!(
            coordinator
                .cached_prepared_block(STARTUP_GENERATION, id)
                .is_some()
        );
        assert!(rejected_fifth);
        assert_eq!(workers_left, 0);
        assert_eq!(used, 4 * bytes.len());
        assert_eq!(coordinator.peer_budget.used(), 0);
        assert_eq!(coordinator.sidecar_workers.available_permits(), 4);
    });
}

#[tokio::test]
async fn cached_sync_ancestry_excludes_the_stop_even_when_it_is_the_head() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let chain = empty_chain(&genesis, 3);
    let head = chain[2].block_id();
    let selector = SyncObjectSelector::BlockAncestry {
        head_block_id: head,
        stop_block_id_exclusive: Some(coordinator.genesis_block_id),
        max_blocks: 3,
    };
    coordinator
        .import_block_content(
            STARTUP_GENERATION,
            selector,
            chain.iter().rev().map(object).collect(),
        )
        .await
        .unwrap();
    for executed in [false, true] {
        if executed {
            for block in &chain {
                let imported = coordinator
                    .import_peer_sync(
                        None,
                        STARTUP_GENERATION,
                        SyncObjectSelector::Block {
                            block_id: block.block_id(),
                        },
                        vec![object(block)],
                    )
                    .await
                    .unwrap();
                assert_eq!(imported.execution.unwrap().block_id(), block.block_id());
            }
        }
        for (stop, limit, expected) in [
            (Some(head), 3, vec![]),
            (Some(chain[1].block_id()), 3, vec![head]),
            (
                Some(coordinator.genesis_block_id),
                2,
                vec![head, chain[1].block_id()],
            ),
            (
                None,
                3,
                chain.iter().rev().map(ExecutedBlock::block_id).collect(),
            ),
        ] {
            let objects = coordinator
                .cached_sync_blocks(
                    STARTUP_GENERATION,
                    SyncObjectSelector::BlockAncestry {
                        head_block_id: head,
                        stop_block_id_exclusive: stop,
                        max_blocks: limit,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                objects
                    .iter()
                    .map(|object| BlockId(object.object_ref.object_id.0))
                    .collect::<Vec<_>>(),
                expected,
            );
        }
        let selector = SyncObjectSelector::BlockAncestry {
            head_block_id: head,
            stop_block_id_exclusive: Some(coordinator.genesis_block_id),
            max_blocks: u32::MAX,
        };
        let bytes = chain
            .iter()
            .map(|block| block.canonical_block_bytes().len())
            .sum();
        let mut bounded = coordinator.clone();
        bounded.peer_max_canonical_bytes = bytes;
        assert_eq!(
            bounded
                .cached_sync_blocks(STARTUP_GENERATION, selector.clone())
                .await
                .unwrap()
                .len(),
            3
        );
        bounded.peer_max_canonical_bytes -= 1;
        assert_eq!(
            bounded
                .cached_sync_blocks(STARTUP_GENERATION, selector.clone())
                .await
                .unwrap(),
            [] as [consensus_api::AvailableObject; 0]
        );
        bounded.peer_max_canonical_bytes = bytes;
        bounded.peer_max_object_bytes = chain[2].canonical_block_bytes().len() - 1;
        assert!(
            bounded
                .cached_sync_blocks(STARTUP_GENERATION, selector.clone())
                .await
                .is_err()
        );
        assert!(
            coordinator
                .cached_sync_blocks(STARTUP_GENERATION + 1, selector)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn shutdown_completes_before_a_busy_or_timed_out_snapshot_query() {
    let genesis = Arc::new(retained_genesis());
    let (_directory, coordinator) = coordinator_for(&genesis);
    let resources = test_resources();
    let p2p = P2pHandle::new(&genesis, &resources).unwrap();
    let running = test_host(Box::new(RecoveryFlagEngine {
        complete: Arc::new(AtomicBool::new(true)),
        events: Arc::new(Mutex::new(Vec::new())),
    }));
    let consensus = Arc::new(ConsensusRuntime {
        ingress_cache: crate::runtime::ingress_cache::IngressCache::new(8, 4096, false),
        host: running.handle,
        host_abort: running.task.abort_handle(),
        lifecycle_generation: STARTUP_GENERATION,
        lifecycle_active: Arc::new(Mutex::new(true)),
        failed: Arc::new(AtomicBool::new(false)),
        tasks: Mutex::new(Vec::new()),
        stop_lock: tokio::sync::Mutex::new(()),
    });
    let mut runtime = ValidatorRuntime {
        coordinator,
        _storage_retry_lifecycle: None,
        assembly: ConsensusAssembly {
            protocol: ProtocolBindings {
                factory: consensus_registry::create_protocol_factory(NodeId(1), (*genesis).clone())
                    .unwrap()
                    .into(),
                absolute_scheduler_contract: consensus_registry::absolute_scheduler_contract(
                    &genesis,
                )
                .unwrap(),
            },
            node_id: NodeId(1),
            boot_id: BootId([7; 32]),
            mode: test_mode(),
            genesis_hash: crypto::genesis_hash(&genesis.genesis).unwrap(),
            genesis,
            signing_key: Arc::new(crypto::Ed25519KeyPair::from_seed([7; 32]).unwrap()),
            agreement_secret: Arc::new(crypto::X25519Secret::from_bytes([8; 32])),
            resources,
            absolute_timing: None,
            #[cfg(feature = "benchmark")]
            performance_metrics: Arc::new(PerformanceMetrics::default()),
            p2p: p2p.clone(),
        },
        p2p,
        consensus: Arc::new(RwLock::new(Some(Arc::clone(&consensus)))),
        consensus_changed: Arc::new(tokio::sync::Notify::new()),
        lifecycle_transition: Arc::new(tokio::sync::Mutex::new(())),
        fatal: Arc::new(RuntimeFailure::new()),
    };
    let owner = runtime.coordinator.sender.clone();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    runtime.coordinator.sender = sender.clone();
    let relay = tokio::spawn(async move {
        let command = receiver.recv().await.unwrap();
        assert!(matches!(
            command,
            CoordinatorCommand::AdvanceGeneration { .. }
        ));
        owner.send(command).await.unwrap();
        receiver
    });
    tokio::time::timeout(Duration::from_secs(1), runtime.shutdown())
        .await
        .unwrap()
        .unwrap();
    let mut receiver = relay.await.unwrap();
    assert!(runtime.consensus().is_none());
    assert!(!*consensus.lifecycle_active.lock().unwrap());
    assert_eq!(runtime.cached_health(), (Lifecycle::ShuttingDown, false));
    sender
        .try_send(CoordinatorCommand::ReleaseContent {
            lifecycle_generation: STARTUP_GENERATION,
            leased_refs: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        runtime.snapshot().await.unwrap_err().to_string(),
        "data-plane coordinator is busy"
    );
    receiver.recv().await.unwrap();
    assert!(
        runtime
            .snapshot()
            .await
            .unwrap_err()
            .to_string()
            .contains("snapshot failed")
    );
    assert!(!runtime.has_failed());
    drop(receiver);
    assert!(
        runtime.shutdown().await.is_err(),
        "a closed coordinator still fails shutdown"
    );
    let _ = running.task.await;
}

#[tokio::test]
async fn sleeping_retained_engine_worker_failure_is_fatal() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let running = test_host(Box::new(RecoveryFlagEngine {
        complete: Arc::new(AtomicBool::new(true)),
        events: Arc::new(Mutex::new(Vec::new())),
    }));
    let failure = ConsensusFailureContext {
        preserves_engine_on_sleep: true,
        lifecycle_active: Arc::new(Mutex::new(true)),
        failed: Arc::new(AtomicBool::new(false)),
        fatal: Arc::new(RuntimeFailure::new()),
        coordinator: coordinator.clone(),
        host: running.handle.clone(),
    };
    assert!(coordinator.set_lifecycle(Lifecycle::Asleep));
    failure
        .fail("send", &anyhow!("worker exited during sleep"))
        .await;
    assert!(failure.fatal.is_tripped());
    assert!(failure.failed.load(Ordering::Acquire));
    assert_eq!(coordinator.lifecycle(), Lifecycle::ShuttingDown);
    assert!(!coordinator.set_lifecycle(Lifecycle::Awake));
    tokio::time::timeout(Duration::from_secs(1), running.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn revoked_validation_cancels_its_network_wait_and_releases_the_only_worker() {
    let peer = crate::peers::tests::slow_peer::PausedPeer::with_genesis(retained_genesis()).await;
    let (_directory, coordinator) = coordinator_for(&peer.genesis);
    let block = empty_chain(&peer.genesis, 1).pop().unwrap();
    coordinator
        .import_block_content(
            STARTUP_GENERATION,
            SyncObjectSelector::Block {
                block_id: block.block_id(),
            },
            vec![object(&block)],
        )
        .await
        .unwrap();
    let missing = BlockValue {
        block_id: BlockId([0xe1; 32]),
        parent_block_id: coordinator.genesis_block_id,
        height: 1,
    };
    let engine = ValidationProbe::new(vec![missing.clone(), block_value(&block)]);
    let observed = Arc::clone(&engine.observed);
    let running = test_host(Box::new(engine));
    let host = running.handle.clone();
    let runtime_host::ActionLanes {
        send,
        local_work,
        sync,
        timer,
        delivery,
    } = running.lanes;
    let _other_lanes = (send, sync, timer, delivery);
    let worker = tokio::spawn(local_work_loop(
        Arc::new(tokio::sync::Mutex::new(local_work)),
        SyncWorkerContext {
            host: host.clone(),
            coordinator: coordinator.clone(),
            p2p: peer.peers.clone(),
            genesis: Arc::clone(&peer.genesis),
            boot_id: BootId([7; 32]),
            local_node_id: NodeId(1),
        },
        TransactionWakeup::new(),
        64,
    ));
    hint(&host, 1).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer.pending_sync_count() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        observed.lock().unwrap().availability,
        [(missing.block_id, false)]
    );
    assert_eq!(
        observed.lock().unwrap().validated,
        [] as [(consensus_api::BlockId, u8); 0]
    );
    assert_eq!(host.status().await.unwrap().pending_actions, 1);
    hint(&host, 0).await;
    hint(&host, 1).await;
    wait_progress(&observed, |progress| !progress.validated.is_empty()).await;
    assert_eq!(observed.lock().unwrap().validated, [(block.block_id(), 1)]);
    assert_eq!(peer.pending_sync_count(), 0);
    assert_eq!(host.status().await.unwrap().pending_actions, 0);
    host.shutdown().await.unwrap();
    worker.abort();
    running.task.await.unwrap().unwrap();
}

fn retained_genesis() -> GenesisContext {
    let mut genesis = (*crate::peers::tests::fixture().genesis).clone();
    let (public, _) = crypto::generate_threshold_keys(4, 3).unwrap();
    genesis.manifest.protocol_id = types::ProtocolId(7);
    genesis.manifest.protocol_config = consensus_registry::parse_human_protocol_config(
        7,
        &serde_json::json!({
            "delta_ms": "500", "confirmation_depth": "4",
            "schedule_origin_unix_ms": "1", "threshold_public_keys": hex::encode(public),
        })
        .to_string(),
    )
    .unwrap();
    genesis
        .genesis
        .consensus_critical_limits
        .max_protocol_payload_bytes = 1 << 20;
    genesis
        .genesis
        .consensus_critical_limits
        .max_recovery_manifest_entries = 32;
    let (payloads, proofs) = consensus_registry::derive_genesis_catalog_hashes(&genesis).unwrap();
    genesis.manifest.payload_catalog_hash = payloads;
    genesis.manifest.native_proof_catalog_hash = proofs;
    genesis.genesis.protocol_manifest_hash =
        crypto::protocol_manifest_hash(&genesis.manifest).unwrap();
    genesis
}

#[tokio::test]
async fn known_send_completes_with_full_ack_window_and_blocked_full_queue() {
    use crate::runtime::send::{SendWorkerContext, send_loop};
    use consensus_api::{ProtocolFactory, ProtocolVerifierBundle};

    #[derive(Clone)]
    struct RelayFactory(Arc<dyn ProtocolVerifierBundle>);

    impl ProtocolVerifierBundle for RelayFactory {
        fn genesis_context(&self) -> &GenesisContext {
            self.0.genesis_context()
        }
        fn descriptor(&self) -> &consensus_api::ProtocolDescriptor {
            self.0.descriptor()
        }
        fn codec(&self) -> &dyn consensus_api::ProtocolCodec {
            &crate::peers::tests::RELAY_CODEC
        }
        fn finality_verifier(&self) -> &dyn consensus_api::FinalityVerifier {
            self.0.finality_verifier()
        }
        fn client_acceptance_policy(&self) -> &dyn consensus_api::ClientAcceptancePolicy {
            self.0.client_acceptance_policy()
        }
    }
    impl ProtocolFactory for RelayFactory {
        fn local_node_id(&self) -> NodeId {
            NodeId(1)
        }
        fn verifier_bundle(&self) -> Arc<dyn ProtocolVerifierBundle> {
            Arc::new(self.clone())
        }
        fn create(
            &self,
            _: EngineRuntimeContext,
            _: EngineBootstrap,
        ) -> Result<Box<dyn ConsensusEngine>, consensus_api::FactoryError> {
            unreachable!("SEND uses only the verifier bundle")
        }
    }

    struct SendProbe {
        next: EngineActionIntent,
        unknown: EngineActionIntent,
        completions: Arc<Mutex<Vec<(types::ActionId, MessageId, u8)>>>,
    }
    impl ConsensusEngine for SendProbe {
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let mut transition = EngineTransition::empty();
            if let EngineEventBody::TransactionAvailable { tx_id } = &event.body {
                transition
                    .action_intents
                    .push(if matches!(tx_id.0[0], 1 | 3) {
                        self.unknown.clone()
                    } else {
                        self.next.clone()
                    });
            }
            if !admit(&transition, &[]) {
                return Ok(None);
            }
            if let EngineEventBody::TransportFeedback {
                source_action_id,
                recipient,
                message_id: Some(id),
                outcome,
            } = event.body
            {
                assert_eq!(recipient, NodeId(2));
                self.completions
                    .lock()
                    .unwrap()
                    .push((source_action_id, id, outcome));
            }
            Ok(Some(transition))
        }
        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
    }

    let mut peer =
        crate::peers::tests::slow_peer::PausedPeer::with_relay_genesis(retained_genesis()).await;
    let fixture = crate::peers::tests::fixture();
    let factory = Arc::new(RelayFactory(
        consensus_registry::create_verifier_bundle((*peer.genesis).clone())
            .unwrap()
            .into(),
    ));
    let plain = peer.protocol_send();
    let known = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(plain.core()).unwrap().into(),
        Arc::from(b"payload\0".as_slice()),
        &crate::peers::tests::RELAY_CODEC,
        4096,
    )
    .unwrap();
    let mut incoming_core = known.core().clone();
    incoming_core.sender = NodeId(2);
    let incoming = runtime_transport::CanonicalProtocolSend::new(
        types::strict_encode(&incoming_core).unwrap().into(),
        Arc::from(b"payload\0".as_slice()),
        &crate::peers::tests::RELAY_CODEC,
        4096,
    )
    .unwrap();
    peer.resume();
    peer.remote_sender
        .send_protocol_tracked(&incoming)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !peer.peers.knows_protocol_payload(NodeId(2), &known) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut occupied = Vec::new();
    for marker in 10..=u8::MAX {
        match peer
            .peers
            .reserve_protocol_send(NodeId(2), &peer.protocol_send_variant(marker))
        {
            Ok(reservation) => occupied.push(reservation),
            Err(P2pSendError::Transport(runtime_transport::TransportError::WouldBlock)) => break,
            Err(error) => panic!("unexpected reservation failure: {error}"),
        }
    }
    assert!(!occupied.is_empty());
    assert!(matches!(
        peer.peers.reserve_protocol_send(NodeId(2), &known),
        Err(P2pSendError::Transport(
            runtime_transport::TransportError::WouldBlock
        ))
    ));

    let completions = Arc::new(Mutex::new(Vec::new()));
    let other = peer.protocol_send_variant(1);
    let running = test_host(Box::new(SendProbe {
        next: EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::SendPeer {
                recipient: NodeId(2),
                message_id: Hash32(known.message_id().0),
                message_core_borsh: types::strict_encode(known.core()).unwrap().into(),
                payload_borsh: Arc::from(b"payload\0".as_slice()),
                auth_kind: known.core().auth_kind as u8,
            },
        },
        unknown: EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::SendPeer {
                recipient: NodeId(2),
                message_id: Hash32(other.message_id().0),
                message_core_borsh: types::strict_encode(other.core()).unwrap().into(),
                payload_borsh: Arc::from(b"payload\x01".as_slice()),
                auth_kind: other.core().auth_kind as u8,
            },
        },
        completions: Arc::clone(&completions),
    }));
    let host = running.handle.clone();
    let mut lanes = running.lanes;
    let (_directory, coordinator) = coordinator_for(&peer.genesis);
    let context = SendWorkerContext {
        host: host.clone(),
        local_auth: Arc::new(
            LocalProtocolAuthenticator::new(
                Arc::clone(&peer.genesis),
                NodeId(1),
                fixture.signing_a,
                &fixture.agreement_a,
            )
            .unwrap(),
        ),
        p2p: peer.peers.clone(),
        local_node_id: NodeId(1),
        coordinator,
        max_object_bytes: 4096,
        control_send_reserve: 0,
    };
    let (input, receiver) = tokio::sync::mpsc::channel(1);
    let (shutdown, stopped) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(send_loop(
        receiver,
        factory.clone(),
        context.clone(),
        1,
        1,
        1,
        stopped,
    ));
    hint(&host, 1).await;
    let unknown = lanes.send.recv().await.unwrap();
    // This task fills the only resident slot and blocks its SEND class on ACK capacity.
    input.send(unknown).await.unwrap();
    hint(&host, 2).await;
    let echo = lanes.send.recv().await.unwrap();
    let echo_ticket = echo.context.ticket;
    input.send(echo).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while completions.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("known echo must bypass the blocked full resident queue");
    assert_eq!(
        *completions.lock().unwrap(),
        [(echo_ticket.action_id, known.message_id(), 2)]
    );
    assert_eq!(host.status().await.unwrap().pending_actions, 1);
    assert!(peer.received_protocol_ids.lock().unwrap().is_empty());
    assert!(matches!(
        peer.peers.reserve_protocol_send(NodeId(2), &known),
        Err(P2pSendError::Transport(
            runtime_transport::TransportError::WouldBlock
        ))
    ));

    // Admission pressure on unknown payloads is retryable, never silently ACKed.
    hint(&host, 3).await;
    let retry = lanes.send.recv().await.unwrap();
    let retry_ticket = retry.context.ticket;
    input.send(retry).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while completions.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        completions.lock().unwrap()[1],
        (retry_ticket.action_id, other.message_id(), 3)
    );
    shutdown.send(()).unwrap();
    worker.await.unwrap().unwrap();

    // Knowledge cannot bypass sender, authentication-kind or action-ID validation.
    for (mismatch, expected) in [
        (0, "SEND authentication kind mismatch"),
        (1, "SEND message ID mismatch"),
        (2, "SEND core sender is not the local validator"),
    ] {
        hint(&host, 4).await;
        let mut invalid = lanes.send.recv().await.unwrap();
        match mismatch {
            0 => invalid.auth_kind = types::AuthKind::AuthenticatedChannel as u8,
            1 => invalid.message_id = Hash32([0xff; 32]),
            _ => invalid.message_core_borsh = types::strict_encode(&incoming_core).unwrap().into(),
        }
        let (input, receiver) = tokio::sync::mpsc::channel(1);
        let (_shutdown, stopped) = tokio::sync::oneshot::channel();
        input.send(invalid).await.unwrap();
        let error = send_loop(receiver, factory.clone(), context.clone(), 1, 1, 1, stopped)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected));
        assert_eq!(completions.lock().unwrap().len(), 2);
    }
    drop(occupied);
    host.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn unsupported_snapshot_requests_preserve_the_finalized_cursor() {
    let genesis = retained_genesis();
    let (_directory, coordinator) = coordinator_for(&genesis);
    let before = coordinator.snapshot().await.unwrap().cursor;
    let selector = SyncObjectSelector::ExecutionSnapshot {
        anchor_block_id: before.head.block_id,
        height: before.head.height,
        state_root: before.head.state_root,
    };
    assert!(
        coordinator
            .resolve_sync(STARTUP_GENERATION, selector.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("unsupported")
    );
    assert!(
        coordinator
            .import_peer_sync(None, STARTUP_GENERATION, selector, Vec::new())
            .await
            .unwrap_err()
            .to_string()
            .contains("unsupported")
    );
    let refs = vec![ActionObjectRef {
        object_kind: ActionObjectKind::ExecutionSnapshot,
        object_id: Hash32([9; 32]),
    }]
    .into();
    assert!(
        coordinator
            .acquire_content(STARTUP_GENERATION, Arc::from([]), refs)
            .await
            .unwrap_err()
            .to_string()
            .contains("unsupported")
    );
    assert_eq!(coordinator.snapshot().await.unwrap().cursor, before);
}

#[test]
fn unsupported_private_projection_cannot_initialize_a_ledger() {
    let genesis = retained_genesis();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ledger.sqlite3");
    drop(Store::open(StoreMode::default_at(&path)).unwrap());
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("INSERT INTO protocol_state VALUES(x'01', x'02')", [])
        .unwrap();
    drop(connection);
    let error = spawn_coordinator_with_fatal(
        NodeId(1),
        NodeRunMode::Default,
        &genesis,
        crypto::genesis_hash(&genesis.genesis).unwrap(),
        directory.path(),
        &test_resources(),
        Arc::new(RuntimeFailure::new()),
        #[cfg(feature = "benchmark")]
        Arc::new(PerformanceMetrics::default()),
        consensus_registry::create_verifier_bundle(genesis.clone())
            .unwrap()
            .into(),
    )
    .err()
    .expect("private projection is unsupported");
    assert!(error.to_string().contains("unsupported"));
    let store = Store::open(StoreMode::default_at(&path)).unwrap();
    assert_eq!(store.load_finalized_cursor().unwrap(), None);
    assert_eq!(store.load_account_page(None, 2048).unwrap(), []);
    let connection = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT value FROM protocol_state", [], |row| row
                .get::<_, Vec<u8>>(0))
            .unwrap(),
        [2]
    );
}
