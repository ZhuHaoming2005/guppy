use super::*;
use crate::runtime::work::local_work_loop;
use consensus_api::{EngineActionIntent, StableDelta};
use execution::build_block_from_verified_allowing_empty;
use types::{CanonicalActionBody, LocalWorkBody, WorkClass, WorkSubject};

#[derive(Clone, Default)]
struct Progress {
    validated: Vec<(BlockId, u8)>,
    availability: Vec<(BlockId, bool)>,
}

#[derive(Clone)]
struct ValidationProbe {
    values: VecDeque<BlockValue>,
    active: BTreeMap<BlockId, WorkAuthorization>,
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
        self.active.insert(block_id, auth.clone());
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
                let auth = self.active.get(&block_id).expect("live validation");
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
                self.active.remove(&block_id);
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
        self.active.values().cloned().collect()
    }
}

fn coordinator_for(genesis: &GenesisContext) -> (tempfile::TempDir, CoordinatorHandle) {
    let directory = tempfile::tempdir().unwrap();
    let coordinator = spawn_coordinator_with_fatal(
        NodeId(1),
        test_mode(),
        genesis,
        crypto::genesis_hash(&genesis.genesis).unwrap(),
        directory.path(),
        &test_resources(),
        Arc::new(RuntimeFailure::new()),
        #[cfg(feature = "performance")]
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
            retain_protocol_state: false,
            engine_mailbox_capacity: 8,
            max_pending_actions: 64,
            max_inflight_attachment_bytes: 2 * 1024 * 1024,
            ingress_attachment_byte_reserve: 1024 * 1024,
            lanes: LaneCapacities::uniform(8),
            ingress_action_reserve: LaneCapacities::uniform(4),
        },
        engine,
        Arc::new(DisabledProtocolStateJournal),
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
            let block = build_block_from_verified_allowing_empty(
                execution_config(genesis, genesis_hash),
                &parent,
                Vec::<Arc<VerifiedTransaction>>::new(),
                1,
                genesis.genesis.consensus_critical_limits.max_block_bytes,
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
    assert!(
        coordinator
            .cache_sidecar(
                STARTUP_GENERATION,
                runtime_transport::ProtocolContentSidecar {
                    object_ref: regular_block_ref(block.block_id()),
                    canonical_bytes: block.canonical_block_bytes().into(),
                }
            )
            .await
    );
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
    *coordinator.prepared_block.lock().unwrap() = None;
    assert_eq!(coordinator.read_cache_budget.used(), retained);
    drop(cached);
    assert_eq!(coordinator.read_cache_budget.used(), 0);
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
        assert!(
            bounded
                .cached_sync_blocks(STARTUP_GENERATION, selector.clone())
                .await
                .unwrap()
                .is_empty()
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
        Arc::new(tokio::sync::Mutex::new(())),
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
    assert!(observed.lock().unwrap().validated.is_empty());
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
