use super::*;
use dataplane::{
    config::{NodeRunMode, ResourceLimits},
    peers::P2pHandle,
    runtime::{Lifecycle, ValidatorRuntime, bindings::ProtocolBindings},
};
use std::fs;

fn write_fresh_report(path: &Path, valid_for_ms: u64) -> TimingAssumptionReport {
    let report = TimingAssumptionReport {
        observed_unix_ms: unix_ms(SystemTime::now()).unwrap(),
        valid_for_ms,
        max_clock_error_ms: 1,
        measurement_uncertainty_ms: 0,
        timer_resolution_ms: 1,
        max_network_delay_ms: 1,
        max_local_path_delay_ms: 1,
    };
    fs::write(path, serde_json::to_vec(&report).unwrap()).unwrap();
    report
}

async fn open_runtime(
    directory: &tempfile::TempDir,
    mode: NodeRunMode,
    protocol: u16,
) -> (Arc<AbsoluteTimingGate>, Arc<ValidatorRuntime>) {
    let mut document: serde_json::Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../tests/fixtures/genesis/guppy-single-validator.json"
    )))
    .unwrap();
    let (public, shares) = crypto::generate_threshold_keys(1, 1).unwrap();
    let mut params = serde_json::json!({
        "delta_ms": "250", "confirmation_depth": "4",
        "schedule_origin_unix_ms": unix_ms(SystemTime::now()).unwrap().to_string(),
        "threshold_public_keys": hex::encode(public),
    });
    if protocol == 8 {
        for (name, value) in [
            ("epsilon_ppm", "100000"),
            ("proposal_probability_ppm", "1000000"),
            ("vote_probability_ppm", "1000000"),
            ("analysis_horizon_slots", "1000000"),
            ("min_awake", "1"),
        ] {
            params[name] = value.into();
        }
    }
    document["manifest"]["protocol_id"] = protocol.into();
    document["manifest"]["protocol_params"] = params;
    let mut projection = crate::genesis::parse_human_genesis(
        &serde_json::to_vec(&document).unwrap(),
        crate::genesis::HumanGenesisFormat::Json,
    )
    .unwrap();
    let signing = Arc::new(crypto::Ed25519KeyPair::from_seed([7; 32]).unwrap());
    let agreement = Arc::new(crypto::X25519Secret::from_bytes([8; 32]));
    let member = &mut projection.context.committee.members[0];
    member.ed25519_public_key = signing.public_key();
    member.x25519_public_key = agreement.public_key();
    projection.context.genesis.membership_hash =
        crypto::membership_hash(&projection.context.committee).unwrap();
    let (payload, proofs) =
        consensus_registry::derive_genesis_catalog_hashes(&projection.context).unwrap();
    let bundle = crate::genesis::finalize_human_genesis(projection, payload, proofs).unwrap();
    let genesis = Arc::new(bundle.context);
    let contract = consensus_registry::absolute_scheduler_contract(&genesis)
        .unwrap()
        .unwrap();
    let report_path = directory.path().join("timing.json");
    write_fresh_report(&report_path, 60_000);
    let gate = Arc::new(AbsoluteTimingGate::load(&report_path, contract, 10).unwrap());
    let resources = ResourceLimits {
        network: dataplane::config::NetworkTuning::default(),
        execution_workers: std::num::NonZeroUsize::new(2),
        runtime_workers: None,
        state_storage: dataplane::config::StateStorageLimits::default(),
        max_pending_transactions: 32,
        max_candidates_per_spend_key: 4,
        max_delivery_items_per_batch: 8,
        max_pending_protocol_sends_per_peer: 8,
        p2p_outbound_queue_bound: 8,
        p2p_inbound_connection_limit: 8,
        p2p_inbound_connection_limit_per_peer: 2,
        max_chain_items: 1_024,
        api_concurrency_limit: 8,
    };
    let peers = P2pHandle::new(&genesis, &resources).unwrap();
    let mut factory =
        consensus_registry::create_protocol_factory(types::NodeId(1), (*genesis).clone()).unwrap();
    factory.bind_threshold_share(shares[0].clone()).unwrap();
    assert!(factory.preserves_engine_on_sleep());
    let bindings = ProtocolBindings {
        factory: factory.into(),
        absolute_scheduler_contract: Some(contract),
    };
    let runtime = ValidatorRuntime::open(
        types::NodeId(1),
        mode,
        genesis,
        bundle.genesis_hash,
        signing,
        agreement,
        directory.path(),
        &resources,
        Some(gate.clone()),
        #[cfg(feature = "performance")]
        Arc::new(dataplane::performance::PerformanceMetrics::default()),
        peers,
        bindings,
    )
    .await
    .unwrap();
    (gate, Arc::new(runtime))
}

async fn wait_ready(runtime: &ValidatorRuntime) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !runtime.ready() || runtime.current_view().await.is_none_or(|view| view == 0) {
            assert!(!runtime.has_failed(), "retained runtime failed");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("retained engine must rejoin at its protocol boundary");
}

async fn wait_paused(runtime: &ValidatorRuntime, generation: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !runtime.timing_suspended() {
            assert!(
                !runtime.has_failed(),
                "report loss must not fail-stop the runtime"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        runtime.update_timing(false).await.unwrap();
    })
    .await
    .expect("monitor must suspend voting");
    assert_eq!(runtime.cached_health(), (Lifecycle::Recovering, false));
    assert!(
        runtime.current_view().await.is_some(),
        "live engine was discarded"
    );
    assert_eq!(
        runtime.snapshot().await.unwrap().lifecycle_generation,
        generation
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_pause_retained_engines_and_never_override_manual_sleep() {
    for protocol in [7, 8] {
        for mode in [
            NodeRunMode::Default,
            #[cfg(not(feature = "performance"))]
            NodeRunMode::Debug,
            #[cfg(feature = "performance")]
            NodeRunMode::Performance,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (gate, runtime) = open_runtime(&directory, mode, protocol).await;
            wait_ready(&runtime).await;
            let generation = runtime.snapshot().await.unwrap().lifecycle_generation;
            let (shutdown, receiver) = watch::channel(false);
            let monitor = tokio::spawn(monitor_absolute_timing(
                gate.clone(),
                runtime.clone(),
                receiver,
            ));
            for invalid in 0..3 {
                match invalid {
                    0 => fs::remove_file(&gate.report_path).unwrap(),
                    1 => fs::write(&gate.report_path, b"{invalid JSON").unwrap(),
                    _ => {
                        let mut stale = write_fresh_report(&gate.report_path, 60_000);
                        stale.observed_unix_ms = 1;
                        stale.valid_for_ms = 1;
                        fs::write(&gate.report_path, serde_json::to_vec(&stale).unwrap()).unwrap();
                    }
                }
                wait_paused(&runtime, generation).await;
                assert!(!monitor.is_finished());
                write_fresh_report(&gate.report_path, 60_000);
                wait_ready(&runtime).await;
                assert!(!runtime.timing_suspended());
                assert_eq!(
                    runtime.snapshot().await.unwrap().lifecycle_generation,
                    generation
                );
            }
            fs::remove_file(&gate.report_path).unwrap();
            wait_paused(&runtime, generation).await;
            runtime.transition(Lifecycle::Asleep).await.unwrap();
            write_fresh_report(&gate.report_path, 60_000);
            gate.schedule_observation().await.unwrap();
            runtime.update_timing(true).await.unwrap();
            tokio::time::sleep(gate.monitor_interval() * 3).await;
            assert_eq!(runtime.cached_health(), (Lifecycle::Asleep, false));
            assert!(!runtime.has_failed());
            assert!(runtime.current_view().await.is_some());
            assert_eq!(
                runtime.snapshot().await.unwrap().lifecycle_generation,
                generation
            );
            runtime.transition(Lifecycle::Awake).await.unwrap();
            wait_ready(&runtime).await;
            shutdown.send_replace(true);
            tokio::time::timeout(Duration::from_secs(2), monitor)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            runtime.transition(Lifecycle::ShuttingDown).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_report_read_expires_and_monitor_shutdown_does_not_wait_for_io() {
    for protocol in [7, 8] {
        let directory = tempfile::tempdir().unwrap();
        let (gate, runtime) = open_runtime(&directory, NodeRunMode::Default, protocol).await;
        wait_ready(&runtime).await;
        let generation = runtime.snapshot().await.unwrap().lifecycle_generation;
        let permit = gate.read_lock.clone().lock_owned().await;
        let short = write_fresh_report(&gate.report_path, 150);
        gate.accept_report(&short, unix_ms(SystemTime::now()).unwrap())
            .unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let monitor = tokio::spawn(monitor_absolute_timing(
            gate.clone(),
            runtime.clone(),
            receiver,
        ));
        wait_paused(&runtime, generation).await;
        assert!(!monitor.is_finished());
        drop(permit);
        tokio::time::sleep(gate.monitor_interval() * 3).await;
        assert!(runtime.timing_suspended(), "late stale read resumed voting");
        write_fresh_report(&gate.report_path, 60_000);
        wait_ready(&runtime).await;
        let _permit = gate.read_lock.clone().lock_owned().await;
        tokio::time::sleep(gate.monitor_interval() * 2).await;
        shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        runtime.transition(Lifecycle::ShuttingDown).await.unwrap();
    }
}
