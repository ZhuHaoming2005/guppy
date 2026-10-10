use super::super::sync::*;
use super::super::*;
use super::*;
use consensus_api::{ConsensusEngine, EngineError, EngineTransition, WorkAuthorization};
use std::sync::mpsc;
use types::BootId;

#[test]
fn admission_pool_errors_keep_semantic_failure_classes() {
    assert!(matches!(
        AdmissionFailure::from_pool(&AdmissionError::Overloaded),
        AdmissionFailure::Overloaded(_)
    ));
    assert!(matches!(
        AdmissionFailure::from_pool(&AdmissionError::Validation(ExecutionError::Encoding)),
        AdmissionFailure::Rejected(_)
    ));
    assert!(matches!(
        AdmissionFailure::from_pool(&AdmissionError::Validation(
            ExecutionError::WorkerUnavailable
        )),
        AdmissionFailure::Unavailable(_)
    ));
    assert!(matches!(
        AdmissionFailure::from_pool(&AdmissionError::Validation(ExecutionError::WorkerPanicked)),
        AdmissionFailure::Internal(_)
    ));
    assert!(matches!(
        AdmissionFailure::from_pool(&AdmissionError::InvalidLimits),
        AdmissionFailure::Internal(_)
    ));
    for make_error in [
        AdmissionFailure::Overloaded,
        AdmissionFailure::Unavailable,
        AdmissionFailure::Rejected,
        AdmissionFailure::Internal,
    ] {
        let error = make_error("specific reason".to_owned());
        assert_eq!(error.to_string(), "specific reason");
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn protocol_ingress_remains_available_only_during_awake_and_recovery() {
    assert!(accepts_protocol_ingress(Lifecycle::Awake));
    assert!(accepts_protocol_ingress(Lifecycle::Recovering));
    assert!(!accepts_protocol_ingress(Lifecycle::Asleep));
    assert!(!accepts_protocol_ingress(Lifecycle::ShuttingDown));
    assert!(waits_for_consensus_publication(Lifecycle::Awake, false));
    assert!(waits_for_consensus_publication(
        Lifecycle::Recovering,
        false
    ));
    assert!(!waits_for_consensus_publication(Lifecycle::Awake, true));
    assert!(permits_consensus_start(Lifecycle::Asleep, false));
    assert!(!permits_consensus_start(Lifecycle::ShuttingDown, false));
    assert!(!permits_consensus_publication(Lifecycle::Recovering, true));
}

#[test]
fn fail_stop_between_consensus_start_and_publication_rejects_the_candidate() {
    let slot = Arc::new(RwLock::new(None::<Arc<()>>));
    let fatal = Arc::new(RuntimeFailure::new());
    let lifecycle = Arc::new(AtomicU8::new(Lifecycle::Recovering as u8));
    let candidate = Arc::new(());
    let expected_candidate = Arc::clone(&candidate);
    let (ready_sender, ready_receiver) = mpsc::sync_channel(0);
    let (release_sender, release_receiver) = mpsc::sync_channel(0);
    let publish = thread::spawn({
        let slot = Arc::clone(&slot);
        let fatal = Arc::clone(&fatal);
        let lifecycle = Arc::clone(&lifecycle);
        move || {
            ready_sender.send(()).expect("reach publication barrier");
            release_receiver.recv().expect("release publication");
            try_publish_consensus_slot(slot.as_ref(), candidate, || {
                permits_consensus_publication(
                    Lifecycle::from_u8(lifecycle.load(Ordering::Acquire)),
                    fatal.is_tripped(),
                )
            })
        }
    });

    ready_receiver
        .recv()
        .expect("consensus construction reached publication barrier");
    fatal.trip();
    lifecycle.store(Lifecycle::ShuttingDown as u8, Ordering::Release);
    release_sender.send(()).expect("release failed publication");

    let rejected = publish
        .join()
        .expect("join consensus publication")
        .expect_err("fail-stop must reject the newly built consensus");
    assert!(Arc::ptr_eq(&rejected, &expected_candidate));
    assert!(
        slot.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    );
}

#[test]
fn byte_budget_permits_release_exactly_once() {
    let budget = Arc::new(ByteBudget::new(10).expect("byte budget"));
    let permit = budget.try_acquire(6).expect("first permit");
    assert_eq!(budget.used(), 6);
    assert!(budget.try_acquire(5).is_none());
    drop(permit);
    assert_eq!(budget.used(), 0);
    assert!(budget.try_acquire(10).is_some());
}

#[test]
fn byte_budget_charges_empty_work_and_rejects_overflow_without_changing_usage() {
    let budget = Arc::new(ByteBudget::new(usize::MAX).expect("byte budget"));
    let empty = budget
        .try_acquire(0)
        .expect("empty work still takes one byte");
    assert_eq!(budget.used(), 1);
    assert!(budget.try_acquire(usize::MAX).is_none());
    assert_eq!(budget.used(), 1);
    let rest = budget.try_acquire(usize::MAX - 1).expect("exact capacity");
    assert_eq!(budget.used(), usize::MAX);
    assert!(budget.try_acquire(0).is_none());
    drop(rest);
    drop(empty);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn runtime_failure_wait_cannot_miss_preexisting_or_concurrent_trip() {
    let pretripped = RuntimeFailure::new();
    pretripped.trip();
    tokio::time::timeout(Duration::from_secs(1), pretripped.wait())
        .await
        .expect("preexisting fatal state is immediately visible");

    let concurrent = Arc::new(RuntimeFailure::new());
    let waiter = tokio::spawn({
        let concurrent = Arc::clone(&concurrent);
        async move { concurrent.wait().await }
    });
    tokio::task::yield_now().await;
    concurrent.trip();
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("registered fatal waiter is notified")
        .expect("fatal waiter task");
}

#[test]
fn sync_source_cannot_count_local_objects_as_peer_recovery() {
    assert!(matches!(
        sync_completion_source(NodeId(1), NodeId(1), None).expect("local stable source"),
        DataSource::DeclaredLocalStable
    ));
    assert!(
        sync_completion_source(
            NodeId(1),
            NodeId(1),
            Some(types::RecoverySessionId([0x31; 32])),
        )
        .is_err()
    );
    assert!(matches!(
        sync_completion_source(NodeId(2), NodeId(1), None).expect("public peer source"),
        DataSource::PublicLedger
    ));
    assert_eq!(
        sync_completion_source(
            NodeId(2),
            NodeId(1),
            Some(types::RecoverySessionId([0x32; 32])),
        )
        .expect("fresh peer recovery source"),
        DataSource::FreshPeerRecovery(types::RecoverySessionId([0x32; 32]))
    );
}

#[test]
fn healthy_fresh_sync_starts_within_two_turns_while_retry_remains_ready() {
    let mut prefer_fresh = false;
    let mut dispatched = Vec::new();
    for _ in 0..2 {
        // Both sources remain available: the retry represents a peer that
        // repeatedly returns retryable silence, while fresh work is healthy.
        let source = sync_dispatch_order(prefer_fresh)[0];
        dispatched.push(source);
        prefer_fresh = matches!(source, SyncDispatchSource::Retry);
    }
    assert_eq!(
        dispatched,
        vec![SyncDispatchSource::Retry, SyncDispatchSource::Fresh]
    );
}

struct RecoveryFlagEngine {
    complete: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<EngineEventBody>>>,
}

impl ConsensusEngine for RecoveryFlagEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.body);
        Ok(EngineTransition::empty())
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }

    fn recovery_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }
}

#[tokio::test]
async fn dropping_an_unpublished_consensus_aborts_host_and_worker_tasks() {
    struct MarkDropped(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for MarkDropped {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    let runtime_host::RunningHost {
        handle,
        lanes,
        task: host_task,
    } = runtime_host::spawn_host(
        HostConfig {
            mode: RunMode::Debug,
            retain_protocol_state: false,
            node_id: NodeId(1),
            boot_id: BootId([0x58; 32]),
            lifecycle_generation: STARTUP_GENERATION,
            engine_mailbox_capacity: 2,
            max_pending_actions: 20,
            max_inflight_attachment_bytes: 1024 * 1024,
            ingress_attachment_byte_reserve: 512 * 1024,
            lanes: LaneCapacities::uniform(4),
            ingress_action_reserve: LaneCapacities::uniform(2),
        },
        Box::new(RecoveryFlagEngine {
            complete: Arc::new(AtomicBool::new(false)),
            events: Arc::new(Mutex::new(Vec::new())),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn cancellable consensus host");
    drop(lanes);
    let host_abort = host_task.abort_handle();
    let (worker_started_sender, worker_started_receiver) = tokio::sync::oneshot::channel();
    let (worker_dropped_sender, worker_dropped_receiver) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        let _dropped = MarkDropped(Some(worker_dropped_sender));
        let _ = worker_started_sender.send(());
        std::future::pending::<()>().await;
    });
    worker_started_receiver
        .await
        .expect("worker reached its cancellation point");

    let consensus = ConsensusRuntime {
        ingress_cache: crate::runtime::ingress_cache::IngressCache::new(8, 4096, false),
        host: handle,
        host_abort,
        lifecycle_generation: STARTUP_GENERATION,
        lifecycle_active: Arc::new(Mutex::new(true)),
        failed: Arc::new(AtomicBool::new(false)),
        tasks: Mutex::new(vec![RuntimeTask::direct(worker)]),
        stop_lock: tokio::sync::Mutex::new(()),
    };
    drop(consensus);

    tokio::time::timeout(Duration::from_secs(1), worker_dropped_receiver)
        .await
        .expect("detached worker must be aborted when publication ownership is dropped")
        .expect("worker drop signal");
    tokio::time::timeout(Duration::from_secs(1), host_task)
        .await
        .expect("detached host must terminate when publication ownership is dropped")
        .expect_err("host abort should cancel the detached host task");
}

#[tokio::test]
async fn generation_stop_joins_exact_outbox_owners_before_returning() {
    struct MarkDropped(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for MarkDropped {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
    let (dropped_sender, mut dropped_receiver) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        let _owned_outbox_state = MarkDropped(Some(dropped_sender));
        let _ = started_sender.send(());
        std::future::pending::<()>().await;
    });
    let worker_abort = worker.abort_handle();
    let supervisor = tokio::spawn(async move {
        let _ = worker.await;
    });
    let tasks = Mutex::new(vec![RuntimeTask::observed(worker_abort, supervisor)]);
    started_receiver.await.expect("outbox owner started");

    stop_and_join_tasks(&tasks).await;

    assert!(
        dropped_receiver.try_recv().is_ok(),
        "generation stop returned before the old outbox owner was dropped"
    );
    assert!(
        tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_generation_stops_wait_for_the_same_owner_drain() {
    struct BlockOnDrop {
        entered: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for BlockOnDrop {
        fn drop(&mut self) {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            let _ = self.release.recv();
        }
    }

    let runtime_host::RunningHost {
        handle,
        lanes,
        task: host_task,
    } = runtime_host::spawn_host(
        HostConfig {
            mode: RunMode::Debug,
            retain_protocol_state: false,
            node_id: NodeId(1),
            boot_id: BootId([0x59; 32]),
            lifecycle_generation: STARTUP_GENERATION,
            engine_mailbox_capacity: 2,
            max_pending_actions: 20,
            max_inflight_attachment_bytes: 1024 * 1024,
            ingress_attachment_byte_reserve: 512 * 1024,
            lanes: LaneCapacities::uniform(4),
            ingress_action_reserve: LaneCapacities::uniform(2),
        },
        Box::new(RecoveryFlagEngine {
            complete: Arc::new(AtomicBool::new(false)),
            events: Arc::new(Mutex::new(Vec::new())),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn stoppable consensus host");
    drop(lanes);
    let host_abort = host_task.abort_handle();
    let host_watcher = tokio::spawn(async move {
        let _ = host_task.await;
    });

    let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
    let (drop_entered_sender, drop_entered_receiver) = tokio::sync::oneshot::channel();
    let (release_drop, drop_release) = std::sync::mpsc::sync_channel(0);
    let worker = tokio::spawn(async move {
        let _owned_state = BlockOnDrop {
            entered: Some(drop_entered_sender),
            release: drop_release,
        };
        let _ = started_sender.send(());
        std::future::pending::<()>().await;
    });
    let worker_abort = worker.abort_handle();
    let supervisor = tokio::spawn(async move {
        let _ = worker.await;
    });
    started_receiver.await.expect("owner started");

    let consensus = Arc::new(ConsensusRuntime {
        ingress_cache: crate::runtime::ingress_cache::IngressCache::new(8, 4096, false),
        host: handle,
        host_abort: host_abort.clone(),
        lifecycle_generation: STARTUP_GENERATION,
        lifecycle_active: Arc::new(Mutex::new(true)),
        failed: Arc::new(AtomicBool::new(false)),
        tasks: Mutex::new(vec![
            RuntimeTask::observed(host_abort, host_watcher),
            RuntimeTask::observed(worker_abort, supervisor),
        ]),
        stop_lock: tokio::sync::Mutex::new(()),
    });
    let first_runtime = Arc::clone(&consensus);
    let first = tokio::spawn(async move { first_runtime.stop().await });
    drop_entered_receiver
        .await
        .expect("first stop reached owner drop");
    let second_runtime = Arc::clone(&consensus);
    let second = tokio::spawn(async move { second_runtime.stop().await });
    tokio::task::yield_now().await;
    assert!(
        !second.is_finished(),
        "concurrent stop bypassed the active generation barrier"
    );

    release_drop.send(()).expect("release owner drop");
    tokio::time::timeout(Duration::from_secs(1), async {
        first.await.unwrap();
        second.await.unwrap();
    })
    .await
    .expect("concurrent generation stops did not finish");
    assert!(
        consensus
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
}

#[path = "tests/retained_runtime.rs"]
mod retained_runtime;
