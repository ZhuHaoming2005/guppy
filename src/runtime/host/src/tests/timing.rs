use super::*;
use consensus_api::EngineEventTiming;

struct TimedEngine(Arc<Mutex<Vec<EngineEventTiming>>>);

#[tokio::test]
async fn cached_readiness_follows_admitted_engine_transitions_only() {
    struct ReadinessEngine(bool);
    impl ConsensusEngine for ReadinessEngine {
        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
        fn status(&self) -> consensus_api::EngineStatus {
            consensus_api::EngineStatus {
                current_view: None,
                recovery_complete: self.0,
            }
        }
        fn on_event_with_admission(
            &mut self,
            event: EngineEvent,
            admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let mut transition = EngineTransition::empty();
            let ready = if matches!(event.body, EngineEventBody::Lifecycle { .. }) {
                false
            } else {
                transition.action_intents = all_action_intents().into_iter().take(1).collect();
                true
            };
            if !admit(&transition, &[]) {
                return Ok(None);
            }
            self.0 = ready;
            Ok(Some(transition))
        }
    }
    let mut config = host_config(RunMode::Debug, false);
    config.lanes = LaneCapacities::uniform(2);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let mut running = spawn_host(
        config,
        Box::new(ReadinessEngine(false)),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    assert!(!running.handle.engine_recovery_complete());
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    assert!(running.handle.engine_recovery_complete());
    running
        .handle
        .submit_local_shared(Arc::new(EngineEvent {
            lifecycle_generation: 7,
            body: EngineEventBody::Lifecycle {
                lifecycle_kind: 1,
                recovery_session_id: None,
            },
        }))
        .await
        .unwrap();
    assert!(!running.handle.engine_recovery_complete());
    assert!(matches!(
        running.handle.submit_external(transaction_event(7)).await,
        Err(HostError::Backpressured { .. })
    ));
    assert!(!running.handle.engine_recovery_complete());
    running.lanes.send.recv().await.unwrap();
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    assert!(running.handle.engine_recovery_complete());
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

impl ConsensusEngine for TimedEngine {
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        Vec::new()
    }

    fn on_event_with_admission(
        &mut self,
        _: EngineEvent,
        _: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        panic!("host must call the timed entry point");
    }

    fn on_event_with_timing(
        &mut self,
        _: EngineEvent,
        timing: EngineEventTiming,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let transition = EngineTransition::empty();
        if admit(&transition, &[]) {
            self.0.lock().unwrap().push(timing);
            Ok(Some(transition))
        } else {
            Ok(None)
        }
    }
}

#[tokio::test]
async fn engine_observes_original_ingress_and_current_dispatch_times() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let running = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(TimedEngine(Arc::clone(&observed))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let before = crate::event_unix_ms().unwrap();
    let mut arrivals = Vec::new();
    for local in [false, true] {
        let registered = running.handle.begin_ingress().unwrap();
        arrivals.push(registered.received_unix_ms());
        let event = Arc::new(transaction_event(7));
        let disposition = if local {
            running
                .handle
                .submit_local_shared_registered(event, &registered)
                .await
        } else {
            running
                .handle
                .submit_external_shared_registered(event, &registered)
                .await
        }
        .unwrap();
        assert_eq!(disposition, EventDisposition::Applied);
    }
    let after = crate::event_unix_ms().unwrap();
    let recorded = observed.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    for (record, arrival) in recorded.iter().zip(arrivals) {
        assert_eq!(record.received_unix_ms, arrival);
        assert_eq!(
            record.ingress_closed_through_unix_ms,
            arrival.checked_sub(1)
        );
    }
    assert!(
        recorded
            .iter()
            .all(|t| (before..=after).contains(&t.observed_unix_ms))
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelled_submitter_keeps_queued_ingress_visible_to_priority_turns() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let running = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(TimedEngine(Arc::clone(&observed))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    // Hold the actor while both mailboxes receive commands, then cancel the
    // remote caller. Its already queued input still owns its registration.
    let pause = running.handle.guard_block_cache().await.unwrap();
    let registered = running.handle.begin_ingress().unwrap();
    let arrival = registered.received_unix_ms();
    let remote = {
        let handle = running.handle.clone();
        let queued = registered.clone();
        tokio::spawn(async move {
            handle
                .submit_external_shared_registered(
                    Arc::new(peer_event_with_payload(vec![1].into())),
                    &queued,
                )
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while running.handle.external_capacity() == 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    remote.abort();
    assert!(remote.await.unwrap_err().is_cancelled());
    drop(registered);
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let priority = {
        let handle = running.handle.clone();
        tokio::spawn(async move {
            handle
                .submit_local_shared(Arc::new(transaction_event(7)))
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while running.handle.priority_capacity() == 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(pause);
    priority.await.unwrap().unwrap();
    // A status turn may still overtake external input; wait for its dispatch.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while observed.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let records = observed.lock().unwrap().clone();
    assert!(records[0].received_unix_ms > arrival);
    assert!(
        records[0]
            .ingress_closed_through_unix_ms
            .is_none_or(|closed| closed < arrival)
    );
    assert_eq!(records[1].received_unix_ms, arrival);
    running
        .handle
        .submit_local_shared(Arc::new(transaction_event(7)))
        .await
        .unwrap();
    assert!(
        observed
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ingress_closed_through_unix_ms
            .is_some_and(|closed| closed >= arrival)
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn backpressure_retry_registration_holds_prefix_until_admission() {
    struct RetryEngine(Arc<Mutex<Vec<EngineEventTiming>>>);
    impl ConsensusEngine for RetryEngine {
        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            Vec::new()
        }
        fn on_event_with_admission(
            &mut self,
            _: EngineEvent,
            _: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            unreachable!()
        }
        fn on_event_with_timing(
            &mut self,
            event: EngineEvent,
            timing: EngineEventTiming,
            admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let mut transition = EngineTransition::empty();
            if !matches!(event.body, EngineEventBody::Lifecycle { .. }) {
                transition.action_intents = all_action_intents().into_iter().take(1).collect();
            }
            if admit(&transition, &[]) {
                self.0.lock().unwrap().push(timing);
                Ok(Some(transition))
            } else {
                Ok(None)
            }
        }
    }
    let observed = Arc::new(Mutex::new(Vec::new()));
    let mut config = host_config(RunMode::Debug, false);
    config.lanes = LaneCapacities::uniform(2);
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    let mut running = spawn_host(
        config,
        Box::new(RetryEngine(Arc::clone(&observed))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    let registered = running.handle.begin_ingress().unwrap();
    let arrival = registered.received_unix_ms();
    let message = Arc::new(peer_event_with_payload(vec![1].into()));
    let lifecycle = EngineEvent {
        lifecycle_generation: 7,
        body: EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        },
    };
    for _ in 0..2 {
        assert!(matches!(
            running
                .handle
                .submit_external_shared_registered(Arc::clone(&message), &registered)
                .await,
            Err(HostError::Backpressured { .. })
        ));
        running
            .handle
            .submit_local_shared(Arc::new(lifecycle.clone()))
            .await
            .unwrap();
        assert!(
            observed
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .ingress_closed_through_unix_ms
                .is_none_or(|closed| closed < arrival)
        );
    }
    running.lanes.send.recv().await.unwrap();
    running
        .handle
        .submit_external_shared_registered(message, &registered)
        .await
        .unwrap();
    drop(registered);
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    running
        .handle
        .submit_local_shared(Arc::new(lifecycle))
        .await
        .unwrap();
    assert!(
        observed
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ingress_closed_through_unix_ms
            .is_some_and(|closed| closed >= arrival)
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn ingress_registration_cannot_cross_host_lifetimes() {
    let first = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(TimedEngine(Arc::default())),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let second = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(TimedEngine(Arc::clone(&observed))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let registered = first.handle.begin_ingress().unwrap();
    assert!(matches!(
        second
            .handle
            .submit_external_shared_registered(Arc::new(transaction_event(7)), &registered)
            .await,
        Err(HostError::InvalidExternalEvent(_))
    ));
    assert!(matches!(
        second
            .handle
            .submit_local_shared_registered(Arc::new(transaction_event(7)), &registered)
            .await,
        Err(HostError::InvalidExternalEvent(_))
    ));
    assert!(observed.lock().unwrap().is_empty());
    drop(registered);
    first.handle.shutdown().await.unwrap();
    second.handle.shutdown().await.unwrap();
    first.task.await.unwrap().unwrap();
    second.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn queued_sync_completion_retains_receipt_time_and_open_prefix() {
    struct SyncTimingEngine(Arc<Mutex<Vec<(bool, EngineEventTiming)>>>);
    impl ConsensusEngine for SyncTimingEngine {
        fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
            vec![sync_active_authorization()]
        }
        fn on_event_with_admission(
            &mut self,
            _: EngineEvent,
            _: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            unreachable!()
        }
        fn on_event_with_timing(
            &mut self,
            event: EngineEvent,
            timing: EngineEventTiming,
            admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
        ) -> Result<Option<EngineTransition>, EngineError> {
            let sync = matches!(event.body, EngineEventBody::DataAvailable { .. });
            let mut transition = EngineTransition::empty();
            if matches!(event.body, EngineEventBody::TransactionAvailable { .. }) {
                transition.action_intents = all_action_intents()
                    .into_iter()
                    .filter(|i| {
                        matches!(
                            i,
                            EngineActionIntent::Direct {
                                body: CanonicalActionBody::Sync { .. },
                                ..
                            }
                        )
                    })
                    .collect();
            }
            if !admit(&transition, &self.active_work_authorizations()) {
                return Ok(None);
            }
            self.0.lock().unwrap().push((sync, timing));
            Ok(Some(transition))
        }
    }
    let records = Arc::new(Mutex::new(Vec::new()));
    let mut running = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(SyncTimingEngine(Arc::clone(&records))),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    running
        .handle
        .submit_external(transaction_event(7))
        .await
        .unwrap();
    let sync = running.lanes.sync.recv().await.unwrap();
    let pause = running.handle.guard_block_cache().await.unwrap();
    // Queue a local turn first; the later SYNC registration must also hold its prefix open.
    let local = tokio::spawn({
        let handle = running.handle.clone();
        async move {
            handle
                .submit_local_shared(Arc::new(EngineEvent {
                    lifecycle_generation: 7,
                    body: EngineEventBody::Lifecycle {
                        lifecycle_kind: 1,
                        recovery_session_id: None,
                    },
                }))
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while running.handle.priority_capacity() == 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let before = crate::event_unix_ms().unwrap();
    let completed = tokio::spawn({
        let handle = running.handle.clone();
        async move {
            handle
                .complete_with_backpressure(ActionCompletion::Sync {
                    ticket: sync.context.ticket,
                    source: DataSource::PublicLedger,
                    objects: Vec::new().into(),
                })
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while running.handle.priority_capacity() > 6 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let queued_at = crate::event_unix_ms().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    drop(pause);
    local.await.unwrap().unwrap();
    completed.await.unwrap().unwrap();
    let recorded = records.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    let (_, timing) = recorded[2];
    assert!(recorded[2].0);
    assert!((before..=queued_at).contains(&timing.received_unix_ms));
    assert!(timing.observed_unix_ms > queued_at);
    assert!(
        recorded[1]
            .1
            .ingress_closed_through_unix_ms
            .is_none_or(|closed| closed < timing.received_unix_ms)
    );
    assert!(
        timing
            .ingress_closed_through_unix_ms
            .is_none_or(|closed| closed < timing.received_unix_ms)
    );
    running.handle.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}
