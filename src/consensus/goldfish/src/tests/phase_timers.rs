use super::*;
use runtime_host::{
    ActionCompletion, DisabledProtocolStateJournal, HostConfig, HostRuntimeBindings,
    LaneCapacities, RunMode, TimerTask, spawn_host_with_bindings,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

// Control only event time; the real host owns action admission and timer tickets.
struct TimedEngine {
    inner: Box<dyn ConsensusEngine>,
    clock: Arc<AtomicU64>,
}

impl ConsensusEngine for TimedEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, consensus_api::EngineError> {
        self.inner.on_event_with_admission(event, admit)
    }

    fn on_event_with_timing(
        &mut self,
        event: EngineEvent,
        _: EngineEventTiming,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, consensus_api::EngineError> {
        self.inner
            .on_event_with_timing(event, timing(self.clock.load(Ordering::SeqCst)), admit)
    }

    fn active_work_authorizations(&self) -> Vec<consensus_api::WorkAuthorization> {
        self.inner.active_work_authorizations()
    }

    fn rebind_runtime(
        &mut self,
        runtime: EngineRuntimeContext,
    ) -> Result<(), consensus_api::EngineError> {
        self.inner.rebind_runtime(runtime)
    }

    fn status(&self) -> consensus_api::EngineStatus {
        self.inner.status()
    }
}

fn deadline(task: &TimerTask) -> u64 {
    let types::TimerOperation::Schedule {
        timer_kind: 1,
        deadline_value_ms,
        ..
    } = task.operation
    else {
        panic!("expected phase timer, got {:?}", task.operation);
    };
    deadline_value_ms
}

fn lifecycle(kind: u8) -> EngineEventBody {
    EngineEventBody::Lifecycle {
        lifecycle_kind: kind,
        recovery_session_id: None,
    }
}

#[tokio::test]
async fn retained_phase_timers_survive_sleep_and_late_completions_in_host() {
    for completed_phases in 0..=4 {
        for sleep_kind in [1, 4] {
            for wake_case in 0..4 {
                let (inner, _, _) = setup(822);
                let clock = Arc::new(AtomicU64::new(800));
                let mut context = runtime();
                context.inspect_full_state = true;
                context.proposal_pace_ms = RunMode::Debug.proposal_pace_ms();
                let mut running = spawn_host_with_bindings(
                    HostConfig {
                        mode: RunMode::Debug,
                        retain_protocol_state: false,
                        node_id: NodeId(1),
                        boot_id: BootId([77; 32]),
                        lifecycle_generation: 1,
                        engine_mailbox_capacity: 8,
                        max_pending_actions: 64,
                        lanes: LaneCapacities::uniform(8),
                        ingress_action_reserve: LaneCapacities::uniform(1),
                        max_inflight_attachment_bytes: 1024 * 1024,
                        ingress_attachment_byte_reserve: 512 * 1024,
                    },
                    Box::new(TimedEngine {
                        inner,
                        clock: clock.clone(),
                    }),
                    Arc::new(DisabledProtocolStateJournal),
                    &HostRuntimeBindings {
                        runtime_context: context,
                    },
                )
                .unwrap();
                let host = &running.handle;
                host.submit_local_shared(Arc::new(event(lifecycle(2))))
                    .await
                    .unwrap();
                let mut pending = running.lanes.timer.try_recv().unwrap();
                for _ in 0..completed_phases {
                    clock.store(deadline(&pending), Ordering::SeqCst);
                    host.complete(ActionCompletion::TimerFired {
                        ticket: pending.context.ticket,
                    })
                    .await
                    .unwrap();
                    pending = running.lanes.timer.try_recv().unwrap();
                }
                assert_eq!(host.engine_recovery_complete(), completed_phases == 4);
                let boundary = deadline(&pending) - 1;
                clock.store(boundary - 80, Ordering::SeqCst);
                host.submit_local_shared(Arc::new(event(lifecycle(sleep_kind))))
                    .await
                    .unwrap();
                assert!(running.lanes.timer.try_recv().is_err());
                if wake_case == 2 {
                    // The phase timer completes while the engine is asleep.
                    clock.store(boundary + 1, Ordering::SeqCst);
                    host.complete(ActionCompletion::TimerFired {
                        ticket: pending.context.ticket,
                    })
                    .await
                    .unwrap();
                    assert!(running.lanes.timer.try_recv().is_err());
                }
                let wake_at = match wake_case {
                    0 => boundary - 70,
                    1 => boundary,
                    _ => boundary + 2,
                };
                clock.store(wake_at, Ordering::SeqCst);
                host.submit_local_shared(Arc::new(event(lifecycle(2))))
                    .await
                    .unwrap();
                assert!(!host.engine_recovery_complete());
                if wake_case < 2 {
                    assert!(running.lanes.timer.try_recv().is_err());
                } else {
                    let old = pending;
                    pending = running.lanes.timer.try_recv().unwrap();
                    assert_eq!(deadline(&pending), boundary + 101);
                    if wake_case == 3 {
                        // A newer phase is already scheduled when the old callback arrives.
                        clock.store(wake_at + 1, Ordering::SeqCst);
                        host.complete(ActionCompletion::TimerFired {
                            ticket: old.context.ticket,
                        })
                        .await
                        .unwrap();
                        assert!(running.lanes.timer.try_recv().is_err());
                    }
                }
                // Rejoin through Confirm using the original or replacement timer.
                for _ in 0..4 {
                    clock.store(deadline(&pending), Ordering::SeqCst);
                    host.complete(ActionCompletion::TimerFired {
                        ticket: pending.context.ticket,
                    })
                    .await
                    .unwrap();
                    pending = running.lanes.timer.try_recv().unwrap();
                    assert!(running.lanes.timer.try_recv().is_err());
                    if host.engine_recovery_complete() {
                        break;
                    }
                }
                assert!(host.engine_recovery_complete());
                host.shutdown().await.unwrap();
                running.task.await.unwrap().unwrap();
            }
        }
    }
}

fn phase_callback(transition: &EngineTransition) -> EngineEventBody {
    transition
        .action_intents
        .iter()
        .find_map(|intent| match intent {
            EngineActionIntent::Direct {
                body:
                    CanonicalActionBody::Timer {
                        timer:
                            types::TimerOperation::Schedule {
                                timer_kind: 1,
                                timer_scope_borsh,
                                ..
                            },
                    },
                ..
            } => Some(EngineEventBody::TimerFired {
                timer_token: types::TimerToken([1; 32]),
                source_action_id: ActionId([1; 32]),
                timer_kind: 1,
                timer_scope_borsh: timer_scope_borsh.clone(),
            }),
            _ => None,
        })
        .expect("phase timer")
}

#[test]
fn retained_phase_timer_admission_is_transactional() {
    let (mut engine, _, _) = setup(822);
    let original = phase_callback(&apply(&mut *engine, lifecycle(2), 800));
    apply(&mut *engine, lifecycle(1), 850);
    assert!(
        engine
            .on_event_with_timing(event(lifecycle(2)), timing(900), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        apply(&mut *engine, lifecycle(2), 900).action_intents,
        [] as [consensus_api::EngineActionIntent; 0]
    );
    let mut rejected = None;
    assert!(
        engine
            .on_event_with_timing(event(original.clone()), timing(1001), &mut |t, _| {
                rejected = Some(t.action_intents.clone());
                false
            })
            .unwrap()
            .is_none()
    );
    let accepted = apply(&mut *engine, original.clone(), 1001);
    assert_eq!(Some(accepted.action_intents.clone()), rejected);
    let next = phase_callback(&accepted);
    assert_eq!(
        apply(&mut *engine, original, 1050).action_intents,
        [] as [consensus_api::EngineActionIntent; 0]
    );
    apply(&mut *engine, lifecycle(1), 1060);
    assert_eq!(
        apply(&mut *engine, lifecycle(2), 1070).action_intents,
        [] as [consensus_api::EngineActionIntent; 0]
    );
    phase_callback(&apply(&mut *engine, next, 1101));
}
