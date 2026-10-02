use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use consensus_api::{
    ConsensusEngine, EngineActionIntent, EngineError, EngineEvent, EngineEventBody,
    EngineTransition, StableDelta, WorkAuthorization,
};
use types::{BootId, CanonicalActionBody, NodeId, TxId};

use crate::{
    ActionLanes, DisabledProtocolStateJournal, HostConfig, LaneCapacities, RunMode, spawn_host,
};

use super::*;

struct ReschedulingTimerEngine {
    fired: u8,
}

impl ReschedulingTimerEngine {
    fn schedule() -> EngineActionIntent {
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Timer {
                timer: TimerOperation::Schedule {
                    timer_kind: 1,
                    timer_scope_borsh: vec![0x71],
                    deadline_kind: DeadlineKind::Relative,
                    deadline_value_ms: 1,
                },
            },
        }
    }
}

impl ConsensusEngine for ReschedulingTimerEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let previous_fired = self.fired;
        let transition = self.on_event(event)?;
        if admit(&transition, &self.active_work_authorizations()) {
            Ok(Some(transition))
        } else {
            self.fired = previous_fired;
            Ok(None)
        }
    }

    fn on_event(&mut self, event: EngineEvent) -> Result<EngineTransition, EngineError> {
        let action_intents = match event.body {
            EngineEventBody::TransactionAvailable { .. } => vec![Self::schedule()],
            EngineEventBody::TimerFired { .. } if self.fired == 0 => {
                self.fired = 1;
                vec![Self::schedule()]
            }
            EngineEventBody::TimerFired { .. } => {
                self.fired = self.fired.saturating_add(1);
                Vec::new()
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
        Vec::new()
    }
}

#[tokio::test]
async fn naturally_fired_timer_can_reschedule_the_same_scope() {
    let running = spawn_host(
        HostConfig {
            mode: RunMode::Debug,
            retain_protocol_state: false,
            node_id: NodeId(1),
            boot_id: BootId([0x72; 32]),
            lifecycle_generation: 1,
            engine_mailbox_capacity: 8,
            max_pending_actions: 16,
            max_inflight_attachment_bytes: 1024 * 1024,
            ingress_attachment_byte_reserve: 512 * 1024,
            lanes: LaneCapacities::uniform(2),
            ingress_action_reserve: LaneCapacities::uniform(1),
        },
        Box::new(ReschedulingTimerEngine { fired: 0 }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .expect("spawn timer host");
    let ActionLanes {
        send: _send,
        local_work: _local_work,
        sync: _sync,
        timer,
        delivery: _delivery,
    } = running.lanes;
    let host = running.handle.clone();
    let timer_worker = tokio::spawn(run_timer_lane(timer, host.clone(), 4, |kind, value| {
        assert_eq!(kind, DeadlineKind::Relative);
        Ok(tokio::time::Instant::now() + Duration::from_millis(value))
    }));

    assert_eq!(
        host.submit_external(EngineEvent {
            lifecycle_generation: 1,
            body: EngineEventBody::TransactionAvailable {
                tx_id: TxId([0x73; 32])
            },
        })
        .await
        .expect("submit timer turn"),
        crate::EventDisposition::Applied
    );

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if host.status().await.expect("host status").pending_actions == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("same-scope timer must fire twice without a registry collision");

    host.shutdown().await.expect("shutdown timer host");
    running
        .task
        .await
        .expect("timer host task join")
        .expect("timer host task");
    timer_worker
        .await
        .expect("timer worker join")
        .expect("timer worker");
}

#[tokio::test]
async fn dropping_timer_registry_aborts_active_children() {
    struct CancellationProbe(Arc<AtomicBool>);

    impl Drop for CancellationProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let (started, ready) = tokio::sync::oneshot::channel();
    let child = tokio::spawn({
        let cancelled = Arc::clone(&cancelled);
        async move {
            let _probe = CancellationProbe(cancelled);
            let _ = started.send(());
            std::future::pending::<()>().await;
        }
    });
    ready.await.expect("timer child started");
    let mut active = ActiveTimerRegistry::default();
    active
        .entries
        .insert((1, vec![0x74]), (ActionId([0x74; 32]), child));
    drop(active);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !cancelled.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("registry drop must cancel timer child");
}
