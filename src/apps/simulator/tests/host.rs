use consensus_api::{
    ConsensusEngine, ContentAttachment, EngineActionIntent, EngineError, EngineEvent,
    EngineEventBody, EngineEventTiming, EngineStatus, EngineTransition, StableDelta, StableKvOp,
    WorkAuthorization,
};
use simulator::{SimulationHost, SimulationPorts};
use types::{CanonicalActionBody, DeadlineKind, TimerOperation, TxId};

#[derive(Default)]
struct MinimalEngine {
    turns: u8,
}

impl ConsensusEngine for MinimalEngine {
    fn on_event_with_timing(
        &mut self,
        event: EngineEvent,
        timing: EngineEventTiming,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        assert_eq!(timing, event_timing());
        self.on_event_with_admission(event, admit)
    }
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut transition = EngineTransition::empty();
        transition.stable_delta.operations.push(StableKvOp::Put {
            key: vec![1],
            value: vec![self.turns + 1],
        });
        let EngineEventBody::TransactionAvailable { tx_id } = event.body else {
            return Err(EngineError::InvalidInput("expected transaction".into()));
        };
        for index in 0..tx_id.0[0] {
            transition.action_intents.push(EngineActionIntent::Direct {
                declared_object_refs: vec![],
                body: CanonicalActionBody::Timer {
                    timer: TimerOperation::Schedule {
                        timer_kind: 1,
                        timer_scope_borsh: vec![index],
                        deadline_kind: DeadlineKind::Relative,
                        deadline_value_ms: 10,
                    },
                },
            });
        }
        if !admit(&transition, &self.active_work_authorizations()) {
            return Ok(None);
        }
        self.turns += 1;
        Ok(Some(transition))
    }
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        vec![]
    }
    fn status(&self) -> EngineStatus {
        EngineStatus {
            current_view: Some(u64::from(self.turns)),
            recovery_complete: true,
        }
    }
}

#[derive(Default)]
struct Ports {
    order: Vec<&'static str>,
    fail_write: bool,
    complete_once: bool,
}
impl SimulationPorts for Ports {
    fn persist(&mut self, _: u64, _: &StableDelta) -> Result<(), EngineError> {
        self.order.push("persist");
        if self.fail_write {
            return Err(EngineError::InvalidInput("injected storage failure".into()));
        }
        Ok(())
    }
    fn publish_content(&mut self, _: u64, _: Vec<ContentAttachment>) -> Result<(), EngineError> {
        self.order.push("content");
        Ok(())
    }
    fn dispatch(
        &mut self,
        generation: u64,
        _: EngineActionIntent,
    ) -> Result<Vec<(EngineEvent, EngineEventTiming)>, EngineError> {
        self.order.push("action");
        if std::mem::take(&mut self.complete_once) {
            return Ok(vec![(event(generation), event_timing())]);
        }
        Ok(vec![])
    }
}

fn event_timing() -> EngineEventTiming {
    EngineEventTiming {
        received_unix_ms: 10,
        observed_unix_ms: 12,
        ingress_closed_through_unix_ms: Some(9),
    }
}

fn event(generation: u64) -> EngineEvent {
    EngineEvent {
        lifecycle_generation: generation,
        body: EngineEventBody::TransactionAvailable {
            tx_id: TxId([1; 32]),
        },
    }
}

#[test]
fn minimal_protocol_uses_shared_host_and_fences_old_completions() {
    let mut host = SimulationHost::new(Box::new(MinimalEngine::default()), 2, 2, 1).unwrap();
    host.enqueue(event(1), event_timing()).unwrap();
    host.enqueue(event(2), event_timing()).unwrap();
    let mut ports = Ports {
        complete_once: true,
        ..Ports::default()
    };
    assert_eq!(host.drive(&mut ports, 1).unwrap(), 1);
    assert_eq!(host.engine().status().current_view, Some(1));
    assert_eq!(ports.order, ["persist", "content", "action"]);
    assert_eq!(host.drive(&mut ports, 10).unwrap(), 1);
    assert_eq!(host.engine().status().current_view, Some(2));
}

#[test]
fn projection_failure_prevents_actions_and_fences_host() {
    let mut host = SimulationHost::new(Box::new(MinimalEngine::default()), 1, 2, 1).unwrap();
    host.enqueue(event(1), event_timing()).unwrap();
    let mut ports = Ports {
        fail_write: true,
        ..Ports::default()
    };
    assert!(host.drive(&mut ports, 10).is_err());
    assert_eq!(ports.order, ["persist"]);
    assert!(host.enqueue(event(1), event_timing()).is_err());
}

#[test]
fn rejected_turn_fail_stops_without_processing_later_inputs() {
    let mut host = SimulationHost::new(Box::new(MinimalEngine::default()), 1, 2, 1).unwrap();
    host.enqueue(
        EngineEvent {
            lifecycle_generation: 1,
            body: EngineEventBody::TransactionAvailable {
                tx_id: TxId([2; 32]),
            },
        },
        event_timing(),
    )
    .unwrap();
    host.enqueue(event(1), event_timing()).unwrap();
    let mut ports = Ports::default();

    assert!(host.drive(&mut ports, 1).is_err());
    assert!(host.drive(&mut ports, 1).is_err());
    assert!(host.enqueue(event(1), event_timing()).is_err());
    assert_eq!(host.engine().status().current_view, Some(0));
    assert_eq!(ports.order, [] as [&str; 0]);
}
