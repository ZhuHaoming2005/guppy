use consensus_api::{
    ConsensusEngine, ContentAttachment, EngineActionIntent, EngineError, EngineEvent,
    EngineEventBody, EngineTransition, StableDelta, StableKvOp, WorkAuthorization,
};
use simulator::{SimulationHost, SimulationPorts};
use types::{CanonicalActionBody, DeadlineKind, TimerOperation, TxId};

#[derive(Default)]
struct MinimalEngine {
    turns: u8,
}

impl ConsensusEngine for MinimalEngine {
    fn on_event_with_admission(
        &mut self,
        _: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut transition = EngineTransition::empty();
        transition.stable_delta.operations.push(StableKvOp::Put {
            key: vec![1],
            value: vec![self.turns + 1],
        });
        transition.action_intents.push(EngineActionIntent::Direct {
            declared_object_refs: vec![],
            body: CanonicalActionBody::Timer {
                timer: TimerOperation::Schedule {
                    timer_kind: 1,
                    timer_scope_borsh: vec![1],
                    deadline_kind: DeadlineKind::Relative,
                    deadline_value_ms: 10,
                },
            },
        });
        if !admit(&transition, &self.active_work_authorizations()) {
            return Ok(None);
        }
        self.turns += 1;
        Ok(Some(transition))
    }
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        vec![]
    }
}

#[derive(Default)]
struct Ports {
    order: Vec<&'static str>,
    fail_write: bool,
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
    fn dispatch(&mut self, _: u64, _: EngineActionIntent) -> Result<Vec<EngineEvent>, EngineError> {
        self.order.push("action");
        Ok(vec![])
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
    let mut host = SimulationHost::new(MinimalEngine::default(), 2, 2, 1).unwrap();
    host.enqueue(event(1)).unwrap();
    host.enqueue(event(2)).unwrap();
    let mut ports = Ports::default();
    assert_eq!(host.drive(&mut ports, 10).unwrap(), 1);
    assert_eq!(host.engine().turns, 1);
    assert_eq!(ports.order, ["persist", "content", "action"]);
}

#[test]
fn projection_failure_prevents_actions_and_fences_host() {
    let mut host = SimulationHost::new(MinimalEngine::default(), 1, 2, 1).unwrap();
    host.enqueue(event(1)).unwrap();
    let mut ports = Ports {
        fail_write: true,
        ..Ports::default()
    };
    assert!(host.drive(&mut ports, 10).is_err());
    assert_eq!(ports.order, ["persist"]);
    assert!(host.enqueue(event(1)).is_err());
}
