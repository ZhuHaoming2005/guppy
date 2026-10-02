//! Deterministic, protocol-opaque host shared by protocol test drivers.

use std::collections::VecDeque;

use consensus_api::{
    ConsensusEngine, ContentAttachment, EngineActionIntent, EngineError, EngineEvent,
    EngineEventBody, EngineEventTiming, EngineTransition, StableDelta,
};
use types::{CanonicalActionPayload, Validate};

fn validate_actions(actions: &[EngineActionIntent]) -> Result<(), EngineError> {
    for action in actions {
        match action {
            EngineActionIntent::Direct {
                declared_object_refs,
                body,
            } => CanonicalActionPayload::validate_parts(declared_object_refs, body),
            EngineActionIntent::DeliveryLogical { delivery } => delivery.validate(),
        }
        .map_err(|error| EngineError::InvalidInput(error.to_string()))?;
    }
    Ok(())
}

/// Test environment for the five ABI action classes. Implementations supply
/// authenticated transport, timer scheduling, deterministic work, public SYNC
/// objects and ledger completions. No protocol-private decoder is needed here.
pub trait SimulationPorts {
    /// Apply the declared projection before dispatching any dependent action.
    /// # Errors
    /// Returns the injected storage failure; the host becomes unusable.
    fn persist(&mut self, generation: u64, delta: &StableDelta) -> Result<(), EngineError>;

    /// Publish this turn's bounded attachments before their consuming actions.
    /// # Errors
    /// Returns a content validation/capacity failure; the host becomes unusable.
    fn publish_content(
        &mut self,
        generation: u64,
        attachments: Vec<ContentAttachment>,
    ) -> Result<(), EngineError>;

    /// Dispatch one validated action and return exact completions, if immediate.
    /// Delayed completions can later be passed to `SimulationHost::enqueue`.
    /// # Errors
    /// Returns an environment failure; the host becomes unusable.
    fn dispatch(
        &mut self,
        generation: u64,
        action: EngineActionIntent,
    ) -> Result<Vec<(EngineEvent, EngineEventTiming)>, EngineError>;
}

/// Single-owner simulation driver with bounded turns and lifecycle fencing.
pub struct SimulationHost {
    engine: Box<dyn ConsensusEngine>,
    generation: u64,
    queue: VecDeque<(EngineEvent, EngineEventTiming)>,
    max_pending_events: usize,
    max_actions_per_turn: usize,
    failed: bool,
}

impl SimulationHost {
    /// # Errors
    /// Rejects a zero generation or unusable queue/action capacities.
    pub fn new(
        engine: Box<dyn ConsensusEngine>,
        generation: u64,
        event_capacity: usize,
        action_capacity: usize,
    ) -> Result<Self, EngineError> {
        if generation == 0 || event_capacity == 0 || action_capacity == 0 {
            return Err(EngineError::InvalidInput(
                "invalid simulation host limits".into(),
            ));
        }
        Ok(Self {
            engine,
            generation,
            queue: VecDeque::new(),
            max_pending_events: event_capacity,
            max_actions_per_turn: action_capacity,
            failed: false,
        })
    }

    #[must_use]
    pub fn engine(&self) -> &dyn ConsensusEngine {
        self.engine.as_ref()
    }

    /// Queues one event with its virtual reception, observation and ingress-close
    /// times. Completions from another lifecycle are inert.
    /// # Errors
    /// Returns a capacity, invalid-event or terminal host failure.
    pub fn enqueue(
        &mut self,
        event: EngineEvent,
        timing: EngineEventTiming,
    ) -> Result<(), EngineError> {
        if self.failed {
            return Err(EngineError::InvalidInput("simulation host failed".into()));
        }
        if event.lifecycle_generation != self.generation {
            return Ok(());
        }
        event
            .validate()
            .map_err(|error| EngineError::InvalidInput(error.to_string()))?;
        if self.queue.len() == self.max_pending_events {
            return Err(EngineError::InvalidInput(
                "simulation event queue is full".into(),
            ));
        }
        self.queue.push_back((event, timing));
        Ok(())
    }

    /// Runs at most `max_turns`, preserving queued work when the budget ends.
    /// # Errors
    /// Rejects invalid transitions and fail-stops after an environment failure.
    pub fn drive(
        &mut self,
        ports: &mut impl SimulationPorts,
        max_turns: usize,
    ) -> Result<usize, EngineError> {
        if self.failed {
            return Err(EngineError::InvalidInput("simulation host failed".into()));
        }
        let mut turns = 0;
        while turns < max_turns {
            let Some((event, timing)) = self.queue.pop_front() else {
                break;
            };
            let mut invalid = None;
            let maximum = self.max_actions_per_turn;
            let transition =
                self.engine
                    .on_event_with_timing(event, timing, &mut |transition, _| {
                        let result = transition
                            .validate()
                            .map_err(|error| EngineError::InvalidInput(error.to_string()))
                            .and_then(|()| validate_actions(&transition.action_intents));
                        if let Err(error) = result {
                            invalid = Some(error);
                            return false;
                        }
                        transition.action_intents.len() <= maximum
                    })?;
            let Some(EngineTransition {
                stable_delta,
                content_attachments,
                action_intents,
            }) = transition
            else {
                return Err(invalid.unwrap_or_else(|| {
                    EngineError::InvalidInput("simulation action capacity exceeded".into())
                }));
            };
            let outcome: Result<(), EngineError> = (|| {
                ports.persist(self.generation, &stable_delta)?;
                ports.publish_content(self.generation, content_attachments)?;
                for action in action_intents {
                    for (completion, timing) in ports.dispatch(self.generation, action)? {
                        self.enqueue(completion, timing)?;
                    }
                }
                Ok(())
            })();
            if outcome.is_err() {
                self.failed = true;
            }
            outcome?;
            turns += 1;
        }
        Ok(turns)
    }

    #[must_use]
    pub const fn event(generation: u64, body: EngineEventBody) -> EngineEvent {
        EngineEvent {
            lifecycle_generation: generation,
            body,
        }
    }
}
