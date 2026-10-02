use super::Engine;
use crate::{Effect, FinalizationRule, Protocol, WirePayload};
use consensus_api::{ConsoleDirection, ConsoleMessage};
use types::{BlockId, MessageId, NodeId};

pub(super) fn enabled() -> bool {
    consensus_api::console_enabled()
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ProtocolStatus {
    slot: u64,
    awake: bool,
    participating: bool,
}

impl ProtocolStatus {
    pub(super) fn of(protocol: &Protocol) -> Self {
        Self {
            slot: protocol.slot(),
            awake: protocol.awake(),
            participating: protocol.participating(),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum ConsoleEvent {
    Message {
        id: MessageId,
        direction: ConsoleDirection,
        kind: u16,
        slot: u64,
    },
    State {
        name: &'static str,
        slot: u64,
    },
    WakeScheduled {
        slot: u64,
        at: u64,
    },
    BuildUnavailable {
        slot: u64,
        parent_height: u64,
    },
    Confirmed {
        slot: u64,
        block_slot: u64,
        block_id: BlockId,
        height: u64,
        rule: FinalizationRule,
    },
}

impl ConsoleEvent {
    pub(super) fn received(id: MessageId, peer: NodeId, payload: &WirePayload) -> Self {
        Self::Message {
            id,
            direction: ConsoleDirection::Received(peer),
            kind: payload.kind(),
            slot: payload.slot(),
        }
    }

    pub(super) fn broadcast(id: MessageId, payload: &WirePayload) -> Self {
        Self::Message {
            id,
            direction: ConsoleDirection::Broadcast,
            kind: payload.kind(),
            slot: payload.slot(),
        }
    }
}

impl Engine {
    pub(super) fn record_console(&mut self, event: ConsoleEvent) {
        if enabled() {
            self.console_events.push(event);
        }
    }

    pub(super) fn record_protocol_step(&mut self, before: ProtocolStatus, effects: &[Effect]) {
        if !enabled() {
            return;
        }
        let after = ProtocolStatus::of(&self.protocol);
        let state = if before.awake && !after.awake {
            Some("sleeping")
        } else if !before.awake && after.awake && !after.participating {
            Some("processing wake inbox")
        } else if !before.participating && after.participating {
            Some("awake")
        } else {
            None
        };
        if let Some(name) = state {
            self.console_events.push(ConsoleEvent::State {
                name,
                slot: after.slot,
            });
        }
        if after.participating && (before.slot != after.slot || !before.participating) {
            self.console_events.push(ConsoleEvent::State {
                name: "entered slot",
                slot: after.slot,
            });
        }
        for effect in effects {
            if let Effect::Finalize { block, rule, .. } = effect {
                self.console_events.push(ConsoleEvent::Confirmed {
                    slot: after.slot,
                    block_slot: block.slot,
                    block_id: block.value.block_id,
                    height: block.value.height,
                    rule: *rule,
                });
            }
        }
    }

    pub(super) fn flush_console(&mut self) {
        // Shared display dedup is touched only by admitted candidates. An error
        // or backpressure retry cannot hide a later successful observation.
        for event in self.console_events.drain(..) {
            match event {
                ConsoleEvent::Message {
                    id,
                    direction,
                    kind,
                    slot,
                } => {
                    self.console_dedup.log_message(id, direction, || {
                        let name = crate::registration::PAYLOADS
                            .iter()
                            .find(|spec| spec.kind == kind)
                            .expect("registered payload")
                            .name;
                        Some(ConsoleMessage {
                            protocol: "GUPPY",
                            local: self.local,
                            kind: name,
                            view: None,
                            slot: Some(slot),
                        })
                    });
                }
                ConsoleEvent::State { name, slot } => {
                    tracing::info!(target: "consensus_console",
                        "GUPPY node {} {} (view=-, slot={})", self.local.0, name, slot);
                }
                ConsoleEvent::WakeScheduled { slot, at } => {
                    tracing::info!(target: "consensus_console",
                        "GUPPY node {} scheduled wake (view=-, slot={}, boundary_unix_ms={})",
                        self.local.0, slot, at);
                }
                ConsoleEvent::BuildUnavailable {
                    slot,
                    parent_height,
                } => {
                    tracing::warn!(target: "consensus_console",
                        "GUPPY node {} skipped proposal: parent does not extend finalized prefix; awaiting votes and peer proposals (view=-, slot={}, parent_height={})",
                        self.local.0, slot, parent_height);
                }
                ConsoleEvent::Confirmed {
                    slot,
                    block_slot,
                    block_id,
                    height,
                    rule,
                } => {
                    let rule = match rule {
                        FinalizationRule::Depth => "DEPTH",
                        FinalizationRule::EvenCertificate => "EVEN-CERTIFICATE",
                        FinalizationRule::ReadyMajority => "READY-MAJORITY",
                    };
                    tracing::info!(target: "consensus_console",
                        "GUPPY node {} confirmed block {:?} (view=-, slot={}, block_slot={}, height={}, rule={})",
                        self.local.0, block_id, slot, block_slot, height, rule);
                }
            }
        }
    }
}
