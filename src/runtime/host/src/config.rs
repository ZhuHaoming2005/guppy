use types::{BootId, NodeId};

use crate::{JournalPersistence, ProtocolStateJournal};

/// Mutable-storage and evidence boundary selected by the node composition root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Default,
    Debug,
    Performance,
}

impl RunMode {
    /// Debug demonstration pacing for engines that support delayed proposals.
    #[must_use]
    pub const fn proposal_pace_ms(self) -> u64 {
        match self {
            Self::Debug => 100,
            Self::Default | Self::Performance => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Per-lane queue capacities or ingress progress reserves.
pub struct LaneCapacities {
    pub send: usize,
    pub local_work: usize,
    pub sync: usize,
    pub timer: usize,
    pub delivery: usize,
}

impl LaneCapacities {
    #[must_use]
    pub const fn uniform(bound: usize) -> Self {
        Self {
            send: bound,
            local_work: bound,
            sync: bound,
            timer: bound,
            delivery: bound,
        }
    }

    pub(crate) const fn all_positive(self) -> bool {
        self.send > 0 && self.local_work > 0 && self.sync > 0 && self.timer > 0 && self.delivery > 0
    }

    pub(crate) const fn fits_within(self, capacity: Self) -> bool {
        self.send <= capacity.send
            && self.local_work <= capacity.local_work
            && self.sync <= capacity.sync
            && self.timer <= capacity.timer
            && self.delivery <= capacity.delivery
    }

    pub(crate) const fn checked_double(self) -> Option<Self> {
        Some(Self {
            send: match self.send.checked_mul(2) {
                Some(value) => value,
                None => return None,
            },
            local_work: match self.local_work.checked_mul(2) {
                Some(value) => value,
                None => return None,
            },
            sync: match self.sync.checked_mul(2) {
                Some(value) => value,
                None => return None,
            },
            timer: match self.timer.checked_mul(2) {
                Some(value) => value,
                None => return None,
            },
            delivery: match self.delivery.checked_mul(2) {
                Some(value) => value,
                None => return None,
            },
        })
    }

    pub(crate) fn checked_sum(self) -> Option<usize> {
        self.send
            .checked_add(self.local_work)?
            .checked_add(self.sync)?
            .checked_add(self.timer)?
            .checked_add(self.delivery)
    }
}

/// Process-local host identity and queue limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostConfig {
    pub mode: RunMode,
    /// Whether the selected engine owns a restart projection in this mode.
    pub retain_protocol_state: bool,
    pub node_id: NodeId,
    pub boot_id: BootId,
    pub lifecycle_generation: u64,
    pub engine_mailbox_capacity: usize,
    /// Maximum number of actions awaiting exact completion correlation. Ingress
    /// leaves the sum of `ingress_action_reserve` for completion progress.
    pub max_pending_actions: usize,
    /// Bounded executor backlog for each independent action lane.
    pub lanes: LaneCapacities,
    /// Capacity external ingress leaves free for completion/local progress.
    /// All inputs reserve their actual output before committing the candidate.
    /// A larger legal transition is accepted when the remaining capacity fits;
    /// this is not a protocol action limit.
    pub ingress_action_reserve: LaneCapacities,
    /// Hard host-side bound for content attachment allocations retained by
    /// published action tasks across lanes, downstream spools, and workers
    /// before canonical-byte ownership transfers to the bounded content cache.
    /// The ingress byte reserve remains available for completion progress; fixed task
    /// metadata is also bounded by the lane and pending-action item limits.
    pub max_inflight_attachment_bytes: usize,
    /// Attachment capacity external ingress leaves free for completion/local
    /// progress. Actual candidate bytes are bounded by the total in-flight budget.
    pub ingress_attachment_byte_reserve: usize,
}

impl HostConfig {
    pub(crate) fn validate(self, journal: &dyn ProtocolStateJournal) -> Result<Self, String> {
        if self.node_id.get() == 0 || self.boot_id.is_zero() || self.lifecycle_generation == 0 {
            return Err("node_id, boot_id, and lifecycle_generation must be non-zero".into());
        }
        if self.engine_mailbox_capacity == 0
            || self.max_pending_actions == 0
            || !self.lanes.all_positive()
            || !self.ingress_action_reserve.all_positive()
            || self.max_inflight_attachment_bytes == 0
            || self.ingress_attachment_byte_reserve == 0
        {
            return Err("all host queue bounds must be positive".into());
        }
        let lanes_with_progress = self
            .ingress_action_reserve
            .checked_double()
            .ok_or_else(|| "action lane progress headroom overflowed".to_owned())?;
        if !lanes_with_progress.fits_within(self.lanes) {
            return Err(
                "each action lane must fit ingress capacity plus its completion progress reserve"
                    .into(),
            );
        }
        let attachment_bytes_with_progress = self
            .ingress_attachment_byte_reserve
            .checked_mul(2)
            .ok_or_else(|| "attachment progress headroom overflowed".to_owned())?;
        if attachment_bytes_with_progress > self.max_inflight_attachment_bytes {
            return Err(
                "in-flight attachment bytes must fit ingress capacity plus its completion progress reserve"
                    .into(),
            );
        }
        let action_reserve = self
            .ingress_action_reserve
            .checked_sum()
            .ok_or_else(|| "ingress action reserve sum overflowed".to_owned())?;
        let pending_actions_with_progress = action_reserve
            .checked_mul(2)
            .ok_or_else(|| "pending action progress headroom overflowed".to_owned())?;
        if self.max_pending_actions < pending_actions_with_progress {
            return Err(
                "max_pending_actions must fit ingress capacity plus its completion progress reserve"
                    .into(),
            );
        }
        let persistence = journal.persistence();
        match (self.retain_protocol_state, self.mode, persistence) {
            (false, _, JournalPersistence::Disabled) => Ok(self),
            (false, _, _) => Err("stateless protocols must use a disabled journal".into()),
            (true, RunMode::Default, JournalPersistence::Durable)
            | (true, RunMode::Debug | RunMode::Performance, JournalPersistence::Volatile) => {
                Ok(self)
            }
            (true, RunMode::Default, _) => {
                Err("Default mode requires a durable protocol-state journal".into())
            }
            (true, RunMode::Debug | RunMode::Performance, _) => Err(
                "Debug and Performance modes require a process-volatile protocol-state journal"
                    .into(),
            ),
        }
    }
}
