//! Protocol selection and validated timing supplied by the process composition root.

use anyhow::{Context, Result, ensure};
use consensus_api::{AbsoluteScheduleObservation, ProtocolFactory};
use std::{sync::Arc, time::Duration};
use types::AbsoluteSchedulerContract;

#[derive(Clone)]
pub struct ProtocolBindings {
    pub factory: Arc<dyn ProtocolFactory>,
    pub absolute_scheduler_contract: Option<AbsoluteSchedulerContract>,
}

/// One immutable boot clock mapping after the node has validated its deployment report.
#[async_trait::async_trait]
pub trait AbsoluteTiming: Send + Sync {
    fn contract(&self) -> AbsoluteSchedulerContract;
    /// # Errors
    /// Returns an error when the deployment report or clock assumptions no longer hold.
    /// Implementations perform blocking IO off the executor, then validate
    /// freshness and select a complete view after the final await.
    async fn schedule_observation(&self) -> Result<AbsoluteScheduleObservation>;
    /// # Errors
    /// Returns an error if the deadline cannot be represented by the boot clock mapping.
    fn deadline_instant(&self, deadline_unix_ms: u64) -> Result<tokio::time::Instant>;
}

/// Resolves a timer through the run's scheduler contract without consulting wall time later.
/// # Errors
/// Rejects a timer kind that disagrees with the scheduler or an unrepresentable deadline.
pub fn timer_deadline(
    absolute_timing: Option<&dyn AbsoluteTiming>,
    deadline_kind: types::DeadlineKind,
    deadline_value_ms: u64,
) -> Result<tokio::time::Instant> {
    match deadline_kind {
        types::DeadlineKind::Relative => {
            ensure!(
                absolute_timing.is_none(),
                "relative timer is forbidden by the absolute scheduler"
            );
            tokio::time::Instant::now()
                .checked_add(Duration::from_millis(deadline_value_ms))
                .context("relative timer monotonic deadline overflow")
        }
        types::DeadlineKind::Absolute => absolute_timing
            .context("absolute timer has no validated timing gate")?
            .deadline_instant(deadline_value_ms),
    }
}
