//! Timer task ownership, monotonic firing and exact host completion.

use std::collections::BTreeMap;

use tokio::task::JoinHandle;
use types::{ActionId, DeadlineKind, TimerOperation};

use crate::{ActionCompletion, ActionTicket, HostHandle, TimerTask};

#[derive(Debug, thiserror::Error)]
pub enum TimerError {
    #[error("{0}")]
    InvalidOperation(&'static str),
    #[error("{0}")]
    Deadline(String),
}

/// Executes the host's timer lane using a deployment-supplied monotonic deadline mapping.
/// The mapping must enforce the selected relative/absolute scheduler contract.
///
/// # Errors
/// Rejects zero completion capacity, inconsistent timer ownership or invalid deadlines.
pub async fn run_timer_lane(
    mut receiver: tokio::sync::mpsc::Receiver<TimerTask>,
    host: HostHandle,
    completion_capacity: usize,
    deadline: impl Fn(DeadlineKind, u64) -> Result<tokio::time::Instant, String> + Send,
) -> Result<(), TimerError> {
    if completion_capacity == 0 {
        return Err(TimerError::InvalidOperation(
            "zero timer completion capacity",
        ));
    }
    let mut active = ActiveTimerRegistry::default();
    let (fired_sender, mut fired_receiver) =
        tokio::sync::mpsc::channel::<TimerFiredNotice>(completion_capacity);
    loop {
        tokio::select! {
            biased;
            notice = fired_receiver.recv() => {
                let Some(notice) = notice else {
                    break;
                };
                if active.entries.get(&notice.key).map(|(owner, _)| *owner)
                    == Some(notice.action_id)
                {
                    active.entries.remove(&notice.key);
                }
                let _ = notice.registry_cleared.send(());
            }
            task = receiver.recv() => {
                let Some(task) = task else {
                    break;
                };
                match task.operation {
                    TimerOperation::Schedule {
                        timer_kind,
                        timer_scope_borsh,
                        deadline_kind,
                        deadline_value_ms,
                    } => {
                        let key = (timer_kind, timer_scope_borsh);
                        if active.entries.contains_key(&key) {
                            return Err(TimerError::InvalidOperation("timer schedule collided"));
                        }
                        let handle = spawn_timer(
                            host.clone(),
                            fired_sender.clone(),
                            key.clone(),
                            task.context.ticket,
                            deadline(deadline_kind, deadline_value_ms).map_err(TimerError::Deadline)?,
                        );
                        active.entries.insert(key, (task.context.ticket.action_id, handle));
                    }
                    TimerOperation::Cancel {
                        timer_kind,
                        timer_scope_borsh,
                        expected_active_action_id,
                    } => {
                        if let Some((owner, handle)) =
                            active.entries.remove(&(timer_kind, timer_scope_borsh))
                        {
                            handle.abort();
                            if owner != expected_active_action_id {
                                return Err(TimerError::InvalidOperation("timer cancel owner mismatch"));
                            }
                        }
                    }
                    TimerOperation::Replace {
                        timer_kind,
                        timer_scope_borsh,
                        expected_active_action_id,
                        deadline_kind,
                        deadline_value_ms,
                    } => {
                        let key = (timer_kind, timer_scope_borsh);
                        if let Some((owner, old)) = active.entries.remove(&key) {
                            old.abort();
                            if owner != expected_active_action_id {
                                return Err(TimerError::InvalidOperation("timer replace owner mismatch"));
                            }
                        }
                        let handle = spawn_timer(
                            host.clone(),
                            fired_sender.clone(),
                            key.clone(),
                            task.context.ticket,
                            deadline(deadline_kind, deadline_value_ms).map_err(TimerError::Deadline)?,
                        );
                        active.entries.insert(key, (task.context.ticket.action_id, handle));
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ActiveTimerRegistry {
    entries: BTreeMap<(u16, Vec<u8>), (ActionId, JoinHandle<()>)>,
}

impl Drop for ActiveTimerRegistry {
    fn drop(&mut self) {
        for (_, handle) in std::mem::take(&mut self.entries).into_values() {
            handle.abort();
        }
    }
}

struct TimerFiredNotice {
    key: (u16, Vec<u8>),
    action_id: ActionId,
    registry_cleared: tokio::sync::oneshot::Sender<()>,
}

fn spawn_timer(
    host: HostHandle,
    fired_sender: tokio::sync::mpsc::Sender<TimerFiredNotice>,
    key: (u16, Vec<u8>),
    ticket: ActionTicket,
    deadline: tokio::time::Instant,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline).await;
        let (registry_cleared, cleared) = tokio::sync::oneshot::channel();
        if fired_sender
            .send(TimerFiredNotice {
                key,
                action_id: ticket.action_id,
                registry_cleared,
            })
            .await
            .is_err()
            || cleared.await.is_err()
        {
            return;
        }
        if let Err(error) = host
            .complete_with_backpressure(ActionCompletion::TimerFired { ticket })
            .await
        {
            tracing::debug!(%error, "timer completion was retired");
        }
    })
}

#[cfg(test)]
mod tests;
