//! Projection work outside the coordinator owner.

use super::{
    CoordinatorCommand, CoordinatorHandle, ProtocolStateMutation, ProtocolWritePlan,
    RestartReferences, Result,
};

impl CoordinatorHandle {
    pub(in crate::runtime) fn load_protocol_state_blocking(
        &self,
    ) -> Result<Option<store::StoredProtocolState>> {
        let _writer = self.protocol_writes.blocking_lock();
        self.ledger
            .load_protocol_state_blocking()
            .map_err(anyhow::Error::from)
    }

    pub(in crate::runtime) async fn apply_protocol_state(
        &self,
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        references: RestartReferences,
    ) -> Result<()> {
        let this = self.clone();
        // Once started, this owned operation survives cancellation of its waiter.
        tokio::spawn(async move {
            this.with_protocol_write_async(|| async {
                this.call_async(false, |reply| CoordinatorCommand::CaptureProtocolWrite {
                    lifecycle_generation,
                    mutations,
                    references,
                    reply,
                })
                .await
                .map(|plan| ((), Some(plan)))
            })
            .await
        })
        .await?
    }

    pub(super) async fn with_protocol_write_async<T>(
        &self,
        capture: impl AsyncFnOnce() -> Result<(T, Option<ProtocolWritePlan>)>,
    ) -> Result<T> {
        let _writer = self.protocol_writes.lock().await;
        let (value, plan) = capture().await?;
        if let Some(mut plan) = plan {
            let stored = self
                .ledger
                .apply_protocol_state(
                    plan.authorization.lifecycle_generation,
                    std::mem::take(&mut plan.mutations),
                    plan.blocks.clone(),
                )
                .await
                .map_err(|error| error.to_string());
            self.call_async(false, |reply| CoordinatorCommand::CompleteProtocolWrite {
                plan,
                stored,
                reply,
            })
            .await?;
        }
        Ok(value)
    }
}
