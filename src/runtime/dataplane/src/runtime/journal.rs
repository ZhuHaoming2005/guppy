//! Engine-declared Default protocol-state projection adapter.

use super::{
    Arc, CoordinatorHandle, JournalError, JournalPersistence, ProtocolStateJournal,
    ProtocolStateMutation, RestartReferences, Result, StableDelta, StableKvOp, StableStateEntry,
};
use types::Validate;

pub(super) struct CoordinatorProtocolStateJournal {
    pub(super) coordinator: CoordinatorHandle,
    pub(super) verifier: Arc<dyn consensus_api::ProtocolVerifierBundle>,
}

impl ProtocolStateJournal for CoordinatorProtocolStateJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Durable
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        let projection = self
            .coordinator
            .load_protocol_state_blocking()
            .map_err(|error| JournalError::new(error.to_string()))?;
        let Some(projection) = projection else {
            return Ok(Vec::new());
        };
        Ok(projection
            .entries
            .into_iter()
            .map(|(key, value)| StableStateEntry { key, value })
            .collect())
    }

    fn apply<'a>(
        &'a self,
        lifecycle_generation: u64,
        delta: &'a StableDelta,
    ) -> runtime_host::JournalApply<'a> {
        Box::pin(async move {
            delta
                .validate()
                .map_err(|error| JournalError::new(error.to_string()))?;
            if delta.operations.is_empty() {
                return Ok(());
            }
            let mut mutations = Vec::with_capacity(delta.operations.len());
            let mut references = RestartReferences::new();
            let restart_codec = self
                .verifier
                .restart_state_codec()
                .ok_or_else(|| JournalError::new("protocol restart-state codec is unavailable"))?;
            for operation in &delta.operations {
                match operation {
                    StableKvOp::Put { key, value } => {
                        let entry = StableStateEntry {
                            key: key.clone(),
                            value: value.clone(),
                        };
                        let refs = restart_codec
                            .stable_state_block_refs(&entry)
                            .map_err(|error| JournalError::new(error.to_string()))?;
                        references.insert(key.clone(), Some(refs));
                        mutations.push(ProtocolStateMutation::Put {
                            key: entry.key,
                            value: entry.value,
                        });
                    }
                    StableKvOp::Delete { key } => {
                        references.insert(key.clone(), None);
                        mutations.push(ProtocolStateMutation::Delete { key: key.clone() });
                    }
                }
            }
            self.coordinator
                .apply_protocol_state(lifecycle_generation, mutations, references)
                .await
                .map_err(|error| JournalError::new(error.to_string()))
        })
    }
}
