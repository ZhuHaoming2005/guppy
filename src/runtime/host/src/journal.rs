use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Mutex, MutexGuard},
};

use consensus_api::{StableDelta, StableKvOp, StableStateEntry};
use thiserror::Error;
use types::Validate;

#[derive(Debug, Default)]
struct MemoryState {
    lifecycle_generation: u64,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

type MemoryStateGuard<'a> = MutexGuard<'a, MemoryState>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalPersistence {
    Disabled,
    Volatile,
    Durable,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct JournalError {
    message: String,
}

pub type JournalApply<'a> = Pin<Box<dyn Future<Output = Result<(), JournalError>> + Send + 'a>>;

impl JournalError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Minimal protocol-private projection port.
///
/// Node assembly loads entries before constructing the engine. The running
/// host applies each successful engine delta before publishing its actions.
/// Implementations may be durable or process-local; this crate deliberately
/// supplies no database implementation.
pub trait ProtocolStateJournal: Send + Sync + 'static {
    fn persistence(&self) -> JournalPersistence;

    /// Loads the complete projection used to build `EngineBootstrap`.
    ///
    /// # Errors
    ///
    /// Returns an implementation-specific storage error.
    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError>;

    /// Applies one validated engine delta.
    ///
    /// # Errors
    ///
    /// Returns an implementation-specific storage error.
    fn apply<'a>(&'a self, lifecycle_generation: u64, delta: &'a StableDelta) -> JournalApply<'a>;
}

#[derive(Debug, Default)]
pub struct DisabledProtocolStateJournal;

impl ProtocolStateJournal for DisabledProtocolStateJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Disabled
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(Vec::new())
    }

    fn apply<'a>(
        &'a self,
        _lifecycle_generation: u64,
        delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move {
            if !delta.operations.is_empty() {
                return Err(JournalError::new(
                    "disabled journal received protocol-state mutations",
                ));
            }
            Ok(())
        })
    }
}

/// Process-local journal used by Debug/Performance and deterministic tests.
#[derive(Debug, Default)]
pub struct MemoryProtocolStateJournal {
    state: Mutex<MemoryState>,
}

impl MemoryProtocolStateJournal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> Result<MemoryStateGuard<'_>, JournalError> {
        self.state
            .lock()
            .map_err(|_| JournalError::new("protocol-state memory journal is poisoned"))
    }
}

impl ProtocolStateJournal for MemoryProtocolStateJournal {
    fn persistence(&self) -> JournalPersistence {
        JournalPersistence::Volatile
    }

    fn load(&self) -> Result<Vec<StableStateEntry>, JournalError> {
        Ok(self
            .state()?
            .entries
            .iter()
            .map(|(key, value)| StableStateEntry {
                key: key.clone(),
                value: value.clone(),
            })
            .collect())
    }

    fn apply<'a>(
        &'a self,
        lifecycle_generation: u64,
        delta: &'a StableDelta,
    ) -> crate::journal::JournalApply<'a> {
        Box::pin(async move {
            delta
                .validate()
                .map_err(|error| JournalError::new(error.to_string()))?;
            if lifecycle_generation == 0 {
                return Err(JournalError::new(
                    "protocol-state lifecycle generation must be non-zero",
                ));
            }
            let mut state = self.state()?;
            if lifecycle_generation < state.lifecycle_generation {
                return Err(JournalError::new(
                    "protocol-state lifecycle generation moved backwards",
                ));
            }
            for operation in &delta.operations {
                match operation {
                    StableKvOp::Put { key, value } => {
                        state.entries.insert(key.clone(), value.clone());
                    }
                    StableKvOp::Delete { key } => {
                        state.entries.remove(key);
                    }
                }
            }
            state.lifecycle_generation = lifecycle_generation;
            Ok(())
        })
    }
}
