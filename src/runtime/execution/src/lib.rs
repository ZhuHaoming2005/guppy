#![forbid(unsafe_code)]
#![doc = "Prepared, cached, deterministic batch execution for GUPPY blocks."]

mod executor;
mod model;
mod pool;
mod verify;

pub use executor::*;
pub use model::*;
pub use pool::ExecutionPool;
pub use state_tree::{AccountState, AccountUpdate, StateSnapshot, StateStorage, StateView};
pub use verify::*;

#[cfg(test)]
mod tests;
