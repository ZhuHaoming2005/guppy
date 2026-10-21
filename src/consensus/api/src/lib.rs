#![forbid(unsafe_code)]
#![doc = "Transport-independent ABI shared by GUPPY consensus engines and the host."]

#[cfg(feature = "engine-support")]
mod candidate;
mod codec;
#[cfg(feature = "engine-support")]
mod console;
mod descriptor;
mod engine;
mod genesis;
mod message_cache;
mod payload_cache;
mod receipt_policy;
mod registration;
#[cfg(feature = "engine-support")]
mod slot_engine;
mod verifier;

#[cfg(feature = "engine-support")]
pub use candidate::*;
pub use codec::*;
#[cfg(feature = "engine-support")]
pub use console::{ConsoleDedup, ConsoleDirection, ConsoleMessage, console_enabled};
pub use descriptor::*;
pub use engine::*;
pub use genesis::*;
pub use message_cache::MessageVerificationCache;
pub use payload_cache::PayloadVerificationCache;
pub use receipt_policy::validate_receipt_protocol_context;
pub use registration::*;
#[cfg(feature = "engine-support")]
pub use slot_engine::{SyncFetch, SyncFetches, slot_block_delivery, work_authorization};
pub use verifier::*;
// Registry constructors traffic in these ABI inputs without taking a second
// direct dependency on the foundational types crate.
pub use types::{BlockId, GenesisContext, Hash32, NodeId, ProtocolConfig};
