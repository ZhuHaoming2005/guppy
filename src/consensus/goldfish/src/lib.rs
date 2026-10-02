#![forbid(unsafe_code)]
//! Goldfish: synchronous sleepy consensus with four-delta slots.

mod authentication;
mod bundle;
mod codec;
#[cfg(feature = "engine")]
mod engine;
mod params;
mod payload;
#[cfg(feature = "engine")]
mod protocol;
mod registration;
mod verifier;
mod wire_payload;

pub use authentication::*;
pub use bundle::VerifierBundle;
pub use codec::Codec;
#[cfg(feature = "engine")]
pub use engine::{Engine, Factory};
pub use params::*;
pub use payload::*;
#[cfg(feature = "engine")]
pub use protocol::*;
pub use registration::{REGISTRATION, SEMANTICS};
pub use verifier::{ClientPolicy, Finality};
pub use wire_payload::*;

pub const PROTOCOL_ID: types::ProtocolId = types::ProtocolId(8);

#[cfg(all(test, feature = "engine"))]
mod tests;
