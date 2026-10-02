//! Typed deterministic simulation failures.

use super::Error;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum SimulationError {
    #[error("virtual clock overflow")]
    ClockOverflow,
    #[error("virtual clock cannot move backwards")]
    ClockReversal,
    #[error("virtual envelope sequence overflow")]
    SequenceOverflow,
    #[error("unknown virtual envelope sequence {0}")]
    UnknownEnvelope(u64),
}
