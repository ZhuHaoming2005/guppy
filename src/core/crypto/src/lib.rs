#![forbid(unsafe_code)]
#![doc = "Cryptographic operations for canonical GUPPY domain objects."]
#![allow(clippy::missing_errors_doc)]

pub mod hash;
pub mod pairwise;
pub mod projection;
pub mod random;
pub mod signature;
pub mod state_root;
pub mod threshold;
pub mod verification_cache;
pub mod verification_flights;

pub use hash::*;
pub use pairwise::*;
pub use projection::*;
pub use random::*;
pub use signature::*;
pub use state_root::*;
pub use threshold::*;
pub use verification_cache::*;
pub use verification_flights::*;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid threshold BLS key, share, or certificate")]
    InvalidThresholdSignature,
    #[error("domain must be non-empty ASCII and at most u16::MAX bytes")]
    InvalidDomain,
    #[error("canonical Borsh encoding failed: {0}")]
    Borsh(#[from] std::io::Error),
    #[error("strict Borsh validation failed: {0}")]
    StrictBorsh(#[from] types::StrictBorshError),
    #[error("domain object failed validation: {0}")]
    Validation(#[from] types::ValidationError),
    #[error("invalid Ed25519 key material")]
    InvalidEd25519Key,
    #[error("Ed25519 signature verification failed")]
    InvalidEd25519Signature,
    #[error("invalid X25519 key material or low-order shared secret")]
    InvalidX25519Key,
    #[error("pairwise MAC verification failed")]
    InvalidMac,
    #[error("operating-system random source failed")]
    RandomFailure,
    #[error("HKDF expansion failed")]
    HkdfFailure,
    #[error("duplicate account address in state input")]
    DuplicateAccount,
    #[error("duplicate transaction ID in a block")]
    DuplicateTransaction,
    #[error("unknown receipt signer {0:?}")]
    UnknownSigner(types::NodeId),
    #[error("arithmetic overflow while computing {0}")]
    ArithmeticOverflow(&'static str),
    #[error("object projection does not match its canonical hash")]
    ProjectionMismatch,
}
