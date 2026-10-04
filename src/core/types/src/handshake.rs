use crate::{
    BootId, ChainId, Hash32, NodeId, ProtocolId, SessionId, TxId, ValidationError,
    strict::{Validate, ensure_non_empty},
};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DialHelloCore {
    pub dialer_node_id: NodeId,
    pub expected_acceptor_node_id: NodeId,
    pub dialer_boot_id: BootId,
    pub dialer_connection_generation: u64,
    pub dial_nonce: [u8; 32],
    pub dialer_tls_leaf_sha256: Hash32,
    pub observed_acceptor_tls_leaf_sha256: Hash32,
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: u64,
    pub membership_hash: Hash32,
    pub protocol_manifest_hash: Hash32,
    pub consensus_limits_hash: Hash32,
}

impl Validate for DialHelloCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.dialer_node_id >= self.expected_acceptor_node_id {
            return Err(ValidationError::Invalid {
                field: "DialHelloCore dialer ordering",
                reason: "the lower NodeId is the unique dialer",
            });
        }
        if self.dialer_boot_id.is_zero() || self.dial_nonce.iter().all(|byte| *byte == 0) {
            return Err(ValidationError::Zero {
                field: "DialHelloCore boot ID/nonce",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AcceptHelloCore {
    pub acceptor_node_id: NodeId,
    pub acceptor_boot_id: BootId,
    pub acceptor_connection_generation: u64,
    pub accept_nonce: [u8; 32],
    pub dial_hello_digest: Hash32,
    pub acceptor_tls_leaf_sha256: Hash32,
    pub observed_dialer_tls_leaf_sha256: Hash32,
}

impl Validate for AcceptHelloCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.acceptor_boot_id.is_zero() || self.accept_nonce.iter().all(|byte| *byte == 0) {
            return Err(ValidationError::Zero {
                field: "AcceptHelloCore boot ID/nonce",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FinishCore {
    pub dial_hello_digest: Hash32,
    pub accept_hello_digest: Hash32,
    pub session_id: SessionId,
}

impl Validate for FinishCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.session_id.is_zero() {
            return Err(ValidationError::Zero {
                field: "FinishCore.session_id",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SessionAckCore {
    pub finish_digest: Hash32,
    pub session_id: SessionId,
}

impl Validate for SessionAckCore {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.session_id.is_zero() {
            return Err(ValidationError::Zero {
                field: "SessionAckCore.session_id",
            });
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum HandshakeStep {
    DialHello = 1,
    AcceptHello = 2,
    Finish = 3,
    SessionAck = 4,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum HandshakeCore {
    DialHello(DialHelloCore) = 1,
    AcceptHello(AcceptHelloCore) = 2,
    Finish(FinishCore) = 3,
    SessionAck(SessionAckCore) = 4,
}

impl Validate for HandshakeCore {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::DialHello(value) => value.validate(),
            Self::AcceptHello(value) => value.validate(),
            Self::Finish(value) => value.validate(),
            Self::SessionAck(value) => value.validate(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TxGossip {
    pub transaction_borsh: Vec<u8>,
}

impl Validate for TxGossip {
    fn validate(&self) -> Result<(), ValidationError> {
        ensure_non_empty(&self.transaction_borsh, "TxGossip.transaction_borsh")
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[repr(transparent)]
pub struct TxGossipResultCode(pub u16);

impl TxGossipResultCode {
    pub const ADMITTED: Self = Self(1);
    pub const DUPLICATE: Self = Self(2);
    pub const REJECTED: Self = Self(3);
    pub const OVERLOADED: Self = Self(4);
    pub const SPEND_KEY_CANDIDATE_LIMIT: Self = Self(5);
    pub const NODE_NOT_READY: Self = Self(6);
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TxGossipResult {
    pub tx_id: TxId,
    pub result_code: TxGossipResultCode,
}

impl Validate for TxGossipResult {
    fn validate(&self) -> Result<(), ValidationError> {
        if (1..=6).contains(&self.result_code.0) {
            Ok(())
        } else {
            Err(ValidationError::UnknownDiscriminant {
                field: "TxGossipResult.result_code",
                value: u64::from(self.result_code.0),
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MessageAck {
    pub message_id: Hash32,
    /// True refuses admission and asks for an exact resend; false accepts it.
    pub retry: bool,
}

impl Validate for MessageAck {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Ping {
    pub nonce: u64,
}

impl Validate for Ping {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

pub type Pong = Ping;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[repr(transparent)]
pub struct TransportCloseCode(pub u16);

impl TransportCloseCode {
    pub const NORMAL: Self = Self(1);
    pub const SHUTDOWN: Self = Self(2);
    pub const LIFECYCLE_TRANSITION: Self = Self(3);
    pub const LEASE_EXPIRED: Self = Self(4);
    pub const PROTOCOL_ERROR: Self = Self(5);
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Close {
    pub close_code: TransportCloseCode,
}

impl Validate for Close {
    fn validate(&self) -> Result<(), ValidationError> {
        if (1..=5).contains(&self.close_code.0) {
            Ok(())
        } else {
            Err(ValidationError::UnknownDiscriminant {
                field: "Close.close_code",
                value: u64::from(self.close_code.0),
            })
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[repr(transparent)]
pub struct TransportErrorCode(pub u16);

impl TransportErrorCode {
    pub const MALFORMED: Self = Self(1);
    pub const WRONG_DIALER: Self = Self(2);
    pub const AUTH_FAILED: Self = Self(3);
    pub const DOMAIN_MISMATCH: Self = Self(4);
    pub const FRAME_SEQUENCE: Self = Self(5);
    pub const OVERLOADED: Self = Self(6);
    pub const INTERNAL_UNAVAILABLE: Self = Self(7);
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TransportError {
    pub error_code: TransportErrorCode,
    pub retryable: bool,
    pub related_id: Option<Hash32>,
}

impl Validate for TransportError {
    fn validate(&self) -> Result<(), ValidationError> {
        if !(1..=7).contains(&self.error_code.0) {
            return Err(ValidationError::UnknownDiscriminant {
                field: "TransportError.error_code",
                value: u64::from(self.error_code.0),
            });
        }
        let may_retry = matches!(self.error_code.0, 6 | 7);
        if self.retryable && !may_retry {
            return Err(ValidationError::Invalid {
                field: "TransportError.retryable",
                reason: "only overloaded/internal-unavailable are retryable",
            });
        }
        Ok(())
    }
}
