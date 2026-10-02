use super::{ActionObjectRef, LocalWorkBody, TimerOperation, WorkClass, WorkSubject};
use crate::{
    Hash32, NodeId, SyncObjectSelector, ValidationError,
    consensus::ProtocolMessageCore,
    strict::{Validate, ensure_non_empty, ensure_strictly_sorted_by},
};
use borsh::{BorshDeserialize, BorshSerialize};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CanonicalActionBody {
    SendPeer {
        recipient: NodeId,
        message_id: Hash32,
        message_core_borsh: Arc<[u8]>,
        payload_borsh: Arc<[u8]>,
        auth_kind: u8,
    } = 1,
    LocalWork {
        work: LocalWorkBody,
    } = 2,
    Sync {
        recipient: NodeId,
        selector: SyncObjectSelector,
        class: WorkClass,
        subject: WorkSubject,
        authorization_digest: Hash32,
    } = 3,
    Timer {
        timer: TimerOperation,
    } = 4,
}

impl Validate for CanonicalActionBody {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::SendPeer {
                message_core_borsh,
                payload_borsh,
                auth_kind,
                ..
            } => {
                ensure_non_empty(message_core_borsh, "SEND_PEER.message_core_borsh")?;
                ensure_non_empty(payload_borsh, "SEND_PEER.payload_borsh")?;
                if !matches!(*auth_kind, 1..=3) {
                    return Err(ValidationError::UnknownDiscriminant {
                        field: "SEND_PEER.auth_kind",
                        value: u64::from(*auth_kind),
                    });
                }
                let core: ProtocolMessageCore =
                    crate::strict_decode(message_core_borsh, message_core_borsh.len()).map_err(
                        |_| ValidationError::Invalid {
                            field: "SEND_PEER.message_core_borsh",
                            reason: "not a strict ProtocolMessageCore",
                        },
                    )?;
                if core.auth_kind as u8 != *auth_kind {
                    return Err(ValidationError::ProjectionMismatch {
                        field: "SEND_PEER.auth_kind",
                    });
                }
                Ok(())
            }
            Self::LocalWork { work } => work.validate(),
            Self::Sync {
                selector,
                subject,
                authorization_digest,
                ..
            } => {
                selector.validate()?;
                subject.validate()?;
                if authorization_digest.is_zero() {
                    return Err(ValidationError::Zero {
                        field: "SYNC.authorization_digest",
                    });
                }
                Ok(())
            }
            Self::Timer { timer } => timer.validate(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CanonicalActionPayload {
    pub object_refs: Vec<ActionObjectRef>,
    pub body: CanonicalActionBody,
}

impl CanonicalActionPayload {
    /// Validates an action without cloning its references or body.
    ///
    /// # Errors
    /// Returns the same reference or body error as owned validation.
    pub fn validate_parts(
        object_refs: &[ActionObjectRef],
        body: &CanonicalActionBody,
    ) -> Result<(), ValidationError> {
        ensure_strictly_sorted_by(
            object_refs,
            "CanonicalActionPayload.object_refs",
            |reference| (reference.object_kind, reference.object_id),
        )?;
        for reference in object_refs {
            reference.validate()?;
        }
        body.validate()
    }
}

impl Validate for CanonicalActionPayload {
    fn validate(&self) -> Result<(), ValidationError> {
        Self::validate_parts(&self.object_refs, &self.body)
    }
}
