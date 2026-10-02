use crate::{
    ActionId, ValidationError,
    strict::{MAX_TIMER_SCOPE_BYTES, Validate},
};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DeadlineKind {
    Relative = 1,
    Absolute = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum TimerOperation {
    Schedule {
        timer_kind: u16,
        timer_scope_borsh: Vec<u8>,
        deadline_kind: DeadlineKind,
        deadline_value_ms: u64,
    } = 1,
    Cancel {
        timer_kind: u16,
        timer_scope_borsh: Vec<u8>,
        expected_active_action_id: ActionId,
    } = 2,
    Replace {
        timer_kind: u16,
        timer_scope_borsh: Vec<u8>,
        expected_active_action_id: ActionId,
        deadline_kind: DeadlineKind,
        deadline_value_ms: u64,
    } = 3,
}

impl Validate for TimerOperation {
    fn validate(&self) -> Result<(), ValidationError> {
        let (kind, scope) = match self {
            Self::Schedule {
                timer_kind,
                timer_scope_borsh,
                deadline_value_ms,
                ..
            }
            | Self::Replace {
                timer_kind,
                timer_scope_borsh,
                deadline_value_ms,
                ..
            } => {
                if *deadline_value_ms == 0 {
                    return Err(ValidationError::Zero {
                        field: "timer deadline",
                    });
                }
                (*timer_kind, timer_scope_borsh)
            }
            Self::Cancel {
                timer_kind,
                timer_scope_borsh,
                ..
            } => (*timer_kind, timer_scope_borsh),
        };
        if kind == 0 || scope.is_empty() || scope.len() > MAX_TIMER_SCOPE_BYTES {
            return Err(ValidationError::Invalid {
                field: "timer kind/scope",
                reason: "kind and scope are required and scope is capped at 4 KiB",
            });
        }
        Ok(())
    }
}
