use borsh::{BorshDeserialize, BorshSerialize, from_slice, to_vec};
use std::io;
use thiserror::Error;

pub const MAX_STABLE_KEY_BYTES: usize = 256;
pub const MAX_TIMER_SCOPE_BYTES: usize = 4 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("{field} is required")]
    Required { field: &'static str },
    #[error("{field} must be non-zero")]
    Zero { field: &'static str },
    #[error("{field} has unknown discriminant {value}")]
    UnknownDiscriminant { field: &'static str, value: u64 },
    #[error("{field} exceeds limit: actual {actual}, maximum {maximum}")]
    LimitExceeded {
        field: &'static str,
        actual: u64,
        maximum: u64,
    },
    #[error("{field} must be strictly ordered and unique")]
    NotStrictlySorted { field: &'static str },
    #[error("{field} contains a duplicate entry")]
    Duplicate { field: &'static str },
    #[error("{field} does not match its canonical projection")]
    ProjectionMismatch { field: &'static str },
    #[error("arithmetic overflow while validating {field}")]
    ArithmeticOverflow { field: &'static str },
    #[error("invalid value for {field}: {reason}")]
    Invalid {
        field: &'static str,
        reason: &'static str,
    },
}

pub trait Validate {
    /// Checks the semantic invariants of this canonical domain value.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when a required invariant is violated.
    fn validate(&self) -> Result<(), ValidationError>;
}

/// Validates and canonically Borsh-encodes a domain value.
///
/// # Errors
///
/// Returns [`StrictBorshError`] when validation or encoding fails.
pub fn strict_encode<T>(value: &T) -> Result<Vec<u8>, StrictBorshError>
where
    T: BorshSerialize + Validate,
{
    value.validate()?;
    to_vec(value).map_err(StrictBorshError::Encode)
}

/// Strictly decodes, validates, and byte-for-byte reproduces a domain value.
///
/// # Errors
///
/// Returns [`StrictBorshError`] for an oversized, malformed, invalid, or
/// non-canonical input.
pub fn strict_decode<T>(bytes: &[u8], max_bytes: usize) -> Result<T, StrictBorshError>
where
    T: BorshDeserialize + BorshSerialize + Validate,
{
    if bytes.len() > max_bytes {
        return Err(StrictBorshError::TooLarge {
            actual: bytes.len(),
            maximum: max_bytes,
        });
    }
    let value: T = from_slice(bytes).map_err(StrictBorshError::Decode)?;
    value.validate()?;
    if !is_canonical_encoding(&value, bytes).map_err(StrictBorshError::Encode)? {
        return Err(StrictBorshError::NonCanonical);
    }
    Ok(value)
}

/// Compares the entire canonical encoding without an input-sized allocation.
/// This does not replace the owning type's semantic validation.
/// # Errors
/// Returns an error if the value cannot be serialized.
pub fn is_canonical_encoding<T: BorshSerialize>(value: &T, bytes: &[u8]) -> io::Result<bool> {
    let mut canonical = CanonicalComparison {
        remaining: bytes,
        matches: true,
    };
    value.serialize(&mut canonical)?;
    Ok(canonical.matches && canonical.remaining.is_empty())
}

// Compare the complete re-encoding without allocating another input-sized buffer.
struct CanonicalComparison<'a> {
    remaining: &'a [u8],
    matches: bool,
}

impl io::Write for CanonicalComparison<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.matches &= self.remaining.get(..bytes.len()) == Some(bytes);
        self.remaining = self.remaining.get(bytes.len()..).unwrap_or_default();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum StrictBorshError {
    #[error("canonical object length {actual} exceeds maximum {maximum}")]
    TooLarge { actual: usize, maximum: usize },
    #[error("Borsh decode failed: {0}")]
    Decode(io::Error),
    #[error("Borsh encode failed: {0}")]
    Encode(io::Error),
    #[error("decoded value failed semantic validation: {0}")]
    Validation(#[from] ValidationError),
    #[error("input is not its value's canonical Borsh representation")]
    NonCanonical,
}

/// Requires a byte field to be non-empty.
///
/// # Errors
///
/// Returns [`ValidationError::Required`] when `bytes` is empty.
pub fn ensure_non_empty(bytes: &[u8], field: &'static str) -> Result<(), ValidationError> {
    if bytes.is_empty() {
        Err(ValidationError::Required { field })
    } else {
        Ok(())
    }
}

/// Requires `actual` not to exceed `maximum`.
///
/// # Errors
///
/// Returns [`ValidationError::LimitExceeded`] when the limit is exceeded.
pub fn ensure_limit(
    actual: usize,
    maximum: usize,
    field: &'static str,
) -> Result<(), ValidationError> {
    if actual > maximum {
        Err(ValidationError::LimitExceeded {
            field,
            actual: actual as u64,
            maximum: maximum as u64,
        })
    } else {
        Ok(())
    }
}

/// Requires adjacent projected keys to be strictly increasing.
///
/// # Errors
///
/// Returns [`ValidationError::NotStrictlySorted`] for duplicates or disorder.
pub fn ensure_strictly_sorted_by<'a, T: 'a, K: Ord>(
    values: impl IntoIterator<Item = &'a T>,
    field: &'static str,
    key: impl Fn(&T) -> K,
) -> Result<(), ValidationError> {
    let mut previous = None;
    for value in values {
        let current = key(value);
        if previous
            .as_ref()
            .is_some_and(|previous| previous >= &current)
        {
            return Err(ValidationError::NotStrictlySorted { field });
        }
        previous = Some(current);
    }
    Ok(())
}
