use crate::{
    Address32, Amount, ChainId, Ed25519PublicKey, Ed25519Signature, Nonce, TxId, ValidationError,
    strict::{Validate, ensure_limit, ensure_strictly_sorted_by},
};
use borsh::{BorshDeserialize, BorshSerialize, object_length};

pub const EXECUTION_SUCCESS: u8 = 0;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct UnsignedTransfer {
    pub chain_id: ChainId,
    pub sender_public_key: Ed25519PublicKey,
    pub recipient: Address32,
    pub amount: Amount,
    pub nonce: Nonce,
    pub valid_until_height: u64,
    pub memo: Vec<u8>,
}

impl Validate for UnsignedTransfer {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.amount.0 == 0 {
            return Err(ValidationError::Zero { field: "amount" });
        }
        Ok(())
    }
}

impl UnsignedTransfer {
    /// Validates the transfer and its configured memo-byte limit.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when the transfer is invalid or the memo is too large.
    pub fn validate_with_memo_limit(&self, max_memo_bytes: u32) -> Result<(), ValidationError> {
        self.validate()?;
        ensure_limit(
            self.memo.len(),
            max_memo_bytes as usize,
            "UnsignedTransfer.memo",
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SignedTransfer {
    pub unsigned: UnsignedTransfer,
    pub signature: Ed25519Signature,
}

impl Validate for SignedTransfer {
    fn validate(&self) -> Result<(), ValidationError> {
        self.unsigned.validate()
    }
}

impl SignedTransfer {
    /// Validates the signed transfer using the exact byte length of its
    /// already-produced canonical representation.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when validation or a configured limit fails.
    pub fn validate_with_canonical_len(
        &self,
        max_memo_bytes: u32,
        max_tx_bytes: u32,
        canonical_len: usize,
    ) -> Result<(), ValidationError> {
        self.validate()?;
        ensure_limit(
            self.unsigned.memo.len(),
            max_memo_bytes as usize,
            "UnsignedTransfer.memo",
        )?;
        ensure_limit(canonical_len, max_tx_bytes as usize, "SignedTransfer")
    }

    /// Validates the signed transfer and its configured memo and encoded-byte limits.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when validation, encoding, or a size limit fails.
    pub fn validate_with_limits(
        &self,
        max_memo_bytes: u32,
        max_tx_bytes: u32,
    ) -> Result<(), ValidationError> {
        self.validate()?;
        ensure_limit(
            self.unsigned.memo.len(),
            max_memo_bytes as usize,
            "UnsignedTransfer.memo",
        )?;
        let canonical_len = object_length(self).map_err(|_| ValidationError::Invalid {
            field: "SignedTransfer",
            reason: "failed to encode canonical Borsh bytes",
        })?;
        ensure_limit(canonical_len, max_tx_bytes as usize, "SignedTransfer")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ChangedAccount {
    pub address: Address32,
    pub balance: crate::Balance,
    pub next_nonce: Nonce,
}

impl Validate for ChangedAccount {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ExecutionResultCore {
    pub tx_id: TxId,
    pub result_code: u8,
    pub changed_accounts: Vec<ChangedAccount>,
}

impl Validate for ExecutionResultCore {
    fn validate(&self) -> Result<(), ValidationError> {
        Self::validate_parts(self.result_code, &self.changed_accounts)
    }
}

impl ExecutionResultCore {
    /// Validates a borrowed execution result without allocating its account list.
    /// # Errors
    /// Rejects an unknown result code or accounts not in strictly increasing order.
    pub fn validate_parts(
        result_code: u8,
        changed_accounts: &[ChangedAccount],
    ) -> Result<(), ValidationError> {
        if result_code != EXECUTION_SUCCESS {
            return Err(ValidationError::UnknownDiscriminant {
                field: "ExecutionResultCore.result_code",
                value: u64::from(result_code),
            });
        }
        ensure_strictly_sorted_by(
            changed_accounts,
            "ExecutionResultCore.changed_accounts",
            |entry| entry.address,
        )?;
        for account in changed_accounts {
            account.validate()?;
        }
        Ok(())
    }
}
