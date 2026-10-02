//! Execution configuration, capability types, outputs, and failures.

use std::{cmp::Ordering, sync::Arc};

use crypto::CryptoError;
use thiserror::Error;
use types::{Address32, BlockId, ChainId, ChangedAccount, FullBlock, Hash32, TxId};

use crate::StateSnapshot;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExecutionConfig {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub epoch: u64,
    pub max_tx_bytes: u32,
    pub max_memo_bytes: u32,
    pub max_transactions_per_block: u32,
    pub max_block_bytes: u32,
    pub max_tx_lifetime_blocks: u64,
}

impl ExecutionConfig {
    /// Checks consensus-critical resource limits.
    ///
    /// # Errors
    /// Returns [`ExecutionError::InvalidConfig`] for unusable limits.
    pub fn validate(self) -> Result<Self, ExecutionError> {
        if self.max_tx_bytes == 0
            || self.max_transactions_per_block == 0
            || self.max_block_bytes == 0
            || self.max_tx_lifetime_blocks == 0
        {
            return Err(ExecutionError::InvalidConfig);
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentState {
    pub block_id: BlockId,
    pub height: u64,
    pub state: StateSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessSet {
    first: Address32,
    second: Option<Address32>,
}

impl AccessSet {
    #[must_use]
    pub fn transfer(sender: Address32, recipient: Address32) -> Self {
        match sender.cmp(&recipient) {
            Ordering::Equal => Self {
                first: sender,
                second: None,
            },
            Ordering::Less => Self {
                first: sender,
                second: Some(recipient),
            },
            Ordering::Greater => Self {
                first: recipient,
                second: Some(sender),
            },
        }
    }

    pub fn iter(self) -> impl Iterator<Item = Address32> {
        [Some(self.first), self.second].into_iter().flatten()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedTransaction {
    pub tx_id: TxId,
    pub result_code: u8,
    pub result_digest: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedBlock {
    block_id: BlockId,
    block: Arc<FullBlock>,
    canonical_block_bytes: Arc<[u8]>,
    post_state: StateSnapshot,
    account_updates: Arc<[ChangedAccount]>,
    transactions: Arc<[ExecutedTransaction]>,
}

/// Minimal finalized-store projection recovered when execution ownership is consumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedBlockCommitParts {
    pub block_id: BlockId,
    pub block: Arc<FullBlock>,
    pub canonical_block_bytes: Arc<[u8]>,
    pub account_updates: Arc<[ChangedAccount]>,
    pub transactions: Arc<[ExecutedTransaction]>,
}

impl ExecutedBlock {
    pub(super) fn new(
        block_id: BlockId,
        block: Arc<FullBlock>,
        canonical_block_bytes: Arc<[u8]>,
        post_state: StateSnapshot,
        account_updates: Vec<ChangedAccount>,
        transactions: Vec<ExecutedTransaction>,
    ) -> Result<Self, ExecutionError> {
        if block.body.0.len() != transactions.len() || canonical_block_bytes.is_empty() {
            return Err(ExecutionError::BlockProjection);
        }
        Ok(Self {
            block_id,
            block,
            canonical_block_bytes,
            post_state,
            account_updates: Arc::from(account_updates),
            transactions: Arc::from(transactions),
        })
    }

    #[must_use]
    pub const fn block_id(&self) -> BlockId {
        self.block_id
    }

    #[must_use]
    pub fn block(&self) -> &FullBlock {
        &self.block
    }

    #[must_use]
    pub fn block_arc(&self) -> &Arc<FullBlock> {
        &self.block
    }

    #[must_use]
    pub fn canonical_block_bytes(&self) -> &[u8] {
        &self.canonical_block_bytes
    }

    #[must_use]
    pub fn shared_canonical_block_bytes(&self) -> Arc<[u8]> {
        Arc::clone(&self.canonical_block_bytes)
    }

    #[must_use]
    pub const fn post_state(&self) -> &StateSnapshot {
        &self.post_state
    }

    #[must_use]
    pub fn account_updates(&self) -> &[ChangedAccount] {
        &self.account_updates
    }

    #[must_use]
    pub fn transactions(&self) -> &[ExecutedTransaction] {
        &self.transactions
    }

    #[must_use]
    pub fn into_commit_parts(self) -> ExecutedBlockCommitParts {
        ExecutedBlockCommitParts {
            block_id: self.block_id,
            block: self.block,
            canonical_block_bytes: self.canonical_block_bytes,
            account_updates: self.account_updates,
            transactions: self.transactions,
        }
    }
}

#[derive(Debug, Error)]
pub enum ExecutionError {
    #[error("execution configuration contains a zero or invalid limit")]
    InvalidConfig,
    #[error("candidate height overflowed")]
    HeightOverflow,
    #[error("transaction domain or format does not match this chain")]
    TransactionDomain,
    #[error("transaction is invalid: {0}")]
    TransactionValidation(&'static str),
    #[error("transaction signature is invalid")]
    InvalidSignature,
    #[error("transaction is expired at the candidate height")]
    Expired,
    #[error("transaction lifetime exceeds the consensus horizon")]
    LifetimeTooLong,
    #[error("transaction nonce does not equal the working account nonce")]
    InvalidNonce,
    #[error("sender balance is insufficient")]
    InsufficientBalance,
    #[error("account balance or nonce arithmetic overflowed")]
    ArithmeticOverflow,
    #[error("block domain/header projection does not match")]
    BlockProjection,
    #[error("block transaction root does not match its body")]
    TransactionRootMismatch,
    #[error("block state root does not match deterministic execution")]
    StateRootMismatch,
    #[error("block ID does not match its canonical header")]
    BlockIdMismatch,
    #[error("block exceeds a configured count or byte limit")]
    BlockLimit,
    #[error("a block or candidate set repeats a transaction ID")]
    DuplicateTransactionId,
    #[error("different canonical transactions resolved to one transaction ID")]
    TransactionIdCollision,
    #[error("local builder found no executable transaction")]
    NoExecutableTransactions,
    #[error("verified capability was created for a different execution configuration")]
    CapabilityConfigMismatch,
    #[error("proposal candidate batch exceeds its item or aggregate-byte limit")]
    CandidateBatchLimit,
    #[error("a verification worker panicked")]
    WorkerPanicked,
    #[error("the reusable execution worker pool is unavailable")]
    WorkerUnavailable,
    #[error("canonical encoding or decoding failed")]
    Encoding,
    #[error("incremental state update failed: {0}")]
    State(#[from] state_tree::StateError),
    #[error("cryptographic operation failed: {0}")]
    Crypto(#[from] CryptoError),
}
