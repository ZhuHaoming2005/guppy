//! Executable provenance at the store's write boundary.

use std::sync::Arc;

use execution::{ExecutedBlock, ExecutedBlockCommitParts, ExecutedTransaction};
use types::{BlockId, ChangedAccount, FullBlock};

use crate::{FinalityRecord, Head};

/// One pre-executed block and its immutable persistence projection.
///
/// Only an execution-owned capability can construct this batch. Callers may
/// inspect, but cannot replace, its bytes, state delta or transaction metadata.
/// Execution guarantees canonical bytes, ordered unique account updates and
/// one result per transaction. Storage checks caller-supplied parent/finality
/// and database constraints, not those execution-owned projections again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitBatch {
    pub(super) expected_parent: Head,
    pub(super) block_id: BlockId,
    pub(super) block: Arc<FullBlock>,
    pub(super) canonical_block_bytes: Arc<[u8]>,
    pub(super) certificate: Option<FinalityRecord>,
    pub(super) protocol_objects: Box<[types::ContentAttachment]>,
    pub(super) account_updates: Arc<[ChangedAccount]>,
    pub(super) transaction_metadata: Arc<[ExecutedTransaction]>,
}

impl CommitBatch {
    #[must_use]
    pub fn from_executed(
        expected_parent: Head,
        executed: ExecutedBlock,
        certificate: Option<FinalityRecord>,
    ) -> Self {
        let ExecutedBlockCommitParts {
            block_id,
            block,
            canonical_block_bytes,
            account_updates,
            transactions,
        } = executed.into_commit_parts();
        Self {
            expected_parent,
            block_id,
            block,
            canonical_block_bytes,
            certificate,
            protocol_objects: Box::default(),
            account_updates,
            transaction_metadata: transactions,
        }
    }

    /// Attaches the codec-validated public objects embedded in this block's proof.
    #[must_use]
    pub fn with_protocol_objects(mut self, objects: Vec<types::ContentAttachment>) -> Self {
        self.protocol_objects = objects.into_boxed_slice();
        self
    }

    #[must_use]
    pub fn protocol_objects(&self) -> &[types::ContentAttachment] {
        &self.protocol_objects
    }

    #[must_use]
    pub fn head(&self) -> Head {
        Head {
            block_id: self.block_id,
            height: self.block.header.height,
            state_root: self.block.header.state_root,
        }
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
    pub fn canonical_block_bytes(&self) -> &[u8] {
        &self.canonical_block_bytes
    }

    #[must_use]
    pub const fn certificate(&self) -> Option<&FinalityRecord> {
        self.certificate.as_ref()
    }

    #[must_use]
    pub fn account_updates(&self) -> &[ChangedAccount] {
        &self.account_updates
    }

    #[must_use]
    pub fn transaction_metadata(&self) -> &[ExecutedTransaction] {
        &self.transaction_metadata
    }
}
