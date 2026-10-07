//! Execution-owned transaction tokens and shared verification pools.

use std::sync::Arc;

use execution::{
    BatchVerifier, CandidateBatchLimits, ExecutedBlock, ExecutionConfig, ExecutionError,
    ExecutionPool, ParentState, VerificationCache, VerifiedTransaction,
    execute_and_validate_block_with_verifier,
};
use types::{BlockId, FullBlock};

/// A cloneable transaction verifier bound to one execution domain and CPU pool.
///
/// Multiple instances can use independent caller-sized pools while sharing one
/// bounded [`VerificationCache`]. This keeps ingress load off the consensus CPU
/// queue without repeating successful signature verification.
#[derive(Clone, Debug)]
pub struct TransactionVerifier {
    config: ExecutionConfig,
    verifier: BatchVerifier,
}

impl TransactionVerifier {
    /// Creates a verifier with a dedicated pool and cache for tests.
    ///
    /// `workers` is the exact caller allocation, normalized to one; no
    /// machine-wide worker count is inferred.
    ///
    /// # Errors
    /// Returns an invalid execution configuration.
    #[cfg(test)]
    pub(crate) fn new(
        config: ExecutionConfig,
        workers: usize,
        cache_capacity: usize,
    ) -> Result<Self, ExecutionError> {
        Ok(Self {
            config: config.validate()?,
            verifier: BatchVerifier::new(workers, cache_capacity),
        })
    }

    /// Binds one caller-sized pool to a shared bounded verification cache.
    ///
    /// # Errors
    /// Returns an invalid execution configuration.
    pub fn with_shared_cache(
        config: ExecutionConfig,
        pool: ExecutionPool,
        cache: VerificationCache,
    ) -> Result<Self, ExecutionError> {
        Ok(Self {
            config: config.validate()?,
            verifier: BatchVerifier::with_shared_cache(pool, cache),
        })
    }

    /// Parses and verifies a bounded canonical batch without changing admission state.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    #[cfg(test)]
    pub(crate) fn prepare_canonical_batch(
        &self,
        canonical_transactions: &[Vec<u8>],
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        self.verifier
            .verify_canonical_batch(self.config, canonical_transactions)
    }

    /// Parses and verifies a canonical batch under explicit admission-level
    /// aggregate limits. Per-transaction execution bounds remain unchanged.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    #[cfg(test)]
    pub(crate) fn prepare_canonical_batch_with_limits(
        &self,
        canonical_transactions: &[Vec<u8>],
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        self.verifier.verify_canonical_batch_with_limits(
            self.config,
            canonical_transactions,
            CandidateBatchLimits::new(max_items, max_bytes),
        )
    }

    /// Parses and verifies shared canonical bytes under explicit admission-level
    /// aggregate limits without copying transaction buffers.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    pub fn prepare_shared_canonical_batch_with_limits(
        &self,
        canonical_transactions: Vec<Arc<[u8]>>,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        self.verifier.verify_shared_canonical_batch_with_limits(
            self.config,
            canonical_transactions,
            CandidateBatchLimits::new(max_items, max_bytes),
        )
    }

    /// Promotes a capability produced by another verifier into this verifier's
    /// private cache without decoding or repeating signature verification.
    ///
    /// This is intended for the admission boundary: an ingress verifier may
    /// retain all successful siblings locally, while only capabilities that
    /// admission accepted are promoted to the consensus cache.
    ///
    /// # Errors
    /// Returns a capability-domain mismatch or a strict transaction-ID collision.
    pub fn promote_verified(
        &self,
        transaction: &Arc<VerifiedTransaction>,
    ) -> Result<Arc<VerifiedTransaction>, ExecutionError> {
        if transaction.config() != self.config {
            return Err(ExecutionError::CapabilityConfigMismatch);
        }
        self.verifier.promote_verified(Arc::clone(transaction))
    }

    /// Replays and validates one peer block on this verifier's CPU pool.
    ///
    /// # Errors
    /// Returns the first structural, signature, projection, or execution error.
    pub fn execute_and_validate_block(
        &self,
        parent: &ParentState,
        claimed_block_id: BlockId,
        block: FullBlock,
    ) -> Result<ExecutedBlock, ExecutionError> {
        execute_and_validate_block_with_verifier(
            self.config,
            parent,
            claimed_block_id,
            block,
            &self.verifier,
        )
    }

    /// Verifies content using the same bounded cache and CPU pool as execution.
    /// This does not authorize voting or validate the post-state root.
    ///
    /// # Errors
    /// Returns a block-content validation error.
    pub fn prepare_block_content(
        &self,
        claimed_block_id: BlockId,
        block: FullBlock,
    ) -> Result<execution::PreparedBlock, ExecutionError> {
        execution::prepare_block_content(self.config, claimed_block_id, block, &self.verifier)
    }

    /// Verifies bounded canonical content and reuses its encoding through delivery.
    /// # Errors
    /// Returns a block-content validation error.
    pub fn prepare_canonical_block(
        &self,
        claimed_block_id: BlockId,
        canonical: Arc<[u8]>,
    ) -> Result<execution::PreparedBlock, ExecutionError> {
        execution::prepare_canonical_block(self.config, claimed_block_id, canonical, &self.verifier)
    }

    /// Executes cached content while rechecking its domain, parent and state root.
    /// # Errors
    /// Returns a configuration, parent, execution or state-root error.
    pub fn execute_prepared_block(
        &self,
        parent: &ParentState,
        prepared: &execution::PreparedBlock,
    ) -> Result<ExecutedBlock, ExecutionError> {
        execution::execute_prepared_block(self.config, parent, prepared)
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn workers(&self) -> usize {
        self.verifier.workers()
    }

    #[must_use]
    pub fn execution_pool(&self) -> ExecutionPool {
        self.verifier.execution_pool()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn verification_cache(&self) -> VerificationCache {
        self.verifier.verification_cache()
    }
}
