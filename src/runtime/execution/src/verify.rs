//! Parse-once transaction preparation, bounded caching, and parallel verification.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque, hash_map::Entry, hash_map::RandomState},
    hash::BuildHasher,
    mem::size_of,
    sync::{Arc, Mutex},
};

use borsh::to_vec;
use crypto::{
    address_from_public_key, transaction_id_from_canonical_bytes, verify_transaction_signature,
};
use types::{Address32, SignedTransfer, TxId, strict_decode};

use crate::{AccessSet, ExecutionConfig, ExecutionError, ExecutionPool};

const DEFAULT_CACHE_BYTES_PER_ENTRY: usize = 64 * 1024;
const TARGET_VERIFICATION_CACHE_SHARDS: usize = 16;
const MIN_ENTRIES_PER_CACHE_SHARD: usize = 4;
const CACHE_ENTRY_METADATA_BYTES: usize = (size_of::<CacheKey>() * 2)
    + size_of::<VerifiedTransaction>()
    + size_of::<SignedTransfer>()
    + size_of::<Arc<VerifiedTransaction>>()
    + (size_of::<usize>() * 6);

/// Independent entry and canonical-byte limits for verified transaction caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationCacheLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl VerificationCacheLimits {
    #[must_use]
    pub const fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
        }
    }
}

/// Current cache ownership, measured using conservative retained heap weight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerificationCacheUsage {
    pub entries: usize,
    pub bytes: usize,
}

/// Hard input bounds for best-effort proposal candidate verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateBatchLimits {
    pub max_items: usize,
    pub max_bytes: usize,
}

impl CandidateBatchLimits {
    #[must_use]
    pub const fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            max_items,
            max_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    config: ExecutionConfig,
    tx_id: TxId,
}

#[derive(Debug)]
struct VerificationCacheState {
    limits: VerificationCacheLimits,
    bytes: usize,
    entries: HashMap<CacheKey, Arc<VerifiedTransaction>>,
    insertion_order: VecDeque<CacheKey>,
}

impl VerificationCacheState {
    fn new(limits: VerificationCacheLimits) -> Self {
        Self {
            limits,
            bytes: 0,
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    fn usage(&self) -> VerificationCacheUsage {
        VerificationCacheUsage {
            entries: self.entries.len(),
            bytes: self.bytes,
        }
    }

    fn lookup(
        &self,
        key: CacheKey,
        canonical_bytes: &[u8],
    ) -> Result<Option<Arc<VerifiedTransaction>>, ExecutionError> {
        let Some(cached) = self.entries.get(&key) else {
            return Ok(None);
        };
        if cached.canonical_bytes() != canonical_bytes {
            return Err(ExecutionError::TransactionIdCollision);
        }
        Ok(Some(Arc::clone(cached)))
    }

    fn insert(
        &mut self,
        verified: Arc<VerifiedTransaction>,
    ) -> Result<Arc<VerifiedTransaction>, ExecutionError> {
        let key = CacheKey {
            config: verified.config(),
            tx_id: verified.tx_id(),
        };
        if let Some(existing) = self.entries.get(&key) {
            if existing.canonical_bytes() != verified.canonical_bytes() {
                return Err(ExecutionError::TransactionIdCollision);
            }
            return Ok(Arc::clone(existing));
        }
        let retained_bytes = verified.retained_cache_bytes();
        if self.limits.max_entries == 0
            || self.limits.max_bytes == 0
            || retained_bytes > self.limits.max_bytes
        {
            return Ok(verified);
        }
        while self.entries.len() >= self.limits.max_entries
            || self
                .bytes
                .checked_add(retained_bytes)
                .is_none_or(|bytes| bytes > self.limits.max_bytes)
        {
            let Some(oldest) = self.insertion_order.pop_front() else {
                return Ok(verified);
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(evicted.retained_cache_bytes());
            }
        }
        self.bytes += retained_bytes;
        self.insertion_order.push_back(key);
        self.entries.insert(key, Arc::clone(&verified));
        Ok(verified)
    }
}

/// A bounded, cloneable success cache shared by independent verification pools.
///
/// Clones retain the same process-local cache, while each [`BatchVerifier`]
/// keeps its own caller-selected [`ExecutionPool`]. This lets latency-sensitive
/// consensus work and lower-priority ingress work reuse verified capabilities
/// without sharing a CPU queue or creating another machine-sized pool.
#[derive(Clone, Debug)]
pub struct VerificationCache {
    shards: Arc<[Mutex<VerificationCacheState>]>,
    // Keyed per cache so authenticated peers cannot steer chosen transactions
    // into a public, deterministic shard.
    shard_hasher: RandomState,
}

impl VerificationCache {
    /// Creates a cache with independent entry and retained-byte limits.
    #[must_use]
    pub fn new(limits: VerificationCacheLimits) -> Self {
        let shard_count = verification_cache_shard_count(limits);
        let shards = (0..shard_count)
            .map(|index| {
                Mutex::new(VerificationCacheState::new(VerificationCacheLimits::new(
                    distributed_limit(limits.max_entries, shard_count, index),
                    distributed_limit(limits.max_bytes, shard_count, index),
                )))
            })
            .collect::<Vec<_>>();
        Self {
            shards: Arc::from(shards),
            shard_hasher: RandomState::new(),
        }
    }

    /// Creates a cache with the default conservative byte budget per entry.
    #[must_use]
    fn with_capacity(max_entries: usize) -> Self {
        Self::new(VerificationCacheLimits::new(
            max_entries,
            max_entries.saturating_mul(DEFAULT_CACHE_BYTES_PER_ENTRY),
        ))
    }

    /// Returns current ownership charged to the shared cache.
    #[must_use]
    pub fn usage(&self) -> VerificationCacheUsage {
        self.shards
            .iter()
            .fold(VerificationCacheUsage::default(), |mut total, shard| {
                let usage = shard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .usage();
                total.entries = total.entries.saturating_add(usage.entries);
                total.bytes = total.bytes.saturating_add(usage.bytes);
                total
            })
    }

    /// Promotes one already-verified capability into this cache without
    /// repeating signature verification.
    ///
    /// A matching resident capability is returned. A cryptographic-ID
    /// collision is rejected even when promotion races another pool.
    /// Capabilities larger than their fixed shard budget remain valid but are
    /// deliberately not retained.
    ///
    /// # Errors
    /// Returns [`ExecutionError::TransactionIdCollision`] for a mismatched
    /// transaction or canonical encoding under the same cache key.
    pub fn promote_verified(
        &self,
        verified: Arc<VerifiedTransaction>,
    ) -> Result<Arc<VerifiedTransaction>, ExecutionError> {
        let key = CacheKey {
            config: verified.config(),
            tx_id: verified.tx_id(),
        };
        self.shard(key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(verified)
    }

    fn lookup(
        &self,
        candidate: &UnverifiedTransaction,
    ) -> Result<Option<Arc<VerifiedTransaction>>, ExecutionError> {
        self.lookup_parts(
            candidate.config,
            candidate.tx_id,
            &candidate.canonical_bytes,
        )
    }

    fn lookup_parts(
        &self,
        config: ExecutionConfig,
        tx_id: TxId,
        canonical_bytes: &[u8],
    ) -> Result<Option<Arc<VerifiedTransaction>>, ExecutionError> {
        let key = CacheKey { config, tx_id };
        self.shard(key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lookup(key, canonical_bytes)
    }

    fn insert_all(&self, verified: Vec<Arc<VerifiedTransaction>>) -> Result<(), ExecutionError> {
        for transaction in verified {
            self.promote_verified(transaction)?;
        }
        Ok(())
    }

    fn shard(&self, key: CacheKey) -> &Mutex<VerificationCacheState> {
        &self.shards[cache_shard_index(&self.shard_hasher, key, self.shards.len())]
    }
}

fn verification_cache_shard_count(limits: VerificationCacheLimits) -> usize {
    if limits.max_entries == 0 || limits.max_bytes == 0 {
        return 1;
    }
    limits
        .max_entries
        .div_ceil(MIN_ENTRIES_PER_CACHE_SHARD)
        .clamp(1, TARGET_VERIFICATION_CACHE_SHARDS)
}

fn distributed_limit(total: usize, shards: usize, index: usize) -> usize {
    (total / shards) + usize::from(index < total % shards)
}

fn cache_shard_index(hasher: &RandomState, key: CacheKey, shards: usize) -> usize {
    usize::try_from(
        hasher.hash_one(key) % u64::try_from(shards).expect("cache shard count fits u64"),
    )
    .expect("cache shard index fits usize")
}

#[derive(Debug)]
struct UnverifiedTransaction {
    config: ExecutionConfig,
    canonical_bytes: Arc<[u8]>,
    transaction: Arc<SignedTransfer>,
    tx_id: TxId,
    sender: Address32,
    access: AccessSet,
}

/// Opaque, signature-pending transaction batch prepared on the caller thread.
///
/// Canonical encoding, shape/domain validation, transaction IDs, and aggregate
/// bounds are complete. The executor can therefore reject duplicate IDs and a
/// mismatched block transaction root before submitting any signature jobs.
#[derive(Debug)]
pub(crate) struct PreparedTransactionBatch<'a> {
    transactions: Vec<PreparedTypedTransaction<'a>>,
    transaction_ids: Vec<TxId>,
    canonical_body_bytes: usize,
}

impl PreparedTransactionBatch<'_> {
    #[must_use]
    pub(crate) fn transaction_ids(&self) -> &[TxId] {
        &self.transaction_ids
    }

    #[must_use]
    pub(crate) const fn canonical_body_bytes(&self) -> usize {
        self.canonical_body_bytes
    }
}

#[derive(Debug)]
struct PreparedTypedTransaction<'a> {
    config: ExecutionConfig,
    canonical_bytes: Cow<'a, [u8]>,
    transaction: &'a SignedTransfer,
    tx_id: TxId,
    sender: Address32,
    access: AccessSet,
}

/// A transaction capability bound to the exact configuration used for verification.
///
/// Its fields are private to this module, so only [`BatchVerifier`] can mint it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTransaction {
    config: ExecutionConfig,
    canonical_bytes: Arc<[u8]>,
    transaction: Arc<SignedTransfer>,
    tx_id: TxId,
    sender: Address32,
    access: AccessSet,
}

impl VerifiedTransaction {
    #[must_use]
    pub const fn config(&self) -> ExecutionConfig {
        self.config
    }

    #[must_use]
    pub const fn tx_id(&self) -> TxId {
        self.tx_id
    }

    #[must_use]
    pub const fn sender(&self) -> Address32 {
        self.sender
    }

    #[must_use]
    pub fn canonical_len(&self) -> usize {
        self.canonical_bytes.len()
    }

    /// Returns the conservative heap weight charged when this capability is cached.
    ///
    /// The charge includes the retained canonical buffer, the separately decoded
    /// memo allocation, and fixed capability/map/FIFO metadata. It intentionally
    /// over-counts shared pointer metadata so the configured byte limit remains a
    /// hard upper bound on cache-owned memory rather than only wire bytes.
    #[must_use]
    pub fn retained_cache_bytes(&self) -> usize {
        self.canonical_bytes
            .len()
            .saturating_add(self.transaction.unsigned.memo.capacity())
            .saturating_add(CACHE_ENTRY_METADATA_BYTES)
    }

    #[must_use]
    pub const fn access_set(&self) -> AccessSet {
        self.access
    }

    #[must_use]
    pub fn transaction(&self) -> &SignedTransfer {
        &self.transaction
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
}

/// Reusable fixed-pool verification with a bounded process-local success cache.
#[derive(Clone, Debug)]
pub struct BatchVerifier {
    pool: ExecutionPool,
    cache: VerificationCache,
    #[cfg(test)]
    signature_verifications: Arc<AtomicUsize>,
}

impl BatchVerifier {
    /// Creates a verifier with a dedicated reusable pool and conservative
    /// retained-byte budget. Use [`Self::with_pool`] to set both limits.
    #[must_use]
    pub fn new(workers: usize, cache_capacity: usize) -> Self {
        Self::with_shared_cache(
            ExecutionPool::new(workers),
            VerificationCache::with_capacity(cache_capacity),
        )
    }

    /// Creates a verifier with its own cache and the supplied reusable pool.
    ///
    /// Use [`Self::with_shared_cache`] when separate ingress and consensus pools
    /// should reuse successful verification tokens.
    #[must_use]
    pub fn with_pool(pool: ExecutionPool, cache_limits: VerificationCacheLimits) -> Self {
        Self::with_shared_cache(pool, VerificationCache::new(cache_limits))
    }

    /// Binds a caller-sized CPU pool to a cloneable bounded success cache.
    #[must_use]
    pub fn with_shared_cache(pool: ExecutionPool, cache: VerificationCache) -> Self {
        Self {
            pool,
            cache,
            #[cfg(test)]
            signature_verifications: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Uses the process-wide bounded CPU pool.
    #[must_use]
    pub fn for_current_machine(cache_capacity: usize) -> Self {
        Self::with_shared_cache(
            ExecutionPool::global(),
            VerificationCache::with_capacity(cache_capacity),
        )
    }

    #[must_use]
    pub fn workers(&self) -> usize {
        self.pool.worker_count()
    }

    #[must_use]
    pub fn cache_usage(&self) -> VerificationCacheUsage {
        self.cache.usage()
    }

    /// Returns a cloneable handle to the bounded success cache.
    #[must_use]
    pub fn verification_cache(&self) -> VerificationCache {
        self.cache.clone()
    }

    /// Promotes one capability verified by another pool into this verifier's
    /// cache without parsing or signature verification.
    ///
    /// # Errors
    /// Returns [`ExecutionError::TransactionIdCollision`] if the target cache
    /// already contains different canonical transaction data under the same ID.
    pub fn promote_verified(
        &self,
        verified: Arc<VerifiedTransaction>,
    ) -> Result<Arc<VerifiedTransaction>, ExecutionError> {
        self.cache.promote_verified(verified)
    }

    /// Returns a cloneable handle to the reusable worker pool which minted
    /// this verifier's capabilities.
    #[must_use]
    pub fn execution_pool(&self) -> ExecutionPool {
        self.pool.clone()
    }

    #[cfg(test)]
    pub(crate) fn signature_verification_count(&self) -> usize {
        self.signature_verifications.load(Ordering::Relaxed)
    }

    /// Strictly decodes each canonical transaction once and verifies cache misses in parallel.
    ///
    /// The input itself is bounded by the configured block item and byte limits.
    /// Preparation errors take precedence over signature errors; within either
    /// phase, the lowest input index is returned.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    pub fn verify_canonical_batch(
        &self,
        config: ExecutionConfig,
        canonical_transactions: &[Vec<u8>],
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        self.verify_canonical_batch_with_limits(
            config,
            canonical_transactions,
            CandidateBatchLimits::new(
                config.max_transactions_per_block as usize,
                config.max_block_bytes as usize,
            ),
        )
    }

    /// Strictly decodes and verifies a canonical batch under caller-owned
    /// aggregate limits while retaining the execution domain's per-transaction
    /// bounds.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    pub fn verify_canonical_batch_with_limits(
        &self,
        config: ExecutionConfig,
        canonical_transactions: &[Vec<u8>],
        limits: CandidateBatchLimits,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let config = config.validate()?;
        if canonical_transactions.len() > limits.max_items {
            return Err(ExecutionError::CandidateBatchLimit);
        }
        let mut budget = BatchBudget::new(limits.max_items, limits.max_bytes);
        let mut prepared = Vec::with_capacity(canonical_transactions.len());
        for bytes in canonical_transactions {
            budget.add(bytes.len())?;
            let transaction: SignedTransfer = strict_decode(bytes, config.max_tx_bytes as usize)
                .map_err(|_| ExecutionError::Encoding)?;
            prepared.push(prepare_unverified(
                config,
                Arc::from(bytes.clone()),
                Arc::new(transaction),
            )?);
        }
        self.verify_prepared_strict(prepared)
    }

    /// Strictly decodes and verifies shared canonical bytes under caller-owned
    /// aggregate limits without copying transaction buffers.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    pub fn verify_shared_canonical_batch_with_limits(
        &self,
        config: ExecutionConfig,
        canonical_transactions: Vec<Arc<[u8]>>,
        limits: CandidateBatchLimits,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let config = config.validate()?;
        if canonical_transactions.len() > limits.max_items {
            return Err(ExecutionError::CandidateBatchLimit);
        }
        let mut budget = BatchBudget::new(limits.max_items, limits.max_bytes);
        let mut prepared = Vec::with_capacity(canonical_transactions.len());
        for bytes in canonical_transactions {
            budget.add(bytes.len())?;
            let tx_id = transaction_id_from_canonical_bytes(&bytes)?;
            if let Some(cached) = self.cache.lookup_parts(config, tx_id, &bytes)? {
                prepared.push(UnverifiedTransaction {
                    config,
                    canonical_bytes: Arc::clone(&cached.canonical_bytes),
                    transaction: Arc::clone(&cached.transaction),
                    tx_id,
                    sender: cached.sender,
                    access: cached.access,
                });
                continue;
            }
            let transaction: SignedTransfer =
                strict_decode(bytes.as_ref(), config.max_tx_bytes as usize)
                    .map_err(|_| ExecutionError::Encoding)?;
            prepared.push(prepare_unverified(config, bytes, Arc::new(transaction))?);
        }
        self.verify_prepared_strict(prepared)
    }

    /// Encodes typed transactions once and verifies cache misses in parallel.
    ///
    /// The input itself is bounded by the configured block item and byte limits.
    /// Preparation errors take precedence over signature errors; within either
    /// phase, the lowest input index is returned.
    ///
    /// # Errors
    /// Returns a deterministic preparation, resource-limit, or signature error.
    pub fn verify_typed_batch<I>(
        &self,
        config: ExecutionConfig,
        transactions: I,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError>
    where
        I: IntoIterator<Item = SignedTransfer>,
    {
        let transactions = transactions.into_iter().collect::<Vec<_>>();
        let prepared = Self::prepare_typed_batch(config, &transactions, None)?;
        self.verify_prepared_typed_batch(prepared)
    }

    /// Canonically encodes and projects a typed batch without scheduling
    /// signature work.
    pub(crate) fn prepare_typed_batch<'a>(
        config: ExecutionConfig,
        transactions: &'a [SignedTransfer],
        mut canonical: Option<&'a [u8]>,
    ) -> Result<PreparedTransactionBatch<'a>, ExecutionError> {
        let config = config.validate()?;
        if transactions.len() > config.max_transactions_per_block as usize {
            return Err(ExecutionError::CandidateBatchLimit);
        }
        let mut budget = BatchBudget::new(
            config.max_transactions_per_block as usize,
            config.max_block_bytes as usize,
        );
        let mut prepared = Vec::with_capacity(transactions.len());
        let mut transaction_ids = Vec::with_capacity(transactions.len());
        for transaction in transactions {
            if transaction.unsigned.memo.len() > budget.max_bytes {
                return Err(ExecutionError::CandidateBatchLimit);
            }
            // Borrow only from the full block's already checked canonical encoding.
            let canonical_bytes = if let Some(bytes) = canonical {
                let len =
                    borsh::object_length(transaction).map_err(|_| ExecutionError::Encoding)?;
                let transaction_bytes = bytes.get(..len).ok_or(ExecutionError::Encoding)?;
                canonical = Some(&bytes[len..]);
                Cow::Borrowed(transaction_bytes)
            } else {
                Cow::Owned(to_vec(transaction).map_err(|_| ExecutionError::Encoding)?)
            };
            budget.add(canonical_bytes.len())?;
            let (tx_id, sender, access) =
                project_unverified(config, canonical_bytes.as_ref(), transaction)?;
            transaction_ids.push(tx_id);
            prepared.push(PreparedTypedTransaction {
                config,
                canonical_bytes,
                transaction,
                tx_id,
                sender,
                access,
            });
        }
        if canonical.is_some_and(|remaining| !remaining.is_empty()) {
            return Err(ExecutionError::Encoding);
        }
        let canonical_body_bytes = budget
            .bytes
            .checked_add(size_of::<u32>())
            .ok_or(ExecutionError::CandidateBatchLimit)?;
        Ok(PreparedTransactionBatch {
            transactions: prepared,
            transaction_ids,
            canonical_body_bytes,
        })
    }

    /// Verifies only cache misses from a previously prepared typed batch.
    pub(crate) fn verify_prepared_typed_batch(
        &self,
        prepared: PreparedTransactionBatch<'_>,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let partition = self.partition_prepared_typed(prepared.transactions)?;
        self.verify_partition_strict(partition)
    }

    /// Verifies a bounded proposal snapshot and skips invalid individual candidates.
    ///
    /// Resource-limit violations reject the whole snapshot; shape, domain, and
    /// signature failures only remove the offending candidate. Successful
    /// capabilities retain their original input order.
    ///
    /// # Errors
    /// Returns when the hard item/byte limit is exceeded, a transaction-ID
    /// collision is observed, or the worker pool fails.
    pub fn verify_typed_candidates<I>(
        &self,
        config: ExecutionConfig,
        transactions: I,
        limits: CandidateBatchLimits,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError>
    where
        I: IntoIterator<Item = SignedTransfer>,
    {
        let config = config.validate()?;
        if limits.max_items == 0 || limits.max_bytes == 0 {
            return Err(ExecutionError::CandidateBatchLimit);
        }
        let mut budget = BatchBudget::new(limits.max_items, limits.max_bytes);
        let mut prepared = Vec::new();
        for transaction in transactions {
            if transaction.unsigned.memo.len() > budget.max_bytes {
                return Err(ExecutionError::CandidateBatchLimit);
            }
            let canonical = to_vec(&transaction).map_err(|_| ExecutionError::Encoding)?;
            budget.add(canonical.len())?;
            if let Ok(candidate) =
                prepare_unverified(config, Arc::from(canonical), Arc::new(transaction))
            {
                prepared.push(candidate);
            }
        }
        self.verify_prepared_lenient(prepared)
    }

    fn partition_cache(
        &self,
        prepared: Vec<UnverifiedTransaction>,
    ) -> Result<VerificationPartition, ExecutionError> {
        let mut output = vec![None; prepared.len()];
        let mut miss_indexes = HashMap::<CacheKey, usize>::new();
        let mut jobs = Vec::<VerificationJob>::new();
        for (index, candidate) in prepared.into_iter().enumerate() {
            if let Some(cached) = self.cache.lookup(&candidate)? {
                output[index] = Some(cached);
                continue;
            }
            let key = CacheKey {
                config: candidate.config,
                tx_id: candidate.tx_id,
            };
            match miss_indexes.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert(jobs.len());
                    jobs.push(VerificationJob {
                        candidate,
                        indexes: vec![index],
                    });
                }
                Entry::Occupied(entry) => {
                    let job = &mut jobs[*entry.get()];
                    if job.candidate.canonical_bytes != candidate.canonical_bytes {
                        return Err(ExecutionError::TransactionIdCollision);
                    }
                    job.indexes.push(index);
                }
            }
        }
        Ok(VerificationPartition { output, jobs })
    }

    fn partition_prepared_typed(
        &self,
        prepared: Vec<PreparedTypedTransaction<'_>>,
    ) -> Result<VerificationPartition, ExecutionError> {
        let mut output = vec![None; prepared.len()];
        let mut miss_indexes = HashMap::<CacheKey, usize>::new();
        let mut jobs = Vec::<VerificationJob>::new();
        for (index, candidate) in prepared.into_iter().enumerate() {
            if let Some(cached) = self.cache.lookup_parts(
                candidate.config,
                candidate.tx_id,
                &candidate.canonical_bytes,
            )? {
                output[index] = Some(cached);
                continue;
            }
            let key = CacheKey {
                config: candidate.config,
                tx_id: candidate.tx_id,
            };
            let candidate = UnverifiedTransaction {
                config: candidate.config,
                canonical_bytes: Arc::from(candidate.canonical_bytes.as_ref()),
                transaction: Arc::new(candidate.transaction.clone()),
                tx_id: candidate.tx_id,
                sender: candidate.sender,
                access: candidate.access,
            };
            match miss_indexes.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert(jobs.len());
                    jobs.push(VerificationJob {
                        candidate,
                        indexes: vec![index],
                    });
                }
                Entry::Occupied(entry) => {
                    let job = &mut jobs[*entry.get()];
                    if job.candidate.canonical_bytes != candidate.canonical_bytes {
                        return Err(ExecutionError::TransactionIdCollision);
                    }
                    job.indexes.push(index);
                }
            }
        }
        Ok(VerificationPartition { output, jobs })
    }

    fn execute_jobs(
        &self,
        jobs: Vec<VerificationJob>,
    ) -> Result<Vec<CompletedVerification>, ExecutionError> {
        #[cfg(test)]
        let signature_verifications = Arc::clone(&self.signature_verifications);
        self.pool.map_ordered(jobs, move |job| {
            #[cfg(test)]
            signature_verifications.fetch_add(1, Ordering::Relaxed);
            CompletedVerification {
                indexes: job.indexes,
                result: verify_one(job.candidate),
            }
        })
    }

    fn verify_prepared_strict(
        &self,
        prepared: Vec<UnverifiedTransaction>,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let partition = self.partition_cache(prepared)?;
        self.verify_partition_strict(partition)
    }

    fn verify_partition_strict(
        &self,
        mut partition: VerificationPartition,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let completed = self.execute_jobs(partition.jobs)?;
        let mut verified_for_cache = Vec::with_capacity(completed.len());
        let mut first_error = None;
        for job in completed {
            match job.result {
                Ok(verified) => {
                    for index in job.indexes {
                        partition.output[index] = Some(Arc::clone(&verified));
                    }
                    verified_for_cache.push(verified);
                }
                Err(error) if first_error.is_none() => first_error = Some(error),
                Err(_) => {}
            }
        }
        self.insert_verified(verified_for_cache)?;
        if let Some(error) = first_error {
            return Err(error);
        }
        partition
            .output
            .into_iter()
            .map(|entry| entry.ok_or(ExecutionError::WorkerUnavailable))
            .collect()
    }

    fn verify_prepared_lenient(
        &self,
        prepared: Vec<UnverifiedTransaction>,
    ) -> Result<Vec<Arc<VerifiedTransaction>>, ExecutionError> {
        let mut partition = self.partition_cache(prepared)?;
        let completed = self.execute_jobs(partition.jobs)?;
        let mut verified_for_cache = Vec::with_capacity(completed.len());
        for job in completed {
            if let Ok(verified) = job.result {
                for index in job.indexes {
                    partition.output[index] = Some(Arc::clone(&verified));
                }
                verified_for_cache.push(verified);
            }
        }
        self.insert_verified(verified_for_cache)?;
        Ok(partition.output.into_iter().flatten().collect())
    }

    fn insert_verified(
        &self,
        verified: Vec<Arc<VerifiedTransaction>>,
    ) -> Result<(), ExecutionError> {
        self.cache.insert_all(verified)
    }
}

struct BatchBudget {
    items: usize,
    bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

impl BatchBudget {
    const fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            items: 0,
            bytes: 0,
            max_items,
            max_bytes,
        }
    }

    fn add(&mut self, bytes: usize) -> Result<(), ExecutionError> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or(ExecutionError::CandidateBatchLimit)?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(ExecutionError::CandidateBatchLimit)?;
        if self.items > self.max_items || self.bytes > self.max_bytes {
            return Err(ExecutionError::CandidateBatchLimit);
        }
        Ok(())
    }
}

struct VerificationPartition {
    output: Vec<Option<Arc<VerifiedTransaction>>>,
    jobs: Vec<VerificationJob>,
}

struct VerificationJob {
    candidate: UnverifiedTransaction,
    indexes: Vec<usize>,
}

struct CompletedVerification {
    indexes: Vec<usize>,
    result: Result<Arc<VerifiedTransaction>, ExecutionError>,
}

fn prepare_unverified(
    config: ExecutionConfig,
    canonical_bytes: Arc<[u8]>,
    transaction: Arc<SignedTransfer>,
) -> Result<UnverifiedTransaction, ExecutionError> {
    let (tx_id, sender, access) = project_unverified(config, &canonical_bytes, &transaction)?;
    Ok(UnverifiedTransaction {
        config,
        canonical_bytes,
        transaction,
        tx_id,
        sender,
        access,
    })
}

fn project_unverified(
    config: ExecutionConfig,
    canonical_bytes: &[u8],
    transaction: &SignedTransfer,
) -> Result<(TxId, Address32, AccessSet), ExecutionError> {
    transaction
        .validate_with_canonical_len(
            config.max_memo_bytes,
            config.max_tx_bytes,
            canonical_bytes.len(),
        )
        .map_err(|_| ExecutionError::TransactionValidation("shape or byte limit"))?;
    if transaction.unsigned.chain_id != config.chain_id
        || canonical_bytes.len() > config.max_tx_bytes as usize
    {
        return Err(ExecutionError::TransactionDomain);
    }
    let sender = address_from_public_key(&transaction.unsigned.sender_public_key);
    let tx_id = transaction_id_from_canonical_bytes(canonical_bytes)?;
    let access = AccessSet::transfer(sender, transaction.unsigned.recipient);
    Ok((tx_id, sender, access))
}

fn verify_one(
    candidate: UnverifiedTransaction,
) -> Result<Arc<VerifiedTransaction>, ExecutionError> {
    let sender = verify_transaction_signature(&candidate.transaction)
        .map_err(|_| ExecutionError::InvalidSignature)?;
    if sender != candidate.sender {
        return Err(ExecutionError::InvalidSignature);
    }
    Ok(Arc::new(VerifiedTransaction {
        config: candidate.config,
        canonical_bytes: candidate.canonical_bytes,
        transaction: candidate.transaction,
        tx_id: candidate.tx_id,
        sender,
        access: candidate.access,
    }))
}

#[cfg(test)]
mod cache_sharding_tests {
    use std::{sync::mpsc, thread, time::Duration};

    use types::{
        Amount, ChainId, Ed25519PublicKey, Ed25519Signature, Hash32, Nonce, UnsignedTransfer,
    };

    use super::*;

    #[test]
    fn shard_budgets_distribute_global_limits_exactly() {
        let limits = VerificationCacheLimits::new(65, 10_003);
        let cache = VerificationCache::new(limits);

        assert_eq!(cache.shards.len(), TARGET_VERIFICATION_CACHE_SHARDS);
        let (entries, bytes) = cache.shards.iter().fold((0, 0), |total, shard| {
            let state = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                total.0 + state.limits.max_entries,
                total.1 + state.limits.max_bytes,
            )
        });
        assert_eq!(entries, limits.max_entries);
        assert_eq!(bytes, limits.max_bytes);
    }

    #[test]
    fn one_busy_cache_shard_does_not_block_another() {
        let cache = VerificationCache::new(VerificationCacheLimits::new(64, 1_000_000));
        assert!(cache.shards.len() > 1);
        let config = forged_verified(vec![1], vec![]).config();
        let key = |value: u16| {
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(&value.to_le_bytes());
            CacheKey {
                config,
                tx_id: TxId::new(bytes),
            }
        };
        let first_index = cache_shard_index(&cache.shard_hasher, key(0), cache.shards.len());
        let second_index = (1..=u16::MAX)
            .map(|value| cache_shard_index(&cache.shard_hasher, key(value), cache.shards.len()))
            .find(|index| *index != first_index)
            .expect("keyed hashing reaches another cache shard");
        let first_guard = cache.shards[first_index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let other = cache.clone();
        let (ready, receiver) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let _guard = other.shards[second_index]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ready.send(()).expect("isolation notification");
        });

        receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("an unrelated shard remains independently available");
        drop(first_guard);
        worker.join().expect("cache shard worker");
    }

    #[test]
    fn cache_lookup_and_promotion_check_canonical_bytes_under_the_exact_config() {
        let cache = VerificationCache::with_capacity(8);
        let first = forged_verified(vec![1], vec![1]);
        let duplicate = forged_verified(vec![1], vec![1]);
        // Keep the decoded value equal so only canonical bytes expose this
        // synthetic collision; production capabilities cannot be forged.
        let collision = forged_verified(vec![2], vec![1]);

        let resident = cache
            .promote_verified(Arc::clone(&first))
            .expect("first promotion");
        assert!(Arc::ptr_eq(&resident, &first));
        assert!(Arc::ptr_eq(
            &cache
                .promote_verified(duplicate)
                .expect("duplicate promotion"),
            &resident,
        ));
        assert!(matches!(
            cache.lookup_parts(first.config(), first.tx_id(), collision.canonical_bytes()),
            Err(ExecutionError::TransactionIdCollision)
        ));
        assert!(matches!(
            cache.promote_verified(collision),
            Err(ExecutionError::TransactionIdCollision)
        ));
        let mut other_config = first.config();
        other_config.epoch += 1;
        assert!(
            cache
                .lookup_parts(other_config, first.tx_id(), first.canonical_bytes())
                .expect("lookup in another execution domain")
                .is_none()
        );
        assert_eq!(cache.usage().entries, 1);
    }

    fn forged_verified(canonical_bytes: Vec<u8>, memo: Vec<u8>) -> Arc<VerifiedTransaction> {
        let sender = Address32::new([0x31; 32]);
        let recipient = Address32::new([0x32; 32]);
        Arc::new(VerifiedTransaction {
            config: ExecutionConfig {
                chain_id: ChainId::new([0x11; 32]),
                genesis_hash: Hash32::new([0x22; 32]),
                epoch: 1,
                max_tx_bytes: 4_096,
                max_memo_bytes: 128,
                max_transactions_per_block: 128,
                max_block_bytes: 1_000_000,
                max_tx_lifetime_blocks: 20,
            },
            canonical_bytes: Arc::from(canonical_bytes),
            transaction: Arc::new(SignedTransfer {
                unsigned: UnsignedTransfer {
                    chain_id: ChainId::new([0x11; 32]),
                    sender_public_key: Ed25519PublicKey::new([0x33; 32]),
                    recipient,
                    amount: Amount::new(1),
                    nonce: Nonce::new(0),
                    valid_until_height: 10,
                    memo,
                },
                signature: Ed25519Signature::new([0x34; 64]),
            }),
            tx_id: TxId::new([0x35; 32]),
            sender,
            access: AccessSet::transfer(sender, recipient),
        })
    }
}
