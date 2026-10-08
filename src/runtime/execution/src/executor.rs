//! Prepared block validation, deterministic conflict waves, and proposal packing.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    mem::size_of,
    sync::Arc,
};

use borsh::to_vec;
use crypto::{block_id, execution_result_digest_parts, tx_root};
use types::{
    Address32, Balance, BlockBody, BlockHeader, BlockId, ChangedAccount, EXECUTION_SUCCESS,
    FullBlock, Nonce, SignedTransfer, TxId, Validate,
};

use crate::{
    AccountState, BatchVerifier, CandidateBatchLimits, ExecutedBlock, ExecutedTransaction,
    ExecutionConfig, ExecutionError, ExecutionPool, ParentState, StateSnapshot, StateView,
    VerifiedTransaction,
};

const PROPOSAL_OVERSCAN_FACTOR: usize = 4;

/// Parent-independent admission index. Snapshots share immutable tree nodes;
/// they retain only bounded transaction IDs, never additional transaction bodies.
pub type ProposalIndex = im::OrdMap<Address32, im::OrdSet<(Nonce, TxId)>>;

/// Persistent admission snapshot; cloning does not walk retained transactions.
pub type ProposalCandidates = im::OrdMap<TxId, Arc<VerifiedTransaction>>;

/// Applies account updates using the caller's existing execution budget.
///
/// # Errors
/// Returns a state-storage, hashing or worker failure without changing the parent.
pub fn apply_state_updates_with_pool(
    parent: &StateSnapshot,
    updates: &BTreeMap<Address32, AccountState>,
    pool: &ExecutionPool,
) -> Result<StateSnapshot, ExecutionError> {
    let workers = pool.worker_count();
    let plan = parent.plan_update(
        updates,
        if workers == 1 {
            1
        } else {
            workers.saturating_mul(2)
        },
    );
    let jobs = plan.jobs();
    let results = if jobs.len() <= 1 {
        jobs.into_iter()
            .map(state_tree::StateUpdateJob::execute)
            .collect()
    } else {
        pool.map_ordered(jobs, state_tree::StateUpdateJob::execute)?
    };
    Ok(plan.finish(results)?)
}

/// A block whose cheap projections and transaction signatures were checked once.
///
/// The capability is bound to an exact execution configuration and to the
/// reusable pool owned by the verifier which minted it. Fields remain private
/// to this module, which also owns every block preparation entry point.
#[derive(Clone, Debug)]
pub struct PreparedBlock {
    config: ExecutionConfig,
    block_id: BlockId,
    block: Arc<FullBlock>,
    canonical_block_bytes: Arc<[u8]>,
    transactions: Arc<[Arc<VerifiedTransaction>]>,
    pool: ExecutionPool,
}

impl PartialEq for PreparedBlock {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.block_id == other.block_id
            && self.block == other.block
            && self.canonical_block_bytes == other.canonical_block_bytes
            && self.transactions == other.transactions
    }
}

impl Eq for PreparedBlock {}

impl PreparedBlock {
    #[must_use]
    pub const fn config(&self) -> ExecutionConfig {
        self.config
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
    pub fn transactions(&self) -> &[Arc<VerifiedTransaction>] {
        &self.transactions
    }

    #[must_use]
    pub fn canonical_block_bytes(&self) -> Arc<[u8]> {
        Arc::clone(&self.canonical_block_bytes)
    }

    /// Conservative retained heap charge, including shared transaction tokens.
    #[must_use]
    pub fn retained_cache_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(size_of::<FullBlock>())
            .saturating_add(self.canonical_block_bytes.len())
            .saturating_add(
                self.block
                    .body
                    .0
                    .capacity()
                    .saturating_mul(size_of::<SignedTransfer>()),
            )
            .saturating_add(
                self.block
                    .body
                    .0
                    .iter()
                    .map(|tx| tx.unsigned.memo.capacity())
                    .fold(0, usize::saturating_add),
            )
            .saturating_add(
                self.transactions
                    .len()
                    .saturating_mul(size_of::<Arc<VerifiedTransaction>>()),
            )
            .saturating_add(
                self.transactions
                    .iter()
                    .map(|tx| tx.retained_cache_bytes())
                    .fold(0, usize::saturating_add),
            )
            .saturating_add(size_of::<[usize; 8]>())
    }
}

/// Projects and verifies a full block exactly once.
///
/// # Errors
/// Returns a structural, domain, duplicate, root, signature, or block-ID error.
pub fn prepare_block(
    config: ExecutionConfig,
    parent: &ParentState,
    claimed_block_id: BlockId,
    block: FullBlock,
    verifier: &BatchVerifier,
) -> Result<PreparedBlock, ExecutionError> {
    let config = config.validate()?;
    validate_header_domain(config, parent, &block.header)?;
    prepare_block_content(config, claimed_block_id, block, verifier)
}

/// Checks block content without requiring its execution parent to be resident.
/// Parent linkage and the resulting state root are still checked at execution.
///
/// # Errors
/// Returns a domain, size, structure, signature, duplicate, root or identity error.
pub fn prepare_block_content(
    config: ExecutionConfig,
    claimed_block_id: BlockId,
    block: FullBlock,
    verifier: &BatchVerifier,
) -> Result<PreparedBlock, ExecutionError> {
    prepare_content(config, claimed_block_id, block, None, verifier)
}

/// Verifies shared canonical content, retaining its encoding for later delivery.
/// Parent linkage and post-state remain execution-time checks.
///
/// # Errors
/// Returns a decoding, domain, size, signature, root or identity error.
pub fn prepare_canonical_block(
    config: ExecutionConfig,
    claimed_block_id: BlockId,
    canonical: Arc<[u8]>,
    verifier: &BatchVerifier,
) -> Result<PreparedBlock, ExecutionError> {
    let config = config.validate()?;
    let block = types::strict_decode(&canonical, config.max_block_bytes as usize)
        .map_err(|_| ExecutionError::Encoding)?;
    prepare_content(config, claimed_block_id, block, Some(canonical), verifier)
}

fn prepare_content(
    config: ExecutionConfig,
    claimed_block_id: BlockId,
    block: FullBlock,
    canonical: Option<Arc<[u8]>>,
    verifier: &BatchVerifier,
) -> Result<PreparedBlock, ExecutionError> {
    let config = config.validate()?;
    validate_block_shape(&block)?;
    if block.header.chain_id != config.chain_id
        || block.header.genesis_hash != config.genesis_hash
        || block.header.epoch != config.epoch
    {
        return Err(ExecutionError::BlockProjection);
    }
    validate_declared_block_size(config, &block.header, &block.body)?;
    for transaction in &block.body.0 {
        validate_transaction_lifetime(config, block.header.height, transaction)?;
    }
    let computed = block_id(&block.header)?;
    if computed != claimed_block_id {
        return Err(ExecutionError::BlockIdMismatch);
    }
    let body_offset = usize::try_from(types::CANONICAL_BLOCK_HEADER_BYTES)
        .map_err(|_| ExecutionError::BlockLimit)?
        + size_of::<u32>();
    let canonical_transactions = canonical
        .as_ref()
        .map(|bytes| bytes.get(body_offset..).ok_or(ExecutionError::Encoding))
        .transpose()?;
    let prepared_transactions =
        BatchVerifier::prepare_typed_batch(config, &block.body.0, canonical_transactions)?;
    validate_prepared_block_size(
        config,
        &block.header,
        prepared_transactions.canonical_body_bytes(),
    )?;
    let mut unique = BTreeSet::new();
    for transaction_id in prepared_transactions.transaction_ids() {
        if !unique.insert(*transaction_id) {
            return Err(ExecutionError::DuplicateTransactionId);
        }
    }
    if tx_root(prepared_transactions.transaction_ids())? != block.header.tx_root {
        return Err(ExecutionError::TransactionRootMismatch);
    }
    let verified_transactions = verifier.verify_prepared_typed_batch(prepared_transactions)?;
    let canonical_block_bytes = match canonical {
        Some(bytes) => bytes,
        None => canonical_full_block_bytes(&block, &verified_transactions)?,
    };
    Ok(PreparedBlock {
        config,
        block_id: computed,
        block: Arc::new(block),
        canonical_block_bytes,
        transactions: Arc::from(verified_transactions),
        pool: verifier.execution_pool(),
    })
}

/// Replays and validates a full peer block using a caller-owned verification cache.
///
/// # Errors
/// Returns the first deterministic validity failure; the parent is immutable.
pub fn execute_and_validate_block_with_verifier(
    config: ExecutionConfig,
    parent: &ParentState,
    claimed_block_id: BlockId,
    block: FullBlock,
    verifier: &BatchVerifier,
) -> Result<ExecutedBlock, ExecutionError> {
    let prepared = prepare_block(config, parent, claimed_block_id, block, verifier)?;
    execute_prepared_block(config, parent, &prepared)
}

/// Executes a prepared block in deterministic conflict waves.
///
/// # Errors
/// Returns the first failing dependency wave; ties within that wave use the
/// lowest body index. Projection checks run before execution.
pub fn execute_prepared_block(
    config: ExecutionConfig,
    parent: &ParentState,
    prepared: &PreparedBlock,
) -> Result<ExecutedBlock, ExecutionError> {
    execute_prepared_block_with_pool(config, parent, prepared, &prepared.pool)
}

/// Worker-count-controlled variant used by deterministic comparison tests.
///
/// # Errors
/// Returns the first failing dependency wave; ties within that wave use the
/// lowest body index.
#[cfg(test)]
pub(crate) fn execute_prepared_block_with_workers(
    config: ExecutionConfig,
    parent: &ParentState,
    prepared: &PreparedBlock,
    workers: usize,
) -> Result<ExecutedBlock, ExecutionError> {
    let pool = ExecutionPool::new(workers);
    execute_prepared_block_with_pool(config, parent, prepared, &pool)
}

/// Executes a prepared block on an explicitly reusable fixed worker pool.
///
/// # Errors
/// Returns a configuration mismatch, projection error, the first failing
/// dependency wave, or a final state-root mismatch.
fn execute_prepared_block_with_pool(
    config: ExecutionConfig,
    parent: &ParentState,
    prepared: &PreparedBlock,
    pool: &ExecutionPool,
) -> Result<ExecutedBlock, ExecutionError> {
    let config = config.validate()?;
    if prepared.config != config {
        return Err(ExecutionError::CapabilityConfigMismatch);
    }
    let block = prepared.block();
    validate_header_domain(config, parent, &block.header)?;

    let waves = dependency_waves(prepared.transactions());
    let addresses = prepared
        .transactions()
        .iter()
        .flat_map(|transaction| transaction.access_set().iter())
        .collect::<Vec<_>>();
    let mut accounts = ExecutionAccounts::new(&parent.state, addresses)?;
    let mut completed = vec![None; prepared.transactions().len()];
    for wave in waves {
        let view = accounts.view.clone();
        let results = execute_wave(pool, view, prepared.transactions(), &wave)?;
        for (index, transaction, updates) in results {
            accounts.apply(updates);
            completed[index] = Some(transaction);
        }
    }

    let changes = accounts.updates();
    let post_state = apply_state_updates_with_pool(&parent.state, &changes, pool)?;
    if post_state.root() != block.header.state_root {
        return Err(ExecutionError::StateRootMismatch);
    }
    let transactions = completed
        .into_iter()
        .map(|transaction| transaction.ok_or(ExecutionError::WorkerPanicked))
        .collect::<Result<Vec<_>, _>>()?;
    let account_updates = changes
        .iter()
        .map(|(address, account)| ChangedAccount {
            address: *address,
            balance: account.balance,
            next_nonce: account.next_nonce,
        })
        .collect();
    ExecutedBlock::new(
        prepared.block_id(),
        Arc::clone(&prepared.block),
        Arc::clone(&prepared.canonical_block_bytes),
        post_state,
        account_updates,
        transactions,
    )
}

#[cfg(test)]
pub(crate) fn execute_prepared_block_serial_for_test(
    config: ExecutionConfig,
    parent: &ParentState,
    prepared: &PreparedBlock,
) -> Result<ExecutedBlock, ExecutionError> {
    let config = config.validate()?;
    if prepared.config != config {
        return Err(ExecutionError::CapabilityConfigMismatch);
    }
    let block = prepared.block();
    validate_header_domain(config, parent, &block.header)?;
    let mut overlay = StateOverlay::new(&parent.state);
    let mut transactions = Vec::with_capacity(prepared.transactions().len());
    for prepared_transaction in prepared.transactions() {
        let (executed, updates) = execute_one(&overlay, prepared_transaction)?;
        overlay.apply(updates);
        transactions.push(executed);
    }
    let account_updates = overlay.changed_accounts();
    let post_state = parent.state.apply_batch(overlay.into_updates())?;
    if post_state.root() != block.header.state_root {
        return Err(ExecutionError::StateRootMismatch);
    }
    ExecutedBlock::new(
        prepared.block_id(),
        Arc::clone(&prepared.block),
        Arc::clone(&prepared.canonical_block_bytes),
        post_state,
        account_updates,
        transactions,
    )
}

/// Builds a non-empty block from raw candidates.
///
/// # Errors
/// Returns a verification, execution, encoding, or configured-limit failure.
pub fn build_block<I>(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: I,
    requested_max_transactions: u32,
    requested_max_block_bytes: u32,
) -> Result<ExecutedBlock, ExecutionError>
where
    I: IntoIterator<Item = SignedTransfer>,
{
    let limits = proposal_candidate_limits(
        config,
        requested_max_transactions,
        requested_max_block_bytes,
    )?;
    let verifier = BatchVerifier::for_current_machine(limits.max_items);
    let verified_transactions = verifier.verify_typed_candidates(config, candidates, limits)?;
    build_block_from_verified_with_pool(
        config,
        parent,
        verified_transactions,
        requested_max_transactions,
        requested_max_block_bytes,
        &verifier.execution_pool(),
    )
}

/// Builds a non-empty block from verified tokens using a caller-owned reusable
/// execution pool for deterministic conflict waves.
///
/// # Errors
/// Returns an execution, encoding, or configured-limit failure.
pub fn build_block_from_verified_with_pool<I>(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: I,
    requested_max_transactions: u32,
    requested_max_block_bytes: u32,
    pool: &ExecutionPool,
) -> Result<ExecutedBlock, ExecutionError>
where
    I: IntoIterator<Item = Arc<VerifiedTransaction>>,
{
    build_block_from_verified_with_empty_policy_and_pool(
        config,
        parent,
        candidates,
        (requested_max_transactions, requested_max_block_bytes),
        false,
        pool,
    )
}

/// Builds a block from verified admission tokens and permits an empty body.
///
/// # Errors
/// Returns a capability mismatch, execution, encoding, or configured-limit failure.
pub fn build_block_from_verified_allowing_empty<I>(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: I,
    requested_max_transactions: u32,
    requested_max_block_bytes: u32,
) -> Result<ExecutedBlock, ExecutionError>
where
    I: IntoIterator<Item = Arc<VerifiedTransaction>>,
{
    let pool = ExecutionPool::global();
    build_block_from_verified_with_empty_policy_and_pool(
        config,
        parent,
        candidates,
        (requested_max_transactions, requested_max_block_bytes),
        true,
        &pool,
    )
}

/// Builds a block from verified tokens, permits an empty body and reuses a
/// caller-owned execution pool.
///
/// # Errors
/// Returns a capability mismatch, execution, encoding, or configured-limit failure.
pub fn build_block_from_verified_allowing_empty_with_pool<I>(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: I,
    requested_max_transactions: u32,
    requested_max_block_bytes: u32,
    pool: &ExecutionPool,
) -> Result<ExecutedBlock, ExecutionError>
where
    I: IntoIterator<Item = Arc<VerifiedTransaction>>,
{
    build_block_from_verified_with_empty_policy_and_pool(
        config,
        parent,
        candidates,
        (requested_max_transactions, requested_max_block_bytes),
        true,
        pool,
    )
}

/// Builds from persistent candidate and sender/nonce snapshots.
/// Only candidates at executable nonces are inspected; nonces and balances are
/// always read from the supplied parent, including when building a fork.
///
/// # Errors
/// Returns a capability mismatch, execution, encoding, or configured-limit failure.
pub fn build_block_from_indexed_verified_with_pool(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: &ProposalCandidates,
    limits: (u32, u32),
    allow_empty: bool,
    pool: &ExecutionPool,
    index: &ProposalIndex,
) -> Result<ExecutedBlock, ExecutionError> {
    execute_proposal_candidates(config, parent, candidates, limits, allow_empty, pool, index)
}

fn build_block_from_verified_with_empty_policy_and_pool<I>(
    config: ExecutionConfig,
    parent: &ParentState,
    candidates: I,
    limits: (u32, u32),
    allow_empty: bool,
    pool: &ExecutionPool,
) -> Result<ExecutedBlock, ExecutionError>
where
    I: IntoIterator<Item = Arc<VerifiedTransaction>>,
{
    let config = config.validate()?;
    let (requested_max_transactions, requested_max_block_bytes) = limits;
    if requested_max_transactions == 0 || requested_max_block_bytes == 0 {
        return Err(ExecutionError::BlockLimit);
    }
    let height = parent
        .height
        .checked_add(1)
        .ok_or(ExecutionError::HeightOverflow)?;

    let mut by_id = ProposalCandidates::new();
    for candidate in candidates {
        if candidate.config() != config {
            return Err(ExecutionError::CapabilityConfigMismatch);
        }
        let transaction = candidate.transaction();
        if transaction.unsigned.chain_id != config.chain_id
            || candidate.canonical_len() > config.max_tx_bytes as usize
            || validate_transaction_lifetime(config, height, transaction).is_err()
        {
            continue;
        }
        match by_id.entry(candidate.tx_id()) {
            im::ordmap::Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            im::ordmap::Entry::Occupied(entry) => {
                if entry.get().transaction() != candidate.transaction() {
                    return Err(ExecutionError::TransactionIdCollision);
                }
            }
        }
    }

    let mut index = ProposalIndex::new();
    for (tx_id, candidate) in &by_id {
        index
            .entry(candidate.sender())
            .or_default()
            .insert((candidate.transaction().unsigned.nonce, *tx_id));
    }
    execute_proposal_candidates(config, parent, &by_id, limits, allow_empty, pool, &index)
}

fn execute_proposal_candidates(
    config: ExecutionConfig,
    parent: &ParentState,
    by_id: &ProposalCandidates,
    limits: (u32, u32),
    allow_empty: bool,
    pool: &ExecutionPool,
    index: &ProposalIndex,
) -> Result<ExecutedBlock, ExecutionError> {
    let config = config.validate()?;
    if limits.0 == 0 || limits.1 == 0 {
        return Err(ExecutionError::BlockLimit);
    }
    let count_limit = limits.0.min(config.max_transactions_per_block) as usize;
    let byte_limit = limits.1.min(config.max_block_bytes) as usize;
    let height = parent
        .height
        .checked_add(1)
        .ok_or(ExecutionError::HeightOverflow)?;
    let header_bytes = usize::try_from(types::CANONICAL_BLOCK_HEADER_BYTES)
        .map_err(|_| ExecutionError::BlockLimit)?;
    let mut body_bytes = size_of::<u32>();
    let mut body = Vec::new();
    let mut transaction_ids = Vec::new();
    let mut transactions = Vec::new();
    let mut selected = Vec::new();

    // Admission maintains nonce and TxId ordering once. The per-parent overlay
    // chooses only the current nonce; future and consumed nonces are not rebuilt.
    let mut accounts = ExecutionAccounts::new(&parent.state, index.keys().copied().collect())?;

    let mut ready = BTreeSet::new();
    let mut ready_by_sender = HashMap::with_capacity(accounts.addresses.len());
    let mut ineligible = BTreeSet::new();
    for sender in &accounts.addresses {
        refresh_ready_candidate(
            *sender,
            &accounts.view,
            by_id,
            (config, height),
            index,
            &ineligible,
            &mut ready,
            &mut ready_by_sender,
        )?;
    }

    while body.len() < count_limit && !ready.is_empty() {
        // Index conflicts once per ready cohort. Re-scanning all ready senders
        // after each hot-recipient transaction would be quadratic.
        let cohort = ready
            .iter()
            .map(|id| {
                by_id
                    .get(id)
                    .cloned()
                    .ok_or(ExecutionError::TransactionValidation(
                        "selected candidate disappeared",
                    ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut affected_senders = BTreeSet::new();
        for wave in dependency_waves(&cohort) {
            let mut selected_indexes = Vec::new();
            for index in wave {
                if body.len() + selected_indexes.len() == count_limit {
                    break;
                }
                let candidate = &cohort[index];
                let next_id = candidate.tx_id();
                ready.remove(&next_id);
                ready_by_sender.remove(&candidate.sender());
                affected_senders.insert(candidate.sender());
                // Earlier conflicting waves may have changed this account.
                // Nonces and newly funded senders are refreshed after the cohort.
                if !is_currently_executable(
                    &accounts.view,
                    candidate,
                    accounts.view.try_account(candidate.sender())?,
                )? {
                    continue;
                }
                let proposed = body_bytes.checked_add(candidate.canonical_len());
                let fits = proposed
                    .and_then(|bytes| header_bytes.checked_add(bytes))
                    .is_some_and(|bytes| bytes <= byte_limit);
                if !fits {
                    ineligible.insert(next_id);
                    continue;
                }
                body_bytes = proposed.expect("checked block size");
                selected_indexes.push(index);
            }
            if !selected_indexes.is_empty() {
                accounts.include(
                    selected_indexes
                        .iter()
                        .filter_map(|&index| {
                            let candidate = &cohort[index];
                            let recipient = candidate.transaction().unsigned.recipient;
                            (recipient != candidate.sender()).then_some(recipient)
                        })
                        .collect(),
                )?;
                let executed_wave =
                    execute_wave(pool, accounts.view.clone(), &cohort, &selected_indexes)?;
                for (candidate_index, executed, updates) in executed_wave {
                    let candidate = &cohort[candidate_index];
                    let recipient = candidate.transaction().unsigned.recipient;
                    accounts.apply(updates);
                    transaction_ids.push(candidate.tx_id());
                    transactions.push(executed);
                    body.push(candidate.transaction().clone());
                    selected.push(Arc::clone(candidate));
                    if index.contains_key(&recipient) {
                        affected_senders.insert(recipient);
                    }
                }
            }
            if body.len() == count_limit {
                break;
            }
        }
        if body.len() == count_limit {
            break;
        }
        for sender in affected_senders {
            refresh_ready_candidate(
                sender,
                &accounts.view,
                by_id,
                (config, height),
                index,
                &ineligible,
                &mut ready,
                &mut ready_by_sender,
            )?;
        }
    }
    if body.is_empty() && !allow_empty {
        return Err(ExecutionError::NoExecutableTransactions);
    }
    let changes = accounts.updates();
    let account_updates = changes
        .iter()
        .map(|(address, state)| ChangedAccount {
            address: *address,
            balance: state.balance,
            next_nonce: state.next_nonce,
        })
        .collect();
    let post_state = apply_state_updates_with_pool(&parent.state, &changes, pool)?;
    let body = BlockBody(body);
    let header = BlockHeader {
        chain_id: config.chain_id,
        genesis_hash: config.genesis_hash,
        epoch: config.epoch,
        height,
        parent_block_id: parent.block_id,
        tx_count: u32::try_from(body.0.len()).map_err(|_| ExecutionError::BlockLimit)?,
        tx_root: tx_root(&transaction_ids)?,
        state_root: post_state.root(),
        body_bytes: u32::try_from(body_bytes).map_err(|_| ExecutionError::BlockLimit)?,
    };
    if header_bytes
        .checked_add(body_bytes)
        .ok_or(ExecutionError::BlockLimit)?
        > byte_limit
    {
        return Err(ExecutionError::BlockLimit);
    }
    let id = block_id(&header)?;
    let block = Arc::new(FullBlock { header, body });
    let canonical_block_bytes = canonical_full_block_bytes(&block, &selected)?;
    ExecutedBlock::new(
        id,
        block,
        canonical_block_bytes,
        post_state,
        account_updates,
        transactions,
    )
}

fn proposal_candidate_limits(
    config: ExecutionConfig,
    requested_max_transactions: u32,
    requested_max_block_bytes: u32,
) -> Result<CandidateBatchLimits, ExecutionError> {
    let config = config.validate()?;
    if requested_max_transactions == 0 || requested_max_block_bytes == 0 {
        return Err(ExecutionError::BlockLimit);
    }
    let block_items = requested_max_transactions.min(config.max_transactions_per_block) as usize;
    let block_bytes = requested_max_block_bytes.min(config.max_block_bytes) as usize;
    Ok(CandidateBatchLimits::new(
        block_items.saturating_mul(PROPOSAL_OVERSCAN_FACTOR),
        block_bytes.saturating_mul(PROPOSAL_OVERSCAN_FACTOR),
    ))
}

#[cfg(test)]
#[derive(Debug)]
struct StateOverlay<'a> {
    base: &'a StateSnapshot,
    changes: BTreeMap<Address32, AccountState>,
}

#[cfg(test)]
impl<'a> StateOverlay<'a> {
    fn new(base: &'a StateSnapshot) -> Self {
        Self {
            base,
            changes: BTreeMap::new(),
        }
    }

    fn apply<I>(&mut self, updates: I)
    where
        I: IntoIterator<Item = (Address32, AccountState)>,
    {
        self.changes.extend(updates);
    }

    fn changed_accounts(&self) -> Vec<ChangedAccount> {
        self.changes
            .iter()
            .map(|(address, state)| ChangedAccount {
                address: *address,
                balance: state.balance,
                next_nonce: state.next_nonce,
            })
            .collect()
    }

    fn into_updates(self) -> Vec<(Address32, AccountState)> {
        self.changes.into_iter().collect()
    }
}

#[cfg(test)]
impl StateView for StateOverlay<'_> {
    fn account(&self, address: Address32) -> AccountState {
        self.changes
            .get(&address)
            .copied()
            .unwrap_or_else(|| self.base.account(address))
    }
}

#[derive(Clone, Debug)]
struct IndexedExecutionView {
    base: StateSnapshot,
    indexes: Arc<HashMap<Address32, usize>>,
    accounts: Arc<Vec<AccountState>>,
}

// Every accessed account has one slot for the whole execution. Workers only
// borrow immutable waves; their views are released before applying the deltas.
struct ExecutionAccounts {
    view: IndexedExecutionView,
    addresses: Vec<Address32>,
    changed: Vec<bool>,
}

impl ExecutionAccounts {
    fn new(parent: &StateSnapshot, mut addresses: Vec<Address32>) -> Result<Self, ExecutionError> {
        addresses.sort_unstable();
        addresses.dedup();
        let accounts = Arc::new(parent.try_accounts(&addresses)?);
        let indexes = Arc::new(
            addresses
                .iter()
                .copied()
                .enumerate()
                .map(|(index, address)| (address, index))
                .collect(),
        );
        Ok(Self {
            changed: vec![false; addresses.len()],
            addresses,
            view: IndexedExecutionView {
                base: parent.clone(),
                indexes,
                accounts,
            },
        })
    }

    // Proposals add only selected recipients, rather than loading the ready window.
    fn include(&mut self, mut addresses: Vec<Address32>) -> Result<(), ExecutionError> {
        addresses.retain(|address| !self.view.indexes.contains_key(address));
        if addresses.is_empty() {
            return Ok(());
        }
        addresses.sort_unstable();
        addresses.dedup();
        let states = self.view.base.try_accounts(&addresses)?;
        let indexes =
            Arc::get_mut(&mut self.view.indexes).expect("execution wave released its account view");
        let accounts = Arc::get_mut(&mut self.view.accounts)
            .expect("execution wave released its account view");
        for (address, state) in addresses.into_iter().zip(states) {
            indexes.insert(address, accounts.len());
            self.addresses.push(address);
            accounts.push(state);
            self.changed.push(false);
        }
        Ok(())
    }

    fn apply(&mut self, updates: AccountDelta) {
        let accounts = Arc::get_mut(&mut self.view.accounts)
            .expect("execution wave released its account view");
        for (address, account) in updates {
            let index = self.view.indexes[&address];
            accounts[index] = account;
            self.changed[index] = true;
        }
    }

    fn updates(&self) -> BTreeMap<Address32, AccountState> {
        self.addresses
            .iter()
            .enumerate()
            .filter_map(|(index, address)| {
                self.changed[index].then_some((*address, self.view.accounts[index]))
            })
            .collect()
    }
}

impl StateView for IndexedExecutionView {
    fn account(&self, address: Address32) -> AccountState {
        self.try_account(address)
            .expect("local execution state storage failed")
    }

    fn try_account(&self, address: Address32) -> Result<AccountState, state_tree::StateError> {
        self.indexes.get(&address).map_or_else(
            || self.base.try_account(address),
            |index| Ok(self.accounts[*index]),
        )
    }
}

fn dependency_waves(transactions: &[Arc<VerifiedTransaction>]) -> Vec<Vec<usize>> {
    // Body order determines the waves; this index is never iterated.
    let mut last_wave = HashMap::<Address32, usize>::new();
    let mut waves = Vec::<Vec<usize>>::new();
    for (index, transaction) in transactions.iter().enumerate() {
        let wave = transaction
            .access_set()
            .iter()
            .filter_map(|address| last_wave.get(&address).copied())
            .max()
            .map_or(0, |previous| previous + 1);
        if waves.len() <= wave {
            waves.resize_with(wave + 1, Vec::new);
        }
        waves[wave].push(index);
        for address in transaction.access_set().iter() {
            last_wave.insert(address, wave);
        }
    }
    waves
}

fn execute_wave(
    pool: &ExecutionPool,
    state: impl StateView + Send + Sync + 'static,
    transactions: &[Arc<VerifiedTransaction>],
    indexes: &[usize],
) -> Result<Vec<IndexedExecution>, ExecutionError> {
    // Tiny independent waves cost less than a worker handoff. Keep cryptographic
    // verification on its own batching policy; this path only executes transfers.
    if indexes.len() <= 256 || pool.worker_count() == 1 {
        return indexes
            .iter()
            .map(|&index| {
                let (transaction, updates) = execute_one(&state, &transactions[index])?;
                Ok((index, transaction, updates))
            })
            .collect();
    }
    let state = Arc::new(state);
    let inputs = indexes
        .iter()
        .map(|index| (*index, Arc::clone(&transactions[*index])))
        .collect();
    let completed = pool.map_ordered(inputs, move |(index, transaction)| {
        (index, execute_one(state.as_ref(), &transaction))
    })?;
    completed
        .into_iter()
        .map(|(index, result)| {
            let (transaction, updates) = result?;
            Ok((index, transaction, updates))
        })
        .collect()
}

struct AccountDelta {
    accounts: [(Address32, AccountState); 2],
    len: usize,
}

impl IntoIterator for AccountDelta {
    type Item = (Address32, AccountState);
    type IntoIter = std::iter::Take<std::array::IntoIter<Self::Item, 2>>;

    fn into_iter(self) -> Self::IntoIter {
        self.accounts.into_iter().take(self.len)
    }
}
type IndexedExecution = (usize, ExecutedTransaction, AccountDelta);

fn execute_one(
    state: &impl StateView,
    prepared: &VerifiedTransaction,
) -> Result<(ExecutedTransaction, AccountDelta), ExecutionError> {
    let unsigned = &prepared.transaction().unsigned;
    let sender_before = state.try_account(prepared.sender())?;
    if sender_before.next_nonce != unsigned.nonce {
        return Err(ExecutionError::InvalidNonce);
    }
    if sender_before.balance.0 < unsigned.amount.0 {
        return Err(ExecutionError::InsufficientBalance);
    }
    let next_nonce = Nonce(
        sender_before
            .next_nonce
            .0
            .checked_add(1)
            .ok_or(ExecutionError::ArithmeticOverflow)?,
    );
    let mut changed = AccountDelta {
        accounts: [(prepared.sender(), sender_before); 2],
        len: 1,
    };
    if prepared.sender() == unsigned.recipient {
        changed.accounts[0] = (
            prepared.sender(),
            AccountState {
                balance: sender_before.balance,
                next_nonce,
            },
        );
    } else {
        let recipient_before = state.try_account(unsigned.recipient)?;
        changed.accounts[0] = (
            prepared.sender(),
            AccountState {
                balance: Balance(
                    sender_before
                        .balance
                        .0
                        .checked_sub(unsigned.amount.0)
                        .ok_or(ExecutionError::ArithmeticOverflow)?,
                ),
                next_nonce,
            },
        );
        changed.accounts[1] = (
            unsigned.recipient,
            AccountState {
                balance: Balance(
                    recipient_before
                        .balance
                        .0
                        .checked_add(unsigned.amount.0)
                        .ok_or(ExecutionError::ArithmeticOverflow)?,
                ),
                next_nonce: recipient_before.next_nonce,
            },
        );
        changed.len = 2;
    }
    changed.accounts[..changed.len].sort_unstable_by_key(|(address, _)| *address);
    let result_accounts = changed.accounts.map(|(address, state)| ChangedAccount {
        address,
        balance: state.balance,
        next_nonce: state.next_nonce,
    });
    let result_digest = execution_result_digest_parts(
        prepared.tx_id(),
        EXECUTION_SUCCESS,
        &result_accounts[..changed.len],
    )?;
    Ok((
        ExecutedTransaction {
            tx_id: prepared.tx_id(),
            result_code: EXECUTION_SUCCESS,
            result_digest,
        },
        changed,
    ))
}

fn validate_transaction_lifetime(
    config: ExecutionConfig,
    candidate_height: u64,
    transaction: &SignedTransfer,
) -> Result<(), ExecutionError> {
    if candidate_height > transaction.unsigned.valid_until_height {
        return Err(ExecutionError::Expired);
    }
    let remaining = transaction
        .unsigned
        .valid_until_height
        .checked_sub(candidate_height)
        .and_then(|value| value.checked_add(1))
        .ok_or(ExecutionError::ArithmeticOverflow)?;
    if remaining > config.max_tx_lifetime_blocks {
        return Err(ExecutionError::LifetimeTooLong);
    }
    Ok(())
}

fn validate_header_domain(
    config: ExecutionConfig,
    parent: &ParentState,
    header: &BlockHeader,
) -> Result<(), ExecutionError> {
    let expected_height = parent
        .height
        .checked_add(1)
        .ok_or(ExecutionError::HeightOverflow)?;
    if header.chain_id != config.chain_id
        || header.genesis_hash != config.genesis_hash
        || header.epoch != config.epoch
        || header.height != expected_height
        || header.parent_block_id != parent.block_id
    {
        return Err(ExecutionError::BlockProjection);
    }
    Ok(())
}

fn validate_block_shape(block: &FullBlock) -> Result<(), ExecutionError> {
    block
        .header
        .validate()
        .map_err(|_| ExecutionError::BlockProjection)?;
    for transaction in &block.body.0 {
        transaction
            .validate()
            .map_err(|_| ExecutionError::BlockProjection)?;
    }
    if u32::try_from(block.body.0.len()).ok() != Some(block.header.tx_count) {
        return Err(ExecutionError::BlockProjection);
    }
    Ok(())
}

fn validate_declared_block_size(
    config: ExecutionConfig,
    header: &BlockHeader,
    body: &BlockBody,
) -> Result<(), ExecutionError> {
    let header_bytes = usize::try_from(types::CANONICAL_BLOCK_HEADER_BYTES)
        .map_err(|_| ExecutionError::BlockLimit)?;
    let declared_body_bytes = header.body_bytes as usize;
    if body.0.len() > config.max_transactions_per_block as usize
        || declared_body_bytes > config.max_block_bytes as usize
        || header_bytes
            .checked_add(declared_body_bytes)
            .ok_or(ExecutionError::BlockLimit)?
            > config.max_block_bytes as usize
    {
        return Err(ExecutionError::BlockLimit);
    }
    Ok(())
}

fn validate_prepared_block_size(
    config: ExecutionConfig,
    header: &BlockHeader,
    body_bytes: usize,
) -> Result<(), ExecutionError> {
    if u32::try_from(body_bytes).ok() != Some(header.body_bytes) {
        return Err(ExecutionError::BlockProjection);
    }
    let header_bytes = usize::try_from(types::CANONICAL_BLOCK_HEADER_BYTES)
        .map_err(|_| ExecutionError::BlockLimit)?;
    if header_bytes
        .checked_add(body_bytes)
        .ok_or(ExecutionError::BlockLimit)?
        > config.max_block_bytes as usize
    {
        return Err(ExecutionError::BlockLimit);
    }
    Ok(())
}

fn canonical_full_block_bytes(
    block: &FullBlock,
    transactions: &[Arc<VerifiedTransaction>],
) -> Result<Arc<[u8]>, ExecutionError> {
    if block.body.0.len() != transactions.len() {
        return Err(ExecutionError::BlockProjection);
    }
    let header = to_vec(&block.header).map_err(|_| ExecutionError::Encoding)?;
    let transaction_count =
        u32::try_from(transactions.len()).map_err(|_| ExecutionError::BlockLimit)?;
    let body_bytes = transactions
        .iter()
        .try_fold(size_of::<u32>(), |bytes, transaction| {
            bytes
                .checked_add(transaction.canonical_len())
                .ok_or(ExecutionError::BlockLimit)
        })?;
    if u32::try_from(body_bytes).ok() != Some(block.header.body_bytes) {
        return Err(ExecutionError::BlockProjection);
    }
    let capacity = header
        .len()
        .checked_add(body_bytes)
        .ok_or(ExecutionError::BlockLimit)?;
    let mut canonical = Vec::with_capacity(capacity);
    canonical.extend_from_slice(&header);
    canonical.extend_from_slice(&transaction_count.to_le_bytes());
    for transaction in transactions {
        canonical.extend_from_slice(transaction.canonical_bytes());
    }
    if canonical.len() != capacity {
        return Err(ExecutionError::Encoding);
    }
    Ok(Arc::from(canonical))
}

#[allow(clippy::too_many_arguments)]
fn refresh_ready_candidate(
    sender: Address32,
    state: &impl StateView,
    by_id: &ProposalCandidates,
    context: (ExecutionConfig, u64),
    index: &ProposalIndex,
    ineligible: &BTreeSet<TxId>,
    ready: &mut BTreeSet<TxId>,
    ready_by_sender: &mut HashMap<Address32, TxId>,
) -> Result<(), ExecutionError> {
    if let Some(previous) = ready_by_sender.remove(&sender) {
        ready.remove(&previous);
    }
    let sender_account = state.try_account(sender)?;
    let nonce = sender_account.next_nonce;
    let Some(alternatives) = index.get(&sender) else {
        return Ok(());
    };
    let mut candidate = None;
    for (_, tx_id) in alternatives.range((nonce, TxId::ZERO)..=(nonce, TxId([u8::MAX; 32]))) {
        if !ineligible.contains(tx_id)
            && let Some(value) = by_id.get(tx_id)
            && value.tx_id() == *tx_id
            && value.sender() == sender
            && proposal_candidate_valid(value, context)?
            && is_currently_executable(state, value, sender_account)?
        {
            candidate = Some(*tx_id);
            break;
        }
    }
    if let Some(tx_id) = candidate {
        ready.insert(tx_id);
        ready_by_sender.insert(sender, tx_id);
    }
    Ok(())
}

fn proposal_candidate_valid(
    candidate: &VerifiedTransaction,
    (config, height): (ExecutionConfig, u64),
) -> Result<bool, ExecutionError> {
    if candidate.config() != config {
        return Err(ExecutionError::CapabilityConfigMismatch);
    }
    Ok(candidate.transaction().unsigned.chain_id == config.chain_id
        && candidate.canonical_len() <= config.max_tx_bytes as usize
        && validate_transaction_lifetime(config, height, candidate.transaction()).is_ok())
}

fn is_currently_executable(
    state: &impl StateView,
    candidate: &VerifiedTransaction,
    sender: AccountState,
) -> Result<bool, ExecutionError> {
    let unsigned = &candidate.transaction().unsigned;
    if sender.next_nonce != unsigned.nonce || sender.balance.0 < unsigned.amount.0 {
        return Ok(false);
    }
    if candidate.sender() == unsigned.recipient {
        return Ok(sender.next_nonce.0.checked_add(1).is_some());
    }
    let recipient = state.try_account(unsigned.recipient)?;
    Ok(sender.next_nonce.0.checked_add(1).is_some()
        && sender.balance.0.checked_sub(unsigned.amount.0).is_some()
        && recipient.balance.0.checked_add(unsigned.amount.0).is_some())
}
