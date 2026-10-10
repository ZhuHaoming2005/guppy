#![forbid(unsafe_code)]
#![doc = "Narrow `SQLite` persistence for GUPPY's finalized batch data plane."]

mod commit;
mod ops;
mod schema;

pub use commit::CommitBatch;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use borsh::{BorshDeserialize, BorshSerialize, from_slice, to_vec};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, params_from_iter};
use thiserror::Error;
use types::{
    Address32, Balance, BlockId, ChangedAccount, FullBlock, Hash32, Nonce, TxId, Validate,
};

use crate::schema::SCHEMA;

/// Fixed maximum number of rows inspected by one recent-chain page query.
pub const RECENT_CHAIN_PAGE_SIZE: usize = 32;

/// Conservative response ownership charged for one compact chain block.
pub const RECENT_CHAIN_BLOCK_BYTES: usize = 1_024;

/// Conservative response ownership charged for one compact transaction spend.
pub const RECENT_CHAIN_SPEND_BYTES: usize = 512;

// Stay below SQLite's conservative cross-build variable limit. Keeping this
// local constant makes the write path independent of optional compile-time
// SQLite limits while still batching the common large-block case.
const MAX_SQL_PARAMETERS: usize = 900;
const ACCOUNT_PARAMETERS_PER_ROW: usize = 4;
const TX_INDEX_PARAMETERS_PER_ROW: usize = 5;
const ACCOUNT_ROWS_PER_STATEMENT: usize = MAX_SQL_PARAMETERS / ACCOUNT_PARAMETERS_PER_ROW;
const TX_INDEX_ROWS_PER_STATEMENT: usize = MAX_SQL_PARAMETERS / TX_INDEX_PARAMETERS_PER_ROW;
const BLOCK_PARAMETERS_PER_ROW: usize = 6;
const BLOCK_ROWS_PER_STATEMENT: usize = MAX_SQL_PARAMETERS / BLOCK_PARAMETERS_PER_ROW;
const BLOCK_STATEMENT_BYTES: usize = 1024 * 1024;

// Bound the recursive input before ORDER BY can retain block BLOBs in its sorter.
const BLOCK_ANCESTRY_QUERY: &str = "WITH RECURSIVE ancestry(
    block_id, height, parent_block_id, state_root, depth, total_bytes
) AS (
    SELECT block_id, height, parent_block_id, state_root, 0, length(block_bytes)
    FROM finalized_blocks
    WHERE block_id = ?1
      AND (?2 IS NULL OR block_id != ?2)
      AND length(block_bytes) <= ?4
    UNION ALL
    SELECT parent.block_id, parent.height, parent.parent_block_id,
           parent.state_root, ancestry.depth + 1,
           ancestry.total_bytes + length(parent.block_bytes)
    FROM ancestry
    JOIN finalized_blocks AS parent
      ON parent.block_id = ancestry.parent_block_id
    WHERE ancestry.depth + 1 < ?3
      AND (?2 IS NULL OR ancestry.parent_block_id != ?2)
      AND length(parent.block_bytes) <= ?4 - ancestry.total_bytes
)
SELECT length(finalized_blocks.block_bytes),
       ancestry.block_id, ancestry.height, ancestry.parent_block_id,
       ancestry.state_root, finalized_blocks.block_bytes
FROM ancestry
JOIN finalized_blocks ON finalized_blocks.block_id = ancestry.block_id
ORDER BY depth ASC";

/// Storage policy selected by the node run mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreMode {
    /// File-backed state used by the default operational mode.
    Default(PathBuf),
    /// Process-local state with ordinary `SQLite` checks enabled.
    Debug,
    /// Process-local state tuned for the benchmark data plane.
    Performance,
}

impl StoreMode {
    #[must_use]
    pub fn default_at(path: impl Into<PathBuf>) -> Self {
        Self::Default(path.into())
    }
}

/// The finalized execution cursor persisted by the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub height: u64,
    pub block_id: BlockId,
    pub state_root: Hash32,
}

/// Public finalized cursor advanced by one atomic delivery batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedCursor {
    pub head: Head,
    pub ledger_revision: u64,
    pub last_contiguous_slot: u64,
}

/// Initial public state installed once before regular blocks are committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialState {
    pub domain: StoreDomain,
    pub head: Head,
    pub accounts: Vec<ChangedAccount>,
}

/// Certificate storage for one finalized block.
///
/// A covering record lets prefix blocks in one atomic delivery batch share the
/// final block's raw decision evidence. Public reads resolve it exactly one hop
/// and continue to expose only the raw certificate bytes.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum FinalityRecord {
    /// Raw decision evidence carried by this block.
    Inline(Vec<u8>),
    /// Reference to the later inline record that covers this prefix block.
    Covering {
        anchor_height: u64,
        anchor_block_id: BlockId,
    },
}

/// Immutable chain identity bound to one mutable store at initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreDomain {
    pub genesis_hash: Hash32,
    pub genesis_block_id: BlockId,
}

/// One logical finalized delivery committed in a single `BEGIN IMMEDIATE`
/// transaction. `blocks` may be empty for a consensus no-op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedBatch {
    pub expected: FinalizedCursor,
    /// Number of logical delivery slots represented by this batch.
    pub delivered_slots: NonZeroU64,
    pub blocks: Vec<CommitBatch>,
}

/// One verified public execution snapshot installed at a certified checkpoint.
///
/// The snapshot replaces the complete account projection and advances the
/// public head/slot cursor in one transaction. It does not synthesize missing
/// blocks, transactions, certificates, or protocol-private state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointStateInstall {
    pub expected: FinalizedCursor,
    pub target: Head,
    pub last_contiguous_slot: u64,
    pub state: execution::StateSnapshot,
    pub snapshot: CheckpointSnapshotRecord,
    pub max_retained_snapshots: usize,
}

/// Canonical public execution-snapshot bytes and their indexed anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSnapshotRecord {
    pub snapshot_id: Hash32,
    pub anchor_block_id: BlockId,
    pub height: u64,
    pub state_root: Hash32,
    pub canonical_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAccount {
    pub address: Address32,
    pub balance: Balance,
    pub next_nonce: Nonce,
    pub updated_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    pub block_id: BlockId,
    pub height: u64,
    pub parent_block_id: BlockId,
    pub state_root: Hash32,
    pub block: FullBlock,
    pub certificate: Option<Vec<u8>>,
}

/// Minimum public transaction projection required by `/chain`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecentChainSpend {
    pub tx_id: TxId,
    pub sender: Address32,
    pub nonce: u64,
}

/// Compact finalized-block projection produced inside the store owner.
///
/// A recent-chain read decodes only one stored block row at a time, projects
/// it immediately, and drops the full block before advancing to the next row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentChainBlock {
    pub block_id: BlockId,
    pub height: u64,
    pub parent_block_id: BlockId,
    pub spends: Vec<RecentChainSpend>,
}

/// One item- and byte-bounded contiguous recent-chain page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentChainPage {
    pub blocks: Vec<RecentChainBlock>,
    /// Conservative bytes charged against the caller's remaining response budget.
    pub charged_bytes: usize,
}

impl std::ops::Deref for RecentChainPage {
    type Target = [RecentChainBlock];

    fn deref(&self) -> &Self::Target {
        &self.blocks
    }
}

/// Returns the conservative response charge for a compact block projection.
///
/// # Errors
/// Returns [`StoreError::IntegerRange`] when the charge cannot fit in `usize`.
pub fn recent_chain_block_charge(transaction_count: usize) -> Result<usize, StoreError> {
    transaction_count
        .checked_mul(RECENT_CHAIN_SPEND_BYTES)
        .and_then(|spend_bytes| RECENT_CHAIN_BLOCK_BYTES.checked_add(spend_bytes))
        .ok_or(StoreError::IntegerRange(
            "recent-chain block response charge",
        ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredTransaction {
    pub tx_id: TxId,
    pub block_id: BlockId,
    pub block_height: u64,
    pub position: u32,
    pub execution_result_code: u8,
    pub execution_result_digest: Hash32,
}

/// Compact containing-block projection used by on-demand receipt construction.
///
/// Full block bytes remain available through [`StoredBlock`] and recent-chain
/// reads, but the receipt lookup does not read or decode that large BLOB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFinalizedBlock {
    pub block_id: BlockId,
    pub height: u64,
    pub parent_block_id: BlockId,
    pub state_root: Hash32,
    pub certificate: Option<Vec<u8>>,
}

/// Compact transaction/finality projection read from one consistent `SQLite`
/// statement snapshot.
///
/// This intentionally trusts the execution-owned commit projection and atomic
/// store write. It is not a database-tamper-evidence reconstruction path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFinalizedTransaction {
    pub transaction: StoredTransaction,
    pub block: StoredFinalizedBlock,
    pub ledger_revision: u64,
}

/// One protocol-opaque update for the optional Default-mode host projection.
///
/// Host actions, ingress messages, and timers are outside this store. The
/// store neither interprets protocol keys nor couples them to block commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolStateMutation {
    Put { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

impl ProtocolStateMutation {
    #[must_use]
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// Complete protocol-private projection loaded before engine construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredProtocolState {
    pub lifecycle_generation: u64,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Executed public body retained for a private restart reference, not a vote log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolBlock {
    pub block_id: BlockId,
    pub height: u64,
    pub canonical_bytes: Arc<[u8]>,
}

/// Body insertions and reclamation share the private-state transaction.
#[derive(Clone, Debug, Default)]
pub struct ProtocolBlockUpdate {
    pub inserted: Vec<ProtocolBlock>,
    pub removed: Vec<BlockId>,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("checkpoint state read failed: {0}")]
    StateRead(String),
    #[error("SQLite store operation failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("canonical Borsh encoding failed")]
    Encoding,
    #[error("stored data is invalid: {0}")]
    Corrupt(&'static str),
    #[error("store head has not been initialized")]
    NotInitialized,
    #[error("store head is already initialized")]
    AlreadyInitialized,
    #[error("store chain domain does not match the configured genesis")]
    DomainMismatch,
    #[error("initial head must be the configured genesis block at height zero")]
    InvalidInitialDomain,
    #[error("current head does not match the commit's expected parent")]
    HeadMismatch,
    #[error("current ledger revision/slot does not match the finalized batch expectation")]
    FinalizedCursorMismatch,
    #[error("last contiguous slot overflowed")]
    LastContiguousSlotOverflow,
    #[error("ledger revision overflowed")]
    LedgerRevisionOverflow,
    #[error("checkpoint execution height or delivery slot moved backwards")]
    CheckpointRegression,
    #[error("checkpoint at the current height does not name the current public head")]
    CheckpointConflict,
    #[error("checkpoint delivery slot trails its execution height")]
    CheckpointSlotBehindHeight,
    #[error("checkpoint snapshot catalog limit and bytes must be non-zero")]
    InvalidCheckpointSnapshot,
    #[error("checkpoint snapshot record does not match the install target")]
    CheckpointSnapshotMismatch,
    #[error("one checkpoint snapshot identity resolved to different public data")]
    CheckpointSnapshotCollision,
    #[error(
        "finalized batch contains {blocks} blocks but advances only {delivered_slots} delivery slots"
    )]
    BlockCountExceedsDeliveredSlots { blocks: u64, delivered_slots: u64 },
    #[error("block height is not contiguous: expected {expected}, got {actual}")]
    HeightMismatch { expected: u64, actual: u64 },
    #[error("block header parent does not match the expected parent")]
    BlockParentMismatch,
    #[error("block expected-parent projection does not continue the finalized batch")]
    BlockExpectedParentMismatch,
    #[error("block expected-parent state root does not continue the finalized batch")]
    BlockStateRootMismatch,
    #[error("a commit batch repeats a transaction ID")]
    DuplicateTransactionId,
    #[error("invalid finality record: {0}")]
    InvalidFinalityRecord(&'static str),
    #[error("account updates must be strictly address-ascending")]
    AccountOrder,
    #[error("{0} cannot be represented by the SQLite schema")]
    IntegerRange(&'static str),
    #[error("head height overflowed")]
    HeightOverflow,
    #[error("protocol-state lifecycle generation must be non-zero")]
    InvalidProtocolStateDomain,
    #[error("protocol-state mutations must have non-empty, strictly ascending keys")]
    ProtocolStateOrder,
    #[error("protocol-state lifecycle generation moved backwards")]
    ProtocolStateGenerationRegression,
}

/// Single-connection store intended to be owned by the ledger worker.
pub struct Store {
    connection: Connection,
    mode: StoreMode,
}

struct PreparedFinalizedBatch {
    blocks: Vec<PreparedCommit>,
    account_updates: Vec<PreparedAccountUpdate>,
}

impl PreparedFinalizedBatch {
    fn new(batch: &FinalizedBatch) -> Result<Self, StoreError> {
        let block_count = u64::try_from(batch.blocks.len())
            .map_err(|_| StoreError::IntegerRange("finalized batch block count"))?;
        if block_count > batch.delivered_slots.get() {
            return Err(StoreError::BlockCountExceedsDeliveredSlots {
                blocks: block_count,
                delivered_slots: batch.delivered_slots.get(),
            });
        }
        validate_finality_records(&batch.blocks)?;
        let blocks = batch
            .blocks
            .iter()
            .map(PreparedCommit::new)
            .collect::<Result<Vec<_>, _>>()?;
        let account_updates =
            if let ([block], [prepared]) = (batch.blocks.as_slice(), blocks.as_slice()) {
                // Execution already guarantees unique transaction IDs and ordered
                // account deltas within one block; only multi-block batches merge.
                block
                    .account_updates
                    .iter()
                    .map(|account| PreparedAccountUpdate::new(account, prepared.height))
                    .collect()
            } else {
                let mut transaction_ids = BTreeSet::new();
                let mut account_updates = BTreeMap::new();
                for (block, prepared) in batch.blocks.iter().zip(&blocks) {
                    for metadata in block.transaction_metadata.iter() {
                        if !transaction_ids.insert(metadata.tx_id) {
                            return Err(StoreError::DuplicateTransactionId);
                        }
                    }
                    for account in block.account_updates.iter() {
                        account_updates.insert(account.address, (account, prepared.height));
                    }
                }
                account_updates
                    .into_values()
                    .map(|(account, height)| PreparedAccountUpdate::new(account, height))
                    .collect()
            };
        Ok(Self {
            blocks,
            account_updates,
        })
    }
}

fn validate_finality_records(blocks: &[CommitBatch]) -> Result<(), StoreError> {
    let Some(anchor) = blocks.last() else {
        return Ok(());
    };
    let mut has_covering = false;
    for block in blocks {
        let Some(record) = block.certificate.as_ref() else {
            continue;
        };
        match record {
            FinalityRecord::Inline(certificate) => {
                validate_inline_finality_record(certificate)
                    .map_err(StoreError::InvalidFinalityRecord)?;
            }
            FinalityRecord::Covering {
                anchor_height,
                anchor_block_id,
            } => {
                has_covering = true;
                if block.block.header.height >= *anchor_height {
                    return Err(StoreError::InvalidFinalityRecord(
                        "anchor block must follow its prefix block",
                    ));
                }
                if *anchor_height != anchor.block.header.height
                    || *anchor_block_id != anchor.block_id
                {
                    return Err(StoreError::InvalidFinalityRecord(
                        "covering record must name the last block in the same finalized batch",
                    ));
                }
            }
        }
    }
    if !has_covering {
        return Ok(());
    }
    match anchor.certificate.as_ref() {
        Some(FinalityRecord::Inline(certificate)) => {
            validate_inline_finality_record(certificate).map_err(StoreError::InvalidFinalityRecord)
        }
        Some(FinalityRecord::Covering { .. }) => Err(StoreError::InvalidFinalityRecord(
            "anchor block cannot contain another covering record",
        )),
        None => Err(StoreError::InvalidFinalityRecord(
            "anchor block must contain an inline finality record",
        )),
    }
}

struct PreparedCommit {
    height: i64,
    block_bytes: Arc<[u8]>,
    certificate_bytes: Option<Vec<u8>>,
}

struct PreparedAccountUpdate {
    address: Address32,
    balance_bytes: [u8; 16],
    next_nonce_bytes: [u8; 8],
    updated_height: i64,
}

impl PreparedAccountUpdate {
    fn new(account: &ChangedAccount, updated_height: i64) -> Self {
        Self {
            address: account.address,
            balance_bytes: account.balance.get().to_be_bytes(),
            next_nonce_bytes: account.next_nonce.get().to_be_bytes(),
            updated_height,
        }
    }
}

fn validate_block_chain(blocks: &[CommitBatch], initial: Head) -> Result<Head, StoreError> {
    let mut parent = initial;
    for block in blocks {
        if block.expected_parent.height != parent.height
            || block.expected_parent.block_id != parent.block_id
        {
            return Err(StoreError::BlockExpectedParentMismatch);
        }
        if block.expected_parent.state_root != parent.state_root {
            return Err(StoreError::BlockStateRootMismatch);
        }
        let expected_height = parent
            .height
            .checked_add(1)
            .ok_or(StoreError::HeightOverflow)?;
        if block.block.header.height != expected_height {
            return Err(StoreError::HeightMismatch {
                expected: expected_height,
                actual: block.block.header.height,
            });
        }
        if block.block.header.parent_block_id != parent.block_id {
            return Err(StoreError::BlockParentMismatch);
        }
        parent = Head {
            height: expected_height,
            block_id: block.block_id,
            state_root: block.block.header.state_root,
        };
    }
    Ok(parent)
}

impl PreparedCommit {
    fn new(batch: &CommitBatch) -> Result<Self, StoreError> {
        let height = sql_i64(batch.block.header.height, "block height")?;
        let block_bytes = Arc::clone(&batch.canonical_block_bytes);
        let certificate_bytes = batch
            .certificate
            .as_ref()
            .map(to_vec)
            .transpose()
            .map_err(|_| StoreError::Encoding)?;
        Ok(Self {
            height,
            block_bytes,
            certificate_bytes,
        })
    }
}

fn configure_connection(connection: &Connection, mode: &StoreMode) -> Result<(), StoreError> {
    match mode {
        StoreMode::Default(_) => connection.execute_batch(
            "PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = FULL;\
             PRAGMA temp_store = MEMORY;",
        )?,
        StoreMode::Debug => connection.execute_batch(
            "PRAGMA journal_mode = MEMORY;\
             PRAGMA synchronous = NORMAL;\
             PRAGMA temp_store = MEMORY;",
        )?,
        StoreMode::Performance => connection.execute_batch(
            "PRAGMA journal_mode = MEMORY;\
             PRAGMA synchronous = OFF;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA cache_size = -32768;",
        )?,
    }
    connection.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(())
}

fn query_head(connection: &Connection) -> Result<Option<Head>, StoreError> {
    query_finalized_cursor(connection).map(|cursor| cursor.map(|cursor| cursor.head))
}

fn query_finalized_cursor(connection: &Connection) -> Result<Option<FinalizedCursor>, StoreError> {
    let raw = connection
        .query_row(
            "SELECT height, block_id, state_root, ledger_revision, last_contiguous_slot
             FROM head WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    raw.map(
        |(height, block_id, state_root, ledger_revision, last_contiguous_slot)| {
            Ok(FinalizedCursor {
                head: Head {
                    height: nonnegative_u64(height, "head height")?,
                    block_id: BlockId::new(fixed_bytes::<32>(block_id, "head block ID")?),
                    state_root: Hash32::new(fixed_bytes::<32>(state_root, "head state root")?),
                },
                ledger_revision: nonnegative_u64(ledger_revision, "ledger revision")?,
                last_contiguous_slot: nonnegative_u64(
                    last_contiguous_slot,
                    "last contiguous slot",
                )?,
            })
        },
    )
    .transpose()
}

fn upsert_accounts(
    transaction: &rusqlite::Transaction<'_>,
    accounts: &[ChangedAccount],
    height: i64,
) -> Result<(), StoreError> {
    let prepared = accounts
        .iter()
        .map(|account| PreparedAccountUpdate::new(account, height))
        .collect::<Vec<_>>();
    upsert_prepared_accounts(transaction, &prepared)
}

// A legal block larger than the coalescing budget uses one row; batching must
// not introduce a new protocol block-size limit.
fn block_statement_len(blocks: &[PreparedCommit]) -> usize {
    let mut bytes = 0_usize;
    let mut count = 0;
    for block in blocks.iter().take(BLOCK_ROWS_PER_STATEMENT) {
        let row_bytes = 8_usize
            .saturating_add(32 * 3)
            .saturating_add(block.block_bytes.len())
            .saturating_add(block.certificate_bytes.as_ref().map_or(0, Vec::len));
        if count > 0 && bytes.saturating_add(row_bytes) > BLOCK_STATEMENT_BYTES {
            break;
        }
        bytes = bytes.saturating_add(row_bytes);
        count += 1;
    }
    count
}

fn insert_finalized_blocks(
    transaction: &rusqlite::Transaction<'_>,
    blocks: &[CommitBatch],
    prepared: &[PreparedCommit],
) -> Result<(), StoreError> {
    use rusqlite::types::ValueRef;
    let mut offset = 0;
    while offset < blocks.len() {
        let count = block_statement_len(&prepared[offset..]);
        let end = offset + count;
        let sql = format!(
            "INSERT INTO finalized_blocks(
            height, block_id, parent_block_id, state_root, block_bytes, certificate
        ) VALUES {}",
            multi_value_placeholders(count, BLOCK_PARAMETERS_PER_ROW)
        );
        let values = blocks[offset..end]
            .iter()
            .zip(&prepared[offset..end])
            .flat_map(|(block, prepared)| {
                [
                    ValueRef::Integer(prepared.height),
                    ValueRef::Blob(block.block_id.as_bytes()),
                    ValueRef::Blob(block.block.header.parent_block_id.as_bytes()),
                    ValueRef::Blob(block.block.header.state_root.as_bytes()),
                    ValueRef::Blob(&prepared.block_bytes),
                    prepared
                        .certificate_bytes
                        .as_deref()
                        .map_or(ValueRef::Null, ValueRef::Blob),
                ]
            });
        transaction.prepare_cached(&sql)?.execute(params_from_iter(
            values.map(rusqlite::types::ToSqlOutput::Borrowed),
        ))?;
        offset = end;
    }
    Ok(())
}

fn upsert_prepared_accounts(
    transaction: &rusqlite::Transaction<'_>,
    accounts: &[PreparedAccountUpdate],
) -> Result<(), StoreError> {
    use rusqlite::types::ValueRef;

    for chunk in accounts.chunks(ACCOUNT_ROWS_PER_STATEMENT) {
        let sql = format!(
            "INSERT INTO accounts(address, balance, next_nonce, updated_height) VALUES {}
             ON CONFLICT(address) DO UPDATE SET
                 balance = excluded.balance,
                 next_nonce = excluded.next_nonce,
                 updated_height = excluded.updated_height",
            multi_value_placeholders(chunk.len(), ACCOUNT_PARAMETERS_PER_ROW),
        );
        let values = chunk.iter().flat_map(|account| {
            [
                ValueRef::Blob(account.address.as_bytes()),
                ValueRef::Blob(&account.balance_bytes),
                ValueRef::Blob(&account.next_nonce_bytes),
                ValueRef::Integer(account.updated_height),
            ]
        });
        transaction.prepare_cached(&sql)?.execute(params_from_iter(
            values.map(rusqlite::types::ToSqlOutput::Borrowed),
        ))?;
    }
    Ok(())
}

fn insert_transaction_index(
    transaction: &rusqlite::Transaction<'_>,
    blocks: &[CommitBatch],
    prepared: &[PreparedCommit],
) -> Result<(), StoreError> {
    use rusqlite::types::ValueRef;

    let mut transactions = blocks.iter().zip(prepared).flat_map(|(block, prepared)| {
        block
            .transaction_metadata
            .iter()
            .enumerate()
            .map(move |(position, metadata)| (metadata, prepared.height, position))
    });
    let capacity = blocks
        .iter()
        .fold(0_usize, |total, block| {
            total.saturating_add(block.transaction_metadata.len())
        })
        .min(TX_INDEX_ROWS_PER_STATEMENT);
    let mut chunk = Vec::with_capacity(capacity);
    let mut sql = String::new();
    let mut statement_rows = 0;
    loop {
        chunk.clear();
        for (metadata, height, position) in transactions.by_ref().take(TX_INDEX_ROWS_PER_STATEMENT)
        {
            let position = i64::try_from(position)
                .map_err(|_| StoreError::IntegerRange("transaction position"))?;
            chunk.push((metadata, height, position));
        }
        if chunk.is_empty() {
            break;
        }
        if chunk.len() != statement_rows {
            sql = format!(
                "INSERT INTO tx_index(
                     tx_id, block_height, tx_position,
                     execution_result_code, execution_result_digest
                 ) VALUES {}",
                multi_value_placeholders(chunk.len(), TX_INDEX_PARAMETERS_PER_ROW),
            );
            statement_rows = chunk.len();
        }
        let values = chunk.iter().flat_map(|(metadata, height, position)| {
            [
                ValueRef::Blob(metadata.tx_id.as_bytes()),
                ValueRef::Integer(*height),
                ValueRef::Integer(*position),
                ValueRef::Integer(i64::from(metadata.result_code)),
                ValueRef::Blob(metadata.result_digest.as_bytes()),
            ]
        });
        transaction.prepare_cached(&sql)?.execute(params_from_iter(
            values.map(rusqlite::types::ToSqlOutput::Borrowed),
        ))?;
    }
    Ok(())
}

fn multi_value_placeholders(row_count: usize, parameters_per_row: usize) -> String {
    debug_assert!(row_count > 0);
    debug_assert!(parameters_per_row > 0);
    let row = format!("({})", vec!["?"; parameters_per_row].join(", "));
    vec![row; row_count].join(", ")
}

fn validate_checkpoint_snapshot(
    snapshot: &CheckpointSnapshotRecord,
    max_retained_snapshots: usize,
) -> Result<(), StoreError> {
    if snapshot.snapshot_id.is_zero()
        || snapshot.canonical_bytes.is_empty()
        || max_retained_snapshots == 0
    {
        return Err(StoreError::InvalidCheckpointSnapshot);
    }
    Ok(())
}

fn store_checkpoint_snapshot(
    transaction: &rusqlite::Transaction<'_>,
    snapshot: &CheckpointSnapshotRecord,
    max_retained_snapshots: usize,
) -> Result<(), StoreError> {
    let height = sql_i64(snapshot.height, "checkpoint snapshot height")?;
    if let Some(identical) = transaction
        .query_row(
            "SELECT anchor_block_id = ?2 AND height = ?3 AND state_root = ?4
                    AND snapshot_bytes = ?5
             FROM checkpoint_snapshots WHERE snapshot_id = ?1",
            params![
                snapshot.snapshot_id.as_bytes().as_slice(),
                snapshot.anchor_block_id.as_bytes().as_slice(),
                height,
                snapshot.state_root.as_bytes().as_slice(),
                snapshot.canonical_bytes.as_slice(),
            ],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
    {
        if !identical {
            return Err(StoreError::CheckpointSnapshotCollision);
        }
    } else if transaction
        .query_row(
            "SELECT 1 FROM checkpoint_snapshots
             WHERE anchor_block_id = ?1 AND height = ?2 AND state_root = ?3",
            params![
                snapshot.anchor_block_id.as_bytes().as_slice(),
                height,
                snapshot.state_root.as_bytes().as_slice(),
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some()
    {
        return Err(StoreError::CheckpointSnapshotCollision);
    } else {
        transaction.execute(
            "INSERT INTO checkpoint_snapshots(
                 snapshot_id, anchor_block_id, height, state_root, snapshot_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                snapshot.snapshot_id.as_bytes().as_slice(),
                snapshot.anchor_block_id.as_bytes().as_slice(),
                height,
                snapshot.state_root.as_bytes().as_slice(),
                snapshot.canonical_bytes.as_slice(),
            ],
        )?;
    }

    let limit = i64::try_from(max_retained_snapshots)
        .map_err(|_| StoreError::IntegerRange("checkpoint snapshot retention"))?;
    let current = query_head(transaction)?.ok_or(StoreError::NotInitialized)?;
    transaction.execute(
        "DELETE FROM checkpoint_snapshots
         WHERE snapshot_id NOT IN (
              SELECT snapshot_id FROM checkpoint_snapshots
              ORDER BY CASE
                 WHEN snapshot_id = ?1 THEN 0
                 WHEN anchor_block_id = ?2 AND height = ?3 AND state_root = ?4 THEN 1
                 ELSE 2
              END,
             height DESC, snapshot_id DESC LIMIT ?5
         )",
        params![
            snapshot.snapshot_id.as_bytes().as_slice(),
            current.block_id.as_bytes().as_slice(),
            sql_i64(current.height, "current checkpoint-retention height")?,
            current.state_root.as_bytes().as_slice(),
            limit,
        ],
    )?;
    Ok(())
}

fn ensure_account_order(accounts: &[ChangedAccount]) -> Result<(), StoreError> {
    if accounts
        .windows(2)
        .any(|pair| pair[0].address >= pair[1].address)
    {
        return Err(StoreError::AccountOrder);
    }
    Ok(())
}

fn decode_finality_record(encoded: &[u8]) -> Result<FinalityRecord, StoreError> {
    from_slice(encoded).map_err(|_| StoreError::Corrupt("invalid finality record encoding"))
}

fn validate_inline_finality_record(certificate: &[u8]) -> Result<(), &'static str> {
    if certificate.is_empty() {
        Err("inline finality record must be non-empty")
    } else {
        Ok(())
    }
}

type RawBlock = (Vec<u8>, i64, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);

type RawCheckpointSnapshot = (Vec<u8>, Vec<u8>, i64, Vec<u8>, Vec<u8>);

fn raw_checkpoint_snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawCheckpointSnapshot> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn decode_checkpoint_snapshot(
    raw: RawCheckpointSnapshot,
) -> Result<CheckpointSnapshotRecord, StoreError> {
    let (snapshot_id, anchor_block_id, height, state_root, canonical_bytes) = raw;
    if canonical_bytes.is_empty() {
        return Err(StoreError::Corrupt("empty checkpoint snapshot bytes"));
    }
    Ok(CheckpointSnapshotRecord {
        snapshot_id: Hash32::new(fixed_bytes::<32>(snapshot_id, "checkpoint snapshot ID")?),
        anchor_block_id: BlockId::new(fixed_bytes::<32>(
            anchor_block_id,
            "checkpoint snapshot anchor block ID",
        )?),
        height: nonnegative_u64(height, "checkpoint snapshot height")?,
        state_root: Hash32::new(fixed_bytes::<32>(
            state_root,
            "checkpoint snapshot state root",
        )?),
        canonical_bytes,
    })
}

fn raw_block_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawBlock> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_block(raw: RawBlock) -> Result<StoredBlock, StoreError> {
    let (block_id, height, parent_block_id, state_root, block_bytes, certificate) = raw;
    Ok(StoredBlock {
        block_id: BlockId::new(fixed_bytes::<32>(block_id, "block ID")?),
        height: nonnegative_u64(height, "block height")?,
        parent_block_id: BlockId::new(fixed_bytes::<32>(parent_block_id, "parent block ID")?),
        state_root: Hash32::new(fixed_bytes::<32>(state_root, "block state root")?),
        block: from_slice(&block_bytes)
            .map_err(|_| StoreError::Corrupt("block bytes are not canonical Borsh"))?,
        certificate,
    })
}

fn decode_block_ancestry_row(
    row: &rusqlite::Row<'_>,
    expected_blob_bytes: usize,
) -> Result<StoredBlock, StoreError> {
    let block_bytes = row
        .get_ref(5)?
        .as_blob()
        .map_err(|_| StoreError::Corrupt("block ancestry bytes are not a BLOB"))?;
    if block_bytes.len() != expected_blob_bytes {
        return Err(StoreError::Corrupt("block ancestry BLOB length projection"));
    }
    Ok(StoredBlock {
        block_id: BlockId::new(fixed_bytes::<32>(row.get(1)?, "block ID")?),
        height: nonnegative_u64(row.get(2)?, "block height")?,
        parent_block_id: BlockId::new(fixed_bytes::<32>(row.get(3)?, "parent block ID")?),
        state_root: Hash32::new(fixed_bytes::<32>(row.get(4)?, "block state root")?),
        block: from_slice(block_bytes)
            .map_err(|_| StoreError::Corrupt("block bytes are not canonical Borsh"))?,
        // Block ancestry is a synchronization data-plane projection. Its
        // certificate is neither serialized into the sync object nor consumed
        // by the caller, so do not retain that unrelated BLOB in the response.
        certificate: None,
    })
}

struct DecodedRecentChainRow {
    block_id: BlockId,
    height: u64,
    parent_block_id: BlockId,
    block: FullBlock,
}

fn decode_recent_chain_row(row: &rusqlite::Row<'_>) -> Result<DecodedRecentChainRow, StoreError> {
    let block_id = BlockId::new(fixed_bytes::<32>(row.get(0)?, "block ID")?);
    let height = nonnegative_u64(row.get(1)?, "block height")?;
    let parent_block_id = BlockId::new(fixed_bytes::<32>(row.get(2)?, "parent block ID")?);
    let state_root = Hash32::new(fixed_bytes::<32>(row.get(3)?, "block state root")?);
    let block_bytes = row
        .get_ref(4)?
        .as_blob()
        .map_err(|_| StoreError::Corrupt("block bytes are not a BLOB"))?;
    let block: FullBlock = from_slice(block_bytes)
        .map_err(|_| StoreError::Corrupt("block bytes are not canonical Borsh"))?;
    validate_recent_chain_block_projection(height, parent_block_id, state_root, &block)?;
    Ok(DecodedRecentChainRow {
        block_id,
        height,
        parent_block_id,
        block,
    })
}

fn project_recent_chain_block(
    connection: &Connection,
    decoded: DecodedRecentChainRow,
) -> Result<RecentChainBlock, StoreError> {
    let DecodedRecentChainRow {
        block_id,
        height,
        parent_block_id,
        block,
    } = decoded;
    let expected_count = block.body.0.len();
    let mut transactions = block.body.0.into_iter();
    let mut statement = connection.prepare_cached(
        "SELECT tx_id, tx_position
         FROM tx_index
         WHERE block_height = ?1
         ORDER BY tx_position ASC",
    )?;
    let mut rows = statement.query([sql_i64(height, "recent-chain transaction height")?])?;
    let mut spends = Vec::with_capacity(expected_count);
    while let Some(row) = rows.next()? {
        let tx_id = TxId::new(fixed_bytes::<32>(
            row.get(0)?,
            "recent-chain transaction ID",
        )?);
        let position = nonnegative_u32(row.get(1)?, "recent-chain transaction position")?;
        if usize::try_from(position).ok() != Some(spends.len()) {
            return Err(StoreError::Corrupt(
                "recent-chain transaction positions are not contiguous",
            ));
        }
        let transaction = transactions.next().ok_or(StoreError::Corrupt(
            "recent-chain transaction count differs from its index",
        ))?;
        spends.push(RecentChainSpend {
            tx_id,
            sender: crypto::address_from_public_key(&transaction.unsigned.sender_public_key),
            nonce: transaction.unsigned.nonce.0,
        });
    }
    if spends.len() != expected_count {
        return Err(StoreError::Corrupt(
            "recent-chain transaction count differs from its index",
        ));
    }
    Ok(RecentChainBlock {
        block_id,
        height,
        parent_block_id,
        spends,
    })
}

fn validate_finalized_transaction_projection(
    stored: &StoredFinalizedTransaction,
) -> Result<(), StoreError> {
    let block = &stored.block;
    let transaction = &stored.transaction;
    if transaction.block_height != block.height {
        return Err(StoreError::Corrupt("stored transaction block projection"));
    }
    Ok(())
}

fn validate_stored_block_projection(block: &StoredBlock) -> Result<(), StoreError> {
    validate_recent_chain_block_projection(
        block.height,
        block.parent_block_id,
        block.state_root,
        &block.block,
    )
}

fn validate_recent_chain_block_projection(
    height: u64,
    parent_block_id: BlockId,
    state_root: Hash32,
    block: &FullBlock,
) -> Result<(), StoreError> {
    block
        .header
        .validate()
        .map_err(|_| StoreError::Corrupt("stored finalized block header is invalid"))?;
    if usize::try_from(block.header.tx_count).ok() != Some(block.body.transactions().len()) {
        return Err(StoreError::Corrupt(
            "stored finalized block transaction count projection",
        ));
    }
    if height != block.header.height
        || parent_block_id != block.header.parent_block_id
        || state_root != block.header.state_root
    {
        return Err(StoreError::Corrupt("stored block header projection"));
    }
    Ok(())
}

fn decode_account_row(row: &rusqlite::Row<'_>) -> Result<StoredAccount, StoreError> {
    decode_account((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn decode_account(raw: (Vec<u8>, Vec<u8>, Vec<u8>, i64)) -> Result<StoredAccount, StoreError> {
    let (address, balance, next_nonce, updated_height) = raw;
    Ok(StoredAccount {
        address: Address32::new(fixed_bytes::<32>(address, "account address")?),
        balance: Balance::new(u128::from_be_bytes(fixed_bytes::<16>(
            balance,
            "account balance",
        )?)),
        next_nonce: Nonce::new(u64::from_be_bytes(fixed_bytes::<8>(
            next_nonce,
            "account nonce",
        )?)),
        updated_height: nonnegative_u64(updated_height, "account update height")?,
    })
}

fn fixed_bytes<const N: usize>(bytes: Vec<u8>, field: &'static str) -> Result<[u8; N], StoreError> {
    bytes.try_into().map_err(|_| StoreError::Corrupt(field))
}

fn sql_i64(value: u64, field: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::IntegerRange(field))
}

fn nonnegative_u64(value: i64, field: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt(field))
}

fn nonnegative_u32(value: i64, field: &'static str) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::Corrupt(field))
}

#[cfg(test)]
mod tests;
