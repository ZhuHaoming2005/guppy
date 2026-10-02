pub(crate) const SCHEMA: &str = r"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS chain_domain (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    genesis_hash BLOB NOT NULL CHECK (length(genesis_hash) = 32),
    genesis_block_id BLOB NOT NULL CHECK (length(genesis_block_id) = 32)
) STRICT;

CREATE TABLE IF NOT EXISTS head (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    height INTEGER NOT NULL CHECK (height >= 0),
    block_id BLOB NOT NULL CHECK (length(block_id) = 32),
    state_root BLOB NOT NULL CHECK (length(state_root) = 32),
    ledger_revision INTEGER NOT NULL CHECK (ledger_revision >= 0),
    last_contiguous_slot INTEGER NOT NULL CHECK (last_contiguous_slot >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS accounts (
    address BLOB PRIMARY KEY CHECK (length(address) = 32),
    balance BLOB NOT NULL CHECK (length(balance) = 16),
    next_nonce BLOB NOT NULL CHECK (length(next_nonce) = 8),
    updated_height INTEGER NOT NULL CHECK (updated_height >= 0)
) WITHOUT ROWID, STRICT;

CREATE TABLE IF NOT EXISTS finalized_blocks (
    height INTEGER PRIMARY KEY CHECK (height > 0),
    block_id BLOB NOT NULL UNIQUE CHECK (length(block_id) = 32),
    parent_block_id BLOB NOT NULL CHECK (length(parent_block_id) = 32),
    state_root BLOB NOT NULL CHECK (length(state_root) = 32),
    block_bytes BLOB NOT NULL,
    certificate BLOB
) STRICT;

CREATE TABLE IF NOT EXISTS public_protocol_objects (
    object_id BLOB PRIMARY KEY CHECK (length(object_id) = 32),
    canonical_bytes BLOB NOT NULL CHECK (length(canonical_bytes) > 0)
) WITHOUT ROWID, STRICT;

CREATE TABLE IF NOT EXISTS checkpoint_snapshots (
    snapshot_id BLOB PRIMARY KEY CHECK (length(snapshot_id) = 32),
    anchor_block_id BLOB NOT NULL CHECK (length(anchor_block_id) = 32),
    height INTEGER NOT NULL CHECK (height >= 0),
    state_root BLOB NOT NULL CHECK (length(state_root) = 32),
    snapshot_bytes BLOB NOT NULL CHECK (length(snapshot_bytes) > 0),
    UNIQUE(anchor_block_id, height, state_root)
) WITHOUT ROWID, STRICT;

CREATE TABLE IF NOT EXISTS tx_index (
    tx_id BLOB PRIMARY KEY CHECK (length(tx_id) = 32),
    block_height INTEGER NOT NULL,
    tx_position INTEGER NOT NULL CHECK (tx_position >= 0),
    execution_result_code INTEGER NOT NULL
        CHECK (execution_result_code >= 0 AND execution_result_code <= 255),
    execution_result_digest BLOB NOT NULL CHECK (length(execution_result_digest) = 32),
    FOREIGN KEY (block_height) REFERENCES finalized_blocks(height)
) WITHOUT ROWID, STRICT;

CREATE INDEX IF NOT EXISTS tx_index_by_block
    ON tx_index(block_height, tx_position);

CREATE TABLE IF NOT EXISTS protocol_state_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    lifecycle_generation INTEGER NOT NULL CHECK (lifecycle_generation > 0)
) STRICT;

CREATE TABLE IF NOT EXISTS protocol_state (
    key BLOB PRIMARY KEY CHECK (length(key) > 0),
    value BLOB NOT NULL
) WITHOUT ROWID, STRICT;

CREATE TABLE IF NOT EXISTS protocol_blocks (
    block_id BLOB PRIMARY KEY CHECK (length(block_id) = 32),
    height INTEGER NOT NULL CHECK (height > 0),
    block_bytes BLOB NOT NULL CHECK (length(block_bytes) > 0)
) WITHOUT ROWID, STRICT;
";
