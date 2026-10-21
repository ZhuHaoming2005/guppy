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

";
