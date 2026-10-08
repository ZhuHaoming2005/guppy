//! Local CPU probe, not a distributed throughput measurement.
//! `cargo run -p execution --example proposal_cost --release --locked --offline -- 1000 5000`
//! `PROPOSAL_COST_WORKERS` defaults to 2; `PROPOSAL_COST_REPEATS` defaults to 30.
//! One warmup iteration is excluded. Parents are fixed across repeated samples.
//! `PROPOSAL_COST_PENDING_BLOCKS` defaults to 8; `PROPOSAL_COST_PARENT_NONCE`
//! defaults to 0 (use 3 to retain three already executed ancestor blocks).
//! `PROPOSAL_COST_BACKED_DIR` enables the disposable SQLite state index in an
//! existing directory. This is not a full Default-mode node benchmark.
//! `PROPOSAL_COST_CACHE_NODES` defaults to the runtime's 32768-node cache.
//! `PROPOSAL_COST_RING` sends to the next account instead of self when set.

use std::{collections::BTreeMap, error::Error, fmt::Write as _, time::Instant};

use crypto::{Ed25519KeyPair, address_from_public_key, raw_sha256};
use execution::{
    AccountState, BatchVerifier, ExecutionConfig, ParentState, StateSnapshot,
    apply_state_updates_with_pool, build_block_from_indexed_verified_with_pool,
    execute_prepared_block, prepare_block,
};
use types::{Amount, Balance, BlockId, ChainId, Hash32, Nonce, UnsignedTransfer};

fn main() -> Result<(), Box<dyn Error>> {
    let workers = std::env::var("PROPOSAL_COST_WORKERS")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    let repeats = std::env::var("PROPOSAL_COST_REPEATS")
        .unwrap_or_else(|_| "30".into())
        .parse()?;
    let pending_blocks = std::env::var("PROPOSAL_COST_PENDING_BLOCKS")
        .unwrap_or_else(|_| "8".into())
        .parse()?;
    let parent_nonce = std::env::var("PROPOSAL_COST_PARENT_NONCE")
        .unwrap_or_else(|_| "0".into())
        .parse()?;
    let sizes = std::env::args()
        .skip(1)
        .map(|value| value.parse::<u32>())
        .collect::<Result<Vec<_>, _>>()?;
    println!(
        "block_size,pending_blocks,parent_nonce,candidates,workers,repeat,build_ms,state_update_ms,validate_ms,block_id"
    );
    for size in if sizes.is_empty() {
        vec![1000, 5000]
    } else {
        sizes
    } {
        probe(size, workers, repeats, pending_blocks, parent_nonce)?;
    }
    Ok(())
}

fn probe(
    size: u32,
    workers: usize,
    repeats: usize,
    pending_blocks: u64,
    parent_nonce: u64,
) -> Result<(), Box<dyn Error>> {
    if workers == 0 || repeats == 0 {
        return Err("workers and repeats must be positive".into());
    }
    if pending_blocks < 2 || parent_nonce >= pending_blocks {
        return Err("pending blocks must be at least 2 and exceed the parent nonce".into());
    }
    let config = ExecutionConfig {
        chain_id: ChainId([0x11; 32]),
        genesis_hash: Hash32([0x22; 32]),
        epoch: 1,
        max_tx_bytes: 4096,
        max_memo_bytes: 256,
        max_transactions_per_block: size,
        max_block_bytes: size.checked_mul(315).ok_or("block size overflow")?,
        max_tx_lifetime_blocks: 10_000_000,
    };
    let keys = (0..size)
        .map(|index| Ed25519KeyPair::from_seed(raw_sha256(&index.to_le_bytes()).0))
        .collect::<Result<Vec<_>, _>>()?;
    let accounts = keys.iter().map(|key| {
        (
            address_from_public_key(&key.public_key()),
            AccountState {
                balance: Balance(1),
                next_nonce: Nonce(parent_nonce),
            },
        )
    });
    let mut parent = ParentState {
        block_id: BlockId([0x33; 32]),
        height: parent_nonce,
        state: StateSnapshot::new(accounts)?,
    };
    if let Some(directory) = std::env::var_os("PROPOSAL_COST_BACKED_DIR") {
        parent.state = parent.state.backed_by(state_tree::StateStorage::temporary(
            std::path::Path::new(&directory),
            std::env::var("PROPOSAL_COST_CACHE_NODES")
                .unwrap_or_else(|_| "32768".into())
                .parse()?,
            256 * 1024 * 1024,
        )?)?;
    }
    let ring = std::env::var_os("PROPOSAL_COST_RING").is_some();
    // Match the benchmark's pending window of 250-byte self-transfers.
    // Key generation, signing and admission verification are outside the timer.
    let capacity = (size as usize)
        .checked_mul(usize::try_from(pending_blocks)?)
        .ok_or("candidate capacity overflow")?;
    let verifier = BatchVerifier::new(workers, capacity);
    let mut candidates = Vec::new();
    for nonce in 0..pending_blocks {
        let transactions = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                key.sign_transfer(UnsignedTransfer {
                    chain_id: config.chain_id,
                    sender_public_key: key.public_key(),
                    recipient: address_from_public_key(
                        &keys[if ring {
                            (index + 1) % keys.len()
                        } else {
                            index
                        }]
                        .public_key(),
                    ),
                    amount: Amount(1),
                    nonce: Nonce(nonce),
                    valid_until_height: 10_000_000,
                    memo: vec![0; 54],
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        candidates.extend(verifier.verify_typed_batch(config, transactions)?);
    }
    let pool = verifier.execution_pool();
    // The live admission pool maintains this index during insertion/removal.
    // Report its one-time maintenance separately from each proposal's CPU cost.
    let index_started = Instant::now();
    let mut index = execution::ProposalIndex::new();
    for transaction in &candidates {
        index.entry(transaction.sender()).or_default().insert((
            transaction.transaction().unsigned.nonce,
            transaction.tx_id(),
        ));
    }
    eprintln!(
        "proposal_index size={size} candidates={} insert_ms={:.3}",
        candidates.len(),
        index_started.elapsed().as_secs_f64() * 1000.0
    );
    let snapshot = candidates
        .iter()
        .map(|tx| (tx.tx_id(), tx.clone()))
        .collect();
    for repeat in 0..=repeats {
        let start = Instant::now();
        let block = build_block_from_indexed_verified_with_pool(
            config,
            &parent,
            &snapshot,
            (size, config.max_block_bytes),
            false,
            &pool,
            &index,
        )?;
        let build_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(block.block().header.tx_count, size);
        assert_eq!(block.canonical_block_bytes(), borsh::to_vec(block.block())?);
        let updates = block
            .account_updates()
            .iter()
            .map(|account| {
                (
                    account.address,
                    AccountState {
                        balance: account.balance,
                        next_nonce: account.next_nonce,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let start = Instant::now();
        let state = apply_state_updates_with_pool(&parent.state, &updates, &pool)?;
        let state_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(state.root(), block.post_state().root());
        let prepared = prepare_block(
            config,
            &parent,
            block.block_id(),
            block.block().clone(),
            &verifier,
        )?;
        let start = Instant::now();
        let validated = execute_prepared_block(config, &parent, &prepared)?;
        let validate_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(validated, block);
        if repeat > 0 {
            let mut block_id = String::with_capacity(64);
            for byte in block.block_id().0 {
                write!(block_id, "{byte:02x}")?;
            }
            println!(
                "{size},{pending_blocks},{parent_nonce},{},{workers},{repeat},{build_ms:.3},{state_ms:.3},{validate_ms:.3},{block_id}",
                candidates.len(),
            );
        }
    }
    Ok(())
}
