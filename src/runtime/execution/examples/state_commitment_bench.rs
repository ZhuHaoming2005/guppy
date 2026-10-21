//! Component timings only; excludes networking, consensus and durable commit.
use std::{collections::BTreeMap, error::Error, hint::black_box, sync::Arc, time::Instant};

use crypto::Ed25519KeyPair;
use execution::{
    AccountState, BatchVerifier, ExecutionConfig, ExecutionPool, ParentState, StateSnapshot,
    apply_state_updates_with_pool, build_block_from_verified_with_pool,
};
use types::{Address32, Amount, Balance, BlockId, ChainId, Hash32, Nonce, UnsignedTransfer};

fn measure(mut action: impl FnMut()) -> (u128, u128) {
    action();
    let mut times = Vec::new();
    for _ in 0..11 {
        let start = Instant::now();
        action();
        times.push(start.elapsed().as_micros());
    }
    times.sort_unstable();
    (times[5], times[10])
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("operation,accounts,updates,workers,p50_us,p95_us");
    for count in [1_000_u32, 5_000, 50_000] {
        let accounts = (0..count)
            .map(|index| {
                (
                    Address32(crypto::raw_sha256(&index.to_le_bytes()).0),
                    AccountState {
                        balance: Balance(1),
                        next_nonce: Nonce(0),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let parent = StateSnapshot::new(accounts.iter().map(|(a, s)| (*a, *s)))?;
        for updates in [1, 100, usize::try_from(count)?] {
            let changed = accounts
                .keys()
                .take(updates)
                .map(|address| {
                    (
                        *address,
                        AccountState {
                            balance: Balance(1),
                            next_nonce: Nonce(1),
                        },
                    )
                })
                .collect();
            for workers in [1, 2] {
                let pool = ExecutionPool::new(workers);
                let expected = parent.apply_ordered(&changed)?;
                let (p50, p95) = measure(|| {
                    let state = apply_state_updates_with_pool(&parent, &changed, &pool).unwrap();
                    assert_eq!(state.root(), expected.root());
                    black_box(state);
                });
                println!("state_update,{count},{updates},{workers},{p50},{p95}");
            }
        }
    }
    for count in [1_000_u32, 5_000] {
        let config = ExecutionConfig {
            chain_id: ChainId([1; 32]),
            genesis_hash: Hash32([2; 32]),
            epoch: 1,
            max_tx_bytes: 4096,
            max_memo_bytes: 256,
            max_transactions_per_block: count,
            max_block_bytes: 2_000_000,
            max_tx_lifetime_blocks: 100,
        };
        let keys = (0..count)
            .map(|index| Ed25519KeyPair::from_seed(crypto::raw_sha256(&index.to_le_bytes()).0))
            .collect::<Result<Vec<_>, _>>()?;
        let state = StateSnapshot::new(keys.iter().map(|key| {
            (
                crypto::address_from_public_key(&key.public_key()),
                AccountState {
                    balance: Balance(1),
                    next_nonce: Nonce(0),
                },
            )
        }))?;
        let parent = ParentState {
            block_id: BlockId([3; 32]),
            height: 0,
            state,
        };
        let mut transactions = Vec::new();
        for nonce in 0..4 {
            for key in &keys {
                transactions.push(key.sign_transfer(UnsignedTransfer {
                    chain_id: config.chain_id,
                    sender_public_key: key.public_key(),
                    recipient: crypto::address_from_public_key(&key.public_key()),
                    amount: Amount(1),
                    nonce: Nonce(nonce),
                    valid_until_height: 100,
                    memo: vec![0; 54],
                })?);
            }
        }
        assert_eq!(borsh::to_vec(&transactions[0])?.len(), 250);
        let verifier = BatchVerifier::new(1, transactions.len());
        let mut candidates = Vec::new();
        for batch in transactions.chunks(usize::try_from(count)?) {
            candidates.extend(verifier.verify_typed_batch(config, batch.iter().cloned())?);
        }
        for workers in [1, 2] {
            let pool = ExecutionPool::new(workers);
            let (p50, p95) = measure(|| {
                let block = build_block_from_verified_with_pool(
                    config,
                    &parent,
                    candidates.iter().map(Arc::clone),
                    (count, config.max_block_bytes),
                    false,
                    &pool,
                )
                .unwrap();
                assert_eq!(block.block().header.tx_count, count);
                black_box(block);
            });
            println!("block_build,{count},{count},{workers},{p50},{p95}");
        }
    }
    Ok(())
}
