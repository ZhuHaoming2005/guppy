use crate::{
    CryptoError, domain_hash,
    hash::{domain_hash_context, finish_hash},
};
use borsh::BorshSerialize;
use ring::digest::Context;
use std::{collections::BTreeMap, sync::OnceLock};
use types::{Address32, Balance, Hash32, InitialAccount, Nonce, StateSnapshotAccount};

const STATE_TREE_DEPTH: u16 = 256;
const STATE_HASH_COUNT: usize = 257;

static EMPTY_STATE_HASHES: OnceLock<[Hash32; STATE_HASH_COUNT]> = OnceLock::new();
static STATE_BRANCH_PREFIX: OnceLock<Context> = OnceLock::new();

pub trait StateAccount {
    fn address(&self) -> Address32;
    fn balance(&self) -> Balance;
    fn next_nonce(&self) -> Nonce;
}

impl StateAccount for InitialAccount {
    fn address(&self) -> Address32 {
        self.address
    }
    fn balance(&self) -> Balance {
        self.balance
    }
    fn next_nonce(&self) -> Nonce {
        self.next_nonce
    }
}

impl StateAccount for StateSnapshotAccount {
    fn address(&self) -> Address32 {
        self.address
    }
    fn balance(&self) -> Balance {
        self.balance
    }
    fn next_nonce(&self) -> Nonce {
        self.next_nonce
    }
}

impl StateAccount for (Address32, Balance, Nonce) {
    fn address(&self) -> Address32 {
        self.0
    }
    fn balance(&self) -> Balance {
        self.1
    }
    fn next_nonce(&self) -> Nonce {
        self.2
    }
}

pub fn sparse_state_root<A: StateAccount>(accounts: &[A]) -> Result<Hash32, CryptoError> {
    let empty = empty_state_hashes()?;
    if accounts.is_empty() {
        return Ok(empty[0]);
    }
    let mut nodes = BTreeMap::<[u8; 32], Hash32>::new();
    for account in accounts {
        let address = account.address();
        let leaf = state_account_leaf_hash(address, account.balance(), account.next_nonce())?;
        if nodes.insert(address.0, leaf).is_some() {
            return Err(CryptoError::DuplicateAccount);
        }
    }

    for depth in (0_u16..=255).rev() {
        let child_depth = usize::from(depth) + 1;
        let mut parents = BTreeMap::<[u8; 32], (Option<Hash32>, Option<Hash32>)>::new();
        for (key, value) in nodes {
            let parent_key = prefix_key(key, usize::from(depth));
            let branch = bit_at(&key, usize::from(depth));
            let entry = parents.entry(parent_key).or_default();
            if branch == 0 {
                entry.0 = Some(value);
            } else {
                entry.1 = Some(value);
            }
        }
        nodes = BTreeMap::new();
        for (key, (left, right)) in parents {
            let left = left.unwrap_or(empty[child_depth]);
            let right = right.unwrap_or(empty[child_depth]);
            nodes.insert(key, state_branch_hash(depth, left, right)?);
        }
    }
    nodes
        .into_values()
        .next()
        .ok_or(CryptoError::ProjectionMismatch)
}

pub fn state_root(accounts: &[(Address32, Balance, Nonce)]) -> Result<Hash32, CryptoError> {
    sparse_state_root(accounts)
}

pub fn empty_state_root() -> Result<Hash32, CryptoError> {
    Ok(empty_state_hashes()?[0])
}

/// Hashes one explicit account leaf using the frozen state-tree domain.
pub fn state_account_leaf_hash(
    address: Address32,
    balance: Balance,
    next_nonce: Nonce,
) -> Result<Hash32, CryptoError> {
    let mut canonical = [0_u8; 56];
    (address, balance, next_nonce).serialize(&mut canonical.as_mut_slice())?;
    domain_hash("state/account-leaf", &canonical)
}

/// Hashes one binary sparse-tree branch at a depth in `0..=255`.
pub fn state_branch_hash(depth: u16, left: Hash32, right: Hash32) -> Result<Hash32, CryptoError> {
    if depth >= STATE_TREE_DEPTH {
        return Err(CryptoError::ProjectionMismatch);
    }
    let mut canonical = [0_u8; 66];
    (depth, left, right).serialize(&mut canonical.as_mut_slice())?;
    // Every branch has the same domain and encoded length. Reuse only the
    // immutable prefix; depth and both children are hashed on every call.
    let prefix = if let Some(prefix) = STATE_BRANCH_PREFIX.get() {
        prefix
    } else {
        let prefix = domain_hash_context("state/node", canonical.len())?;
        STATE_BRANCH_PREFIX.get_or_init(|| prefix)
    };
    let mut context = prefix.clone();
    context.update(&canonical);
    Ok(finish_hash(context))
}

/// Returns every empty subtree commitment, indexed by depth `0..=256`.
pub fn empty_state_hashes() -> Result<&'static [Hash32; STATE_HASH_COUNT], CryptoError> {
    if let Some(hashes) = EMPTY_STATE_HASHES.get() {
        return Ok(hashes);
    }
    let hashes = compute_empty_state_hashes()?;
    Ok(EMPTY_STATE_HASHES.get_or_init(|| hashes))
}

fn compute_empty_state_hashes() -> Result<[Hash32; STATE_HASH_COUNT], CryptoError> {
    let mut empty = [Hash32::ZERO; STATE_HASH_COUNT];
    empty[usize::from(STATE_TREE_DEPTH)] = domain_hash("state/empty-leaf", &[])?;
    for depth in (0_u16..=255).rev() {
        empty[usize::from(depth)] = state_branch_hash(
            depth,
            empty[usize::from(depth) + 1],
            empty[usize::from(depth) + 1],
        )?;
    }
    Ok(empty)
}

fn bit_at(key: &[u8; 32], depth: usize) -> u8 {
    (key[depth / 8] >> (7 - depth % 8)) & 1
}

fn prefix_key(mut key: [u8; 32], depth: usize) -> [u8; 32] {
    if depth == 256 {
        return key;
    }
    let full_bytes = depth / 8;
    let remaining_bits = depth % 8;
    if remaining_bits != 0 {
        key[full_bytes] &= 0xff << (8 - remaining_bits);
    }
    let start = full_bytes + usize::from(remaining_bits != 0);
    key[start..].fill(0);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_leaf_encoding_matches_borsh_at_numeric_extremes() {
        for address in [
            Address32([0; 32]),
            Address32([0xff; 32]),
            Address32([0x55; 32]),
        ] {
            for balance in [0, 1, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, u128::MAX] {
                for nonce in [0, 1, 0x0102_0304_0506_0708, u64::MAX] {
                    let account = (address, Balance(balance), Nonce(nonce));
                    let canonical = borsh::to_vec(&account).unwrap();
                    assert_eq!(canonical.len(), 56);
                    assert_eq!(
                        state_account_leaf_hash(account.0, account.1, account.2).unwrap(),
                        domain_hash("state/account-leaf", &canonical).unwrap(),
                    );
                }
            }
        }
    }

    #[test]
    fn fixed_branch_encoding_matches_borsh_at_every_depth() {
        for depth in 0..STATE_TREE_DEPTH {
            for (left, right) in [
                (Hash32::ZERO, Hash32([0xff; 32])),
                (Hash32([0x55; 32]), Hash32([0xaa; 32])),
            ] {
                let branch = (depth, left, right);
                let canonical = borsh::to_vec(&branch).unwrap();
                assert_eq!(canonical.len(), 66);
                assert_eq!(
                    state_branch_hash(depth, left, right).unwrap(),
                    domain_hash("state/node", &canonical).unwrap(),
                );
            }
        }
        for depth in [STATE_TREE_DEPTH, u16::MAX] {
            assert!(matches!(
                state_branch_hash(depth, Hash32::ZERO, Hash32::ZERO),
                Err(CryptoError::ProjectionMismatch),
            ));
        }

        let mut expected = [Hash32::ZERO; STATE_HASH_COUNT];
        expected[usize::from(STATE_TREE_DEPTH)] = domain_hash("state/empty-leaf", &[]).unwrap();
        for depth in (0..STATE_TREE_DEPTH).rev() {
            let child = expected[usize::from(depth) + 1];
            let canonical = borsh::to_vec(&(depth, child, child)).unwrap();
            expected[usize::from(depth)] = domain_hash("state/node", &canonical).unwrap();
        }
        assert_eq!(empty_state_hashes().unwrap(), &expected);
        assert_eq!(empty_state_root().unwrap(), expected[0]);
    }
}
