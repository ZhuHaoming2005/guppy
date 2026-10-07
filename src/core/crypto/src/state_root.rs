//! Canonical binary Patricia commitments over explicit account values.
use crate::{CryptoError, domain_hash};
use borsh::BorshSerialize;
use types::{Address32, Balance, Hash32, InitialAccount, Nonce, StateSnapshotAccount};

const STATE_TREE_DEPTH: u16 = 256;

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

/// Rebuilds the canonical root independently of the incremental runtime tree.
/// Input order does not matter; duplicate addresses are rejected.
pub fn state_root<A: StateAccount>(accounts: &[A]) -> Result<Hash32, CryptoError> {
    let mut leaves = accounts
        .iter()
        .map(|account| {
            let address = account.address();
            Ok((
                address,
                state_account_leaf_hash(address, account.balance(), account.next_nonce())?,
            ))
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    leaves.sort_unstable_by_key(|(address, _)| *address);
    if leaves.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(CryptoError::DuplicateAccount);
    }
    root_from_sorted(&leaves)
}

fn root_from_sorted(leaves: &[(Address32, Hash32)]) -> Result<Hash32, CryptoError> {
    let Some((first, hash)) = leaves.first() else {
        return empty_state_root();
    };
    if leaves.len() == 1 {
        return Ok(*hash);
    }
    let last = leaves.last().expect("nonempty leaves").0;
    let depth = (0..STATE_TREE_DEPTH)
        .find(|depth| bit_at(first.0, *depth) != bit_at(last.0, *depth))
        .ok_or(CryptoError::DuplicateAccount)?;
    let split = leaves.partition_point(|(address, _)| bit_at(address.0, depth) == 0);
    state_branch_hash(
        depth,
        state_branch_prefix(*first, depth)?,
        root_from_sorted(&leaves[..split])?,
        root_from_sorted(&leaves[split..])?,
    )
}

pub fn empty_state_root() -> Result<Hash32, CryptoError> {
    domain_hash("state/empty", &[])
}

/// An explicit zero account is distinct from an absent account.
pub fn state_account_leaf_hash(
    address: Address32,
    balance: Balance,
    next_nonce: Nonce,
) -> Result<Hash32, CryptoError> {
    let mut canonical = [0_u8; 56];
    (address, balance, next_nonce).serialize(&mut canonical.as_mut_slice())?;
    domain_hash("state/account-leaf", &canonical)
}

/// Masks all bits at and below a branch's split bit (MSB-first address order).
pub fn state_branch_prefix(address: Address32, depth: u16) -> Result<Address32, CryptoError> {
    if depth >= STATE_TREE_DEPTH {
        return Err(CryptoError::ProjectionMismatch);
    }
    let mut prefix = address.0;
    let full_bytes = usize::from(depth / 8);
    let remaining = depth % 8;
    prefix[full_bytes] &= 0xff_u8.checked_shl(u32::from(8 - remaining)).unwrap_or(0);
    prefix[full_bytes + 1..].fill(0);
    Ok(Address32(prefix))
}

/// Commits the canonical shared prefix and both nonempty child commitments.
/// Child placement and depth are checked by tree construction/decoding.
pub fn state_branch_hash(
    depth: u16,
    prefix: Address32,
    left: Hash32,
    right: Hash32,
) -> Result<Hash32, CryptoError> {
    if state_branch_prefix(prefix, depth)? != prefix {
        return Err(CryptoError::ProjectionMismatch);
    }
    let mut canonical = [0_u8; 98];
    (depth, prefix, left, right).serialize(&mut canonical.as_mut_slice())?;
    domain_hash("state/branch", &canonical)
}

fn bit_at(key: [u8; 32], depth: u16) -> u8 {
    let depth = usize::from(depth);
    (key[depth / 8] >> (7 - depth % 8)) & 1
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
    fn canonical_encoding_and_prefix_bounds() {
        for depth in 0..STATE_TREE_DEPTH {
            let prefix = state_branch_prefix(Address32([0xff; 32]), depth).unwrap();
            for bit in 0..STATE_TREE_DEPTH {
                assert_eq!(bit_at(prefix.0, bit), u8::from(bit < depth));
            }
            let left = Hash32([0x55; 32]);
            let right = Hash32([0xaa; 32]);
            let bytes = borsh::to_vec(&(depth, prefix, left, right)).unwrap();
            assert_eq!(bytes.len(), 98);
            assert_eq!(
                state_branch_hash(depth, prefix, left, right).unwrap(),
                domain_hash("state/branch", &bytes).unwrap()
            );
            let mut invalid = prefix;
            invalid.0[31] |= 1;
            assert!(state_branch_hash(depth, invalid, left, right).is_err());
        }
        for depth in [256, u16::MAX] {
            assert!(
                state_branch_hash(depth, Address32([0; 32]), Hash32::ZERO, Hash32::ZERO).is_err()
            );
        }
        assert_ne!(
            state_root(&[(Address32([0; 32]), Balance(0), Nonce(0))]).unwrap(),
            empty_state_root().unwrap()
        );
    }
}
