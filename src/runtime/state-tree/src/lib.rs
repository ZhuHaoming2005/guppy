#![forbid(unsafe_code)]
#![doc = "Structurally shared incremental account state and sparse Merkle versions."]

use crypto::{
    CryptoError, StateAccount, empty_state_hashes, state_account_leaf_hash, state_branch_hash,
};
use std::{collections::BTreeMap, sync::Arc};
use thiserror::Error;
use types::{Address32, Balance, ChangedAccount, Hash32, Nonce};

mod storage;
pub use storage::StateStorage;
use storage::{NodeDescriptor, RootLease};

const TREE_DEPTH: u16 = 256;

/// The deterministic application state stored at one account address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    pub balance: Balance,
    pub next_nonce: Nonce,
}

/// One final account value in an incremental state update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountUpdate {
    pub address: Address32,
    pub state: AccountState,
}

impl From<(Address32, AccountState)> for AccountUpdate {
    fn from((address, state): (Address32, AccountState)) -> Self {
        Self { address, state }
    }
}

impl From<ChangedAccount> for AccountUpdate {
    fn from(account: ChangedAccount) -> Self {
        Self {
            address: account.address,
            state: AccountState {
                balance: account.balance,
                next_nonce: account.next_nonce,
            },
        }
    }
}

/// Minimal read-only account-state boundary used by deterministic execution.
pub trait StateView {
    fn account(&self, address: Address32) -> AccountState;
    /// # Errors
    /// Returns an unavailable/corrupt local state error.
    fn try_account(&self, address: Address32) -> Result<AccountState, StateError> {
        Ok(self.account(address))
    }
}

/// One resident node in the compressed sparse tree.
///
/// Unary paths are represented by the distance between `depth` values rather
/// than by 256 materialized map entries. `hash` is the frozen sparse-tree
/// commitment at this node's own depth; [`PatriciaNode::expanded_hash`] folds
/// the skipped empty siblings back in when an ancestor needs its child
/// commitment.
#[derive(Debug, PartialEq, Eq)]
enum PatriciaNode {
    Stored(NodeDescriptor),
    Leaf {
        address: Address32,
        state: AccountState,
        hash: Hash32,
    },
    Branch {
        depth: u16,
        representative: Address32,
        left: Arc<Self>,
        right: Arc<Self>,
        left_hash: Hash32,
        right_hash: Hash32,
        hash: Hash32,
    },
}

impl PatriciaNode {
    fn leaf(address: Address32, state: AccountState, hash: Hash32) -> Arc<Self> {
        Arc::new(Self::Leaf {
            address,
            state,
            hash,
        })
    }

    fn depth(&self) -> u16 {
        match self {
            Self::Stored(descriptor) => descriptor.depth,
            Self::Leaf { .. } => TREE_DEPTH,
            Self::Branch { depth, .. } => *depth,
        }
    }

    fn representative(&self) -> Address32 {
        match self {
            Self::Stored(descriptor) => descriptor.representative,
            Self::Leaf { address, .. } => *address,
            Self::Branch { representative, .. } => *representative,
        }
    }

    fn hash(&self) -> Hash32 {
        match self {
            Self::Stored(descriptor) => descriptor.hash,
            Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
        }
    }

    fn expanded_hash(&self, target_depth: u16, empty: &[Hash32]) -> Result<Hash32, CryptoError> {
        let node_depth = self.depth();
        if target_depth > node_depth || usize::from(node_depth) >= empty.len() {
            return Err(CryptoError::ProjectionMismatch);
        }
        let representative = self.representative();
        let mut hash = self.hash();
        for depth in (target_depth..node_depth).rev() {
            let empty_child = empty
                .get(usize::from(depth) + 1)
                .copied()
                .ok_or(CryptoError::ProjectionMismatch)?;
            hash = if address_bit(representative, depth) == 0 {
                state_branch_hash(depth, hash, empty_child)?
            } else {
                state_branch_hash(depth, empty_child, hash)?
            };
        }
        Ok(hash)
    }

    fn branch(
        depth: u16,
        left: Arc<Self>,
        right: Arc<Self>,
        empty: &[Hash32],
    ) -> Result<Arc<Self>, CryptoError> {
        if depth >= TREE_DEPTH
            || left.depth() <= depth
            || right.depth() <= depth
            || address_bit(left.representative(), depth) != 0
            || address_bit(right.representative(), depth) != 1
        {
            return Err(CryptoError::ProjectionMismatch);
        }
        let child_depth = depth + 1;
        let left_hash = left.expanded_hash(child_depth, empty)?;
        let right_hash = right.expanded_hash(child_depth, empty)?;
        let hash = state_branch_hash(depth, left_hash, right_hash)?;
        Ok(Arc::new(Self::Branch {
            depth,
            representative: left.representative(),
            left,
            right,
            left_hash,
            right_hash,
            hash,
        }))
    }

    fn replace_left(
        depth: u16,
        left: Arc<Self>,
        right: &Arc<Self>,
        right_hash: Hash32,
        empty: &[Hash32],
    ) -> Result<Arc<Self>, CryptoError> {
        let left_hash = left.expanded_hash(depth + 1, empty)?;
        let hash = state_branch_hash(depth, left_hash, right_hash)?;
        Ok(Arc::new(Self::Branch {
            depth,
            representative: left.representative(),
            left,
            right: Arc::clone(right),
            left_hash,
            right_hash,
            hash,
        }))
    }

    fn replace_right(
        depth: u16,
        representative: Address32,
        left: &Arc<Self>,
        left_hash: Hash32,
        right: Arc<Self>,
        empty: &[Hash32],
    ) -> Result<Arc<Self>, CryptoError> {
        let right_hash = right.expanded_hash(depth + 1, empty)?;
        let hash = state_branch_hash(depth, left_hash, right_hash)?;
        Ok(Arc::new(Self::Branch {
            depth,
            representative,
            left: Arc::clone(left),
            right,
            left_hash,
            right_hash,
            hash,
        }))
    }

    fn insert(
        existing: Option<&Arc<Self>>,
        address: Address32,
        state: AccountState,
        leaf_hash: Hash32,
        empty: &[Hash32],
        storage: Option<&Arc<StateStorage>>,
    ) -> Result<Arc<Self>, StateError> {
        let Some(existing) = existing else {
            return Ok(Self::leaf(address, state, leaf_hash));
        };
        let resolved;
        let existing = if let Self::Stored(descriptor) = existing.as_ref() {
            resolved = storage
                .ok_or_else(|| StateError::Storage("missing state backing".into()))?
                .load(*descriptor)?;
            &resolved
        } else {
            existing
        };
        match existing.as_ref() {
            Self::Stored(_) => unreachable!("storage resolves one concrete node"),
            Self::Leaf {
                address: current,
                hash: current_hash,
                ..
            } if *current == address => {
                if *current_hash == leaf_hash {
                    Ok(Arc::clone(existing))
                } else {
                    Ok(Self::leaf(address, state, leaf_hash))
                }
            }
            Self::Leaf {
                address: current, ..
            } => {
                let depth = common_prefix_depth(*current, address);
                let leaf = Self::leaf(address, state, leaf_hash);
                if address_bit(address, depth) == 0 {
                    Ok(Self::branch(depth, leaf, Arc::clone(existing), empty)?)
                } else {
                    Ok(Self::branch(depth, Arc::clone(existing), leaf, empty)?)
                }
            }
            Self::Branch {
                depth,
                representative,
                left,
                right,
                left_hash,
                right_hash,
                ..
            } => {
                let common = common_prefix_depth(*representative, address);
                if common < *depth {
                    let leaf = Self::leaf(address, state, leaf_hash);
                    if address_bit(address, common) == 0 {
                        Ok(Self::branch(common, leaf, Arc::clone(existing), empty)?)
                    } else {
                        Ok(Self::branch(common, Arc::clone(existing), leaf, empty)?)
                    }
                } else if address_bit(address, *depth) == 0 {
                    let replacement =
                        Self::insert(Some(left), address, state, leaf_hash, empty, storage)?;
                    Ok(Self::replace_left(
                        *depth,
                        replacement,
                        right,
                        *right_hash,
                        empty,
                    )?)
                } else {
                    let replacement =
                        Self::insert(Some(right), address, state, leaf_hash, empty, storage)?;
                    Ok(Self::replace_right(
                        *depth,
                        *representative,
                        left,
                        *left_hash,
                        replacement,
                        empty,
                    )?)
                }
            }
        }
    }

    #[cfg(test)]
    fn node_count(&self) -> usize {
        match self {
            Self::Stored(_) | Self::Leaf { .. } => 1,
            Self::Branch { left, right, .. } => 1 + left.node_count() + right.node_count(),
        }
    }

    #[cfg(test)]
    fn collect_pointers(node: &Arc<Self>, pointers: &mut std::collections::BTreeSet<usize>) {
        pointers.insert(Arc::as_ptr(node) as usize);
        if let Self::Branch { left, right, .. } = node.as_ref() {
            Self::collect_pointers(left, pointers);
            Self::collect_pointers(right, pointers);
        }
    }

    #[cfg(test)]
    fn count_shared_pointers(
        node: &Arc<Self>,
        pointers: &std::collections::BTreeSet<usize>,
        shared: &mut usize,
    ) {
        if pointers.contains(&(Arc::as_ptr(node) as usize)) {
            *shared += 1;
        }
        if let Self::Branch { left, right, .. } = node.as_ref() {
            Self::count_shared_pointers(left, pointers, shared);
            Self::count_shared_pointers(right, pointers, shared);
        }
    }
}

#[derive(Debug)]
struct SnapshotInner {
    account_count: usize,
    storage: Option<Arc<StateStorage>>,
    _lease: Option<RootLease>,
    tree: Option<Arc<PatriciaNode>>,
    root: Hash32,
}

/// An immutable account snapshot backed by a compressed sparse tree.
///
/// Cloning is constant time. Applying a batch path-copies only affected
/// sparse-Merkle paths; the source snapshot remains unchanged.
#[derive(Clone, Debug)]
pub struct StateSnapshot {
    inner: Arc<SnapshotInner>,
}

impl StateSnapshot {
    /// Constructs the empty state.
    ///
    /// # Panics
    ///
    /// Panics only if the compile-time registered state hash domains become
    /// invalid, which would also make every core state-root operation fail.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(SnapshotInner {
                account_count: 0,
                storage: None,
                _lease: None,
                tree: None,
                root: empty_state_hashes().expect("fixed state hash domains are valid")[0],
            }),
        }
    }

    /// Constructs a snapshot from explicit account values.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::DuplicateAccount`] for duplicate addresses or a
    /// cryptographic error if a frozen state hash cannot be computed.
    pub fn new<I>(accounts: I) -> Result<Self, StateError>
    where
        I: IntoIterator<Item = (Address32, AccountState)>,
    {
        let mut ordered = BTreeMap::new();
        for (address, state) in accounts {
            if ordered.insert(address, state).is_some() {
                return Err(StateError::DuplicateAccount(address));
            }
        }
        Self::empty().apply_ordered(&ordered)
    }

    /// Constructs a snapshot from any core account projection.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate addresses or a state hashing failure.
    pub fn from_accounts<A: StateAccount>(accounts: &[A]) -> Result<Self, StateError> {
        Self::new(accounts.iter().map(|account| {
            (
                account.address(),
                AccountState {
                    balance: account.balance(),
                    next_nonce: account.next_nonce(),
                },
            )
        }))
    }

    /// Returns the explicit account value, or the protocol's implicit zero account.
    #[must_use]
    pub fn account(&self, address: Address32) -> AccountState {
        self.explicit_account(address).unwrap_or_default()
    }

    fn explicit_account(&self, address: Address32) -> Option<AccountState> {
        self.try_explicit_account(address)
            .expect("local execution state storage failed")
    }

    /// Reads an account without hiding a backing-store failure as an empty account.
    /// # Errors
    /// Returns a local state-storage or integrity error.
    pub fn try_account(&self, address: Address32) -> Result<AccountState, StateError> {
        Ok(self.try_explicit_account(address)?.unwrap_or_default())
    }

    fn try_explicit_account(&self, address: Address32) -> Result<Option<AccountState>, StateError> {
        let Some(mut node) = self.inner.tree.clone() else {
            return Ok(None);
        };
        loop {
            match node.as_ref() {
                PatriciaNode::Stored(descriptor) => {
                    node = self
                        .inner
                        .storage
                        .as_ref()
                        .ok_or_else(|| StateError::Storage("missing state backing".into()))?
                        .load(*descriptor)?;
                }
                PatriciaNode::Leaf {
                    address: current,
                    state,
                    ..
                } => return Ok((*current == address).then_some(*state)),
                PatriciaNode::Branch {
                    depth,
                    representative,
                    left,
                    right,
                    ..
                } => {
                    if common_prefix_depth(*representative, address) < *depth {
                        return Ok(None);
                    }
                    node = Arc::clone(if address_bit(address, *depth) == 0 {
                        left
                    } else {
                        right
                    });
                }
            }
        }
    }

    /// Moves a version into bounded backing storage; descendants retain it.
    /// # Errors
    /// Returns an encoding, database-capacity or storage error.
    pub fn backed_by(&self, storage: Arc<StateStorage>) -> Result<Self, StateError> {
        if self.inner.storage.is_some() {
            return Ok(self.clone());
        }
        let (tree, lease) = match self.inner.tree.as_ref() {
            Some(tree) => {
                let (tree, lease) = storage.persist(tree)?;
                (Some(tree), Some(lease))
            }
            None => (None, None),
        };
        Ok(Self {
            inner: Arc::new(SnapshotInner {
                tree,
                _lease: lease,
                storage: Some(storage),
                root: self.root(),
                account_count: self.account_count(),
            }),
        })
    }

    /// Returns whether the address has an explicit leaf in the state tree.
    #[must_use]
    pub fn contains_account(&self, address: Address32) -> bool {
        self.explicit_account(address).is_some()
    }

    /// Streams explicit accounts in address order with a depth-bounded cursor.
    /// # Panics
    /// Panics on a failed backing read. Runtime consumers use `try_iter_accounts`.
    pub fn iter_accounts(&self) -> impl Iterator<Item = (Address32, AccountState)> {
        self.try_iter_accounts(false)
            .map(|account| account.expect("local execution state storage failed"))
    }

    /// Streams accounts with explicit backing errors and a pinned version.
    #[must_use]
    pub fn try_iter_accounts(&self, reverse: bool) -> AccountIterator {
        AccountIterator {
            pending: self.inner.tree.iter().cloned().collect(),
            snapshot: Arc::clone(&self.inner),
            reverse,
            failed: false,
        }
    }

    /// Materializes explicit accounts in strictly ascending address order.
    #[must_use]
    pub fn ordered_accounts(&self) -> Vec<(Address32, AccountState)> {
        self.iter_accounts().collect()
    }

    /// Returns the number of explicit account leaves without materializing them.
    #[must_use]
    pub fn account_count(&self) -> usize {
        self.inner.account_count
    }

    #[cfg(test)]
    fn resident_node_count(&self) -> usize {
        self.inner
            .tree
            .as_deref()
            .map_or(0, PatriciaNode::node_count)
    }

    #[cfg(test)]
    fn shared_resident_node_count(&self, other: &Self) -> usize {
        use std::collections::BTreeSet;

        let mut ours = BTreeSet::new();
        if let Some(root) = &self.inner.tree {
            PatriciaNode::collect_pointers(root, &mut ours);
        }
        let mut shared = 0;
        if let Some(root) = &other.inner.tree {
            PatriciaNode::count_shared_pointers(root, &ours, &mut shared);
        }
        shared
    }

    /// Returns the exact frozen sparse-Merkle state root.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        self.inner.root
    }

    /// Applies one address-unique batch independent of input ordering.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::DuplicateUpdate`] for repeated addresses or a
    /// cryptographic error if an affected sparse-tree path cannot be hashed.
    pub fn apply_batch<I, U>(&self, updates: I) -> Result<Self, StateError>
    where
        I: IntoIterator<Item = U>,
        U: Into<AccountUpdate>,
    {
        let mut ordered = BTreeMap::new();
        for update in updates {
            let update = update.into();
            if ordered.insert(update.address, update.state).is_some() {
                return Err(StateError::DuplicateUpdate(update.address));
            }
        }
        self.apply_ordered(&ordered)
    }

    /// Applies an already address-unique ordered map without rebuilding its index.
    ///
    /// # Errors
    /// Returns a cryptographic error if an affected sparse-tree path cannot be hashed.
    pub fn apply_ordered(
        &self,
        updates: &BTreeMap<Address32, AccountState>,
    ) -> Result<Self, StateError> {
        if updates.is_empty() {
            return Ok(self.clone());
        }

        let empty = empty_state_hashes()?;
        let mut account_count = self.inner.account_count;
        let mut tree = self.inner.tree.clone();
        for (address, state) in updates {
            let current = self.try_explicit_account(*address)?;
            if current == Some(*state) {
                continue;
            }
            if current.is_none() {
                account_count += 1;
            }
            tree = Some(PatriciaNode::insert(
                tree.as_ref(),
                *address,
                *state,
                state_account_leaf_hash(*address, state.balance, state.next_nonce)?,
                empty,
                self.inner.storage.as_ref(),
            )?);
        }

        let root = tree
            .as_deref()
            .map(|node| node.expanded_hash(0, empty))
            .transpose()?
            .unwrap_or(empty[0]);
        let (tree, lease) = match (tree, self.inner.storage.as_ref()) {
            (Some(tree), Some(storage)) => {
                let (tree, lease) = storage.persist(&tree)?;
                (Some(tree), Some(lease))
            }
            (tree, _) => (tree, None),
        };
        Ok(Self {
            inner: Arc::new(SnapshotInner {
                account_count,
                storage: self.inner.storage.clone(),
                _lease: lease,
                tree,
                root,
            }),
        })
    }
}

/// An ordered state cursor that retains only the traversal frontier.
pub struct AccountIterator {
    pending: Vec<Arc<PatriciaNode>>,
    snapshot: Arc<SnapshotInner>,
    reverse: bool,
    failed: bool,
}

impl Iterator for AccountIterator {
    type Item = Result<(Address32, AccountState), StateError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        while let Some(node) = self.pending.pop() {
            match node.as_ref() {
                PatriciaNode::Stored(descriptor) => {
                    let result = self
                        .snapshot
                        .storage
                        .as_ref()
                        .ok_or_else(|| StateError::Storage("missing state backing".into()))
                        .and_then(|storage| storage.load(*descriptor));
                    match result {
                        Ok(node) => self.pending.push(node),
                        Err(error) => {
                            self.failed = true;
                            return Some(Err(error));
                        }
                    }
                }
                PatriciaNode::Leaf { address, state, .. } => return Some(Ok((*address, *state))),
                PatriciaNode::Branch { left, right, .. } => {
                    let (first, last) = if self.reverse {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    self.pending.push(Arc::clone(last));
                    self.pending.push(Arc::clone(first));
                }
            }
        }
        None
    }
}

impl PartialEq for StateSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root() && self.account_count() == other.account_count()
    }
}
impl Eq for StateSnapshot {}

impl StateView for StateSnapshot {
    fn try_account(&self, address: Address32) -> Result<AccountState, StateError> {
        Self::try_account(self, address)
    }
    fn account(&self, address: Address32) -> AccountState {
        Self::account(self, address)
    }
}

fn address_bit(address: Address32, depth: u16) -> u8 {
    debug_assert!(depth < TREE_DEPTH);
    let depth = usize::from(depth);
    (address.0[depth / 8] >> (7 - depth % 8)) & 1
}

fn common_prefix_depth(left: Address32, right: Address32) -> u16 {
    for (index, (left, right)) in left.0.into_iter().zip(right.0).enumerate() {
        let different = left ^ right;
        if different != 0 {
            return u16::try_from(index * 8).expect("address depth fits u16")
                + u16::try_from(different.leading_zeros()).expect("byte prefix fits u16");
        }
    }
    TREE_DEPTH
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("execution state storage: {0}")]
    Storage(String),
    #[error("duplicate initial account {0:?}")]
    DuplicateAccount(Address32),
    #[error("duplicate account update {0:?}")]
    DuplicateUpdate(Address32),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests;
