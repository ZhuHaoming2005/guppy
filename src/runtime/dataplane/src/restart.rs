//! Body retention for mode-scoped private restart projections.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use store::{ProtocolBlock, ProtocolBlockUpdate};
use types::BlockId;

use crate::RetainedBlock;

/// Codec-owned references keyed by opaque private-state key. `None` deletes a key.
pub type RestartReferences = BTreeMap<Vec<u8>, Option<Vec<BlockId>>>;

#[derive(Default)]
pub struct RestartBlocks {
    references: RestartReferences,
    root_counts: BTreeMap<BlockId, usize>,
    persisted: BTreeSet<BlockId>,
}

impl RestartBlocks {
    pub fn roots<'a>(
        &'a self,
        graph: &'a BTreeMap<BlockId, RetainedBlock>,
    ) -> impl Iterator<Item = BlockId> + 'a {
        let sparse = self.root_counts.len() < graph.len();
        sparse
            .then(|| self.root_counts.keys())
            .into_iter()
            .flatten()
            .filter(|id| graph.contains_key(*id))
            .chain(
                (!sparse)
                    .then(|| graph.keys())
                    .into_iter()
                    .flatten()
                    .filter(|id| self.root_counts.contains_key(*id)),
            )
            .copied()
    }

    #[must_use]
    pub fn new(references: RestartReferences, persisted: BTreeSet<BlockId>) -> Self {
        let mut root_counts = BTreeMap::new();
        for id in references.values().flatten().flatten() {
            *root_counts.entry(*id).or_default() += 1;
        }
        Self {
            references,
            root_counts,
            persisted,
        }
    }

    /// Only new bodies are written. Existing bodies are kept until the last
    /// referencing record (including a child's ancestry) is released.
    #[must_use]
    pub fn plan(
        &self,
        changes: &RestartReferences,
        graph: &BTreeMap<BlockId, RetainedBlock>,
        finalized_height: u64,
    ) -> ProtocolBlockUpdate {
        // Project counts for changed keys only. Unchanged projection records may
        // contain an arbitrarily long finalized history; only roots present in
        // the resident graph can retain unfinalized bodies here. A valid live
        // chain's ancestry remains uncapped.
        let mut adjustments = BTreeMap::<BlockId, (usize, usize)>::new();
        for (key, refs) in changes {
            for id in self.references.get(key).into_iter().flatten().flatten() {
                adjustments.entry(*id).or_default().0 += 1;
            }
            for id in refs.iter().flatten() {
                adjustments.entry(*id).or_default().1 += 1;
            }
        }
        let sparse = self.root_counts.len().saturating_add(adjustments.len()) < graph.len();
        let candidates = sparse
            .then(|| {
                self.root_counts.keys().chain(
                    adjustments
                        .keys()
                        .filter(|id| !self.root_counts.contains_key(*id)),
                )
            })
            .into_iter()
            .flatten()
            .chain((!sparse).then(|| graph.keys()).into_iter().flatten());
        let roots = candidates.filter(|id| {
            let (removed, added) = adjustments.get(*id).copied().unwrap_or_default();
            self.root_counts.get(*id).copied().unwrap_or_default() - removed + added > 0
        });
        let mut retained = BTreeSet::new();
        for root in roots {
            let mut id = *root;
            while let Some(block) = graph.get(&id) {
                if block.value.height <= finalized_height || !retained.insert(id) {
                    break;
                }
                id = block.value.parent_block_id;
            }
        }
        ProtocolBlockUpdate {
            inserted: retained
                .difference(&self.persisted)
                .map(|id| {
                    let block = &graph[id];
                    ProtocolBlock {
                        block_id: *id,
                        height: block.value.height,
                        canonical_bytes: Arc::clone(&block.canonical_bytes),
                    }
                })
                .collect(),
            removed: self.persisted.difference(&retained).copied().collect(),
        }
    }

    /// Called only after the store accepts the matching private-state delta.
    pub fn committed(&mut self, changes: RestartReferences, blocks: &ProtocolBlockUpdate) {
        for (key, refs) in changes {
            if let Some(Some(previous)) = self.references.remove(&key) {
                for id in previous {
                    let count = self.root_counts.get_mut(&id).expect("indexed restart root");
                    *count -= 1;
                    if *count == 0 {
                        self.root_counts.remove(&id);
                    }
                }
            }
            for id in refs.iter().flatten() {
                *self.root_counts.entry(*id).or_default() += 1;
            }
            if refs.is_some() {
                self.references.insert(key, refs);
            }
        }
        self.persisted
            .extend(blocks.inserted.iter().map(|block| block.block_id));
        for id in &blocks.removed {
            self.persisted.remove(id);
        }
    }
}
