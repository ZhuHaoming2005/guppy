//! Retain live block bodies independently of replayable execution states.

use execution::ExecutedBlock;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use types::{BlockId, BlockValue, Hash32};

#[derive(Clone, Debug)]
pub struct RetainedBlock {
    pub value: BlockValue,
    pub state_root: Hash32,
    /// Committed bodies are read from the ledger; ancestry metadata stays live.
    pub canonical_bytes: Option<Arc<[u8]>>,
}

impl RetainedBlock {
    #[must_use]
    pub fn from_executed(executed: &ExecutedBlock) -> Self {
        let header = &executed.block().header;
        Self {
            value: BlockValue {
                block_id: executed.block_id(),
                parent_block_id: header.parent_block_id,
                height: header.height,
            },
            state_root: header.state_root,
            canonical_bytes: Some(executed.shared_canonical_block_bytes()),
        }
    }

    pub fn matches_execution(&self, executed: &ExecutedBlock) -> bool {
        let header = &executed.block().header;
        self.value.block_id == executed.block_id()
            && self.value.parent_block_id == header.parent_block_id
            && self.value.height == header.height
            && self.state_root == header.state_root
            && self
                .canonical_bytes
                .as_ref()
                .is_none_or(|bytes| bytes.as_ref() == executed.canonical_block_bytes())
    }
}

/// Live roots retain their bodies and ancestry; only worker-held execution
/// handles pin state snapshots. Evict old replayable states under the host-held
/// reference guard without imposing a limit on a valid chain's body ancestry.
/// Returns the number of execution entries removed.
pub fn reclaim_executed_branches(
    graph: &mut BTreeMap<BlockId, Arc<ExecutedBlock>>,
    bodies: &mut BTreeMap<BlockId, RetainedBlock>,
    mut roots: BTreeSet<BlockId>,
    desired_len: usize,
) -> usize {
    roots.extend(
        graph
            .iter()
            .filter_map(|(id, block)| (Arc::strong_count(block) > 1).then_some(*id)),
    );
    let mut retained = BTreeSet::new();
    for root in roots {
        let mut id = root;
        while let Some(block) = bodies.get(&id) {
            if !retained.insert(id) {
                break;
            }
            id = block.value.parent_block_id;
        }
    }
    let before = graph.len();
    bodies.retain(|id, _| retained.contains(id));
    graph.retain(|id, _| retained.contains(id));
    let mut candidates = graph
        .iter()
        .filter(|(_, block)| Arc::strong_count(block) == 1)
        .map(|(id, block)| (block.block().header.height, *id))
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    for (_, id) in candidates
        .into_iter()
        .take(graph.len().saturating_sub(desired_len))
    {
        graph.remove(&id);
    }
    before - graph.len()
}
