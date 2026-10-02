//! Retain live block bodies independently of replayable execution states.

use execution::ExecutedBlock;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use store::Head;
use types::{BlockId, BlockValue, Hash32};

#[derive(Clone, Debug)]
pub struct RetainedBlock {
    pub value: BlockValue,
    pub state_root: Hash32,
    pub canonical_bytes: Arc<[u8]>,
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
            canonical_bytes: executed.shared_canonical_block_bytes(),
        }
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

/// Finality makes sibling branches obsolete, regardless of their height.
/// Follow retained bodies because intermediate execution states may be evicted.
pub fn retain_executed_descendants(
    graph: &mut BTreeMap<BlockId, Arc<ExecutedBlock>>,
    bodies: &mut BTreeMap<BlockId, RetainedBlock>,
    head: Head,
) {
    let mut ordered = bodies
        .values()
        .filter(|block| block.value.height > head.height)
        .map(|block| {
            (
                block.value.height,
                block.value.block_id,
                block.value.parent_block_id,
            )
        })
        .collect::<Vec<_>>();
    ordered.sort_unstable();
    let mut retained = BTreeSet::from([head.block_id]);
    for (_, id, parent) in ordered {
        if retained.contains(&parent) {
            retained.insert(id);
        }
    }
    retained.remove(&head.block_id);
    bodies.retain(|id, _| retained.contains(id));
    graph.retain(|id, _| retained.contains(id));
}
