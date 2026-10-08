//! Bounded subtree work; scheduling belongs to the caller's execution pool.

use std::{collections::BTreeMap, ops::Range, sync::Arc};

use super::{AccountState, Address32, CryptoError, PatriciaNode, StateError, StateSnapshot};

const MIN_PARTITION_UPDATES: usize = 256;
const MIN_BACKED_PARTITION_UPDATES: usize = 512;

struct UpdateContext {
    // The snapshot also retains any backing-store lease until all jobs finish.
    parent: StateSnapshot,
    updates: Arc<[(Address32, AccountState)]>,
}

enum Part {
    Subtree {
        existing: Option<Arc<PatriciaNode>>,
        range: Range<usize>,
    },
    Branch {
        existing: Option<Arc<PatriciaNode>>,
        resolved: Option<Arc<PatriciaNode>>,
        depth: u16,
        left: usize,
        right: usize,
    },
}

/// An immutable-parent update split into disjoint, bounded subtree jobs.
pub struct StateUpdatePlan {
    context: Arc<UpdateContext>,
    parts: Vec<Part>,
}

/// Owned CPU work with no permission to publish or persist a new snapshot.
pub struct StateUpdateJob {
    context: Arc<UpdateContext>,
    index: usize,
    existing: Option<Arc<PatriciaNode>>,
    range: Range<usize>,
}

struct UpdatedSubtree {
    tree: Option<Arc<PatriciaNode>>,
    added_accounts: usize,
}

/// A result bound to one plan and partition, including any computation error.
pub struct StateUpdateResult {
    context: Arc<UpdateContext>,
    index: usize,
    result: Result<UpdatedSubtree, StateError>,
}

impl StateSnapshot {
    /// Plans at most `max_jobs.max(1)` disjoint subtree jobs. Small batches retain
    /// serial scheduling and the same update algorithm.
    #[must_use]
    pub fn plan_update(
        &self,
        updates: &BTreeMap<Address32, AccountState>,
        max_jobs: usize,
    ) -> StateUpdatePlan {
        let context = Arc::new(UpdateContext {
            parent: self.clone(),
            updates: updates
                .iter()
                .map(|(address, state)| (*address, *state))
                .collect(),
        });
        let mut plan = StateUpdatePlan {
            parts: vec![Part::Subtree {
                existing: self.inner.tree.clone(),
                range: 0..updates.len(),
            }],
            context,
        };
        plan.partition(
            max_jobs,
            if self.inner.storage.is_some() {
                MIN_BACKED_PARTITION_UPDATES
            } else {
                MIN_PARTITION_UPDATES
            },
        );
        plan
    }
}

impl StateUpdatePlan {
    pub(super) fn partition(&mut self, max_jobs: usize, minimum: usize) {
        let max_jobs = max_jobs
            .max(1)
            .min((self.context.updates.len() / minimum).max(1));
        let mut jobs = self
            .parts
            .iter()
            .filter(|part| matches!(part, Part::Subtree { range, .. } if !range.is_empty()))
            .count();
        while jobs < max_jobs {
            // ponytail: scan a frontier bounded by jobs * tree depth; use a heap
            // only if measurements justify very wide execution pools.
            let candidate = self
                .parts
                .iter()
                .enumerate()
                .filter_map(|(index, part)| match part {
                    Part::Subtree { range, .. } if range.len() >= minimum.saturating_mul(2) => {
                        Some((index, range.len()))
                    }
                    _ => None,
                })
                .max_by_key(|(_, len)| *len);
            let Some((index, _)) = candidate else {
                break;
            };
            let Part::Subtree { existing, range } = &self.parts[index] else {
                unreachable!()
            };
            let resolved = if let Some(PatriciaNode::Stored(descriptor)) = existing.as_deref() {
                let Some(storage) = self.context.parent.inner.storage.as_ref() else {
                    break;
                };
                let Ok(node) = storage.load(*descriptor) else {
                    // The unsplit job reports storage errors through ordinary execution.
                    break;
                };
                Some(node)
            } else {
                existing.clone()
            };
            let Some(split) = PatriciaNode::split_update(
                existing.as_ref(),
                resolved.as_ref(),
                &self.context.updates[range.clone()],
            ) else {
                break;
            };
            let middle = range.start + split.index;
            let depth = split.depth;
            let left = Part::Subtree {
                existing: split.left.cloned(),
                range: range.start..middle,
            };
            let right = Part::Subtree {
                existing: split.right.cloned(),
                range: middle..range.end,
            };
            jobs += usize::from(middle > range.start && middle < range.end);
            self.parts[index] = Part::Branch {
                existing: existing.clone(),
                resolved,
                depth,
                left: self.parts.len(),
                right: self.parts.len() + 1,
            };
            self.parts.push(left);
            self.parts.push(right);
        }
    }

    /// Each returned job owns its parent lease and shared input range.
    #[must_use]
    pub fn jobs(&self) -> Vec<StateUpdateJob> {
        self.parts
            .iter()
            .enumerate()
            .filter_map(|(index, part)| match part {
                Part::Subtree { existing, range } if !range.is_empty() => Some(StateUpdateJob {
                    context: Arc::clone(&self.context),
                    index,
                    existing: existing.clone(),
                    range: range.clone(),
                }),
                _ => None,
            })
            .collect()
    }

    /// Merges successful results in tree order and persists a backed snapshot
    /// once. Completion order cannot change the root or chosen computation error.
    ///
    /// # Errors
    /// Rejects missing, duplicate or foreign results; propagates computation and
    /// storage errors without publishing a partial snapshot.
    pub fn finish(self, results: Vec<StateUpdateResult>) -> Result<StateSnapshot, StateError> {
        let mut completed: Vec<Option<Result<UpdatedSubtree, StateError>>> =
            std::iter::repeat_with(|| None)
                .take(self.parts.len())
                .collect();
        for result in results {
            if !Arc::ptr_eq(&self.context, &result.context)
                || !matches!(self.parts.get(result.index), Some(Part::Subtree { range, .. }) if !range.is_empty())
                || completed[result.index].is_some()
            {
                return Err(StateError::InvalidUpdateResults);
            }
            completed[result.index] = Some(result.result);
        }
        if self.parts.iter().enumerate().any(|(index, part)| {
            matches!(part, Part::Subtree { range, .. } if !range.is_empty())
                && completed[index].is_none()
        }) {
            return Err(StateError::InvalidUpdateResults);
        }
        if self.context.updates.is_empty() {
            return Ok(self.context.parent.clone());
        }
        let updated = self.merge(0, &mut completed)?;
        let count = self
            .context
            .parent
            .account_count()
            .checked_add(updated.added_accounts)
            .ok_or(StateError::InvalidUpdateResults)?;
        self.context.parent.finish_update(updated.tree, count)
    }

    fn merge(
        &self,
        index: usize,
        completed: &mut [Option<Result<UpdatedSubtree, StateError>>],
    ) -> Result<UpdatedSubtree, StateError> {
        match &self.parts[index] {
            Part::Subtree { existing, range } if range.is_empty() => Ok(UpdatedSubtree {
                tree: existing.clone(),
                added_accounts: 0,
            }),
            Part::Subtree { .. } => completed[index]
                .take()
                .ok_or(StateError::InvalidUpdateResults)?,
            Part::Branch {
                existing,
                resolved,
                depth,
                left,
                right,
            } => {
                let left = self.merge(*left, completed)?;
                let right = self.merge(*right, completed)?;
                let added_accounts = left
                    .added_accounts
                    .checked_add(right.added_accounts)
                    .ok_or(StateError::InvalidUpdateResults)?;
                let tree = PatriciaNode::merge_update(
                    existing.as_ref(),
                    resolved.as_ref(),
                    *depth,
                    left.tree.ok_or(CryptoError::ProjectionMismatch)?,
                    right.tree.ok_or(CryptoError::ProjectionMismatch)?,
                )?;
                Ok(UpdatedSubtree {
                    tree: Some(tree),
                    added_accounts,
                })
            }
        }
    }
}

impl StateUpdateJob {
    /// Computes this partition using the ordinary immutable state update.
    #[must_use]
    pub fn execute(self) -> StateUpdateResult {
        let result = (|| {
            let mut added_accounts = 0;
            let tree = PatriciaNode::update(
                self.existing.as_ref(),
                &self.context.updates[self.range.clone()],
                self.context.parent.inner.storage.as_ref(),
                &mut added_accounts,
            )?;
            Ok(UpdatedSubtree {
                tree,
                added_accounts,
            })
        })();
        StateUpdateResult {
            context: self.context,
            index: self.index,
            result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_partitions_report_leftmost_error_without_changing_parent() {
        let parent = StateSnapshot::empty();
        let updates = [0, 0x40, 0x80, 0xc0]
            .map(|byte| (Address32([byte; 32]), AccountState::default()))
            .into();
        let mut plan = parent.plan_update(&updates, 1);
        plan.partition(4, 1);
        let mut results = plan
            .jobs()
            .into_iter()
            .map(|job| {
                let address = job.context.updates[job.range.start].0;
                StateUpdateResult {
                    context: job.context,
                    index: job.index,
                    result: Err(StateError::DuplicateUpdate(address)),
                }
            })
            .collect::<Vec<_>>();
        results.reverse();
        assert!(
            matches!(plan.finish(results), Err(StateError::DuplicateUpdate(address)) if address == Address32([0; 32]))
        );
        assert_eq!(parent, StateSnapshot::empty());
    }
}
