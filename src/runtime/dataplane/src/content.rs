//! Bounded content ownership shared by action workers and the data plane.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use consensus_api::SharedContentAttachment;
use types::ActionObjectRef;

/// Canonical byte allocations plus their strong/weak Arc counters.
#[must_use]
pub fn content_byte_bound(canonical_bytes: usize, allocations: usize) -> Option<usize> {
    std::mem::size_of::<usize>()
        .checked_mul(2)?
        .checked_mul(allocations)?
        .checked_add(canonical_bytes)
}

fn content_arc_charge(canonical_bytes: usize) -> Option<usize> {
    content_byte_bound(canonical_bytes, 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContentInsertError {
    #[error("one object reference resolved to different bytes")]
    Collision,
    #[error("content object exceeds max_sync_object_bytes")]
    ObjectTooLarge,
    #[error("all bounded content-cache entries are pinned")]
    Capacity,
}

/// Bounded opaque content, with allocation-aware charges and explicit action leases.
/// Only released entries with no external shared owner are eligible for eviction.
pub struct BoundedContentCache {
    objects: BTreeMap<ActionObjectRef, Arc<[u8]>>,
    aliases: BTreeMap<ActionObjectRef, Vec<Arc<[u8]>>>,
    insertion_order: VecDeque<ActionObjectRef>,
    active_pins: BTreeMap<ActionObjectRef, usize>,
    resident_bytes: usize,
    max_items: usize,
    max_resident_bytes: usize,
    max_object_bytes: usize,
}

impl BoundedContentCache {
    #[must_use]
    pub fn new(max_items: usize, max_resident_bytes: usize, max_object_bytes: usize) -> Self {
        Self {
            objects: BTreeMap::new(),
            aliases: BTreeMap::new(),
            insertion_order: VecDeque::new(),
            active_pins: BTreeMap::new(),
            resident_bytes: 0,
            max_items,
            max_resident_bytes,
            max_object_bytes,
        }
    }

    /// Acquires the unique attachments of a host-validated action cohort and
    /// pins its declared references. Capacity rejection installs no partial batch.
    ///
    /// # Errors
    /// Rejects conflicting bytes, oversized objects or insufficient resident capacity.
    pub fn acquire(
        &mut self,
        attachments: &[SharedContentAttachment],
        declared_refs: &[ActionObjectRef],
    ) -> Result<Vec<ActionObjectRef>, ContentInsertError> {
        self.retire_unowned_aliases();
        let mut protected = declared_refs.iter().cloned().collect::<BTreeSet<_>>();
        for attachment in attachments {
            protected.insert(ActionObjectRef {
                object_kind: attachment.object_kind,
                object_id: attachment.object_id,
            });
        }
        self.prepare_batch(attachments, &protected)?;
        for attachment in attachments {
            self.insert_shared(
                ActionObjectRef {
                    object_kind: attachment.object_kind,
                    object_id: attachment.object_id,
                },
                Arc::clone(&attachment.canonical_bytes),
                &protected,
            )?;
        }
        for object_ref in &protected {
            *self.active_pins.entry(object_ref.clone()).or_default() += 1;
        }
        Ok(protected.into_iter().collect())
    }

    pub fn release(&mut self, leased: &[ActionObjectRef]) {
        for object_ref in leased {
            let Some(count) = self.active_pins.get_mut(object_ref) else {
                continue;
            };
            *count -= 1;
            if *count == 0 {
                self.active_pins.remove(object_ref);
            }
        }
        self.retire_unowned_aliases();
    }

    pub fn retire_all_leases(&mut self) {
        self.active_pins.clear();
        self.retire_unowned_aliases();
    }

    /// # Errors
    /// Returns the same collision, size and capacity errors as [`Self::acquire`].
    pub fn insert_unpinned(
        &mut self,
        object_ref: ActionObjectRef,
        canonical_bytes: Vec<u8>,
    ) -> Result<(), ContentInsertError> {
        self.insert_shared_unpinned(object_ref, Arc::from(canonical_bytes))
    }

    #[must_use]
    pub fn get(&self, object_ref: &ActionObjectRef) -> Option<Vec<u8>> {
        self.objects
            .get(object_ref)
            .map(|canonical_bytes| canonical_bytes.as_ref().to_vec())
    }

    #[must_use]
    pub fn get_shared(&self, object_ref: &ActionObjectRef) -> Option<Arc<[u8]>> {
        self.objects.get(object_ref).cloned()
    }

    /// # Errors
    /// Returns the same collision, size and capacity errors as [`Self::acquire`].
    pub fn insert_shared_unpinned(
        &mut self,
        object_ref: ActionObjectRef,
        canonical_bytes: Arc<[u8]>,
    ) -> Result<(), ContentInsertError> {
        self.retire_unowned_aliases();
        let (new_items, new_bytes) = self.additional_charge(&object_ref, &canonical_bytes)?;
        self.prepare_capacity(new_items, new_bytes, &BTreeSet::new())?;
        self.insert_shared(object_ref, canonical_bytes, &BTreeSet::new())
    }

    #[must_use]
    pub fn contains_key(&self, object_ref: &ActionObjectRef) -> bool {
        self.objects.contains_key(object_ref)
    }

    #[must_use]
    pub const fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }

    pub fn pinned_refs(&self) -> impl Iterator<Item = &ActionObjectRef> {
        self.active_pins.keys()
    }

    fn prepare_batch(
        &self,
        attachments: &[SharedContentAttachment],
        protected: &BTreeSet<ActionObjectRef>,
    ) -> Result<(), ContentInsertError> {
        let mut new_items = 0_usize;
        let mut new_bytes = 0_usize;
        for attachment in attachments {
            let object_ref = ActionObjectRef {
                object_kind: attachment.object_kind,
                object_id: attachment.object_id,
            };
            let (items, bytes) =
                self.additional_charge(&object_ref, &attachment.canonical_bytes)?;
            new_items = new_items
                .checked_add(items)
                .ok_or(ContentInsertError::Capacity)?;
            new_bytes = new_bytes
                .checked_add(bytes)
                .ok_or(ContentInsertError::Capacity)?;
        }
        self.prepare_capacity(new_items, new_bytes, protected)
    }

    fn additional_charge(
        &self,
        object_ref: &ActionObjectRef,
        canonical_bytes: &Arc<[u8]>,
    ) -> Result<(usize, usize), ContentInsertError> {
        if canonical_bytes.is_empty() || canonical_bytes.len() > self.max_object_bytes {
            return Err(ContentInsertError::ObjectTooLarge);
        }
        Ok(match self.objects.get(object_ref) {
            Some(existing)
                if !Arc::ptr_eq(existing, canonical_bytes)
                    && existing.as_ref() != canonical_bytes.as_ref() =>
            {
                return Err(ContentInsertError::Collision);
            }
            Some(existing)
                if !Arc::ptr_eq(existing, canonical_bytes)
                    && !self.aliases.get(object_ref).is_some_and(|aliases| {
                        aliases
                            .iter()
                            .any(|alias| Arc::ptr_eq(alias, canonical_bytes))
                    })
                    && (Arc::strong_count(existing) > 1
                        || self
                            .aliases
                            .get(object_ref)
                            .is_some_and(|aliases| !aliases.is_empty())) =>
            {
                (
                    0,
                    content_arc_charge(canonical_bytes.len())
                        .ok_or(ContentInsertError::Capacity)?,
                )
            }
            Some(_) => (0, 0),
            None => (
                1,
                content_arc_charge(canonical_bytes.len()).ok_or(ContentInsertError::Capacity)?,
            ),
        })
    }

    fn prepare_capacity(
        &self,
        new_items: usize,
        new_bytes: usize,
        protected: &BTreeSet<ActionObjectRef>,
    ) -> Result<(), ContentInsertError> {
        // Pure pins and inserts that fit alongside every resident need no
        // eviction plan. Size, collision and alias charges are checked first.
        if self
            .objects
            .len()
            .checked_add(new_items)
            .is_some_and(|items| items <= self.max_items)
            && self
                .resident_bytes
                .checked_add(new_bytes)
                .is_some_and(|bytes| bytes <= self.max_resident_bytes)
        {
            return Ok(());
        }
        let required = self.required_residents(protected);
        let required_existing_bytes =
            required.iter().try_fold(0_usize, |total, required_ref| {
                total
                    .checked_add(self.resident_object_bytes(required_ref)?)
                    .ok_or(ContentInsertError::Capacity)
            })?;
        let required_existing_items = required
            .iter()
            .filter(|required_ref| self.objects.contains_key(*required_ref))
            .count();
        if required_existing_items
            .checked_add(new_items)
            .is_none_or(|items| items > self.max_items)
            || required_existing_bytes
                .checked_add(new_bytes)
                .is_none_or(|bytes| bytes > self.max_resident_bytes)
        {
            return Err(ContentInsertError::Capacity);
        }
        Ok(())
    }

    fn insert_shared(
        &mut self,
        object_ref: ActionObjectRef,
        canonical_bytes: Arc<[u8]>,
        protected: &BTreeSet<ActionObjectRef>,
    ) -> Result<(), ContentInsertError> {
        if canonical_bytes.is_empty() || canonical_bytes.len() > self.max_object_bytes {
            return Err(ContentInsertError::ObjectTooLarge);
        }
        let canonical_charge =
            content_arc_charge(canonical_bytes.len()).ok_or(ContentInsertError::Capacity)?;
        if let Some(existing) = self.objects.get(&object_ref) {
            if Arc::ptr_eq(existing, &canonical_bytes) {
                return Ok(());
            }
            if existing.as_ref() != canonical_bytes.as_ref() {
                return Err(ContentInsertError::Collision);
            }
            if self.aliases.get(&object_ref).is_some_and(|aliases| {
                aliases
                    .iter()
                    .any(|alias| Arc::ptr_eq(alias, &canonical_bytes))
            }) {
                return Ok(());
            }
            if Arc::strong_count(existing) == 1
                && self.aliases.get(&object_ref).is_none_or(Vec::is_empty)
            {
                self.objects.insert(object_ref, canonical_bytes);
                return Ok(());
            }
            while self
                .resident_bytes
                .checked_add(canonical_charge)
                .is_none_or(|bytes| bytes > self.max_resident_bytes)
            {
                if !self.evict_one(protected, Some(&object_ref)) {
                    return Err(ContentInsertError::Capacity);
                }
            }
            self.resident_bytes += canonical_charge;
            self.aliases
                .entry(object_ref)
                .or_default()
                .push(canonical_bytes);
            return Ok(());
        }
        while self.objects.len() >= self.max_items
            || self
                .resident_bytes
                .checked_add(canonical_charge)
                .is_none_or(|bytes| bytes > self.max_resident_bytes)
        {
            if !self.evict_one(protected, None) {
                return Err(ContentInsertError::Capacity);
            }
        }
        self.resident_bytes += canonical_charge;
        self.insertion_order.push_back(object_ref.clone());
        self.objects.insert(object_ref, canonical_bytes);
        Ok(())
    }

    fn required_residents(
        &self,
        protected: &BTreeSet<ActionObjectRef>,
    ) -> BTreeSet<ActionObjectRef> {
        let mut required = protected.clone();
        required.extend(self.active_pins.keys().cloned());
        required.extend(self.objects.iter().filter_map(|(object_ref, bytes)| {
            (Arc::strong_count(bytes) > 1
                || self
                    .aliases
                    .get(object_ref)
                    .is_some_and(|aliases| !aliases.is_empty()))
            .then_some(object_ref.clone())
        }));
        required
    }

    fn resident_object_bytes(
        &self,
        object_ref: &ActionObjectRef,
    ) -> Result<usize, ContentInsertError> {
        let Some(bytes) = self.objects.get(object_ref) else {
            return Ok(0);
        };
        self.aliases.get(object_ref).map_or_else(
            || content_arc_charge(bytes.len()).ok_or(ContentInsertError::Capacity),
            |aliases| {
                aliases.iter().try_fold(
                    content_arc_charge(bytes.len()).ok_or(ContentInsertError::Capacity)?,
                    |total, alias| {
                        total
                            .checked_add(
                                content_arc_charge(alias.len())
                                    .ok_or(ContentInsertError::Capacity)?,
                            )
                            .ok_or(ContentInsertError::Capacity)
                    },
                )
            },
        )
    }

    fn retire_unowned_aliases(&mut self) {
        let mut released = 0_usize;
        self.aliases.retain(|_, aliases| {
            aliases.retain(|alias| {
                if Arc::strong_count(alias) > 1 {
                    true
                } else {
                    released += content_arc_charge(alias.len())
                        .expect("resident alias charge was validated at insertion");
                    false
                }
            });
            !aliases.is_empty()
        });
        self.resident_bytes -= released;
    }

    fn evict_one(
        &mut self,
        protected: &BTreeSet<ActionObjectRef>,
        excluded: Option<&ActionObjectRef>,
    ) -> bool {
        let Some(position) = self.insertion_order.iter().position(|candidate| {
            excluded != Some(candidate) && self.is_evictable(candidate, protected)
        }) else {
            return false;
        };
        let evicted = self
            .insertion_order
            .remove(position)
            .expect("cache eviction position exists");
        let bytes = self
            .objects
            .remove(&evicted)
            .expect("cache order names a resident object");
        let alias_bytes = self.aliases.remove(&evicted).map_or(0, |aliases| {
            aliases
                .iter()
                .map(|alias| {
                    content_arc_charge(alias.len())
                        .expect("resident alias charge was validated at insertion")
                })
                .sum()
        });
        self.resident_bytes -= content_arc_charge(bytes.len())
            .expect("resident content charge was validated at insertion")
            + alias_bytes;
        true
    }

    fn is_evictable(
        &self,
        object_ref: &ActionObjectRef,
        protected: &BTreeSet<ActionObjectRef>,
    ) -> bool {
        !protected.contains(object_ref)
            && !self.active_pins.contains_key(object_ref)
            && self
                .objects
                .get(object_ref)
                .is_some_and(|bytes| Arc::strong_count(bytes) == 1)
            && self.aliases.get(object_ref).is_none_or(Vec::is_empty)
    }
}

#[cfg(test)]
mod tests;
