//! Persistent containers used by transactional engine candidates.

use std::{
    borrow::Borrow,
    fmt,
    iter::FromIterator,
    ops::{Index, RangeBounds},
    sync::Arc,
};

use borsh::{BorshDeserialize, BorshSerialize};

/// Ordered map whose clone shares immutable tree nodes until a changed path is
/// written. Consensus engines use it to preserve failed-turn rollback without
/// copying every retained slot or view for each event.
///
/// Values are independently reference counted so copying a B-tree path never
/// places every large slot value from that node on the thread stack. The first
/// mutation of one value clones only that value.
pub struct CandidateMap<K, V> {
    inner: im::OrdMap<K, Arc<V>>,
}

impl<K, V> Clone for CandidateMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<K, V> Default for CandidateMap<K, V>
where
    K: Clone + Ord,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> CandidateMap<K, V>
where
    K: Clone + Ord,
{
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: im::OrdMap::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }

    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.inner.ptr_eq(&other.inner)
    }

    /// Changed keys only; shared immutable subtrees are skipped.
    pub fn changes<'a>(&'a self, previous: &'a Self) -> impl Iterator<Item = (&'a K, Option<&'a V>)>
    where
        V: PartialEq,
    {
        previous.inner.diff(&self.inner).map(|change| match change {
            im::ordmap::DiffItem::Add(key, value)
            | im::ordmap::DiffItem::Update {
                new: (key, value), ..
            } => (key, Some(value.as_ref())),
            im::ordmap::DiffItem::Remove(key, _) => (key, None),
        })
    }

    #[must_use]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.contains_key(key)
    }

    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.get(key).map(Arc::as_ref)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        V: Clone,
    {
        self.inner.get_mut(key).map(Arc::make_mut)
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        V: Clone,
    {
        self.inner
            .insert(key, Arc::new(value))
            .map(Arc::unwrap_or_clone)
    }

    /// Inserts one entry without materializing the replaced value.
    ///
    /// Candidate transitions must use this when replacement is intentional
    /// and the old value is not part of the transition result. This preserves
    /// structural sharing with the original engine when the key already
    /// exists.
    pub fn insert_discard(&mut self, key: K, value: V) -> bool {
        self.inner.insert(key, Arc::new(value)).is_some()
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        V: Clone,
    {
        self.inner.remove(key).map(Arc::unwrap_or_clone)
    }

    /// Removes one entry without materializing the removed value.
    ///
    /// Candidate retention paths must use this when the removed value is
    /// intentionally discarded; the original engine may still share it.
    pub fn remove_discard<Q>(&mut self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.inner.remove(key).is_some()
    }

    pub fn retain(&mut self, keep: impl FnMut(&K, &V) -> bool) {
        retain_candidate_map(self, keep);
    }

    pub fn entry(&mut self, key: K) -> CandidateMapEntry<'_, K, V>
    where
        V: Clone,
    {
        CandidateMapEntry {
            inner: self.inner.entry(key),
        }
    }

    #[must_use]
    pub fn iter(&self) -> CandidateMapIter<'_, K, V> {
        CandidateMapIter {
            inner: self.inner.iter(),
        }
    }

    #[must_use]
    pub fn range<R, Q>(&self, range: R) -> CandidateMapIter<'_, K, V>
    where
        R: RangeBounds<Q>,
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        CandidateMapIter {
            inner: self.inner.range(range),
        }
    }

    #[must_use]
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &K> + ExactSizeIterator {
        self.inner.keys()
    }

    #[must_use]
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> + ExactSizeIterator {
        self.inner.values().map(Arc::as_ref)
    }
}

pub struct CandidateMapEntry<'a, K, V>
where
    K: Clone + Ord,
    V: Clone,
{
    inner: im::ordmap::Entry<'a, K, Arc<V>>,
}

impl<'a, K, V> CandidateMapEntry<'a, K, V>
where
    K: Clone + Ord,
    V: Clone,
{
    pub fn or_insert(self, default: V) -> &'a mut V {
        self.or_insert_with(|| default)
    }

    pub fn or_insert_with(self, default: impl FnOnce() -> V) -> &'a mut V {
        Arc::make_mut(self.inner.or_insert_with(|| Arc::new(default())))
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }
}

pub struct CandidateMapIter<'a, K, V> {
    inner: im::ordmap::Iter<'a, K, Arc<V>>,
}

impl<'a, K: Ord, V> Iterator for CandidateMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(key, value)| (key, value.as_ref()))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K: Ord, V> DoubleEndedIterator for CandidateMapIter<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner
            .next_back()
            .map(|(key, value)| (key, value.as_ref()))
    }
}

impl<K: Ord, V> ExactSizeIterator for CandidateMapIter<'_, K, V> {}

impl<'a, K, V> IntoIterator for &'a CandidateMap<K, V>
where
    K: Clone + Ord,
{
    type Item = (&'a K, &'a V);
    type IntoIter = CandidateMapIter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K, V, Q> Index<&Q> for CandidateMap<K, V>
where
    K: Borrow<Q> + Clone + Ord,
    Q: Ord + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key).expect("candidate map key not found")
    }
}

impl<K, V> FromIterator<(K, V)> for CandidateMap<K, V>
where
    K: Clone + Ord,
    V: Clone,
{
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

impl<K, V> fmt::Debug for CandidateMap<K, V>
where
    K: Clone + fmt::Debug + Ord,
    V: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_map().entries(self.iter()).finish()
    }
}

impl<K, V> PartialEq for CandidateMap<K, V>
where
    K: Clone + Ord,
    V: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<K, V> Eq for CandidateMap<K, V>
where
    K: Clone + Ord,
    V: Eq,
{
}

/// Ordered set with structural sharing between an engine and its candidate.
pub type CandidateSet<T> = im::OrdSet<T>;

/// Random-access vector with structural sharing between an engine and its
/// candidate.
pub struct CandidateVec<T> {
    inner: im::Vector<Arc<T>>,
}

impl<T> Clone for CandidateVec<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T> Default for CandidateVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> CandidateVec<T> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: im::Vector::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }

    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .inner
                .iter()
                .zip(other.inner.iter())
                .all(|(left, right)| Arc::ptr_eq(left, right))
    }

    #[must_use]
    pub fn iter(&self) -> CandidateVecIter<'_, T> {
        CandidateVecIter {
            inner: self.inner.iter(),
        }
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index).map(Arc::as_ref)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut T>
    where
        T: Clone,
    {
        self.inner.get_mut(index).map(Arc::make_mut)
    }

    pub fn insert(&mut self, index: usize, value: T) {
        self.inner.insert(index, Arc::new(value));
    }

    pub fn push_back(&mut self, value: T) {
        self.inner.push_back(Arc::new(value));
    }

    pub fn push(&mut self, value: T) {
        self.push_back(value);
    }

    pub fn remove(&mut self, index: usize) -> T
    where
        T: Clone,
    {
        Arc::unwrap_or_clone(self.inner.remove(index))
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let removed = self
            .inner
            .iter()
            .enumerate()
            .filter_map(|(index, value)| (!keep(value.as_ref())).then_some(index))
            .collect::<Vec<_>>();
        for index in removed.into_iter().rev() {
            self.inner.remove(index);
        }
    }

    /// Searches the ordered vector using a projected key.
    ///
    /// # Errors
    ///
    /// Returns the insertion index when no element has the requested key.
    pub fn binary_search_by_key<B, F>(&self, key: &B, mut project: F) -> Result<usize, usize>
    where
        B: Ord,
        F: FnMut(&T) -> B,
    {
        self.inner
            .binary_search_by_key(key, |value| project(value.as_ref()))
    }
}

pub struct CandidateVecIter<'a, T> {
    inner: im::vector::Iter<'a, Arc<T>>,
}

impl<'a, T> Iterator for CandidateVecIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(Arc::as_ref)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> DoubleEndedIterator for CandidateVecIter<'_, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(Arc::as_ref)
    }
}

impl<T> ExactSizeIterator for CandidateVecIter<'_, T> {}

impl<'a, T> IntoIterator for &'a CandidateVec<T> {
    type Item = &'a T;
    type IntoIter = CandidateVecIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T: Clone> IntoIterator for CandidateVec<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner
            .into_iter()
            .map(Arc::unwrap_or_clone)
            .collect::<Vec<_>>()
            .into_iter()
    }
}

impl<T> Index<usize> for CandidateVec<T> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index)
            .expect("candidate vector index out of bounds")
    }
}

impl<T: Clone> std::ops::IndexMut<usize> for CandidateVec<T> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.get_mut(index)
            .expect("candidate vector index out of bounds")
    }
}

impl<T> FromIterator<T> for CandidateVec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self {
            inner: iter.into_iter().map(Arc::new).collect(),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for CandidateVec<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

impl<T: PartialEq> PartialEq for CandidateVec<T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<T: Eq> Eq for CandidateVec<T> {}

impl<T: BorshSerialize> BorshSerialize for CandidateVec<T> {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let len = u32::try_from(self.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "candidate vector exceeds the Borsh length domain",
            )
        })?;
        len.serialize(writer)?;
        for value in self {
            value.serialize(writer)?;
        }
        Ok(())
    }
}

impl<T: BorshDeserialize> BorshDeserialize for CandidateVec<T> {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Vec::<T>::deserialize_reader(reader).map(|values| values.into_iter().collect())
    }
}

/// Retains entries without materializing or cloning the values that remain.
pub fn retain_candidate_map<K, V>(
    map: &mut CandidateMap<K, V>,
    mut keep: impl FnMut(&K, &V) -> bool,
) where
    K: Clone + Ord,
{
    let removed = map
        .iter()
        .filter(|(key, value)| !keep(key, value))
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for key in removed {
        map.remove_discard(&key);
    }
}

/// Applies a mutation only to values selected through an immutable view.
///
/// Selection happens for the complete map before any value is materialized,
/// so rejected values remain structurally shared with the original engine.
pub fn for_each_candidate_value_mut<K, V>(
    map: &mut CandidateMap<K, V>,
    mut should_mutate: impl FnMut(&V) -> bool,
    mut apply: impl FnMut(&mut V),
) where
    K: Clone + Ord,
    V: Clone,
{
    let keys = map
        .iter()
        .filter(|(_, value)| should_mutate(value))
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for key in keys {
        if let Some(value) = map.get_mut(&key) {
            apply(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::{CandidateMap, CandidateSet, CandidateVec};

    #[derive(Debug)]
    struct CloneCounted {
        clones: Arc<AtomicUsize>,
        value: u64,
    }

    impl Clone for CloneCounted {
        fn clone(&self) -> Self {
            self.clones.fetch_add(1, Ordering::Relaxed);
            Self {
                clones: Arc::clone(&self.clones),
                value: self.value,
            }
        }
    }

    #[test]
    fn candidate_clone_shares_then_isolates_changed_paths() {
        let mut original = CandidateMap::new();
        original.insert(1_u64, vec![1_u8, 2, 3]);
        let mut candidate = original.clone();

        assert!(original.ptr_eq(&candidate));
        candidate.get_mut(&1).expect("candidate value").push(4);

        assert!(!original.ptr_eq(&candidate));
        assert_eq!(original.get(&1).map(Vec::as_slice), Some(&[1, 2, 3][..]));
        assert_eq!(
            candidate.get(&1).map(Vec::as_slice),
            Some(&[1, 2, 3, 4][..])
        );
    }

    #[test]
    fn candidate_vectors_and_sets_share_until_mutated() {
        let mut original_vec = CandidateVec::new();
        original_vec.push_back(vec![1_u8, 2]);
        let mut candidate_vec = original_vec.clone();
        assert!(original_vec.ptr_eq(&candidate_vec));
        candidate_vec.get_mut(0).expect("candidate item").push(3);
        assert!(!original_vec.ptr_eq(&candidate_vec));
        assert_eq!(original_vec[0], [1, 2]);
        assert_eq!(candidate_vec[0], [1, 2, 3]);

        let original_set = CandidateSet::from(vec![1_u64, 2]);
        let mut candidate_set = original_set.clone();
        assert!(original_set.ptr_eq(&candidate_set));
        candidate_set.insert(3);
        assert!(!original_set.ptr_eq(&candidate_set));
        assert!(!original_set.contains(&3));
        assert!(candidate_set.contains(&3));
    }

    #[test]
    fn candidate_map_retain_does_not_clone_discarded_values() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateMap::new();
        original.insert(
            1_u64,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 1,
            },
        );
        original.insert(
            2_u64,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 2,
            },
        );
        let mut candidate = original.clone();

        candidate.retain(|key, _| *key == 2);

        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert!(original.contains_key(&1));
        assert!(!candidate.contains_key(&1));
        assert!(candidate.contains_key(&2));
    }

    #[test]
    fn candidate_map_direct_remove_does_not_clone_discarded_value() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateMap::new();
        original.insert(
            1_u64,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 1,
            },
        );
        let mut candidate = original.clone();

        assert!(candidate.remove_discard(&1));

        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert!(original.contains_key(&1));
        assert!(!candidate.contains_key(&1));
    }

    #[test]
    fn candidate_map_replacement_does_not_clone_discarded_value() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateMap::new();
        original.insert(
            1_u64,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 1,
            },
        );
        let mut candidate = original.clone();

        assert!(candidate.insert_discard(
            1,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 2,
            },
        ));

        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert_eq!(original.get(&1).map(|value| value.value), Some(1));
        assert_eq!(candidate.get(&1).map(|value| value.value), Some(2));
    }

    #[test]
    fn candidate_map_bulk_mutation_clones_only_selected_values() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateMap::new();
        for value in [1_u64, 2, 3] {
            original.insert(
                value,
                CloneCounted {
                    clones: Arc::clone(&clones),
                    value,
                },
            );
        }
        let mut candidate = original.clone();

        super::for_each_candidate_value_mut(
            &mut candidate,
            |value| value.value == 2,
            |value| value.value = 20,
        );

        assert_eq!(clones.load(Ordering::Relaxed), 1);
        assert_eq!(original.get(&2).map(|value| value.value), Some(2));
        assert_eq!(candidate.get(&2).map(|value| value.value), Some(20));
        assert_eq!(candidate.get(&1).map(|value| value.value), Some(1));
        assert_eq!(candidate.get(&3).map(|value| value.value), Some(3));
    }

    #[test]
    fn candidate_map_noop_bulk_mutation_preserves_all_sharing() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateMap::new();
        original.insert(
            1_u64,
            CloneCounted {
                clones: Arc::clone(&clones),
                value: 1,
            },
        );
        let mut candidate = original.clone();

        super::for_each_candidate_value_mut(
            &mut candidate,
            |_| false,
            |_| {
                panic!("unselected value was mutated");
            },
        );

        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert!(original.ptr_eq(&candidate));
    }

    #[test]
    fn candidate_vector_binary_search_preserves_keys_and_shared_values() {
        let clones = Arc::new(AtomicUsize::new(0));
        for len in [0_u64, 1, 63, 64, 65, 257] {
            let original = (0..len)
                .map(|index| CloneCounted {
                    clones: Arc::clone(&clones),
                    value: index * 2 + 1,
                })
                .collect::<CandidateVec<_>>();
            let candidate = original.clone();
            for key in 0..=len * 2 {
                let index = usize::try_from(key / 2).unwrap();
                let expected = if key.is_multiple_of(2) {
                    Err(index)
                } else {
                    Ok(index)
                };
                assert_eq!(
                    candidate.binary_search_by_key(&key, |value| value.value),
                    expected,
                    "len={len}, key={key}"
                );
            }
            assert!(original.ptr_eq(&candidate));
        }
        assert_eq!(clones.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn candidate_vector_retain_does_not_clone_or_rebuild_retained_values() {
        let clones = Arc::new(AtomicUsize::new(0));
        let mut original = CandidateVec::new();
        for value in [1_u64, 2] {
            original.push(CloneCounted {
                clones: Arc::clone(&clones),
                value,
            });
        }
        let mut unchanged = original.clone();
        unchanged.retain(|_| true);
        assert!(original.ptr_eq(&unchanged));

        let mut candidate = original.clone();
        candidate.retain(|value| value.value == 2);

        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert_eq!(original.len(), 2);
        assert_eq!(candidate.len(), 1);
        assert_eq!(candidate[0].value, 2);
    }
}
