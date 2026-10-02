use types::{ActionObjectKind, Hash32};

use super::*;

#[test]
fn bounded_content_cache_evicts_released_attachments_without_losing_active_ones() {
    let four_byte_charge = content_arc_charge(4).expect("four-byte content charge");
    let mut cache = BoundedContentCache::new(2, four_byte_charge * 2, 4);
    let active = SharedContentAttachment {
        object_kind: ActionObjectKind::DecisionEvidence,
        object_id: Hash32([1; 32]),
        canonical_bytes: Arc::from(vec![1; 4]),
    };
    let active_ref = ActionObjectRef {
        object_kind: active.object_kind,
        object_id: active.object_id,
    };
    let lease = cache
        .acquire(std::slice::from_ref(&active), &[])
        .expect("pin current attachment");
    for marker in 2_u8..=100 {
        cache
            .insert_unpinned(
                ActionObjectRef {
                    object_kind: ActionObjectKind::DecisionEvidence,
                    object_id: Hash32([marker; 32]),
                },
                vec![marker; 4],
            )
            .expect("released historical attachment is evictable");
        assert!(cache.contains_key(&active_ref));
        assert!(cache.objects.len() <= 2);
        assert!(cache.resident_bytes <= four_byte_charge * 2);
    }
    cache.release(&lease);
    drop(active);
    cache
        .insert_unpinned(
            ActionObjectRef {
                object_kind: ActionObjectKind::DecisionEvidence,
                object_id: Hash32([101; 32]),
            },
            vec![101; 4],
        )
        .expect("released current attachment becomes evictable");
    assert!(!cache.contains_key(&active_ref));
}

#[test]
fn bounded_content_cache_capacity_failure_is_atomic_and_generation_retirement_unpins() {
    let six_byte_charge = content_arc_charge(6).expect("six-byte content charge");
    let one_byte_charge = content_arc_charge(1).expect("one-byte content charge");
    let mut cache = BoundedContentCache::new(3, six_byte_charge + one_byte_charge * 2, 6);
    let pinned_ref = ActionObjectRef {
        object_kind: ActionObjectKind::ProtocolObject,
        object_id: Hash32([1; 32]),
    };
    let lease = cache
        .acquire(
            &[SharedContentAttachment {
                object_kind: pinned_ref.object_kind,
                object_id: pinned_ref.object_id,
                canonical_bytes: Arc::from(vec![1; 6]),
            }],
            &[],
        )
        .expect("pin maximum live content");
    let first = ActionObjectRef {
        object_kind: ActionObjectKind::ProtocolObject,
        object_id: Hash32([2; 32]),
    };
    let second = ActionObjectRef {
        object_kind: ActionObjectKind::ProtocolObject,
        object_id: Hash32([3; 32]),
    };
    let first_lease = cache
        .acquire(
            &[SharedContentAttachment {
                object_kind: first.object_kind,
                object_id: first.object_id,
                canonical_bytes: Arc::from(vec![2]),
            }],
            &[],
        )
        .expect("pin first small object");
    let second_lease = cache
        .acquire(
            &[SharedContentAttachment {
                object_kind: second.object_kind,
                object_id: second.object_id,
                canonical_bytes: Arc::from(vec![3]),
            }],
            &[],
        )
        .expect("pin second small object");

    assert_eq!(
        cache.insert_unpinned(
            ActionObjectRef {
                object_kind: ActionObjectKind::ProtocolObject,
                object_id: Hash32([4; 32]),
            },
            vec![4; 4],
        ),
        Err(ContentInsertError::Capacity)
    );
    assert!(cache.contains_key(&pinned_ref));
    assert!(cache.contains_key(&first));
    assert!(cache.contains_key(&second));

    // A lifecycle generation boundary retires workers that can no longer
    // release their leases. The next generation may therefore evict this
    // formerly pinned object even if the old worker was cancelled.
    cache.retire_all_leases();
    cache
        .insert_unpinned(
            ActionObjectRef {
                object_kind: ActionObjectKind::ProtocolObject,
                object_id: Hash32([5; 32]),
            },
            vec![5; 4],
        )
        .expect("retired-generation pin becomes evictable");
    cache.release(&lease);
    cache.release(&first_lease);
    cache.release(&second_lease);
}

#[test]
fn bounded_content_cache_keeps_shared_bytes_charged_and_rejects_batches_atomically() {
    let four_byte_charge = content_arc_charge(4).expect("four-byte content charge");
    let mut cache = BoundedContentCache::new(2, four_byte_charge * 2, 4);
    let retained_ref = ActionObjectRef {
        object_kind: ActionObjectKind::DecisionEvidence,
        object_id: Hash32([0x41; 32]),
    };
    let retained_bytes: Arc<[u8]> = Arc::from(vec![0x41; 4]);
    cache
        .insert_shared_unpinned(retained_ref.clone(), Arc::clone(&retained_bytes))
        .expect("insert externally shared object");
    let batch = [
        SharedContentAttachment {
            object_kind: ActionObjectKind::DecisionEvidence,
            object_id: Hash32([0x42; 32]),
            canonical_bytes: Arc::from(vec![0x42; 4]),
        },
        SharedContentAttachment {
            object_kind: ActionObjectKind::DecisionEvidence,
            object_id: Hash32([0x43; 32]),
            canonical_bytes: Arc::from(vec![0x43; 4]),
        },
    ];
    let first_ref = ActionObjectRef {
        object_kind: batch[0].object_kind,
        object_id: batch[0].object_id,
    };
    let second_ref = ActionObjectRef {
        object_kind: batch[1].object_kind,
        object_id: batch[1].object_id,
    };

    assert_eq!(
        cache.acquire(&batch, &[]),
        Err(ContentInsertError::Capacity)
    );
    assert_eq!(cache.objects.len(), 1);
    assert_eq!(cache.resident_bytes, four_byte_charge);
    assert!(cache.contains_key(&retained_ref));
    assert!(!cache.contains_key(&first_ref));
    assert!(!cache.contains_key(&second_ref));

    drop(retained_bytes);
    let leased = cache
        .acquire(&batch, &[])
        .expect("batch fits after the external owner releases the old object");
    assert!(!cache.contains_key(&retained_ref));
    cache.release(&leased);
}

#[test]
fn bounded_content_cache_rejects_conflicting_bytes_for_the_same_ref() {
    let four_byte_charge = content_arc_charge(4).expect("four-byte content charge");
    let mut cache = BoundedContentCache::new(2, four_byte_charge * 2, 4);
    let object_ref = ActionObjectRef {
        object_kind: ActionObjectKind::RegularBlock,
        object_id: Hash32([0x71; 32]),
    };
    cache
        .insert_shared_unpinned(object_ref.clone(), Arc::from(vec![0x71; 4]))
        .expect("insert first encoding");
    let conflicting = SharedContentAttachment {
        object_kind: object_ref.object_kind,
        object_id: object_ref.object_id,
        canonical_bytes: Arc::from(vec![0x72; 4]),
    };
    assert_eq!(
        cache.insert_shared_unpinned(object_ref.clone(), Arc::clone(&conflicting.canonical_bytes)),
        Err(ContentInsertError::Collision)
    );
    assert_eq!(
        cache.acquire(std::slice::from_ref(&conflicting), &[]),
        Err(ContentInsertError::Collision)
    );
    for bytes in [Vec::new(), vec![0x71; 5]] {
        let invalid = SharedContentAttachment {
            canonical_bytes: Arc::from(bytes),
            ..conflicting.clone()
        };
        assert_eq!(
            cache.insert_shared_unpinned(object_ref.clone(), Arc::clone(&invalid.canonical_bytes)),
            Err(ContentInsertError::ObjectTooLarge)
        );
        assert_eq!(
            cache.acquire(&[invalid], &[]),
            Err(ContentInsertError::ObjectTooLarge)
        );
    }
    assert!(cache.contains_key(&object_ref));
    assert_eq!(cache.objects.len(), 1);
    assert_eq!(cache.resident_bytes, four_byte_charge);
    assert!(cache.active_pins.is_empty());
}

#[test]
fn bounded_content_cache_charges_equal_bytes_from_distinct_shared_cohorts() {
    let four_byte_charge = content_arc_charge(4).expect("four-byte content charge");
    let mut cache = BoundedContentCache::new(2, four_byte_charge * 2, 4);
    let object_ref = ActionObjectRef {
        object_kind: ActionObjectKind::DecisionEvidence,
        object_id: Hash32([0x51; 32]),
    };
    let first_bytes: Arc<[u8]> = Arc::from(vec![0x51; 4]);
    cache
        .insert_shared_unpinned(object_ref.clone(), Arc::clone(&first_bytes))
        .expect("insert first cohort");
    let pinned = cache
        .acquire(&[], &[object_ref.clone(), object_ref.clone()])
        .expect("pure pin does not require free resident capacity");
    assert_eq!(pinned, vec![object_ref.clone()]);
    let same = SharedContentAttachment {
        object_kind: object_ref.object_kind,
        object_id: object_ref.object_id,
        canonical_bytes: Arc::clone(&first_bytes),
    };
    let same_lease = cache
        .acquire(std::slice::from_ref(&same), &[])
        .expect("shared allocation needs no additional charge");
    cache
        .insert_shared_unpinned(object_ref.clone(), Arc::clone(&same.canonical_bytes))
        .expect("unpinned insertion of the same allocation needs no additional charge");
    assert_eq!(cache.resident_bytes, four_byte_charge);
    assert!(cache.aliases.is_empty());
    assert_eq!(cache.active_pins.get(&object_ref), Some(&2));
    let second = SharedContentAttachment {
        object_kind: object_ref.object_kind,
        object_id: object_ref.object_id,
        canonical_bytes: Arc::from(vec![0x51; 4]),
    };
    let lease = cache
        .acquire(std::slice::from_ref(&second), &[])
        .expect("retain byte-identical second cohort");
    cache
        .insert_shared_unpinned(object_ref.clone(), Arc::clone(&second.canonical_bytes))
        .expect("an already charged alias needs no additional capacity");
    assert_eq!(cache.resident_bytes, four_byte_charge * 2);
    assert_eq!(cache.aliases.get(&object_ref).map(Vec::len), Some(1));
    let excess = SharedContentAttachment {
        canonical_bytes: Arc::from(vec![0x51; 4]),
        ..second.clone()
    };
    assert_eq!(
        cache.insert_shared_unpinned(object_ref.clone(), Arc::clone(&excess.canonical_bytes)),
        Err(ContentInsertError::Capacity)
    );
    assert_eq!(
        cache.acquire(&[excess], &[]),
        Err(ContentInsertError::Capacity)
    );
    assert_eq!(cache.resident_bytes, four_byte_charge * 2);
    assert_eq!(cache.active_pins.get(&object_ref), Some(&3));

    cache.release(&lease);
    cache.release(&same_lease);
    cache.release(&pinned);
    drop(same);
    drop(second);
    cache.retire_unowned_aliases();
    assert_eq!(cache.resident_bytes, four_byte_charge);
    assert!(!cache.aliases.contains_key(&object_ref));
    drop(first_bytes);
}
