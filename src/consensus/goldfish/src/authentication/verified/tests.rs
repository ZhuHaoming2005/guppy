use super::*;
use std::cell::Cell;

#[test]
fn exact_successes_are_shared_but_failures_and_changed_inputs_are_reverified() {
    let cache = VerifiedStatements::new(1);
    let calls = Cell::new(0);
    let check = |cache: &VerifiedStatements, sender, digest, signature, valid| {
        cache.verify(sender, digest, signature, || {
            calls.set(calls.get() + 1);
            if valid {
                Ok(())
            } else {
                Err(CodecError::NonCanonical)
            }
        })
    };
    let key = (NodeId(1), Hash32([2; 32]), [3; 96]);
    check(&cache, key.0, key.1, key.2, true).unwrap();
    check(&cache.clone(), key.0, key.1, key.2, true).unwrap();
    assert_eq!(calls.get(), 1);
    for changed in [
        (NodeId(2), key.1, key.2),
        (key.0, Hash32([4; 32]), key.2),
        (key.0, key.1, [4; 96]),
    ] {
        for _ in 0..2 {
            assert!(check(&cache, changed.0, changed.1, changed.2, false).is_err());
        }
    }
    assert_eq!(calls.get(), 7);
    check(&cache, key.0, key.1, key.2, true).unwrap();
    assert_eq!(
        calls.get(),
        7,
        "failed verification cannot displace a success"
    );
    check(&VerifiedStatements::new(1), key.0, key.1, key.2, true).unwrap();
    assert_eq!(
        calls.get(),
        8,
        "independent domains/keys have independent caches"
    );
}

#[test]
fn eviction_only_adds_verification_and_pairings_do_not_hold_the_lock() {
    let cache = VerifiedStatements::new(1);
    let calls = Cell::new(0);
    let check = |slot: u8| {
        cache
            .verify(NodeId(1), Hash32([slot; 32]), [3; 96], || {
                assert!(
                    cache.0.try_lock().is_ok(),
                    "verification must not serialize peers"
                );
                calls.set(calls.get() + 1);
                Ok(())
            })
            .unwrap();
    };
    for slot in 0..65 {
        check(slot);
    }
    assert_eq!(calls.get(), 65);
    check(64);
    assert_eq!(calls.get(), 65);
    check(0);
    assert_eq!(calls.get(), 66, "evicted signatures must still be accepted");
    let state = cache.0.lock().unwrap();
    assert_eq!(state.entries.len(), 64);
    assert_eq!(state.order.len(), 64);
}
