//! Shared factory arithmetic for host burst hints and bounded SYNC pages.
//!
//! These helpers size host resources. They are not protocol transition rules.

/// Covers both a full n-way transition and the runtime's per-peer resident
/// split, leaving `n` Control slots beside every ordinary broadcast.
#[must_use]
pub fn control_send_host_action_burst(
    member_count: usize,
    broadcasts_per_peer: usize,
) -> Option<usize> {
    let transition = member_count.checked_mul(broadcasts_per_peer)?;
    let resident = member_count.checked_mul(member_count.checked_add(broadcasts_per_peer)?)?;
    Some(transition.max(resident / 2 + resident % 2))
}

/// Conservative number of full block objects that fit one bounded SYNC session.
#[must_use]
pub fn ancestry_blocks_per_sync(
    max_sync_session_bytes: u64,
    max_block_bytes: u32,
    protocol_bound: u32,
) -> u32 {
    let full_block_bytes = u64::from(max_block_bytes) + 2;
    let byte_bound = max_sync_session_bytes
        .checked_div(full_block_bytes)
        .unwrap_or(0)
        .max(1);
    u32::try_from(byte_bound.min(u64::from(protocol_bound))).unwrap_or(protocol_bound)
}

#[cfg(test)]
mod tests {
    use super::{ancestry_blocks_per_sync, control_send_host_action_burst};

    #[test]
    fn control_burst_covers_broadcasts_beside_n_control_slots() {
        for (members, broadcasts, expected) in
            [(4, 9, 36), (4, 11, 44), (13, 9, 143), (16, 11, 216)]
        {
            let hint = control_send_host_action_burst(members, broadcasts).unwrap();
            assert_eq!(hint, expected);
            assert!(hint * 2 / members - members >= broadcasts);
        }
        assert_eq!(control_send_host_action_burst(usize::MAX, 1), None);
    }

    #[test]
    fn ancestry_batch_uses_full_block_object_size_and_protocol_bound() {
        assert_eq!(ancestry_blocks_per_sync(8_000_016, 1_000_000, 128), 8);
        assert_eq!(ancestry_blocks_per_sync(128 << 20, 1_000_000, 128), 128);
        assert_eq!(ancestry_blocks_per_sync(2_000_004, 1_000_000, 4), 2);
        assert_eq!(ancestry_blocks_per_sync(4_000_008, 1_000_000, 4), 4);
    }
}
