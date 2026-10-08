use super::*;
use types::{BlockValue, ConsensusPositionKind, DecisionValue};

fn observation(
    protocol_id: ProtocolId,
    node: u32,
    height: u64,
    path: &[u8],
) -> DecisionObservation {
    let block = *path.last().unwrap();
    DecisionObservation {
        node_id: NodeId(node),
        honest: true,
        ancestry: path.iter().map(|id| BlockId([*id; 32])).collect(),
        decision: VerifiedDecisionCore {
            chain_id: ChainId([1; 32]),
            genesis_hash: Hash32([2; 32]),
            protocol_id,
            epoch: Epoch(1),
            membership_hash: Hash32([3; 32]),
            consensus_position: ConsensusPosition {
                position_kind: ConsensusPositionKind::Slot,
                instance: 0,
                index: height,
            },
            decision_value: DecisionValue::Block(BlockValue {
                block_id: BlockId([block; 32]),
                parent_block_id: BlockId([path.iter().rev().nth(1).copied().unwrap_or(255); 32]),
                height,
            }),
        },
    }
}

#[test]
fn virtual_network_orders_duplicates_and_retains_partitions() {
    let mut network = VirtualNetwork::default();
    let first = network.send(NodeId(1), NodeId(2), 10, "a").unwrap();
    network.duplicate(first, 5).unwrap();
    network.partition(NodeId(1), NodeId(2));
    assert_eq!(
        network.advance_to(20).unwrap(),
        [] as [runtime::ScheduledEnvelope<&str>; 0]
    );
    assert_eq!(network.queued(), 2);
    network.heal(NodeId(1), NodeId(2));
    let delivered = network.advance_to(20).unwrap();
    assert_eq!(
        delivered
            .iter()
            .map(|item| item.sequence)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
}

#[test]
fn oracle_checks_retained_prefixes_across_heights_in_both_orders() {
    let cases = [
        (1, &[1][..], 2, &[1, 2][..], true),
        (1, &[1][..], 1, &[9][..], false),
        (1, &[1][..], 2, &[9, 2][..], false),
        (3, &[1, 2, 3][..], 2, &[9, 2][..], false),
        (2, &[2][..], 4, &[2, 3, 4][..], true),
        (2, &[9][..], 4, &[2, 3, 4][..], false),
        (1, &[1][..], 4, &[3, 4][..], true), // Disjoint suffixes: no evidence of conflict.
        (u64::MAX, &[1][..], 1, &[1][..], true),
    ];
    for protocol in [ProtocolId(7), ProtocolId(8)] {
        for &(left_height, left_path, right_height, right_path, compatible) in &cases {
            let left = observation(protocol, 1, left_height, left_path);
            let right = observation(protocol, 2, right_height, right_path);
            for (first, second) in [(left.clone(), right.clone()), (right, left)] {
                let mut oracle = SafetyOracle::default();
                oracle.observe(first).unwrap();
                assert_eq!(
                    oracle.observe(second).is_ok(),
                    compatible,
                    "protocol={protocol:?}, heights={left_height}/{right_height}"
                );
                assert_eq!(oracle.observations().len(), if compatible { 2 } else { 1 });
            }
        }
    }
}

#[test]
fn oracle_isolates_domains_and_validates_retained_suffix_coordinates() {
    let first = observation(ProtocolId(7), 1, 1, &[1]);
    let conflict = observation(ProtocolId(7), 2, 2, &[9, 2]);
    let changes: [fn(&mut DecisionObservation); 8] = [
        |o| o.decision.chain_id = ChainId([9; 32]),
        |o| o.decision.genesis_hash = Hash32([9; 32]),
        |o| o.decision.protocol_id = ProtocolId(8),
        |o| o.decision.epoch = Epoch(2),
        |o| o.decision.membership_hash = Hash32([9; 32]),
        |o| o.decision.consensus_position.instance = 1,
        |o| o.decision.consensus_position.position_kind = ConsensusPositionKind::Chain,
        |o| o.honest = false,
    ];
    for change in changes {
        let mut oracle = SafetyOracle::default();
        oracle.observe(first.clone()).unwrap();
        let mut other = conflict.clone();
        change(&mut other);
        oracle.observe(other).unwrap();
    }
    let invalid: [fn(&mut DecisionObservation); 4] = [
        |o| o.ancestry.clear(),
        |o| o.ancestry[1] = BlockId([3; 32]),
        |o| o.ancestry[0] = BlockId([3; 32]),
        |o| {
            let DecisionValue::Block(head) = &mut o.decision.decision_value else {
                unreachable!()
            };
            head.height = 0;
        },
    ];
    for change in invalid {
        let mut malformed = conflict.clone();
        change(&mut malformed);
        assert!(SafetyOracle::default().observe(malformed).is_err());
    }
    let mut noop = first.clone();
    noop.decision.decision_value = DecisionValue::Noop(types::Noop { slot: 1 });
    assert!(SafetyOracle::default().observe(noop.clone()).is_err());
    noop.ancestry.clear();
    let mut noops = SafetyOracle::default();
    noops.observe(noop.clone()).unwrap();
    noop.node_id = NodeId(2);
    noops.observe(noop).unwrap();
    assert!(noops.observe(first.clone()).is_err());
    let mut chain = SafetyOracle::default();
    for mut o in [first, observation(ProtocolId(7), 2, 2, &[1, 2])] {
        o.decision.consensus_position.position_kind = ConsensusPositionKind::Chain;
        o.decision.consensus_position.index = 0;
        chain.observe(o).unwrap();
    }
}
