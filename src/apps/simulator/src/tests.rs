use super::*;
use types::{BlockValue, ConsensusPositionKind, DecisionValue};

fn decision(protocol_id: ProtocolId, block: u8, parent: u8) -> VerifiedDecisionCore {
    VerifiedDecisionCore {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        protocol_id,
        epoch: Epoch(1),
        membership_hash: Hash32([3; 32]),
        consensus_position: ConsensusPosition {
            position_kind: if protocol_id == ProtocolId(4) {
                ConsensusPositionKind::Chain
            } else {
                ConsensusPositionKind::Slot
            },
            instance: 0,
            index: u64::from(protocol_id != ProtocolId(4)),
        },
        decision_value: DecisionValue::Block(BlockValue {
            block_id: BlockId([block; 32]),
            parent_block_id: BlockId([parent; 32]),
            height: u64::from(block),
        }),
    }
}

#[test]
fn virtual_network_orders_duplicates_and_retains_partitions() {
    let mut network = VirtualNetwork::default();
    let first = network.send(NodeId(1), NodeId(2), 10, "a").unwrap();
    network.duplicate(first, 5).unwrap();
    network.partition(NodeId(1), NodeId(2));
    assert!(network.advance_to(20).unwrap().is_empty());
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
fn oracle_checks_cross_node_agreement_and_chained_compatibility() {
    let mut oracle = SafetyOracle::default();
    let first = decision(ProtocolId(1), 1, 0);
    oracle
        .observe(DecisionObservation {
            node_id: NodeId(1),
            honest: true,
            ancestry: vec![BlockId([1; 32])],
            decision: first,
        })
        .unwrap();
    let conflict = decision(ProtocolId(1), 2, 0);
    assert!(
        oracle
            .observe(DecisionObservation {
                node_id: NodeId(2),
                honest: true,
                ancestry: vec![BlockId([2; 32])],
                decision: conflict,
            })
            .is_err()
    );

    let mut chained = SafetyOracle::default();
    chained
        .observe(DecisionObservation {
            node_id: NodeId(1),
            honest: true,
            decision: decision(ProtocolId(4), 1, 0),
            ancestry: vec![BlockId([1; 32])],
        })
        .unwrap();
    chained
        .observe(DecisionObservation {
            node_id: NodeId(2),
            honest: true,
            decision: decision(ProtocolId(4), 2, 1),
            ancestry: vec![BlockId([1; 32]), BlockId([2; 32])],
        })
        .unwrap();
}
