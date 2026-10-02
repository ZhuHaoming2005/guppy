//! Cross-node safety oracle and decision-domain projection.

use super::{
    BlockId, ChainId, ConsensusPosition, ConsensusPositionKind, DecisionValue, Epoch, Error,
    Hash32, NodeId, ProtocolId, VerifiedDecisionCore,
};

/// The ancestry known to a simulator when one honest node reports a decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionObservation {
    pub node_id: NodeId,
    pub honest: bool,
    pub decision: VerifiedDecisionCore,
    /// Contiguous suffix of already-validated public ancestry, oldest first and
    /// ending at the decided block. Empty for Noop; this oracle does not verify proofs.
    pub ancestry: Vec<BlockId>,
}

/// Cross-node safety oracle over supplied public ancestry. Slot decisions at
/// the same position require equality; all block decisions must agree wherever
/// their retained ancestry overlaps. Disjoint suffixes provide no comparison.
#[derive(Clone, Debug, Default)]
pub struct SafetyOracle {
    observations: Vec<DecisionObservation>,
}

impl SafetyOracle {
    /// Records one decision after comparing it with every prior honest node.
    ///
    /// # Errors
    /// Returns a violation for malformed ancestry or incompatible honest decisions.
    pub fn observe(&mut self, observation: DecisionObservation) -> Result<(), SafetyViolation> {
        validate_observation(&observation)?;
        for previous in self
            .observations
            .iter()
            .filter(|candidate| candidate.honest && observation.honest)
        {
            if same_domain(&previous.decision, &observation.decision)
                && !compatible(previous, &observation)
            {
                return Err(SafetyViolation {
                    first_node: previous.node_id,
                    second_node: observation.node_id,
                    domain: Box::new(DecisionDomain::from(&observation.decision)),
                });
            }
        }
        self.observations.push(observation);
        Ok(())
    }

    #[must_use]
    pub fn observations(&self) -> &[DecisionObservation] {
        &self.observations
    }
}

fn compatible(left: &DecisionObservation, right: &DecisionObservation) -> bool {
    let same_position = left.decision.consensus_position == right.decision.consensus_position;
    if same_position
        && left.decision.consensus_position.position_kind != ConsensusPositionKind::Chain
        && left.decision.decision_value != right.decision.decision_value
    {
        return false;
    }
    let (DecisionValue::Block(left_head), DecisionValue::Block(right_head)) = (
        &left.decision.decision_value,
        &right.decision.decision_value,
    ) else {
        return !same_position
            || (left.decision.consensus_position.position_kind != ConsensusPositionKind::Chain
                && left.decision.decision_value == right.decision.decision_value);
    };
    // Validation established nonempty suffixes whose lengths fit their heights.
    let left_start = left_head.height - u64::try_from(left.ancestry.len() - 1).unwrap();
    let right_start = right_head.height - u64::try_from(right.ancestry.len() - 1).unwrap();
    let start = left_start.max(right_start);
    if start > left_head.height.min(right_head.height) {
        return true;
    }
    left.ancestry[usize::try_from(start - left_start).unwrap()..]
        .iter()
        .zip(&right.ancestry[usize::try_from(start - right_start).unwrap()..])
        .all(|(left, right)| left == right)
}

fn validate_observation(observation: &DecisionObservation) -> Result<(), SafetyViolation> {
    let valid = match &observation.decision.decision_value {
        DecisionValue::Noop(_) => observation.ancestry.is_empty(),
        DecisionValue::Block(block) => {
            observation.ancestry.last() == Some(&block.block_id)
                && u64::try_from(observation.ancestry.len() - 1)
                    .is_ok_and(|offset| offset <= block.height)
                && (observation.ancestry.len() < 2
                    || observation.ancestry[observation.ancestry.len() - 2]
                        == block.parent_block_id)
        }
    };
    if !valid {
        return Err(SafetyViolation {
            first_node: observation.node_id,
            second_node: observation.node_id,
            domain: Box::new(DecisionDomain::from(&observation.decision)),
        });
    }
    Ok(())
}

fn same_domain(left: &VerifiedDecisionCore, right: &VerifiedDecisionCore) -> bool {
    left.chain_id == right.chain_id
        && left.genesis_hash == right.genesis_hash
        && left.protocol_id == right.protocol_id
        && left.epoch == right.epoch
        && left.membership_hash == right.membership_hash
        && left.consensus_position.position_kind == right.consensus_position.position_kind
        && left.consensus_position.instance == right.consensus_position.instance
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionDomain {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub protocol_id: ProtocolId,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    pub consensus_position: ConsensusPosition,
}

impl From<&VerifiedDecisionCore> for DecisionDomain {
    fn from(value: &VerifiedDecisionCore) -> Self {
        Self {
            chain_id: value.chain_id,
            genesis_hash: value.genesis_hash,
            protocol_id: value.protocol_id,
            epoch: value.epoch,
            membership_hash: value.membership_hash,
            consensus_position: value.consensus_position.clone(),
        }
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("honest decision safety violation between nodes {first_node:?} and {second_node:?}")]
pub struct SafetyViolation {
    pub first_node: NodeId,
    pub second_node: NodeId,
    pub domain: Box<DecisionDomain>,
}
