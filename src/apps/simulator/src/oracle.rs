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
    /// Oldest-to-newest block IDs ending at the decided block. Empty for Noop.
    pub ancestry: Vec<BlockId>,
}

/// Cross-node safety oracle. Slot protocols require equality; the chained
/// protocol permits one honest decision to be an ancestor of the other.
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
    if left.decision.consensus_position.position_kind != ConsensusPositionKind::Chain {
        return left.decision.decision_value == right.decision.decision_value;
    }
    let (DecisionValue::Block(left_head), DecisionValue::Block(right_head)) = (
        &left.decision.decision_value,
        &right.decision.decision_value,
    ) else {
        return false;
    };
    left_head.block_id == right_head.block_id
        || left.ancestry.contains(&right_head.block_id)
        || right.ancestry.contains(&left_head.block_id)
}

fn validate_observation(observation: &DecisionObservation) -> Result<(), SafetyViolation> {
    if let DecisionValue::Block(block) = &observation.decision.decision_value
        && observation.ancestry.last() != Some(&block.block_id)
    {
        return Err(SafetyViolation {
            first_node: observation.node_id,
            second_node: observation.node_id,
            domain: Box::new(DecisionDomain::from(&observation.decision)),
        });
    }
    Ok(())
}

fn same_domain(left: &VerifiedDecisionCore, right: &VerifiedDecisionCore) -> bool {
    DecisionDomain::from(left) == DecisionDomain::from(right)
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
