use crate::{
    DecisionEvidence, DeliveryCore, Hash32, ValidationError,
    consensus::DecisionValue,
    strict::{Validate, ensure_non_empty},
};
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ActionObjectKind {
    RegularBlock = 1,
    ExecutionSnapshot = 2,
    DecisionEvidence = 3,
    FinalityEvidence = 4,
    ProtocolObject = 5,
    GenesisBlock = 6,
    DeliveryBatchCore = 7,
    DeliveryBatchEvidence = 8,
    ExecutionSnapshotPage = 9,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize)]
pub struct ActionObjectRef {
    pub object_kind: ActionObjectKind,
    pub object_id: Hash32,
}

impl Validate for ActionObjectRef {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ContentAttachment {
    pub object_kind: ActionObjectKind,
    pub object_id: Hash32,
    pub canonical_bytes: Vec<u8>,
}

impl Validate for ContentAttachment {
    fn validate(&self) -> Result<(), ValidationError> {
        ActionObjectRef {
            object_kind: self.object_kind,
            object_id: self.object_id,
        }
        .validate()?;
        ensure_non_empty(&self.canonical_bytes, "ContentAttachment.canonical_bytes")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DeliveryIntent {
    /// Public protocol nodes on the delivered ancestry, oldest first. The owning
    /// codec verifies their linkage before the ledger archives them atomically.
    pub protocol_objects: Vec<ContentAttachment>,
    pub decision_evidence: DecisionEvidence,
    pub logical_deliveries: Vec<DeliveryCore>,
}

impl Validate for DeliveryIntent {
    fn validate(&self) -> Result<(), ValidationError> {
        self.decision_evidence.validate()?;
        for object in &self.protocol_objects {
            object.validate()?;
            if object.object_kind != ActionObjectKind::ProtocolObject {
                return Err(ValidationError::Invalid {
                    field: "DeliveryIntent.protocol_objects",
                    reason: "only public protocol objects can be archived",
                });
            }
        }
        if !self.protocol_objects.is_empty()
            && matches!(
                self.decision_evidence.verified_decision_core.decision_value,
                DecisionValue::Noop(_)
            )
        {
            return Err(ValidationError::Invalid {
                field: "DeliveryIntent.protocol_objects",
                reason: "Noop delivery has no public block ancestry",
            });
        }
        if self.logical_deliveries.is_empty() {
            return Err(ValidationError::Required {
                field: "DeliveryIntent.logical_deliveries",
            });
        }
        let decision = &self.decision_evidence.verified_decision_core;
        let decision_id_domain = (
            decision.chain_id,
            decision.genesis_hash,
            decision.protocol_id,
            decision.epoch,
            decision.membership_hash,
            decision.consensus_position.clone(),
        );
        let delivery_decision_identity = self.logical_deliveries[0].decision_identity;
        for delivery in &self.logical_deliveries {
            delivery.validate()?;
            let delivery_domain = (
                delivery.chain_id,
                delivery.genesis_hash,
                delivery.protocol_id,
                delivery.epoch,
                delivery.membership_hash,
                delivery.consensus_position.clone(),
            );
            if delivery_domain != decision_id_domain
                || delivery.decision_identity != delivery_decision_identity
            {
                return Err(ValidationError::ProjectionMismatch {
                    field: "DeliveryIntent decision domain/identity",
                });
            }
        }
        match &decision.decision_value {
            DecisionValue::Noop(noop) => {
                if self.logical_deliveries.len() != 1
                    || self.logical_deliveries[0].delivered_value
                        != DecisionValue::Noop(noop.clone())
                    || self.logical_deliveries[0].decision_offset != 0
                {
                    return Err(ValidationError::Invalid {
                        field: "DeliveryIntent Noop sequence",
                        reason: "Noop delivery is a matching singleton with offset zero",
                    });
                }
            }
            DecisionValue::Block(head) => {
                let headers = &self.decision_evidence.logical_ancestry_headers;
                for delivery in &self.logical_deliveries {
                    let DecisionValue::Block(value) = &delivery.delivered_value else {
                        return Err(ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent block delivery",
                        });
                    };
                    let expected_offset = head.height.checked_sub(value.height).ok_or(
                        ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent block height",
                        },
                    )?;
                    if expected_offset != u64::from(delivery.decision_offset) {
                        return Err(ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent decision offset",
                        });
                    }
                    let reverse_index =
                        usize::try_from(delivery.decision_offset).map_err(|_| {
                            ValidationError::ArithmeticOverflow {
                                field: "DeliveryIntent ancestry index",
                            }
                        })?;
                    let index = headers
                        .len()
                        .checked_sub(reverse_index.checked_add(1).ok_or(
                            ValidationError::ArithmeticOverflow {
                                field: "DeliveryIntent ancestry index",
                            },
                        )?)
                        .ok_or(ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent ancestry index",
                        })?;
                    let header = &headers[index];
                    let projected_block_id = headers
                        .get(index + 1)
                        .map_or(head.block_id, |next| next.parent_block_id);
                    if header.height != value.height
                        || header.parent_block_id != value.parent_block_id
                        || projected_block_id != value.block_id
                    {
                        return Err(ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent block/header projection",
                        });
                    }
                }
                for pair in self.logical_deliveries.windows(2) {
                    let previous_offset = pair[1].decision_offset.checked_add(1).ok_or(
                        ValidationError::ArithmeticOverflow {
                            field: "DeliveryIntent.decision_offset",
                        },
                    )?;
                    let (DecisionValue::Block(previous_value), DecisionValue::Block(next_value)) =
                        (&pair[0].delivered_value, &pair[1].delivered_value)
                    else {
                        return Err(ValidationError::ProjectionMismatch {
                            field: "DeliveryIntent block delivery",
                        });
                    };
                    let next_height = previous_value.height.checked_add(1).ok_or(
                        ValidationError::ArithmeticOverflow {
                            field: "DeliveryIntent block height",
                        },
                    )?;
                    if pair[0].decision_offset != previous_offset
                        || next_value.height != next_height
                        || next_value.parent_block_id != previous_value.block_id
                    {
                        return Err(ValidationError::Invalid {
                            field: "DeliveryIntent.decision_offset",
                            reason: "block deliveries form a contiguous offset-ordered subsequence",
                        });
                    }
                }
            }
        }
        Ok(())
    }
}
