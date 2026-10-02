use super::{
    BTreeSet, BorshDeserialize, BorshSerialize, ChainId, Ed25519PublicKey, Epoch, NodeId, Validate,
    ValidationError, X25519PublicKey, ensure_strictly_sorted_by,
};

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Member {
    pub node_id: NodeId,
    pub ed25519_public_key: Ed25519PublicKey,
    pub x25519_public_key: X25519PublicKey,
}

impl Validate for Member {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.ed25519_public_key.is_zero() || self.x25519_public_key.is_zero() {
            Err(ValidationError::Zero {
                field: "Member public key",
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Committee {
    pub chain_id: ChainId,
    pub epoch: Epoch,
    pub members: Vec<Member>,
}

impl Validate for Committee {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.members.is_empty() {
            return Err(ValidationError::Required {
                field: "Committee.members",
            });
        }
        ensure_strictly_sorted_by(&self.members, "Committee.members", |member| member.node_id)?;
        let mut signing_keys = BTreeSet::new();
        let mut agreement_keys = BTreeSet::new();
        for member in &self.members {
            member.validate()?;
            if !signing_keys.insert(member.ed25519_public_key) {
                return Err(ValidationError::Duplicate {
                    field: "Committee.ed25519_public_key",
                });
            }
            if !agreement_keys.insert(member.x25519_public_key) {
                return Err(ValidationError::Duplicate {
                    field: "Committee.x25519_public_key",
                });
            }
        }
        Ok(())
    }
}
