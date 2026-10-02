use crate::{Block, Params, Payload, Proposal, Ready, Vote};
use borsh::BorshSerialize;
use consensus_api::CodecError;
use std::collections::BTreeSet;
use types::{BlockValue, Hash32, NodeId, Validate};

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn bad(error: impl ToString) -> CodecError {
    CodecError::Decode(error.to_string())
}

/// Domain-bound unique BLS signatures. The VRF input includes the member ID,
/// so published evaluations of other members cannot be interpolated at this input.
#[derive(Clone, Debug)]
pub struct Authentication {
    domain: Hash32,
    members: Vec<NodeId>,
    keys: crypto::ThresholdPublicKeys,
    verified: crypto::VerifiedStatementCache,
}

impl Authentication {
    /// # Errors
    /// Rejects non-canonical membership and invalid key commitments.
    pub fn new(
        domain: Hash32,
        members: Vec<NodeId>,
        params: &Params,
        f: u32,
    ) -> Result<Self, CodecError> {
        if domain.is_zero()
            || members.is_empty()
            || members.iter().any(|id| id.get() == 0)
            || members.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(bad("invalid Guppy authentication domain"));
        }
        let n = u32::try_from(members.len()).map_err(bad)?;
        params.validate_for(n, f, 0)?;
        let quorum = usize::try_from(Params::quorum(n, f)).map_err(bad)?;
        let keys = crypto::ThresholdPublicKeys::from_bytes(
            &params.threshold_public_keys,
            members.len(),
            quorum,
        )
        .map_err(bad)?;
        Ok(Self {
            verified: crypto::VerifiedStatementCache::new(members.len().saturating_mul(64)),
            domain,
            members,
            keys,
        })
    }

    #[must_use]
    pub fn members(&self) -> &[NodeId] {
        &self.members
    }

    /// # Errors
    /// Rejects a key belonging to another member.
    pub fn check_secret(
        &self,
        sender: NodeId,
        key: &crypto::ThresholdSecretShare,
    ) -> Result<(), CodecError> {
        self.keys
            .check_secret(self.index(sender)?, key)
            .map_err(bad)
    }

    fn index(&self, sender: NodeId) -> Result<usize, CodecError> {
        self.members
            .binary_search(&sender)
            .map_err(|_| bad("non-member Guppy signer"))
    }

    fn digest<T: BorshSerialize>(&self, purpose: &str, value: &T) -> Result<Hash32, CodecError> {
        crypto::hash_borsh(purpose, &(crate::PROTOCOL_ID, self.domain, value)).map_err(bad)
    }

    fn verify(
        &self,
        sender: NodeId,
        digest: Hash32,
        signature: &crypto::ThresholdSignature,
    ) -> Result<(), CodecError> {
        let index = self.index(sender)?;
        self.verified.verify(sender, digest, *signature, || {
            self.keys
                .authenticate_share(index, digest.as_bytes(), signature)
                .map(|_| ())
                .map_err(bad)
        })
    }

    /// # Errors
    /// Rejects an encoding failure.
    pub fn block_id(block: &Block) -> Result<Hash32, CodecError> {
        crypto::hash_borsh("GUPPY_BLOCK", block).map_err(bad)
    }

    fn block_digest(&self, block: &Block) -> Result<Hash32, CodecError> {
        self.digest(
            "GUPPY_BLOCK_SIGNATURE",
            &(
                block.parent,
                &block.value,
                block.slot,
                block.proposer,
                block.rho,
                block.pi,
            ),
        )
    }

    /// Creates a signed block after the application validates/builds its value.
    /// # Errors
    /// Rejects an invalid signer, value or slot.
    pub fn sign_block(
        &self,
        key: &crypto::ThresholdSecretShare,
        proposer: NodeId,
        slot: u64,
        parent: Hash32,
        value: BlockValue,
    ) -> Result<Block, CodecError> {
        self.check_secret(proposer, key)?;
        let input = self.digest("GUPPY_VRF_INPUT", &(proposer, slot))?;
        let pi = key.sign(input.as_bytes());
        let rho = self.digest("GUPPY_VRF_OUTPUT", &(proposer, slot, pi))?;
        let mut block = Block {
            parent,
            value,
            slot,
            proposer,
            rho,
            pi,
            signature: [0; 96],
        };
        block.signature = key.sign(self.block_digest(&block)?.as_bytes());
        self.prevalidate_block(&block)?;
        Ok(block)
    }

    /// # Errors
    /// Rejects malformed, foreign or incorrectly signed block metadata/VRFs.
    pub fn prevalidate_block(&self, block: &Block) -> Result<(), CodecError> {
        block.value.validate()?;
        if block.slot == 0
            || block.parent.is_zero()
            || block.value.height == 0
            || block.value.block_id.is_zero()
        {
            return Err(bad("invalid Guppy block coordinates"));
        }
        self.verify(
            block.proposer,
            self.digest("GUPPY_VRF_INPUT", &(block.proposer, block.slot))?,
            &block.pi,
        )?;
        if block.rho != self.digest("GUPPY_VRF_OUTPUT", &(block.proposer, block.slot, block.pi))? {
            return Err(bad("Guppy VRF output mismatch"));
        }
        self.verify(block.proposer, self.block_digest(block)?, &block.signature)
    }

    /// # Errors
    /// Rejects a foreign signing key or malformed vote.
    pub fn sign_vote(
        &self,
        key: &crypto::ThresholdSecretShare,
        sender: NodeId,
        slot: u64,
        target: Hash32,
    ) -> Result<Vote, CodecError> {
        self.check_secret(sender, key)?;
        let signature = key.sign(
            self.digest("GUPPY_VOTE", &(sender, slot, target))?
                .as_bytes(),
        );
        let vote = Vote {
            slot,
            target,
            sender,
            signature,
        };
        self.verify_vote(&vote)?;
        Ok(vote)
    }

    /// # Errors
    /// Rejects invalid membership, signature or coordinates; target availability is an engine predicate.
    pub fn verify_vote(&self, vote: &Vote) -> Result<(), CodecError> {
        if vote.slot == 0 || vote.target.is_zero() {
            return Err(bad("invalid Guppy vote"));
        }
        self.verify(
            vote.sender,
            self.digest("GUPPY_VOTE", &(vote.sender, vote.slot, vote.target))?,
            &vote.signature,
        )
    }

    /// # Errors
    /// Rejects a foreign signing key or invalid proposal.
    pub fn sign_proposal(
        &self,
        key: &crypto::ThresholdSecretShare,
        block: Block,
        evidence: Vec<Vote>,
    ) -> Result<Proposal, CodecError> {
        self.check_secret(block.proposer, key)?;
        let signature = key.sign(
            self.digest("GUPPY_PROPOSAL", &(&block, &evidence))?
                .as_bytes(),
        );
        let proposal = Proposal {
            block,
            evidence,
            signature,
        };
        self.verify_payload(&Payload::Propose(proposal.clone()))?;
        Ok(proposal)
    }

    /// # Errors
    /// Rejects a foreign signing key or invalid READY statement.
    pub fn sign_ready(
        &self,
        key: &crypto::ThresholdSecretShare,
        sender: NodeId,
        slot: u64,
        target: Option<Block>,
    ) -> Result<Ready, CodecError> {
        self.check_secret(sender, key)?;
        let signature = key.sign(
            self.digest("GUPPY_READY", &(sender, slot, &target))?
                .as_bytes(),
        );
        let ready = Ready {
            slot,
            target,
            sender,
            signature,
        };
        self.verify_payload(&Payload::Ready(ready.clone()))?;
        Ok(ready)
    }

    /// Validates every nested signature before any statement can affect state.
    /// # Errors
    /// Rejects invalid signatures, duplicate evidence or inconsistent slot projections.
    pub fn verify_payload(&self, payload: &Payload) -> Result<(), CodecError> {
        match payload {
            Payload::Block(block) => self.prevalidate_block(block),
            Payload::Vote(vote) => self.verify_vote(vote),
            Payload::Ready(ready) => {
                if ready.slot == 0 || ready.slot.is_multiple_of(2) {
                    return Err(bad("READY requires an odd slot"));
                }
                if let Some(block) = &ready.target {
                    self.prevalidate_block(block)?;
                    if block.slot != ready.slot {
                        return Err(bad("READY target slot mismatch"));
                    }
                }
                self.verify(
                    ready.sender,
                    self.digest("GUPPY_READY", &(ready.sender, ready.slot, &ready.target))?,
                    &ready.signature,
                )
            }
            Payload::Propose(proposal) => {
                self.prevalidate_block(&proposal.block)?;
                if !proposal.block.slot.is_multiple_of(2) && !proposal.evidence.is_empty() {
                    return Err(bad("odd proposal carries even-vote evidence"));
                }
                let mut distinct = BTreeSet::new();
                for vote in &proposal.evidence {
                    self.verify_vote(vote)?;
                    if vote.slot.checked_add(2) != Some(proposal.block.slot)
                        || !distinct.insert((vote.sender, vote.target))
                    {
                        return Err(bad("invalid or repeated proposal evidence"));
                    }
                }
                self.verify(
                    proposal.block.proposer,
                    self.digest("GUPPY_PROPOSAL", &(&proposal.block, &proposal.evidence))?,
                    &proposal.signature,
                )
            }
        }
    }
}
