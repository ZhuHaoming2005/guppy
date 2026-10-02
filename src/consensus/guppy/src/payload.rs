use borsh::{BorshDeserialize, BorshSerialize};
use types::{BlockValue, Hash32, NodeId};

pub const PROPOSE: u16 = 1;
pub const VOTE: u16 = 2;
pub const READY: u16 = 3;
pub const BLOCK: u16 = 4;

/// The protocol identity covers slot, proposer and parent protocol identity;
/// the application block retains its independent contiguous height.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Block {
    pub parent: Hash32,
    pub value: BlockValue,
    pub slot: u64,
    pub proposer: NodeId,
    pub rho: Hash32,
    pub pi: crypto::ThresholdSignature,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Vote {
    pub slot: u64,
    pub target: Hash32,
    pub sender: NodeId,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proposal {
    pub block: Block,
    pub evidence: Vec<Vote>,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Ready {
    pub slot: u64,
    pub target: Option<Block>,
    pub sender: NodeId,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Payload {
    Propose(Proposal) = 1,
    Vote(Vote) = 2,
    Ready(Ready) = 3,
    Block(Block) = 4,
}

impl Payload {
    #[cfg(feature = "engine")]
    pub(crate) fn block(&self) -> Option<&Block> {
        match self {
            Self::Propose(p) => Some(&p.block),
            Self::Ready(r) => r.target.as_ref(),
            Self::Block(b) => Some(b),
            Self::Vote(_) => None,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> u16 {
        match self {
            Self::Propose(_) => PROPOSE,
            Self::Vote(_) => VOTE,
            Self::Ready(_) => READY,
            Self::Block(_) => BLOCK,
        }
    }

    #[must_use]
    pub const fn slot(&self) -> u64 {
        match self {
            Self::Propose(p) => p.block.slot,
            Self::Vote(v) => v.slot,
            Self::Ready(r) => r.slot,
            Self::Block(b) => b.slot,
        }
    }
}
