use borsh::{BorshDeserialize, BorshSerialize};
use std::sync::Arc;
use types::{BlockValue, Hash32, NodeId};

pub const PROPOSE: u16 = 1;
pub const VOTE: u16 = 2;
pub const BLOCK: u16 = 3;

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
    pub rho: Hash32,
    pub pi: crypto::ThresholdSignature,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Piece {
    Block(Block),
    Vote(Vote),
}

impl Piece {
    #[must_use]
    pub const fn slot(&self) -> u64 {
        match self {
            Self::Block(b) => b.slot,
            Self::Vote(v) => v.slot,
        }
    }
}

/// Canonical signed evidence; block references are resolved before protocol admission.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proposal {
    pub block: Block,
    pub view: Arc<Vec<Piece>>,
    pub signature: crypto::ThresholdSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Payload {
    Propose(Proposal) = 1,
    Vote(Vote) = 2,
    Block(Block) = 3,
}

impl Payload {
    #[must_use]
    pub const fn kind(&self) -> u16 {
        match self {
            Self::Propose(_) => PROPOSE,
            Self::Vote(_) => VOTE,
            Self::Block(_) => BLOCK,
        }
    }
    #[must_use]
    pub const fn slot(&self) -> u64 {
        match self {
            Self::Propose(p) => p.block.slot,
            Self::Vote(v) => v.slot,
            Self::Block(b) => b.slot,
        }
    }
}

impl From<Piece> for Payload {
    fn from(piece: Piece) -> Self {
        match piece {
            Piece::Block(b) => Self::Block(b),
            Piece::Vote(v) => Self::Vote(v),
        }
    }
}
