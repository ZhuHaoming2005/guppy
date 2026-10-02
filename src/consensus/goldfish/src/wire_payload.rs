use crate::{Block, Payload, Piece, Proposal, Vote};
use borsh::{BorshDeserialize, BorshSerialize};

pub const PROPOSAL_PART: u16 = 4;

/// The proposer signs `(block, piece_count, view_hash)` before any assembly is
/// allocated. Only received pieces are retained; the complete view must still
/// match the commitment and pass structural/application validation.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProposalPart {
    pub block: Block,
    pub signature: crypto::ThresholdSignature,
    pub piece_count: u32,
    pub view_hash: types::Hash32,
    pub offset: u32,
    pub pieces: Vec<Piece>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum WirePayload {
    Propose(Proposal) = 1,
    Vote(Vote) = 2,
    Block(Block) = 3,
    ProposalPart(ProposalPart) = 4,
}

impl WirePayload {
    #[must_use]
    pub const fn kind(&self) -> u16 {
        match self {
            Self::Propose(_) => crate::PROPOSE,
            Self::Vote(_) => crate::VOTE,
            Self::Block(_) => crate::BLOCK,
            Self::ProposalPart(_) => PROPOSAL_PART,
        }
    }
    #[must_use]
    pub const fn slot(&self) -> u64 {
        match self {
            Self::Propose(p) => p.block.slot,
            Self::Vote(v) => v.slot,
            Self::Block(b) => b.slot,
            Self::ProposalPart(p) => p.block.slot,
        }
    }
    #[cfg(feature = "engine")]
    pub(crate) fn complete(self) -> Option<Payload> {
        Some(match self {
            Self::Propose(p) => Payload::Propose(p),
            Self::Vote(v) => Payload::Vote(v),
            Self::Block(b) => Payload::Block(b),
            Self::ProposalPart(_) => return None,
        })
    }
}

impl From<Payload> for WirePayload {
    fn from(payload: Payload) -> Self {
        match payload {
            Payload::Propose(p) => Self::Propose(p),
            Payload::Vote(v) => Self::Vote(v),
            Payload::Block(b) => Self::Block(b),
        }
    }
}
