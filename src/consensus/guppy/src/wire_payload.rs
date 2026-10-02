use crate::{Block, Payload, Proposal, Ready, Vote};
use borsh::{BorshDeserialize, BorshSerialize};

pub const PROPOSAL_PART: u16 = 5;

/// Transport partition of one complete signed proposal. The signature is
/// verified against the entire evidence vector only after every part arrives.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProposalPart {
    pub block: Block,
    pub signature: crypto::ThresholdSignature,
    pub evidence_count: u32,
    pub offset: u32,
    pub evidence: Vec<Vote>,
}

/// Bounded transport frames; the protocol state machine consumes `Payload`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum WirePayload {
    Propose(Proposal) = 1,
    Vote(Vote) = 2,
    Ready(Ready) = 3,
    Block(Block) = 4,
    ProposalPart(ProposalPart) = 5,
}

impl WirePayload {
    pub(crate) fn block(&self) -> Option<&Block> {
        match self {
            Self::Propose(p) => Some(&p.block),
            Self::Ready(r) => r.target.as_ref(),
            Self::Block(b) => Some(b),
            Self::ProposalPart(p) => Some(&p.block),
            Self::Vote(_) => None,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> u16 {
        match self {
            Self::Propose(_) => crate::PROPOSE,
            Self::Vote(_) => crate::VOTE,
            Self::Ready(_) => crate::READY,
            Self::Block(_) => crate::BLOCK,
            Self::ProposalPart(_) => PROPOSAL_PART,
        }
    }

    #[must_use]
    pub const fn slot(&self) -> u64 {
        match self {
            Self::Propose(p) => p.block.slot,
            Self::Vote(v) => v.slot,
            Self::Ready(r) => r.slot,
            Self::Block(b) => b.slot,
            Self::ProposalPart(p) => p.block.slot,
        }
    }

    pub(crate) fn complete(self) -> Option<Payload> {
        Some(match self {
            Self::Propose(p) => Payload::Propose(p),
            Self::Vote(v) => Payload::Vote(v),
            Self::Ready(r) => Payload::Ready(r),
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
            Payload::Ready(r) => Self::Ready(r),
            Payload::Block(b) => Self::Block(b),
        }
    }
}
