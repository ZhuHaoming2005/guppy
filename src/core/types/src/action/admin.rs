use borsh::{BorshDeserialize, BorshSerialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum AuthorityOperationKind {
    ProtocolBarrier = 1,
    LedgerFinalization = 2,
    AdminWrite = 3,
}
