use borsh::{BorshDeserialize, BorshSerialize};
use core::fmt;

macro_rules! fixed_bytes_newtype {
    ($name:ident, $length:expr) => {
        #[derive(
            Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
        )]
        #[repr(transparent)]
        pub struct $name(pub [u8; $length]);

        impl Default for $name {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl $name {
            pub const ZERO: Self = Self([0; $length]);

            #[must_use]
            pub const fn new(bytes: [u8; $length]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $length] {
                &self.0
            }

            #[must_use]
            pub const fn into_bytes(self) -> [u8; $length] {
                self.0
            }

            #[must_use]
            pub fn is_zero(&self) -> bool {
                self.0.iter().all(|byte| *byte == 0)
            }
        }

        impl From<[u8; $length]> for $name {
            fn from(value: [u8; $length]) -> Self {
                Self(value)
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}(", stringify!($name))?;
                for byte in self.0.iter().take(4) {
                    write!(formatter, "{byte:02x}")?;
                }
                formatter.write_str("…)")
            }
        }
    };
}

macro_rules! integer_newtype {
    ($name:ident, $inner:ty) => {
        #[derive(
            Clone,
            Copy,
            Default,
            Debug,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            BorshSerialize,
            BorshDeserialize,
        )]
        #[repr(transparent)]
        pub struct $name(pub $inner);

        impl $name {
            pub const ZERO: Self = Self(0);

            #[must_use]
            pub const fn new(value: $inner) -> Self {
                Self(value)
            }

            #[must_use]
            pub const fn get(self) -> $inner {
                self.0
            }
        }

        impl From<$inner> for $name {
            fn from(value: $inner) -> Self {
                Self(value)
            }
        }

        impl From<$name> for $inner {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

fixed_bytes_newtype!(Hash32, 32);
fixed_bytes_newtype!(ChainId, 32);
fixed_bytes_newtype!(TxId, 32);
fixed_bytes_newtype!(BlockId, 32);
fixed_bytes_newtype!(MessageId, 32);
fixed_bytes_newtype!(SessionId, 32);
fixed_bytes_newtype!(SyncRequestId, 32);
fixed_bytes_newtype!(SyncSessionId, 32);
fixed_bytes_newtype!(Address32, 32);
fixed_bytes_newtype!(ActionId, 32);
fixed_bytes_newtype!(AuthorityOperationId, 32);
fixed_bytes_newtype!(WorkRequestId, 32);
fixed_bytes_newtype!(TimerToken, 32);
fixed_bytes_newtype!(RecoverySessionId, 32);
fixed_bytes_newtype!(SnapshotId, 32);
fixed_bytes_newtype!(ProtocolObjectId, 32);
fixed_bytes_newtype!(DecisionEvidenceId, 32);
fixed_bytes_newtype!(FinalityEvidenceId, 32);
fixed_bytes_newtype!(DeliveryId, 32);
fixed_bytes_newtype!(DeliveryBatchId, 32);
fixed_bytes_newtype!(BootId, 32);

fixed_bytes_newtype!(Ed25519PublicKey, 32);
fixed_bytes_newtype!(Ed25519Signature, 64);
fixed_bytes_newtype!(X25519PublicKey, 32);

integer_newtype!(NodeId, u32);
integer_newtype!(Epoch, u64);
integer_newtype!(Slot, u64);
integer_newtype!(View, u64);
integer_newtype!(Height, u64);
integer_newtype!(Nonce, u64);
integer_newtype!(Amount, u128);
integer_newtype!(Balance, u128);
integer_newtype!(ProtocolId, u16);
