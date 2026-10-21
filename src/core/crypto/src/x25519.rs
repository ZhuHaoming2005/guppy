//! X25519 identity keys and public-key validation.

use crate::CryptoError;
use ed25519_compact::x25519::{PublicKey, SecretKey};
use ring::rand::{SecureRandom, SystemRandom};
use types::X25519PublicKey;
use zeroize::Zeroize;

pub struct X25519Secret([u8; 32]);

impl Drop for X25519Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for X25519Secret {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("X25519Secret([REDACTED])")
    }
}

impl X25519Secret {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0_u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| CryptoError::RandomFailure)?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    /// Derives this secret's X25519 public key.
    ///
    /// # Panics
    ///
    /// Panics only if the cryptographic backend rejects a key derived from
    /// the already accepted secret bytes.
    pub fn public_key(&self) -> X25519PublicKey {
        let secret = SecretKey::new(self.0);
        let public = secret
            .recover_public_key()
            .expect("X25519 rejects only weak generated public keys");
        X25519PublicKey(*public)
    }
}

pub fn validate_x25519_public_key(public_key: &X25519PublicKey) -> Result<(), CryptoError> {
    // X25519 libraries detect low-order public inputs while deriving a shared
    // secret.  A fixed non-secret probe is sufficient for genesis key sanity.
    let probe = SecretKey::new([0x42; 32]);
    PublicKey::new(public_key.0)
        .dh(&probe)
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidX25519Key)
}
