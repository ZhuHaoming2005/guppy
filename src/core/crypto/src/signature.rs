use crate::{CryptoError, transaction_signing_digest};
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair},
};
use types::{
    Address32, Ed25519PublicKey, Ed25519Signature, SignedTransfer, UnsignedTransfer, Validate,
};

pub struct Ed25519KeyPair {
    inner: signature::Ed25519KeyPair,
}

impl core::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Ed25519KeyPair")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl Ed25519KeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let document = signature::Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| CryptoError::RandomFailure)?;
        let inner = signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
            .map_err(|_| CryptoError::InvalidEd25519Key)?;
        Ok(Self { inner })
    }

    pub fn from_seed(seed: [u8; 32]) -> Result<Self, CryptoError> {
        let inner = signature::Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| CryptoError::InvalidEd25519Key)?;
        Ok(Self { inner })
    }

    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        let mut output = [0_u8; 32];
        output.copy_from_slice(self.inner.public_key().as_ref());
        Ed25519PublicKey(output)
    }

    #[must_use]
    /// Signs bytes using the fixed Ed25519 signature encoding.
    ///
    /// # Panics
    ///
    /// Panics only if the cryptographic backend violates Ed25519's fixed
    /// 64-byte signature-length contract.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        Ed25519Signature(
            self.inner
                .sign(message)
                .as_ref()
                .try_into()
                .expect("Ed25519 signature length"),
        )
    }

    pub fn sign_transfer(&self, unsigned: UnsignedTransfer) -> Result<SignedTransfer, CryptoError> {
        unsigned.validate()?;
        if unsigned.sender_public_key != self.public_key() {
            return Err(CryptoError::InvalidEd25519Key);
        }
        let digest = transaction_signing_digest(&unsigned)?;
        Ok(SignedTransfer {
            unsigned,
            signature: self.sign(digest.as_bytes()),
        })
    }
}

pub fn verify_ed25519(
    public_key: &Ed25519PublicKey,
    message: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CryptoError> {
    signature::UnparsedPublicKey::new(&signature::ED25519, public_key.as_bytes())
        .verify(message, signature.as_bytes())
        .map_err(|_| CryptoError::InvalidEd25519Signature)
}

pub fn verify_transaction_signature(
    transaction: &SignedTransfer,
) -> Result<Address32, CryptoError> {
    transaction.validate()?;
    let digest = transaction_signing_digest(&transaction.unsigned)?;
    verify_ed25519(
        &transaction.unsigned.sender_public_key,
        digest.as_bytes(),
        &transaction.signature,
    )?;
    Ok(crate::address_from_public_key(
        &transaction.unsigned.sender_public_key,
    ))
}
