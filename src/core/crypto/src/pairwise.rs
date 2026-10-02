use crate::{CryptoError, domain_hash};
use borsh::to_vec;
use ed25519_compact::x25519::{PublicKey, SecretKey};
use ring::{
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use types::{Epoch, Hash32, MessageId, NodeId, ProtocolId, X25519PublicKey};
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

    fn shared_secret(&self, peer: &X25519PublicKey) -> Result<[u8; 32], CryptoError> {
        let secret = SecretKey::new(self.0);
        let public = PublicKey::new(peer.0);
        let shared = public
            .dh(&secret)
            .map_err(|_| CryptoError::InvalidX25519Key)?;
        Ok(*shared)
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

pub struct PairwiseMacKey([u8; 32]);

impl Drop for PairwiseMacKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for PairwiseMacKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PairwiseMacKey([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PairwiseDomain {
    pub genesis_hash: Hash32,
    pub membership_hash: Hash32,
    pub epoch: Epoch,
    pub protocol_id: ProtocolId,
    pub sender: NodeId,
    pub recipient: NodeId,
}

pub fn derive_pairwise_hmac_key(
    local_secret: &X25519Secret,
    remote_public_key: &X25519PublicKey,
    domain: PairwiseDomain,
) -> Result<PairwiseMacKey, CryptoError> {
    let mut shared = local_secret.shared_secret(remote_public_key)?;
    let salt_input = to_vec(&(domain.genesis_hash, domain.membership_hash, domain.epoch))?;
    let salt = domain_hash("pairwise-mac/salt", &salt_input)?;
    let info = to_vec(&(domain.protocol_id, domain.sender, domain.recipient))?;
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt.as_bytes());
    let prk = salt.extract(&shared);
    let info = [&info[..]];
    let mut output = [0_u8; 32];
    let result = prk
        .expand(&info, hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut output))
        .map_err(|_| CryptoError::HkdfFailure);
    shared.zeroize();
    result?;
    Ok(PairwiseMacKey(output))
}

impl PairwiseMacKey {
    /// Computes the fixed-size HMAC tag for a message ID.
    ///
    #[must_use]
    pub fn sign(&self, message_id: &MessageId) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        let mut output = [0_u8; 32];
        output.copy_from_slice(hmac::sign(&key, message_id.as_bytes()).as_ref());
        output
    }

    /// Verifies a supplied HMAC tag for a message ID.
    ///
    pub fn verify(&self, message_id: &MessageId, tag: &[u8]) -> Result<(), CryptoError> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        hmac::verify(&key, message_id.as_bytes(), tag).map_err(|_| CryptoError::InvalidMac)
    }
}
