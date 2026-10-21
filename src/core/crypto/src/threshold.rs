//! BLS12-381 threshold signatures. Committee indices are zero based.
//! Dealer setup is offline; no master secret is retained by a validator.

use crate::CryptoError;

pub type ThresholdSignature = [u8; 96];

#[derive(Clone)]
pub struct ThresholdSecretShare(blsttc::SecretKeyShare);

impl std::fmt::Debug for ThresholdSecretShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ThresholdSecretShare(REDACTED)")
    }
}

impl ThresholdSecretShare {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        blsttc::SecretKeyShare::from_bytes(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidThresholdSignature)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    #[must_use]
    pub fn sign(&self, statement: &[u8]) -> ThresholdSignature {
        self.0.sign(statement).to_bytes()
    }
}

#[derive(Clone, Debug)]
pub struct ThresholdPublicKeys {
    public_shares: Vec<blsttc::PublicKeyShare>,
}

impl ThresholdPublicKeys {
    /// Enforces the exact polynomial degree before decoding untrusted bytes.
    pub fn from_bytes(bytes: &[u8], members: usize, quorum: usize) -> Result<Self, CryptoError> {
        if quorum == 0 || quorum > members || quorum.checked_mul(48) != Some(bytes.len()) {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        // Canonical compressed G1 identity. A zero leading coefficient would
        // silently lower the intended quorum even with the right byte length.
        let mut infinity = [0; 48];
        infinity[0] = 0xc0;
        let keys = blsttc::PublicKeySet::from_bytes(bytes.to_vec())
            .map_err(|_| CryptoError::InvalidThresholdSignature)?;
        if keys.threshold() + 1 != quorum
            || keys.public_key().to_bytes() == infinity
            || bytes[bytes.len() - 48..] == infinity
            || keys.to_bytes() != bytes
        {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        let public_shares = (0..members)
            .map(|i| keys.public_key_share(i))
            .collect::<Vec<_>>();
        if public_shares.iter().any(|key| key.to_bytes() == infinity) {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        Ok(Self { public_shares })
    }

    pub fn check_secret(
        &self,
        index: usize,
        secret: &ThresholdSecretShare,
    ) -> Result<(), CryptoError> {
        if self.public_shares.get(index) != Some(&secret.0.public_key_share()) {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        Ok(())
    }

    pub fn verify_share(
        &self,
        index: usize,
        statement: &[u8],
        bytes: &ThresholdSignature,
    ) -> Result<(), CryptoError> {
        let share = blsttc::SignatureShare::from_bytes(*bytes)
            .map_err(|_| CryptoError::InvalidThresholdSignature)?;
        if self
            .public_shares
            .get(index)
            .is_none_or(|key| !key.verify(&share, statement))
        {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        Ok(())
    }
}

/// Trusted-dealer setup for experiments. Uses OS randomness, never a public seed.
pub fn generate_threshold_keys(
    members: usize,
    quorum: usize,
) -> Result<(Vec<u8>, Vec<ThresholdSecretShare>), CryptoError> {
    if quorum == 0 || quorum > members {
        return Err(CryptoError::InvalidThresholdSignature);
    }
    let secret = blsttc::SecretKeySet::try_random(quorum - 1, &mut blsttc::rand::rngs::OsRng)
        .map_err(|_| CryptoError::RandomFailure)?;
    let public = secret.public_keys().to_bytes();
    let shares = (0..members)
        .map(|i| ThresholdSecretShare(secret.secret_key_share(i)))
        .collect();
    Ok((public, shares))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_require_the_exact_key_statement_and_committee_index() {
        let (public, secrets) = generate_threshold_keys(5, 3).unwrap();
        let keys = ThresholdPublicKeys::from_bytes(&public, 4, 3).unwrap();
        let signature = secrets[0].sign(b"vote");
        keys.verify_share(0, b"vote", &signature).unwrap();
        assert!(keys.verify_share(1, b"vote", &signature).is_err());
        assert!(keys.verify_share(0, b"other vote", &signature).is_err());
        assert!(
            keys.verify_share(4, b"vote", &secrets[4].sign(b"vote"))
                .is_err()
        );
        let (foreign_public, _) = generate_threshold_keys(4, 3).unwrap();
        let foreign = ThresholdPublicKeys::from_bytes(&foreign_public, 4, 3).unwrap();
        assert!(foreign.verify_share(0, b"vote", &signature).is_err());
        assert!(keys.verify_share(0, b"vote", &[0; 96]).is_err());
    }

    #[test]
    fn public_keys_require_the_exact_nonzero_polynomial_degree() {
        for n in [4, 7, 10] {
            let q = n - (n - 1) / 3;
            let (public, _) = generate_threshold_keys(n, q).unwrap();
            ThresholdPublicKeys::from_bytes(&public, n, q).unwrap();
            assert!(ThresholdPublicKeys::from_bytes(&public, n, q - 1).is_err());
            let mut lower_degree = public;
            let tail = lower_degree.len() - 48;
            lower_degree[tail..].fill(0);
            lower_degree[tail] = 0xc0;
            assert!(ThresholdPublicKeys::from_bytes(&lower_degree, n, q).is_err());
        }
    }
}
