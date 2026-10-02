//! BLS12-381 threshold signatures. Committee indices are zero based.
//! Dealer setup is offline; no master secret is retained by a validator.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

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
    keys: Arc<blsttc::PublicKeySet>,
    public_shares: Vec<blsttc::PublicKeyShare>,
    quorum: usize,
    verified: Arc<Mutex<VerifiedSignatures>>,
}

/// Eviction discards only a verification result, never protocol evidence.
#[derive(Debug)]
struct VerifiedSignatures {
    capacity: usize,
    entries: BTreeSet<(types::Hash32, ThresholdSignature)>,
    order: VecDeque<(types::Hash32, ThresholdSignature)>,
}

/// An authenticated share bound to its exact key set, signer and statement.
/// Only `ThresholdPublicKeys::authenticate_share` can construct this capability.
#[derive(Clone, Debug)]
pub struct VerifiedThresholdShare {
    keys: Arc<blsttc::PublicKeySet>,
    index: usize,
    statement: Arc<[u8]>,
    share: blsttc::SignatureShare,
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
        Ok(Self {
            keys: Arc::new(keys),
            public_shares,
            quorum,
            verified: Arc::new(Mutex::new(VerifiedSignatures {
                capacity: members.saturating_mul(4),
                entries: BTreeSet::new(),
                order: VecDeque::new(),
            })),
        })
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

    pub fn authenticate_share(
        &self,
        index: usize,
        statement: &[u8],
        bytes: &ThresholdSignature,
    ) -> Result<VerifiedThresholdShare, CryptoError> {
        let share = blsttc::SignatureShare::from_bytes(*bytes)
            .map_err(|_| CryptoError::InvalidThresholdSignature)?;
        if self
            .public_shares
            .get(index)
            .is_none_or(|key| !key.verify(&share, statement))
        {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        Ok(VerifiedThresholdShare {
            keys: Arc::clone(&self.keys),
            index,
            statement: Arc::from(statement),
            share,
        })
    }

    pub fn verify(&self, statement: &[u8], bytes: &ThresholdSignature) -> Result<(), CryptoError> {
        let key = (
            crate::domain_hash("GUPPY/threshold/verified-statement", statement)?,
            *bytes,
        );
        if self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .contains(&key)
        {
            return Ok(());
        }
        let signature = blsttc::Signature::from_bytes(*bytes)
            .map_err(|_| CryptoError::InvalidThresholdSignature)?;
        if !self.keys.public_key().verify(&signature, statement) {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        let mut verified = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if verified.entries.insert(key) {
            verified.order.push_back(key);
            if verified.order.len() > verified.capacity
                && let Some(oldest) = verified.order.pop_front()
            {
                verified.entries.remove(&oldest);
            }
        }
        Ok(())
    }

    /// Interpolates capabilities without repeating pairings. Domain/key/index
    /// checks and the resulting group signature are still verified.
    pub fn combine_verified(
        &self,
        shares: &[VerifiedThresholdShare],
    ) -> Result<ThresholdSignature, CryptoError> {
        if shares.len() < self.quorum || shares.len() > self.public_shares.len() {
            return Err(CryptoError::InvalidThresholdSignature);
        }
        let statement = &shares[0].statement;
        let mut unique = BTreeMap::new();
        for share in shares {
            if (!Arc::ptr_eq(&self.keys, &share.keys) && self.keys != share.keys)
                || share.statement != *statement
                || share.index >= self.public_shares.len()
                || unique.insert(share.index, &share.share).is_some()
            {
                return Err(CryptoError::InvalidThresholdSignature);
            }
        }
        let signature = self
            .keys
            .combine_signatures(unique)
            .map_err(|_| CryptoError::InvalidThresholdSignature)?
            .to_bytes();
        self.verify(statement, &signature)?;
        Ok(signature)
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
    fn authenticated_share_capabilities_reject_mixed_domains_keys_and_signers() {
        let (public, secrets) = generate_threshold_keys(5, 3).unwrap();
        let keys = ThresholdPublicKeys::from_bytes(&public, 4, 3).unwrap();
        let shares = (0..3)
            .map(|i| {
                keys.authenticate_share(i, b"vote", &secrets[i].sign(b"vote"))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let signature = keys.combine_verified(&shares).unwrap();
        keys.verify(b"vote", &signature).unwrap();
        let mut invalid = shares.clone();
        invalid[2] = shares[0].clone();
        assert!(keys.combine_verified(&invalid).is_err());
        invalid[2] = keys
            .authenticate_share(2, b"timeout", &secrets[2].sign(b"timeout"))
            .unwrap();
        assert!(keys.combine_verified(&invalid).is_err());
        let (foreign_public, foreign_secrets) = generate_threshold_keys(4, 3).unwrap();
        let foreign = ThresholdPublicKeys::from_bytes(&foreign_public, 4, 3).unwrap();
        invalid[2] = foreign
            .authenticate_share(2, b"vote", &foreign_secrets[2].sign(b"vote"))
            .unwrap();
        assert!(keys.combine_verified(&invalid).is_err());
        assert!(
            keys.authenticate_share(0, b"vote", &secrets[1].sign(b"vote"))
                .is_err()
        );
        assert!(keys.combine_verified(&shares[..2]).is_err());
        let larger = ThresholdPublicKeys::from_bytes(&public, 5, 3).unwrap();
        // A shared polynomial does not authorize indices outside this committee.
        let mut out_of_committee = shares.clone();
        out_of_committee[2] = larger
            .authenticate_share(4, b"vote", &secrets[4].sign(b"vote"))
            .unwrap();
        assert!(keys.combine_verified(&out_of_committee).is_err());
        let mut corrupt = signature;
        corrupt[0] ^= 1;
        assert!(keys.verify(b"vote", &corrupt).is_err());
        assert!(keys.verify(b"timeout", &signature).is_err());
    }

    #[test]
    fn constant_certificate_requires_distinct_valid_shares_of_one_statement() {
        for n in [4, 7, 10] {
            let q = n - (n - 1) / 3;
            let (public, secrets) = generate_threshold_keys(n, q).unwrap();
            let keys = ThresholdPublicKeys::from_bytes(&public, n, q).unwrap();
            let authenticate = |i: usize| {
                keys.authenticate_share(
                    i,
                    b"domain/view/height/node",
                    &secrets[i].sign(b"domain/view/height/node"),
                )
                .unwrap()
            };
            let mut shares = (0..q).map(authenticate).collect::<Vec<_>>();
            let signature = keys.combine_verified(&shares).unwrap();
            assert_eq!(signature.len(), 96);
            let alternative = (1..=q).map(authenticate).collect::<Vec<_>>();
            assert_eq!(keys.combine_verified(&alternative).unwrap(), signature);
            let mut lower_degree = public.clone();
            let tail = lower_degree.len() - 48;
            lower_degree[tail..].fill(0);
            lower_degree[tail] = 0xc0;
            assert!(ThresholdPublicKeys::from_bytes(&lower_degree, n, q).is_err());
            assert!(keys.combine_verified(&shares[..q - 1]).is_err());
            assert!(keys.verify(b"foreign/domain", &signature).is_err());
            assert!(ThresholdPublicKeys::from_bytes(&public, n, q - 1).is_err());
            shares[q - 1] = shares[0].clone();
            assert!(keys.combine_verified(&shares).is_err());
            shares[q - 1] = keys
                .authenticate_share(q - 1, b"other vote", &secrets[q - 1].sign(b"other vote"))
                .unwrap();
            assert!(keys.combine_verified(&shares).is_err());
        }
    }
}
