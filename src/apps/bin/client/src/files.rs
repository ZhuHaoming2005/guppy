//! Strict local file handling and canonical text decoding.

use crate::model::{AccountKeyFile, CanonicalBundleFile};
use anyhow::{Context, Result, bail};
use client_sdk::{
    TrustedGenesis,
    crypto::{Ed25519KeyPair, address_from_public_key},
    domain::{Ed25519PublicKey, GenesisContext, strict_decode},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub(super) fn required_trust(path: Option<&PathBuf>) -> Result<TrustedGenesis> {
    let path = path.context("this command requires --genesis <trusted-bundle>")?;
    let bytes =
        fs::read(path).with_context(|| format!("read trusted bundle {}", path.display()))?;
    let canonical = if bytes.first() == Some(&b'{') {
        let wrapper: CanonicalBundleFile = serde_json::from_slice(&bytes)?;
        parse_hex(&wrapper.canonical_borsh, "trusted genesis bundle")?
    } else {
        bytes
    };
    let context: GenesisContext = strict_decode(&canonical, canonical.len())?;
    TrustedGenesis::new(context).map_err(Into::into)
}

pub(super) fn read_account_key(path: &Path) -> Result<AccountKeyFile> {
    let file: AccountKeyFile = read_json(path)?;
    if file.kind != "ACCOUNT_ED25519_SEED" {
        bail!("unsupported account key file");
    }
    let pair = Ed25519KeyPair::from_seed(parse_fixed::<32>(&file.seed_hex, "seed")?)?;
    let public = pair.public_key();
    if file.public_key != hex::encode(public.0)
        || file.address != hex::encode(address_from_public_key(&public).0)
    {
        bail!("account key file public projection mismatch");
    }
    Ok(file)
}

pub(super) fn parse_public_key(value: &str) -> Result<Ed25519PublicKey> {
    Ok(Ed25519PublicKey(parse_fixed::<32>(
        value,
        "Ed25519 public key",
    )?))
}

pub(super) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse strict JSON {}", path.display()))
}

pub(super) fn write_json_create_new<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create new key/object file {}", path.display()))?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| anyhow::anyhow!("operating-system random source failed"))?;
    if seed.iter().all(|byte| *byte == 0) {
        bail!("operating-system random source returned an invalid all-zero seed");
    }
    Ok(seed)
}

pub(super) fn parse_hex(value: &str, label: &str) -> Result<Vec<u8>> {
    if value != value.to_ascii_lowercase()
        || value.starts_with("0x")
        || !value.len().is_multiple_of(2)
    {
        bail!("{label} must be even-length lowercase hexadecimal without 0x");
    }
    hex::decode(value).with_context(|| format!("decode {label}"))
}

pub(super) fn parse_fixed<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let bytes = parse_hex(value, label)?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must encode exactly {N} bytes"))
}

pub(super) fn parse_hex_32(value: &str) -> Result<String> {
    Ok(hex::encode(parse_fixed::<32>(value, "32-byte identifier")?))
}
