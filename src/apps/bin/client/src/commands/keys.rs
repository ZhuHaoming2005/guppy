//! Account and validator key-management commands.

use crate::{
    cli::{AccountCommand, KeygenCommand},
    files::{parse_fixed, random_seed, read_account_key, write_json_create_new},
    model::{AccountKeyFile, NodeKeyFile},
};
use anyhow::{Context, Result};
use client_sdk::crypto::{Ed25519KeyPair, X25519Secret, address_from_public_key};
use serde_json::{Value, json};
use std::{fs, path::Path};

pub(crate) fn account(command: AccountCommand) -> Result<Value> {
    match command {
        AccountCommand::Create(output) => {
            let seed = random_seed()?;
            write_account_key(&output.output, seed)
        }
        AccountCommand::Import(import) => {
            let source = fs::read_to_string(&import.seed_file)
                .with_context(|| format!("read {}", import.seed_file.display()))?;
            let seed = parse_fixed::<32>(source.trim(), "account seed")?;
            write_account_key(&import.output, seed)
        }
        AccountCommand::Show(input) => {
            let key = read_account_key(&input.key)?;
            Ok(json!({
                "public_key": key.public_key,
                "address": key.address,
            }))
        }
    }
}

fn write_account_key(path: &Path, seed: [u8; 32]) -> Result<Value> {
    let pair = Ed25519KeyPair::from_seed(seed)?;
    let public_key = pair.public_key();
    let address = address_from_public_key(&public_key);
    let file = AccountKeyFile {
        kind: "ACCOUNT_ED25519_SEED".to_owned(),
        seed_hex: hex::encode(seed),
        public_key: hex::encode(public_key.0),
        address: hex::encode(address.0),
    };
    write_json_create_new(path, &file)?;
    Ok(json!({
        "key_file": path.display().to_string(),
        "public_key": file.public_key,
        "address": file.address,
    }))
}

pub(crate) fn keygen(command: KeygenCommand) -> Result<Value> {
    match command {
        KeygenCommand::Node(options) => {
            let ed_seed = random_seed()?;
            let x_seed = random_seed()?;
            let ed = Ed25519KeyPair::from_seed(ed_seed)?;
            let x = X25519Secret::from_bytes(x_seed);
            let file = NodeKeyFile {
                kind: "VALIDATOR_IDENTITY".to_owned(),
                node_id: options.node_id,
                ed25519_seed_hex: hex::encode(ed_seed),
                ed25519_public_key: hex::encode(ed.public_key().0),
                x25519_seed_hex: hex::encode(x_seed),
                x25519_public_key: hex::encode(x.public_key().0),
            };
            write_json_create_new(&options.output, &file)?;
            Ok(json!({
                "key_file": options.output.display().to_string(),
                "node_id": options.node_id,
                "ed25519_public_key": file.ed25519_public_key,
                "x25519_public_key": file.x25519_public_key,
            }))
        }
    }
}
