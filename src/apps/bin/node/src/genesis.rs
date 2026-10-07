//! Strict human-input projection into the canonical genesis bundle.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use crypto::{membership_hash, protocol_manifest_hash, state_root, validate_genesis_context};
use serde::{Deserialize, Serialize};
use types::{
    Address32, Balance, ChainId, Committee, ConsensusCriticalLimits, ConsensusManifest,
    Ed25519PublicKey, Epoch, GenesisContext, GenesisCore, Hash32, InitialAccount, Member, NodeId,
    Nonce, ProtocolId, X25519PublicKey, strict_encode,
};

/// Human genesis input syntax. Both formats project into exactly the same
/// canonical Borsh object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanGenesisFormat {
    Json,
    Toml,
}

/// Canonical result of strict human genesis projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalGenesisBundle {
    pub context: GenesisContext,
    pub genesis_hash: Hash32,
    pub canonical_borsh: Vec<u8>,
}

/// Strict, sorted human projection awaiting the protocol registry's exact
/// descriptor catalog hashes. It is deliberately not canonical genesis yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanGenesisProjection {
    pub context: GenesisContext,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HumanGenesis {
    chain_id: String,
    members: Vec<HumanMember>,
    initial_accounts: Vec<HumanInitialAccount>,
    consensus_critical_limits: HumanConsensusCriticalLimits,
    manifest: HumanManifest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HumanMember {
    node_id: u32,
    ed25519_public_key: String,
    x25519_public_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HumanInitialAccount {
    address: String,
    balance: String,
    next_nonce: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
// These names are the frozen public human-genesis keys and intentionally
// mirror the canonical `ConsensusCriticalLimits` schema.
#[allow(clippy::struct_field_names)]
struct HumanConsensusCriticalLimits {
    max_tx_bytes: u32,
    max_memo_bytes: u32,
    max_transactions_per_block: u32,
    max_block_bytes: u32,
    max_tx_lifetime_blocks: String,
    max_certificate_signers: u32,
    max_protocol_payload_bytes: u32,
    max_sync_object_bytes: String,
    max_sync_session_bytes: String,
    max_sync_chunk_bytes: u32,
    max_recovery_manifest_entries: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HumanManifest {
    protocol_id: u16,
    epoch: String,
    fault_bound_f: u32,
    sleep_bound_s: u32,
    protocol_params: serde_json::Value,
}

/// Strictly parses human JSON/TOML, rejects duplicate identities, sorts
/// unordered members/accounts, and derives all protocol-independent hashes.
/// The assembly root must next use [`finalize_human_genesis`] with hashes
/// obtained from the sole protocol registry.
pub fn parse_human_genesis(
    document: &[u8],
    format: HumanGenesisFormat,
) -> Result<HumanGenesisProjection> {
    let text = std::str::from_utf8(document).context("human genesis is not UTF-8")?;
    let input: HumanGenesis = match format {
        HumanGenesisFormat::Json => {
            serde_json::from_str(text).context("parse strict human genesis JSON")?
        }
        HumanGenesisFormat::Toml => {
            toml::from_str(text).context("parse strict human genesis TOML")?
        }
    };
    project_human_genesis(input)
}

fn project_human_genesis(input: HumanGenesis) -> Result<HumanGenesisProjection> {
    let chain_id_bytes = parse_hex_32(&input.chain_id, "chain_id")?;
    ensure!(
        chain_id_bytes.iter().any(|byte| *byte != 0),
        "chain_id must not be all zero"
    );
    let chain_id = ChainId(chain_id_bytes);

    let mut members = input
        .members
        .into_iter()
        .map(|member| {
            Ok(Member {
                node_id: NodeId(member.node_id),
                ed25519_public_key: Ed25519PublicKey(parse_hex_32(
                    &member.ed25519_public_key,
                    "member ed25519_public_key",
                )?),
                x25519_public_key: X25519PublicKey(parse_hex_32(
                    &member.x25519_public_key,
                    "member x25519_public_key",
                )?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!members.is_empty(), "committee must not be empty");
    members.sort_by_key(|member| member.node_id);
    ensure!(
        members
            .windows(2)
            .all(|pair| pair[0].node_id != pair[1].node_id),
        "duplicate committee NodeId"
    );
    let mut signing_keys = BTreeSet::new();
    let mut agreement_keys = BTreeSet::new();
    for member in &members {
        ensure!(
            signing_keys.insert(member.ed25519_public_key),
            "duplicate committee Ed25519 key"
        );
        ensure!(
            agreement_keys.insert(member.x25519_public_key),
            "duplicate committee X25519 key"
        );
    }

    let mut initial_accounts = input
        .initial_accounts
        .into_iter()
        .map(|account| {
            Ok(InitialAccount {
                address: Address32(parse_hex_32(&account.address, "initial account address")?),
                balance: Balance(parse_decimal_u128(
                    &account.balance,
                    "initial account balance",
                )?),
                next_nonce: Nonce(parse_decimal_u64(
                    &account.next_nonce,
                    "initial account next_nonce",
                )?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    initial_accounts.sort_by_key(|account| account.address);
    ensure!(
        initial_accounts
            .windows(2)
            .all(|pair| pair[0].address != pair[1].address),
        "duplicate initial account address"
    );

    let epoch = Epoch(parse_decimal_u64(&input.manifest.epoch, "manifest epoch")?);
    let expected_n = u32::try_from(members.len()).context("committee size exceeds u32")?;
    let protocol_id = ProtocolId(input.manifest.protocol_id);
    consensus_registry::protocol_semantics(protocol_id.0)
        .context("human genesis selects a protocol without a compiled verifier")?;
    let human_protocol_config = serde_json::to_string(&input.manifest.protocol_params)
        .context("serialize protocol-owned human parameters")?;
    let protocol_config =
        consensus_registry::parse_human_protocol_config(protocol_id.0, &human_protocol_config)
            .context("project protocol-owned human parameters")?;
    let committee = Committee {
        chain_id,
        epoch,
        members,
    };
    let manifest = ConsensusManifest {
        protocol_id,
        epoch,
        expected_n,
        fault_bound_f: input.manifest.fault_bound_f,
        sleep_bound_s: input.manifest.sleep_bound_s,
        payload_catalog_hash: Hash32::ZERO,
        native_proof_catalog_hash: Hash32::ZERO,
        protocol_config,
    };
    let limits = project_limits(&input.consensus_critical_limits)?;
    let membership_hash = membership_hash(&committee).context("derive membership hash")?;
    let protocol_manifest_hash =
        protocol_manifest_hash(&manifest).context("derive protocol manifest hash")?;
    let initial_state_root = state_root(&initial_accounts).context("derive initial state root")?;
    let context = GenesisContext {
        genesis: GenesisCore {
            chain_id,
            membership_hash,
            protocol_manifest_hash,
            initial_accounts,
            initial_state_root,
            consensus_critical_limits: limits,
        },
        committee,
        manifest,
    };
    validate_genesis_context(&context).context("validate projected human genesis shape")?;
    Ok(HumanGenesisProjection { context })
}

/// Installs registry-derived descriptor hashes, recomputes the manifest and
/// genesis hashes, validates the complete cross-object contract, and emits the
/// unique canonical Borsh bundle.
pub fn finalize_human_genesis(
    mut projection: HumanGenesisProjection,
    payload_catalog_hash: Hash32,
    native_proof_catalog_hash: Hash32,
) -> Result<CanonicalGenesisBundle> {
    projection.context.manifest.payload_catalog_hash = payload_catalog_hash;
    projection.context.manifest.native_proof_catalog_hash = native_proof_catalog_hash;
    projection.context.genesis.protocol_manifest_hash =
        protocol_manifest_hash(&projection.context.manifest)
            .context("derive finalized protocol manifest hash")?;
    let genesis_hash = validate_genesis_context(&projection.context)
        .context("validate finalized genesis context")?;
    let canonical_borsh =
        strict_encode(&projection.context).context("encode canonical genesis context")?;
    Ok(CanonicalGenesisBundle {
        context: projection.context,
        genesis_hash,
        canonical_borsh,
    })
}

fn project_limits(input: &HumanConsensusCriticalLimits) -> Result<ConsensusCriticalLimits> {
    Ok(ConsensusCriticalLimits {
        max_tx_bytes: input.max_tx_bytes,
        max_memo_bytes: input.max_memo_bytes,
        max_transactions_per_block: input.max_transactions_per_block,
        max_block_bytes: input.max_block_bytes,
        max_tx_lifetime_blocks: parse_decimal_u64(
            &input.max_tx_lifetime_blocks,
            "max_tx_lifetime_blocks",
        )?,
        max_certificate_signers: input.max_certificate_signers,
        max_protocol_payload_bytes: input.max_protocol_payload_bytes,
        max_sync_object_bytes: parse_decimal_u64(
            &input.max_sync_object_bytes,
            "max_sync_object_bytes",
        )?,
        max_sync_session_bytes: parse_decimal_u64(
            &input.max_sync_session_bytes,
            "max_sync_session_bytes",
        )?,
        max_sync_chunk_bytes: input.max_sync_chunk_bytes,
        max_recovery_manifest_entries: input.max_recovery_manifest_entries,
    })
}

fn parse_hex_32(value: &str, label: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "{label} must be exactly 64 lowercase hexadecimal characters without a prefix"
    );
    let bytes = hex::decode(value).with_context(|| format!("decode {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must contain exactly 32 bytes"))
}

fn parse_decimal_u64(value: &str, label: &str) -> Result<u64> {
    validate_canonical_decimal(value, label)?;
    value
        .parse()
        .with_context(|| format!("{label} is outside the u64 range"))
}

fn parse_decimal_u128(value: &str, label: &str) -> Result<u128> {
    validate_canonical_decimal(value, label)?;
    value
        .parse()
        .with_context(|| format!("{label} is outside the u128 range"))
}

fn validate_canonical_decimal(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("{label} must be a canonical unsigned decimal string");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_validation_rejects_the_previous_state_commitment() {
        let mut context = parse_human_genesis(
            include_bytes!("../../../../../tests/fixtures/genesis/guppy-single-validator.json"),
            HumanGenesisFormat::Json,
        )
        .unwrap()
        .context;
        context.genesis.initial_accounts = vec![InitialAccount {
            address: Address32([0; 32]),
            balance: Balance(0),
            next_nonce: Nonce(0),
        }];
        context.genesis.initial_state_root = state_root(&context.genesis.initial_accounts).unwrap();
        validate_genesis_context(&context).unwrap();
        // Frozen output of the removed 256-level sparse commitment for this account.
        context.genesis.initial_state_root = Hash32(
            parse_hex_32(
                "fbea1000a1c96e545fa803a7d0dddf29ce9b454e8301a81ef8113bb642b0fba4",
                "root",
            )
            .unwrap(),
        );
        assert!(matches!(
            validate_genesis_context(&context),
            Err(crypto::CryptoError::ProjectionMismatch)
        ));
    }
}
