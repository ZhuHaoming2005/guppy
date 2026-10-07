//! Strict startup configuration for the lightweight node composition root.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use crypto::{Ed25519KeyPair, X25519Secret, validate_genesis_context};
use serde::Deserialize;
use types::{
    AbsoluteSchedulerContract, GenesisContext, Hash32, NodeId, SchedulerKind, strict_decode,
};

use dataplane::config::{
    LoadedP2pConfig, LoadedPeerRoute, MAX_TRANSACTION_BATCH_ITEMS, ResourceLimits,
};
use runtime_transport::MtlsIdentityPem;

use crate::genesis::{
    HumanGenesisFormat, HumanGenesisProjection, finalize_human_genesis, parse_human_genesis,
};
use crate::timing::AbsoluteTimingGate;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_GENESIS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_KEY_BYTES: u64 = 1024 * 1024;
const MAX_TLS_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CHAIN_ITEMS: u32 = 10_000;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum NodeMode {
    Validator,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevelopmentConfig {
    #[serde(default)]
    pub(crate) allow_lifecycle_management: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransportConfig {
    pub(crate) trust_anchor: PathBuf,
    pub(crate) certificate_chain: PathBuf,
    pub(crate) private_key: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerRoute {
    pub(crate) node_id: u32,
    pub(crate) endpoint: String,
    pub(crate) tls_server_name: String,
    pub(crate) tls_leaf_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AbsoluteTimingConfig {
    pub(crate) report: PathBuf,
    pub(crate) monitor_interval_ms: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeConfigFile {
    pub(crate) mode: NodeMode,
    pub(crate) node_id: u32,
    pub(crate) genesis: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) identity_key: Option<PathBuf>,
    pub(crate) public_listen: SocketAddr,
    pub(crate) admin_listen: Option<SocketAddr>,
    pub(crate) p2p_listen: Option<SocketAddr>,
    pub(crate) transport: Option<TransportConfig>,
    #[serde(default)]
    pub(crate) peers: Vec<PeerRoute>,
    #[serde(default)]
    pub(crate) absolute_timing: Option<AbsoluteTimingConfig>,
    pub(crate) resources: ResourceLimits,
    #[serde(default)]
    pub(crate) development: DevelopmentConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenesisInputKind {
    Canonical,
    Human,
}

#[derive(Debug)]
pub(crate) struct LoadedConfig {
    pub(crate) raw: NodeConfigFile,
    pub(crate) genesis: Arc<GenesisContext>,
    pub(crate) genesis_hash: Hash32,
    pub(crate) data_dir: PathBuf,
    pub(crate) signing_key: Arc<Ed25519KeyPair>,
    pub(crate) threshold_share: Option<crypto::ThresholdSecretShare>,
    pub(crate) agreement_secret: Arc<X25519Secret>,
    pub(crate) p2p: LoadedP2pConfig,
    pub(crate) absolute_timing: Option<Arc<AbsoluteTimingGate>>,
    input_kind: GenesisInputKind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalBundleFile {
    canonical_borsh: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeKeyFile {
    kind: String,
    node_id: u32,
    ed25519_seed_hex: String,
    ed25519_public_key: String,
    x25519_seed_hex: String,
    x25519_public_key: String,
    threshold_secret_share: Option<String>,
}

impl LoadedConfig {
    pub(crate) fn load(path: &Path, memory_only: bool) -> Result<Self> {
        let source = path
            .canonicalize()
            .with_context(|| format!("resolve node config {}", path.display()))?;
        ensure!(source.is_file(), "node config must be a regular file");
        let base = source.parent().context("node config has no parent")?;
        let bytes = read_bounded(&source, MAX_CONFIG_BYTES, "node config")?;
        let text = std::str::from_utf8(&bytes).context("node config is not UTF-8")?;
        let raw: NodeConfigFile = toml::from_str(text).context("parse strict node TOML")?;
        validate_resources(&raw.resources)?;
        validate_listeners(&raw)?;
        let genesis_path = resolve_file(base, &raw.genesis, "genesis bundle")?;
        let (genesis, input_kind) = load_genesis(&genesis_path)?;
        let genesis_hash = validate_genesis_context(&genesis)?;
        validate_transaction_batch_capacity(
            &raw.resources,
            genesis
                .genesis
                .consensus_critical_limits
                .max_transactions_per_block,
        )?;
        let local = NodeId(raw.node_id);
        ensure!(
            genesis
                .committee
                .members
                .binary_search_by_key(&local, |member| member.node_id)
                .is_ok(),
            "validator node_id is absent from the committee"
        );
        let key = raw
            .identity_key
            .as_deref()
            .context("validator identity_key is required")?;
        let (signing_key, agreement_secret, threshold_share) = load_identity(
            &resolve_file(base, key, "validator identity")?,
            local,
            &genesis,
        )?;
        let p2p = load_p2p(base, &raw, &genesis, local)?;
        let absolute_timing = load_absolute_timing(base, raw.absolute_timing.as_ref(), &genesis)?;
        let data_dir = resolve_data_dir(base, &raw.data_dir, memory_only)?;
        Ok(Self {
            raw,
            genesis: Arc::new(genesis),
            genesis_hash,
            data_dir,
            signing_key: Arc::new(signing_key),
            threshold_share,
            agreement_secret: Arc::new(agreement_secret),
            p2p,
            absolute_timing,
            input_kind,
        })
    }

    pub(crate) fn finalize_catalogs(&mut self) -> Result<()> {
        let protocol = self.genesis.manifest.protocol_id.0;
        consensus_registry::require_verifier_compiled(protocol)?;
        let (payload, proofs) = consensus_registry::derive_genesis_catalog_hashes(&self.genesis)?;
        if self.input_kind == GenesisInputKind::Human {
            let bundle = finalize_human_genesis(
                HumanGenesisProjection {
                    context: self.genesis.as_ref().clone(),
                },
                payload,
                proofs,
            )?;
            self.genesis = Arc::new(bundle.context);
            self.genesis_hash = bundle.genesis_hash;
            self.input_kind = GenesisInputKind::Canonical;
        } else {
            ensure!(
                self.genesis.manifest.payload_catalog_hash == payload
                    && self.genesis.manifest.native_proof_catalog_hash == proofs,
                "canonical genesis catalog hashes do not match the selected protocol"
            );
        }
        Ok(())
    }
}

fn load_absolute_timing(
    base: &Path,
    config: Option<&AbsoluteTimingConfig>,
    genesis: &GenesisContext,
) -> Result<Option<Arc<AbsoluteTimingGate>>> {
    let scheduler_kind = consensus_registry::protocol_semantics(genesis.manifest.protocol_id.0)?
        .capability
        .scheduler_kind;
    let contract = consensus_registry::absolute_scheduler_contract(genesis)
        .context("project protocol absolute-scheduler contract")?;
    configure_absolute_timing(base, config, scheduler_kind, contract)
}

fn configure_absolute_timing(
    base: &Path,
    config: Option<&AbsoluteTimingConfig>,
    scheduler_kind: SchedulerKind,
    contract: Option<AbsoluteSchedulerContract>,
) -> Result<Option<Arc<AbsoluteTimingGate>>> {
    ensure!(
        matches!(scheduler_kind, SchedulerKind::Absolute) == contract.is_some(),
        "manifest scheduler and protocol timing parameters disagree"
    );
    match (contract, config) {
        (None, None) => Ok(None),
        (None, Some(_)) => bail!("relative scheduler cannot configure absolute timing"),
        (Some(_), None) => bail!("absolute scheduler requires a timing assumption report"),
        (Some(contract), Some(config)) => {
            let report_path = resolve_file(base, &config.report, "timing assumption report")?;
            AbsoluteTimingGate::load(&report_path, contract, config.monitor_interval_ms)
                .context("validate absolute timing assumptions")
                .map(|gate| Some(Arc::new(gate)))
        }
    }
}

fn load_genesis(path: &Path) -> Result<(GenesisContext, GenesisInputKind)> {
    let bytes = read_bounded(path, MAX_GENESIS_BYTES, "genesis bundle")?;
    match path.extension().and_then(|value| value.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("toml") => {
            let projection = parse_human_genesis(&bytes, HumanGenesisFormat::Toml)?;
            Ok((projection.context, GenesisInputKind::Human))
        }
        Some(extension) if extension.eq_ignore_ascii_case("json") => {
            if let Ok(wrapper) = serde_json::from_slice::<CanonicalBundleFile>(&bytes) {
                let canonical = parse_hex(&wrapper.canonical_borsh, "canonical genesis")?;
                Ok((
                    strict_decode(&canonical, canonical.len())?,
                    GenesisInputKind::Canonical,
                ))
            } else {
                let projection = parse_human_genesis(&bytes, HumanGenesisFormat::Json)?;
                Ok((projection.context, GenesisInputKind::Human))
            }
        }
        _ => Ok((
            strict_decode(&bytes, bytes.len())?,
            GenesisInputKind::Canonical,
        )),
    }
}

fn load_identity(
    path: &Path,
    node_id: NodeId,
    genesis: &GenesisContext,
) -> Result<(
    Ed25519KeyPair,
    X25519Secret,
    Option<crypto::ThresholdSecretShare>,
)> {
    let bytes = read_bounded(path, MAX_KEY_BYTES, "validator identity")?;
    let key: NodeKeyFile = serde_json::from_slice(&bytes)?;
    ensure!(
        key.kind == "VALIDATOR_IDENTITY",
        "unsupported validator identity kind"
    );
    ensure!(
        NodeId(key.node_id) == node_id,
        "validator identity node_id mismatch"
    );
    let signing = Ed25519KeyPair::from_seed(parse_fixed(&key.ed25519_seed_hex, "Ed25519 seed")?)?;
    let agreement = X25519Secret::from_bytes(parse_fixed(&key.x25519_seed_hex, "X25519 seed")?);
    ensure!(
        hex::encode(signing.public_key().0) == key.ed25519_public_key,
        "Ed25519 public projection mismatch"
    );
    ensure!(
        hex::encode(agreement.public_key().0) == key.x25519_public_key,
        "X25519 public projection mismatch"
    );
    let member = genesis
        .committee
        .members
        .iter()
        .find(|member| member.node_id == node_id)
        .context("validator committee member missing")?;
    ensure!(
        member.ed25519_public_key == signing.public_key(),
        "validator signing key does not match committee"
    );
    ensure!(
        member.x25519_public_key == agreement.public_key(),
        "validator agreement key does not match committee"
    );
    let threshold = key
        .threshold_secret_share
        .as_deref()
        .map(|value| {
            crypto::ThresholdSecretShare::from_bytes(parse_fixed(value, "threshold secret share")?)
                .map_err(anyhow::Error::from)
        })
        .transpose()?;
    Ok((signing, agreement, threshold))
}

fn validate_resources(resources: &ResourceLimits) -> Result<()> {
    ensure!(
        resources
            .execution_workers
            .is_none_or(|workers| workers.get() >= 2),
        "execution_workers must be at least 2 for independent ingress and consensus pools"
    );
    ensure!(
        resources.state_storage.max_cache_nodes > 0
            && resources.state_storage.max_database_bytes >= 1_048_576
            && resources.state_storage.max_snapshot_archive_bytes >= 1_048_576
            && resources.max_pending_transactions > 0
            && resources.max_candidates_per_spend_key > 0
            && resources.max_delivery_items_per_batch > 0
            && resources.max_pending_protocol_sends_per_peer > 0
            && resources.p2p_inbound_connection_limit > 0
            && resources.p2p_inbound_connection_limit_per_peer > 0
            && resources.max_chain_items > 0,
        "all resource limits must be positive"
    );
    ensure!(
        resources.api_concurrency_limit >= 2,
        "API concurrency limit must be at least 2 for independent admission and query lanes"
    );
    ensure!(
        resources.p2p_outbound_queue_bound >= 3,
        "P2P outbound queue bound must be at least 3 for priority, synchronization, and transaction-data lanes"
    );
    ensure!(
        resources.max_chain_items <= MAX_CHAIN_ITEMS,
        "max_chain_items exceeds the bounded query limit"
    );
    ensure!(
        resources.p2p_inbound_connection_limit_per_peer <= resources.p2p_inbound_connection_limit,
        "per-peer P2P inbound limit exceeds the global inbound limit"
    );
    Ok(())
}

fn validate_transaction_batch_capacity(
    resources: &ResourceLimits,
    max_transactions_per_block: u32,
) -> Result<()> {
    let common_batch_items = max_transactions_per_block.min(MAX_TRANSACTION_BATCH_ITEMS);
    ensure!(
        resources.max_pending_transactions >= common_batch_items,
        "max_pending_transactions is smaller than the protocol-wide transaction batch bound"
    );
    Ok(())
}

fn validate_inbound_connection_capacity(
    resources: &ResourceLimits,
    required_inbound_peers: usize,
    fault_bound: usize,
) -> Result<()> {
    let available = usize::try_from(resources.p2p_inbound_connection_limit)
        .context("P2P inbound connection limit does not fit this platform")?;
    let per_peer = usize::try_from(resources.p2p_inbound_connection_limit_per_peer)
        .context("per-peer P2P inbound connection limit does not fit this platform")?;
    let byzantine_extra = fault_bound
        .min(required_inbound_peers)
        .checked_mul(
            per_peer
                .checked_sub(1)
                .context("zero per-peer P2P inbound connection limit")?,
        )
        .context("Byzantine P2P inbound connection allowance overflow")?;
    let required_capacity = required_inbound_peers
        .checked_add(byzantine_extra)
        .context("required P2P inbound connection capacity overflow")?;
    ensure!(
        available >= required_capacity,
        "P2P inbound connection limit cannot preserve one slot per deterministic inbound peer under Byzantine per-peer occupancy"
    );
    Ok(())
}

fn load_p2p(
    base: &Path,
    raw: &NodeConfigFile,
    genesis: &GenesisContext,
    local_node_id: NodeId,
) -> Result<LoadedP2pConfig> {
    let listen = raw.p2p_listen.context("validator p2p_listen is required")?;
    let transport = raw
        .transport
        .as_ref()
        .context("validator [transport] is required")?;
    let identity = MtlsIdentityPem {
        trust_anchor_pem: read_bounded(
            &resolve_file(base, &transport.trust_anchor, "transport trust anchor")?,
            MAX_TLS_FILE_BYTES,
            "transport trust anchor",
        )?,
        certificate_chain_pem: read_bounded(
            &resolve_file(
                base,
                &transport.certificate_chain,
                "transport certificate chain",
            )?,
            MAX_TLS_FILE_BYTES,
            "transport certificate chain",
        )?,
        private_key_pem: read_bounded(
            &resolve_file(base, &transport.private_key, "transport private key")?,
            MAX_TLS_FILE_BYTES,
            "transport private key",
        )?,
    };
    let local_tls_leaf_sha256 = identity.local_leaf_sha256()?;
    let _ = identity.server_config()?;
    let _ = identity.client_config()?;

    let expected_peers = genesis.committee.members.len().saturating_sub(1);
    ensure!(
        raw.peers.len() == expected_peers,
        "peer routes must cover every remote committee member exactly once"
    );
    let required_inbound_peers = genesis
        .committee
        .members
        .iter()
        .filter(|member| member.node_id < local_node_id)
        .count();
    validate_inbound_connection_capacity(
        &raw.resources,
        required_inbound_peers,
        usize::try_from(genesis.manifest.fault_bound_f)
            .context("fault bound does not fit this platform")?,
    )?;
    let mut peers = BTreeMap::new();
    let mut endpoints = BTreeSet::new();
    let mut peers_by_tls_leaf = BTreeMap::new();
    for route in &raw.peers {
        let node_id = NodeId(route.node_id);
        ensure!(
            node_id != local_node_id
                && genesis
                    .committee
                    .members
                    .binary_search_by_key(&node_id, |member| member.node_id)
                    .is_ok(),
            "peer route node_id is not a remote committee member"
        );
        let endpoint = parse_https_socket(&route.endpoint)?;
        ensure!(
            endpoint != listen,
            "peer route points at the local P2P listener"
        );
        ensure!(
            endpoints.insert(endpoint),
            "peer route endpoints must be unique"
        );
        ensure!(
            !route.tls_server_name.is_empty()
                && route.tls_server_name.len() <= 253
                && route
                    .tls_server_name
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic()
                        && !matches!(byte, b'/' | b'@' | b'#' | b'?')),
            "peer tls_server_name is invalid"
        );
        let tls_leaf_sha256 = Hash32(parse_fixed(
            &route.tls_leaf_sha256,
            "peer TLS leaf SHA-256",
        )?);
        ensure!(
            !tls_leaf_sha256.is_zero(),
            "peer TLS leaf SHA-256 cannot be zero"
        );
        ensure!(
            tls_leaf_sha256 != local_tls_leaf_sha256,
            "peer TLS leaf SHA-256 equals the local leaf"
        );
        ensure!(
            peers_by_tls_leaf.insert(tls_leaf_sha256, node_id).is_none(),
            "peer TLS leaf SHA-256 values must be unique"
        );
        ensure!(
            peers
                .insert(
                    node_id,
                    LoadedPeerRoute {
                        node_id,
                        endpoint,
                        tls_server_name: route.tls_server_name.clone(),
                        tls_leaf_sha256,
                    },
                )
                .is_none(),
            "duplicate peer route node_id"
        );
    }
    for member in &genesis.committee.members {
        ensure!(
            member.node_id == local_node_id || peers.contains_key(&member.node_id),
            "peer routes do not cover the committee"
        );
    }
    Ok(LoadedP2pConfig {
        listen,
        identity,
        local_tls_leaf_sha256,
        peers,
        peers_by_tls_leaf,
    })
}

fn parse_https_socket(value: &str) -> Result<SocketAddr> {
    let authority = value
        .strip_prefix("https://")
        .context("peer endpoint must use https://")?;
    ensure!(
        !authority.is_empty()
            && !authority.contains('/')
            && !authority.contains('@')
            && !authority.contains('?')
            && !authority.contains('#'),
        "peer endpoint must contain only a socket authority"
    );
    authority
        .parse()
        .with_context(|| format!("peer endpoint is not a numeric socket: {value}"))
}

fn validate_listeners(config: &NodeConfigFile) -> Result<()> {
    if let Some(admin) = config.admin_listen {
        ensure!(
            admin != config.public_listen,
            "admin and public listeners must differ"
        );
        ensure!(
            admin.ip().is_loopback(),
            "admin listener must be loopback-only"
        );
        ensure!(
            config.development.allow_lifecycle_management,
            "admin listener requires lifecycle management"
        );
    }
    if let Some(p2p) = config.p2p_listen {
        ensure!(
            p2p != config.public_listen && Some(p2p) != config.admin_listen,
            "P2P listener must be distinct"
        );
    }
    Ok(())
}

fn resolve_file(base: &Path, value: &Path, label: &str) -> Result<PathBuf> {
    let candidate = if value.is_absolute() {
        value.to_owned()
    } else {
        base.join(value)
    };
    let resolved = candidate
        .canonicalize()
        .with_context(|| format!("resolve {label} {}", candidate.display()))?;
    ensure!(resolved.is_file(), "{label} must be a regular file");
    Ok(resolved)
}

fn resolve_data_dir(base: &Path, value: &Path, memory_only: bool) -> Result<PathBuf> {
    ensure!(!value.as_os_str().is_empty(), "data_dir is required");
    ensure!(
        !value.components().any(|part| part == Component::ParentDir),
        "data_dir cannot traverse parents"
    );
    let path = if value.is_absolute() {
        value.to_owned()
    } else {
        base.join(value)
    };
    if !memory_only && path.exists() {
        ensure!(path.is_dir(), "data_dir must be a directory");
    }
    Ok(path)
}

fn read_bounded(path: &Path, maximum: u64, label: &str) -> Result<Vec<u8>> {
    let metadata =
        fs::metadata(path).with_context(|| format!("inspect {label} {}", path.display()))?;
    ensure!(metadata.is_file(), "{label} must be a regular file");
    ensure!(
        metadata.len() <= maximum,
        "{label} exceeds the local startup limit"
    );
    fs::read(path).with_context(|| format!("read {label} {}", path.display()))
}

fn parse_fixed(value: &str, label: &str) -> Result<[u8; 32]> {
    parse_hex(value, label)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must contain exactly 32 bytes"))
}

fn parse_hex(value: &str, label: &str) -> Result<Vec<u8>> {
    ensure!(
        !value.starts_with("0x")
            && value.len().is_multiple_of(2)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "{label} must be lowercase hexadecimal without a prefix"
    );
    hex::decode(value).with_context(|| format!("decode {label}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn absolute_contract() -> AbsoluteSchedulerContract {
        AbsoluteSchedulerContract {
            schedule_origin_unix_ms: 1,
            view_period_ms: 100,
            max_clock_error_ms: 3,
            clock_guard_ms: 4,
            max_network_delay_ms: 5,
            max_local_path_delay_ms: 5,
        }
    }

    fn resources(outbound_queue_bound: u32) -> ResourceLimits {
        ResourceLimits {
            network: dataplane::config::NetworkTuning::default(),
            execution_workers: None,
            runtime_workers: None,
            state_storage: dataplane::config::StateStorageLimits::default(),
            max_pending_transactions: 1,
            max_candidates_per_spend_key: 1,
            max_delivery_items_per_batch: 1,
            max_pending_protocol_sends_per_peer: 1,
            p2p_outbound_queue_bound: outbound_queue_bound,
            p2p_inbound_connection_limit: 1,
            p2p_inbound_connection_limit_per_peer: 1,
            max_chain_items: 1,
            api_concurrency_limit: 2,
        }
    }

    #[test]
    fn outbound_queue_reserves_capacity_for_all_transport_lanes() {
        let error = validate_resources(&resources(2)).expect_err("two slots cannot cover lanes");
        assert!(error.to_string().contains("must be at least 3"));
        validate_resources(&resources(3)).expect("one slot per lane is valid");
    }

    #[test]
    fn chain_query_limit_is_bounded() {
        let mut limits = resources(3);
        limits.max_chain_items = MAX_CHAIN_ITEMS + 1;
        let error = validate_resources(&limits).expect_err("oversized chain query bound");
        assert!(error.to_string().contains("max_chain_items"));
    }

    #[test]
    fn explicit_execution_budget_reserves_both_cpu_lanes() {
        let mut limits = resources(3);
        limits.execution_workers = std::num::NonZeroUsize::new(1);
        assert!(validate_resources(&limits).is_err());
        limits.execution_workers = std::num::NonZeroUsize::new(2);
        limits.runtime_workers = std::num::NonZeroUsize::new(1);
        validate_resources(&limits).unwrap();
    }

    #[test]
    fn api_budget_covers_independent_admission_and_query_lanes() {
        let mut limits = resources(3);
        limits.api_concurrency_limit = 1;
        let error = validate_resources(&limits).expect_err("one API permit cannot isolate lanes");
        assert!(error.to_string().contains("at least 2"));
    }

    #[test]
    fn inbound_budget_covers_deterministic_connection_owners() {
        let limits = resources(3);
        let error = validate_inbound_connection_capacity(&limits, 2, 0)
            .expect_err("one listener slot cannot serve two inbound owners");
        assert!(error.to_string().contains("deterministic inbound peer"));
        validate_inbound_connection_capacity(&limits, 1, 0)
            .expect("one listener slot serves one inbound owner");
    }

    #[test]
    fn inbound_budget_preserves_honest_slots_under_byzantine_peer_occupancy() {
        let mut limits = resources(3);
        limits.p2p_inbound_connection_limit_per_peer = 2;
        limits.p2p_inbound_connection_limit = 3;
        let error = validate_inbound_connection_capacity(&limits, 3, 1)
            .expect_err("a Byzantine peer's second connection must not consume an honest slot");
        assert!(error.to_string().contains("Byzantine per-peer occupancy"));

        limits.p2p_inbound_connection_limit = 4;
        validate_inbound_connection_capacity(&limits, 3, 1)
            .expect("three peer slots plus one Byzantine duplicate are isolated");
    }

    #[test]
    fn pending_capacity_covers_the_common_transaction_batch() {
        let mut limits = resources(3);
        limits.max_pending_transactions = 9;
        assert!(validate_transaction_batch_capacity(&limits, 10).is_err());
        limits.max_pending_transactions = 10;
        validate_transaction_batch_capacity(&limits, 10).expect("common batch fits");

        limits.max_pending_transactions = MAX_TRANSACTION_BATCH_ITEMS;
        validate_transaction_batch_capacity(&limits, u32::MAX)
            .expect("the local transport ceiling caps very large genesis batches");
    }

    #[test]
    fn network_tuning_defaults_and_explicit_targets_are_validated() {
        let defaults = toml::from_str::<dataplane::config::NetworkTuning>("").unwrap();
        assert_eq!(defaults.gossip_window.get(), 4);
        assert_eq!(defaults.gossip_batch_bytes.get(), 128 * 1024);
        assert_eq!(defaults.gossip_flush_micros, 1000);
        let custom = toml::from_str::<dataplane::config::NetworkTuning>(
            "gossip_window = 8\ngossip_batch_bytes = 65536\ngossip_flush_micros = 0",
        )
        .unwrap();
        assert_eq!(custom.gossip_window.get(), 8);
        assert_eq!(custom.gossip_batch_bytes.get(), 65536);
        assert_eq!(custom.gossip_flush_micros, 0);
        for invalid in [
            "gossip_window = 0",
            "gossip_batch_bytes = 0",
            "gossip_flush_micros = -1",
            "unknown = 1",
        ] {
            assert!(toml::from_str::<dataplane::config::NetworkTuning>(invalid).is_err());
        }
    }

    #[test]
    fn unknown_resource_field_is_rejected() {
        let unknown_field = r"
max_pending_transactions = 1
max_candidates_per_spend_key = 1
max_delivery_items_per_batch = 1
max_pending_protocol_sends_per_peer = 1
p2p_outbound_queue_bound = 3
p2p_inbound_connection_limit = 1
p2p_inbound_connection_limit_per_peer = 1
unsupported_limit = 1
api_concurrency_limit = 2
";
        let error = toml::from_str::<ResourceLimits>(unknown_field)
            .expect_err("unknown resource field must be rejected");
        assert!(error.to_string().contains("unsupported_limit"));
    }

    #[test]
    fn scheduler_contract_requires_exactly_one_matching_timing_configuration() {
        let directory = tempfile::tempdir().expect("tempdir");
        assert!(
            configure_absolute_timing(directory.path(), None, SchedulerKind::Relative, None,)
                .expect("relative scheduler")
                .is_none()
        );
        let config = AbsoluteTimingConfig {
            report: PathBuf::from("timing.json"),
            monitor_interval_ms: 100,
        };
        assert!(
            configure_absolute_timing(
                directory.path(),
                Some(&config),
                SchedulerKind::Relative,
                None,
            )
            .is_err()
        );
        assert!(
            configure_absolute_timing(
                directory.path(),
                None,
                SchedulerKind::Absolute,
                Some(absolute_contract()),
            )
            .is_err()
        );
        assert!(
            configure_absolute_timing(directory.path(), None, SchedulerKind::Absolute, None,)
                .is_err()
        );

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("wall clock")
            .as_millis();
        let report = crate::timing::TimingAssumptionReport {
            observed_unix_ms: u64::try_from(now).expect("Unix milliseconds"),
            valid_for_ms: 60_000,
            max_clock_error_ms: 3,
            measurement_uncertainty_ms: 1,
            timer_resolution_ms: 1,
            max_network_delay_ms: 5,
            max_local_path_delay_ms: 5,
        };
        fs::write(
            directory.path().join("timing.json"),
            serde_json::to_vec(&report).expect("timing JSON"),
        )
        .expect("write timing report");
        assert!(
            configure_absolute_timing(
                directory.path(),
                Some(&config),
                SchedulerKind::Absolute,
                Some(absolute_contract()),
            )
            .expect("absolute scheduler gate")
            .is_some()
        );
    }
}
