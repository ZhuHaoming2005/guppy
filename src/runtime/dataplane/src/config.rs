//! Validated resource and session inputs supplied by the node composition root.

use runtime_transport::MtlsIdentityPem;
use serde::Deserialize;
use std::{collections::BTreeMap, net::SocketAddr};
use types::{Hash32, NodeId};

pub const MAX_TRANSACTION_BATCH_ITEMS: u32 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRunMode {
    Default,
    #[cfg(not(feature = "performance"))]
    Debug,
    #[cfg(feature = "performance")]
    Performance,
}

impl NodeRunMode {
    #[must_use]
    pub const fn is_debug(self) -> bool {
        #[cfg(not(feature = "performance"))]
        {
            matches!(self, Self::Debug)
        }
        #[cfg(feature = "performance")]
        {
            false
        }
    }

    #[must_use]
    pub const fn memory_only(self) -> bool {
        match self {
            Self::Default => false,
            #[cfg(not(feature = "performance"))]
            Self::Debug => true,
            #[cfg(feature = "performance")]
            Self::Performance => true,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            #[cfg(not(feature = "performance"))]
            Self::Debug => "DEBUG",
            #[cfg(feature = "performance")]
            Self::Performance => "PERFORMANCE",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    #[serde(default)]
    pub execution_workers: Option<std::num::NonZeroUsize>,
    #[serde(default)]
    pub runtime_workers: Option<std::num::NonZeroUsize>,
    #[serde(default)]
    pub state_storage: StateStorageLimits,
    #[serde(default)]
    pub network: NetworkTuning,
    pub max_pending_transactions: u32,
    pub max_candidates_per_spend_key: u32,
    pub max_delivery_items_per_batch: u32,
    pub max_pending_protocol_sends_per_peer: u32,
    pub p2p_outbound_queue_bound: u32,
    pub p2p_inbound_connection_limit: u32,
    pub p2p_inbound_connection_limit_per_peer: u32,
    #[serde(default = "default_max_chain_items")]
    pub max_chain_items: u32,
    pub api_concurrency_limit: u32,
}

/// Local scheduling targets; genesis continues to bound every legal wire object.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkTuning {
    pub gossip_window: std::num::NonZeroUsize,
    pub gossip_batch_bytes: std::num::NonZeroUsize,
    pub gossip_flush_micros: u64,
}

impl Default for NetworkTuning {
    fn default() -> Self {
        Self {
            gossip_window: std::num::NonZeroUsize::new(
                runtime_transport::MAX_TRANSACTION_GOSSIP_WINDOW,
            )
            .expect("positive window"),
            gossip_batch_bytes: std::num::NonZeroUsize::new(128 * 1024).expect("positive batch"),
            gossip_flush_micros: 1000,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateStorageLimits {
    pub max_cache_nodes: usize,
    pub max_database_bytes: u64,
    #[serde(default = "default_snapshot_archive_bytes")]
    pub max_snapshot_archive_bytes: u64,
}

impl Default for StateStorageLimits {
    fn default() -> Self {
        Self {
            max_cache_nodes: 32768,
            max_database_bytes: 4 * 1024 * 1024 * 1024,
            max_snapshot_archive_bytes: default_snapshot_archive_bytes(),
        }
    }
}

const fn default_max_chain_items() -> u32 {
    1_024
}

pub struct LoadedPeerRoute {
    pub node_id: NodeId,
    pub endpoint: SocketAddr,
    pub tls_server_name: String,
    pub tls_leaf_sha256: Hash32,
}

impl core::fmt::Debug for LoadedPeerRoute {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LoadedPeerRoute")
            .field("node_id", &self.node_id)
            .field("endpoint", &self.endpoint)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_leaf_sha256", &self.tls_leaf_sha256)
            .finish()
    }
}

pub struct LoadedP2pConfig {
    pub listen: SocketAddr,
    pub identity: MtlsIdentityPem,
    pub local_tls_leaf_sha256: Hash32,
    pub peers: BTreeMap<NodeId, LoadedPeerRoute>,
    pub peers_by_tls_leaf: BTreeMap<Hash32, NodeId>,
}

impl core::fmt::Debug for LoadedP2pConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LoadedP2pConfig")
            .field("listen", &self.listen)
            .field("local_tls_leaf_sha256", &self.local_tls_leaf_sha256)
            .field("peers", &self.peers)
            .field("peer_tls_leaf_count", &self.peers_by_tls_leaf.len())
            .finish_non_exhaustive()
    }
}

const fn default_snapshot_archive_bytes() -> u64 {
    128 * 1024 * 1024
}
