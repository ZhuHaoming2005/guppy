//! Trust-anchored validation of the compact node status response.

use crate::{
    files::parse_fixed,
    model::NodeResponse,
    transport::{endpoint, request_typed_json_bounded},
};
use anyhow::{Context, Result, bail};
use client_sdk::{
    TrustedGenesis,
    domain::{ChainId, Epoch, Hash32, ProtocolId},
};
use reqwest::{Client, Method};

const MAX_NODE_RESPONSE_BYTES: usize = 64 * 1024;

pub(super) async fn verify_node_identity(
    client: &Client,
    node: &str,
    trust: &TrustedGenesis,
) -> Result<NodeResponse> {
    let (response, _): (NodeResponse, usize) = request_typed_json_bounded(
        client,
        Method::GET,
        &endpoint(node, "/node"),
        MAX_NODE_RESPONSE_BYTES,
    )
    .await?;
    let epoch = parse_canonical_u64(&response.epoch, "epoch")?;
    if let Some(current_view) = &response.current_view {
        let _ = parse_canonical_u64(current_view, "current view")?;
    }
    if let Some(finalized_height) = &response.finalized_height {
        let _ = parse_canonical_u64(finalized_height, "finalized height")?;
    }
    trust.verify_remote_identity(
        ChainId(parse_fixed::<32>(&response.chain_id, "chain ID")?),
        Hash32(parse_fixed::<32>(&response.genesis_hash, "genesis hash")?),
        Hash32(parse_fixed::<32>(
            &response.membership_hash,
            "membership hash",
        )?),
        ProtocolId(response.protocol_id),
        Epoch(epoch),
    )?;
    Ok(response)
}

pub(super) fn parse_canonical_u64(value: &str, label: &str) -> Result<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("{label} is not a canonical u64 decimal string");
    }
    value
        .parse()
        .with_context(|| format!("{label} is outside the u64 range"))
}
