//! Trust-checked loading of raw finalized chains for the shared graph renderer.

use crate::{
    MAX_CONCURRENT_NODE_REQUESTS,
    files::parse_fixed,
    graph::{
        ChainGraph, ChainGraphJson, ChainGraphSource, ChainSpend as GraphSpend,
        FinalizedBlockDetails, FinalizedBlockSummary,
    },
    identity::{parse_canonical_u64, verify_node_identity},
    model::{ChainBlock, ChainResponse},
    output::{emit_serializable, emit_text},
    transport::{MAX_JSON_RESPONSE_BYTES, endpoint, request_typed_json_bounded},
};
use anyhow::{Context, Result, bail};
use client_sdk::TrustedGenesis;
use client_sdk::domain::{Address32, BlockId, TxId};
use reqwest::{Client, Method};
#[cfg(test)]
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};
use tokio::task::JoinSet;

const MAX_CHAIN_LIMIT: u32 = 10_000;
const MAX_CHAIN_ENDPOINTS: usize = 64;
const MAX_CHAIN_GRAPH_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const CHAIN_RESPONSE_BASE_BYTES: usize = 1_024;
const CHAIN_BLOCK_RESPONSE_BYTES: usize = 1_024;
const CHAIN_SPEND_RESPONSE_BYTES: usize = 512;

pub(super) enum ChainGraphCommandOutput {
    Json(ChainGraphJson),
    Text(String),
}

impl ChainGraphCommandOutput {
    pub(super) fn emit(&self, compact: bool) -> Result<()> {
        match self {
            Self::Json(value) => emit_serializable(value, compact),
            Self::Text(value) => emit_text(value, compact),
        }
    }

    #[cfg(test)]
    pub(super) fn into_value(self) -> Result<Value> {
        match self {
            Self::Json(value) => serde_json::to_value(value).map_err(Into::into),
            Self::Text(value) => Ok(Value::String(value)),
        }
    }
}

pub(super) async fn query_chain_graph(
    client: &Client,
    trust: &Arc<TrustedGenesis>,
    nodes: &[String],
    format: &str,
    limit: u32,
) -> Result<ChainGraphCommandOutput> {
    if !(1..=MAX_CHAIN_LIMIT).contains(&limit) {
        bail!("chain limit must be in 1..={MAX_CHAIN_LIMIT}");
    }
    let endpoints = canonical_endpoints(nodes)?;
    let response_bytes =
        per_source_response_byte_limit(chain_response_byte_limit(trust, limit)?, endpoints.len())?;
    let mut queued = endpoints.into_iter();
    let mut in_flight = JoinSet::new();
    for node in queued.by_ref().take(MAX_CONCURRENT_NODE_REQUESTS) {
        spawn_chain_query(
            &mut in_flight,
            client.clone(),
            Arc::clone(trust),
            node,
            limit,
            response_bytes,
        );
    }
    let mut response_bytes_used = 0usize;
    let mut graph = ChainGraph::empty();
    while let Some(joined) = in_flight.join_next().await {
        let (source, source_bytes) = joined.context("chain graph query task failed")??;
        response_bytes_used = reserve_response_bytes(response_bytes_used, source_bytes)?;
        graph = graph.merge_source(source)?;
        if let Some(node) = queued.next() {
            spawn_chain_query(
                &mut in_flight,
                client.clone(),
                Arc::clone(trust),
                node,
                limit,
                response_bytes,
            );
        }
    }
    render_graph(&graph, format)
}

fn per_source_response_byte_limit(estimated: usize, endpoint_count: usize) -> Result<usize> {
    let active_requests = endpoint_count.clamp(1, MAX_CONCURRENT_NODE_REQUESTS);
    let concurrent_share = MAX_CHAIN_GRAPH_RESPONSE_BYTES
        .checked_div(active_requests)
        .context("chain graph response concurrency budget underflow")?;
    Ok(estimated.min(concurrent_share))
}

fn reserve_response_bytes(current: usize, additional: usize) -> Result<usize> {
    let total = current
        .checked_add(additional)
        .context("chain graph total response length overflow")?;
    if total > MAX_CHAIN_GRAPH_RESPONSE_BYTES {
        bail!(
            "chain graph responses exceed the {MAX_CHAIN_GRAPH_RESPONSE_BYTES}-byte total budget"
        );
    }
    Ok(total)
}

fn spawn_chain_query(
    in_flight: &mut JoinSet<Result<(ChainGraphSource, usize)>>,
    client: Client,
    trust: Arc<TrustedGenesis>,
    node: String,
    limit: u32,
    max_response_bytes: usize,
) {
    in_flight.spawn(async move {
        let identity = verify_node_identity(&client, &node, &trust).await?;
        let (response, response_bytes): (ChainResponse, usize) = request_typed_json_bounded(
            &client,
            Method::GET,
            &endpoint(&node, &format!("/chain?limit={limit}")),
            max_response_bytes,
        )
        .await
        .with_context(|| format!("load compact chain response from {node}"))?;
        if response.node_id != identity.node_id {
            bail!("compact chain response node_id does not match trusted node identity");
        }
        Ok((
            ChainGraphSource {
                endpoint: node,
                blocks: validated_summaries(&response)?,
            },
            response_bytes,
        ))
    });
}

fn canonical_endpoints(nodes: &[String]) -> Result<Vec<String>> {
    if nodes.len() > MAX_CHAIN_ENDPOINTS {
        bail!("chain graph accepts at most {MAX_CHAIN_ENDPOINTS} node endpoints");
    }
    let endpoints: BTreeSet<_> = nodes
        .iter()
        .map(|node| node.trim_end_matches('/').to_owned())
        .collect();
    if endpoints.is_empty() || endpoints.iter().any(String::is_empty) {
        bail!("chain graph requires at least one non-empty node endpoint");
    }
    Ok(endpoints.into_iter().collect())
}

fn chain_response_byte_limit(trust: &TrustedGenesis, limit: u32) -> Result<usize> {
    let transactions_per_block = usize::try_from(
        trust
            .context()
            .genesis
            .consensus_critical_limits
            .max_transactions_per_block,
    )
    .context("maximum transactions per block does not fit usize")?;
    let block_bytes = transactions_per_block
        .checked_mul(CHAIN_SPEND_RESPONSE_BYTES)
        .and_then(|bytes| bytes.checked_add(CHAIN_BLOCK_RESPONSE_BYTES))
        .context("compact chain block response budget overflow")?;
    let requested_bytes = usize::try_from(limit)
        .ok()
        .and_then(|limit| limit.checked_mul(block_bytes))
        .and_then(|bytes| bytes.checked_add(CHAIN_RESPONSE_BASE_BYTES))
        .context("compact chain response budget overflow")?;
    Ok(requested_bytes.min(MAX_JSON_RESPONSE_BYTES))
}

#[cfg(test)]
fn render_sources(sources: &[(String, ChainResponse)], format: &str) -> Result<Value> {
    let mut graph = ChainGraph::empty();
    for (endpoint, response) in sources {
        graph = graph.merge_source(ChainGraphSource {
            endpoint: endpoint.clone(),
            blocks: validated_summaries(response)?,
        })?;
    }
    render_graph(&graph, format)?.into_value()
}

fn render_graph(graph: &ChainGraph, format: &str) -> Result<ChainGraphCommandOutput> {
    Ok(match format {
        "json" => ChainGraphCommandOutput::Json(graph.render_json()),
        "text" => ChainGraphCommandOutput::Text(graph.render_text()),
        "dot" => ChainGraphCommandOutput::Text(graph.render_dot()),
        _ => bail!("unsupported chain graph format {format}"),
    })
}

fn validated_summaries(response: &ChainResponse) -> Result<Vec<FinalizedBlockSummary>> {
    let finalized_height = parse_canonical_u64(&response.finalized_height, "finalized height")?;
    let finalized_block_id = BlockId(parse_fixed::<32>(
        &response.finalized_block_id,
        "finalized block ID",
    )?);
    let mut previous: Option<(BlockId, u64)> = None;
    let mut block_ids = BTreeSet::new();
    if response.blocks.is_empty() {
        // Cursor-only checkpoint responses deliberately carry no invented
        // parent or spend history. Model the trusted finalized cursor as an
        // anchor so graph polling remains useful across retention gaps.
        return Ok(vec![FinalizedBlockSummary {
            block_id: finalized_block_id,
            height: finalized_height,
            finalized: true,
            details: None,
        }]);
    }
    let mut summaries = Vec::with_capacity(response.blocks.len());
    for block in &response.blocks {
        let summary = summary(block)?;
        if summary.height > finalized_height || !summary.finalized {
            bail!("compact chain contains a non-finalized block");
        }
        let parent_block_id = summary
            .details
            .as_ref()
            .and_then(|details| details.parent_block_id);
        if summary.height > 0 && parent_block_id.is_none() {
            bail!("compact chain block omitted its parent");
        }
        if let Some((previous_block_id, previous_height)) = previous {
            if summary.height
                != previous_height
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("compact chain block height overflow"))?
            {
                bail!("compact chain blocks are not height-contiguous");
            }
            if parent_block_id != Some(previous_block_id) {
                bail!("compact chain blocks are not parent-contiguous");
            }
        }
        if !block_ids.insert(summary.block_id) {
            bail!("compact chain contains a duplicate block ID");
        }
        previous = Some((summary.block_id, summary.height));
        summaries.push(summary);
    }
    let Some(last) = summaries.last() else {
        bail!("compact chain response omitted its finalized head");
    };
    if last.block_id != finalized_block_id || last.height != finalized_height {
        bail!("compact chain head does not match its finalized cursor");
    }
    Ok(summaries)
}

fn summary(block: &ChainBlock) -> Result<FinalizedBlockSummary> {
    Ok(FinalizedBlockSummary {
        block_id: BlockId(parse_fixed::<32>(&block.block_id, "block ID")?),
        height: parse_canonical_u64(&block.height, "block height")?,
        finalized: block.finalized,
        details: Some(FinalizedBlockDetails {
            parent_block_id: block
                .parent_block_id
                .as_deref()
                .map(|parent| parse_fixed::<32>(parent, "parent block ID").map(BlockId))
                .transpose()?,
            spends: block
                .spends
                .iter()
                .map(|spend| {
                    Ok(GraphSpend {
                        tx_id: TxId(parse_fixed::<32>(&spend.tx_id, "transaction ID")?),
                        sender: Address32(parse_fixed::<32>(&spend.sender, "sender")?),
                        nonce: parse_canonical_u64(&spend.nonce, "transaction nonce")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ChainSpend;
    use serde_json::json;

    fn block(byte: u8, parent: Option<u8>, height: u64) -> ChainBlock {
        ChainBlock {
            block_id: hex::encode([byte; 32]),
            parent_block_id: parent.map(|value| hex::encode([value; 32])),
            height: height.to_string(),
            finalized: true,
            spends: if height == 0 {
                Vec::new()
            } else {
                vec![ChainSpend {
                    tx_id: hex::encode([byte.wrapping_add(10); 32]),
                    sender: hex::encode([byte.wrapping_add(20); 32]),
                    nonce: (height - 1).to_string(),
                }]
            },
        }
    }

    fn source(node_id: u32) -> ChainResponse {
        ChainResponse {
            node_id,
            finalized_height: "1".to_owned(),
            finalized_block_id: hex::encode([2; 32]),
            blocks: vec![block(1, None, 0), block(2, Some(1), 1)],
        }
    }

    fn sourced(node_id: u32) -> (String, ChainResponse) {
        (format!("http://node-{node_id}"), source(node_id))
    }

    #[test]
    fn client_json_matches_the_internal_graph_contract() {
        let value = render_sources(&[sourced(1), sourced(2)], "json").expect("merged graph");
        assert_eq!(
            value
                .as_object()
                .expect("graph object")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["edges", "nodes"]
        );
        assert_eq!(value["nodes"].as_array().expect("nodes").len(), 2);
        assert_eq!(value["nodes"][1]["height"], "1");
        assert_eq!(
            value["nodes"][1]["source_states"],
            json!([
                {"endpoint": "http://node-1", "finalized": true},
                {"endpoint": "http://node-2", "finalized": true},
            ])
        );
        assert!(value.get("graph").is_none());
        assert_eq!(value["edges"][0]["parent_in_window"], true);
        assert!(value.get("sources").is_none());
        assert!(value.get("verified_conflicts").is_none());
    }

    #[test]
    fn client_uses_internal_renderers_for_text_and_dot() {
        let text = render_sources(&[sourced(1)], "text").expect("text graph");
        assert!(text.as_str().expect("text").contains("FINALIZED"));
        let dot = render_sources(&[sourced(1)], "dot").expect("DOT graph");
        assert!(
            dot.as_str()
                .expect("DOT")
                .starts_with("digraph guppy_chain")
        );
    }

    #[test]
    fn conflicting_source_data_and_noncanonical_numbers_fail_closed() {
        let first = sourced(1);
        let mut conflicting = sourced(2);
        conflicting.1.blocks[1].spends[0].nonce = "9".to_owned();
        assert!(render_sources(&[first, conflicting], "json").is_err());

        let mut invalid = source(1);
        invalid.blocks[1].height = "01".to_owned();
        assert!(validated_summaries(&invalid).is_err());
        assert!(render_sources(&[sourced(1)], "yaml").is_err());
    }

    #[test]
    fn endpoint_and_head_validation_remain_strict() {
        assert_eq!(
            canonical_endpoints(&[
                "http://127.0.0.1:1/".to_owned(),
                "http://127.0.0.1:1".to_owned(),
            ])
            .expect("canonical endpoints"),
            ["http://127.0.0.1:1"]
        );
        let mut wrong_head = source(1);
        wrong_head.finalized_block_id = hex::encode([9; 32]);
        assert!(validated_summaries(&wrong_head).is_err());

        render_sources(&[sourced(1)], "json").expect("JSON graph");
    }

    #[test]
    fn chain_graph_endpoint_count_is_bounded_before_fanout() {
        let endpoints = (0..=MAX_CHAIN_ENDPOINTS)
            .map(|index| format!("http://node-{index}"))
            .collect::<Vec<_>>();
        let error = canonical_endpoints(&endpoints).expect_err("too many graph endpoints");
        assert!(error.to_string().contains("at most 64"));
    }

    #[test]
    fn graph_fan_in_has_one_total_and_concurrent_response_budget() {
        assert_eq!(
            per_source_response_byte_limit(usize::MAX, 2).expect("two-source share"),
            MAX_CHAIN_GRAPH_RESPONSE_BYTES / 2
        );
        assert_eq!(
            per_source_response_byte_limit(usize::MAX, MAX_CHAIN_ENDPOINTS)
                .expect("maximum fanout share"),
            MAX_CHAIN_GRAPH_RESPONSE_BYTES / MAX_CONCURRENT_NODE_REQUESTS
        );
        assert_eq!(
            reserve_response_bytes(MAX_CHAIN_GRAPH_RESPONSE_BYTES - 1, 1)
                .expect("exact total budget"),
            MAX_CHAIN_GRAPH_RESPONSE_BYTES
        );
        assert!(reserve_response_bytes(MAX_CHAIN_GRAPH_RESPONSE_BYTES, 1).is_err());
    }

    #[test]
    fn retained_chain_suffix_must_be_contiguous_after_its_first_block() {
        let mut skipped_height = source(1);
        skipped_height.blocks[1].height = "2".to_owned();
        skipped_height.finalized_height = "2".to_owned();
        assert!(validated_summaries(&skipped_height).is_err());

        let mut wrong_parent = source(1);
        wrong_parent.blocks[1].parent_block_id = Some(hex::encode([9; 32]));
        assert!(validated_summaries(&wrong_parent).is_err());

        let suffix = ChainResponse {
            node_id: 1,
            finalized_height: "3".to_owned(),
            finalized_block_id: hex::encode([4; 32]),
            blocks: vec![block(3, Some(2), 2), block(4, Some(3), 3)],
        };
        assert!(validated_summaries(&suffix).is_ok());
    }

    #[test]
    fn cursor_only_checkpoint_response_becomes_a_lightweight_anchor() {
        let response = ChainResponse {
            node_id: 1,
            finalized_height: "9".to_owned(),
            finalized_block_id: hex::encode([9; 32]),
            blocks: Vec::new(),
        };
        let summaries = validated_summaries(&response).expect("cursor anchor");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].block_id, BlockId([9; 32]));
        assert_eq!(summaries[0].height, 9);
        assert!(summaries[0].details.is_none());

        let rendered = render_sources(&[("http://node-1".to_owned(), response)], "json")
            .expect("render checkpoint cursor anchor");
        assert_eq!(rendered["nodes"][0]["height"], "9");
        assert_eq!(rendered["nodes"][0]["parent_block_id"], json!(null));
        assert_eq!(rendered["nodes"][0]["spends"], json!([]));
    }

    #[test]
    fn cursor_anchor_and_retained_details_merge_in_both_arrival_orders() {
        let mut anchor = source(1);
        anchor.blocks.clear();
        let anchor = ("http://node-1".to_owned(), anchor);
        let retained = sourced(2);
        let first = render_sources(&[anchor.clone(), retained.clone()], "json")
            .expect("retained details upgrade the cursor anchor");
        let reversed = render_sources(&[retained, anchor], "json")
            .expect("cursor anchor preserves existing retained details");
        assert_eq!(first, reversed);
        assert_eq!(first["nodes"].as_array().expect("nodes").len(), 2);
        assert_eq!(first["nodes"][1]["height"], "1");
        assert_eq!(first["nodes"][1]["parent_block_id"], hex::encode([1; 32]));
        assert_eq!(first["nodes"][1]["spends"][0]["nonce"], "0");
        assert_eq!(
            first["nodes"][1]["source_states"],
            json!([
                {"endpoint": "http://node-1", "finalized": true},
                {"endpoint": "http://node-2", "finalized": true},
            ])
        );
        assert_eq!(
            first["nodes"][0]["source_states"],
            json!([{"endpoint": "http://node-2", "finalized": true}])
        );

        let mut conflicting = sourced(3);
        conflicting.1.blocks[1].spends[0].nonce = "9".to_owned();
        let mut anchor = sourced(1);
        anchor.1.blocks.clear();
        for sources in [
            vec![anchor.clone(), sourced(2), conflicting.clone()],
            vec![sourced(2), anchor, conflicting],
        ] {
            assert!(render_sources(&sources, "json").is_err());
        }
    }

    #[test]
    fn cursor_anchor_cannot_override_a_retained_blocks_height() {
        let mut anchor = source(1);
        anchor.blocks.clear();
        anchor.finalized_height = "2".to_owned();
        let anchor = ("http://node-1".to_owned(), anchor);
        let retained = sourced(2);
        assert!(render_sources(&[anchor.clone(), retained.clone()], "json").is_err());
        assert!(render_sources(&[retained, anchor], "json").is_err());
    }

    #[test]
    fn compact_chain_response_requires_the_spends_field() {
        let value = json!({
            "node_id": 1,
            "finalized_height": "1",
            "finalized_block_id": hex::encode([2; 32]),
            "blocks": [{
                "block_id": hex::encode([2; 32]),
                "parent_block_id": hex::encode([1; 32]),
                "height": "1",
                "finalized": true
            }]
        });
        assert!(serde_json::from_value::<ChainResponse>(value).is_err());
    }

    #[test]
    fn nonempty_remote_chain_cannot_disguise_a_block_as_a_cursor_anchor() {
        let response = ChainResponse {
            node_id: 1,
            finalized_height: "9".to_owned(),
            finalized_block_id: hex::encode([9; 32]),
            blocks: vec![block(9, None, 9)],
        };
        assert!(validated_summaries(&response).is_err());
    }
}
