//! Internal finalized-chain summaries and format-specific renderers.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::{self, Write as _},
    sync::Arc,
};

use client_sdk::domain::{Address32, BlockId, TxId};
use serde::Serialize;
use serde_json::{Value, json};

/// One transaction summary retained for demo rendering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainSpend {
    /// Canonical transaction identifier.
    pub tx_id: TxId,
    /// Account-model sender.
    pub sender: Address32,
    /// Sender nonce consumed by the transaction.
    pub nonce: u64,
}

/// Minimal block data required to render and merge finalized chains.
///
/// Cursor-only checkpoint anchors retain their identity and height without
/// claiming that their unavailable parent or transaction details are empty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedBlockSummary {
    /// Canonical block identifier.
    pub block_id: BlockId,
    /// Block height.
    pub height: u64,
    /// Whether the supplying node finalized this block.
    pub finalized: bool,
    /// Retained block details, absent for a cursor-only checkpoint anchor.
    pub details: Option<FinalizedBlockDetails>,
}

/// Known parent and transaction summaries for a retained block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedBlockDetails {
    /// Parent block, absent only at height zero.
    pub parent_block_id: Option<BlockId>,
    /// Ordered transaction summaries used by the demo.
    pub spends: Vec<ChainSpend>,
}

impl FinalizedBlockSummary {
    fn parent_block_id(&self) -> Option<BlockId> {
        self.details
            .as_ref()
            .and_then(|details| details.parent_block_id)
    }

    fn spends(&self) -> &[ChainSpend] {
        self.details
            .as_ref()
            .map_or(&[], |details| details.spends.as_slice())
    }
}

/// One independently queried finalized-chain source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainGraphSource {
    /// Canonical endpoint label retained for demo provenance.
    pub endpoint: String,
    /// Strictly decoded block summaries returned by this source.
    pub blocks: Vec<FinalizedBlockSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ChainSourceState {
    endpoint: Arc<str>,
    finalized: bool,
}

/// Owned JSON projection used by the CLI and experiment scripts.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ChainGraphJson {
    nodes: Vec<Value>,
    edges: Vec<Value>,
}

/// Invalid caller-supplied summary data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainGraphError {
    /// The input repeated a block identifier.
    DuplicateBlock(BlockId),
    /// Two sources supplied different summaries for the same block identifier.
    ConflictingBlock(BlockId),
    /// A source endpoint label was empty.
    EmptySourceEndpoint,
    /// The same source endpoint was supplied more than once.
    DuplicateSource(String),
    /// A block repeated a transaction identifier.
    DuplicateSpend { block_id: BlockId, tx_id: TxId },
    /// More than one height-zero root was supplied.
    MultipleGenesis,
    /// A height-zero block named a parent.
    GenesisHasParent(BlockId),
    /// A retained non-genesis block omitted its parent.
    MissingParent(BlockId),
    /// A retained parent and child do not occupy adjacent heights.
    NonContiguousHeight { block_id: BlockId, parent: BlockId },
}

impl fmt::Display for ChainGraphError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateBlock(block_id) => {
                write!(formatter, "duplicate block {}", encode_hash(block_id.0))
            }
            Self::ConflictingBlock(block_id) => write!(
                formatter,
                "conflicting summaries for block {}",
                encode_hash(block_id.0)
            ),
            Self::EmptySourceEndpoint => {
                formatter.write_str("chain graph source endpoint must not be empty")
            }
            Self::DuplicateSource(endpoint) => {
                write!(formatter, "duplicate chain graph source {endpoint}")
            }
            Self::DuplicateSpend { block_id, tx_id } => write!(
                formatter,
                "block {} repeats transaction {}",
                encode_hash(block_id.0),
                encode_hash(tx_id.0)
            ),
            Self::MultipleGenesis => {
                formatter.write_str("chain graph contains multiple genesis blocks")
            }
            Self::GenesisHasParent(block_id) => write!(
                formatter,
                "height-zero block {} has a parent",
                encode_hash(block_id.0)
            ),
            Self::MissingParent(block_id) => write!(
                formatter,
                "retained non-genesis block {} has no parent",
                encode_hash(block_id.0)
            ),
            Self::NonContiguousHeight { block_id, parent } => write!(
                formatter,
                "block {} is not one height above parent {}",
                encode_hash(block_id.0),
                encode_hash(parent.0)
            ),
        }
    }
}

impl Error for ChainGraphError {}

/// Validated, immutable input for on-demand chain rendering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainGraph {
    blocks: BTreeMap<BlockId, FinalizedBlockSummary>,
    source_states: BTreeMap<BlockId, Vec<ChainSourceState>>,
    sources: BTreeSet<Arc<str>>,
}

impl ChainGraph {
    /// Creates an empty incremental source merger.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            blocks: BTreeMap::new(),
            source_states: BTreeMap::new(),
            sources: BTreeSet::new(),
        }
    }

    /// Consumes and merges one independently fetched source.
    ///
    /// This supports bounded fan-in: callers can discard each decoded HTTP
    /// response as soon as it has been validated and merged. Endpoint labels
    /// are shared across block provenance entries instead of copied per block.
    /// Compatible retained details upgrade cursor-only anchors in either order.
    /// Missing ancestors are permitted; retained parent links must be contiguous.
    ///
    /// # Errors
    ///
    /// Returns an error for empty or duplicate endpoints, duplicate blocks
    /// within one source, conflicting known data, or malformed graph links.
    /// Because this method consumes `self`, no partial graph is observable
    /// after an error.
    pub fn merge_source(mut self, source: ChainGraphSource) -> Result<Self, ChainGraphError> {
        if source.endpoint.is_empty() {
            return Err(ChainGraphError::EmptySourceEndpoint);
        }
        let endpoint: Arc<str> = Arc::from(source.endpoint);
        if self.sources.contains(&endpoint) {
            return Err(ChainGraphError::DuplicateSource(endpoint.to_string()));
        }

        let mut source_blocks = BTreeMap::new();
        let mut genesis = self
            .blocks
            .values()
            .find(|block| block.height == 0)
            .map(|block| block.block_id);
        for block in &source.blocks {
            validate_block_shape(block)?;
            let block_id = block.block_id;
            if source_blocks.insert(block_id, block).is_some() {
                return Err(ChainGraphError::DuplicateBlock(block_id));
            }
            if block.height == 0 {
                match genesis {
                    Some(existing) if existing != block_id => {
                        return Err(ChainGraphError::MultipleGenesis);
                    }
                    Some(_) => {}
                    None => genesis = Some(block_id),
                }
            }
            if self.blocks.get(&block_id).is_some_and(|existing| {
                existing.height != block.height
                    || existing.finalized != block.finalized
                    || existing
                        .details
                        .as_ref()
                        .zip(block.details.as_ref())
                        .is_some_and(|(left, right)| left != right)
            }) {
                return Err(ChainGraphError::ConflictingBlock(block_id));
            }
        }
        validate_links_with_source(&self.blocks, &source_blocks)?;

        self.sources.insert(Arc::clone(&endpoint));
        for block in source.blocks {
            let block_id = block.block_id;
            let finalized = block.finalized;
            if self
                .blocks
                .get(&block_id)
                .is_none_or(|existing| existing.details.is_none())
            {
                self.blocks.insert(block_id, block);
            }
            let states = self.source_states.entry(block_id).or_default();
            let insertion = states
                .binary_search_by(|state| state.endpoint.cmp(&endpoint))
                .unwrap_or_else(|index| index);
            states.insert(
                insertion,
                ChainSourceState {
                    endpoint: Arc::clone(&endpoint),
                    finalized,
                },
            );
        }
        Ok(self)
    }

    /// Renders the stable JSON projection consumed by chain-graph demos.
    #[must_use]
    pub fn render_json(&self) -> ChainGraphJson {
        let blocks = self.sorted_blocks();
        let nodes: Vec<Value> = blocks
            .iter()
            .map(|block| {
                node_json(
                    block,
                    self.source_states
                        .get(&block.block_id)
                        .map_or(&[], Vec::as_slice),
                )
            })
            .collect();
        let edges: Vec<Value> = blocks
            .iter()
            .filter_map(|block| {
                block.parent_block_id().map(|parent| {
                    json!({
                        "child": encode_hash(block.block_id.0),
                        "parent": encode_hash(parent.0),
                        "parent_in_window": self.blocks.contains_key(&parent),
                    })
                })
            })
            .collect();
        ChainGraphJson { nodes, edges }
    }

    /// Renders a deterministic line-oriented chain summary.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut output = String::new();
        for block in self.sorted_blocks() {
            let parent = block
                .parent_block_id()
                .map_or_else(|| "-".to_owned(), |value| short_hash(value.0));
            let state = if block.finalized {
                "FINALIZED"
            } else {
                "UNFINALIZED"
            };
            writeln!(
                &mut output,
                "* {} h={} parent={} {}",
                short_hash(block.block_id.0),
                block.height,
                parent,
                state
            )
            .expect("writing to a String cannot fail");
            for spend in block.spends() {
                writeln!(
                    &mut output,
                    "  spend={}#{} tx={}",
                    short_hash(spend.sender.0),
                    spend.nonce,
                    short_hash(spend.tx_id.0)
                )
                .expect("writing to a String cannot fail");
            }
        }
        output
    }

    /// Renders deterministic Graphviz DOT without embedding transaction data.
    #[must_use]
    pub fn render_dot(&self) -> String {
        let mut output = String::from("digraph guppy_chain {\n  rankdir=BT;\n");
        for block in self.sorted_blocks() {
            let id = encode_hash(block.block_id.0);
            let color = if block.finalized { "green" } else { "black" };
            writeln!(
                &mut output,
                "  \"{id}\" [label=\"{} h={} tx={}\", color=\"{color}\"];",
                short_hash(block.block_id.0),
                block.height,
                block.spends().len()
            )
            .expect("writing to a String cannot fail");
            if let Some(parent) = block.parent_block_id()
                && self.blocks.contains_key(&parent)
            {
                writeln!(&mut output, "  \"{id}\" -> \"{}\";", encode_hash(parent.0))
                    .expect("writing to a String cannot fail");
            }
        }
        output.push_str("}\n");
        output
    }

    fn sorted_blocks(&self) -> Vec<&FinalizedBlockSummary> {
        let mut blocks: Vec<_> = self.blocks.values().collect();
        blocks.sort_by(|left, right| {
            left.height
                .cmp(&right.height)
                .then_with(|| left.block_id.cmp(&right.block_id))
        });
        blocks
    }
}

fn validate_block_shape(block: &FinalizedBlockSummary) -> Result<(), ChainGraphError> {
    if block.height == 0 && block.parent_block_id().is_some() {
        return Err(ChainGraphError::GenesisHasParent(block.block_id));
    }
    if block.height > 0 && block.details.is_some() && block.parent_block_id().is_none() {
        return Err(ChainGraphError::MissingParent(block.block_id));
    }
    let mut transaction_ids = BTreeSet::new();
    for spend in block.spends() {
        if !transaction_ids.insert(spend.tx_id) {
            return Err(ChainGraphError::DuplicateSpend {
                block_id: block.block_id,
                tx_id: spend.tx_id,
            });
        }
    }
    Ok(())
}

fn validate_links_with_source(
    blocks: &BTreeMap<BlockId, FinalizedBlockSummary>,
    source: &BTreeMap<BlockId, &FinalizedBlockSummary>,
) -> Result<(), ChainGraphError> {
    for block in source.values() {
        if let Some(parent) = block.parent_block_id()
            && let Some(parent_block) = source.get(&parent).copied().or_else(|| blocks.get(&parent))
            && parent_block.height.checked_add(1) != Some(block.height)
        {
            return Err(ChainGraphError::NonContiguousHeight {
                block_id: block.block_id,
                parent,
            });
        }
    }
    for block in blocks.values() {
        if let Some(parent) = block.parent_block_id()
            && let Some(parent_block) = source.get(&parent)
            && parent_block.height.checked_add(1) != Some(block.height)
        {
            return Err(ChainGraphError::NonContiguousHeight {
                block_id: block.block_id,
                parent,
            });
        }
    }
    Ok(())
}

fn node_json(block: &FinalizedBlockSummary, source_states: &[ChainSourceState]) -> Value {
    let spends: Vec<Value> = block
        .spends()
        .iter()
        .map(|spend| {
            json!({
                "tx_id": encode_hash(spend.tx_id.0),
                "sender": encode_hash(spend.sender.0),
                "nonce": spend.nonce.to_string(),
            })
        })
        .collect();
    let source_states: Vec<Value> = source_states
        .iter()
        .map(|state| {
            json!({
                "endpoint": state.endpoint.as_ref(),
                "finalized": state.finalized,
            })
        })
        .collect();
    json!({
        "block_id": encode_hash(block.block_id.0),
        "parent_block_id": block.parent_block_id().map(|parent| encode_hash(parent.0)),
        "height": block.height.to_string(),
        "finalized": block.finalized,
        "source_states": source_states,
        "spends": spends,
    })
}

fn short_hash(bytes: [u8; 32]) -> String {
    encode_bytes(&bytes[..3])
}

fn encode_hash(bytes: [u8; 32]) -> String {
    encode_bytes(&bytes)
}

fn encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[(byte >> 4) as usize]));
        output.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    output
}

#[cfg(test)]
mod tests;
