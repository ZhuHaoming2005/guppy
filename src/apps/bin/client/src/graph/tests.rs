use super::{
    ChainGraph, ChainGraphError, ChainGraphSource, ChainSpend, FinalizedBlockDetails,
    FinalizedBlockSummary,
};
use client_sdk::domain::{Address32, BlockId, TxId};
use serde_json::json;

fn block(byte: u8, parent: Option<u8>, height: u64, finalized: bool) -> FinalizedBlockSummary {
    FinalizedBlockSummary {
        block_id: BlockId([byte; 32]),
        height,
        finalized,
        details: Some(FinalizedBlockDetails {
            parent_block_id: parent.map(|value| BlockId([value; 32])),
            spends: if height == 0 {
                Vec::new()
            } else {
                vec![ChainSpend {
                    tx_id: TxId([byte.saturating_add(0x10); 32]),
                    sender: Address32([0xa0; 32]),
                    nonce: height - 1,
                }]
            },
        }),
    }
}

fn source(
    endpoint: &str,
    blocks: impl IntoIterator<Item = FinalizedBlockSummary>,
) -> ChainGraphSource {
    ChainGraphSource {
        endpoint: endpoint.to_owned(),
        blocks: blocks.into_iter().collect(),
    }
}

fn graph() -> ChainGraph {
    ChainGraph::empty()
        .merge_source(source(
            "http://node-a",
            [
                block(0x01, None, 0, true),
                block(0x02, Some(0x01), 1, true),
                block(0x03, Some(0x02), 2, true),
            ],
        ))
        .expect("valid chain")
}

fn render_json_value(graph: &ChainGraph) -> serde_json::Value {
    serde_json::to_value(graph.render_json()).expect("serialize graph JSON")
}

#[test]
fn json_keeps_the_demo_summary_shape() {
    let rendered = render_json_value(&graph());

    assert_eq!(
        rendered
            .as_object()
            .expect("graph object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["edges", "nodes"]
    );
    let nodes = rendered["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0]["block_id"], "01".repeat(32));
    assert_eq!(nodes[0]["parent_block_id"], serde_json::Value::Null);
    assert_eq!(nodes[0]["height"], "0");
    assert_eq!(nodes[0]["finalized"], true);
    assert_eq!(
        nodes[2]["spends"],
        json!([{
            "tx_id": "13".repeat(32),
            "sender": "a0".repeat(32),
            "nonce": "1",
        }])
    );

    let edges = rendered["edges"].as_array().expect("edges array");
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0]["child"], "02".repeat(32));
    assert_eq!(edges[0]["parent"], "01".repeat(32));
    assert_eq!(edges[0]["parent_in_window"], true);

    let node_keys = nodes[0]
        .as_object()
        .expect("node object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        node_keys,
        [
            "block_id",
            "finalized",
            "height",
            "parent_block_id",
            "source_states",
            "spends",
        ]
    );
    assert!(rendered.get("graph").is_none());
}

#[test]
fn json_shape_matches_the_published_schema_surface() {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../../api/chain-graph.schema.json"
    ))
    .expect("chain graph schema is JSON");
    let rendered = render_json_value(&graph());

    let required = schema["required"]
        .as_array()
        .expect("root required array")
        .iter()
        .map(|value| value.as_str().expect("required property"))
        .collect::<std::collections::BTreeSet<_>>();
    let actual = rendered
        .as_object()
        .expect("graph object")
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(actual, required);
}

#[test]
fn merge_coalesces_identical_sources_and_rejects_conflicting_data() {
    let genesis = block(0x01, None, 0, true);
    let child = block(0x02, Some(0x01), 1, true);
    let first = ChainGraph::empty()
        .merge_source(source("http://node-a", [genesis.clone(), child.clone()]))
        .expect("first source");
    let merged = first
        .clone()
        .merge_source(source("http://node-b", [genesis, child.clone()]))
        .expect("identical source overlap");
    assert_eq!(
        render_json_value(&merged)["nodes"]
            .as_array()
            .expect("nodes")
            .len(),
        2
    );

    let mut conflicting = child;
    conflicting.finalized = false;
    assert_eq!(
        first.merge_source(source("http://conflicting", [conflicting])),
        Err(ChainGraphError::ConflictingBlock(BlockId([0x02; 32])))
    );
}

#[test]
fn source_aware_merge_retains_only_demo_provenance() {
    let merged = ChainGraph::empty()
        .merge_source(source(
            "http://node-b",
            [block(0x01, None, 0, true), block(0x02, Some(0x01), 1, true)],
        ))
        .expect("first source")
        .merge_source(source(
            "http://node-a",
            [block(0x01, None, 0, true), block(0x02, Some(0x01), 1, true)],
        ))
        .expect("second source");
    let rendered = render_json_value(&merged);
    assert_eq!(
        rendered["nodes"][1]["source_states"],
        json!([
            {"endpoint": "http://node-a", "finalized": true},
            {"endpoint": "http://node-b", "finalized": true},
        ])
    );
    assert!(rendered.get("graph").is_none());

    assert_eq!(
        merged.merge_source(source("http://node-a", [])),
        Err(ChainGraphError::DuplicateSource("http://node-a".to_owned()))
    );
    assert_eq!(
        ChainGraph::empty().merge_source(source("", [])),
        Err(ChainGraphError::EmptySourceEndpoint)
    );
}

#[test]
fn text_and_dot_are_generated_independently() {
    let graph = graph();
    let text = graph.render_text();
    assert!(text.contains("h=2 parent=020202 FINALIZED"));
    assert!(text.contains("spend=a0a0a0#1 tx=131313"));
    assert!(text.contains("h=0"));

    let dot = graph.render_dot();
    assert!(dot.starts_with("digraph guppy_chain"));
    assert!(dot.contains(&format!(
        "\"{}\" -> \"{}\"",
        "03".repeat(32),
        "02".repeat(32)
    )));
    assert!(dot.contains(&format!("\"{}\" [", "01".repeat(32))));
}

#[test]
fn retained_suffixes_and_branches_are_valid_inputs() {
    let suffix = ChainGraph::empty()
        .merge_source(source(
            "http://suffix",
            [
                block(0x20, Some(0x10), 4, true),
                block(0x21, Some(0x20), 5, true),
                block(0x22, Some(0x20), 5, false),
            ],
        ))
        .expect("retained branch suffix");
    let rendered = render_json_value(&suffix);
    assert_eq!(rendered["nodes"].as_array().expect("nodes").len(), 3);
    assert_eq!(rendered["nodes"][0]["height"], "4");
    assert_eq!(rendered["nodes"][1]["height"], "5");
    assert_eq!(rendered["nodes"][2]["height"], "5");
    assert_eq!(rendered["edges"][0]["parent_in_window"], false);
    assert_eq!(rendered["edges"][1]["parent_in_window"], true);
    assert!(suffix.render_text().contains("h=4 parent=101010 FINALIZED"));
    let dot = suffix.render_dot();
    assert!(!dot.contains(&format!("\"{}\"", "10".repeat(32))));
    assert!(dot.contains(&format!(
        "\"{}\" -> \"{}\"",
        "21".repeat(32),
        "20".repeat(32)
    )));
}

#[test]
fn malformed_summaries_are_rejected_by_the_source_merger() {
    let duplicate = block(0x02, Some(0x01), 1, true);
    assert!(matches!(
        ChainGraph::empty().merge_source(source(
            "http://duplicates",
            [block(0x01, None, 0, true), duplicate.clone(), duplicate],
        )),
        Err(ChainGraphError::DuplicateBlock(_))
    ));

    let mut duplicate_spend = block(0x02, Some(0x01), 1, true);
    let spends = &mut duplicate_spend
        .details
        .as_mut()
        .expect("block details")
        .spends;
    spends.push(spends[0].clone());
    assert!(matches!(
        ChainGraph::empty().merge_source(source("http://duplicate-spend", [duplicate_spend])),
        Err(ChainGraphError::DuplicateSpend { .. })
    ));

    let wrong_height = block(0x02, Some(0x01), 4, true);
    assert_eq!(
        ChainGraph::empty().merge_source(source(
            "http://wrong-height",
            [block(0x01, None, 0, true), wrong_height],
        )),
        Err(ChainGraphError::NonContiguousHeight {
            block_id: BlockId([0x02; 32]),
            parent: BlockId([0x01; 32]),
        })
    );

    assert_eq!(
        graph().merge_source(source(
            "http://invalid-genesis",
            [block(0x44, Some(0x43), 0, true)]
        )),
        Err(ChainGraphError::GenesisHasParent(BlockId([0x44; 32])))
    );
    assert_eq!(
        graph().merge_source(source(
            "http://another-genesis",
            [block(0x44, None, 0, true)]
        )),
        Err(ChainGraphError::MultipleGenesis)
    );
    assert_eq!(
        graph().merge_source(source(
            "http://missing-parent",
            [block(0x44, None, 9, true)]
        )),
        Err(ChainGraphError::MissingParent(BlockId([0x44; 32])))
    );
}

#[test]
fn incremental_source_revalidates_links_across_the_existing_boundary() {
    let suffix = ChainGraph::empty()
        .merge_source(ChainGraphSource {
            endpoint: "http://suffix".to_owned(),
            blocks: vec![block(0x02, Some(0x01), 2, true)],
        })
        .expect("missing parent is valid before another source supplies it");
    assert_eq!(
        suffix.merge_source(ChainGraphSource {
            endpoint: "http://parent".to_owned(),
            blocks: vec![block(0x01, None, 0, true)],
        }),
        Err(ChainGraphError::NonContiguousHeight {
            block_id: BlockId([0x02; 32]),
            parent: BlockId([0x01; 32]),
        })
    );
}

#[test]
fn cursor_only_checkpoint_anchor_is_renderable_without_invented_history() {
    let anchor = FinalizedBlockSummary {
        block_id: BlockId([0x44; 32]),
        height: 9,
        finalized: true,
        details: None,
    };
    let graph = ChainGraph::empty()
        .merge_source(source("http://anchor", [anchor]))
        .expect("cursor-only checkpoint anchor");
    let rendered = render_json_value(&graph);
    assert_eq!(rendered["nodes"][0]["height"], "9");
    assert_eq!(rendered["nodes"][0]["parent_block_id"], json!(null));
    assert_eq!(rendered["nodes"][0]["spends"], json!([]));
    assert_eq!(rendered["edges"], json!([]));
}

#[test]
fn cursor_anchor_upgrade_is_order_independent_and_keeps_only_known_history() {
    let retained = block(0x44, Some(0x43), 9, true);
    let mut anchor = retained.clone();
    anchor.details = None;
    let first = ChainGraph::empty()
        .merge_source(source("http://anchor", [anchor.clone()]))
        .expect("cursor anchor")
        .merge_source(source("http://retained", [retained.clone()]))
        .expect("upgrade cursor anchor");
    let reversed = ChainGraph::empty()
        .merge_source(source("http://retained", [retained.clone()]))
        .expect("retained details")
        .merge_source(source("http://anchor", [anchor]))
        .expect("retain known details");
    assert_eq!(first, reversed);
    let rendered = render_json_value(&first);
    assert_eq!(rendered["nodes"].as_array().expect("nodes").len(), 1);
    assert_eq!(rendered["nodes"][0]["parent_block_id"], "43".repeat(32));
    assert_eq!(rendered["nodes"][0]["spends"][0]["nonce"], "8");
    assert_eq!(rendered["edges"][0]["parent_in_window"], false);
    assert_eq!(
        rendered["nodes"][0]["source_states"],
        json!([
            {"endpoint": "http://anchor", "finalized": true},
            {"endpoint": "http://retained", "finalized": true},
        ])
    );

    let mut wrong_parent = retained.clone();
    wrong_parent
        .details
        .as_mut()
        .expect("details")
        .parent_block_id = Some(BlockId([0x42; 32]));
    let mut empty_spends = retained;
    empty_spends
        .details
        .as_mut()
        .expect("details")
        .spends
        .clear();
    for conflicting in [wrong_parent, empty_spends] {
        assert_eq!(
            first
                .clone()
                .merge_source(source("http://conflicting", [conflicting])),
            Err(ChainGraphError::ConflictingBlock(BlockId([0x44; 32])))
        );
    }
}

#[test]
fn cursor_anchors_preserve_height_and_finalized_conflict_checks() {
    let retained = source("http://retained", [block(0x44, Some(0x43), 9, true)]);
    for (height, finalized) in [(10, true), (9, false)] {
        let anchor = source(
            "http://anchor",
            [FinalizedBlockSummary {
                block_id: BlockId([0x44; 32]),
                height,
                finalized,
                details: None,
            }],
        );
        for [first, second] in [
            [anchor.clone(), retained.clone()],
            [retained.clone(), anchor],
        ] {
            assert_eq!(
                ChainGraph::empty()
                    .merge_source(first)
                    .expect("valid independent source")
                    .merge_source(second),
                Err(ChainGraphError::ConflictingBlock(BlockId([0x44; 32])))
            );
        }
    }
}

#[test]
fn cursor_anchor_upgrade_revalidates_newly_known_parent_links() {
    let retained = block(0x44, Some(0x43), 9, true);
    let mut anchor = retained.clone();
    anchor.details = None;
    let anchored = source("http://anchor", [block(0x43, Some(0x42), 7, true), anchor]);
    let retained = source("http://retained", [retained]);
    for [first, second] in [[anchored.clone(), retained.clone()], [retained, anchored]] {
        assert_eq!(
            ChainGraph::empty()
                .merge_source(first)
                .expect("parent link is not yet known")
                .merge_source(second),
            Err(ChainGraphError::NonContiguousHeight {
                block_id: BlockId([0x44; 32]),
                parent: BlockId([0x43; 32]),
            })
        );
    }
}

#[test]
fn empty_graph_renders_in_every_format() {
    let graph = ChainGraph::empty();
    assert_eq!(render_json_value(&graph)["nodes"], json!([]));
    assert_eq!(graph.render_text(), "");
    assert_eq!(
        graph.render_dot(),
        "digraph guppy_chain {\n  rankdir=BT;\n}\n"
    );
}
