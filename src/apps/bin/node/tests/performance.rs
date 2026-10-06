#![cfg(feature = "performance")]

// Reuse the production collector/router module so this contract test cannot
// drift from the route merged by the composition root.
#[path = "../src/performance.rs"]
mod performance;

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::Instant,
};

use async_trait::async_trait;
use dataplane::performance::{CommittedBlockMeasurement, PerformanceMetrics, PerformanceSnapshot};
use performance::PerformanceSnapshotSource;
use serde_json::Value;
use types::BlockId;

struct MetricsSource {
    metrics: Arc<PerformanceMetrics>,
    requests: Mutex<Vec<(u64, usize)>>,
}

#[async_trait]
impl PerformanceSnapshotSource for MetricsSource {
    async fn performance_snapshot(&self, after_sequence: u64, limit: usize) -> PerformanceSnapshot {
        self.requests
            .lock()
            .expect("performance request lock")
            .push((after_sequence, limit));
        self.metrics
            .snapshot(after_sequence, limit, 17, true, Some(3))
    }
}

struct BlockingSource {
    metrics: Arc<PerformanceMetrics>,
    entered: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

#[async_trait]
impl PerformanceSnapshotSource for BlockingSource {
    async fn performance_snapshot(&self, after_sequence: u64, limit: usize) -> PerformanceSnapshot {
        self.entered.add_permits(1);
        self.release
            .acquire()
            .await
            .expect("blocking source release semaphore remains open")
            .forget();
        self.metrics
            .snapshot(after_sequence, limit, 0, true, Some(0))
    }
}

async fn start_router<S>(source: Arc<S>) -> (String, tokio::task::JoinHandle<()>)
where
    S: PerformanceSnapshotSource,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind performance test router");
    let address = listener.local_addr().expect("performance test address");
    let app = performance::router(source);
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve performance test router");
    });
    (format!("http://{address}"), task)
}

fn object_keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("JSON object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[tokio::test]
async fn performance_router_exposes_exact_shape_and_limit_zero_boundary() {
    let metrics = Arc::new(PerformanceMetrics::new(8));
    metrics.record_committed_blocks(
        &[CommittedBlockMeasurement {
            block_id: BlockId([0xab; 32]),
            height: 9,
            transaction_count: 23,
        }],
        Instant::now(),
    );
    let source = Arc::new(MetricsSource {
        metrics,
        requests: Mutex::new(Vec::new()),
    });
    let (endpoint, server) = start_router(Arc::clone(&source)).await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{endpoint}/performance/samples"))
        .send()
        .await
        .expect("query default performance page")
        .error_for_status()
        .expect("default performance page succeeds")
        .json::<Value>()
        .await
        .expect("decode default performance page");
    assert_eq!(
        object_keys(&response),
        BTreeSet::from([
            "build_boundary",
            "clock",
            "commit_boundary",
            "latency_end_boundary",
            "current_sequence",
            "established_peer_count",
            "has_more",
            "now_ns",
            "pending_transactions",
            "proposal_boundary",
            "proposal_overwrite_count",
            "proposal_ready_boundary",
            "ready",
            "retained_local_proposals",
            "retention_floor_sequence",
            "sample_overwrite_count",
            "samples",
            "samples_lost",
        ])
    );
    assert_eq!(response["ready"], true);
    assert_eq!(response["clock"], "PROCESS_MONOTONIC");
    assert_eq!(response["build_boundary"], "LOCAL_PROPOSAL_BUILD_STARTED");
    assert_eq!(
        response["proposal_ready_boundary"],
        "PROPOSAL_INSTALLED_IN_MEMORY"
    );
    assert_eq!(
        response["proposal_boundary"],
        "CONSENSUS_PROPOSAL_SEND_DISPATCHED"
    );
    assert_eq!(
        response["commit_boundary"],
        "AUTHORITATIVE_LEDGER_COMMIT_RETURNED"
    );
    assert_eq!(response["pending_transactions"], "17");
    assert_eq!(response["established_peer_count"], "3");
    assert_eq!(response["samples"].as_array().map(Vec::len), Some(1));
    let sample = &response["samples"][0];
    assert_eq!(
        object_keys(sample),
        BTreeSet::from([
            "block_id",
            "build_start_to_commit_ns",
            "build_started_at_ns",
            "committed_at_ns",
            "height",
            "locally_proposed",
            "pending_transactions_at_proposal",
            "proposal_build_ns",
            "proposal_ready_at_ns",
            "proposal_ready_to_send_ns",
            "proposed_at_ns",
            "sequence",
            "latency_started_at_ns",
            "latency_ns",
            "transaction_count",
        ])
    );
    assert_eq!(sample["block_id"], hex::encode([0xab; 32]));
    assert_eq!(sample["height"], "9");
    assert_eq!(sample["transaction_count"], 23);
    assert_eq!(sample["locally_proposed"], false);
    assert!(sample["latency_ns"].is_null());

    let boundary = client
        .get(format!(
            "{endpoint}/performance/samples?after_sequence=0&limit=0"
        ))
        .send()
        .await
        .expect("query performance boundary")
        .error_for_status()
        .expect("performance boundary succeeds")
        .json::<Value>()
        .await
        .expect("decode performance boundary");
    assert_eq!(boundary["current_sequence"], "1");
    assert_eq!(boundary["samples"], serde_json::json!([]));
    assert_eq!(boundary["has_more"], true);
    assert_eq!(
        source
            .requests
            .lock()
            .expect("performance request lock")
            .as_slice(),
        &[(0, 10_000), (0, 0)]
    );
    server.abort();
}

#[tokio::test]
async fn performance_router_enforces_canonical_bounded_queries() {
    let source = Arc::new(MetricsSource {
        metrics: Arc::new(PerformanceMetrics::new(2)),
        requests: Mutex::new(Vec::new()),
    });
    let (endpoint, server) = start_router(source).await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::new();

    let maximum = client
        .get(format!(
            "{endpoint}/performance/samples?after_sequence=0&limit=65536"
        ))
        .send()
        .await
        .expect("query maximum performance page");
    assert!(maximum.status().is_success());

    let invalid = [
        ("after_sequence=", "INVALID_U64"),
        ("after_sequence=00", "INVALID_U64"),
        ("after_sequence=%2B1", "INVALID_U64"),
        ("after_sequence=18446744073709551616", "INVALID_U64"),
        ("limit=65537", "INVALID_LIMIT"),
        ("limit=invalid", "INVALID_QUERY"),
        ("unknown=1", "INVALID_QUERY"),
        ("after_sequence=0&after_sequence=1", "INVALID_QUERY"),
    ];
    for (query, expected_code) in invalid {
        let response = client
            .get(format!("{endpoint}/performance/samples?{query}"))
            .send()
            .await
            .expect("query invalid performance page");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{query}"
        );
        let body = response.json::<Value>().await.expect("decode query error");
        assert_eq!(body["error"]["code"], expected_code, "{query}");
    }
    server.abort();
}

#[tokio::test]
async fn performance_router_rejects_queries_when_its_small_gate_is_full() {
    let source = Arc::new(BlockingSource {
        metrics: Arc::new(PerformanceMetrics::new(2)),
        entered: Arc::new(tokio::sync::Semaphore::new(0)),
        release: Arc::new(tokio::sync::Semaphore::new(0)),
    });
    let (endpoint, server) = start_router(Arc::clone(&source)).await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::new();

    let first_client = client.clone();
    let first_endpoint = endpoint.clone();
    let first = tokio::spawn(async move {
        first_client
            .get(format!("{first_endpoint}/performance/samples?limit=0"))
            .send()
            .await
    });
    let second_client = client.clone();
    let second_endpoint = endpoint.clone();
    let second = tokio::spawn(async move {
        second_client
            .get(format!("{second_endpoint}/performance/samples?limit=0"))
            .send()
            .await
    });
    source
        .entered
        .acquire_many(2)
        .await
        .expect("both bounded queries enter the source")
        .forget();

    let overloaded = client
        .get(format!("{endpoint}/performance/samples?limit=0"))
        .send()
        .await
        .expect("query saturated performance router");
    assert_eq!(overloaded.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    let body = overloaded
        .json::<Value>()
        .await
        .expect("decode saturated query response");
    assert_eq!(body["error"]["code"], "REQUEST_LIMIT");

    source.release.add_permits(2);
    assert!(
        first
            .await
            .expect("join first bounded query")
            .expect("send first bounded query")
            .status()
            .is_success()
    );
    assert!(
        second
            .await
            .expect("join second bounded query")
            .expect("send second bounded query")
            .status()
            .is_success()
    );
    server.abort();
}
