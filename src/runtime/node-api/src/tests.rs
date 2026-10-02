use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{
    AccountSnapshot, AdmissionOutcome, ApiLimits, CompactTransaction, DecisionEvidenceSnapshot,
    FinalizedBlock, FinalizedChain, LifecycleCommand, LifecycleSnapshot, NodeHealth, NodeService,
    NodeSummary, ReplicaReceiptSnapshot, ResolvedReceiptSetSnapshot, ServiceError,
    TransactionSnapshot, TransactionState, admin_router, public_router,
};

struct MockService {
    health: NodeHealth,
    admission_error: Mutex<Option<ServiceError>>,
    admitted_batches: Mutex<Vec<Vec<Vec<u8>>>>,
}

struct BlockingNodeService {
    query: Option<CallBlocker>,
    admission: Option<CallBlocker>,
}

struct CallBlocker {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl CallBlocker {
    async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

fn ready_node_summary() -> NodeSummary {
    NodeSummary {
        node_id: 7,
        mode: "PERFORMANCE".to_owned(),
        lifecycle: "AWAKE".to_owned(),
        ready: true,
        chain_id: [1; 32],
        genesis_hash: [2; 32],
        membership_hash: [3; 32],
        protocol_id: 4,
        epoch: 8,
        current_view: Some(9),
        finalized_height: Some(10),
        snapshot_accounts: 4,
    }
}

#[async_trait]
impl NodeService for BlockingNodeService {
    fn health(&self) -> NodeHealth {
        NodeHealth {
            live: true,
            ready: true,
        }
    }

    async fn node_summary(&self) -> Result<NodeSummary, ServiceError> {
        if let Some(blocker) = &self.query {
            blocker.wait().await;
        }
        Ok(ready_node_summary())
    }

    async fn lifecycle(&self) -> Result<LifecycleSnapshot, ServiceError> {
        unreachable!("gate-isolation tests do not call lifecycle")
    }

    async fn transition_lifecycle(
        &self,
        _command: LifecycleCommand,
    ) -> Result<LifecycleSnapshot, ServiceError> {
        unreachable!("gate-isolation tests do not transition lifecycle")
    }

    async fn admit_batch(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> Result<Vec<AdmissionOutcome>, ServiceError> {
        if let Some(blocker) = &self.admission {
            blocker.wait().await;
        }
        Ok(transactions
            .into_iter()
            .map(|_| AdmissionOutcome::Admitted { tx_id: [4; 32] })
            .collect())
    }

    async fn transaction(
        &self,
        _tx_id: [u8; 32],
    ) -> Result<Option<TransactionSnapshot>, ServiceError> {
        unreachable!("gate-isolation tests do not query transactions")
    }

    async fn account(&self, _address: [u8; 32]) -> Result<Option<AccountSnapshot>, ServiceError> {
        unreachable!("gate-isolation tests do not query accounts")
    }

    async fn finalized_chain(&self, _limit: usize) -> Result<FinalizedChain, ServiceError> {
        unreachable!("gate-isolation tests do not query chains")
    }
}

impl MockService {
    fn ready() -> Self {
        Self {
            health: NodeHealth {
                live: true,
                ready: true,
            },
            admission_error: Mutex::new(None),
            admitted_batches: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl NodeService for MockService {
    fn health(&self) -> NodeHealth {
        self.health
    }

    async fn node_summary(&self) -> Result<NodeSummary, ServiceError> {
        Ok(ready_node_summary())
    }

    async fn lifecycle(&self) -> Result<LifecycleSnapshot, ServiceError> {
        Ok(LifecycleSnapshot {
            state: "AWAKE".to_owned(),
            generation: 3,
            ready: true,
        })
    }

    async fn transition_lifecycle(
        &self,
        command: LifecycleCommand,
    ) -> Result<LifecycleSnapshot, ServiceError> {
        let (state, ready) = match command {
            LifecycleCommand::Sleep => ("ASLEEP", false),
            LifecycleCommand::Wake => ("RECOVERING", false),
            LifecycleCommand::Shutdown => ("SHUTTING_DOWN", false),
        };
        Ok(LifecycleSnapshot {
            state: state.to_owned(),
            generation: 4,
            ready,
        })
    }

    async fn admit_batch(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> Result<Vec<AdmissionOutcome>, ServiceError> {
        if let Some(error) = self
            .admission_error
            .lock()
            .expect("admission error lock")
            .clone()
        {
            return Err(error);
        }
        self.admitted_batches
            .lock()
            .expect("admitted batches lock")
            .push(transactions.clone());
        Ok(transactions
            .iter()
            .enumerate()
            .map(|(index, _)| {
                if index == 0 {
                    AdmissionOutcome::Admitted { tx_id: [4; 32] }
                } else {
                    AdmissionOutcome::Duplicate { tx_id: [5; 32] }
                }
            })
            .collect())
    }

    async fn transaction(
        &self,
        tx_id: [u8; 32],
    ) -> Result<Option<TransactionSnapshot>, ServiceError> {
        Ok(if tx_id == [6; 32] {
            Some(TransactionSnapshot {
                tx_id,
                state: TransactionState::Finalized,
                finalized_height: Some(12),
                resolved_receipt_set: ResolvedReceiptSetSnapshot {
                    receipts: vec![ReplicaReceiptSnapshot {
                        match_core_borsh: vec![0xab, 0xcd],
                        receipt_match_digest: [0x0a; 32],
                        finality_reference_borsh: vec![0x01, 0x02],
                        signer: 7,
                        signature: [0xef; 64],
                        evidence_bundle_borsh: vec![0x03, 0x04],
                        diagnostic_ledger_revision: 13,
                    }],
                    decision_evidence_objects: vec![DecisionEvidenceSnapshot {
                        decision_evidence_id: [0x0b; 32],
                        canonical_borsh: vec![0x05, 0x06],
                    }],
                },
            })
        } else if tx_id == [9; 32] {
            Some(TransactionSnapshot {
                tx_id,
                state: TransactionState::Pending,
                finalized_height: None,
                resolved_receipt_set: ResolvedReceiptSetSnapshot::default(),
            })
        } else {
            None
        })
    }

    async fn account(&self, address: [u8; 32]) -> Result<Option<AccountSnapshot>, ServiceError> {
        Ok((address == [7; 32]).then_some(AccountSnapshot {
            address,
            balance: 99,
            next_nonce: 2,
            updated_height: 12,
        }))
    }

    async fn finalized_chain(&self, limit: usize) -> Result<FinalizedChain, ServiceError> {
        assert!(limit > 0);
        Ok(FinalizedChain {
            node_id: 7,
            finalized_height: 12,
            finalized_block_id: [8; 32],
            blocks: vec![FinalizedBlock {
                block_id: [8; 32],
                parent_block_id: Some([7; 32]),
                height: 12,
                spends: vec![CompactTransaction {
                    tx_id: [6; 32],
                    sender: [7; 32],
                    nonce: 1,
                }],
            }],
        })
    }
}

async fn response_json(response: axum::response::Response) -> Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect response")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("JSON response")
}

async fn assert_error_envelope(response: axum::response::Response, status: StatusCode, code: &str) {
    assert_eq!(response.status(), status);
    let header_request_id = response
        .headers()
        .get("x-request-id")
        .expect("request ID header")
        .to_str()
        .expect("request ID header text")
        .to_owned();
    uuid::Uuid::parse_str(&header_request_id).expect("UUID request ID");
    let body = response_json(response).await;
    assert_eq!(body["request_id"], header_request_id);
    assert_eq!(body["error"]["code"], code);
}

fn json_request(method: &str, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).expect("request JSON")))
        .expect("request")
}

#[tokio::test]
async fn node_response_exposes_boolean_readiness() {
    let response = public_router(Arc::new(MockService::ready()), ApiLimits::default())
        .oneshot(
            Request::builder()
                .uri("/node")
                .body(Body::empty())
                .expect("node request"),
        )
        .await
        .expect("node response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["ready"], Value::Bool(true));
    assert_eq!(body["snapshot_accounts"], "4");
}

#[tokio::test]
async fn batch_is_the_primary_admission_call_and_single_wraps_it() {
    let service = Arc::new(MockService::ready());
    let app = public_router(Arc::clone(&service), ApiLimits::default());
    let batch = json_request(
        "POST",
        "/transactions/batch",
        &json!({
            "transactions": [
                {"transaction_borsh": "0102"},
                {"transaction_borsh": "03"}
            ]
        }),
    );
    let response = app.clone().oneshot(batch).await.expect("batch response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["results"][0]["http_status"], 202);
    assert_eq!(body["results"][1]["result"]["result"], "DUPLICATE");
    assert!(body["request_id"].is_string());
    for item in body["results"].as_array().unwrap() {
        if let Some(result) = item.get("result") {
            assert!(result.get("request_id").is_none());
        }
    }

    let single = json_request("POST", "/transactions", &json!({"transaction_borsh": "04"}));
    let response = app.oneshot(single).await.expect("single response");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(
        service
            .admitted_batches
            .lock()
            .expect("admitted batches lock")
            .as_slice(),
        &[vec![vec![1, 2], vec![3]], vec![vec![4]]]
    );
}

#[tokio::test]
async fn json_and_body_limit_rejections_use_the_error_envelope() {
    let limits = ApiLimits {
        max_request_bytes: 96,
        ..ApiLimits::default()
    };
    let app = public_router(Arc::new(MockService::ready()), limits);

    let malformed = Request::builder()
        .method("POST")
        .uri("/transactions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{"))
        .expect("malformed request");
    assert_error_envelope(
        app.clone()
            .oneshot(malformed)
            .await
            .expect("malformed response"),
        StatusCode::BAD_REQUEST,
        "MALFORMED_JSON",
    )
    .await;

    let wrong_shape = json_request("POST", "/transactions", &json!({"transaction_borsh": 1}));
    assert_error_envelope(
        app.clone()
            .oneshot(wrong_shape)
            .await
            .expect("wrong-shape response"),
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_JSON",
    )
    .await;

    let missing_content_type = Request::builder()
        .method("POST")
        .uri("/transactions")
        .body(Body::from(r#"{"transaction_borsh":"01"}"#))
        .expect("missing-content-type request");
    assert_error_envelope(
        app.clone()
            .oneshot(missing_content_type)
            .await
            .expect("missing-content-type response"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "UNSUPPORTED_MEDIA_TYPE",
    )
    .await;

    let oversized = Request::builder()
        .method("POST")
        .uri("/transactions/batch")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("x".repeat(97)))
        .expect("oversized request");
    assert_error_envelope(
        app.oneshot(oversized).await.expect("oversized response"),
        StatusCode::PAYLOAD_TOO_LARGE,
        "REQUEST_TOO_LARGE",
    )
    .await;
}

#[tokio::test]
async fn invalid_chain_query_uses_the_error_envelope() {
    let app = public_router(Arc::new(MockService::ready()), ApiLimits::default());
    for uri in ["/chain?limit=not-a-number", "/chain?max_depth=16"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("invalid query request"),
            )
            .await
            .expect("invalid query response");
        assert_error_envelope(response, StatusCode::BAD_REQUEST, "INVALID_QUERY").await;
    }
}

#[tokio::test]
async fn queue_full_is_an_explicit_retryable_overload() {
    let service = Arc::new(MockService::ready());
    *service
        .admission_error
        .lock()
        .expect("admission error lock") = Some(ServiceError::QueueFull {
        retry_after_seconds: 3,
    });
    let app = public_router(service, ApiLimits::default());
    let response = app
        .oneshot(json_request(
            "POST",
            "/transactions/batch",
            &json!({
                "transactions": [{"transaction_borsh": "01"}]
            }),
        ))
        .await
        .expect("overload response");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[header::RETRY_AFTER], "3");
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], "QUEUE_FULL");
}

#[tokio::test]
async fn health_and_admission_bypass_a_saturated_query_gate() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let service = Arc::new(BlockingNodeService {
        query: Some(CallBlocker {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }),
        admission: None,
    });
    let limits = ApiLimits {
        max_concurrent_requests: 2,
        ..ApiLimits::default()
    };
    let app = public_router(service, limits);
    let first_app = app.clone();
    let first = tokio::spawn(async move {
        first_app
            .oneshot(
                Request::builder()
                    .uri("/node")
                    .body(Body::empty())
                    .expect("first node request"),
            )
            .await
            .expect("first node response")
    });
    entered.notified().await;

    let live = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/live")
                .body(Body::empty())
                .expect("health request"),
        )
        .await
        .expect("health response");
    assert_eq!(live.status(), StatusCode::OK);

    let admitted = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/transactions/batch",
            &json!({
                "transactions": [{"transaction_borsh": "01"}]
            }),
        ))
        .await
        .expect("admission response");
    assert_eq!(admitted.status(), StatusCode::OK);

    let overloaded = app
        .oneshot(
            Request::builder()
                .uri("/node")
                .body(Body::empty())
                .expect("second node request"),
        )
        .await
        .expect("overload response");
    assert_eq!(overloaded.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(overloaded.headers()[header::RETRY_AFTER], "1");
    assert_eq!(
        response_json(overloaded).await["error"]["code"],
        "REQUEST_LIMIT"
    );

    release.notify_one();
    assert_eq!(
        first.await.expect("join first request").status(),
        StatusCode::OK
    );
}

#[tokio::test(start_paused = true)]
async fn queries_bypass_a_saturated_admission_gate() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let service = Arc::new(BlockingNodeService {
        query: None,
        admission: Some(CallBlocker {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }),
    });
    let limits = ApiLimits {
        max_concurrent_requests: 2,
        ..ApiLimits::default()
    };
    let app = public_router(service, limits);
    let first_app = app.clone();
    let first = tokio::spawn(async move {
        first_app
            .oneshot(json_request(
                "POST",
                "/transactions/batch",
                &json!({
                    "transactions": [{"transaction_borsh": "01"}]
                }),
            ))
            .await
            .expect("first admission response")
    });
    entered.notified().await;
    tokio::time::advance(crate::router::REQUEST_BODY_TIMEOUT * 2).await;
    assert!(
        !first.is_finished(),
        "the body deadline must not cancel admission"
    );

    let query = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/node")
                .body(Body::empty())
                .expect("node request"),
        )
        .await
        .expect("node response");
    assert_eq!(query.status(), StatusCode::OK);

    let overloaded = app
        .oneshot(json_request(
            "POST",
            "/transactions/batch",
            &json!({
                "transactions": [{"transaction_borsh": "02"}]
            }),
        ))
        .await
        .expect("overload response");
    assert_eq!(overloaded.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response_json(overloaded).await["error"]["code"],
        "REQUEST_LIMIT"
    );

    release.notify_one();
    assert_eq!(
        first.await.expect("join first admission").status(),
        StatusCode::OK
    );
}

#[tokio::test(start_paused = true)]
async fn unfinished_bodies_release_admission_permits_after_the_deadline() {
    for uri in ["/transactions", "/transactions/batch"] {
        let service = Arc::new(MockService::ready());
        let app = public_router(
            Arc::clone(&service),
            ApiLimits {
                max_concurrent_requests: 2,
                ..ApiLimits::default()
            },
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let reading = Arc::clone(&entered);
        let body = http_body_util::Full::new(axum::body::Bytes::from_static(b"{")).with_trailers(
            async move {
                reading.notify_one();
                std::future::pending::<
                    Option<Result<axum::http::HeaderMap, std::convert::Infallible>>,
                >()
                .await
            },
        );
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::new(body))
            .expect("slow request");
        let slow = tokio::spawn(app.clone().oneshot(request));
        entered.notified().await;

        let valid = json!({"transaction_borsh": "01"});
        let response = app
            .clone()
            .oneshot(json_request("POST", "/transactions", &valid))
            .await
            .expect("saturated admission response");
        assert_error_envelope(response, StatusCode::TOO_MANY_REQUESTS, "REQUEST_LIMIT").await;
        for available_uri in ["/health/live", "/node"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(available_uri)
                        .body(Body::empty())
                        .expect("available request"),
                )
                .await
                .expect("available response");
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert!(service.admitted_batches.lock().expect("batches").is_empty());

        tokio::time::advance(crate::router::REQUEST_BODY_TIMEOUT).await;
        assert_error_envelope(
            slow.await
                .expect("slow request task")
                .expect("slow response"),
            StatusCode::REQUEST_TIMEOUT,
            "REQUEST_TIMEOUT",
        )
        .await;
        let response = app
            .oneshot(json_request("POST", "/transactions", &valid))
            .await
            .expect("admission after timeout");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(service.admitted_batches.lock().expect("batches").len(), 1);
    }
}

#[tokio::test]
async fn lookup_projects_on_demand_receipt_and_compact_chain() {
    let app = public_router(Arc::new(MockService::ready()), ApiLimits::default());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/transactions/{}", hex::encode([6; 32])))
                .body(Body::empty())
                .expect("transaction request"),
        )
        .await
        .expect("transaction response");
    let body = response_json(response).await;
    assert_eq!(body["state"], "FINALIZED");
    assert_eq!(body["finalized_height"], "12");
    assert_eq!(
        body["resolved_receipt_set"]["receipts"][0]["match_core_borsh"],
        "abcd"
    );
    assert_eq!(
        body["resolved_receipt_set"]["receipts"][0]["receipt_match_digest"],
        hex::encode([0x0a; 32])
    );
    assert_eq!(
        body["resolved_receipt_set"]["receipts"][0]["signature"],
        hex::encode([0xef; 64])
    );
    assert_eq!(
        body["resolved_receipt_set"]["receipts"][0]["diagnostic_ledger_revision"],
        "13"
    );
    assert_eq!(
        body["resolved_receipt_set"]["decision_evidence_objects"][0]["canonical_borsh"],
        "0506"
    );

    let pending = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/transactions/{}", hex::encode([9; 32])))
                .body(Body::empty())
                .expect("pending transaction request"),
        )
        .await
        .expect("pending transaction response");
    let pending = response_json(pending).await;
    assert_eq!(pending["state"], "PENDING");
    assert!(pending["finalized_height"].is_null());
    assert_eq!(pending["resolved_receipt_set"]["receipts"], json!([]));
    assert_eq!(
        pending["resolved_receipt_set"]["decision_evidence_objects"],
        json!([])
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/chain?limit=16")
                .body(Body::empty())
                .expect("chain request"),
        )
        .await
        .expect("chain response");
    let body = response_json(response).await;
    assert_eq!(body["blocks"][0]["height"], "12");
    assert_eq!(body["node_id"], 7);
    assert_eq!(body["finalized_height"], "12");
    assert_eq!(body["finalized_block_id"], hex::encode([8; 32]));
    assert_eq!(body["blocks"][0]["spends"][0]["nonce"], "1");
    assert!(body.get("verified_conflicts").is_none());
    assert!(body.get("observer_revision").is_none());
}

#[tokio::test]
async fn readiness_is_fail_closed() {
    let service = MockService {
        health: NodeHealth {
            live: true,
            ready: false,
        },
        admission_error: Mutex::new(None),
        admitted_batches: Mutex::new(Vec::new()),
    };
    let app = public_router(Arc::new(service), ApiLimits::default());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .expect("readiness request"),
        )
        .await
        .expect("readiness response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], "NOT_READY");
}

#[tokio::test]
async fn minimal_lifecycle_routes_delegate_without_operation_history() {
    let app = admin_router(Arc::new(MockService::ready()), ApiLimits::default());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/lifecycle")
                .body(Body::empty())
                .expect("lifecycle request"),
        )
        .await
        .expect("lifecycle response");
    assert_eq!(response_json(response).await["lifecycle"], "AWAKE");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/lifecycle/sleep")
                .body(Body::empty())
                .expect("sleep request"),
        )
        .await
        .expect("sleep response");
    let body = response_json(response).await;
    assert_eq!(body["lifecycle"], "ASLEEP");
    assert!(body.get("operation_id").is_none());
}

#[tokio::test]
async fn public_mutations_are_scoped_while_admin_repeats_node_identity() {
    let service = Arc::new(MockService::ready());
    let public = public_router(Arc::clone(&service), ApiLimits::default());
    let response = public
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/lifecycle/sleep")
                .body(Body::empty())
                .expect("public admin request"),
        )
        .await
        .expect("public route response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let admin = admin_router(service, ApiLimits::default());
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/node")
                .body(Body::empty())
                .expect("admin public request"),
        )
        .await
        .expect("admin route response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["node_id"], 7);
}
