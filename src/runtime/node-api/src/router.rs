use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    AccountSnapshot, AdmissionOutcome, FinalizedChain, LifecycleCommand, LifecycleSnapshot,
    NodeHealth, NodeSummary, ServiceError, TransactionSnapshot,
};

pub(crate) const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded public API limits. These limits bound one request, not valid chain length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiLimits {
    /// Total public business-request permits, split between admission and queries.
    pub max_concurrent_requests: usize,
    pub max_batch_items: usize,
    pub max_transaction_bytes: usize,
    pub max_request_bytes: usize,
    pub default_chain_items: usize,
    pub max_chain_items: usize,
}

impl Default for ApiLimits {
    fn default() -> Self {
        Self {
            max_concurrent_requests: 64,
            max_batch_items: 256,
            max_transaction_bytes: 64 * 1024,
            max_request_bytes: 4 * 1024 * 1024,
            default_chain_items: 128,
            max_chain_items: 1_024,
        }
    }
}

impl ApiLimits {
    fn validate(self) {
        assert!(
            self.max_concurrent_requests >= 2,
            "max_concurrent_requests must reserve at least one admission and one query permit"
        );
        assert!(self.max_batch_items > 0, "max_batch_items must be positive");
        assert!(
            self.max_transaction_bytes > 0,
            "max_transaction_bytes must be positive"
        );
        assert!(
            self.max_request_bytes > 0,
            "max_request_bytes must be positive"
        );
        assert!(
            self.default_chain_items > 0 && self.default_chain_items <= self.max_chain_items,
            "default_chain_items must be within the chain limit"
        );
    }
}

/// Small asynchronous boundary between HTTP and the node data plane.
#[async_trait]
pub trait NodeService: Send + Sync + 'static {
    /// Reads a cached process-liveness and data-plane-readiness sample.
    ///
    /// Implementations must not wait for a worker, storage, or network actor.
    fn health(&self) -> NodeHealth;

    /// Reads a compact node and consensus identity projection.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when the projection is temporarily unavailable.
    async fn node_summary(&self) -> Result<NodeSummary, ServiceError>;

    /// Reads the current node lifecycle.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when lifecycle state cannot be read.
    async fn lifecycle(&self) -> Result<LifecycleSnapshot, ServiceError>;

    /// Requests one lifecycle transition.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when the transition is invalid or cannot be scheduled.
    async fn transition_lifecycle(
        &self,
        command: LifecycleCommand,
    ) -> Result<LifecycleSnapshot, ServiceError>;

    /// Admits one bounded batch. Implementations should enqueue the batch as one unit.
    ///
    /// # Errors
    /// Returns [`ServiceError::QueueFull`] instead of buffering beyond the bounded queue.
    async fn admit_batch(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> Result<Vec<AdmissionOutcome>, ServiceError>;

    /// Reads one transaction projection by canonical ID.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when the backing data plane cannot serve the lookup.
    async fn transaction(
        &self,
        tx_id: [u8; 32],
    ) -> Result<Option<TransactionSnapshot>, ServiceError>;

    /// Reads one latest-finalized account projection.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when the backing data plane cannot serve the lookup.
    async fn account(&self, address: [u8; 32]) -> Result<Option<AccountSnapshot>, ServiceError>;

    /// Returns a height-ascending suffix of the contiguous finalized chain.
    ///
    /// # Errors
    /// Returns [`ServiceError`] when a revision-consistent projection cannot be read.
    async fn finalized_chain(&self, limit: usize) -> Result<FinalizedChain, ServiceError>;
}

struct ApiState<S> {
    service: Arc<S>,
    limits: ApiLimits,
}

impl<S> Clone for ApiState<S> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            limits: self.limits,
        }
    }
}

/// Builds the lightweight public data-plane router.
///
/// Administrative lifecycle routes are deliberately excluded and must be
/// served from [`admin_router`] on the separately configured admin listener.
pub fn public_router<S: NodeService>(service: Arc<S>, limits: ApiLimits) -> Router {
    limits.validate();
    let max_request_bytes = limits.max_request_bytes;
    let (admission_permits, query_permits) =
        split_public_request_budget(limits.max_concurrent_requests);
    let admission_gate = Arc::new(Semaphore::new(admission_permits));
    let query_gate = Arc::new(Semaphore::new(query_permits));
    let health = Router::new()
        .route("/health/live", get(live::<S>))
        .route("/health/ready", get(ready::<S>));
    let admission = Router::new()
        .route("/transactions", post(admit_one::<S>))
        .route("/transactions/batch", post(admit_batch::<S>))
        .layer(middleware::from_fn_with_state(
            admission_gate,
            reject_when_request_gate_is_full,
        ));
    let queries = Router::new()
        .route("/node", get(node::<S>))
        .route("/transactions/{tx_id}", get(transaction::<S>))
        .route("/accounts/{address}", get(account::<S>))
        .route("/chain", get(chain::<S>))
        .layer(middleware::from_fn_with_state(
            query_gate,
            reject_when_request_gate_is_full,
        ));
    health
        .merge(admission)
        .merge(queries)
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .with_state(ApiState { service, limits })
}

fn split_public_request_budget(total: usize) -> (usize, usize) {
    debug_assert!(total >= 2);
    let query_permits = total / 2;
    // Admission receives the spare permit when the budget is odd.
    let admission_permits = total - query_permits;
    (admission_permits, query_permits)
}

/// Builds the lifecycle-management router for the dedicated admin listener.
///
/// The read-only node identity route is repeated here so a trust-anchored
/// administrative client can verify the dedicated endpoint before mutation.
pub fn admin_router<S: NodeService>(service: Arc<S>, limits: ApiLimits) -> Router {
    limits.validate();
    let max_request_bytes = limits.max_request_bytes;
    let request_gate = Arc::new(Semaphore::new(limits.max_concurrent_requests));
    Router::new()
        .route("/node", get(node::<S>))
        .route("/admin/lifecycle", get(lifecycle::<S>))
        .route("/admin/lifecycle/sleep", post(lifecycle_sleep::<S>))
        .route("/admin/lifecycle/wake", post(lifecycle_wake::<S>))
        .route("/admin/shutdown", post(lifecycle_shutdown::<S>))
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .layer(middleware::from_fn_with_state(
            request_gate,
            reject_when_request_gate_is_full,
        ))
        .with_state(ApiState { service, limits })
}

async fn reject_when_request_gate_is_full(
    State(gate): State<Arc<Semaphore>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Ok(_permit) = gate.try_acquire_owned() else {
        let request_id = request_id();
        return error_response(
            &request_id,
            StatusCode::TOO_MANY_REQUESTS,
            "REQUEST_LIMIT",
            "bounded HTTP concurrency limit is full",
            Some(1),
        );
    };
    next.run(request).await
}

#[derive(Serialize)]
struct LifecycleResponse {
    request_id: String,
    lifecycle: String,
    lifecycle_generation: String,
    ready: bool,
}

async fn lifecycle<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    let request_id = request_id();
    match state.service.lifecycle().await {
        Ok(snapshot) => lifecycle_response(&request_id, snapshot),
        Err(error) => service_error(&request_id, error),
    }
}

async fn lifecycle_sleep<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    transition_lifecycle(&state, LifecycleCommand::Sleep).await
}

async fn lifecycle_wake<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    transition_lifecycle(&state, LifecycleCommand::Wake).await
}

async fn lifecycle_shutdown<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    transition_lifecycle(&state, LifecycleCommand::Shutdown).await
}

async fn transition_lifecycle<S: NodeService>(
    state: &ApiState<S>,
    command: LifecycleCommand,
) -> Response {
    let request_id = request_id();
    match state.service.transition_lifecycle(command).await {
        Ok(snapshot) => lifecycle_response(&request_id, snapshot),
        Err(error) => service_error(&request_id, error),
    }
}

fn lifecycle_response(request_id: &str, snapshot: LifecycleSnapshot) -> Response {
    json_response(
        request_id,
        StatusCode::OK,
        LifecycleResponse {
            request_id: request_id.to_owned(),
            lifecycle: snapshot.state,
            lifecycle_generation: snapshot.generation.to_string(),
            ready: snapshot.ready,
        },
    )
}

#[derive(Serialize)]
struct HealthResponse {
    request_id: String,
    status: &'static str,
}

async fn live<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    let health = state.service.health();
    let request_id = request_id();
    if !health.live {
        return error_response(
            &request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "NOT_LIVE",
            "node process is not live",
            None,
        );
    }
    json_response(
        &request_id,
        StatusCode::OK,
        HealthResponse {
            request_id: request_id.clone(),
            status: "LIVE",
        },
    )
}

async fn ready<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    let health = state.service.health();
    let request_id = request_id();
    if !health.live || !health.ready {
        return error_response(
            &request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "NOT_READY",
            "node data plane is not ready",
            None,
        );
    }
    json_response(
        &request_id,
        StatusCode::OK,
        HealthResponse {
            request_id: request_id.clone(),
            status: "READY",
        },
    )
}

#[derive(Serialize)]
struct NodeResponse {
    request_id: String,
    node_id: u32,
    mode: String,
    lifecycle: String,
    ready: bool,
    chain_id: String,
    genesis_hash: String,
    membership_hash: String,
    protocol_id: u16,
    epoch: String,
    current_view: Option<String>,
    finalized_height: Option<String>,
    snapshot_accounts: String,
}

async fn node<S: NodeService>(State(state): State<ApiState<S>>) -> Response {
    let request_id = request_id();
    match state.service.node_summary().await {
        Ok(summary) => json_response(
            &request_id,
            StatusCode::OK,
            NodeResponse {
                request_id: request_id.clone(),
                node_id: summary.node_id,
                mode: summary.mode,
                lifecycle: summary.lifecycle,
                ready: summary.ready,
                chain_id: hex::encode(summary.chain_id),
                genesis_hash: hex::encode(summary.genesis_hash),
                membership_hash: hex::encode(summary.membership_hash),
                protocol_id: summary.protocol_id,
                epoch: summary.epoch.to_string(),
                current_view: summary.current_view.map(|value| value.to_string()),
                finalized_height: summary.finalized_height.map(|value| value.to_string()),
                snapshot_accounts: summary.snapshot_accounts.to_string(),
            },
        ),
        Err(error) => service_error(&request_id, error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitTransaction {
    transaction_borsh: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitBatch {
    transactions: Vec<SubmitTransaction>,
}

#[derive(Serialize)]
struct AdmissionResponse {
    request_id: String,
    tx_id: String,
    result: &'static str,
}

#[derive(Serialize)]
struct BatchAdmissionResponse {
    tx_id: String,
    result: &'static str,
}

#[derive(Serialize)]
struct BatchResponse {
    request_id: String,
    results: Vec<BatchItemResponse>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum BatchItemResponse {
    Success {
        index: usize,
        http_status: u16,
        result: BatchAdmissionResponse,
    },
    Error {
        index: usize,
        http_status: u16,
        error: ErrorBody,
    },
}

async fn admit_one<S: NodeService>(
    State(state): State<ApiState<S>>,
    request: Request<Body>,
) -> Response {
    let request_id = request_id();
    let submission = match read_submission::<SubmitTransaction>(&request_id, request).await {
        Ok(submission) => submission,
        Err(response) => return *response,
    };
    let transaction = match decode_submission(&submission, state.limits.max_transaction_bytes) {
        Ok(transaction) => transaction,
        Err((code, message)) => {
            return error_response(&request_id, StatusCode::BAD_REQUEST, code, message, None);
        }
    };
    match state.service.admit_batch(vec![transaction]).await {
        Ok(mut outcomes) if outcomes.len() == 1 => {
            admission_response(&request_id, outcomes.remove(0))
        }
        Ok(_) => service_error(&request_id, ServiceError::Internal),
        Err(error) => service_error(&request_id, error),
    }
}

async fn admit_batch<S: NodeService>(
    State(state): State<ApiState<S>>,
    request: Request<Body>,
) -> Response {
    let request_id = request_id();
    let submission = match read_submission::<SubmitBatch>(&request_id, request).await {
        Ok(submission) => submission,
        Err(response) => return *response,
    };
    if submission.transactions.is_empty() {
        return error_response(
            &request_id,
            StatusCode::BAD_REQUEST,
            "EMPTY_BATCH",
            "transaction batch must not be empty",
            None,
        );
    }
    if submission.transactions.len() > state.limits.max_batch_items {
        return error_response(
            &request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            "BATCH_TOO_LARGE",
            "transaction batch exceeds the configured item limit",
            None,
        );
    }
    let mut transactions = Vec::with_capacity(submission.transactions.len());
    for item in &submission.transactions {
        match decode_submission(item, state.limits.max_transaction_bytes) {
            Ok(transaction) => transactions.push(transaction),
            Err((code, message)) => {
                return error_response(&request_id, StatusCode::BAD_REQUEST, code, message, None);
            }
        }
    }
    match state.service.admit_batch(transactions).await {
        Ok(outcomes) if outcomes.len() == submission.transactions.len() => {
            let results = outcomes
                .into_iter()
                .enumerate()
                .map(|(index, outcome)| batch_item(index, outcome))
                .collect();
            json_response(
                &request_id,
                StatusCode::OK,
                BatchResponse {
                    request_id: request_id.clone(),
                    results,
                },
            )
        }
        Ok(_) => service_error(&request_id, ServiceError::Internal),
        Err(error) => service_error(&request_id, error),
    }
}

fn decode_submission(
    submission: &SubmitTransaction,
    max_transaction_bytes: usize,
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if submission.transaction_borsh.is_empty()
        || !submission.transaction_borsh.len().is_multiple_of(2)
        || submission
            .transaction_borsh
            .bytes()
            .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err((
            "INVALID_TRANSACTION_ENCODING",
            "transaction_borsh must be non-empty lowercase hexadecimal",
        ));
    }
    if submission.transaction_borsh.len() / 2 > max_transaction_bytes {
        return Err((
            "TRANSACTION_TOO_LARGE",
            "transaction exceeds the configured byte limit",
        ));
    }
    hex::decode(&submission.transaction_borsh).map_err(|_| {
        (
            "INVALID_TRANSACTION_ENCODING",
            "transaction_borsh is not valid hexadecimal",
        )
    })
}

fn admission_response(request_id: &str, outcome: AdmissionOutcome) -> Response {
    match outcome {
        AdmissionOutcome::Admitted { tx_id } => json_response(
            request_id,
            StatusCode::ACCEPTED,
            AdmissionResponse {
                request_id: request_id.to_owned(),
                tx_id: hex::encode(tx_id),
                result: "ADMITTED",
            },
        ),
        AdmissionOutcome::Duplicate { tx_id } => json_response(
            request_id,
            StatusCode::OK,
            AdmissionResponse {
                request_id: request_id.to_owned(),
                tx_id: hex::encode(tx_id),
                result: "DUPLICATE",
            },
        ),
        AdmissionOutcome::Rejected { code, message } => error_response(
            request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            &code,
            &message,
            None,
        ),
    }
}

fn batch_item(index: usize, outcome: AdmissionOutcome) -> BatchItemResponse {
    match outcome {
        AdmissionOutcome::Admitted { tx_id } => BatchItemResponse::Success {
            index,
            http_status: StatusCode::ACCEPTED.as_u16(),
            result: BatchAdmissionResponse {
                tx_id: hex::encode(tx_id),
                result: "ADMITTED",
            },
        },
        AdmissionOutcome::Duplicate { tx_id } => BatchItemResponse::Success {
            index,
            http_status: StatusCode::OK.as_u16(),
            result: BatchAdmissionResponse {
                tx_id: hex::encode(tx_id),
                result: "DUPLICATE",
            },
        },
        AdmissionOutcome::Rejected { code, message } => BatchItemResponse::Error {
            index,
            http_status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            error: ErrorBody { code, message },
        },
    }
}

#[derive(Serialize)]
struct TransactionResponse {
    request_id: String,
    tx_id: String,
    state: &'static str,
    finalized_height: Option<String>,
    resolved_receipt_set: ResolvedReceiptSetResponse,
}

#[derive(Serialize)]
struct ResolvedReceiptSetResponse {
    receipts: Vec<ReplicaReceiptResponse>,
    decision_evidence_objects: Vec<DecisionEvidenceResponse>,
}

#[derive(Serialize)]
struct ReplicaReceiptResponse {
    match_core_borsh: String,
    receipt_match_digest: String,
    finality_reference_borsh: String,
    signer: u32,
    signature: String,
    evidence_bundle_borsh: String,
    diagnostic_ledger_revision: String,
}

#[derive(Serialize)]
struct DecisionEvidenceResponse {
    decision_evidence_id: String,
    canonical_borsh: String,
}

async fn transaction<S: NodeService>(
    State(state): State<ApiState<S>>,
    Path(raw_tx_id): Path<String>,
) -> Response {
    let request_id = request_id();
    let Ok(tx_id) = decode_hash(&raw_tx_id) else {
        return error_response(
            &request_id,
            StatusCode::BAD_REQUEST,
            "INVALID_TX_ID",
            "transaction ID must be 64 lowercase hexadecimal characters",
            None,
        );
    };
    match state.service.transaction(tx_id).await {
        Ok(Some(snapshot)) => json_response(
            &request_id,
            StatusCode::OK,
            TransactionResponse {
                request_id: request_id.clone(),
                tx_id: hex::encode(snapshot.tx_id),
                state: snapshot.state.label(),
                finalized_height: snapshot.finalized_height.map(|value| value.to_string()),
                resolved_receipt_set: ResolvedReceiptSetResponse {
                    receipts: snapshot
                        .resolved_receipt_set
                        .receipts
                        .into_iter()
                        .map(|receipt| ReplicaReceiptResponse {
                            match_core_borsh: hex::encode(receipt.match_core_borsh),
                            receipt_match_digest: hex::encode(receipt.receipt_match_digest),
                            finality_reference_borsh: hex::encode(receipt.finality_reference_borsh),
                            signer: receipt.signer,
                            signature: hex::encode(receipt.signature),
                            evidence_bundle_borsh: hex::encode(receipt.evidence_bundle_borsh),
                            diagnostic_ledger_revision: receipt
                                .diagnostic_ledger_revision
                                .to_string(),
                        })
                        .collect(),
                    decision_evidence_objects: snapshot
                        .resolved_receipt_set
                        .decision_evidence_objects
                        .into_iter()
                        .map(|evidence| DecisionEvidenceResponse {
                            decision_evidence_id: hex::encode(evidence.decision_evidence_id),
                            canonical_borsh: hex::encode(evidence.canonical_borsh),
                        })
                        .collect(),
                },
            },
        ),
        Ok(None) => error_response(
            &request_id,
            StatusCode::NOT_FOUND,
            "TRANSACTION_NOT_FOUND",
            "transaction was not found",
            None,
        ),
        Err(error) => service_error(&request_id, error),
    }
}

#[derive(Serialize)]
struct AccountResponse {
    request_id: String,
    address: String,
    balance: String,
    next_nonce: String,
    updated_height: String,
}

async fn account<S: NodeService>(
    State(state): State<ApiState<S>>,
    Path(raw_address): Path<String>,
) -> Response {
    let request_id = request_id();
    let Ok(address) = decode_hash(&raw_address) else {
        return error_response(
            &request_id,
            StatusCode::BAD_REQUEST,
            "INVALID_ADDRESS",
            "address must be 64 lowercase hexadecimal characters",
            None,
        );
    };
    match state.service.account(address).await {
        Ok(Some(snapshot)) => json_response(
            &request_id,
            StatusCode::OK,
            AccountResponse {
                request_id: request_id.clone(),
                address: hex::encode(snapshot.address),
                balance: snapshot.balance.to_string(),
                next_nonce: snapshot.next_nonce.to_string(),
                updated_height: snapshot.updated_height.to_string(),
            },
        ),
        Ok(None) => error_response(
            &request_id,
            StatusCode::NOT_FOUND,
            "ACCOUNT_NOT_FOUND",
            "account was not found",
            None,
        ),
        Err(error) => service_error(&request_id, error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainQuery {
    limit: Option<usize>,
}

#[derive(Serialize)]
struct ChainResponse {
    node_id: u32,
    finalized_height: String,
    finalized_block_id: String,
    blocks: Vec<BlockResponse>,
}

#[derive(Serialize)]
struct BlockResponse {
    block_id: String,
    parent_block_id: Option<String>,
    height: String,
    finalized: bool,
    spends: Vec<CompactTransactionResponse>,
}

#[derive(Serialize)]
struct CompactTransactionResponse {
    tx_id: String,
    sender: String,
    nonce: String,
}

async fn chain<S: NodeService>(
    State(state): State<ApiState<S>>,
    query: Result<Query<ChainQuery>, QueryRejection>,
) -> Response {
    let request_id = request_id();
    let query = match decode_chain_query(&request_id, query, state.limits) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    match state.service.finalized_chain(query).await {
        Ok(chain) if chain.blocks.len() <= query => {
            let blocks = compact_blocks(chain.blocks);
            json_response(
                &request_id,
                StatusCode::OK,
                ChainResponse {
                    node_id: chain.node_id,
                    finalized_height: chain.finalized_height.to_string(),
                    finalized_block_id: hex::encode(chain.finalized_block_id),
                    blocks,
                },
            )
        }
        Ok(_) => service_error(&request_id, ServiceError::Internal),
        Err(error) => service_error(&request_id, error),
    }
}

fn decode_chain_query(
    request_id: &str,
    query: Result<Query<ChainQuery>, QueryRejection>,
    limits: ApiLimits,
) -> Result<usize, Box<Response>> {
    let Query(query) =
        query.map_err(|rejection| Box::new(query_rejection(request_id, &rejection)))?;
    let limit = query.limit.unwrap_or(limits.default_chain_items);
    if limit == 0 || limit > limits.max_chain_items {
        return Err(Box::new(error_response(
            request_id,
            StatusCode::BAD_REQUEST,
            "INVALID_CHAIN_LIMIT",
            "chain limit is outside the configured range",
            None,
        )));
    }
    Ok(limit)
}

fn compact_blocks(blocks: Vec<crate::FinalizedBlock>) -> Vec<BlockResponse> {
    blocks
        .into_iter()
        .map(|block| BlockResponse {
            block_id: hex::encode(block.block_id),
            parent_block_id: block.parent_block_id.map(hex::encode),
            height: block.height.to_string(),
            finalized: true,
            spends: block
                .spends
                .into_iter()
                .map(|transaction| CompactTransactionResponse {
                    tx_id: hex::encode(transaction.tx_id),
                    sender: hex::encode(transaction.sender),
                    nonce: transaction.nonce.to_string(),
                })
                .collect(),
        })
        .collect()
}

fn decode_hash(raw: &str) -> Result<[u8; 32], ()> {
    if raw.len() != 64
        || raw
            .bytes()
            .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err(());
    }
    let bytes = hex::decode(raw).map_err(|_| ())?;
    bytes.try_into().map_err(|_| ())
}

#[derive(Serialize)]
struct ErrorEnvelope {
    request_id: String,
    error: ErrorBody,
}

#[derive(Serialize)]
struct ErrorBody {
    code: String,
    message: String,
}

fn service_error(request_id: &str, error: ServiceError) -> Response {
    match error {
        ServiceError::QueueFull {
            retry_after_seconds,
        } => error_response(
            request_id,
            StatusCode::TOO_MANY_REQUESTS,
            "QUEUE_FULL",
            "bounded admission queue is full",
            Some(retry_after_seconds.max(1)),
        ),
        ServiceError::Unavailable(message) => error_response(
            request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            &message,
            Some(1),
        ),
        ServiceError::Conflict(message) => {
            error_response(request_id, StatusCode::CONFLICT, "CONFLICT", &message, None)
        }
        ServiceError::Invalid(message) => error_response(
            request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_TRANSACTION",
            &message,
            None,
        ),
        ServiceError::Internal => error_response(
            request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "internal data-plane error",
            None,
        ),
    }
}

async fn read_submission<T: DeserializeOwned>(
    request_id: &str,
    request: Request<Body>,
) -> Result<T, Box<Response>> {
    // Only body collection has a deadline: an admitted operation must not be
    // cancelled after it starts changing application state.
    match tokio::time::timeout(REQUEST_BODY_TIMEOUT, Json::<T>::from_request(request, &())).await {
        Ok(Ok(Json(submission))) => Ok(submission),
        Ok(Err(rejection)) => Err(Box::new(json_rejection(request_id, &rejection))),
        Err(_) => Err(Box::new(error_response(
            request_id,
            StatusCode::REQUEST_TIMEOUT,
            "REQUEST_TIMEOUT",
            "request body was not received before the deadline",
            None,
        ))),
    }
}

fn json_rejection(request_id: &str, rejection: &JsonRejection) -> Response {
    let status = rejection.status();
    let (code, message) = match status {
        StatusCode::BAD_REQUEST => ("MALFORMED_JSON", "request body is not valid JSON"),
        StatusCode::PAYLOAD_TOO_LARGE => (
            "REQUEST_TOO_LARGE",
            "request body exceeds the configured byte limit",
        ),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            "UNSUPPORTED_MEDIA_TYPE",
            "content-type must be application/json",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (
            "INVALID_JSON",
            "request JSON does not match the required schema",
        ),
        _ => ("INVALID_REQUEST", "request body could not be decoded"),
    };
    error_response(request_id, status, code, message, None)
}

fn query_rejection(request_id: &str, rejection: &QueryRejection) -> Response {
    error_response(
        request_id,
        rejection.status(),
        "INVALID_QUERY",
        "query parameters do not match the required schema",
        None,
    )
}

fn error_response(
    request_id: &str,
    status: StatusCode,
    code: &str,
    message: &str,
    retry_after_seconds: Option<u64>,
) -> Response {
    let mut response = json_response(
        request_id,
        status,
        ErrorEnvelope {
            request_id: request_id.to_owned(),
            error: ErrorBody {
                code: code.to_owned(),
                message: message.to_owned(),
            },
        },
    );
    if let Some(retry_after_seconds) = retry_after_seconds
        && let Ok(value) = HeaderValue::from_str(&retry_after_seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn json_response<T: Serialize>(request_id: &str, status: StatusCode, body: T) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

fn request_id() -> String {
    Uuid::new_v4().to_string()
}
