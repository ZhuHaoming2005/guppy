//! Benchmark-only HTTP adapter for the bounded data-plane collector.

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{Query, State, rejection::QueryRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use dataplane::performance::{PERFORMANCE_QUERY_LIMIT, PerformanceSnapshot};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Semaphore;

const DEFAULT_PERFORMANCE_QUERY_LIMIT: usize = 10_000;
const PERFORMANCE_QUERY_CONCURRENCY: usize = 2;

/// Narrow boundary implemented by the Performance-mode node service.
#[async_trait]
pub(crate) trait PerformanceSnapshotSource: Send + Sync + 'static {
    async fn performance_snapshot(&self, after_sequence: u64, limit: usize) -> PerformanceSnapshot;
}

/// Builds the benchmark-only route with its own small, rejecting query gate.
pub(crate) fn router<S>(source: Arc<S>) -> Router
where
    S: PerformanceSnapshotSource,
{
    Router::new()
        .route("/performance/samples", get(performance_samples::<S>))
        .with_state(PerformanceApiState {
            source,
            query_gate: Arc::new(Semaphore::new(PERFORMANCE_QUERY_CONCURRENCY)),
        })
}

struct PerformanceApiState<S> {
    source: Arc<S>,
    query_gate: Arc<Semaphore>,
}

impl<S> Clone for PerformanceApiState<S> {
    fn clone(&self) -> Self {
        Self {
            source: Arc::clone(&self.source),
            query_gate: Arc::clone(&self.query_gate),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PerformanceSamplesQuery {
    #[serde(default)]
    after_sequence: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn performance_samples<S>(
    State(state): State<PerformanceApiState<S>>,
    query: Result<Query<PerformanceSamplesQuery>, QueryRejection>,
) -> Response
where
    S: PerformanceSnapshotSource,
{
    let Ok(_permit) = Arc::clone(&state.query_gate).try_acquire_owned() else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "REQUEST_LIMIT",
            "bounded performance query concurrency is full",
        );
    };
    let Ok(Query(query)) = query else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_QUERY",
            "query parameters are invalid",
        );
    };
    let after_sequence = match query.after_sequence.as_deref() {
        Some(value) => match parse_canonical_u64(value) {
            Ok(value) => value,
            Err(CanonicalDecimalError::NonCanonical) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_U64",
                    "value must be a canonical u64 decimal string",
                );
            }
            Err(CanonicalDecimalError::OutOfRange) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_U64",
                    "value is outside the u64 range",
                );
            }
        },
        None => 0,
    };
    let limit = query.limit.unwrap_or(DEFAULT_PERFORMANCE_QUERY_LIMIT);
    if limit > PERFORMANCE_QUERY_LIMIT {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_LIMIT",
            "performance sample limit exceeds the process-local query bound",
        );
    }
    let snapshot = state
        .source
        .performance_snapshot(after_sequence, limit)
        .await;
    Json(snapshot).into_response()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CanonicalDecimalError {
    NonCanonical,
    OutOfRange,
}

fn parse_canonical_u64(value: &str) -> Result<u64, CanonicalDecimalError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(CanonicalDecimalError::NonCanonical);
    }
    value.parse().map_err(|_| CanonicalDecimalError::OutOfRange)
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(ErrorEnvelope {
            error: ErrorBody { code, message },
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_decimal_parser_rejects_ambiguous_forms() {
        assert_eq!(parse_canonical_u64("0"), Ok(0));
        assert_eq!(parse_canonical_u64("42"), Ok(42));
        assert_eq!(
            parse_canonical_u64("00"),
            Err(CanonicalDecimalError::NonCanonical)
        );
        assert_eq!(
            parse_canonical_u64("+1"),
            Err(CanonicalDecimalError::NonCanonical)
        );
        assert_eq!(
            parse_canonical_u64("18446744073709551616"),
            Err(CanonicalDecimalError::OutOfRange)
        );
    }
}
