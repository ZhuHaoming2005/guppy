//! HTTP transport helpers with consistent error decoding.

use anyhow::{Context, Result, bail};
use reqwest::{Client, Method};
use serde::de::DeserializeOwned;
use serde_json::Value;

pub(super) const MAX_JSON_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

pub(super) async fn request_json(
    client: &Client,
    method: Method,
    url: &str,
    body: Option<Value>,
) -> Result<Value> {
    request_json_bounded(client, method, url, body, MAX_JSON_RESPONSE_BYTES).await
}

pub(super) async fn request_json_bounded(
    client: &Client,
    method: Method,
    url: &str,
    body: Option<Value>,
    max_response_bytes: usize,
) -> Result<Value> {
    let bytes = request_bytes_bounded(client, method, url, body, max_response_bytes).await?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse JSON response from {url}"))
}

pub(super) async fn request_typed_json_bounded<T: DeserializeOwned>(
    client: &Client,
    method: Method,
    url: &str,
    max_response_bytes: usize,
) -> Result<(T, usize)> {
    let bytes = request_bytes_bounded(client, method, url, None, max_response_bytes).await?;
    let response_len = bytes.len();
    let value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse typed JSON response from {url}"))?;
    Ok((value, response_len))
}

async fn request_bytes_bounded(
    client: &Client,
    method: Method,
    url: &str,
    body: Option<Value>,
    max_response_bytes: usize,
) -> Result<Vec<u8>> {
    if max_response_bytes == 0 {
        bail!("JSON response byte limit must be positive");
    }
    let mut request = client.request(method, url);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let mut response = request
        .send()
        .await
        .with_context(|| format!("request {url}"))?;
    let status = response.status();
    if response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .is_some_and(|length| length > max_response_bytes)
    {
        bail!("{url} response exceeds the {max_response_bytes}-byte limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let next_len = bytes
            .len()
            .checked_add(chunk.len())
            .context("JSON response length overflow")?;
        if next_len > max_response_bytes {
            bail!("{url} response exceeds the {max_response_bytes}-byte limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let value: Value = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "{url} returned non-JSON status {status}: {}",
                String::from_utf8_lossy(&bytes)
            )
        })?;
        bail!("{url} returned {status}: {value}");
    }
    Ok(bytes)
}

pub(super) fn endpoint(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}
