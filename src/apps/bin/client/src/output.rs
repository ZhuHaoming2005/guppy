//! Stable command-result presentation.

use anyhow::Result;
use client_sdk::ClientAcceptanceResult;
use serde::Serialize;
use serde_json::{Value, json};

pub(super) fn acceptance_json(result: &ClientAcceptanceResult) -> Value {
    match result {
        ClientAcceptanceResult::Pending {
            distinct_valid_signers,
            required,
        } => json!({
            "state": "PENDING",
            "distinct_valid_signers": distinct_valid_signers,
            "required": required,
        }),
        ClientAcceptanceResult::Accepted {
            receipt_match_digest,
            distinct_signers,
        } => json!({
            "state": "ACCEPTED",
            "receipt_match_digest": hex::encode(receipt_match_digest.0),
            "distinct_signers": distinct_signers,
        }),
        ClientAcceptanceResult::Rejected { reason } => json!({
            "state": "REJECTED",
            "reason": reason,
        }),
    }
}

pub(super) fn emit(value: &Value, compact: bool) -> Result<()> {
    if !compact && let Some(text) = value.as_str() {
        print!("{text}");
    } else if compact {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

pub(super) fn emit_serializable(value: &impl Serialize, compact: bool) -> Result<()> {
    if compact {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

pub(super) fn emit_text(text: &str, compact: bool) -> Result<()> {
    if compact {
        println!("{}", serde_json::to_string(text)?);
    } else {
        print!("{text}");
    }
    Ok(())
}
