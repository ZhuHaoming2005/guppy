//! Administrative command orchestration.

use crate::{
    cli::AdminCommand,
    identity::verify_node_identity,
    transport::{endpoint, request_json},
};
use anyhow::Result;
use client_sdk::TrustedGenesis;
use reqwest::{Client, Method};
use serde_json::Value;

pub(crate) async fn admin(
    command: AdminCommand,
    client: &Client,
    trust: &TrustedGenesis,
) -> Result<Value> {
    let (node, method, path) = match command {
        AdminCommand::Status(query) => (query.node, Method::GET, "/admin/lifecycle"),
        AdminCommand::Sleep(options) => (options.node, Method::POST, "/admin/lifecycle/sleep"),
        AdminCommand::Wake(options) => (options.node, Method::POST, "/admin/lifecycle/wake"),
        AdminCommand::Shutdown(options) => (options.node, Method::POST, "/admin/shutdown"),
    };
    verify_node_identity(client, &node, trust).await?;
    request_json(client, method, &endpoint(&node, path), None).await
}
