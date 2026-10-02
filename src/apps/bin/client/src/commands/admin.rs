//! Administrative command orchestration.

use crate::{
    cli::{AdminCommand, AdminMutation},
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
    match command {
        AdminCommand::Status(query) => {
            verify_node_identity(client, &query.node, trust).await?;
            request_json(
                client,
                Method::GET,
                &endpoint(&query.node, "/admin/lifecycle"),
                None,
            )
            .await
        }
        AdminCommand::Sleep(options) => {
            admin_mutation(client, trust, &options, "/admin/lifecycle/sleep").await
        }
        AdminCommand::Wake(options) => {
            admin_mutation(client, trust, &options, "/admin/lifecycle/wake").await
        }
        AdminCommand::Shutdown(options) => {
            admin_mutation(client, trust, &options, "/admin/shutdown").await
        }
    }
}

async fn admin_mutation(
    client: &Client,
    trust: &TrustedGenesis,
    options: &AdminMutation,
    path: &str,
) -> Result<Value> {
    verify_node_identity(client, &options.node, trust).await?;
    request_json(client, Method::POST, &endpoint(&options.node, path), None).await
}
