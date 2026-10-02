//! Trust-anchored GUPPY command-line application.

#![forbid(unsafe_code)]

mod chain_graph;
mod cli;
mod commands;
mod files;
mod graph;
mod identity;
mod logging;
mod model;
mod output;
mod transport;

use anyhow::{Context, Result};
use clap::Parser;
use cli::{ChainCommand, Cli, Command, NodeCommand};
#[cfg(test)]
use cli::{ChainGraphQuery, SubmitTransfer, TxCommand};
use client_sdk::ClientSafetyMode;
use commands::{account, admin, keygen, transaction};
#[cfg(test)]
use commands::{
    query_transaction, submission_request, submit_to_nodes, validate_submission_response,
    wait_for_transaction,
};
#[cfg(test)]
use files::parse_fixed;
use files::{parse_hex_32, required_trust};
use identity::verify_node_identity;
use output::emit;
use reqwest::{Client, Method};
#[cfg(test)]
use std::path::PathBuf;
use std::{sync::Arc, time::Duration};
use transport::{endpoint, request_json};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CONCURRENT_NODE_REQUESTS: usize = 16;

/// Parses command-line arguments, executes the selected operation, and emits its result.
///
/// # Errors
///
/// Returns an error when arguments reference invalid local data, trust validation fails,
/// a remote request fails, or the command result cannot be serialized.
pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    logging::initialize(cli.genesis.as_deref())?;
    let mode = if cli.unsafe_single_node {
        ClientSafetyMode::UnsafeSingleNode
    } else {
        ClientSafetyMode::Verified
    };
    let client = build_http_client_with_timeouts(HTTP_CONNECT_TIMEOUT, HTTP_REQUEST_TIMEOUT)?;

    let output = match cli.command {
        Command::Account { command } => account(command)?,
        Command::Keygen { command } => keygen(command)?,
        Command::Tx { command } => {
            transaction(command, cli.genesis.as_ref(), mode, &client).await?
        }
        Command::Balance(query) => {
            let trust = required_trust(cli.genesis.as_ref())?;
            verify_node_identity(&client, &query.node, &trust).await?;
            request_json(
                &client,
                Method::GET,
                &endpoint(
                    &query.node,
                    &format!("/accounts/{}", parse_hex_32(&query.address)?),
                ),
                None,
            )
            .await?
        }
        Command::Node { command } => match command {
            NodeCommand::Status(query) => {
                let trust = required_trust(cli.genesis.as_ref())?;
                let identity = verify_node_identity(&client, &query.node, &trust).await?;
                serde_json::to_value(identity)?
            }
        },
        Command::Chain { command } => match command {
            ChainCommand::Graph(query) => {
                let trust = Arc::new(required_trust(cli.genesis.as_ref())?);
                let output = chain_graph::query_chain_graph(
                    &client,
                    &trust,
                    &query.node,
                    &query.format,
                    query.limit,
                )
                .await?;
                output.emit(cli.json)?;
                return Ok(());
            }
        },
        Command::Admin { command } => {
            let trust = required_trust(cli.genesis.as_ref())?;
            admin(command, &client, &trust).await?
        }
    };

    emit(&output, cli.json)?;
    Ok(())
}

fn build_http_client_with_timeouts(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client> {
    ensure_crypto_provider()?;
    Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .build()
        .context("build HTTP client")
}

fn ensure_crypto_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    rustls::crypto::CryptoProvider::get_default().context("install Ring crypto provider")?;
    Ok(())
}

#[cfg(test)]
mod tests;
