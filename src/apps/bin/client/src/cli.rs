//! Command-line syntax and argument models.

use clap::{Args as ClapArgs, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "GUPPY transaction and query client")]
pub(super) struct Cli {
    /// Out-of-band trusted canonical `GenesisContext` bundle.
    #[arg(long, global = true)]
    pub(super) genesis: Option<PathBuf>,
    /// Emit compact JSON rather than human-readable pretty JSON.
    #[arg(long, global = true)]
    pub(super) json: bool,
    /// Development-only: accept one valid receipt instead of f+1.
    #[arg(long, global = true)]
    pub(super) unsafe_single_node: bool,
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Account key management.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Build, sign, submit, and inspect transfers.
    Tx {
        #[command(subcommand)]
        command: TxCommand,
    },
    /// Query the latest finalized balance and nonce.
    Balance(QueryAddress),
    /// Query and trust-check node state.
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Query chain projections.
    Chain {
        #[command(subcommand)]
        command: ChainCommand,
    },
    /// Explicitly configured management operations.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Validator identity key generation.
    Keygen {
        #[command(subcommand)]
        command: KeygenCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum AccountCommand {
    Create(OutputPath),
    Import(ImportAccount),
    Show(InputPath),
}

#[derive(Debug, Subcommand)]
pub(super) enum TxCommand {
    Build(BuildTransfer),
    Sign(SignTransfer),
    Submit(SubmitTransfer),
    Status(TransactionQuery),
    Wait(WaitTransaction),
}

#[derive(Debug, Subcommand)]
pub(super) enum AdminCommand {
    Status(QueryNode),
    Sleep(AdminMutation),
    Wake(AdminMutation),
    Shutdown(AdminMutation),
}

#[derive(Debug, Subcommand)]
pub(super) enum KeygenCommand {
    Node(NodeKeygen),
}

#[derive(Debug, Subcommand)]
pub(super) enum NodeCommand {
    /// Query and trust-check node identity/status.
    Status(QueryNode),
}

#[derive(Debug, Subcommand)]
pub(super) enum ChainCommand {
    /// Query the optional chain-graph projection.
    Graph(ChainGraphQuery),
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct OutputPath {
    #[arg(long)]
    pub(super) output: PathBuf,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct InputPath {
    #[arg(long)]
    pub(super) key: PathBuf,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct ImportAccount {
    /// File containing exactly 64 lowercase hexadecimal seed characters.
    #[arg(long)]
    pub(super) seed_file: PathBuf,
    #[arg(long)]
    pub(super) output: PathBuf,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct BuildTransfer {
    #[arg(long)]
    pub(super) sender_key: PathBuf,
    #[arg(long)]
    pub(super) recipient: String,
    #[arg(long)]
    pub(super) amount: u128,
    #[arg(long)]
    pub(super) nonce: u64,
    #[arg(long)]
    pub(super) valid_until_height: u64,
    #[arg(long, default_value = "")]
    pub(super) memo: String,
    #[arg(long)]
    pub(super) output: PathBuf,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct SignTransfer {
    #[arg(long)]
    pub(super) key: PathBuf,
    #[arg(long)]
    pub(super) unsigned: PathBuf,
    #[arg(long)]
    pub(super) output: PathBuf,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct SubmitTransfer {
    /// Repeat to fan out the unchanged submission to multiple validators.
    #[arg(long, required = true, num_args = 1..)]
    pub(super) node: Vec<String>,
    /// Repeat to use the mixed-batch API while preserving item order and duplicates.
    #[arg(long, required = true, num_args = 1..)]
    pub(super) signed: Vec<PathBuf>,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct TransactionQuery {
    /// Repeat for independent replica endpoints; receipt sets are merged.
    #[arg(long, required = true, num_args = 1..)]
    pub(super) node: Vec<String>,
    #[arg(long)]
    pub(super) tx_id: String,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct WaitTransaction {
    #[command(flatten)]
    pub(super) query: TransactionQuery,
    #[arg(long, default_value_t = 30_000)]
    pub(super) timeout_ms: u64,
    #[arg(long, default_value_t = 250)]
    pub(super) poll_ms: u64,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct QueryAddress {
    #[arg(long)]
    pub(super) node: String,
    #[arg(long)]
    pub(super) address: String,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct QueryNode {
    #[arg(long)]
    pub(super) node: String,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct ChainGraphQuery {
    /// Repeat for independent replica endpoints; multiple graphs are merged as JSON.
    #[arg(long, required = true, num_args = 1..)]
    pub(super) node: Vec<String>,
    #[arg(long, default_value = "json", value_parser = ["json", "text", "dot"])]
    pub(super) format: String,
    #[arg(long, default_value_t = 256)]
    pub(super) limit: u32,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct AdminMutation {
    #[arg(long)]
    pub(super) node: String,
}

#[derive(Debug, Clone, ClapArgs)]
pub(super) struct NodeKeygen {
    #[arg(long)]
    pub(super) node_id: u32,
    #[arg(long)]
    pub(super) output: PathBuf,
}
