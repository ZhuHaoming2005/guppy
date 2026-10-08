//! Lightweight GUPPY node composition root.

#![forbid(unsafe_code)]

mod config;
mod genesis;
mod logging;
#[cfg(feature = "benchmark")]
mod performance;
mod safety;
mod service;
mod threshold_setup;
mod timing;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Args as ClapArgs, Parser};
use config::LoadedConfig;
use dataplane::config::{MAX_TRANSACTION_BATCH_ITEMS, NodeRunMode};
use genesis::{HumanGenesisFormat, finalize_human_genesis, parse_human_genesis};
use node_api::ApiLimits;
use service::DataPlaneService;

const MAX_HUMAN_GENESIS_BYTES: u64 = 64 * 1024 * 1024;
const HTTP_BATCH_PREFIX: &str = r#"{"transactions":["#;
const HTTP_BATCH_SUFFIX: &str = "]}";
const HTTP_TRANSACTION_PREFIX: &str = r#"{"transaction_borsh":""#;
const HTTP_TRANSACTION_SUFFIX: &str = r#""}"#;
const HTTP_ITEM_SEPARATOR: &str = ",";
const HTTP_JSON_BASE_SLACK_BYTES: usize = 1_024;
const HTTP_JSON_SLACK_BYTES_PER_ITEM: usize = 16;
const API_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

fn max_http_batch_request_bytes(
    max_batch_items: usize,
    max_transaction_bytes: usize,
) -> Result<usize> {
    ensure!(
        max_batch_items > 0,
        "HTTP batch item bound must be positive"
    );
    ensure!(
        max_transaction_bytes > 0,
        "HTTP transaction byte bound must be positive"
    );

    let encoded_transaction_bytes = max_transaction_bytes
        .checked_mul(2)
        .context("HTTP transaction hex byte bound overflow")?;
    let item_bytes = HTTP_TRANSACTION_PREFIX
        .len()
        .checked_add(encoded_transaction_bytes)
        .and_then(|bytes| bytes.checked_add(HTTP_TRANSACTION_SUFFIX.len()))
        .context("HTTP transaction envelope byte bound overflow")?;
    let items_bytes = max_batch_items
        .checked_mul(item_bytes)
        .context("HTTP batch item byte bound overflow")?;
    let separator_bytes = max_batch_items
        .checked_sub(1)
        .and_then(|separators| separators.checked_mul(HTTP_ITEM_SEPARATOR.len()))
        .context("HTTP batch separator byte bound overflow")?;

    let compact_bytes = HTTP_BATCH_PREFIX
        .len()
        .checked_add(items_bytes)
        .and_then(|bytes| bytes.checked_add(separator_bytes))
        .and_then(|bytes| bytes.checked_add(HTTP_BATCH_SUFFIX.len()))
        .context("HTTP batch request byte bound overflow")?;
    let framing_slack = max_batch_items
        .checked_mul(HTTP_JSON_SLACK_BYTES_PER_ITEM)
        .and_then(|bytes| bytes.checked_add(HTTP_JSON_BASE_SLACK_BYTES))
        .context("HTTP JSON framing slack overflow")?;
    compact_bytes
        .checked_add(framing_slack)
        .context("HTTP batch request byte bound overflow")
}

#[derive(Debug, Parser)]
#[command(about = "GUPPY lightweight batch data-plane node")]
#[cfg_attr(
    feature = "benchmark",
    command(after_help = "Benchmark metrics endpoint: /performance/samples")
)]
#[allow(clippy::struct_excessive_bools)] // Independent switches validated by clap.
struct Args {
    /// Generate an offline trusted-dealer threshold key set in a new directory.
    #[arg(long, requires_all = ["threshold_members", "threshold_quorum"], conflicts_with_all = ["config", "build_genesis", "list_protocols", "protocol_catalog", "check_config"])]
    generate_threshold_keys: Option<PathBuf>,
    #[arg(long, requires = "generate_threshold_keys")]
    threshold_members: Option<usize>,
    #[arg(long, requires = "generate_threshold_keys")]
    threshold_quorum: Option<usize>,

    /// Print protocol IDs compiled into this binary and exit.
    #[arg(long)]
    list_protocols: bool,

    /// Print compiled protocol manifests and experiment presets as JSON.
    #[arg(long, conflicts_with_all = ["config", "build_genesis", "list_protocols"])]
    protocol_catalog: bool,

    /// Strict local TOML configuration.
    #[arg(long)]
    config: Option<PathBuf>,

    #[cfg(not(feature = "performance"))]
    #[command(flatten)]
    debug_mode: DebugModeArgs,

    #[cfg(feature = "performance")]
    #[command(flatten)]
    performance_mode: PerformanceModeArgs,

    /// Validate startup inputs without opening storage or listeners.
    #[arg(long, requires = "config")]
    check_config: bool,

    /// Strict human JSON/TOML genesis document to canonicalize.
    #[arg(
        long,
        value_name = "HUMAN_GENESIS",
        requires = "genesis_output",
        conflicts_with_all = ["list_protocols", "config", "check_config"]
    )]
    build_genesis: Option<PathBuf>,

    /// New canonical Borsh file; existing files are never overwritten.
    #[arg(long, value_name = "CANONICAL_BORSH", requires = "build_genesis")]
    genesis_output: Option<PathBuf>,
}

#[derive(Debug, ClapArgs)]
#[cfg(not(feature = "performance"))]
struct DebugModeArgs {
    /// Use process-local state and ordinary diagnostics.
    #[arg(
        long,
        requires = "config",
        conflicts_with_all = ["list_protocols", "build_genesis", "check_config"]
    )]
    debug: bool,

    /// Arm one 500 ms first-session window that ACKs but drops protocol ingress.
    #[arg(long, requires = "debug")]
    ignore_reconnect_messages: bool,
}

#[derive(Debug, ClapArgs)]
#[cfg(feature = "performance")]
struct PerformanceModeArgs {
    /// Use process-local state with benchmark storage settings.
    #[arg(
        long,
        requires = "config",
        conflicts_with_all = ["list_protocols", "build_genesis", "check_config"]
    )]
    performance: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(directory) = &args.generate_threshold_keys {
        return threshold_setup::generate(
            directory,
            args.threshold_members.unwrap(),
            args.threshold_quorum.unwrap(),
        );
    }
    let run_mode = selected_mode(&args);
    if args.protocol_catalog {
        let catalog = consensus_registry::compiled_registrations()
            .iter()
            .map(|registration| {
                Ok(serde_json::json!({
                    "manifest": serde_json::from_str::<serde_json::Value>(registration.manifest_json)?,
                    "engine": registration.create_factory.is_some(),
                    "experiment": registration.experiment_json
                        .map(serde_json::from_str::<serde_json::Value>).transpose()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        println!("{}", serde_json::to_string(&catalog)?);
        return Ok(());
    }
    if args.list_protocols {
        for protocol_id in consensus_registry::compiled_engine_protocol_ids() {
            println!("{protocol_id}");
        }
        return Ok(());
    }
    if let Some(input) = args.build_genesis.as_deref() {
        build_genesis(
            input,
            args.genesis_output
                .as_deref()
                .context("--genesis-output is required")?,
        )?;
        return Ok(());
    }

    let config_path = args
        .config
        .as_deref()
        .context("--config <node.toml> is required")?;
    let mut loaded = LoadedConfig::load(config_path, run_mode.memory_only())?;
    loaded.finalize_catalogs()?;
    let protocol = loaded.genesis.manifest.protocol_id.0;
    consensus_registry::require_engine_compiled(protocol)?;
    let mut identity_factory = consensus_registry::create_protocol_factory(
        types::NodeId(loaded.raw.node_id),
        loaded.genesis.as_ref().clone(),
    )?;
    if let Some(share) = &loaded.threshold_share {
        identity_factory.bind_threshold_share(share.clone())?;
    }
    identity_factory.validate_local_identity()?;
    if args.check_config {
        println!(
            "VALID node_id={} mode={:?} protocol={} genesis_hash={} data_dir={}",
            loaded.raw.node_id,
            loaded.raw.mode,
            protocol,
            hex::encode(loaded.genesis_hash.0),
            loaded.data_dir.display(),
        );
        return Ok(());
    }
    #[cfg(feature = "performance")]
    ensure!(
        run_mode == NodeRunMode::Performance,
        "a performance build must be started with --performance"
    );
    let log_base = config_path.parent().unwrap_or_else(|| Path::new("."));
    let _logging = logging::initialize(&log_base.join("logs"), run_mode)?;

    #[cfg(not(feature = "performance"))]
    let ignore_reconnect_messages = args.debug_mode.ignore_reconnect_messages;
    #[cfg(feature = "performance")]
    let ignore_reconnect_messages = false;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(workers) = loaded.raw.resources.runtime_workers {
        runtime.worker_threads(workers.get());
    }
    runtime
        .enable_all()
        .build()?
        .block_on(run_node(ignore_reconnect_messages, run_mode, loaded))
}

async fn run_node(
    ignore_reconnect_messages: bool,
    run_mode: NodeRunMode,
    loaded: LoadedConfig,
) -> Result<()> {
    let limits = &loaded.genesis.genesis.consensus_critical_limits;
    let max_batch_items = usize::try_from(MAX_TRANSACTION_BATCH_ITEMS)?
        .min(usize::try_from(
            loaded.raw.resources.max_pending_transactions,
        )?)
        .max(1);
    let max_transaction_bytes = usize::try_from(limits.max_tx_bytes)?;
    let max_request_bytes = max_http_batch_request_bytes(max_batch_items, max_transaction_bytes)?;
    let max_chain_items = usize::try_from(loaded.raw.resources.max_chain_items)?;
    let api_limits = ApiLimits {
        max_concurrent_requests: usize::try_from(loaded.raw.resources.api_concurrency_limit)?,
        max_batch_items,
        max_transaction_bytes,
        max_request_bytes,
        default_chain_items: max_chain_items.min(128),
        max_chain_items,
    };
    let service = Arc::new(
        DataPlaneService::open(
            loaded.raw.node_id,
            run_mode,
            Arc::clone(&loaded.genesis),
            loaded.genesis_hash,
            Arc::clone(&loaded.signing_key),
            Arc::clone(&loaded.agreement_secret),
            loaded.threshold_share,
            &loaded.data_dir,
            &loaded.raw.resources,
            loaded.absolute_timing,
            loaded.p2p,
            loaded.raw.development.allow_lifecycle_management,
            ignore_reconnect_messages,
        )
        .await?,
    );
    let listener = tokio::net::TcpListener::bind(loaded.raw.public_listen)
        .await
        .with_context(|| format!("bind public API {}", loaded.raw.public_listen))?;
    let admin_listener = if let Some(address) = loaded.raw.admin_listen {
        Some(
            tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("bind admin API {address}"))?,
        )
    } else {
        None
    };
    tracing::info!(
        node_id = loaded.raw.node_id,
        protocol = loaded.genesis.manifest.protocol_id.0,
        mode = run_mode.label(),
        address = %loaded.raw.public_listen,
        "GUPPY lightweight node started"
    );
    let public_router = node_api::public_router(Arc::clone(&service), api_limits);
    #[cfg(feature = "benchmark")]
    let public_router = public_router.merge(performance::router(Arc::clone(&service)));
    let public = axum::serve(listener, public_router)
        .with_graceful_shutdown(termination_signal(Arc::clone(&service), true));
    let public_service = Arc::clone(&service);
    let public = tokio::spawn(async move {
        let result = public.await.context("serve public node API");
        public_service.shutdown().await;
        result
    });
    let result = if let Some(admin_listener) = admin_listener {
        let admin = axum::serve(
            admin_listener,
            node_api::admin_router(Arc::clone(&service), api_limits),
        )
        .with_graceful_shutdown(termination_signal(Arc::clone(&service), false));
        let admin_service = Arc::clone(&service);
        let admin = tokio::spawn(async move {
            let result = admin.await.context("serve admin node API");
            admin_service.shutdown().await;
            result
        });
        service.wait_for_shutdown().await;
        let (public, admin) = tokio::join!(
            drain_api_server(public, "public", API_DRAIN_TIMEOUT),
            drain_api_server(admin, "admin", API_DRAIN_TIMEOUT),
        );
        public?;
        admin
    } else {
        service.wait_for_shutdown().await;
        drain_api_server(public, "public", API_DRAIN_TIMEOUT).await
    };
    result?;
    ensure!(!service.has_failed(), "validator runtime failed closed");
    Ok(())
}

async fn drain_api_server(
    mut server: tokio::task::JoinHandle<Result<()>>,
    name: &'static str,
    timeout: Duration,
) -> Result<()> {
    if let Ok(joined) = tokio::time::timeout(timeout, &mut server).await {
        return joined.with_context(|| format!("join {name} node API"))?;
    }
    server.abort();
    let _ = server.await;
    anyhow::bail!("{name} node API drain exceeded the {timeout:?} deadline")
}

async fn termination_signal(service: Arc<DataPlaneService>, listen_for_ctrl_c: bool) {
    if listen_for_ctrl_c {
        tokio::select! {
            () = service.wait_for_shutdown() => {}
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    tracing::error!(%error, "failed to listen for process shutdown signal");
                }
                service.shutdown().await;
            }
        }
    } else {
        service.wait_for_shutdown().await;
    }
}

#[cfg(not(feature = "performance"))]
fn selected_mode(args: &Args) -> NodeRunMode {
    if args.debug_mode.debug {
        NodeRunMode::Debug
    } else {
        NodeRunMode::Default
    }
}

#[cfg(feature = "performance")]
fn selected_mode(args: &Args) -> NodeRunMode {
    if args.performance_mode.performance {
        NodeRunMode::Performance
    } else {
        NodeRunMode::Default
    }
}

fn build_genesis(input: &Path, output: &Path) -> Result<()> {
    let metadata = fs::metadata(input)
        .with_context(|| format!("inspect human genesis {}", input.display()))?;
    ensure!(metadata.is_file(), "human genesis must be a regular file");
    ensure!(
        metadata.len() <= MAX_HUMAN_GENESIS_BYTES,
        "human genesis exceeds the startup bundle limit"
    );
    let format = match input.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("json") => HumanGenesisFormat::Json,
        Some(extension) if extension.eq_ignore_ascii_case("toml") => HumanGenesisFormat::Toml,
        _ => anyhow::bail!("human genesis input extension must be .json or .toml"),
    };
    let document = fs::read(input)?;
    let projection = parse_human_genesis(&document, format)?;
    let (payload, proofs) = consensus_registry::derive_genesis_catalog_hashes(&projection.context)?;
    let bundle = finalize_human_genesis(projection, payload, proofs)?;
    let _ = consensus_registry::create_verifier_bundle(bundle.context.clone())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .with_context(|| format!("create canonical genesis {}", output.display()))?;
    file.write_all(&bundle.canonical_borsh)?;
    file.sync_all()?;
    println!(
        "BUILT genesis_hash={} protocol={} members={} accounts={} bytes={} output={}",
        hex::encode(bundle.genesis_hash.0),
        bundle.context.manifest.protocol_id.0,
        bundle.context.committee.members.len(),
        bundle.context.genesis.initial_accounts.len(),
        bundle.canonical_borsh.len(),
        output.display(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn unsupported_recovery_startup_is_rejected() {
        assert!(
            Args::try_parse_from(["guppy-node", "--config", "node.toml", "--start-in-recovery"])
                .is_err()
        );
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn compact_batch_body(item_count: usize, transaction_bytes: usize) -> String {
        let encoded_transaction = "00".repeat(transaction_bytes);
        let mut body = String::new();
        body.push_str(HTTP_BATCH_PREFIX);
        for index in 0..item_count {
            if index > 0 {
                body.push_str(HTTP_ITEM_SEPARATOR);
            }
            body.push_str(HTTP_TRANSACTION_PREFIX);
            body.push_str(&encoded_transaction);
            body.push_str(HTTP_TRANSACTION_SUFFIX);
        }
        body.push_str(HTTP_BATCH_SUFFIX);
        body
    }

    #[test]
    fn run_modes_keep_the_three_storage_boundaries() {
        assert!(!NodeRunMode::Default.memory_only());
        assert!(!NodeRunMode::Default.is_debug());
        #[cfg(not(feature = "performance"))]
        {
            assert!(NodeRunMode::Debug.memory_only());
            assert!(NodeRunMode::Debug.is_debug());
        }
        #[cfg(feature = "performance")]
        {
            assert!(NodeRunMode::Performance.memory_only());
            assert!(!NodeRunMode::Performance.is_debug());
            assert_eq!(NodeRunMode::Performance.label(), "PERFORMANCE");
        }
    }

    #[test]
    fn http_body_limit_covers_compact_batch_plus_bounded_json_framing() {
        let max_batch_items =
            usize::try_from(MAX_TRANSACTION_BATCH_ITEMS).expect("batch bound fits usize");
        let max_transaction_bytes = 17;
        let max_request_bytes =
            max_http_batch_request_bytes(max_batch_items, max_transaction_bytes)
                .expect("valid HTTP body bound");
        let body = compact_batch_body(max_batch_items, max_transaction_bytes);

        assert_eq!(
            max_request_bytes - body.len(),
            HTTP_JSON_BASE_SLACK_BYTES + max_batch_items * HTTP_JSON_SLACK_BYTES_PER_ITEM
        );
    }

    #[test]
    fn http_body_limit_accepts_whitespace_but_remains_finitely_bounded() {
        let max_batch_items =
            usize::try_from(MAX_TRANSACTION_BATCH_ITEMS).expect("batch bound fits usize");
        let max_transaction_bytes = 1;
        let max_request_bytes =
            max_http_batch_request_bytes(max_batch_items, max_transaction_bytes)
                .expect("valid HTTP body bound");

        let mut legal_with_whitespace = compact_batch_body(max_batch_items, max_transaction_bytes);
        legal_with_whitespace.push(' ');
        assert!(legal_with_whitespace.len() <= max_request_bytes);

        let mut excessive_whitespace = compact_batch_body(max_batch_items, max_transaction_bytes);
        excessive_whitespace.extend(std::iter::repeat_n(
            ' ',
            HTTP_JSON_BASE_SLACK_BYTES + max_batch_items * HTTP_JSON_SLACK_BYTES_PER_ITEM + 1,
        ));
        assert!(excessive_whitespace.len() > max_request_bytes);
    }

    #[test]
    fn http_body_limit_fails_closed_on_arithmetic_overflow() {
        assert!(max_http_batch_request_bytes(1, usize::MAX).is_err());
        assert!(max_http_batch_request_bytes(usize::MAX, 1).is_err());
    }

    #[tokio::test]
    async fn api_drain_timeout_aborts_and_joins_the_server_task() {
        let dropped = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn({
            let dropped = Arc::clone(&dropped);
            async move {
                let _drop = DropFlag(dropped);
                std::future::pending::<()>().await;
                Ok(())
            }
        });

        let error = drain_api_server(task, "test", Duration::from_millis(1))
            .await
            .expect_err("stalled API drain must time out");
        assert!(error.to_string().contains("drain exceeded"));
        assert!(dropped.load(Ordering::Acquire));
    }
}
