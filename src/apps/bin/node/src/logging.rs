//! Lightweight diagnostic logging; log files are never runtime state.

use std::{io, path::Path};

use anyhow::{Context, Result};
use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};

use crate::NodeRunMode;

const QUEUE_RECORDS: usize = 1024;

fn writer(sink: impl io::Write + Send + 'static, name: &str) -> (NonBlocking, WorkerGuard) {
    NonBlockingBuilder::default()
        .buffered_lines_limit(QUEUE_RECORDS)
        .lossy(true)
        .thread_name(name)
        .finish(sink)
}

const DEFAULT_FILE_FILTER: &str = "info,consensus_console=off";
#[cfg(not(feature = "performance"))]
const DEBUG_FILE_FILTER: &str = "info,debug_diagnostics=debug,consensus_console=info,consensus=debug,guppy_node=debug,runtime_host=debug,runtime_transport=debug,execution=debug,dataplane=debug,store=debug";

fn file_filter(mode: NodeRunMode) -> &'static str {
    match mode {
        #[cfg(not(feature = "performance"))]
        NodeRunMode::Debug => DEBUG_FILE_FILTER,
        _ => DEFAULT_FILE_FILTER,
    }
}

pub(crate) fn initialize(log_dir: &Path, mode: NodeRunMode) -> Result<Vec<WorkerGuard>> {
    #[cfg(feature = "performance")]
    if mode == NodeRunMode::Performance {
        use tracing_subscriber::{
            Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _,
        };
        let (errors, guard) = writer(io::stderr(), "log-performance");
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(errors)
                    .with_ansi(false)
                    .with_target(true)
                    .with_filter(tracing_subscriber::filter::LevelFilter::ERROR),
            )
            .try_init()
            .map_err(|error| {
                anyhow::anyhow!("initialize performance diagnostic logging: {error}")
            })?;
        return Ok(vec![guard]);
    }

    let console_default = match mode {
        NodeRunMode::Default => "off,guppy_node=info,dataplane=info,ledger_console=info",
        #[cfg(not(feature = "performance"))]
        NodeRunMode::Debug => {
            "off,consensus_console=info,ledger_console=info,debug_diagnostics=debug"
        }
        #[cfg(feature = "performance")]
        NodeRunMode::Performance => "off",
    };
    let (console_writer, console_guard) = writer(io::stderr(), "log-console");
    let file = app_logging::open_file(log_dir, "node")?;
    let (file_writer, file_guard) = writer(file, "log-file");
    app_logging::initialize(
        console_writer,
        Some(file_writer),
        app_logging::filter("GUPPY_CONSOLE_LOG", console_default),
        app_logging::filter("GUPPY_FILE_LOG", file_filter(mode)),
        false,
    )
    .context("initialize node diagnostic logging")?;
    Ok(vec![console_guard, file_guard])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tracing_subscriber::{EnvFilter, Layer as _, layer::SubscriberExt as _};

    #[cfg(feature = "performance")]
    #[test]
    fn performance_logs_errors_without_progress_or_files() {
        const CHILD: &str = "GUPPY_TEST_PERFORMANCE_ERROR_LOGGING";
        if std::env::var_os(CHILD).is_some() {
            let directory = tempfile::tempdir().unwrap();
            let guards = initialize(directory.path(), NodeRunMode::Performance).unwrap();
            tracing::info!("performance progress sentinel");
            tracing::warn!("performance warning sentinel");
            tracing::debug!(target: "debug_diagnostics", "slot diagnostic sentinel");
            let error = anyhow::anyhow!("root failure sentinel").context("worker context sentinel");
            tracing::error!(lane = "delivery", ?error, "performance fatal sentinel");
            assert_eq!(guards.len(), 1);
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logging::tests::performance_logs_errors_without_progress_or_files",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        for expected in [
            "performance fatal sentinel",
            "root failure sentinel",
            "worker context sentinel",
            "delivery",
        ] {
            assert!(stderr.contains(expected), "{stderr}");
        }
        assert!(!stderr.contains("performance progress sentinel"));
        assert!(!stderr.contains("performance warning sentinel"));
        assert!(!stderr.contains("slot diagnostic sentinel"));
    }

    #[test]
    fn file_filter_preserves_mode_specific_diagnostics() {
        check_file_filter(NodeRunMode::Default, false);
        #[cfg(not(feature = "performance"))]
        check_file_filter(NodeRunMode::Debug, true);
    }

    fn check_file_filter(mode: NodeRunMode, verbose: bool) {
        let output = tempfile::NamedTempFile::new().unwrap();
        let (writer, guard) = writer(output.reopen().unwrap(), "log-filter-test");
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer)
                .with_filter(EnvFilter::new(file_filter(mode))),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "consensus_console", "Guppy node 1 broadcast PROPOSE (view=-, slot=1)");
            tracing::info!(target: "dataplane::runtime", node = 1, "proposal construction completed");
            tracing::debug!(target: "runtime_host", "verbose host turn");
            tracing::debug!(target: "dataplane::runtime", "verbose runtime turn");
            tracing::debug!(target: "dataplane::peers", "verbose peer session");
            tracing::debug!(target: "debug_diagnostics", "slot diagnostic sentinel");
            tracing::info!(target: "dataplane::runtime", "logging shutdown marker");
        });
        drop(guard);
        let text = fs::read_to_string(output.path()).unwrap();
        assert_eq!(text.contains("broadcast PROPOSE (view=-, slot=1)"), verbose);
        assert_eq!(text.contains("verbose host turn"), verbose);
        assert_eq!(text.contains("verbose runtime turn"), verbose);
        assert_eq!(text.contains("verbose peer session"), verbose);
        assert_eq!(text.contains("slot diagnostic sentinel"), verbose);
        assert!(text.contains("proposal construction completed"));
        assert!(text.ends_with("logging shutdown marker\n"));
    }

    #[test]
    fn blocked_sink_drops_logs_without_blocking_another_sink() {
        use std::{io::Write as _, sync::mpsc, thread, time::Duration};

        struct Blocked {
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }

        impl io::Write for Blocked {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.entered.send(()).unwrap();
                let _ = self.release.recv();
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (entered, blocked) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (mut slow, slow_guard) = writer(
            Blocked {
                entered,
                release: wait,
            },
            "log-blocked-test",
        );
        let dropped = slow.error_counter();
        slow.write_all(b"first\n").unwrap();
        blocked.recv_timeout(Duration::from_secs(5)).unwrap();

        let output = tempfile::NamedTempFile::new().unwrap();
        let (fast, fast_guard) = writer(output.reopen().unwrap(), "log-independent-test");
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(slow))
            .with(tracing_subscriber::fmt::layer().with_writer(fast));
        let (sent, completed) = mpsc::channel();
        let producer = thread::spawn(move || {
            tracing::subscriber::with_default(subscriber, || {
                for index in 0..QUEUE_RECORDS + 8 {
                    tracing::info!(index, "consensus progress");
                }
            });
            sent.send(()).unwrap();
        });
        let nonblocking = completed.recv_timeout(Duration::from_secs(5));
        drop(fast_guard);
        let independent = fs::read_to_string(output.path())
            .unwrap()
            .contains("consensus progress");
        let lost = dropped.dropped_lines();
        drop(release);
        producer.join().unwrap();
        drop(slow_guard);

        assert!(nonblocking.is_ok(), "tracing waited for blocked output");
        assert!(independent, "console blocked the file sink");
        assert!(lost > 0, "full console queue did not report dropped logs");
    }
}
