//! Shared diagnostic output setup for the node and client executables.
#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    path::Path,
};
use tracing_subscriber::{
    EnvFilter, Layer as _, fmt::MakeWriter, layer::SubscriberExt as _, util::SubscriberInitExt as _,
};

/// Opens the application's append-only diagnostic file.
///
/// # Errors
/// Returns an error if the directory or file cannot be opened.
pub fn open_file(directory: &Path, application: &str) -> Result<File> {
    fs::create_dir_all(directory)
        .with_context(|| format!("create {application} log directory {}", directory.display()))?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join(format!("{application}.log")))
        .with_context(|| format!("open {application} log file under {}", directory.display()))
}

/// Reads an output filter, falling back to the application default.
#[must_use]
pub fn filter(variable: &str, default: &str) -> EnvFilter {
    EnvFilter::try_from_env(variable).unwrap_or_else(|_| EnvFilter::new(default))
}

/// Installs independently filtered console and optional file outputs.
/// Writers and their lifetimes remain owned by the application.
///
/// # Errors
/// Returns an error if a global subscriber has already been installed.
pub fn initialize<C, F>(
    console: C,
    file: Option<F>,
    console_filter: EnvFilter,
    file_filter: EnvFilter,
    console_level: bool,
) -> Result<()>
where
    C: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    F: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .compact()
                .with_level(console_level)
                .with_target(false)
                .with_writer(console)
                .with_filter(console_filter),
        )
        .with(file.map(|writer| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(true)
                .with_writer(writer)
                .with_filter(file_filter)
        }))
        .try_init()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn outputs_have_independent_filters_and_files_are_appended() {
        let directory = tempfile::tempdir().unwrap();
        let console_path = directory.path().join("console.log");
        let file_path = directory.path().join("file.log");
        fs::write(&file_path, "existing diagnostic\n").unwrap();
        initialize(
            Mutex::new(open_file(directory.path(), "console").unwrap()),
            Some(Mutex::new(open_file(directory.path(), "file").unwrap())),
            EnvFilter::new("off,console_test=info"),
            EnvFilter::new("off,file_test=debug"),
            false,
        )
        .unwrap();
        tracing::info!(target: "console_test", "console message");
        tracing::debug!(target: "console_test", "filtered message");
        tracing::debug!(target: "file_test", "file message");
        let console = fs::read_to_string(console_path).unwrap();
        let file = fs::read_to_string(file_path).unwrap();
        assert!(console.contains("console message"));
        assert!(!console.contains("file message"));
        assert!(!console.contains("filtered message"));
        assert!(file.starts_with("existing diagnostic\n"));
        assert!(file.contains("file message"));
        assert!(!file.contains("console message"));
    }
}
