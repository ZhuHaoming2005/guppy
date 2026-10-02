use std::{path::Path, sync::Mutex};

use anyhow::{Context, Result};

pub(crate) fn initialize(genesis: Option<&Path>) -> Result<()> {
    let base = genesis
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let log_dir = base.join("logs");
    let file = match app_logging::open_file(&log_dir, "client") {
        Ok(file) => Some(file),
        Err(error) => {
            eprintln!("warning: {error:#}; continuing with stderr logging only");
            None
        }
    };
    app_logging::initialize(
        std::io::stderr,
        file.map(Mutex::new),
        app_logging::filter("GUPPY_CLIENT_CONSOLE_LOG", "warn"),
        app_logging::filter(
            "GUPPY_CLIENT_FILE_LOG",
            "warn,guppy_client=debug,client_sdk=debug",
        ),
        true,
    )
    .context("initialize client logging")
}
