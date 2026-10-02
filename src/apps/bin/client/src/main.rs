//! GUPPY client process entry point.

#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    guppy_client::run().await
}
