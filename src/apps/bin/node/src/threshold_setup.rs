//! Offline trusted dealer for local experiments, independent of protocol IDs.

use anyhow::{Result, ensure};
use std::{fs, io::Write, path::Path};

pub(crate) fn generate(directory: &Path, members: usize, quorum: usize) -> Result<()> {
    ensure!(
        members <= 10_000,
        "threshold setup supports at most 10000 members"
    );
    let (public, shares) = crypto::generate_threshold_keys(members, quorum)?;
    fs::create_dir(directory)?;
    write_new(
        &directory.join("public.json"),
        &serde_json::to_vec_pretty(&serde_json::json!({
            "members": members, "quorum": quorum, "threshold_public_keys": hex::encode(public),
        }))?,
    )?;
    for (index, share) in shares.iter().enumerate() {
        write_new(
            &directory.join(format!("share-{index}.hex")),
            hex::encode(share.to_bytes()).as_bytes(),
        )?;
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
