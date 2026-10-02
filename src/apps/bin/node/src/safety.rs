//! One canonical diagnostic artifact on an actual engine fault, never a journal.

use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use consensus_api::{PROTOCOL_SAFETY_EVIDENCE_HASH_DOMAIN, ProtocolSafetyEvidence};
use types::Validate;

pub(crate) fn write_evidence(
    directory: &Path,
    evidence: &ProtocolSafetyEvidence,
) -> Result<PathBuf> {
    evidence.validate()?;
    let bytes = types::strict_encode(evidence)?;
    let digest = crypto::domain_hash(PROTOCOL_SAFETY_EVIDENCE_HASH_DOMAIN, &bytes)?;
    let path = directory.join(format!(
        "protocol-safety-evidence-{}.borsh",
        hex::encode(digest.as_bytes())
    ));
    std::fs::create_dir_all(directory)?;
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            file.write_all(&bytes)
                .context("write protocol safety evidence")?;
            file.sync_all().context("flush protocol safety evidence")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing = Vec::new();
            std::fs::File::open(&path)?
                .take(bytes.len() as u64 + 1)
                .read_to_end(&mut existing)?;
            ensure!(
                existing == bytes,
                "existing safety evidence artifact differs; refusing overwrite"
            );
        }
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_round_trips_canonical_evidence_and_never_overwrites_other_bytes() {
        let evidence = ProtocolSafetyEvidence {
            chain_id: types::ChainId([1; 32]),
            genesis_hash: types::Hash32([2; 32]),
            protocol_id: types::ProtocolId(1),
            epoch: types::Epoch(0),
            membership_hash: types::Hash32([3; 32]),
            evidence_kind: 1,
            canonical_evidence_bytes: vec![4; 128],
        };
        let directory = tempfile::tempdir().unwrap();
        let path = write_evidence(directory.path(), &evidence).unwrap();
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(
            borsh::from_slice::<ProtocolSafetyEvidence>(&saved).unwrap(),
            evidence
        );
        assert_eq!(write_evidence(directory.path(), &evidence).unwrap(), path);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        std::fs::write(&path, b"existing artifact").unwrap();
        assert!(write_evidence(directory.path(), &evidence).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"existing artifact");
    }
}
