use borsh::{BorshSerialize, to_vec};
use crypto::{CryptoError, domain_hash, execution_snapshot_manifest_id, hash_borsh};
use std::{
    cell::Cell,
    io::{self, Write},
    sync::Arc,
};
use types::{
    ActionObjectRef, Address32, Balance, BlockId, BootId, CanonicalActionBody, ChainId,
    ExecutionSnapshotManifest, Hash32, NodeId, Nonce, StateSnapshotAccount, strict_encode,
};

fn assert_matches_materialized<T: BorshSerialize>(domain: &str, value: &T) {
    let canonical = to_vec(value).unwrap();
    assert_eq!(
        hash_borsh(domain, value).unwrap(),
        domain_hash(domain, &canonical).unwrap()
    );
}

#[test]
fn tuples_and_nested_shared_payloads_match_materialized_hashes() {
    assert_matches_materialized("test/empty", &());
    assert_matches_materialized("test/tuple", &(0_u8, u128::MAX, None::<u64>));
    for size in [0, 1, 55, 56, 63, 64, 65, 255, 256, 1023, 1024, 1025, 65_536] {
        let payload: Arc<[u8]> = vec![0xa5; size].into();
        let nested = vec![
            (7_u64, Some(vec![Arc::clone(&payload), Arc::from([])])),
            (u64::MAX, None),
        ];
        assert_matches_materialized("test/nested", &("payload", nested));

        let body = CanonicalActionBody::SendPeer {
            recipient: NodeId(2),
            message_id: Hash32([3; 32]),
            message_core_borsh: Arc::from([4_u8; 33]),
            payload_borsh: payload,
            auth_kind: 1,
        };
        let intent = (1_u8, Vec::<ActionObjectRef>::new(), body);
        assert_matches_materialized(
            "runtime/host-action",
            &(NodeId(1), BootId([5; 32]), 6_u64, 7_u64, 8_u32, intent),
        );
    }
}

#[test]
fn execution_snapshot_canonical_bytes_have_the_typed_snapshot_id() {
    let snapshot = ExecutionSnapshotManifest {
        chain_id: ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        anchor_block_id: BlockId([3; 32]),
        height: 4,
        state_root: Hash32([5; 32]),
        account_count: 0,
        page_accounts: 64,
        first_page: None,
    };
    let canonical = strict_encode(&snapshot).unwrap();
    assert_eq!(
        execution_snapshot_manifest_id(&snapshot)
            .unwrap()
            .into_bytes(),
        domain_hash("sync/execution-manifest", &canonical)
            .unwrap()
            .into_bytes()
    );
}

#[test]
fn account_sequences_match_materialized_hashes() {
    for count in [0, 1, 100, 10_000_u64] {
        let accounts = (0..count)
            .map(|index| {
                let mut address = [0; 32];
                address[24..].copy_from_slice(&index.to_be_bytes());
                StateSnapshotAccount {
                    address: Address32(address),
                    balance: Balance(u128::from(index)),
                    next_nonce: Nonce(index),
                }
            })
            .collect::<Vec<_>>();
        assert_matches_materialized("test/accounts", &accounts);
    }
}

struct ChunkedBytes<'a>(&'a [u8], usize);

impl BorshSerialize for ChunkedBytes<'_> {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        for chunk in self.0.chunks(self.1) {
            writer.write_all(chunk)?;
        }
        writer.flush()
    }
}

#[test]
fn byte_stream_chunking_preserves_hash_at_sha256_block_boundaries() {
    let bytes = [0x5a; 4_097];
    for size in (0..=257).chain([511, 512, 513, 1_023, 1_024, 1_025, 4_097]) {
        for chunk_size in [1, 7, 64, 65, 256] {
            assert_matches_materialized("test/stream", &ChunkedBytes(&bytes[..size], chunk_size));
        }
    }
}

#[test]
fn domain_validation_matches_materialized_hashes() {
    for domain in [String::new(), "non-ascii-猫".to_owned(), "x".repeat(65_536)] {
        assert!(matches!(
            domain_hash(&domain, &[]),
            Err(CryptoError::InvalidDomain)
        ));
        assert!(matches!(
            hash_borsh(&domain, &()),
            Err(CryptoError::InvalidDomain)
        ));
    }
    for domain in ["x".to_owned(), "\0".to_owned(), "x".repeat(65_535)] {
        assert_matches_materialized(&domain, &());
        assert_matches_materialized(&domain, &vec![0_u8; 65]);
    }
}

struct FailingSerialization {
    calls: Cell<usize>,
    fail_on: usize,
}

impl BorshSerialize for FailingSerialization {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.calls.set(self.calls.get() + 1);
        writer.write_all(b"partial output")?;
        if self.calls.get() == self.fail_on {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "injected serialization error",
            ));
        }
        Ok(())
    }
}

#[test]
fn counting_and_hashing_passes_propagate_serialization_errors() {
    for fail_on in [1, 2] {
        let value = FailingSerialization {
            calls: Cell::new(0),
            fail_on,
        };
        let CryptoError::Borsh(error) = hash_borsh("test/error", &value).unwrap_err() else {
            panic!("serialization error must be preserved");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "injected serialization error");
        assert_eq!(value.calls.get(), fail_on);
    }

    let invalid = FailingSerialization {
        calls: Cell::new(0),
        fail_on: 1,
    };
    assert!(matches!(
        hash_borsh("", &invalid),
        Err(CryptoError::Borsh(_))
    ));
}

#[cfg(target_pointer_width = "64")]
#[test]
fn oversized_borsh_sequence_is_rejected_without_allocating_its_contents() {
    let oversized = vec![(); usize::try_from(u64::from(u32::MAX) + 1).unwrap()];
    let value = oversized.as_slice();
    let expected = to_vec(&value).unwrap_err();
    let counted = borsh::object_length(&value).unwrap_err();
    assert_eq!(counted.kind(), expected.kind());
    assert_eq!(counted.to_string(), expected.to_string());
    let CryptoError::Borsh(actual) = hash_borsh("test/overflow", &value).unwrap_err() else {
        panic!("Borsh sequence length overflow must be preserved");
    };
    assert_eq!(actual.kind(), io::ErrorKind::InvalidData);
    assert_eq!(actual.kind(), expected.kind());
}
