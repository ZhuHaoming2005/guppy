use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::io::{AsyncWriteExt, ErrorKind};
use tokio::net::TcpStream;

use crate::test_support::{TestMtlsPki, generate_localhost_mtls_pki};

use super::*;

fn identity(pki: &TestMtlsPki, index: usize) -> MtlsIdentityPem {
    let identity = pki.identity(index).expect("generated TLS leaf");
    MtlsIdentityPem {
        trust_anchor_pem: identity.trust_anchor_pem,
        certificate_chain_pem: identity.certificate_chain_pem,
        private_key_pem: identity.private_key_pem,
    }
}

fn localhost() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn reusable_frame_buffer_keeps_wire_bytes_and_bounds() {
    let limits = FrameLimits {
        max_frame_bytes: 1_024,
        wire: wire::WireAllocationLimits {
            max_protocol_payload_bytes: 128,
            max_transaction_batch_bytes: 128,
            max_transaction_result_batch_bytes: 128,
            max_sync_chunk_bytes: 128,
        },
    };
    let frame = ConnectionFrame {
        body: Some(wire::ConnectionBody::Handshake(wire::HandshakeFrame {
            step: Some(1),
            core_borsh: vec![1],
            signature: vec![2; 64],
        })),
    };
    let phase = ConnectionPhase::Handshaking;
    let encoded = crate::encode_frame(&frame, phase, limits).unwrap();
    let mut buffer = Vec::new();
    encode_prefixed_frame(&frame, phase, limits, &mut buffer).unwrap();
    assert_eq!(
        &buffer[..4],
        &u32::try_from(encoded.len()).unwrap().to_be_bytes()
    );
    assert_eq!(&buffer[4..], encoded);
    let allocation = buffer.as_ptr();
    encode_prefixed_frame(&frame, phase, limits, &mut buffer).unwrap();
    assert_eq!(buffer.as_ptr(), allocation);
    assert!(buffer.capacity() <= limits.max_frame_bytes + 4);
    assert!(
        encode_prefixed_frame(
            &frame,
            phase,
            FrameLimits {
                max_frame_bytes: encoded.len() - 1,
                ..limits
            },
            &mut buffer
        )
        .is_err()
    );
    assert_eq!(&buffer[4..], encoded);
}

#[test]
fn pem_and_frame_bounds_fail_closed_during_configuration() {
    let pki = generate_localhost_mtls_pki(1).expect("ephemeral TLS identity");
    let valid = identity(&pki, 0);
    let invalid = MtlsIdentityPem {
        trust_anchor_pem: b"not a certificate".to_vec(),
        certificate_chain_pem: valid.certificate_chain_pem,
        private_key_pem: valid.private_key_pem,
    };
    assert!(invalid.server_config().is_err());

    let valid = identity(&pki, 0);
    let non_pkcs8 = MtlsIdentityPem {
        trust_anchor_pem: valid.trust_anchor_pem,
        certificate_chain_pem: valid.certificate_chain_pem,
        private_key_pem: b"not a PKCS#8 private key".to_vec(),
    };
    assert!(non_pkcs8.client_config().is_err());
    assert!(validate_frame_bound(0).is_err());
    if usize::BITS > 32 {
        assert!(validate_frame_bound(u32::MAX as usize + 1).is_err());
    }
}

#[tokio::test]
async fn pending_accept_bounds_a_silent_tls_client() {
    let pki = generate_localhost_mtls_pki(1).expect("ephemeral TLS identity");
    let server_identity = identity(&pki, 0);
    let listener = MtlsFrameListener::bind(localhost(), &server_identity, 1_024)
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let _silent_client = TcpStream::connect(address).await.unwrap();
    let pending = listener.accept_pending().await.unwrap();

    let error = pending
        .authenticate(Duration::from_millis(20))
        .await
        .expect_err("silent client must not hold a TLS slot indefinitely");
    let TransportError::Io(error) = error else {
        panic!("TLS timeout must be reported as a bounded I/O failure")
    };
    assert_eq!(error.kind(), ErrorKind::TimedOut);
}

#[tokio::test]
async fn explicit_connect_deadlines_reject_zero_before_dialing() {
    let pki = generate_localhost_mtls_pki(1).expect("ephemeral TLS identity");
    let client_identity = identity(&pki, 0);
    assert!(matches!(
        connect_mtls(
            localhost(),
            "localhost",
            &client_identity,
            1_024,
            Duration::ZERO,
            Duration::from_secs(1),
        )
        .await,
        Err(TransportError::TlsConfiguration("TCP/TLS timeout"))
    ));
}

#[tokio::test]
async fn a_silent_pending_candidate_does_not_serialize_the_listener() {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let server_identity = identity(&pki, 0);
    let client_identity = identity(&pki, 1);
    let expected_client_leaf = client_identity.local_leaf_sha256().unwrap();
    let listener = MtlsFrameListener::bind(localhost(), &server_identity, 1_024)
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    let _silent_client = TcpStream::connect(address).await.unwrap();
    let silent = listener.accept_pending().await.unwrap();
    let stalled = tokio::spawn(silent.authenticate(Duration::from_secs(1)));

    let (server, client) = tokio::join!(
        listener.accept(Duration::from_secs(1)),
        connect_mtls(
            address,
            "localhost",
            &client_identity,
            1_024,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
    );
    assert_eq!(
        server
            .expect("second inbound TLS connection")
            .remote_leaf_sha256(),
        expected_client_leaf
    );
    client.expect("second outbound TLS connection");

    stalled.abort();
    assert!(
        stalled
            .await
            .expect_err("silent TLS task aborted")
            .is_cancelled()
    );
}

#[tokio::test]
async fn localhost_mtls_authenticates_both_leaves_and_exchanges_bounded_frames() {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let server_identity = identity(&pki, 0);
    let client_identity = identity(&pki, 1);
    let expected_server_leaf = server_identity.local_leaf_sha256().unwrap();
    let expected_client_leaf = client_identity.local_leaf_sha256().unwrap();
    let listener = MtlsFrameListener::bind(localhost(), &server_identity, 1_024)
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let limits = FrameLimits {
        max_frame_bytes: 1_024,
        wire: wire::WireAllocationLimits {
            max_protocol_payload_bytes: 128,
            max_transaction_batch_bytes: 128,
            max_transaction_result_batch_bytes: 128,
            max_sync_chunk_bytes: 128,
        },
    };
    let wire_frame = wire::ConnectionFrame {
        body: Some(wire::ConnectionBody::Handshake(wire::HandshakeFrame {
            step: Some(1),
            core_borsh: vec![1],
            signature: vec![2; 64],
        })),
    };
    let expected_wire_frame = wire_frame.clone();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        assert_eq!(transport.remote_leaf_sha256(), expected_client_leaf);
        assert_eq!(
            transport.recv_frame_bytes().await.unwrap().unwrap(),
            b"hello"
        );
        assert_eq!(
            transport
                .recv_connection_frame(ConnectionPhase::Handshaking, limits)
                .await
                .unwrap()
                .unwrap(),
            expected_wire_frame
        );
        for _ in 0..2 {
            assert_eq!(
                transport
                    .recv_connection_frame(ConnectionPhase::Handshaking, limits)
                    .await
                    .unwrap()
                    .unwrap(),
                expected_wire_frame
            );
        }
        transport.send_frame_bytes(b"world").await.unwrap();
    });

    let mut client = connect_mtls(
        address,
        "localhost",
        &client_identity,
        1_024,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(client.remote_leaf_sha256(), expected_server_leaf);
    assert!(matches!(
        client.send_frame_bytes(&vec![0; 1_025]).await,
        Err(TransportError::Limit("mTLS frame bytes"))
    ));
    client.send_frame_bytes(b"hello").await.unwrap();
    client
        .send_connection_frame(&wire_frame, ConnectionPhase::Handshaking, limits)
        .await
        .unwrap();
    let (mut reader, mut writer) = client.into_split();
    let mut rejected = wire_frame.clone();
    if let Some(wire::ConnectionBody::Handshake(handshake)) = &mut rejected.body {
        handshake.core_borsh = vec![99];
    }
    assert!(
        writer
            .send_connection_frames(
                &[rejected, ConnectionFrame { body: None }],
                ConnectionPhase::Handshaking,
                limits,
            )
            .await
            .is_err(),
        "validate the entire batch before writing its first prefix"
    );
    writer
        .send_connection_frames(
            &[wire_frame.clone(), wire_frame],
            ConnectionPhase::Handshaking,
            limits,
        )
        .await
        .unwrap();
    assert_eq!(
        recv_frame_bytes(&mut reader.reader, limits.max_frame_bytes)
            .await
            .unwrap()
            .unwrap(),
        b"world"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn truncated_tls_frame_body_is_terminal() {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let server_identity = identity(&pki, 0);
    let client_identity = identity(&pki, 1);
    let listener = MtlsFrameListener::bind(localhost(), &server_identity, 64)
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        transport.recv_frame_bytes().await
    });

    let mut client = connect_mtls(
        address,
        "localhost",
        &client_identity,
        64,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    client.stream.write_all(&5_u32.to_be_bytes()).await.unwrap();
    client.stream.write_all(b"no").await.unwrap();
    client.stream.shutdown().await.unwrap();
    let error = server.await.unwrap().unwrap_err();
    let TransportError::Io(error) = error else {
        panic!("truncation must be an I/O failure")
    };
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn oversized_declared_tls_frame_is_rejected_before_body_allocation() {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let server_identity = identity(&pki, 0);
    let client_identity = identity(&pki, 1);
    let listener = MtlsFrameListener::bind(localhost(), &server_identity, 64)
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
        transport.recv_frame_bytes().await
    });

    let mut client = connect_mtls(
        address,
        "localhost",
        &client_identity,
        64,
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    client
        .stream
        .write_all(&65_u32.to_be_bytes())
        .await
        .unwrap();
    assert!(matches!(
        server.await.unwrap(),
        Err(TransportError::Limit("mTLS frame bytes"))
    ));
}

#[tokio::test]
async fn phase_frame_limit_rejects_a_length_prefix_without_waiting_for_the_body() {
    let pki = generate_localhost_mtls_pki(2).expect("ephemeral TLS identities");
    let server_identity = identity(&pki, 0);
    let client_identity = identity(&pki, 1);
    for split in [false, true] {
        let listener = MtlsFrameListener::bind(localhost(), &server_identity, 128 * 1_024)
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let limits = FrameLimits {
            max_frame_bytes: 64 * 1_024,
            wire: wire::WireAllocationLimits {
                max_protocol_payload_bytes: 0,
                max_transaction_batch_bytes: 0,
                max_transaction_result_batch_bytes: 0,
                max_sync_chunk_bytes: 0,
            },
        };
        let server = tokio::spawn(async move {
            let mut transport = listener.accept(Duration::from_secs(1)).await.unwrap();
            if split {
                let (mut reader, _writer) = transport.into_split();
                reader
                    .recv_connection_frame(ConnectionPhase::Handshaking, limits)
                    .await
            } else {
                transport
                    .recv_connection_frame(ConnectionPhase::Handshaking, limits)
                    .await
            }
        });
        let mut client = connect_mtls(
            address,
            "localhost",
            &client_identity,
            128 * 1_024,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        client
            .stream
            .write_all(&65_537_u32.to_be_bytes())
            .await
            .unwrap();
        client.stream.flush().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("phase bound must reject the prefix without reading a body")
            .expect("TLS reader task");
        assert!(matches!(
            result,
            Err(TransportError::Limit("mTLS frame bytes"))
        ));
        drop(client);
    }
}
