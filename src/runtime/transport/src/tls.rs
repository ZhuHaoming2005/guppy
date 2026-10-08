//! Asynchronous mutual-TLS adapter with bounded complete-frame I/O.

use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject as _,
    },
    server::WebPkiClientVerifier,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use types::Hash32;
use wire::{ConnectionFrame, ConnectionPhase};

use crate::{FrameLimits, TransportError, decode_frame, validated_frame_len};
use prost::Message;

const VALIDATOR_ALPN: &[u8] = b"guppy-validator";

/// PEM identity and trust roots for one validator.
///
/// The private key is intentionally neither `Clone` nor `Debug`.
pub struct MtlsIdentityPem {
    /// CA certificates accepted for remote validator identities.
    pub trust_anchor_pem: Vec<u8>,
    /// Local certificate chain, leaf first.
    pub certificate_chain_pem: Vec<u8>,
    /// Exactly one PKCS#8 private key.
    pub private_key_pem: Vec<u8>,
}

impl MtlsIdentityPem {
    /// Builds a rustls server configuration that requires a client certificate
    /// signed by the configured trust roots.
    ///
    /// # Errors
    ///
    /// Returns an error for missing/malformed PEM, invalid roots, a non-PKCS#8
    /// or multiple private keys, or a certificate/key mismatch.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, TransportError> {
        ensure_crypto_provider()?;
        let roots = load_roots(&self.trust_anchor_pem)?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|_| TransportError::TlsConfiguration("client trust roots"))?;
        let mut config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                load_certificate_chain(&self.certificate_chain_pem)?,
                load_pkcs8_key(&self.private_key_pem)?,
            )
            .map_err(|_| TransportError::TlsConfiguration("server certificate/private key"))?;
        config.alpn_protocols = vec![VALIDATOR_ALPN.to_vec()];
        Ok(Arc::new(config))
    }

    /// Builds a rustls client configuration that verifies the server against
    /// the configured roots and always presents the local certificate chain.
    ///
    /// # Errors
    ///
    /// Returns an error for missing/malformed PEM, invalid roots, a non-PKCS#8
    /// or multiple private keys, or a certificate/key mismatch.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, TransportError> {
        ensure_crypto_provider()?;
        let mut config = ClientConfig::builder()
            .with_root_certificates(load_roots(&self.trust_anchor_pem)?)
            .with_client_auth_cert(
                load_certificate_chain(&self.certificate_chain_pem)?,
                load_pkcs8_key(&self.private_key_pem)?,
            )
            .map_err(|_| TransportError::TlsConfiguration("client certificate/private key"))?;
        config.alpn_protocols = vec![VALIDATOR_ALPN.to_vec()];
        Ok(Arc::new(config))
    }

    /// Returns the SHA-256 fingerprint of the first certificate in the local
    /// chain. This is the value placed into the signed validator handshake.
    ///
    /// # Errors
    ///
    /// Returns an error when the certificate chain is absent or malformed.
    pub fn local_leaf_sha256(&self) -> Result<Hash32, TransportError> {
        let chain = load_certificate_chain(&self.certificate_chain_pem)?;
        chain
            .first()
            .map(|leaf| tls_leaf_sha256(leaf.as_ref()))
            .ok_or(TransportError::TlsConfiguration("certificate chain"))
    }
}

/// A TCP listener which accepts only mutually authenticated TLS connections.
pub struct MtlsFrameListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    max_frame_bytes: usize,
}

impl core::fmt::Debug for MtlsFrameListener {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MtlsFrameListener")
            .field("local_addr", &self.listener.local_addr().ok())
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl MtlsFrameListener {
    /// Binds an mTLS-only validator listener.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid TLS material, a zero frame bound, or a TCP
    /// bind failure.
    pub async fn bind(
        address: SocketAddr,
        identity: &MtlsIdentityPem,
        max_frame_bytes: usize,
    ) -> Result<Self, TransportError> {
        validate_frame_bound(max_frame_bytes)?;
        let listener = TcpListener::bind(address).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(identity.server_config()?),
            max_frame_bytes,
        })
    }

    /// Returns the actual bound address.
    ///
    /// # Errors
    ///
    /// Returns an OS error if the listener address is unavailable.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accepts one TCP connection without performing TLS authentication.
    ///
    /// The returned value keeps the plaintext socket opaque. Callers can
    /// acquire their inbound-connection budget before spawning the bounded
    /// TLS handshake, so a silent client cannot serialize the listener loop.
    ///
    /// # Errors
    ///
    /// Returns an error for a TCP accept failure.
    pub async fn accept_pending(&self) -> Result<PendingMtlsTransport, TransportError> {
        let (stream, peer_addr) = self.listener.accept().await?;
        Ok(PendingMtlsTransport {
            stream,
            peer_addr,
            acceptor: self.acceptor.clone(),
            max_frame_bytes: self.max_frame_bytes,
        })
    }

    /// Accepts one TCP connection, completes mandatory client-certificate TLS
    /// authentication under a fixed deadline, and exposes the verified remote
    /// leaf fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an error for TCP/TLS failure or a missing peer certificate. No
    /// plaintext transport is returned on failure.
    pub async fn accept(
        &self,
        handshake_timeout: Duration,
    ) -> Result<AuthenticatedFrameTransport, TransportError> {
        self.accept_pending()
            .await?
            .authenticate(handshake_timeout)
            .await
    }
}

/// An accepted TCP candidate whose plaintext stream is intentionally opaque.
///
/// Keeping TCP accept separate from TLS authentication lets the application
/// reserve a bounded handshake slot before doing certificate work.
pub struct PendingMtlsTransport {
    stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    max_frame_bytes: usize,
}

impl core::fmt::Debug for PendingMtlsTransport {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PendingMtlsTransport")
            .field("peer_addr", &self.peer_addr)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl PendingMtlsTransport {
    /// Completes mandatory client-certificate TLS authentication.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero timeout, TLS failure, timeout, or missing
    /// peer certificate. The candidate socket is dropped on every failure.
    pub async fn authenticate(
        self,
        handshake_timeout: Duration,
    ) -> Result<AuthenticatedFrameTransport, TransportError> {
        if handshake_timeout.is_zero() {
            return Err(TransportError::TlsConfiguration("TLS handshake timeout"));
        }
        self.stream.set_nodelay(true)?;
        let stream = tokio::time::timeout(handshake_timeout, self.acceptor.accept(self.stream))
            .await
            .map_err(|_| timeout_io("inbound TLS handshake timed out"))??;
        AuthenticatedFrameTransport::new(
            TlsStream::Server(stream),
            self.peer_addr,
            self.max_frame_bytes,
        )
    }
}

/// Connects to a validator using server-name verification, mandatory client
/// certificate authentication, and explicit connect/handshake deadlines.
///
/// # Errors
///
/// Returns an error for zero deadlines, invalid TLS material/name, TCP/TLS
/// failure, timeout, certificate rejection, missing peer identity, or a zero
/// frame bound.
pub async fn connect_mtls(
    address: SocketAddr,
    server_name: &str,
    identity: &MtlsIdentityPem,
    max_frame_bytes: usize,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<AuthenticatedFrameTransport, TransportError> {
    validate_frame_bound(max_frame_bytes)?;
    if server_name.is_empty() {
        return Err(TransportError::TlsConfiguration("server name"));
    }
    if connect_timeout.is_zero() || handshake_timeout.is_zero() {
        return Err(TransportError::TlsConfiguration("TCP/TLS timeout"));
    }
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| TransportError::TlsConfiguration("server name"))?;
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(address))
        .await
        .map_err(|_| timeout_io("outbound TCP connect timed out"))??;
    tcp.set_nodelay(true)?;
    let stream = tokio::time::timeout(
        handshake_timeout,
        TlsConnector::from(identity.client_config()?).connect(name, tcp),
    )
    .await
    .map_err(|_| timeout_io("outbound TLS handshake timed out"))??;
    AuthenticatedFrameTransport::new(TlsStream::Client(stream), address, max_frame_bytes)
}

fn timeout_io(message: &'static str) -> TransportError {
    TransportError::Io(std::io::Error::new(ErrorKind::TimedOut, message))
}

/// One mutually authenticated, ordered, length-delimited validator stream.
///
/// Each frame uses a four-byte big-endian length prefix. The receiver checks
/// the trusted maximum before allocation and treats a partial header/body as a
/// terminal error.
pub struct AuthenticatedFrameTransport {
    stream: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    remote_leaf_sha256: Hash32,
    max_frame_bytes: usize,
    frame_buffer: Vec<u8>,
}

impl core::fmt::Debug for AuthenticatedFrameTransport {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticatedFrameTransport")
            .field("peer_addr", &self.peer_addr)
            .field("remote_leaf_sha256", &self.remote_leaf_sha256)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl AuthenticatedFrameTransport {
    fn new(
        stream: TlsStream<TcpStream>,
        peer_addr: SocketAddr,
        max_frame_bytes: usize,
    ) -> Result<Self, TransportError> {
        validate_frame_bound(max_frame_bytes)?;
        if stream.get_ref().1.alpn_protocol() != Some(VALIDATOR_ALPN) {
            return Err(TransportError::TlsConfiguration("validator ALPN"));
        }
        let certificates =
            stream
                .get_ref()
                .1
                .peer_certificates()
                .ok_or(TransportError::TlsConfiguration(
                    "verified peer certificate",
                ))?;
        let leaf = certificates
            .first()
            .ok_or(TransportError::TlsConfiguration(
                "verified peer certificate",
            ))?;
        Ok(Self {
            remote_leaf_sha256: tls_leaf_sha256(leaf.as_ref()),
            stream,
            peer_addr,
            max_frame_bytes,
            frame_buffer: Vec::new(),
        })
    }

    /// Returns the connected TCP peer address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns SHA-256 of the CA-verified remote leaf DER certificate.
    #[must_use]
    pub const fn remote_leaf_sha256(&self) -> Hash32 {
        self.remote_leaf_sha256
    }

    /// Splits an authenticated stream into its unique reader and writer.
    /// Certificate authentication and the trusted frame bound are retained by
    /// both halves; no plaintext socket is exposed.
    #[must_use]
    pub fn into_split(self) -> (AuthenticatedFrameReader, AuthenticatedFrameWriter) {
        let (reader, writer) = tokio::io::split(self.stream);
        (
            AuthenticatedFrameReader {
                reader,
                peer_addr: self.peer_addr,
                remote_leaf_sha256: self.remote_leaf_sha256,
                max_frame_bytes: self.max_frame_bytes,
            },
            AuthenticatedFrameWriter {
                writer,
                peer_addr: self.peer_addr,
                remote_leaf_sha256: self.remote_leaf_sha256,
                max_frame_bytes: self.max_frame_bytes,
                frame_buffer: self.frame_buffer,
            },
        )
    }

    /// Sends one complete bounded byte frame.
    ///
    /// # Errors
    ///
    /// Returns an error before writing for empty/oversized frames, and an I/O
    /// error if TLS cannot accept the complete prefix and body.
    pub async fn send_frame_bytes(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        send_frame_bytes(&mut self.stream, frame, self.max_frame_bytes).await
    }

    /// Receives one complete bounded byte frame. Clean EOF between frames is
    /// `Ok(None)`; EOF after any header/body byte fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error for a truncated prefix/body, zero/oversized declared
    /// length, allocation conversion failure, or TLS I/O failure.
    pub async fn recv_frame_bytes(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        recv_frame_bytes(&mut self.stream, self.max_frame_bytes).await
    }

    /// Encodes and sends one frozen wire frame.
    ///
    /// # Errors
    ///
    /// Returns an error for phase/allocation/envelope violations or TLS I/O.
    pub async fn send_connection_frame(
        &mut self,
        frame: &ConnectionFrame,
        phase: ConnectionPhase,
        limits: FrameLimits,
    ) -> Result<(), TransportError> {
        if limits.max_frame_bytes > self.max_frame_bytes {
            return Err(TransportError::Limit("adapter/frame limit mismatch"));
        }
        encode_prefixed_frame(frame, phase, limits, &mut self.frame_buffer)?;
        self.stream.write_all(&self.frame_buffer).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives and decodes one frozen wire frame.
    ///
    /// # Errors
    ///
    /// Returns an error for truncated/oversized TLS frames or invalid frozen
    /// wire structure/phase/allocation.
    pub async fn recv_connection_frame(
        &mut self,
        phase: ConnectionPhase,
        limits: FrameLimits,
    ) -> Result<Option<ConnectionFrame>, TransportError> {
        if limits.max_frame_bytes > self.max_frame_bytes {
            return Err(TransportError::Limit("adapter/frame limit mismatch"));
        }
        recv_frame_bytes(&mut self.stream, limits.max_frame_bytes)
            .await?
            .map(|bytes| decode_frame(prost::bytes::Bytes::from(bytes), phase, limits))
            .transpose()
    }
}

/// Unique reader half of one mutually authenticated validator connection.
pub struct AuthenticatedFrameReader {
    reader: ReadHalf<TlsStream<TcpStream>>,
    peer_addr: SocketAddr,
    remote_leaf_sha256: Hash32,
    max_frame_bytes: usize,
}

impl core::fmt::Debug for AuthenticatedFrameReader {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticatedFrameReader")
            .field("peer_addr", &self.peer_addr)
            .field("remote_leaf_sha256", &self.remote_leaf_sha256)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl AuthenticatedFrameReader {
    /// Receives and decodes one complete established-session frame.
    ///
    /// # Errors
    ///
    /// Fails closed on truncation, bounds, phase, or wire validation failure.
    pub async fn recv_connection_frame(
        &mut self,
        phase: ConnectionPhase,
        limits: FrameLimits,
    ) -> Result<Option<ConnectionFrame>, TransportError> {
        if limits.max_frame_bytes > self.max_frame_bytes {
            return Err(TransportError::Limit("adapter/frame limit mismatch"));
        }
        recv_frame_bytes(&mut self.reader, limits.max_frame_bytes)
            .await?
            .map(|bytes| decode_frame(prost::bytes::Bytes::from(bytes), phase, limits))
            .transpose()
    }
}

/// Unique writer half of one mutually authenticated validator connection.
pub struct AuthenticatedFrameWriter {
    writer: WriteHalf<TlsStream<TcpStream>>,
    peer_addr: SocketAddr,
    remote_leaf_sha256: Hash32,
    max_frame_bytes: usize,
    frame_buffer: Vec<u8>,
}

impl core::fmt::Debug for AuthenticatedFrameWriter {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticatedFrameWriter")
            .field("peer_addr", &self.peer_addr)
            .field("remote_leaf_sha256", &self.remote_leaf_sha256)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl AuthenticatedFrameWriter {
    /// Encodes and sends one complete established-session frame.
    ///
    /// # Errors
    ///
    /// Returns an error for phase/allocation/envelope violations or TLS I/O.
    pub async fn send_connection_frame(
        &mut self,
        frame: &ConnectionFrame,
        phase: ConnectionPhase,
        limits: FrameLimits,
    ) -> Result<(), TransportError> {
        self.send_connection_frames(std::slice::from_ref(frame), phase, limits)
            .await
    }

    pub(crate) async fn send_connection_frames(
        &mut self,
        frames: &[ConnectionFrame],
        phase: ConnectionPhase,
        limits: FrameLimits,
    ) -> Result<(), TransportError> {
        if limits.max_frame_bytes > self.max_frame_bytes {
            return Err(TransportError::Limit("adapter/frame limit mismatch"));
        }
        self.frame_buffer.clear();
        for frame in frames {
            let length = validated_frame_len(frame, phase, limits)?;
            append_prefixed_frame(frame, length, &mut self.frame_buffer)?;
        }
        self.writer.write_all(&self.frame_buffer).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

fn encode_prefixed_frame(
    frame: &ConnectionFrame,
    phase: ConnectionPhase,
    limits: FrameLimits,
    buffer: &mut Vec<u8>,
) -> Result<(), TransportError> {
    let length = validated_frame_len(frame, phase, limits)?;
    buffer.clear();
    append_prefixed_frame(frame, length, buffer)
}

fn append_prefixed_frame(
    frame: &ConnectionFrame,
    length: usize,
    buffer: &mut Vec<u8>,
) -> Result<(), TransportError> {
    let prefix = u32::try_from(length).map_err(|_| TransportError::Limit("mTLS frame bytes"))?;
    buffer.reserve(length.saturating_add(4));
    buffer.extend_from_slice(&prefix.to_be_bytes());
    frame
        .encode(buffer)
        .map_err(|_| TransportError::Domain("protobuf"))?;
    Ok(())
}

async fn send_frame_bytes<W>(
    writer: &mut W,
    frame: &[u8],
    max_frame_bytes: usize,
) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin,
{
    if frame.is_empty() || frame.len() > max_frame_bytes {
        return Err(TransportError::Limit("mTLS frame bytes"));
    }
    let length =
        u32::try_from(frame.len()).map_err(|_| TransportError::Limit("mTLS frame bytes"))?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn recv_frame_bytes<R>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0_u8; 4];
    let first = reader.read(&mut prefix[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await.map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            std::io::Error::new(ErrorKind::UnexpectedEof, "truncated frame length")
        } else {
            error
        }
    })?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > max_frame_bytes {
        return Err(TransportError::Limit("mTLS frame bytes"));
    }
    let mut frame = vec![0_u8; length];
    reader.read_exact(&mut frame).await.map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            std::io::Error::new(ErrorKind::UnexpectedEof, "truncated frame body")
        } else {
            error
        }
    })?;
    Ok(Some(frame))
}

/// Computes the exact fingerprint bound into the signed handshake.
#[must_use]
pub fn tls_leaf_sha256(leaf_der: &[u8]) -> Hash32 {
    crypto::raw_sha256(leaf_der)
}

fn ensure_crypto_provider() -> Result<(), TransportError> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        Err(TransportError::TlsConfiguration("crypto provider"))
    } else {
        Ok(())
    }
}

fn load_certificate_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    if pem.is_empty() {
        return Err(TransportError::TlsConfiguration("certificate chain"));
    }
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::TlsConfiguration("certificate chain"))?;
    if certificates.is_empty() {
        Err(TransportError::TlsConfiguration("certificate chain"))
    } else {
        Ok(certificates)
    }
}

fn load_roots(pem: &[u8]) -> Result<RootCertStore, TransportError> {
    let mut roots = RootCertStore::empty();
    for certificate in load_certificate_chain(pem)? {
        roots
            .add(certificate)
            .map_err(|_| TransportError::TlsConfiguration("trust anchors"))?;
    }
    Ok(roots)
}

fn load_pkcs8_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TransportError> {
    if pem.is_empty() {
        return Err(TransportError::TlsConfiguration("PKCS#8 private key"));
    }
    let mut keys = PrivatePkcs8KeyDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::TlsConfiguration("PKCS#8 private key"))?;
    if keys.len() != 1 {
        return Err(TransportError::TlsConfiguration("PKCS#8 private key"));
    }
    Ok(PrivateKeyDer::Pkcs8(keys.remove(0)))
}

fn validate_frame_bound(max_frame_bytes: usize) -> Result<(), TransportError> {
    if max_frame_bytes == 0 || u32::try_from(max_frame_bytes).is_err() {
        Err(TransportError::Limit("mTLS frame bytes"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
