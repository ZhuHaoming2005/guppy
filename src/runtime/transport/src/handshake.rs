//! Signed four-step handshake bound to an adapter-verified TLS identity.

use std::sync::Arc;

use crypto::{
    Ed25519KeyPair, consensus_limits_hash, handshake_step_digest, p2p_session_id,
    validate_genesis_context, validate_handshake_transcript, verify_ed25519,
};
use types::{
    AcceptHelloCore, BootId, DialHelloCore, Ed25519Signature, FinishCore, GenesisContext,
    HandshakeCore, HandshakeStep, Hash32, NodeId, SessionAckCore, SessionId, Validate,
    strict_decode, strict_encode,
};
use wire::{
    ConnectionBody, ConnectionFrame, ConnectionPhase, HandshakeFrame, MAX_HANDSHAKE_FRAME_BYTES,
    WireAllocationLimits,
};

use crate::{AuthenticatedFrameTransport, FrameLimits, TransportError};

/// Fixed upper bound below the 64-KiB handshake envelope.
pub const MAX_HANDSHAKE_CORE_BYTES: usize = 63 * 1024;

/// Immutable result of a fully verified four-step transcript.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstablishedHandshake {
    /// Local member identity.
    pub local_node_id: NodeId,
    /// Remote member identity.
    pub remote_node_id: NodeId,
    /// Transcript-derived transport session ID.
    pub session_id: SessionId,
}

/// Immutable local inputs for one candidate connection.
///
/// The two TLS fingerprints are supplied by a mutually authenticated adapter:
/// this core never accepts a raw, unauthenticated socket as evidence.
pub struct HandshakeParty {
    genesis: Arc<GenesisContext>,
    genesis_hash: Hash32,
    consensus_limits_hash: Hash32,
    local_node_id: NodeId,
    remote_node_id: NodeId,
    local_boot_id: BootId,
    local_connection_generation: u64,
    local_tls_leaf_sha256: Hash32,
    expected_remote_tls_leaf_sha256: Hash32,
    signing_key: Arc<Ed25519KeyPair>,
}

impl core::fmt::Debug for HandshakeParty {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HandshakeParty")
            .field("local_node_id", &self.local_node_id)
            .field("remote_node_id", &self.remote_node_id)
            .finish_non_exhaustive()
    }
}

impl HandshakeParty {
    /// Binds trusted genesis, member signing key, connection generation and
    /// adapter-observed TLS fingerprints.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid genesis, unknown/self peers, a key not
    /// matching committee membership, or zero identity material.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        remote_node_id: NodeId,
        local_boot_id: BootId,
        local_connection_generation: u64,
        local_tls_leaf_sha256: Hash32,
        expected_remote_tls_leaf_sha256: Hash32,
        signing_key: Arc<Ed25519KeyPair>,
    ) -> Result<Self, TransportError> {
        let genesis_hash = validate_genesis_context(&genesis)?;
        if local_node_id == remote_node_id
            || local_boot_id.is_zero()
            || local_tls_leaf_sha256.is_zero()
            || expected_remote_tls_leaf_sha256.is_zero()
        {
            return Err(TransportError::Domain("handshake identity"));
        }
        let local = member(&genesis, local_node_id)
            .ok_or(TransportError::Domain("local committee member"))?;
        member(&genesis, remote_node_id)
            .ok_or(TransportError::Domain("remote committee member"))?;
        if local.ed25519_public_key != signing_key.public_key() {
            return Err(TransportError::Domain("local signing key"));
        }
        let consensus_limits_hash =
            consensus_limits_hash(&genesis.genesis.consensus_critical_limits)?;
        Ok(Self {
            genesis,
            genesis_hash,
            consensus_limits_hash,
            local_node_id,
            remote_node_id,
            local_boot_id,
            local_connection_generation,
            local_tls_leaf_sha256,
            expected_remote_tls_leaf_sha256,
            signing_key,
        })
    }

    /// Returns whether this member is the unique legal dialer (lower ID).
    #[must_use]
    pub fn is_dialer(&self) -> bool {
        self.local_node_id < self.remote_node_id
    }

    /// Returns the local identity.
    #[must_use]
    pub const fn local_node_id(&self) -> NodeId {
        self.local_node_id
    }

    /// Returns the remote identity.
    #[must_use]
    pub const fn remote_node_id(&self) -> NodeId {
        self.remote_node_id
    }

    /// Returns the adapter-verified remote leaf fingerprint required by this
    /// signed handshake party.
    #[must_use]
    pub const fn expected_remote_tls_leaf_sha256(&self) -> Hash32 {
        self.expected_remote_tls_leaf_sha256
    }

    /// Constructs the dialer's signed hello.
    ///
    /// # Errors
    ///
    /// Returns an error for the wrong role or an all-zero nonce.
    pub fn make_dial_hello(
        &self,
        dial_nonce: [u8; 32],
    ) -> Result<(DialHelloCore, HandshakeFrame), TransportError> {
        if !self.is_dialer() || dial_nonce.iter().all(|byte| *byte == 0) {
            return Err(TransportError::Domain("dialer/nonce"));
        }
        let core = DialHelloCore {
            dialer_node_id: self.local_node_id,
            expected_acceptor_node_id: self.remote_node_id,
            dialer_boot_id: self.local_boot_id,
            dialer_connection_generation: self.local_connection_generation,
            dial_nonce,
            dialer_tls_leaf_sha256: self.local_tls_leaf_sha256,
            observed_acceptor_tls_leaf_sha256: self.expected_remote_tls_leaf_sha256,
            chain_id: self.genesis.genesis.chain_id,
            genesis_hash: self.genesis_hash,
            protocol_id: self.genesis.manifest.protocol_id,
            epoch: self.genesis.manifest.epoch.0,
            membership_hash: self.genesis.genesis.membership_hash,
            protocol_manifest_hash: self.genesis.genesis.protocol_manifest_hash,
            consensus_limits_hash: self.consensus_limits_hash,
        };
        let frame = self.sign_core(&HandshakeCore::DialHello(core.clone()))?;
        Ok((core, frame))
    }

    /// Verifies the dialer's signed hello and complete chain/TLS domain.
    ///
    /// # Errors
    ///
    /// Returns an error for role, signature, canonical encoding, peer/TLS, or
    /// chain/protocol mismatch.
    pub fn verify_dial_hello(
        &self,
        frame: &HandshakeFrame,
    ) -> Result<DialHelloCore, TransportError> {
        if self.is_dialer() {
            return Err(TransportError::Domain("dialer received dial hello"));
        }
        let HandshakeCore::DialHello(core) =
            self.verify_frame(frame, HandshakeStep::DialHello, self.remote_node_id)?
        else {
            unreachable!("step decoder fixes the variant")
        };
        self.validate_remote_dial(&core)?;
        Ok(core)
    }

    /// Constructs the acceptor response for the verified dial.
    ///
    /// # Errors
    ///
    /// Returns an error for role, bad dial domain, or zero nonce.
    pub fn make_accept_hello(
        &self,
        dial: &DialHelloCore,
        accept_nonce: [u8; 32],
    ) -> Result<(AcceptHelloCore, HandshakeFrame), TransportError> {
        if self.is_dialer() || accept_nonce.iter().all(|byte| *byte == 0) {
            return Err(TransportError::Domain("acceptor/nonce"));
        }
        self.validate_remote_dial(dial)?;
        let dial_hello_digest = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
        let core = AcceptHelloCore {
            acceptor_node_id: self.local_node_id,
            acceptor_boot_id: self.local_boot_id,
            acceptor_connection_generation: self.local_connection_generation,
            accept_nonce,
            dial_hello_digest,
            acceptor_tls_leaf_sha256: self.local_tls_leaf_sha256,
            observed_dialer_tls_leaf_sha256: self.expected_remote_tls_leaf_sha256,
        };
        let frame = self.sign_core(&HandshakeCore::AcceptHello(core.clone()))?;
        Ok((core, frame))
    }

    /// Verifies the acceptor's signed response.
    ///
    /// # Errors
    ///
    /// Returns an error for role, signature, or TLS/transcript mismatch.
    pub fn verify_accept_hello(
        &self,
        dial: &DialHelloCore,
        frame: &HandshakeFrame,
    ) -> Result<AcceptHelloCore, TransportError> {
        if !self.is_dialer() {
            return Err(TransportError::Domain("acceptor received accept hello"));
        }
        self.validate_local_dial(dial)?;
        let HandshakeCore::AcceptHello(core) =
            self.verify_frame(frame, HandshakeStep::AcceptHello, self.remote_node_id)?
        else {
            unreachable!("step decoder fixes the variant")
        };
        self.validate_remote_accept(dial, &core)?;
        Ok(core)
    }

    /// Constructs the signed transcript finish and derived session ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the local party is not the dialer or prior cores do
    /// not belong to this connection.
    pub fn make_finish(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
    ) -> Result<(FinishCore, HandshakeFrame), TransportError> {
        if !self.is_dialer() {
            return Err(TransportError::Domain("acceptor sent finish"));
        }
        self.validate_local_dial(dial)?;
        self.validate_remote_accept(dial, accept)?;
        let dial_digest = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
        let accept_digest = handshake_step_digest(&HandshakeCore::AcceptHello(accept.clone()))?;
        let core = FinishCore {
            dial_hello_digest: dial_digest,
            accept_hello_digest: accept_digest,
            session_id: p2p_session_id(dial_digest, accept_digest)?,
        };
        let frame = self.sign_core(&HandshakeCore::Finish(core.clone()))?;
        Ok((core, frame))
    }

    /// Verifies the dialer's finish against the exact transcript.
    ///
    /// # Errors
    ///
    /// Returns an error for role, signature, or transcript mismatch.
    pub fn verify_finish(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
        frame: &HandshakeFrame,
    ) -> Result<FinishCore, TransportError> {
        if self.is_dialer() {
            return Err(TransportError::Domain("dialer received finish"));
        }
        self.validate_remote_dial(dial)?;
        self.validate_local_accept(dial, accept)?;
        let HandshakeCore::Finish(core) =
            self.verify_frame(frame, HandshakeStep::Finish, self.remote_node_id)?
        else {
            unreachable!("step decoder fixes the variant")
        };
        validate_finish(dial, accept, &core)?;
        Ok(core)
    }

    /// Constructs the acceptor's final signed acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns an error for role or transcript mismatch.
    pub fn make_session_ack(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
        finish: &FinishCore,
    ) -> Result<(SessionAckCore, HandshakeFrame), TransportError> {
        if self.is_dialer() {
            return Err(TransportError::Domain("dialer sent session ack"));
        }
        self.validate_remote_dial(dial)?;
        self.validate_local_accept(dial, accept)?;
        validate_finish(dial, accept, finish)?;
        let core = SessionAckCore {
            finish_digest: handshake_step_digest(&HandshakeCore::Finish(finish.clone()))?,
            session_id: finish.session_id,
        };
        let frame = self.sign_core(&HandshakeCore::SessionAck(core.clone()))?;
        Ok((core, frame))
    }

    /// Verifies the final acknowledgement and returns the immutable session.
    ///
    /// # Errors
    ///
    /// Returns an error for role, signature, or any transcript mismatch.
    pub fn verify_session_ack(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
        finish: &FinishCore,
        frame: &HandshakeFrame,
    ) -> Result<EstablishedHandshake, TransportError> {
        if !self.is_dialer() {
            return Err(TransportError::Domain("acceptor received session ack"));
        }
        self.validate_local_dial(dial)?;
        self.validate_remote_accept(dial, accept)?;
        validate_finish(dial, accept, finish)?;
        let HandshakeCore::SessionAck(ack) =
            self.verify_frame(frame, HandshakeStep::SessionAck, self.remote_node_id)?
        else {
            unreachable!("step decoder fixes the variant")
        };
        let session_id = validate_handshake_transcript(dial, accept, finish, &ack)?;
        Ok(EstablishedHandshake {
            local_node_id: self.local_node_id,
            remote_node_id: self.remote_node_id,
            session_id,
        })
    }

    fn sign_core(&self, core: &HandshakeCore) -> Result<HandshakeFrame, TransportError> {
        let (step, core_borsh) = encode_step(core)?;
        let digest = handshake_step_digest(core)?;
        Ok(HandshakeFrame {
            step: Some(u32::from(step as u8)),
            core_borsh,
            signature: self.signing_key.sign(digest.as_bytes()).0.to_vec(),
        })
    }

    fn verify_frame(
        &self,
        frame: &HandshakeFrame,
        step: HandshakeStep,
        signer: NodeId,
    ) -> Result<HandshakeCore, TransportError> {
        frame.validate()?;
        if frame.step != Some(u32::from(step as u8)) {
            return Err(TransportError::HandshakeStep {
                expected: step as u8,
                received: frame.step,
            });
        }
        let core = decode_step(step, &frame.core_borsh)?;
        let member =
            member(&self.genesis, signer).ok_or(TransportError::Domain("handshake signer"))?;
        let signature = Ed25519Signature(
            frame
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| TransportError::Domain("handshake signature length"))?,
        );
        verify_ed25519(
            &member.ed25519_public_key,
            handshake_step_digest(&core)?.as_bytes(),
            &signature,
        )?;
        Ok(core)
    }

    fn validate_common_dial(&self, dial: &DialHelloCore) -> Result<(), TransportError> {
        dial.validate()?;
        if dial.chain_id != self.genesis.genesis.chain_id
            || dial.genesis_hash != self.genesis_hash
            || dial.protocol_id != self.genesis.manifest.protocol_id
            || dial.epoch != self.genesis.manifest.epoch.0
            || dial.membership_hash != self.genesis.genesis.membership_hash
            || dial.protocol_manifest_hash != self.genesis.genesis.protocol_manifest_hash
            || dial.consensus_limits_hash != self.consensus_limits_hash
        {
            return Err(TransportError::Domain("chain/protocol handshake"));
        }
        Ok(())
    }

    fn validate_remote_dial(&self, dial: &DialHelloCore) -> Result<(), TransportError> {
        self.validate_common_dial(dial)?;
        if dial.dialer_node_id != self.remote_node_id
            || dial.expected_acceptor_node_id != self.local_node_id
            || dial.dialer_tls_leaf_sha256 != self.expected_remote_tls_leaf_sha256
            || dial.observed_acceptor_tls_leaf_sha256 != self.local_tls_leaf_sha256
        {
            return Err(TransportError::Domain("remote dial peer/TLS"));
        }
        Ok(())
    }

    fn validate_local_dial(&self, dial: &DialHelloCore) -> Result<(), TransportError> {
        self.validate_common_dial(dial)?;
        if dial.dialer_node_id != self.local_node_id
            || dial.expected_acceptor_node_id != self.remote_node_id
            || dial.dialer_boot_id != self.local_boot_id
            || dial.dialer_connection_generation != self.local_connection_generation
            || dial.dialer_tls_leaf_sha256 != self.local_tls_leaf_sha256
            || dial.observed_acceptor_tls_leaf_sha256 != self.expected_remote_tls_leaf_sha256
        {
            return Err(TransportError::Domain("local dial projection"));
        }
        Ok(())
    }

    fn validate_remote_accept(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
    ) -> Result<(), TransportError> {
        accept.validate()?;
        let expected = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
        if accept.acceptor_node_id != self.remote_node_id
            || accept.dial_hello_digest != expected
            || accept.acceptor_tls_leaf_sha256 != self.expected_remote_tls_leaf_sha256
            || accept.observed_dialer_tls_leaf_sha256 != self.local_tls_leaf_sha256
        {
            return Err(TransportError::Domain("remote accept projection"));
        }
        Ok(())
    }

    fn validate_local_accept(
        &self,
        dial: &DialHelloCore,
        accept: &AcceptHelloCore,
    ) -> Result<(), TransportError> {
        accept.validate()?;
        let expected = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
        if accept.acceptor_node_id != self.local_node_id
            || accept.acceptor_boot_id != self.local_boot_id
            || accept.acceptor_connection_generation != self.local_connection_generation
            || accept.dial_hello_digest != expected
            || accept.acceptor_tls_leaf_sha256 != self.local_tls_leaf_sha256
            || accept.observed_dialer_tls_leaf_sha256 != self.expected_remote_tls_leaf_sha256
        {
            return Err(TransportError::Domain("local accept projection"));
        }
        Ok(())
    }
}

/// Drives the dialer side of the complete signed handshake over an already
/// mutually authenticated TLS frame transport.
///
/// The helper applies no timeout or reconnect policy. Callers may wrap it in
/// their lifecycle policy, but every frame is phase/order checked here.
///
/// # Errors
///
/// Returns an error for the wrong role, a TLS leaf mismatch, EOF, wrong frame
/// phase/order, bad signature/domain, or any transport failure.
pub async fn drive_dialer_handshake(
    transport: &mut AuthenticatedFrameTransport,
    party: &HandshakeParty,
    dial_nonce: [u8; 32],
) -> Result<EstablishedHandshake, TransportError> {
    validate_transport_party(transport, party)?;
    let (dial, dial_frame) = party.make_dial_hello(dial_nonce)?;
    send_handshake(transport, dial_frame).await?;

    let accept_frame = receive_handshake(transport).await?;
    let accept = party.verify_accept_hello(&dial, &accept_frame)?;
    let (finish, finish_frame) = party.make_finish(&dial, &accept)?;
    send_handshake(transport, finish_frame).await?;

    let acknowledgement = receive_handshake(transport).await?;
    party.verify_session_ack(&dial, &accept, &finish, &acknowledgement)
}

/// Drives the acceptor side of the complete signed handshake over an already
/// mutually authenticated TLS frame transport.
///
/// # Errors
///
/// Returns an error for the wrong role, a TLS leaf mismatch, EOF, wrong frame
/// phase/order, bad signature/domain, or any transport failure.
pub async fn drive_acceptor_handshake(
    transport: &mut AuthenticatedFrameTransport,
    party: &HandshakeParty,
    accept_nonce: [u8; 32],
) -> Result<EstablishedHandshake, TransportError> {
    let claim = receive_dial_hello_claim(transport).await?;
    drive_acceptor_handshake_from_claim(transport, party, claim, accept_nonce).await
}

/// Unverified identity claim extracted only far enough to select the trusted
/// committee route and pinned certificate for an accepted connection.
///
/// Callers must pass this value to [`drive_acceptor_handshake_from_claim`]; the
/// claimed node ID is not authenticated until that helper verifies the signed
/// frame against trusted genesis.
pub struct DialHelloClaim {
    claimed_node_id: NodeId,
    frame: HandshakeFrame,
}

impl core::fmt::Debug for DialHelloClaim {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DialHelloClaim")
            .field("claimed_node_id", &self.claimed_node_id)
            .finish_non_exhaustive()
    }
}

impl DialHelloClaim {
    /// Returns the untrusted node ID used only for route lookup.
    #[must_use]
    pub const fn claimed_node_id(&self) -> NodeId {
        self.claimed_node_id
    }
}

/// Reads the first strict `DialHello` and exposes only its unverified routing
/// claim so node composition can cross-check it against the route selected
/// from the authenticated TLS leaf.
///
/// # Errors
///
/// Returns an error for EOF, the wrong phase/step, malformed canonical bytes,
/// or invalid basic `DialHello` structure.
pub async fn receive_dial_hello_claim(
    transport: &mut AuthenticatedFrameTransport,
) -> Result<DialHelloClaim, TransportError> {
    let frame = receive_handshake(transport).await?;
    if frame.step != Some(u32::from(HandshakeStep::DialHello as u8)) {
        return Err(TransportError::HandshakeStep {
            expected: HandshakeStep::DialHello as u8,
            received: frame.step,
        });
    }
    let HandshakeCore::DialHello(core) = decode_step(HandshakeStep::DialHello, &frame.core_borsh)?
    else {
        unreachable!("the selected step fixes the variant")
    };
    Ok(DialHelloClaim {
        claimed_node_id: core.dialer_node_id,
        frame,
    })
}

/// Completes the acceptor handshake after node composition cross-checks the
/// claim against the trusted route mapped from the authenticated TLS leaf.
/// TLS leaf pinning, signature, committee identity, chain domain, direction,
/// and the remaining phases are all checked before returning a session.
///
/// # Errors
///
/// Returns an error for a route/claim mismatch or any ordinary signed
/// handshake failure.
pub async fn drive_acceptor_handshake_from_claim(
    transport: &mut AuthenticatedFrameTransport,
    party: &HandshakeParty,
    claim: DialHelloClaim,
    accept_nonce: [u8; 32],
) -> Result<EstablishedHandshake, TransportError> {
    if claim.claimed_node_id != party.remote_node_id {
        return Err(TransportError::Domain("DialHello route claim"));
    }
    validate_transport_party(transport, party)?;
    let dial = party.verify_dial_hello(&claim.frame)?;
    let (accept, accept_frame) = party.make_accept_hello(&dial, accept_nonce)?;
    send_handshake(transport, accept_frame).await?;

    let finish_frame = receive_handshake(transport).await?;
    let finish = party.verify_finish(&dial, &accept, &finish_frame)?;
    let (acknowledgement, acknowledgement_frame) =
        party.make_session_ack(&dial, &accept, &finish)?;
    send_handshake(transport, acknowledgement_frame).await?;
    let session_id = validate_handshake_transcript(&dial, &accept, &finish, &acknowledgement)?;
    Ok(EstablishedHandshake {
        local_node_id: party.local_node_id,
        remote_node_id: party.remote_node_id,
        session_id,
    })
}

fn validate_transport_party(
    transport: &AuthenticatedFrameTransport,
    party: &HandshakeParty,
) -> Result<(), TransportError> {
    if transport.remote_leaf_sha256() == party.expected_remote_tls_leaf_sha256 {
        Ok(())
    } else {
        Err(TransportError::Domain("mTLS peer leaf/handshake party"))
    }
}

async fn send_handshake(
    transport: &mut AuthenticatedFrameTransport,
    frame: HandshakeFrame,
) -> Result<(), TransportError> {
    let frame = ConnectionFrame {
        body: Some(ConnectionBody::Handshake(frame)),
    };
    transport
        .send_connection_frame(
            &frame,
            ConnectionPhase::Handshaking,
            handshake_frame_limits(),
        )
        .await
}

async fn receive_handshake(
    transport: &mut AuthenticatedFrameTransport,
) -> Result<HandshakeFrame, TransportError> {
    let frame = transport
        .recv_connection_frame(ConnectionPhase::Handshaking, handshake_frame_limits())
        .await?
        .ok_or(TransportError::Domain("EOF during signed handshake"))?;
    let Some(ConnectionBody::Handshake(frame)) = frame.body else {
        return Err(TransportError::Domain("session frame during handshake"));
    };
    frame.validate()?;
    Ok(frame)
}

fn handshake_frame_limits() -> FrameLimits {
    FrameLimits {
        max_frame_bytes: MAX_HANDSHAKE_FRAME_BYTES,
        wire: WireAllocationLimits {
            max_protocol_payload_bytes: 0,
            max_transaction_batch_bytes: 0,
            max_transaction_result_batch_bytes: 0,
            max_sync_chunk_bytes: 0,
        },
    }
}

fn validate_finish(
    dial: &DialHelloCore,
    accept: &AcceptHelloCore,
    finish: &FinishCore,
) -> Result<(), TransportError> {
    finish.validate()?;
    let dial_digest = handshake_step_digest(&HandshakeCore::DialHello(dial.clone()))?;
    let accept_digest = handshake_step_digest(&HandshakeCore::AcceptHello(accept.clone()))?;
    let session_id = p2p_session_id(dial_digest, accept_digest)?;
    if finish.dial_hello_digest != dial_digest
        || finish.accept_hello_digest != accept_digest
        || finish.session_id != session_id
    {
        return Err(TransportError::Domain("finish transcript"));
    }
    Ok(())
}

fn encode_step(core: &HandshakeCore) -> Result<(HandshakeStep, Vec<u8>), TransportError> {
    let encoded = match core {
        HandshakeCore::DialHello(value) => (HandshakeStep::DialHello, strict_encode(value)?),
        HandshakeCore::AcceptHello(value) => (HandshakeStep::AcceptHello, strict_encode(value)?),
        HandshakeCore::Finish(value) => (HandshakeStep::Finish, strict_encode(value)?),
        HandshakeCore::SessionAck(value) => (HandshakeStep::SessionAck, strict_encode(value)?),
    };
    if encoded.1.len() > MAX_HANDSHAKE_CORE_BYTES {
        return Err(TransportError::Limit("handshake core bytes"));
    }
    Ok(encoded)
}

fn decode_step(step: HandshakeStep, bytes: &[u8]) -> Result<HandshakeCore, TransportError> {
    Ok(match step {
        HandshakeStep::DialHello => {
            HandshakeCore::DialHello(strict_decode(bytes, MAX_HANDSHAKE_CORE_BYTES)?)
        }
        HandshakeStep::AcceptHello => {
            HandshakeCore::AcceptHello(strict_decode(bytes, MAX_HANDSHAKE_CORE_BYTES)?)
        }
        HandshakeStep::Finish => {
            HandshakeCore::Finish(strict_decode(bytes, MAX_HANDSHAKE_CORE_BYTES)?)
        }
        HandshakeStep::SessionAck => {
            HandshakeCore::SessionAck(strict_decode(bytes, MAX_HANDSHAKE_CORE_BYTES)?)
        }
    })
}

fn member(genesis: &GenesisContext, node_id: NodeId) -> Option<&types::Member> {
    genesis
        .committee
        .members
        .binary_search_by_key(&node_id, |entry| entry.node_id)
        .ok()
        .map(|index| &genesis.committee.members[index])
}
