use thiserror::Error;
use types::{ActionObjectRef, Hash32, NodeId, ProtocolMessageCore, Validate, ValidationError};

use crate::{NativeProofDescriptor, PayloadDescriptor, StableDelta, StableStateEntry};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CodecError {
    #[error("unknown payload kind {kind}")]
    UnknownPayload { kind: u16 },
    #[error("unknown native proof kind {kind}")]
    UnknownProof { kind: u16 },
    #[error("unknown protocol object")]
    UnknownProtocolObject,
    #[error("canonical bytes exceed the descriptor limit: {actual} > {maximum}")]
    TooLarge { actual: usize, maximum: usize },
    #[error("strict Borsh decoding failed: {0}")]
    Decode(String),
    #[error("semantic validation failed: {0}")]
    Validation(#[from] ValidationError),
    #[error("decoded bytes do not re-encode byte-for-byte")]
    NonCanonical,
    #[error("object references are not strictly sorted and unique")]
    NonCanonicalObjectRefs,
}

/// Selects optional host block transfer without changing protocol payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarPolicy {
    /// Use the first declared regular block, without another payload parse.
    FirstDeclaredBlock,
    /// Push this declared block.
    Block(ActionObjectRef),
    /// Forward evidence only; missing blocks are fetched through SYNC.
    Omit,
}

/// Strict, transport-independent codec for one protocol.
///
/// Callers authenticate `ProtocolMessageCore` separately. Implementations must
/// reject trailing bytes and must return the exact input after re-encoding.
pub trait ProtocolCodec: Send + Sync {
    fn payload_descriptors(&self) -> &[PayloadDescriptor];

    fn native_proof_descriptors(&self) -> &[NativeProofDescriptor];

    /// Reserves host SEND capacity for latency-sensitive payloads, independently
    /// of their consensus coordinate. This is not an authentication decision.
    fn is_priority_payload(&self, _kind: u16) -> bool {
        false
    }

    /// A previously received identical payload already delivers this statement,
    /// irrespective of its authenticated forwarding envelope. Opt-in only;
    /// host/transport must preserve sidecars and clear knowledge on reconnect.
    fn is_relay_payload(&self, _kind: u16) -> bool {
        false
    }

    /// Nominal start of a locally authored proposal's scheduled round, for
    /// performance measurement only. The host maps it through its boot clock.
    /// Return None when proposal latency starts at SEND dispatch instead.
    fn proposal_start_unix_ms(&self, _core: &ProtocolMessageCore) -> Option<u64> {
        None
    }

    /// Derives both canonical catalog hashes exposed by the codec.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when a catalog cannot be canonically encoded.
    fn manifest_catalog_hashes(&self) -> Result<(Hash32, Hash32), CodecError> {
        let payload = crypto::payload_catalog_hash(self.payload_descriptors())
            .map_err(|error| CodecError::Decode(format!("derive payload catalog hash: {error}")))?;
        let proof = crypto::native_proof_catalog_hash(self.native_proof_descriptors())
            .map_err(|error| CodecError::Decode(format!("derive proof catalog hash: {error}")))?;
        Ok((payload, proof))
    }

    /// Strictly decodes, validates, and reproduces one canonical payload.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] for an unknown kind, an allocation-limit
    /// violation, non-canonical bytes, or a failed semantic projection.
    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError>;

    /// Strictly decodes, validates, and reproduces one canonical native proof.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] for an unknown kind, an allocation-limit
    /// violation, non-canonical bytes, or an invalid proof structure.
    fn strict_decode_and_reencode_proof(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError>;

    /// Extracts the complete, strictly sorted and unique signer projection
    /// from one canonical native decision proof. Threshold proofs return an empty
    /// list because contributors are not identifiable from their group signature.
    ///
    /// Implementations must first perform the same strict proof decoding,
    /// semantic validation, and byte-exact re-encoding as
    /// [`Self::strict_decode_and_reencode_proof`]. Protocols without native
    /// proofs must explicitly return [`CodecError::UnknownProof`].
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the proof kind is unsupported or the
    /// proof is malformed, non-canonical, or semantically invalid.
    fn extract_native_proof_signers(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<NodeId>, CodecError>;

    /// Extracts public protocol objects embedded in a native decision proof.
    /// The host archives them atomically with the finalized ledger, independently
    /// of private restart state. Results must be sorted by object ID, unique,
    /// individually bounded and strictly validated, including the proof itself.
    /// Protocols without embedded public objects retain the empty projection.
    ///
    /// # Errors
    /// Returns [`CodecError`] for an unsupported or invalid proof.
    fn extract_native_proof_objects(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<types::ContentAttachment>, CodecError> {
        self.strict_decode_and_reencode_proof(kind, canonical_bytes)?;
        Ok(Vec::new())
    }

    /// Verifies a delivery's public protocol objects and returns the complete,
    /// strictly validated archive (including native proof objects), sorted by ID.
    /// Each object is bounded separately; chain length is not an object limit.
    ///
    /// # Errors
    /// Rejects malformed objects, broken ancestry, or a mismatch with the proof.
    fn extract_delivery_objects(
        &self,
        evidence: &types::DecisionEvidence,
        objects: &[types::ContentAttachment],
    ) -> Result<Vec<types::ContentAttachment>, CodecError> {
        if !objects.is_empty() {
            return Err(CodecError::UnknownProtocolObject);
        }
        if let Some(proof) = &evidence.native_proof_evidence
            && let Some(bytes) = &proof.canonical_proof_bytes
        {
            return self.extract_native_proof_objects(proof.native_proof_kind, bytes);
        }
        Ok(Vec::new())
    }

    /// Extracts the complete sorted, unique object-reference projection.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the payload is unknown, malformed,
    /// non-canonical, or has an invalid reference projection.
    fn extract_object_refs(
        &self,
        kind: u16,
        canonical_bytes: &[u8],
    ) -> Result<Vec<ActionObjectRef>, CodecError>;

    /// Selects proactive block transfer for an already validated SEND.
    /// # Errors
    /// Rejects malformed or unsupported payloads.
    fn sidecar_policy(
        &self,
        _core: &ProtocolMessageCore,
        _canonical_bytes: &[u8],
    ) -> Result<SidecarPolicy, CodecError> {
        Ok(SidecarPolicy::FirstDeclaredBlock)
    }

    /// Validates a payload whose declared hash was already authenticated and
    /// returns its sorted, unique object references.
    ///
    /// Concrete codecs should override this transport fast path so strict
    /// decoding, core projection, and reference extraction share one parse.
    /// The default handles message kinds without a fused parser.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the payload is unknown, malformed,
    /// non-canonical, inconsistent with `core`, or has invalid references.
    fn validate_authenticated_payload(
        &self,
        core: &ProtocolMessageCore,
        canonical_bytes: &[u8],
        extract_object_refs: bool,
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        validate_authenticated_payload_fallback(self, core, canonical_bytes, extract_object_refs)
    }

    /// Validates an authenticated received message. The caller verifies its
    /// session domain and actual payload hash first. A transferable signature
    /// capability allows a codec to retain exact verified inputs for its engine;
    /// session MAC/channel checks cannot be reused as transferable evidence.
    /// The returned message must retain the exact input core, bytes and tag.
    ///
    /// # Errors
    /// Rejects malformed payloads or inconsistent projections.
    fn validate_received_message(
        &self,
        core: ProtocolMessageCore,
        payload: &crypto::HashedProtocolPayload<'_>,
        auth_tag: Vec<u8>,
        _signature: Option<&crypto::VerifiedProtocolSignature>,
        extract_object_refs: bool,
    ) -> Result<(types::ProtocolMessage, Vec<ActionObjectRef>), CodecError> {
        if payload.hash() != core.payload_hash {
            return Err(CodecError::Decode("protocol payload hash mismatch".into()));
        }
        let refs =
            self.validate_authenticated_payload(&core, payload.bytes(), extract_object_refs)?;
        let message = types::ProtocolMessage {
            message_id: crypto::message_id(&core).map_err(|e| CodecError::Decode(e.to_string()))?,
            core,
            payload_borsh: payload.bytes().into(),
            auth_tag,
        };
        message.validate()?;
        Ok((message, refs))
    }

    /// Identifies and strictly validates one protocol-private object whose
    /// common attachment intentionally omits the private object-kind tag.
    ///
    /// Implementations recompute the supplied object ID under every supported
    /// private kind and must return exactly one matching kind. Protocols which
    /// never emit protocol-object attachments may retain the
    /// default rejection.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the bytes do not identify exactly one
    /// canonical protocol-private object kind.
    fn identify_protocol_object(
        &self,
        expected_object_id: Hash32,
        canonical_bytes: &[u8],
    ) -> Result<u16, CodecError> {
        let _ = (expected_object_id, canonical_bytes);
        Err(CodecError::UnknownProtocolObject)
    }

    /// Validates protocol-private agreement between the already verified common
    /// message core and canonical payload, such as view/slot projections.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] for a foreign domain, unknown kind,
    /// malformed payload, digest mismatch, or semantic projection mismatch.
    fn validate_message_projection(
        &self,
        core: &ProtocolMessageCore,
        canonical_payload: &[u8],
    ) -> Result<(), CodecError>;
}

/// Optional codec for an engine's protocol-private restart projection.
///
/// This surface is separate from [`ProtocolCodec`] so isolated read-only
/// verifier builds can omit restart-state parsing and engine projection code.
pub trait RestartStateCodec: Send + Sync {
    /// Validates one protocol-private stable-state key/value entry.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] for an unknown key, malformed value, or failed
    /// key/value projection.
    fn validate_stable_state_entry(&self, entry: &StableStateEntry) -> Result<(), CodecError>;

    /// Public block bodies needed by one private restart record. The host
    /// retains these bodies and their unfinalized ancestors with the record;
    /// it never interprets protocol-private keys or values.
    ///
    /// # Errors
    /// Returns the same validation errors as the stable-entry validator.
    fn stable_state_block_refs(
        &self,
        entry: &StableStateEntry,
    ) -> Result<Vec<types::BlockId>, CodecError> {
        self.validate_stable_state_entry(entry)?;
        Ok(Vec::new())
    }

    /// Validates a complete protocol-private stable-state delta.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the common delta or protocol state is invalid.
    fn validate_stable_delta(&self, delta: &StableDelta) -> Result<(), CodecError>;
}

/// Generic path for codecs and message kinds without a fused parser.
///
/// # Errors
///
/// Returns [`CodecError`] when strict decoding, core projection, or requested
/// object-reference extraction fails.
pub fn validate_authenticated_payload_fallback<C: ProtocolCodec + ?Sized>(
    codec: &C,
    core: &ProtocolMessageCore,
    canonical_bytes: &[u8],
    extract_object_refs: bool,
) -> Result<Vec<ActionObjectRef>, CodecError> {
    let reproduced =
        codec.strict_decode_and_reencode_payload(core.payload_kind, canonical_bytes)?;
    if reproduced != canonical_bytes {
        return Err(CodecError::NonCanonical);
    }
    codec.validate_message_projection(core, canonical_bytes)?;
    if !extract_object_refs {
        return Ok(Vec::new());
    }
    codec.extract_object_refs(core.payload_kind, canonical_bytes)
}
