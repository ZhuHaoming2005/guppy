use thiserror::Error;
use types::{ActionObjectRef, Hash32, ProtocolMessageCore, Validate, ValidationError};

use crate::PayloadDescriptor;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CodecError {
    #[error("unknown payload kind {kind}")]
    UnknownPayload { kind: u16 },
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
}

/// Encodes a protocol value with its canonical Borsh form.
///
/// # Errors
/// Returns [`CodecError::Decode`] when the value cannot be encoded.
pub fn canonical_encode<T: borsh::BorshSerialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    borsh::to_vec(value).map_err(|error| CodecError::Decode(error.to_string()))
}

/// Strictly decodes at most `limit` bytes and requires byte-exact re-encoding.
///
/// # Errors
/// Rejects oversized, malformed and non-canonical input.
pub fn canonical_decode<T: borsh::BorshDeserialize + borsh::BorshSerialize>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, CodecError> {
    if bytes.len() > limit {
        return Err(CodecError::TooLarge {
            actual: bytes.len(),
            maximum: limit,
        });
    }
    let value = T::try_from_slice(bytes).map_err(|error| CodecError::Decode(error.to_string()))?;
    if !types::is_canonical_encoding(&value, bytes)
        .map_err(|error| CodecError::Decode(error.to_string()))?
    {
        return Err(CodecError::NonCanonical);
    }
    Ok(value)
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

    /// Derives the canonical payload catalog hash exposed by the codec.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the catalog cannot be canonically encoded.
    fn manifest_catalog_hash(&self) -> Result<Hash32, CodecError> {
        crypto::payload_catalog_hash(self.payload_descriptors())
            .map_err(|error| CodecError::Decode(format!("derive payload catalog hash: {error}")))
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
