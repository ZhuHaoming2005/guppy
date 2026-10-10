use crate::CryptoError;
use borsh::{BorshSerialize, object_length, to_vec};
use ring::digest::{Context, SHA256};
use std::io::{self, BufWriter, Write};
use types::{
    ActionId, Address32, AuthorityOperationId, AuthorityOperationKind, BlockHeader, BlockId,
    BootId, Committee, ConsensusCriticalLimits, ConsensusManifest, DecisionEvidence,
    DecisionEvidenceId, DeliveryBatchCore, DeliveryBatchEvidence, DeliveryBatchId, DeliveryCore,
    DeliveryId, Ed25519PublicKey, Epoch, ExecutionResultCore, FinalityEvidenceBundle,
    FinalityEvidenceId, FinalityReferenceCore, GenesisBlockCore, GenesisCore, HandshakeCore,
    HandshakeStep, Hash32, MessageId, NativeProofDescriptor, NodeId, PayloadDescriptor, ProtocolId,
    ProtocolMessageCore, ProtocolObjectId, ReceiptMatchCore, RecoverySessionId, SessionId,
    SignedTransfer, SnapshotId, SyncManifestCore, SyncObjectSelector, SyncRequestId, SyncSessionId,
    TimerToken, TxId, UnsignedTransfer, Validate, ValidationError, VerifiedDecisionCore, WorkClass,
    WorkRequestId, WorkSubject,
};

pub const HASH_PREFIX: &[u8; 6] = b"GUPPY\0";

/// The payload digest bound to these exact immutable bytes, never a peer claim.
#[derive(Clone, Copy, Debug)]
pub struct HashedProtocolPayload<'a> {
    bytes: &'a [u8],
    hash: Hash32,
}

impl<'a> HashedProtocolPayload<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            bytes,
            hash: payload_hash(bytes)?,
        })
    }

    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[must_use]
    pub const fn hash(&self) -> Hash32 {
        self.hash
    }
}

pub fn domain_hash(domain: &str, canonical_bytes: &[u8]) -> Result<Hash32, CryptoError> {
    let mut context = domain_hash_context(domain, canonical_bytes.len())?;
    context.update(canonical_bytes);
    Ok(finish_hash(context))
}

pub(crate) fn domain_hash_context(
    domain: &str,
    payload_len: usize,
) -> Result<Context, CryptoError> {
    if domain.is_empty() || !domain.is_ascii() || domain.len() > u16::MAX as usize {
        return Err(CryptoError::InvalidDomain);
    }
    let domain_length = u16::try_from(domain.len())
        .map_err(|_| CryptoError::ArithmeticOverflow("domain length"))?;
    let payload_len = u64::try_from(payload_len)
        .map_err(|_| CryptoError::ArithmeticOverflow("domain payload length"))?;
    let mut context = Context::new(&SHA256);
    context.update(HASH_PREFIX);
    context.update(&domain_length.to_be_bytes());
    context.update(domain.as_bytes());
    context.update(&payload_len.to_be_bytes());
    Ok(context)
}

pub(crate) fn finish_hash(context: Context) -> Hash32 {
    let mut output = [0_u8; 32];
    output.copy_from_slice(context.finish().as_ref());
    Hash32(output)
}

/// Computes raw SHA-256 for external formats such as X.509 fingerprints.
/// GUPPY-owned objects must use a registered domain hash instead.
#[must_use]
pub fn raw_sha256(bytes: &[u8]) -> Hash32 {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    finish_hash(context)
}

/// Hashes canonical `Borsh` bytes without a full-size heap encoding.
/// Small values use stack bytes; larger values use a bounded streaming buffer.
/// Serialization runs twice: first to count bytes, then to hash them.
/// The value's canonical encoding must remain unchanged between these passes.
pub fn hash_borsh<T: BorshSerialize>(domain: &str, value: &T) -> Result<Hash32, CryptoError> {
    let payload_len = object_length(value)?;
    let mut context = domain_hash_context(domain, payload_len)?;
    let mut small = [0_u8; 512];
    if payload_len <= small.len() {
        let mut output = &mut small[..payload_len];
        value.serialize(&mut output)?;
        context.update(&small[..payload_len]);
        return Ok(finish_hash(context));
    }
    let mut writer = BufWriter::with_capacity(1024, HashWriter(context));
    value.serialize(&mut writer)?;
    let writer = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    Ok(finish_hash(writer.0))
}

struct HashWriter(Context);

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Derives the canonical account address for an Ed25519 public key.
///
/// # Panics
///
/// Panics only if the compile-time registered ASCII hash domain is invalid.
#[must_use]
pub fn address_from_public_key(public_key: &Ed25519PublicKey) -> Address32 {
    let hash = domain_hash("account/address", public_key.as_bytes())
        .expect("fixed registered domain is valid");
    Address32(hash.0)
}

pub fn membership_hash(committee: &Committee) -> Result<Hash32, CryptoError> {
    committee.validate()?;
    hash_borsh("committee", committee)
}

pub fn protocol_manifest_hash(manifest: &ConsensusManifest) -> Result<Hash32, CryptoError> {
    manifest.validate()?;
    hash_borsh("protocol/manifest", manifest)
}

pub fn payload_catalog_hash(catalog: &[PayloadDescriptor]) -> Result<Hash32, CryptoError> {
    ensure_catalog_order(catalog, |entry| entry.kind)?;
    hash_borsh("protocol/payload-catalog", &catalog)
}

pub fn native_proof_catalog_hash(catalog: &[NativeProofDescriptor]) -> Result<Hash32, CryptoError> {
    ensure_catalog_order(catalog, |entry| entry.native_proof_kind)?;
    hash_borsh("protocol/native-proof-catalog", &catalog)
}

fn ensure_catalog_order<T>(catalog: &[T], key: impl Fn(&T) -> u16) -> Result<(), CryptoError> {
    if catalog.windows(2).all(|pair| key(&pair[0]) < key(&pair[1])) {
        Ok(())
    } else {
        Err(ValidationError::NotStrictlySorted { field: "catalog" }.into())
    }
}

pub fn consensus_limits_hash(limits: &ConsensusCriticalLimits) -> Result<Hash32, CryptoError> {
    limits.validate()?;
    hash_borsh("chain/limits", limits)
}

pub fn genesis_hash(genesis: &GenesisCore) -> Result<Hash32, CryptoError> {
    genesis.validate()?;
    hash_borsh("chain/genesis", genesis)
}

pub fn genesis_block_id(core: &GenesisBlockCore) -> Result<BlockId, CryptoError> {
    core.validate()?;
    Ok(BlockId(hash_borsh("block/genesis", core)?.0))
}

pub fn transaction_signing_digest(unsigned: &UnsignedTransfer) -> Result<Hash32, CryptoError> {
    unsigned.validate()?;
    hash_borsh("transaction/sign", unsigned)
}

pub fn transaction_id(transaction: &SignedTransfer) -> Result<TxId, CryptoError> {
    transaction.validate()?;
    let canonical = to_vec(transaction)?;
    transaction_id_from_canonical_bytes(&canonical)
}

/// Computes the frozen transaction ID from exact canonical bytes which have
/// already been strictly decoded and validated by the caller.
///
/// This avoids another full serialization in parse-once verification paths.
pub fn transaction_id_from_canonical_bytes(canonical_bytes: &[u8]) -> Result<TxId, CryptoError> {
    Ok(TxId(domain_hash("transaction/id", canonical_bytes)?.0))
}

pub fn tx_root(transaction_ids: &[TxId]) -> Result<Hash32, CryptoError> {
    hash_borsh("block/tx-root", &transaction_ids)
}

pub fn block_id(header: &BlockHeader) -> Result<BlockId, CryptoError> {
    header.validate()?;
    Ok(BlockId(hash_borsh("block/id", header)?.0))
}

pub fn execution_result_digest(result: &ExecutionResultCore) -> Result<Hash32, CryptoError> {
    execution_result_digest_parts(result.tx_id, result.result_code, &result.changed_accounts)
}

/// Hashes the same canonical result using a borrowed account list.
pub fn execution_result_digest_parts(
    tx_id: TxId,
    result_code: u8,
    accounts: &[types::ChangedAccount],
) -> Result<Hash32, CryptoError> {
    ExecutionResultCore::validate_parts(result_code, accounts)?;
    hash_borsh("execution/result", &(tx_id, result_code, accounts))
}

pub fn payload_hash(payload_borsh: &[u8]) -> Result<Hash32, CryptoError> {
    if payload_borsh.is_empty() {
        return Err(ValidationError::Invalid {
            field: "protocol payload",
            reason: "bytes must be non-empty",
        }
        .into());
    }
    domain_hash("consensus/payload", payload_borsh)
}

pub fn message_id(core: &ProtocolMessageCore) -> Result<MessageId, CryptoError> {
    core.validate()?;
    let canonical_core = to_vec(core)?;
    message_id_from_canonical_core_bytes(&canonical_core)
}

/// Computes a protocol message ID from the exact canonical encoding of an
/// already validated [`ProtocolMessageCore`].
///
/// This avoids serializing the core again at transport boundaries which have
/// just produced it with `strict_encode` or accepted it with `strict_decode`.
/// Callers must not pass arbitrary bytes: canonical validation remains the
/// caller's responsibility.
pub fn message_id_from_canonical_core_bytes(
    canonical_core: &[u8],
) -> Result<MessageId, CryptoError> {
    if canonical_core.is_empty() {
        return Err(ValidationError::Required {
            field: "ProtocolMessageCore canonical bytes",
        }
        .into());
    }
    Ok(MessageId(
        domain_hash("consensus/message", canonical_core)?.0,
    ))
}

pub fn decision_identity(decision: &VerifiedDecisionCore) -> Result<Hash32, CryptoError> {
    decision.validate()?;
    hash_borsh("consensus/decision", decision)
}

pub fn native_proof_digest(
    protocol_id: ProtocolId,
    epoch: Epoch,
    native_proof_kind: u16,
    canonical_proof_bytes: &[u8],
) -> Result<Hash32, CryptoError> {
    if native_proof_kind == 0 || canonical_proof_bytes.is_empty() {
        return Err(ValidationError::Invalid {
            field: "native proof",
            reason: "kind and bytes must be non-zero/non-empty",
        }
        .into());
    }
    hash_borsh(
        "consensus/native-proof",
        &(protocol_id, epoch, native_proof_kind, canonical_proof_bytes),
    )
}

pub fn receipt_match_digest(core: &ReceiptMatchCore) -> Result<Hash32, CryptoError> {
    core.validate()?;
    hash_borsh("client/receipt-match", core)
}

pub fn receipt_signature_digest(
    match_digest: Hash32,
    reference: &FinalityReferenceCore,
) -> Result<Hash32, CryptoError> {
    reference.validate()?;
    hash_borsh("client/receipt-sign", &(match_digest, reference))
}

pub fn delivery_id(core: &DeliveryCore) -> Result<DeliveryId, CryptoError> {
    core.validate()?;
    Ok(DeliveryId(hash_borsh("ledger/delivery", core)?.0))
}

pub fn delivery_batch_id(core: &DeliveryBatchCore) -> Result<DeliveryBatchId, CryptoError> {
    core.validate()?;
    Ok(DeliveryBatchId(
        hash_borsh("ledger/delivery-batch", core)?.0,
    ))
}

pub fn delivery_batch_evidence_id(evidence: &DeliveryBatchEvidence) -> Result<Hash32, CryptoError> {
    evidence.validate()?;
    hash_borsh("ledger/delivery-batch-evidence", evidence)
}

pub fn ancestry_path_digest(block_ids: &[BlockId]) -> Result<Hash32, CryptoError> {
    if block_ids.is_empty() {
        return Err(ValidationError::Required {
            field: "ancestry block IDs",
        }
        .into());
    }
    hash_borsh("ledger/ancestry-path", &block_ids)
}

pub fn decision_evidence_id(
    evidence: &DecisionEvidence,
) -> Result<DecisionEvidenceId, CryptoError> {
    evidence.validate()?;
    Ok(DecisionEvidenceId(
        hash_borsh("consensus/decision-evidence", evidence)?.0,
    ))
}

pub fn finality_evidence_id(
    evidence: &FinalityEvidenceBundle,
) -> Result<FinalityEvidenceId, CryptoError> {
    evidence.validate()?;
    Ok(FinalityEvidenceId(
        hash_borsh("client/finality-evidence", evidence)?.0,
    ))
}

pub fn sync_object_hash(object_bytes: &[u8]) -> Result<Hash32, CryptoError> {
    domain_hash("sync/object", object_bytes)
}

pub fn sync_chunk_hash(
    object_id: Hash32,
    chunk_index: u32,
    chunk_bytes: &[u8],
) -> Result<Hash32, CryptoError> {
    hash_borsh("sync/chunk", &(object_id, chunk_index, chunk_bytes))
}

pub fn sync_manifest_id(manifest: &SyncManifestCore) -> Result<Hash32, CryptoError> {
    manifest.validate()?;
    hash_borsh("sync/manifest", manifest)
}

/// Commits the snapshot anchor, state root, total count and complete page chain.
pub fn execution_snapshot_manifest_id(
    snapshot: &types::ExecutionSnapshotManifest,
) -> Result<SnapshotId, CryptoError> {
    snapshot.validate()?;
    Ok(SnapshotId(
        hash_borsh("sync/execution-manifest", snapshot)?.0,
    ))
}

/// Commits one ordered account range and its exact successor page.
pub fn execution_snapshot_page_id(
    page: &types::ExecutionSnapshotPage,
) -> Result<Hash32, CryptoError> {
    page.validate()?;
    hash_borsh("sync/execution-page", page)
}

pub fn protocol_object_id(
    protocol_id: ProtocolId,
    epoch: Epoch,
    object_kind: u16,
    canonical_object_bytes: &[u8],
) -> Result<ProtocolObjectId, CryptoError> {
    if object_kind == 0 || canonical_object_bytes.is_empty() {
        return Err(ValidationError::Invalid {
            field: "protocol object",
            reason: "kind and bytes must be present",
        }
        .into());
    }
    Ok(ProtocolObjectId(
        hash_borsh(
            "consensus/protocol-object",
            &(protocol_id, epoch, object_kind, canonical_object_bytes),
        )?
        .0,
    ))
}

pub fn sync_request_id(
    action_id: ActionId,
    recipient: NodeId,
    selector: &SyncObjectSelector,
) -> Result<SyncRequestId, CryptoError> {
    selector.validate()?;
    Ok(SyncRequestId(
        hash_borsh("sync/request", &(action_id, recipient, selector))?.0,
    ))
}

pub fn sync_session_id(
    requester_node_id: NodeId,
    requester_boot_id: BootId,
    requester_lifecycle_generation: u64,
    request_id: SyncRequestId,
    attempt: u32,
) -> Result<SyncSessionId, CryptoError> {
    if requester_boot_id.is_zero() {
        return Err(ValidationError::Zero {
            field: "sync requester BootId",
        }
        .into());
    }
    Ok(SyncSessionId(
        hash_borsh(
            "sync/session",
            &(
                requester_node_id,
                requester_boot_id,
                requester_lifecycle_generation,
                request_id,
                attempt,
            ),
        )?
        .0,
    ))
}

pub fn handshake_step_digest(core: &HandshakeCore) -> Result<Hash32, CryptoError> {
    core.validate()?;
    match core {
        HandshakeCore::DialHello(value) => handshake_core_digest(HandshakeStep::DialHello, value),
        HandshakeCore::AcceptHello(value) => {
            handshake_core_digest(HandshakeStep::AcceptHello, value)
        }
        HandshakeCore::Finish(value) => handshake_core_digest(HandshakeStep::Finish, value),
        HandshakeCore::SessionAck(value) => handshake_core_digest(HandshakeStep::SessionAck, value),
    }
}

fn handshake_core_digest<T: BorshSerialize>(
    step: HandshakeStep,
    core: &T,
) -> Result<Hash32, CryptoError> {
    hash_borsh("p2p/handshake", &(step as u8, core))
}

pub fn p2p_session_id(
    dial_digest: Hash32,
    accept_digest: Hash32,
) -> Result<SessionId, CryptoError> {
    Ok(SessionId(
        hash_borsh("p2p/session", &(dial_digest, accept_digest))?.0,
    ))
}

pub fn recovery_session_id(
    node_id: NodeId,
    boot_id: BootId,
    lifecycle_generation: u64,
    recovery_counter: u64,
) -> Result<RecoverySessionId, CryptoError> {
    if boot_id.is_zero() || recovery_counter == 0 {
        return Err(ValidationError::Zero {
            field: "recovery BootId/counter",
        }
        .into());
    }
    Ok(RecoverySessionId(
        hash_borsh(
            "recovery/session",
            &(node_id, boot_id, lifecycle_generation, recovery_counter),
        )?
        .0,
    ))
}

pub fn authority_operation_id(
    node_id: NodeId,
    boot_id: BootId,
    authority_counter: u64,
    operation_kind: AuthorityOperationKind,
    durable_identity: Hash32,
) -> Result<AuthorityOperationId, CryptoError> {
    if boot_id.is_zero() || authority_counter == 0 || durable_identity.is_zero() {
        return Err(ValidationError::Zero {
            field: "authority operation identity",
        }
        .into());
    }
    Ok(AuthorityOperationId(
        hash_borsh(
            "host/authority-op",
            &(
                node_id,
                boot_id,
                authority_counter,
                operation_kind as u8,
                durable_identity,
            ),
        )?
        .0,
    ))
}

pub fn work_request_id(
    node_id: NodeId,
    boot_id: BootId,
    lifecycle_generation: u64,
    action_id: ActionId,
    attempt: u32,
) -> Result<WorkRequestId, CryptoError> {
    Ok(WorkRequestId(
        ephemeral_action_token(
            "host/work-request",
            node_id,
            boot_id,
            lifecycle_generation,
            action_id,
            attempt,
        )?
        .0,
    ))
}

pub fn timer_token(
    node_id: NodeId,
    boot_id: BootId,
    lifecycle_generation: u64,
    action_id: ActionId,
    attempt: u32,
) -> Result<TimerToken, CryptoError> {
    Ok(TimerToken(
        ephemeral_action_token(
            "host/timer-token",
            node_id,
            boot_id,
            lifecycle_generation,
            action_id,
            attempt,
        )?
        .0,
    ))
}

fn ephemeral_action_token(
    domain: &str,
    node_id: NodeId,
    boot_id: BootId,
    lifecycle_generation: u64,
    action_id: ActionId,
    attempt: u32,
) -> Result<Hash32, CryptoError> {
    if boot_id.is_zero() || action_id.is_zero() {
        return Err(ValidationError::Zero {
            field: "ephemeral action token identity",
        }
        .into());
    }
    hash_borsh(
        domain,
        &(node_id, boot_id, lifecycle_generation, action_id, attempt),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn authorization_digest(
    protocol_id: ProtocolId,
    epoch: Epoch,
    class: WorkClass,
    target: &WorkSubject,
    canonical_private_authorization_bytes: &[u8],
) -> Result<Hash32, CryptoError> {
    target.validate()?;
    if protocol_id.0 == 0 || canonical_private_authorization_bytes.is_empty() {
        return Err(ValidationError::Invalid {
            field: "authorization digest input",
            reason: "protocol ID and private bytes are required",
        }
        .into());
    }
    hash_borsh(
        "protocol/authorization",
        &(
            protocol_id,
            epoch,
            class,
            target,
            canonical_private_authorization_bytes,
        ),
    )
}
