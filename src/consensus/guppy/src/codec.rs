use crate::{
    Authentication, Block, Params, Proposal, ProposalPart, Vote, WirePayload, authentication::bad,
};
use borsh::{BorshDeserialize, BorshSerialize};
use consensus_api::{
    CodecError, MessageVerificationCache, NativeProofDescriptor, PayloadDescriptor,
    PayloadVerificationCache, ProtocolCodec,
};
use std::sync::Arc;
use types::{
    ActionObjectKind, ActionObjectRef, AuthKind, BlockId, GenesisContext, Hash32, NodeId,
    ProtocolMessage, ProtocolMessageCore, Validate,
};

pub(crate) fn encode<T: BorshSerialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    borsh::to_vec(value).map_err(bad)
}
pub(crate) fn decode<T: BorshDeserialize + BorshSerialize>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, CodecError> {
    if bytes.len() > limit {
        return Err(CodecError::TooLarge {
            actual: bytes.len(),
            maximum: limit,
        });
    }
    let value = T::try_from_slice(bytes).map_err(bad)?;
    if !types::is_canonical_encoding(&value, bytes).map_err(bad)? {
        return Err(CodecError::NonCanonical);
    }
    Ok(value)
}

fn proposal_sizes() -> Result<(usize, usize, usize), CodecError> {
    // Measure complete proposals and partitions from the fixed-size wire types,
    // without allocating a committee-sized evidence vector.
    let proposal = Proposal {
        block: Block {
            parent: Hash32::ZERO,
            value: types::BlockValue {
                block_id: BlockId::ZERO,
                parent_block_id: BlockId::ZERO,
                height: 0,
            },
            slot: 0,
            proposer: NodeId(0),
            rho: Hash32::ZERO,
            pi: [0; 96],
            signature: [0; 96],
        },
        evidence: Vec::new(),
        signature: [0; 96],
    };
    let vote = Vote {
        slot: 0,
        target: Hash32::ZERO,
        sender: NodeId(0),
        signature: [0; 96],
    };
    let base = borsh::object_length(&WirePayload::Propose(proposal.clone())).map_err(bad)?;
    let part = WirePayload::ProposalPart(ProposalPart {
        block: proposal.block,
        signature: proposal.signature,
        evidence_count: 0,
        offset: 0,
        evidence: Vec::new(),
    });
    Ok((
        base,
        borsh::object_length(&part).map_err(bad)?,
        borsh::object_length(&vote).map_err(bad)?,
    ))
}

#[derive(Clone, Debug)]
pub struct CodecDomain {
    pub chain_id: types::ChainId,
    pub genesis_hash: Hash32,
    pub epoch: types::Epoch,
    pub membership_hash: Hash32,
    pub members: Vec<NodeId>,
}

#[derive(Clone, Debug)]
pub struct Codec {
    pub(crate) context: Arc<GenesisContext>,
    #[cfg(feature = "engine")]
    pub(crate) genesis_hash: Hash32,
    #[cfg(feature = "engine")]
    pub(crate) genesis_block: BlockId,
    #[cfg(feature = "engine")]
    pub(crate) params: Params,
    pub(crate) authentication: Arc<Authentication>,
    authenticated_messages: MessageVerificationCache<Arc<WirePayload>>,
    decoded_payloads: PayloadVerificationCache<Arc<WirePayload>>,
    domain: CodecDomain,
    payloads: Vec<PayloadDescriptor>,
    pub(crate) proposal_vote_capacity: usize,
    pub(crate) part_vote_capacity: usize,
}

impl Codec {
    pub(crate) fn new(
        context: GenesisContext,
        genesis_hash: Hash32,
        genesis_block: BlockId,
    ) -> Result<Self, CodecError> {
        #[cfg(not(feature = "engine"))]
        let _ = genesis_block;
        let params: Params = context
            .manifest
            .protocol_config
            .decode_params()
            .map_err(bad)?;
        params.validate_for(
            context.manifest.expected_n,
            context.manifest.fault_bound_f,
            context.manifest.sleep_bound_s,
        )?;
        let members = context
            .committee
            .members
            .iter()
            .map(|m| m.node_id)
            .collect::<Vec<_>>();
        let authentication = Arc::new(Authentication::new(
            genesis_hash,
            members.clone(),
            &params,
            context.manifest.fault_bound_f,
        )?);
        let maximum = context
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes;
        let (base, part_base, vote_size) = proposal_sizes()?;
        let minimum = part_base
            .checked_add(vote_size)
            .ok_or_else(|| bad("Guppy part capacity overflow"))?;
        if (maximum as usize) < minimum {
            return Err(bad(format!(
                "Guppy payload bound {maximum} cannot fit a proposal partition; requires at least {minimum} bytes"
            )));
        }
        let domain = CodecDomain {
            chain_id: context.genesis.chain_id,
            genesis_hash,
            epoch: context.manifest.epoch,
            membership_hash: context.genesis.membership_hash,
            members,
        };
        Ok(Self {
            authenticated_messages: MessageVerificationCache::new(
                domain.members.len().saturating_mul(2),
            ),
            decoded_payloads: PayloadVerificationCache::new(
                domain.members.len().saturating_mul(4),
                (maximum as usize)
                    .checked_mul(domain.members.len())
                    .ok_or_else(|| bad("Guppy payload cache byte bound overflow"))?,
            ),
            context: Arc::new(context),
            #[cfg(feature = "engine")]
            genesis_hash,
            #[cfg(feature = "engine")]
            genesis_block,
            #[cfg(feature = "engine")]
            params,
            authentication,
            domain,
            payloads: crate::registration::PAYLOADS
                .iter()
                .map(|p| p.descriptor(maximum))
                .collect(),
            proposal_vote_capacity: (maximum as usize - base) / vote_size,
            part_vote_capacity: (maximum as usize - part_base) / vote_size,
        })
    }

    #[must_use]
    pub const fn domain(&self) -> &CodecDomain {
        &self.domain
    }
    #[must_use]
    pub fn fault_bound_f(&self) -> u32 {
        self.context.manifest.fault_bound_f
    }
    #[must_use]
    pub fn authentication(&self) -> &Arc<Authentication> {
        &self.authentication
    }

    /// # Errors
    /// Rejects oversize/non-canonical frames or frames with neither an
    /// authenticated statement nor an independently authenticated block.
    /// The engine verifies enclosing statements again before using their votes,
    /// READY counts or proposal eligibility; a valid block alone is not enough.
    pub fn decode_payload(&self, kind: u16, bytes: &[u8]) -> Result<WirePayload, CodecError> {
        self.decode_shared_payload(kind, bytes)
            .map(|payload| payload.as_ref().clone())
    }
    fn decode_shared_payload(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Arc<WirePayload>, CodecError> {
        let hashed = self.hash_payload(kind, bytes)?;
        self.decode_hashed_payload(kind, &hashed)
            .map(|(_, value)| value)
    }

    fn hash_payload<'a>(
        &self,
        kind: u16,
        bytes: &'a [u8],
    ) -> Result<crypto::HashedProtocolPayload<'a>, CodecError> {
        self.check_payload_bounds(kind, bytes)?;
        crypto::HashedProtocolPayload::new(bytes).map_err(bad)
    }

    fn check_payload_bounds(&self, kind: u16, bytes: &[u8]) -> Result<(), CodecError> {
        if !self.payloads.iter().any(|p| p.kind == kind) {
            return Err(CodecError::UnknownPayload { kind });
        }
        let maximum = self
            .context
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes as usize;
        if bytes.len() > maximum {
            return Err(CodecError::TooLarge {
                actual: bytes.len(),
                maximum,
            });
        }
        Ok(())
    }

    fn decode_hashed_payload(
        &self,
        kind: u16,
        hashed: &crypto::HashedProtocolPayload<'_>,
    ) -> Result<(Arc<[u8]>, Arc<WirePayload>), CodecError> {
        let bytes = hashed.bytes();
        self.check_payload_bounds(kind, bytes)?;
        self.decoded_payloads.get_or_verify(kind, hashed, || {
            let payload: WirePayload = decode(
                bytes,
                self.context
                    .genesis
                    .consensus_critical_limits
                    .max_protocol_payload_bytes as usize,
            )?;
            if payload.kind() != kind {
                return Err(bad("Guppy payload kind mismatch"));
            }
            let statement = if let WirePayload::ProposalPart(part) = &payload {
                self.verify_part(part)
            } else {
                self.authentication.verify_payload(
                    &payload
                        .clone()
                        .complete()
                        .ok_or_else(|| bad("incomplete Guppy frame"))?,
                )
            };
            if let Err(error) = statement {
                let Some(block) = payload.block() else {
                    return Err(error);
                };
                self.authentication.prevalidate_block(block)?;
            }
            Ok(Arc::new(payload))
        })
    }

    #[cfg(feature = "engine")]
    pub(crate) fn authenticate_message(
        &self,
        message: &ProtocolMessage,
        signature: Option<&crypto::VerifiedProtocolSignature>,
    ) -> Result<Arc<WirePayload>, CodecError> {
        self.authenticate_decoded_message(message, signature, || {
            let hashed = self.hash_payload(message.core.payload_kind, &message.payload_borsh)?;
            let (_, value) = self.decode_hashed_payload(message.core.payload_kind, &hashed)?;
            Ok((hashed.hash(), value))
        })
    }

    fn authenticate_decoded_message(
        &self,
        message: &ProtocolMessage,
        signature: Option<&crypto::VerifiedProtocolSignature>,
        decode: impl FnOnce() -> Result<(Hash32, Arc<WirePayload>), CodecError>,
    ) -> Result<Arc<WirePayload>, CodecError> {
        self.authenticated_messages.get_or_verify(message, || {
            message.validate()?;
            let id = crypto::message_id(&message.core).map_err(bad)?;
            if message.message_id != id {
                return Err(bad("Guppy message ID mismatch"));
            }
            let members = &self.context.committee.members;
            let index = members
                .binary_search_by_key(&message.core.sender, |m| m.node_id)
                .map_err(|_| bad("non-member Guppy forwarder"))?;
            let key = &members[index].ed25519_public_key;
            if !signature.is_some_and(|verified| verified.matches(key, id, &message.auth_tag)) {
                let signature =
                    types::Ed25519Signature(message.auth_tag.as_slice().try_into().map_err(bad)?);
                crypto::verify_ed25519(key, id.as_bytes(), &signature).map_err(bad)?;
            }
            let (hash, value) = decode()?;
            self.validate_projection(&message.core, hash, &value)?;
            Ok(value)
        })
    }

    pub(crate) fn verify_part(&self, part: &ProposalPart) -> Result<(), CodecError> {
        self.authentication.prevalidate_block(&part.block)?;
        let total = part.evidence_count as usize;
        let offset = part.offset as usize;
        if !part.block.slot.is_multiple_of(2)
            || total <= self.proposal_vote_capacity
            || offset >= total
            || !offset.is_multiple_of(self.part_vote_capacity)
            || part.evidence.len() != self.part_vote_capacity.min(total - offset)
        {
            return Err(bad("invalid Guppy proposal partition"));
        }
        let mut distinct = std::collections::BTreeSet::new();
        for vote in &part.evidence {
            self.authentication.verify_vote(vote)?;
            if vote.slot.checked_add(2) != Some(part.block.slot)
                || !distinct.insert((vote.sender, vote.target))
            {
                return Err(bad("invalid or repeated Guppy partition evidence"));
            }
        }
        Ok(())
    }
    pub(crate) fn validate_projection(
        &self,
        core: &ProtocolMessageCore,
        payload_hash: Hash32,
        payload: &WirePayload,
    ) -> Result<(), CodecError> {
        if core.chain_id != self.domain.chain_id
            || core.genesis_hash != self.domain.genesis_hash
            || core.protocol_id != crate::PROTOCOL_ID
            || core.epoch != self.domain.epoch
            || core.membership_hash != self.domain.membership_hash
            || core.auth_kind != AuthKind::Ed25519
            || self.domain.members.binary_search(&core.sender).is_err()
            || core.recipient.is_some()
            || core.consensus_position
                != (types::ConsensusPosition {
                    position_kind: types::ConsensusPositionKind::Slot,
                    instance: 0,
                    index: payload.slot(),
                })
            || core.payload_hash != payload_hash
        {
            return Err(bad("Guppy message domain/projection mismatch"));
        }
        // Only blocks and votes are forwarded; a proposal/READY envelope must be authored by its signer.
        let author = match payload {
            WirePayload::Propose(p) => Some(p.block.proposer),
            WirePayload::Ready(r) => Some(r.sender),
            WirePayload::ProposalPart(p) => Some(p.block.proposer),
            _ => None,
        };
        if author.is_some_and(|id| id != core.sender) {
            return Err(bad("Guppy envelope sender mismatch"));
        }
        Ok(())
    }
}

pub(crate) fn object_refs(payload: &WirePayload) -> Vec<ActionObjectRef> {
    payload
        .block()
        .map(|block| {
            vec![ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32(block.value.block_id.0),
            }]
        })
        .unwrap_or_default()
}

impl ProtocolCodec for Codec {
    #[cfg(feature = "engine")]
    fn proposal_start_unix_ms(&self, core: &ProtocolMessageCore) -> Option<u64> {
        if core.protocol_id != crate::PROTOCOL_ID
            || core.consensus_position.position_kind != types::ConsensusPositionKind::Slot
            || core.consensus_position.instance != 0
            || !matches!(
                core.payload_kind,
                crate::PROPOSE | crate::PROPOSAL_PART | crate::BLOCK
            )
        {
            return None;
        }
        self.params.boundary(core.consensus_position.index)
    }

    fn payload_descriptors(&self) -> &[PayloadDescriptor] {
        &self.payloads
    }
    fn native_proof_descriptors(&self) -> &[NativeProofDescriptor] {
        &[]
    }
    fn is_priority_payload(&self, kind: u16) -> bool {
        matches!(kind, crate::VOTE | crate::READY)
    }
    fn is_relay_payload(&self, kind: u16) -> bool {
        matches!(kind, crate::BLOCK | crate::VOTE)
    }
    fn sidecar_policy(
        &self,
        _core: &types::ProtocolMessageCore,
        _bytes: &[u8],
    ) -> Result<consensus_api::SidecarPolicy, CodecError> {
        // Peers reuse local candidates; missing application data follows SYNC.
        Ok(consensus_api::SidecarPolicy::Omit)
    }
    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        encode(self.decode_shared_payload(kind, bytes)?.as_ref())
    }
    fn strict_decode_and_reencode_proof(
        &self,
        kind: u16,
        _bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        Err(CodecError::UnknownProof { kind })
    }
    fn extract_native_proof_signers(
        &self,
        kind: u16,
        _bytes: &[u8],
    ) -> Result<Vec<NodeId>, CodecError> {
        Err(CodecError::UnknownProof { kind })
    }
    fn extract_object_refs(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        let payload = self.decode_shared_payload(kind, bytes)?;
        Ok(object_refs(&payload))
    }
    fn validate_received_message(
        &self,
        core: ProtocolMessageCore,
        hashed: &crypto::HashedProtocolPayload<'_>,
        auth_tag: Vec<u8>,
        signature: Option<&crypto::VerifiedProtocolSignature>,
        extract: bool,
    ) -> Result<(ProtocolMessage, Vec<ActionObjectRef>), CodecError> {
        if core.payload_hash != hashed.hash() {
            return Err(bad("Guppy payload hash mismatch"));
        }
        let (canonical, value) = self.decode_hashed_payload(core.payload_kind, hashed)?;
        let message = ProtocolMessage {
            message_id: crypto::message_id(&core).map_err(bad)?,
            core,
            payload_borsh: canonical,
            auth_tag,
        };
        let value =
            self.authenticate_decoded_message(&message, signature, || Ok((hashed.hash(), value)))?;
        let refs = if extract {
            object_refs(&value)
        } else {
            Vec::new()
        };
        Ok((message, refs))
    }
    fn validate_authenticated_payload(
        &self,
        core: &ProtocolMessageCore,
        bytes: &[u8],
        extract_object_refs: bool,
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        let hashed = self.hash_payload(core.payload_kind, bytes)?;
        let (_, payload) = self.decode_hashed_payload(core.payload_kind, &hashed)?;
        self.validate_projection(core, hashed.hash(), &payload)?;
        Ok(if extract_object_refs {
            object_refs(&payload)
        } else {
            Vec::new()
        })
    }
    fn identify_protocol_object(&self, id: Hash32, bytes: &[u8]) -> Result<u16, CodecError> {
        let block: Block = decode(
            bytes,
            self.context
                .genesis
                .consensus_critical_limits
                .max_protocol_payload_bytes as usize,
        )?;
        self.authentication.prevalidate_block(&block)?;
        if Authentication::block_id(&block)? != id {
            return Err(CodecError::UnknownProtocolObject);
        }
        Ok(crate::BLOCK)
    }
    fn validate_message_projection(
        &self,
        core: &ProtocolMessageCore,
        bytes: &[u8],
    ) -> Result<(), CodecError> {
        let hashed = self.hash_payload(core.payload_kind, bytes)?;
        let (_, payload) = self.decode_hashed_payload(core.payload_kind, &hashed)?;
        self.validate_projection(core, hashed.hash(), &payload)
    }
}
