use crate::{
    Authentication, Block, Params, Piece, Proposal, ProposalPart, WirePayload, authentication::bad,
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
    // without allocating a history-sized view.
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
        view: Arc::from([]),
        signature: [0; 96],
    };
    let piece = Piece::Block(proposal.block.clone());
    let base = borsh::object_length(&WirePayload::Propose(proposal.clone())).map_err(bad)?;
    let part = WirePayload::ProposalPart(ProposalPart {
        block: proposal.block,
        signature: proposal.signature,
        piece_count: 0,
        view_hash: Hash32::ZERO,
        offset: 0,
        pieces: Vec::new(),
    });
    Ok((
        base,
        borsh::object_length(&part).map_err(bad)?,
        borsh::object_length(&piece).map_err(bad)?,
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
    authenticated_messages: MessageVerificationCache<DecodedPayload>,
    decoded_payloads: PayloadVerificationCache<DecodedPayload>,
    domain: CodecDomain,
    payloads: Vec<PayloadDescriptor>,
    pub(crate) proposal_piece_capacity: usize,
    pub(crate) part_piece_capacity: usize,
}

type DecodedPayload = (Arc<WirePayload>, Option<Hash32>);

impl Codec {
    pub(crate) fn new(
        context: GenesisContext,
        genesis_hash: Hash32,
        genesis_block: BlockId,
    ) -> Result<Self, CodecError> {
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
            types::BlockValue {
                block_id: genesis_block,
                parent_block_id: genesis_block,
                height: 0,
            },
        )?);
        let maximum = context
            .genesis
            .consensus_critical_limits
            .max_protocol_payload_bytes;
        let (base, part_base, vote_size) = proposal_sizes()?;
        let minimum = part_base
            .checked_add(vote_size)
            .ok_or_else(|| bad("Goldfish part capacity overflow"))?;
        if (maximum as usize) < minimum {
            return Err(bad(format!(
                "Goldfish payload bound {maximum} cannot fit a proposal partition; requires at least {minimum} bytes"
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
                    .ok_or_else(|| bad("Goldfish payload cache byte bound overflow"))?,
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
            proposal_piece_capacity: (maximum as usize - base) / vote_size,
            part_piece_capacity: (maximum as usize - part_base) / vote_size,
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
    /// Rejects oversized/noncanonical frames, invalid signed statements and
    /// malformed partitions. A partition alone never authenticates a proposal.
    pub fn decode_payload(&self, kind: u16, bytes: &[u8]) -> Result<WirePayload, CodecError> {
        self.decode_shared_payload(kind, bytes)
            .map(|(payload, _)| payload.as_ref().clone())
    }

    fn decode_shared_payload(&self, kind: u16, bytes: &[u8]) -> Result<DecodedPayload, CodecError> {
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
        self.decoded_payloads.get_or_verify(kind, bytes, || {
            let payload: WirePayload = decode(
                bytes,
                self.context
                    .genesis
                    .consensus_critical_limits
                    .max_protocol_payload_bytes as usize,
            )?;
            if payload.kind() != kind {
                return Err(bad("Goldfish payload kind mismatch"));
            }
            match &payload {
                WirePayload::ProposalPart(part) => self.verify_part(part)?,
                WirePayload::Propose(p) => self.authentication.verify_proposal(p)?,
                WirePayload::Block(b) => self.authentication.prevalidate_block(b)?,
                WirePayload::Vote(v) => self.authentication.verify_vote(v)?,
            }
            let proposal_id = if let WirePayload::Propose(p) = &payload {
                Some(crate::Authentication::proposal_id(
                    &p.block,
                    u32::try_from(p.view.len()).map_err(bad)?,
                    crate::Authentication::view_hash(&p.view)?,
                    &p.signature,
                )?)
            } else {
                None
            };
            Ok((Arc::new(payload), proposal_id))
        })
    }

    pub(crate) fn authenticate_message(
        &self,
        message: &ProtocolMessage,
        signature: Option<&crypto::VerifiedProtocolSignature>,
    ) -> Result<(Arc<WirePayload>, Option<Hash32>), CodecError> {
        self.authenticated_messages.get_or_verify(message, || {
            message.validate()?;
            let id = crypto::message_id(&message.core).map_err(bad)?;
            if message.message_id != id {
                return Err(bad("Goldfish message ID mismatch"));
            }
            let members = &self.context.committee.members;
            let index = members
                .binary_search_by_key(&message.core.sender, |m| m.node_id)
                .map_err(|_| bad("non-member Goldfish forwarder"))?;
            let key = &members[index].ed25519_public_key;
            if !signature.is_some_and(|verified| verified.matches(key, id, &message.auth_tag)) {
                let signature =
                    types::Ed25519Signature(message.auth_tag.as_slice().try_into().map_err(bad)?);
                crypto::verify_ed25519(key, id.as_bytes(), &signature).map_err(bad)?;
            }
            let (payload, proposal_id) =
                self.decode_shared_payload(message.core.payload_kind, &message.payload_borsh)?;
            self.validate_projection(&message.core, &message.payload_borsh, &payload)?;
            Ok((payload, proposal_id))
        })
    }

    pub(crate) fn verify_part(&self, part: &ProposalPart) -> Result<(), CodecError> {
        self.authentication.verify_proposal_commitment(
            &part.block,
            part.piece_count,
            part.view_hash,
            &part.signature,
        )?;
        let total = part.piece_count as usize;
        let offset = part.offset as usize;
        if total <= self.proposal_piece_capacity
            || offset >= total
            || !offset.is_multiple_of(self.part_piece_capacity)
            || part.pieces.len() != self.part_piece_capacity.min(total - offset)
        {
            return Err(bad("invalid Goldfish proposal partition"));
        }
        let mut previous = None;
        let verified = self.authentication.verified_piece_sets();
        for piece in &part.pieces {
            let bytes = borsh::to_vec(piece).map_err(bad)?;
            if previous.as_ref().is_some_and(|p| *p >= bytes) {
                return Err(bad("noncanonical Goldfish partition"));
            }
            previous = Some(bytes);
            if piece.slot() >= part.block.slot {
                return Err(bad("partition contains nonhistorical piece"));
            }
            self.authentication
                .verify_historical_piece(piece, &verified)?;
        }
        Ok(())
    }
    pub(crate) fn validate_projection(
        &self,
        core: &ProtocolMessageCore,
        bytes: &[u8],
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
            || core.payload_hash != crypto::payload_hash(bytes).map_err(bad)?
        {
            return Err(bad("Goldfish message domain/projection mismatch"));
        }
        // Every valid Goldfish message can be forwarded by any authenticated member.
        Ok(())
    }
}

pub(crate) fn object_refs(payload: &WirePayload) -> Vec<ActionObjectRef> {
    let mut blocks = Vec::new();
    match payload {
        WirePayload::Block(b) => blocks.push(b),
        WirePayload::Propose(p) => {
            blocks.push(&p.block);
            blocks.extend(p.view.iter().filter_map(|piece| {
                if let Piece::Block(b) = piece {
                    Some(b)
                } else {
                    None
                }
            }));
        }
        WirePayload::ProposalPart(p) => {
            blocks.push(&p.block);
            blocks.extend(p.pieces.iter().filter_map(|piece| {
                if let Piece::Block(b) = piece {
                    Some(b)
                } else {
                    None
                }
            }));
        }
        WirePayload::Vote(_) => {}
    }
    let mut refs = blocks
        .into_iter()
        .map(|b| ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32(b.value.block_id.0),
        })
        .collect::<Vec<_>>();
    refs.sort_by_key(|r| r.object_id);
    refs.dedup();
    refs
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
        kind == crate::VOTE
    }
    fn is_relay_payload(&self, kind: u16) -> bool {
        self.payloads.iter().any(|payload| payload.kind == kind)
    }
    fn sidecar_policy(
        &self,
        _core: &types::ProtocolMessageCore,
        _bytes: &[u8],
    ) -> Result<consensus_api::SidecarPolicy, CodecError> {
        // Reuse a local candidate before fetching a missing application block.
        Ok(consensus_api::SidecarPolicy::Omit)
    }
    fn strict_decode_and_reencode_payload(
        &self,
        kind: u16,
        bytes: &[u8],
    ) -> Result<Vec<u8>, CodecError> {
        encode(self.decode_shared_payload(kind, bytes)?.0.as_ref())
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
        let (payload, _) = self.decode_shared_payload(kind, bytes)?;
        Ok(object_refs(&payload))
    }
    fn validate_received_message(
        &self,
        message: &ProtocolMessage,
        signature: Option<&crypto::VerifiedProtocolSignature>,
        extract: bool,
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        let (payload, _) = self.authenticate_message(message, signature)?;
        Ok(if extract {
            object_refs(&payload)
        } else {
            Vec::new()
        })
    }
    fn validate_authenticated_payload(
        &self,
        core: &ProtocolMessageCore,
        bytes: &[u8],
        extract_object_refs: bool,
    ) -> Result<Vec<ActionObjectRef>, CodecError> {
        let (payload, _) = self.decode_shared_payload(core.payload_kind, bytes)?;
        self.validate_projection(core, bytes, &payload)?;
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
        let (payload, _) = self.decode_shared_payload(core.payload_kind, bytes)?;
        self.validate_projection(core, bytes, &payload)
    }
}
