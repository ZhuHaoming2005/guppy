use crate::{Block, Params, Payload, Piece, Proposal, Vote};
use borsh::BorshSerialize;
use consensus_api::CodecError;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, Weak},
};
use types::{BlockValue, Hash32, NodeId, Validate};

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn bad(error: impl ToString) -> CodecError {
    CodecError::Decode(error.to_string())
}

/// Domain-bound unique BLS signatures. The VRF input includes the member ID,
/// so published evaluations of other members cannot be interpolated at this input.
#[derive(Clone, Debug)]
pub struct Authentication {
    domain: Hash32,
    members: Vec<NodeId>,
    keys: crypto::ThresholdPublicKeys,
    params: Params,
    genesis: BlockValue,
    verified: crypto::VerifiedStatementCache,
    verified_proposals: crypto::VerifiedStatementCache,
    verified_piece_cache: Arc<Mutex<VerifiedPieces>>,
    view_hashes: Arc<Mutex<BTreeMap<usize, CachedViewHash>>>,
    #[cfg(test)]
    verifications: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Debug)]
struct CachedViewHash {
    // Weak slices pin their whole allocation; Vec drops its buffer with the last owner.
    view: Weak<Vec<Piece>>,
    hash: Hash32,
}

#[derive(Debug, Default)]
struct VerifiedPieces {
    pieces: im::OrdSet<Hash32>,
    order: std::collections::VecDeque<Hash32>,
}

impl VerifiedPieces {
    fn install(&mut self, ids: &BTreeSet<Hash32>, capacity: usize) {
        for id in ids {
            if self.pieces.contains(id) {
                continue;
            }
            if self.pieces.len() >= capacity
                && let Some(oldest) = self.order.pop_front()
            {
                self.pieces.remove(&oldest);
            }
            self.pieces.insert(*id);
            self.order.push_back(*id);
        }
    }
}

impl Authentication {
    /// # Errors
    /// Returns an encoding/hash failure for the complete signed vote.
    pub fn vote_id(vote: &Vote) -> Result<Hash32, CodecError> {
        crypto::hash_borsh("GOLDFISH_VOTE_OBJECT", vote).map_err(bad)
    }
    /// # Errors
    /// Rejects non-canonical membership and invalid key commitments.
    pub fn new(
        domain: Hash32,
        members: Vec<NodeId>,
        params: &Params,
        f: u32,
        genesis: BlockValue,
    ) -> Result<Self, CodecError> {
        if domain.is_zero()
            || members.is_empty()
            || members.iter().any(|id| id.get() == 0)
            || members.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(bad("invalid Goldfish authentication domain"));
        }
        let n = u32::try_from(members.len()).map_err(bad)?;
        params.validate_for(n, f, 0)?;
        let quorum = usize::try_from(Params::key_quorum(n, f)).map_err(bad)?;
        let keys = crypto::ThresholdPublicKeys::from_bytes(
            &params.threshold_public_keys,
            members.len(),
            quorum,
        )
        .map_err(bad)?;
        Ok(Self {
            verified: crypto::VerifiedStatementCache::new(members.len().saturating_mul(64)),
            verified_proposals: crypto::VerifiedStatementCache::new(
                members.len().saturating_mul(64),
            ),
            verified_piece_cache: Arc::default(),
            view_hashes: Arc::default(),
            #[cfg(test)]
            verifications: std::sync::Arc::default(),
            domain,
            members,
            keys,
            params: params.clone(),
            genesis,
        })
    }

    #[must_use]
    pub fn members(&self) -> &[NodeId] {
        &self.members
    }

    /// # Errors
    /// Rejects a key belonging to another member.
    pub fn check_secret(
        &self,
        sender: NodeId,
        key: &crypto::ThresholdSecretShare,
    ) -> Result<(), CodecError> {
        self.keys
            .check_secret(self.index(sender)?, key)
            .map_err(bad)
    }

    fn index(&self, sender: NodeId) -> Result<usize, CodecError> {
        self.members
            .binary_search(&sender)
            .map_err(|_| bad("non-member Goldfish signer"))
    }

    fn digest<T: BorshSerialize>(&self, purpose: &str, value: &T) -> Result<Hash32, CodecError> {
        crypto::hash_borsh(purpose, &(crate::PROTOCOL_ID, self.domain, value)).map_err(bad)
    }

    fn verify(
        &self,
        sender: NodeId,
        digest: Hash32,
        signature: &crypto::ThresholdSignature,
    ) -> Result<(), CodecError> {
        let index = self.index(sender)?;
        self.verified.verify(sender, digest, *signature, || {
            #[cfg(test)]
            self.verifications
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.keys
                .authenticate_share(index, digest.as_bytes(), signature)
                .map(|_| ())
                .map_err(bad)
        })
    }

    /// # Errors
    /// Rejects an encoding failure.
    pub fn block_id(block: &Block) -> Result<Hash32, CodecError> {
        crypto::hash_borsh("GOLDFISH_BLOCK", block).map_err(bad)
    }

    fn block_digest(&self, block: &Block) -> Result<Hash32, CodecError> {
        self.digest(
            "GOLDFISH_BLOCK_SIGNATURE",
            &(
                block.parent,
                &block.value,
                block.slot,
                block.proposer,
                block.rho,
                block.pi,
            ),
        )
    }

    /// Creates a signed block after the application validates/builds its value.
    /// # Errors
    /// Rejects an invalid signer, value or slot.
    pub fn sign_block(
        &self,
        key: &crypto::ThresholdSecretShare,
        proposer: NodeId,
        slot: u64,
        parent: Hash32,
        value: BlockValue,
    ) -> Result<Block, CodecError> {
        self.check_secret(proposer, key)?;
        let (rho, pi) = self.open(key, proposer, crate::BLOCK, slot)?;
        let mut block = Block {
            parent,
            value,
            slot,
            proposer,
            rho,
            pi,
            signature: [0; 96],
        };
        block.signature = key.sign(self.block_digest(&block)?.as_bytes());
        self.prevalidate_block(&block)?;
        Ok(block)
    }

    /// # Errors
    /// Rejects malformed, foreign or incorrectly signed block metadata/VRFs.
    pub fn prevalidate_block(&self, block: &Block) -> Result<(), CodecError> {
        block.value.validate()?;
        if block.slot == 0
            || block.parent.is_zero()
            || block.value.height == 0
            || block.value.block_id.is_zero()
        {
            return Err(bad("invalid Goldfish block coordinates"));
        }
        self.verify_lottery(
            block.proposer,
            crate::BLOCK,
            block.slot,
            block.rho,
            &block.pi,
        )?;
        self.verify(block.proposer, self.block_digest(block)?, &block.signature)
    }

    /// # Errors
    /// Rejects a foreign signing key or malformed vote.
    pub fn sign_vote(
        &self,
        key: &crypto::ThresholdSecretShare,
        sender: NodeId,
        slot: u64,
        target: Hash32,
    ) -> Result<Vote, CodecError> {
        self.check_secret(sender, key)?;
        let (rho, pi) = self.open(key, sender, crate::VOTE, slot)?;
        let signature = key.sign(
            self.digest("GOLDFISH_VOTE", &(sender, slot, target, rho, pi))?
                .as_bytes(),
        );
        let vote = Vote {
            slot,
            target,
            sender,
            rho,
            pi,
            signature,
        };
        self.verify_vote(&vote)?;
        Ok(vote)
    }

    /// # Errors
    /// Rejects invalid membership, signature or coordinates; target availability is an engine predicate.
    pub fn verify_vote(&self, vote: &Vote) -> Result<(), CodecError> {
        if self.params.boundary(vote.slot).is_none() || vote.target.is_zero() {
            return Err(bad("invalid Goldfish vote"));
        }
        self.verify_lottery(vote.sender, crate::VOTE, vote.slot, vote.rho, &vote.pi)?;
        self.verify(
            vote.sender,
            self.digest(
                "GOLDFISH_VOTE",
                &(vote.sender, vote.slot, vote.target, vote.rho, vote.pi),
            )?,
            &vote.signature,
        )
    }

    /// Opens a domain- and purpose-separated lottery, independently of block contents.
    /// # Errors
    /// Rejects foreign keys, unknown tags and slot zero.
    pub fn open(
        &self,
        key: &crypto::ThresholdSecretShare,
        sender: NodeId,
        tag: u16,
        slot: u64,
    ) -> Result<(Hash32, crypto::ThresholdSignature), CodecError> {
        self.check_secret(sender, key)?;
        if !matches!(tag, crate::BLOCK | crate::VOTE) || slot == 0 {
            return Err(bad("invalid lottery input"));
        }
        let pi = key.sign(
            self.digest("GOLDFISH_VRF_INPUT", &(sender, tag, slot))?
                .as_bytes(),
        );
        let rho = self.digest("GOLDFISH_VRF_OUTPUT", &(sender, tag, slot, pi))?;
        Ok((rho, pi))
    }

    fn verify_lottery(
        &self,
        sender: NodeId,
        tag: u16,
        slot: u64,
        rho: Hash32,
        pi: &crypto::ThresholdSignature,
    ) -> Result<(), CodecError> {
        self.verify(
            sender,
            self.digest("GOLDFISH_VRF_INPUT", &(sender, tag, slot))?,
            pi,
        )?;
        let probability = if tag == crate::BLOCK {
            self.params.proposal_probability_ppm
        } else {
            self.params.vote_probability_ppm
        };
        if rho != self.digest("GOLDFISH_VRF_OUTPUT", &(sender, tag, slot, pi))?
            || !Params::wins(rho, probability)
        {
            return Err(bad("Goldfish lottery proof/output is not winning"));
        }
        Ok(())
    }

    /// # Errors
    /// Rejects invalid pieces and encoding errors.
    pub fn canonical_view(mut view: Vec<Piece>) -> Result<Vec<Piece>, CodecError> {
        let mut encoded = view
            .drain(..)
            .map(|p| borsh::to_vec(&p).map(|b| (b, p)).map_err(bad))
            .collect::<Result<Vec<_>, _>>()?;
        encoded.sort_by(|a, b| a.0.cmp(&b.0));
        encoded.dedup_by(|a, b| a.0 == b.0);
        Ok(encoded.into_iter().map(|(_, p)| p).collect())
    }

    /// # Errors
    /// Rejects a foreign key or invalid signed proposal evidence.
    pub fn sign_proposal(
        &self,
        key: &crypto::ThresholdSecretShare,
        block: Block,
        view: Vec<Piece>,
    ) -> Result<Proposal, CodecError> {
        self.sign_canonical_proposal(key, block, Self::canonical_view(view)?.into())
    }

    // Reuses the engine's immutable canonical view. Whole-view verification
    // below still rejects noncanonical order and invalid inline coordinates.
    pub(crate) fn sign_canonical_proposal(
        &self,
        key: &crypto::ThresholdSecretShare,
        block: Block,
        view: Arc<Vec<Piece>>,
    ) -> Result<Proposal, CodecError> {
        self.check_secret(block.proposer, key)?;
        let digest = self.proposal_digest(
            &block,
            u32::try_from(view.len()).map_err(bad)?,
            self.shared_view_hash(&view)?,
        )?;
        let signature = key.sign(digest.as_bytes());
        let proposal = Proposal {
            block,
            view,
            signature,
        };
        self.verify_proposal_digest(&proposal, digest)?;
        Ok(proposal)
    }

    /// # Errors
    /// Rejects invalid membership, signatures, lotteries and malformed views.
    pub fn verify_payload(&self, payload: &Payload) -> Result<(), CodecError> {
        match payload {
            Payload::Block(b) => self.prevalidate_block(b),
            Payload::Vote(v) => self.verify_vote(v),
            Payload::Propose(p) => self.verify_proposal(p).map(drop),
        }
    }

    /// # Errors
    /// Rejects views that cannot be canonically encoded.
    pub fn view_hash(view: &[Piece]) -> Result<Hash32, CodecError> {
        crypto::hash_borsh("GOLDFISH_VIEW", &view).map_err(bad)
    }

    pub(crate) fn shared_view_hash(&self, view: &Arc<Vec<Piece>>) -> Result<Hash32, CodecError> {
        let key = Arc::as_ptr(view) as usize;
        if let Ok(hashes) = self.view_hashes.lock()
            && let Some(cached) = hashes.get(&key)
            && cached
                .view
                .upgrade()
                .is_some_and(|cached| Arc::ptr_eq(&cached, view))
        {
            return Ok(cached.hash);
        }
        let hash = Self::view_hash(view)?;
        if let Ok(mut hashes) = self.view_hashes.lock() {
            let capacity = self.members.len().saturating_mul(64);
            if hashes.len() >= capacity {
                hashes.retain(|_, cached| cached.view.strong_count() != 0);
            }
            if hashes.len() < capacity || hashes.contains_key(&key) {
                hashes.insert(
                    key,
                    CachedViewHash {
                        view: Arc::downgrade(view),
                        hash,
                    },
                );
            }
        }
        Ok(hash)
    }

    fn proposal_digest(
        &self,
        block: &Block,
        count: u32,
        view_hash: Hash32,
    ) -> Result<Hash32, CodecError> {
        self.digest("GOLDFISH_PROPOSAL", &(block, count, view_hash))
    }

    pub(crate) fn proposal_id(
        block: &Block,
        count: u32,
        view_hash: Hash32,
        signature: &crypto::ThresholdSignature,
    ) -> Result<Hash32, CodecError> {
        crypto::hash_borsh(
            "GOLDFISH_PROPOSAL_ID",
            &(block, count, view_hash, signature),
        )
        .map_err(bad)
    }

    pub(crate) fn verify_proposal_commitment(
        &self,
        block: &Block,
        count: u32,
        view_hash: Hash32,
        signature: &crypto::ThresholdSignature,
    ) -> Result<(), CodecError> {
        self.prevalidate_block(block)?;
        self.verify(
            block.proposer,
            self.proposal_digest(block, count, view_hash)?,
            signature,
        )
    }

    /// Checks the complete view once per exact signed commitment. The bounded
    /// caches store verdicts, never historical payload copies or application validity.
    /// A bounded FIFO retains exact piece verdicts. Every new view still
    /// checks ordering and inline coordinates; the protocol resolves external references.
    /// # Errors
    /// Rejects invalid signatures, lotteries, ordering or inline coordinates.
    pub fn verify_proposal(&self, p: &Proposal) -> Result<Hash32, CodecError> {
        let count = u32::try_from(p.view.len()).map_err(bad)?;
        let view_hash = self.shared_view_hash(&p.view)?;
        let digest = self.proposal_digest(&p.block, count, view_hash)?;
        self.verify_proposal_digest(p, digest)?;
        Self::proposal_id(&p.block, count, view_hash, &p.signature)
    }

    pub(crate) fn verified_pieces(&self) -> im::OrdSet<Hash32> {
        self.verified_piece_cache
            .lock()
            .map(|views| views.pieces.clone())
            .unwrap_or_default()
    }

    pub(crate) fn verify_historical_piece(
        &self,
        piece: &Piece,
        verified: &im::OrdSet<Hash32>,
    ) -> Result<(), CodecError> {
        let id = self.digest("GOLDFISH_VERIFIED_PIECE", piece)?;
        if verified.contains(&id) {
            return Ok(());
        }
        match piece {
            Piece::Block(block) => self.prevalidate_block(block),
            Piece::Vote(vote) => self.verify_vote(vote),
        }
    }

    // Only callers that derived the digest from this exact proposal may reuse it.
    fn verify_proposal_digest(&self, p: &Proposal, digest: Hash32) -> Result<(), CodecError> {
        self.verified_proposals
            .verify(p.block.proposer, digest, p.signature, || {
                self.prevalidate_block(&p.block)?;
                self.verify(p.block.proposer, digest, &p.signature)?;
                let verified_pieces_snapshot = self.verified_pieces();
                let mut verified_pieces = BTreeSet::new();
                let genesis = Hash32(self.genesis.block_id.0);
                let mut blocks = BTreeMap::new();
                let mut votes = BTreeMap::<NodeId, BTreeSet<Hash32>>::new();
                // The common domain prefix preserves piece ordering and also
                // supplies the exact bytes for the authentication-cache digest.
                let mut previous =
                    borsh::to_vec(&(crate::PROTOCOL_ID, self.domain)).map_err(bad)?;
                let prefix_len = previous.len();
                let mut bytes = previous.clone();
                for piece in p.view.iter() {
                    bytes.truncate(prefix_len);
                    piece.serialize(&mut bytes).map_err(bad)?;
                    if previous >= bytes || piece.slot() >= p.block.slot {
                        return Err(bad("noncanonical or nonhistorical Goldfish view"));
                    }
                    // The exact canonical piece includes the signer, coordinates,
                    // lottery and signature. Reuse only immutable authentication,
                    // never target availability or application validity.
                    let piece_id =
                        crypto::domain_hash("GOLDFISH_VERIFIED_PIECE", &bytes).map_err(bad)?;
                    let authenticated = verified_pieces_snapshot.contains(&piece_id);
                    match piece {
                        Piece::Block(b) => {
                            if !authenticated {
                                self.prevalidate_block(b)?;
                            }
                            blocks.insert(Self::block_id(b)?, b);
                        }
                        Piece::Vote(v) => {
                            let targets = votes.entry(v.sender).or_default();
                            if v.slot != p.block.slot - 1
                                || !targets.insert(v.target)
                                || targets.len() > 2
                            {
                                return Err(bad("proposal vote window or equivocation quota"));
                            }
                            if !authenticated {
                                self.verify_vote(v)?;
                            }
                        }
                    }
                    verified_pieces.insert(piece_id);
                    std::mem::swap(&mut previous, &mut bytes);
                }
                let reference = |id: Hash32| {
                    if id == genesis {
                        Some((&self.genesis, 0))
                    } else {
                        blocks.get(&id).map(|b| (&b.value, b.slot))
                    }
                };
                for b in blocks.values().copied().chain(std::iter::once(&p.block)) {
                    let Some((parent, slot)) = reference(b.parent) else {
                        continue;
                    };
                    if b.value.parent_block_id != parent.block_id
                        || parent.height.checked_add(1) != Some(b.value.height)
                        || b.slot <= slot
                    {
                        return Err(bad("invalid Goldfish proposal ancestry"));
                    }
                }
                for piece in p.view.iter() {
                    if let Piece::Vote(v) = piece
                        && reference(v.target).is_some_and(|(_, slot)| slot > v.slot)
                    {
                        return Err(bad("proposal votes before target exists"));
                    }
                }
                if let Ok(mut views) = self.verified_piece_cache.lock() {
                    views.install(&verified_pieces, self.members.len().saturating_mul(128));
                }
                Ok(())
            })
    }
}
#[cfg(all(test, feature = "engine"))]
mod tests {
    use super::*;

    #[test]
    fn votes_require_a_representable_schedule_boundary() {
        let (context, keys) = crate::tests::fixture();
        let bundle = crate::VerifierBundle::new(context).unwrap();
        let auth = bundle.codec().authentication();
        let last =
            (u64::MAX - auth.params.schedule_origin_unix_ms) / (4 * auth.params.delta_ms) + 1;
        let target = Hash32(auth.genesis.block_id.0);
        auth.sign_vote(&keys[1], NodeId(2), last, target).unwrap();
        for slot in [0, last + 1, u64::MAX] {
            assert!(auth.sign_vote(&keys[1], NodeId(2), slot, target).is_err());
            if slot == 0 {
                continue;
            }
            let (rho, pi) = auth.open(&keys[1], NodeId(2), crate::VOTE, slot).unwrap();
            let signature = keys[1].sign(
                auth.digest("GOLDFISH_VOTE", &(NodeId(2), slot, target, rho, pi))
                    .unwrap()
                    .as_bytes(),
            );
            assert!(
                auth.verify_vote(&Vote {
                    slot,
                    target,
                    sender: NodeId(2),
                    rho,
                    pi,
                    signature,
                })
                .is_err()
            );
        }
    }

    #[test]
    fn piece_verdict_cache_is_bounded_and_preserves_snapshots() {
        let mut cache = VerifiedPieces::default();
        let a = Hash32([1; 32]);
        let b = Hash32([2; 32]);
        let c = Hash32([3; 32]);
        cache.install(&BTreeSet::from([a, b]), 2);
        let snapshot = cache.pieces.clone();
        cache.install(&BTreeSet::from([b, c]), 2);
        assert_eq!(cache.pieces.len(), 2);
        assert!(!cache.pieces.contains(&a));
        assert!(cache.pieces.contains(&b));
        assert!(snapshot.contains(&a));
    }

    #[test]
    fn shared_view_hash_matches_canonical_bytes_and_invalidates_on_mutation() {
        let (context, keys) = crate::tests::fixture();
        let bundle = crate::VerifierBundle::new(context).unwrap();
        let auth = bundle.codec().authentication();
        let vote = auth
            .sign_vote(&keys[0], NodeId(1), 1, Hash32(auth.genesis.block_id.0))
            .unwrap();
        let mut view: Arc<Vec<Piece>> = vec![Piece::Vote(vote)].into();
        let expected = Authentication::view_hash(&view).unwrap();
        for _ in 0..3 {
            assert_eq!(auth.shared_view_hash(&view).unwrap(), expected);
        }
        assert_eq!(
            Arc::strong_count(&view),
            1,
            "hash cache must not retain views"
        );
        let previous = Arc::downgrade(&view);
        let Piece::Vote(vote) = &mut Arc::make_mut(&mut view)[0] else {
            unreachable!()
        };
        vote.signature[0] ^= 1;
        assert!(previous.upgrade().is_none());
        assert_ne!(auth.shared_view_hash(&view).unwrap(), expected);
        assert_eq!(
            auth.shared_view_hash(&view).unwrap(),
            Authentication::view_hash(&view).unwrap()
        );
        for slot in 2..=600 {
            let Piece::Vote(vote) = &mut Arc::make_mut(&mut view)[0] else {
                unreachable!()
            };
            vote.slot = slot;
            auth.shared_view_hash(&view).unwrap();
            assert!(auth.view_hashes.lock().unwrap().len() <= auth.members.len() * 64);
        }
        let key = Arc::as_ptr(&view) as usize;
        drop(view);
        assert!(
            auth.view_hashes.lock().unwrap()[&key]
                .view
                .upgrade()
                .is_none()
        );
    }

    #[test]
    fn growing_views_reuse_exact_history_without_trusting_changed_pieces() {
        let (context, keys) = crate::tests::fixture();
        let bundle = crate::VerifierBundle::new(context).unwrap();
        let auth = bundle.codec().authentication();
        let mut value = auth.genesis.clone();
        let mut parent = Hash32(value.block_id.0);
        let mut view = Vec::new();
        for slot in 1_u64..=40 {
            let mut bytes = [7; 32];
            bytes[..8].copy_from_slice(&slot.to_le_bytes());
            let block = auth
                .sign_block(
                    &keys[0],
                    NodeId(1),
                    slot,
                    parent,
                    types::BlockValue {
                        block_id: types::BlockId(bytes),
                        parent_block_id: value.block_id,
                        height: slot,
                    },
                )
                .unwrap();
            let before = auth
                .verifications
                .load(std::sync::atomic::Ordering::Relaxed);
            let proposal = auth
                .sign_proposal(&keys[0], block.clone(), view.clone())
                .unwrap();
            let pairings = auth
                .verifications
                .load(std::sync::atomic::Ordering::Relaxed)
                - before;
            assert!(
                pairings <= 11,
                "slot {slot} repeated historical pairings: {pairings}"
            );
            if slot == 40 {
                assert!(Arc::ptr_eq(&proposal.view, &proposal.clone().view));
                assert_eq!(
                    borsh::to_vec(&proposal).unwrap(),
                    borsh::to_vec(&(
                        proposal.block.clone(),
                        proposal.view.to_vec(),
                        proposal.signature
                    ))
                    .unwrap(),
                    "shared views must retain the canonical Vec wire encoding"
                );
                let mut reordered = proposal.view.to_vec();
                reordered.reverse();
                reordered.push(reordered[0].clone());
                let signed = auth
                    .sign_proposal(&keys[0], block.clone(), reordered)
                    .unwrap();
                assert_eq!(
                    borsh::to_vec(&signed).unwrap(),
                    borsh::to_vec(&proposal).unwrap()
                );
                let mut forged = proposal.clone();
                let Piece::Block(old) = &mut Arc::make_mut(&mut forged.view)[0] else {
                    unreachable!()
                };
                old.signature[0] ^= 1;
                let digest = auth
                    .proposal_digest(
                        &forged.block,
                        u32::try_from(forged.view.len()).unwrap(),
                        Authentication::view_hash(&forged.view).unwrap(),
                    )
                    .unwrap();
                forged.signature = keys[0].sign(digest.as_bytes());
                assert!(auth.verify_proposal(&forged).is_err());
                auth.verify_proposal(&proposal).unwrap();
                let views = auth.verified_piece_cache.lock().unwrap();
                assert!(views.pieces.len() <= auth.members.len() * 128);
            }
            view.retain(|p| matches!(p, Piece::Block(_)));
            let previous_parent = block.parent;
            value = block.value.clone();
            parent = Authentication::block_id(&block).unwrap();
            view.push(Piece::Block(block));
            for (index, key) in keys.iter().enumerate().skip(1) {
                let sender = NodeId(u32::try_from(index).unwrap() + 1);
                view.push(Piece::Block(
                    auth.sign_block(key, sender, slot, previous_parent, value.clone())
                        .unwrap(),
                ));
            }
            for (index, key) in keys.iter().enumerate() {
                let sender = NodeId(u32::try_from(index).unwrap() + 1);
                view.push(Piece::Vote(
                    auth.sign_vote(key, sender, slot, parent).unwrap(),
                ));
            }
        }
    }

    #[test]
    fn whole_view_verdict_survives_signature_eviction_and_never_trusts_a_manifest_alone() {
        let (context, keys) = crate::tests::fixture();
        let bundle = crate::VerifierBundle::new(context).unwrap();
        let auth = bundle.codec().authentication();
        let mut value = auth.genesis.clone();
        let mut head = Hash32(value.block_id.0);
        let mut view = Vec::new();
        for slot in 1_u64..=512 {
            let mut id = [5; 32];
            id[..8].copy_from_slice(&slot.to_le_bytes());
            let block = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    slot,
                    head,
                    BlockValue {
                        block_id: types::BlockId(id),
                        parent_block_id: value.block_id,
                        height: slot,
                    },
                )
                .unwrap();
            head = Authentication::block_id(&block).unwrap();
            value = block.value.clone();
            view.push(Piece::Block(block));
        }
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                513,
                head,
                BlockValue {
                    block_id: types::BlockId([6; 32]),
                    parent_block_id: value.block_id,
                    height: 513,
                },
            )
            .unwrap();
        let p = auth.sign_proposal(&keys[1], block, view).unwrap();
        let before = auth
            .verifications
            .load(std::sync::atomic::Ordering::Relaxed);
        for _ in 0..3 {
            auth.verify_proposal(&p).unwrap();
        }
        assert_eq!(
            auth.verifications
                .load(std::sync::atomic::Ordering::Relaxed),
            before,
            "identical long views must not repeat pairings"
        );
        for corrupt_signature in [false, true] {
            let mut forged = p.clone();
            if corrupt_signature {
                let Piece::Block(block) = &mut Arc::make_mut(&mut forged.view)[0] else {
                    unreachable!()
                };
                block.signature[0] ^= 1;
            } else {
                let duplicate = forged.view[0].clone();
                Arc::make_mut(&mut forged.view).push(duplicate);
            }
            let count = u32::try_from(forged.view.len()).unwrap();
            let hash = Authentication::view_hash(&forged.view).unwrap();
            forged.signature = keys[1].sign(
                auth.proposal_digest(&forged.block, count, hash)
                    .unwrap()
                    .as_bytes(),
            );
            auth.verify_proposal_commitment(&forged.block, count, hash, &forged.signature)
                .unwrap();
            assert!(auth.verify_proposal(&forged).is_err());
            assert!(
                auth.verify_proposal(&forged).is_err(),
                "failed views must not be cached"
            );
        }
        auth.verify_proposal(&p).unwrap();
    }
}

#[cfg(all(test, feature = "engine"))]
mod partition_cache_tests {
    use super::*;
    #[test]
    fn partition_verification_reuses_exact_history_and_rejects_changed_pieces() {
        let (_, bundle, keys) = crate::tests::setup(4096);
        let codec = bundle.codec();
        let auth = codec.authentication();
        let mut value = auth.genesis.clone();
        let mut head = Hash32(value.block_id.0);
        let mut view = Vec::new();
        for slot in 1_u64..=512 {
            let mut id = [5; 32];
            id[..8].copy_from_slice(&slot.to_le_bytes());
            let block = auth
                .sign_block(
                    &keys[1],
                    NodeId(2),
                    slot,
                    head,
                    BlockValue {
                        block_id: types::BlockId(id),
                        parent_block_id: value.block_id,
                        height: slot,
                    },
                )
                .unwrap();
            head = Authentication::block_id(&block).unwrap();
            value = block.value.clone();
            view.push(Piece::Block(block));
        }
        let block = auth
            .sign_block(
                &keys[1],
                NodeId(2),
                513,
                head,
                BlockValue {
                    block_id: types::BlockId([6; 32]),
                    parent_block_id: value.block_id,
                    height: 513,
                },
            )
            .unwrap();
        let proposal = auth.sign_proposal(&keys[1], block, view).unwrap();
        let count = || {
            auth.verifications
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = count();
        auth.verify_proposal(&proposal).unwrap();
        eprintln!("CPU_PROBE whole_view warm_pairings={}", count() - before);
        let parts = proposal
            .view
            .chunks(codec.part_piece_capacity)
            .enumerate()
            .map(|(index, pieces)| crate::ProposalPart {
                block: proposal.block.clone(),
                signature: proposal.signature,
                piece_count: u32::try_from(proposal.view.len()).unwrap(),
                view_hash: Authentication::view_hash(&proposal.view).unwrap(),
                offset: u32::try_from(index * codec.part_piece_capacity).unwrap(),
                pieces: pieces.to_vec(),
            })
            .collect::<Vec<_>>();
        for pass in 1..=2 {
            let before = count();
            let start = std::time::Instant::now();
            for part in &parts {
                codec.verify_part(part).unwrap();
            }
            let pairings = count() - before;
            eprintln!(
                "CPU_PROBE multipart pass={pass} pieces=512 parts={} pairings={pairings} elapsed_us={}",
                parts.len(),
                start.elapsed().as_micros()
            );
            assert!(pairings <= 3, "historical pieces repeated BLS checks");
        }
        let mut forged = parts[0].clone();
        let Piece::Block(block) = &mut forged.pieces[0] else {
            unreachable!()
        };
        block.signature[0] ^= 1;
        assert!(codec.verify_part(&forged).is_err());
    }
}
