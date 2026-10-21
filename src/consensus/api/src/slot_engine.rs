//! Host-work bookkeeping shared by sequential slot-block engines.
//!
//! These helpers own no protocol rule: callers decide which dependencies to
//! fetch, which block is final and when work is retried.

use crate::{
    CandidateMap, CandidateSet, EngineActionIntent, EngineError, ProtocolDomain, WorkAuthorization,
};
use types::{
    BlockHeader, BlockValue, CanonicalActionBody, ConsensusPosition, ConsensusPositionKind,
    DecisionEvidence, DecisionValue, DeliveryCore, DeliveryIntent, Hash32, NodeId, ProtocolId,
    SyncObjectSelector, Validate, VerifiedDecisionCore, WorkClass, WorkSubject,
};

#[allow(clippy::needless_pass_by_value)]
fn input(error: impl ToString) -> EngineError {
    EngineError::InvalidInput(error.to_string())
}

/// One outstanding SYNC dependency and its current committee rotation target.
#[derive(Clone, Debug)]
pub struct SyncFetch {
    pub selector: SyncObjectSelector,
    pub authorization: WorkAuthorization,
    /// Index into the committee member list.
    pub peer: usize,
    pub retry_at: u64,
}

impl SyncFetch {
    /// Builds the SYNC action addressed to the current peer of `members`.
    #[must_use]
    pub fn action(&self, members: &[NodeId]) -> EngineActionIntent {
        EngineActionIntent::Direct {
            declared_object_refs: Vec::new(),
            body: CanonicalActionBody::Sync {
                recipient: members[self.peer],
                selector: self.selector.clone(),
                class: self.authorization.class,
                subject: self.authorization.subject.clone(),
                authorization_digest: self.authorization.authorization_digest,
            },
        }
    }
}

/// Outstanding fetches indexed by object ID and by retry deadline.
#[derive(Clone, Debug, Default)]
pub struct SyncFetches {
    fetches: CandidateMap<Hash32, SyncFetch>,
    deadlines: CandidateSet<(u64, Hash32)>,
}

impl SyncFetches {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.fetches.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fetches.is_empty()
    }

    #[must_use]
    pub fn contains_key(&self, id: &Hash32) -> bool {
        self.fetches.contains_key(id)
    }

    #[must_use]
    pub fn get(&self, id: &Hash32) -> Option<&SyncFetch> {
        self.fetches.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Hash32, &SyncFetch)> {
        self.fetches.iter()
    }

    pub fn authorizations(&self) -> impl Iterator<Item = &WorkAuthorization> {
        self.fetches.values().map(|fetch| &fetch.authorization)
    }

    /// Tracks `fetch`, replacing any previous request and its deadline.
    pub fn insert(&mut self, id: Hash32, fetch: SyncFetch) {
        if let Some(previous) = self.fetches.get(&id) {
            self.deadlines.remove(&(previous.retry_at, id));
        }
        self.deadlines.insert((fetch.retry_at, id));
        self.fetches.insert_discard(id, fetch);
    }

    pub fn remove(&mut self, id: Hash32) -> Option<SyncFetch> {
        let fetch = self.fetches.remove(&id)?;
        self.deadlines.remove(&(fetch.retry_at, id));
        Some(fetch)
    }

    /// The oldest at most `limit` fetches due at `now`, in deadline then ID order.
    #[must_use]
    pub fn due(&self, now: u64, limit: usize) -> Vec<Hash32> {
        self.deadlines
            .iter()
            .take_while(|(at, _)| *at <= now)
            .take(limit)
            .map(|(_, id)| *id)
            .collect()
    }

    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.deadlines.iter().next().map(|(at, _)| *at)
    }
}

/// Binds one unit of host work to the genesis, engine generation and serial.
///
/// # Errors
/// Returns an input error when the canonical correlation cannot be hashed.
pub fn work_authorization(
    domain_tag: &'static str,
    genesis_hash: Hash32,
    generation: u64,
    serial: u64,
    subject: WorkSubject,
) -> Result<WorkAuthorization, EngineError> {
    Ok(WorkAuthorization {
        class: WorkClass::Normal,
        authorization_digest: crypto::hash_borsh(
            domain_tag,
            &(genesis_hash, generation, serial, &subject),
        )
        .map_err(input)?,
        subject,
    })
}

/// Projects one finalized slot block, whose header the engine has already
/// checked against `block`, into a single-block delivery.
///
/// # Errors
/// Returns an input error when the delivery projection is not canonical.
pub fn slot_block_delivery(
    domain: &ProtocolDomain,
    protocol_id: ProtocolId,
    block: BlockValue,
    header: BlockHeader,
) -> Result<DeliveryIntent, EngineError> {
    let decision = VerifiedDecisionCore {
        chain_id: domain.chain_id,
        genesis_hash: domain.genesis_hash,
        protocol_id,
        epoch: domain.epoch,
        membership_hash: domain.membership_hash,
        consensus_position: ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: block.height,
        },
        decision_value: DecisionValue::Block(block.clone()),
    };
    let delivery = DeliveryIntent {
        logical_deliveries: vec![DeliveryCore {
            chain_id: decision.chain_id,
            genesis_hash: decision.genesis_hash,
            protocol_id: decision.protocol_id,
            epoch: decision.epoch,
            membership_hash: decision.membership_hash,
            consensus_position: decision.consensus_position.clone(),
            decision_identity: crypto::decision_identity(&decision).map_err(input)?,
            decision_offset: 0,
            delivered_value: DecisionValue::Block(block),
        }],
        decision_evidence: DecisionEvidence {
            verified_decision_core: decision,
            logical_ancestry_headers: vec![header],
        },
    };
    delivery.validate().map_err(input)?;
    Ok(delivery)
}

#[cfg(test)]
mod tests {
    use super::{SyncFetch, SyncFetches, work_authorization};
    use types::{BlockId, Hash32, SyncObjectSelector, WorkSubject};

    fn fetch(retry_at: u64) -> SyncFetch {
        let subject = WorkSubject::Block {
            block_id: BlockId([1; 32]),
        };
        SyncFetch {
            selector: SyncObjectSelector::Block {
                block_id: BlockId([1; 32]),
            },
            authorization: work_authorization("TEST_WORK", Hash32([2; 32]), 1, 1, subject).unwrap(),
            peer: 0,
            retry_at,
        }
    }

    #[test]
    fn replaced_and_removed_fetches_retire_their_deadlines() {
        let mut fetches = SyncFetches::new();
        let (first, second) = (Hash32([3; 32]), Hash32([4; 32]));
        fetches.insert(first, fetch(10));
        fetches.insert(second, fetch(10));
        fetches.insert(first, fetch(30));
        assert_eq!(fetches.due(10, 4), [second]);
        assert_eq!(fetches.due(30, 1), [second]);
        assert_eq!(fetches.due(30, 4), [second, first]);
        assert!(fetches.remove(second).is_some());
        assert_eq!(fetches.next_deadline(), Some(30));
        assert!(fetches.remove(first).is_some());
        assert_eq!(fetches.next_deadline(), None);
        assert!(fetches.is_empty());
    }
}
