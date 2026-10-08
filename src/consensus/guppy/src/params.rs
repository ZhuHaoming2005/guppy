use borsh::{BorshDeserialize, BorshSerialize};
use types::ValidationError;

const MAX_CLOCK_ERROR_MS: u64 = 5;
const CLOCK_GUARD_MS: u64 = 5;
const CLOCK_ALLOWANCE_MS: u64 = 2 * MAX_CLOCK_ERROR_MS + CLOCK_GUARD_MS;
pub(crate) const CLOSED_MILLISECOND_MS: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Params {
    pub delta_ms: u64,
    pub confirmation_depth: u64,
    pub schedule_origin_unix_ms: u64,
    pub threshold_public_keys: Vec<u8>,
}

#[cfg(feature = "human-config")]
pub(crate) fn parse_human_config(
    json: &str,
) -> Result<types::ProtocolConfig, consensus_api::FactoryError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Human {
        delta_ms: String,
        confirmation_depth: String,
        schedule_origin_unix_ms: String,
        threshold_public_keys: String,
    }
    let bad = |e: String| consensus_api::FactoryError::InvalidConfig(e);
    let h: Human = serde_json::from_str(json).map_err(|e| bad(e.to_string()))?;
    types::ProtocolConfig::from_params(&Params {
        delta_ms: consensus_api::parse_canonical_u64(&h.delta_ms, "delta_ms")?,
        confirmation_depth: consensus_api::parse_canonical_u64(
            &h.confirmation_depth,
            "confirmation_depth",
        )?,
        schedule_origin_unix_ms: consensus_api::parse_canonical_u64(
            &h.schedule_origin_unix_ms,
            "schedule_origin_unix_ms",
        )?,
        threshold_public_keys: hex::decode(h.threshold_public_keys)
            .map_err(|e| bad(e.to_string()))?,
    })
    .map_err(|e| bad(e.to_string()))
}

pub(crate) fn derive_absolute_scheduler_contract(
    config: &types::ProtocolConfig,
) -> Result<types::AbsoluteSchedulerContract, consensus_api::FactoryError> {
    let params: Params = config
        .decode_params()
        .map_err(|e| consensus_api::FactoryError::InvalidConfig(e.to_string()))?;
    let period = params
        .delta_ms
        .checked_mul(2)
        .filter(|p| *p > 0)
        .ok_or_else(|| {
            consensus_api::FactoryError::InvalidConfig("invalid Guppy slot period".into())
        })?;
    let (network, local) = params.message_budget().ok_or_else(|| {
        consensus_api::FactoryError::InvalidConfig(
            "Guppy delta is too small for scheduling and clock allowances".into(),
        )
    })?;
    Ok(types::AbsoluteSchedulerContract {
        schedule_origin_unix_ms: params.schedule_origin_unix_ms,
        view_period_ms: period,
        max_clock_error_ms: MAX_CLOCK_ERROR_MS,
        clock_guard_ms: CLOCK_GUARD_MS,
        max_network_delay_ms: network,
        max_local_path_delay_ms: local,
    })
}

impl Params {
    /// The declared sleep bound is an experiment envelope, not a quorum input.
    /// # Errors
    /// Rejects impossible awake majorities and overflowing slot schedules.
    pub fn validate_for(&self, n: u32, f: u32, s: u32) -> Result<(), ValidationError> {
        if u64::from(n) <= 2 * u64::from(f) + u64::from(s)
            || self.message_budget().is_none()
            || self.fetch_retry_at(0).is_none()
            || self.confirmation_depth == 0
            || self.schedule_origin_unix_ms == 0
        {
            return Err(ValidationError::Invalid {
                field: "Guppy parameters",
                reason: "requires n>2f+s, delta>=45ms, positive depth/origin and representable slot and fetch deadlines",
            });
        }
        Ok(())
    }

    fn message_budget(&self) -> Option<(u64, u64)> {
        // Reserve both the earliest safe publication and the latest arrival.
        // Publication can wait while the receiver still needs its entire local
        // processing budget, so these allowances must not share that budget.
        let publication_delay = CLOCK_ALLOWANCE_MS.max(CLOSED_MILLISECOND_MS);
        let available = self
            .delta_ms
            .checked_sub(CLOCK_ALLOWANCE_MS + publication_delay)?;
        // The shared timing gate additionally requires the clock allowance to
        // fit within the declared message budget.
        (available >= CLOCK_ALLOWANCE_MS).then_some((available / 2, available - available / 2))
    }

    #[cfg(feature = "engine")]
    pub(crate) fn proposal_send_at(&self, slot: u64) -> Option<u64> {
        self.boundary(slot)?.checked_add(CLOCK_ALLOWANCE_MS)
    }

    pub(crate) fn fetch_retry_at(&self, now: u64) -> Option<u64> {
        // Each leg has network + local-path budget at most delta. Allow the endpoint
        // clock errors and guard, then close the final response millisecond
        // before replacing the host's active authorization.
        now.checked_add(self.delta_ms.checked_mul(2)?)?
            .checked_add(2 * MAX_CLOCK_ERROR_MS)?
            .checked_add(CLOCK_GUARD_MS)?
            .checked_add(CLOSED_MILLISECOND_MS)
    }

    #[must_use]
    pub fn quorum(n: u32, f: u32) -> u64 {
        (u64::from(n) + u64::from(f) + 1).div_ceil(2)
    }

    #[must_use]
    pub fn boundary(&self, slot: u64) -> Option<u64> {
        slot.checked_sub(1)?
            .checked_mul(self.delta_ms.checked_mul(2)?)?
            .checked_add(self.schedule_origin_unix_ms)
    }

    #[must_use]
    pub fn deadline(&self, slot: u64) -> Option<u64> {
        self.boundary(slot)?.checked_add(self.delta_ms)
    }
}
