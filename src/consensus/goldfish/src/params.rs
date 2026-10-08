use borsh::{BorshDeserialize, BorshSerialize};
use types::ValidationError;

pub const SCALE: u32 = 1_000_000;

const MAX_CLOCK_ERROR_MS: u64 = 1;
const CLOCK_GUARD_MS: u64 = 1;
const CLOCK_ALLOWANCE_MS: u64 = 2 * MAX_CLOCK_ERROR_MS + CLOCK_GUARD_MS;
pub(crate) const CLOSED_MILLISECOND_MS: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Params {
    pub delta_ms: u64,
    pub confirmation_depth: u64,
    pub schedule_origin_unix_ms: u64,
    pub epsilon_ppm: u32,
    pub proposal_probability_ppm: u32,
    pub vote_probability_ppm: u32,
    pub analysis_horizon_slots: u64,
    pub min_awake: u32,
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
        epsilon_ppm: String,
        proposal_probability_ppm: String,
        vote_probability_ppm: String,
        analysis_horizon_slots: String,
        min_awake: String,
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
        epsilon_ppm: u32::try_from(consensus_api::parse_canonical_u64(
            &h.epsilon_ppm,
            "epsilon_ppm",
        )?)
        .map_err(|e| bad(e.to_string()))?,
        proposal_probability_ppm: u32::try_from(consensus_api::parse_canonical_u64(
            &h.proposal_probability_ppm,
            "proposal_probability_ppm",
        )?)
        .map_err(|e| bad(e.to_string()))?,
        vote_probability_ppm: u32::try_from(consensus_api::parse_canonical_u64(
            &h.vote_probability_ppm,
            "vote_probability_ppm",
        )?)
        .map_err(|e| bad(e.to_string()))?,
        min_awake: u32::try_from(consensus_api::parse_canonical_u64(
            &h.min_awake,
            "min_awake",
        )?)
        .map_err(|e| bad(e.to_string()))?,
        analysis_horizon_slots: consensus_api::parse_canonical_u64(
            &h.analysis_horizon_slots,
            "analysis_horizon_slots",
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
        .checked_mul(4)
        .filter(|p| *p > 0)
        .ok_or_else(|| {
            consensus_api::FactoryError::InvalidConfig("invalid Goldfish slot period".into())
        })?;
    let (network, local) = params.message_budget().ok_or_else(|| {
        consensus_api::FactoryError::InvalidConfig(
            "Goldfish delta is too small for scheduling and clock allowances".into(),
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
        let invalid = || ValidationError::Invalid {
            field: "Goldfish parameters",
            reason: "invalid timing, depth, lottery probabilities, horizon or awake-majority margin",
        };
        if self.epsilon_ppm == 0
            || self.epsilon_ppm >= SCALE / 2
            || !(1..=SCALE).contains(&self.proposal_probability_ppm)
            || !(1..=SCALE).contains(&self.vote_probability_ppm)
            || self.min_awake == 0
            || self.min_awake > n.saturating_sub(s)
            || u64::from(f) * u64::from(SCALE)
                >= u64::from(self.min_awake) * u64::from(SCALE / 2 - self.epsilon_ppm)
            || self.message_budget().is_none()
            || self.fetch_retry_at(0).is_none()
            || self.delta_ms.checked_mul(4).is_none()
            || self.confirmation_depth == 0
            || self.analysis_horizon_slots == 0
            || self.schedule_origin_unix_ms == 0
            || self.boundary(2).is_none()
        {
            return Err(invalid());
        }
        // This is a genesis model declaration, never a runtime participation measurement.
        if (self.vote_probability_ppm != SCALE && !self.sampling_budget_satisfied())
            || (self.proposal_probability_ppm != SCALE && !self.proposal_gap_budget_satisfied(f))
        {
            return Err(invalid());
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
    pub fn key_quorum(_n: u32, f: u32) -> u64 {
        u64::from(f) + 1
    }

    #[must_use]
    pub fn fast_quorum(&self, n: u32) -> u64 {
        let scale = u128::from(SCALE);
        let numerator = u128::from(n)
            * (3 * scale + 2 * u128::from(self.epsilon_ppm))
            * u128::from(self.vote_probability_ppm);
        u64::try_from(numerator.div_ceil(4 * scale * scale)).unwrap_or(u64::MAX)
    }

    #[allow(clippy::cast_precision_loss)]
    fn sampling_budget_satisfied(&self) -> bool {
        let epsilon = f64::from(self.epsilon_ppm) / f64::from(SCALE);
        let probability = f64::from(self.vote_probability_ppm) / f64::from(SCALE);
        let required = 3.0
            * ((6.0 * self.analysis_horizon_slots as f64).ln()
                + self.confirmation_depth as f64 * std::f64::consts::LN_2);
        epsilon * epsilon * f64::from(self.min_awake) * probability >= required
    }

    #[allow(clippy::cast_precision_loss)]
    fn proposal_gap_budget_satisfied(&self, f: u32) -> bool {
        // In the fixed-fault model, independent uniform proposer lotteries give
        // an honest minimum ticket with probability at least
        // (1 - f / m) * (1 - (1 - p_b)^m), for m >= min_awake.
        // Empty slots count as failures. Bound every depth-sized leader gap
        // over the declared horizon, rather than requiring a proposer majority
        // in every slot. Voting still has its own committee-count budget.
        let probability = f64::from(self.proposal_probability_ppm) / f64::from(SCALE);
        let no_proposal = (f64::from(self.min_awake) * (-probability).ln_1p()).exp();
        let fault_fraction = f64::from(f) / f64::from(self.min_awake);
        let no_honest_leader = no_proposal + fault_fraction * (1.0 - no_proposal);
        (self.analysis_horizon_slots as f64).ln()
            + self.confirmation_depth as f64 * (no_honest_leader.ln() + std::f64::consts::LN_2)
            <= 0.0
    }

    /// Exact comparison y <= probability * 2^256, with probabilities in ppm.
    #[must_use]
    pub fn wins(rho: types::Hash32, probability: u32) -> bool {
        if probability == 0 || probability > SCALE {
            return false;
        }
        let mut carry = 0_u64;
        let mut remainder = false;
        for byte in rho.0.iter().rev() {
            let product = u64::from(*byte) * u64::from(SCALE) + carry;
            remainder |= !product.is_multiple_of(256);
            carry = product / 256;
        }
        carry < u64::from(probability) || (carry == u64::from(probability) && !remainder)
    }

    #[must_use]
    pub fn phase_time(&self, slot: u64, phase: u8) -> Option<u64> {
        if phase > 3 {
            return None;
        }
        self.boundary(slot)?
            .checked_add(self.delta_ms.checked_mul(u64::from(phase))?)
    }

    #[must_use]
    pub fn boundary(&self, slot: u64) -> Option<u64> {
        slot.checked_sub(1)?
            .checked_mul(self.delta_ms.checked_mul(4)?)?
            .checked_add(self.schedule_origin_unix_ms)
    }

    #[must_use]
    pub fn deadline(&self, slot: u64) -> Option<u64> {
        self.boundary(slot)?.checked_add(self.delta_ms)
    }
}
