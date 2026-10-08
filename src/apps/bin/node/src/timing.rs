//! Lightweight operational gate for absolute-scheduler deployments.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use consensus_api::AbsoluteScheduleObservation;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use types::{AbsoluteSchedulerContract, Validate};

const MAX_TIMING_REPORT_BYTES: u64 = 1024 * 1024;
const MIN_TIMING_MONITOR_INTERVAL_MS: u64 = 10;
pub(crate) const CLOCK_ASSUMPTION_FAULT_CODE: &str = "CLOCK_ASSUMPTION_VIOLATION";

/// Strict node-local output of the deployment timing measurement agent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
pub(crate) struct TimingAssumptionReport {
    pub(crate) observed_unix_ms: u64,
    pub(crate) valid_for_ms: u64,
    pub(crate) max_clock_error_ms: u64,
    pub(crate) measurement_uncertainty_ms: u64,
    pub(crate) timer_resolution_ms: u64,
    pub(crate) max_network_delay_ms: u64,
    pub(crate) max_local_path_delay_ms: u64,
}

/// Validated report and immutable wall/monotonic mapping for one process boot.
#[derive(Clone, Debug)]
pub(crate) struct AbsoluteTimingGate {
    report_path: PathBuf,
    contract: AbsoluteSchedulerContract,
    monitor_interval: Duration,
    boot_wall: SystemTime,
    boot_monotonic: Instant,
    report_deadline: watch::Sender<tokio::time::Instant>,
    read_lock: Arc<tokio::sync::Mutex<()>>,
}

#[async_trait::async_trait]
impl dataplane::runtime::bindings::AbsoluteTiming for AbsoluteTimingGate {
    fn contract(&self) -> AbsoluteSchedulerContract {
        Self::contract(self)
    }

    async fn schedule_observation(&self) -> Result<AbsoluteScheduleObservation> {
        Self::schedule_observation(self).await
    }

    fn deadline_instant(&self, deadline_unix_ms: u64) -> Result<tokio::time::Instant> {
        Self::deadline_instant(self, deadline_unix_ms)
    }
}

#[cfg(test)]
use dataplane::runtime::bindings::timer_deadline;

impl AbsoluteTimingGate {
    pub(crate) fn load(
        report_path: &Path,
        contract: AbsoluteSchedulerContract,
        monitor_interval_ms: u64,
    ) -> Result<Self> {
        validate_contract(contract)?;
        ensure!(
            monitor_interval_ms >= MIN_TIMING_MONITOR_INTERVAL_MS
                && monitor_interval_ms <= contract.view_period_ms,
            "timing monitor interval must be at least 10 ms and no longer than one view"
        );
        let report_path = report_path
            .canonicalize()
            .with_context(|| format!("resolve timing report {}", report_path.display()))?;
        let monitor_interval = Duration::from_millis(monitor_interval_ms);
        let boot_monotonic = Instant::now();
        let boot_wall = SystemTime::now();
        let report = read_report(&report_path)?;
        let (report_deadline, _) = watch::channel(tokio::time::Instant::now());
        let gate = Self {
            report_path,
            contract,
            monitor_interval,
            boot_wall,
            boot_monotonic,
            report_deadline,
            read_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        gate.check_clock()?;
        gate.accept_report(&report, unix_ms(SystemTime::now())?)?;
        Ok(gate)
    }

    pub(crate) const fn contract(&self) -> AbsoluteSchedulerContract {
        self.contract
    }

    pub(crate) const fn monitor_interval(&self) -> Duration {
        self.monitor_interval
    }

    /// Converts a Unix-millisecond deadline through the boot anchor. Wall-clock
    /// steps cannot move an already scheduled timer.
    pub(crate) fn deadline_instant(&self, deadline_unix_ms: u64) -> Result<tokio::time::Instant> {
        let deadline_wall = UNIX_EPOCH
            .checked_add(Duration::from_millis(deadline_unix_ms))
            .context("absolute deadline exceeds system time")?;
        let deadline = match deadline_wall.duration_since(self.boot_wall) {
            Ok(delay) => self
                .boot_monotonic
                .checked_add(delay)
                .context("absolute deadline exceeds monotonic time")?,
            Err(_) => Instant::now(),
        };
        Ok(tokio::time::Instant::from_std(deadline))
    }

    /// Selects the first global view boundary beyond the conservative local
    /// readiness horizon, after refreshing all operational assumptions.
    pub(crate) async fn schedule_observation(&self) -> Result<AbsoluteScheduleObservation> {
        self.observe_report(async {
            tokio::time::timeout(
                Duration::from_millis(self.contract.view_period_ms),
                self.read_report_async(),
            )
            .await
            .context("timing report read exceeded one view period")?
        })
        .await
    }

    async fn observe_report(
        &self,
        read: impl std::future::Future<Output = Result<TimingAssumptionReport>>,
    ) -> Result<AbsoluteScheduleObservation> {
        let observed_unix_ms = self.checked_report_time(read).await?;
        let readiness_margin_ms = self
            .contract
            .max_clock_error_ms
            .checked_add(self.contract.clock_guard_ms)
            .and_then(|value| value.checked_add(self.contract.max_local_path_delay_ms))
            .context("absolute scheduler readiness margin overflow")?;
        let readiness_horizon = observed_unix_ms
            .checked_add(readiness_margin_ms)
            .context("absolute scheduler readiness horizon overflow")?;
        let (first_eligible_view, first_eligible_boundary_unix_ms) =
            self.next_complete_view(readiness_horizon)?;
        let observation = AbsoluteScheduleObservation {
            schedule_origin_unix_ms: self.contract.schedule_origin_unix_ms,
            view_period_ms: self.contract.view_period_ms,
            observed_unix_ms,
            readiness_margin_ms,
            first_eligible_view,
            first_eligible_boundary_unix_ms,
        };
        observation
            .validate()
            .context("selected absolute schedule observation is invalid")?;
        Ok(observation)
    }

    fn check_clock(&self) -> Result<()> {
        let current_monotonic = Instant::now();
        let current_wall = SystemTime::now();
        self.validate_wall_monotonic_at(current_wall, current_monotonic)
    }

    async fn checked_report_time(
        &self,
        read: impl std::future::Future<Output = Result<TimingAssumptionReport>>,
    ) -> Result<u64> {
        self.check_clock()?;
        let report = read.await;
        // The blocking reader may have completed long before this task resumes.
        // Check both clocks and report freshness here, in the consuming task.
        self.check_clock()?;
        let now = unix_ms(SystemTime::now())?;
        self.accept_report(&report?, now)?;
        Ok(now)
    }

    fn validate_report_at(&self, report: &TimingAssumptionReport, now: u64) -> Result<()> {
        let monitor_interval_ms = u64::try_from(self.monitor_interval.as_millis())
            .context("timing monitor interval exceeds u64 milliseconds")?;
        validate_report(report, self.contract, now, monitor_interval_ms)
    }

    fn accept_report(&self, report: &TimingAssumptionReport, now: u64) -> Result<()> {
        self.validate_report_at(report, now)?;
        let expiry = report
            .observed_unix_ms
            .checked_add(report.valid_for_ms)
            .and_then(|until| until.checked_sub(self.contract.max_clock_error_ms))
            .context("timing report expiry overflow")?;
        self.report_deadline
            .send_replace(self.deadline_instant(expiry)?);
        Ok(())
    }

    async fn read_report_async(&self) -> Result<TimingAssumptionReport> {
        let permit = Arc::clone(&self.read_lock).lock_owned().await;
        let path = self.report_path.clone();
        // Cancellation cannot stop blocking file IO. Keep its permit in the
        // worker so startup retries cannot accumulate more blocking readers.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            read_report(&path)
        })
        .await?
    }

    fn next_complete_view(&self, wall_unix_ms: u64) -> Result<(u64, u64)> {
        if wall_unix_ms < self.contract.schedule_origin_unix_ms {
            return Ok((1, self.contract.schedule_origin_unix_ms));
        }
        let elapsed = wall_unix_ms
            .checked_sub(self.contract.schedule_origin_unix_ms)
            .context("absolute scheduler elapsed time underflow")?;
        let view = elapsed
            .checked_div(self.contract.view_period_ms)
            .and_then(|index| index.checked_add(2))
            .context("absolute scheduler next view overflow")?;
        let boundary = view
            .checked_sub(1)
            .and_then(|index| index.checked_mul(self.contract.view_period_ms))
            .and_then(|offset| self.contract.schedule_origin_unix_ms.checked_add(offset))
            .context("absolute scheduler view boundary overflow")?;
        Ok((view, boundary))
    }

    fn validate_wall_monotonic_at(
        &self,
        current_wall: SystemTime,
        current_monotonic: Instant,
    ) -> Result<()> {
        let elapsed = current_monotonic
            .checked_duration_since(self.boot_monotonic)
            .context("monotonic clock moved backwards")?;
        let expected_wall = self
            .boot_wall
            .checked_add(elapsed)
            .context("wall/monotonic expected time overflow")?;
        let drift = absolute_time_difference(current_wall, expected_wall);
        ensure!(
            drift <= Duration::from_millis(self.contract.max_clock_error_ms),
            "wall/monotonic drift exceeds the manifest clock-error bound: direction={}, drift_ns={}, bound_ms={}, elapsed_ns={}",
            if current_wall >= expected_wall {
                "ahead"
            } else {
                "behind"
            },
            drift.as_nanos(),
            self.contract.max_clock_error_ms,
            elapsed.as_nanos(),
        );
        Ok(())
    }
}

/// Report availability pauses the existing runtime; only a broken immutable
/// clock mapping or a proven runtime fault ends the monitor with an error.
pub(crate) async fn monitor_absolute_timing(
    gate: Arc<AbsoluteTimingGate>,
    runtime: Arc<dataplane::runtime::ValidatorRuntime>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if *shutdown.borrow() {
        return Ok(());
    }
    let mut interval = tokio::time::interval(gate.monitor_interval());
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut report_available = true;
    let mut report_deadline = gate.report_deadline.subscribe();
    loop {
        tokio::select! {
            _ = interval.tick() => {
                // A missing report must not hide a real wall/monotonic step.
                // Reuse this boot mapping when the report becomes valid again.
                gate.check_clock()?;
                // Keep this same read across expiry and clock-check ticks.
                // A slow reader must not extend the last accepted report's lease.
                let read = gate.read_report_async();
                tokio::pin!(read);
                let report = loop {
                    let expiry = *report_deadline.borrow_and_update();
                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() { return Ok(()); }
                        }
                        changed = report_deadline.changed() => { changed?; }
                        () = tokio::time::sleep_until(expiry), if report_available => {
                            gate.check_clock()?;
                            report_available = false;
                            tracing::warn!("timing report expired while reading; suspending consensus");
                            update_runtime_timing(&runtime, false).await?;
                        }
                        _ = interval.tick() => { gate.check_clock()?; }
                        report = &mut read => break report,
                    }
                };
                gate.check_clock()?;
                let now = unix_ms(SystemTime::now())?;
                let report = report.and_then(|report| gate.accept_report(&report, now));
                let available = report.is_ok();
                if available != report_available {
                    if let Err(error) = &report {
                        tracing::warn!(%error, "timing report unavailable; suspending consensus");
                    } else {
                        tracing::info!("timing report valid again; consensus may resume");
                    }
                    report_available = available;
                }
                if !available || runtime.timing_suspended() {
                    update_runtime_timing(&runtime, available).await?;
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

async fn update_runtime_timing(
    runtime: &dataplane::runtime::ValidatorRuntime,
    available: bool,
) -> Result<()> {
    if let Err(error) = runtime.update_timing(available).await {
        if runtime.has_failed() {
            return Err(error);
        }
        tracing::warn!(%error, "timing-gated consensus is waiting to resume");
    }
    Ok(())
}

fn read_report(path: &Path) -> Result<TimingAssumptionReport> {
    let file =
        File::open(path).with_context(|| format!("open timing report {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect timing report {}", path.display()))?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_TIMING_REPORT_BYTES,
        "timing report must be a bounded regular file"
    );
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(MAX_TIMING_REPORT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read timing report {}", path.display()))?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_TIMING_REPORT_BYTES,
        "timing report must be a bounded regular file"
    );
    serde_json::from_slice(&bytes).context("parse strict timing report JSON")
}

fn validate_contract(contract: AbsoluteSchedulerContract) -> Result<()> {
    let delta = contract
        .max_network_delay_ms
        .checked_add(contract.max_local_path_delay_ms)
        .context("absolute scheduler DELTA overflow")?;
    let clock_budget = contract
        .max_clock_error_ms
        .checked_mul(2)
        .and_then(|value| value.checked_add(contract.clock_guard_ms))
        .context("absolute scheduler clock budget overflow")?;
    ensure!(
        delta > 0
            && contract.view_period_ms > 0
            && contract.clock_guard_ms > 0
            && clock_budget <= delta,
        "absolute scheduler contract is internally inconsistent"
    );
    Ok(())
}

fn validate_report(
    report: &TimingAssumptionReport,
    contract: AbsoluteSchedulerContract,
    now_unix_ms: u64,
    monitor_interval_ms: u64,
) -> Result<()> {
    ensure!(
        report.observed_unix_ms > 0 && report.valid_for_ms > 0,
        "timing report observation and validity must be positive"
    );
    let latest_possible_observation = now_unix_ms
        .checked_add(contract.max_clock_error_ms)
        .context("timing report future-observation bound overflow")?;
    let next_check_horizon = latest_possible_observation
        .checked_add(monitor_interval_ms)
        .context("timing report freshness horizon overflow")?;
    let valid_until = report
        .observed_unix_ms
        .checked_add(report.valid_for_ms)
        .context("timing report validity overflow")?;
    ensure!(
        report.observed_unix_ms <= latest_possible_observation && next_check_horizon <= valid_until,
        "timing report is stale or dated beyond the clock-error bound"
    );
    let measured_guard = report
        .timer_resolution_ms
        .checked_add(report.measurement_uncertainty_ms)
        .context("timing report guard overflow")?;
    ensure!(
        report.max_clock_error_ms <= contract.max_clock_error_ms
            && measured_guard <= contract.clock_guard_ms
            && report.max_network_delay_ms <= contract.max_network_delay_ms
            && report.max_local_path_delay_ms <= contract.max_local_path_delay_ms,
        "reported clock, guard, network, or local-path bound exceeds the manifest"
    );
    Ok(())
}

fn unix_ms(time: SystemTime) -> Result<u64> {
    let elapsed = time
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    u64::try_from(elapsed.as_millis()).context("Unix milliseconds exceed u64")
}

fn absolute_time_difference(left: SystemTime, right: SystemTime) -> Duration {
    left.duration_since(right)
        .unwrap_or_else(|_| right.duration_since(left).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn contract() -> AbsoluteSchedulerContract {
        AbsoluteSchedulerContract {
            schedule_origin_unix_ms: 1_000,
            view_period_ms: 100,
            max_clock_error_ms: 3,
            clock_guard_ms: 4,
            max_network_delay_ms: 5,
            max_local_path_delay_ms: 5,
        }
    }

    fn fresh_report() -> TimingAssumptionReport {
        TimingAssumptionReport {
            observed_unix_ms: unix_ms(SystemTime::now()).expect("wall time"),
            valid_for_ms: 60_000,
            max_clock_error_ms: 3,
            measurement_uncertainty_ms: 1,
            timer_resolution_ms: 1,
            max_network_delay_ms: 5,
            max_local_path_delay_ms: 5,
        }
    }

    fn write_report(directory: &tempfile::TempDir, report: &TimingAssumptionReport) -> PathBuf {
        let path = directory.path().join("timing.json");
        fs::write(&path, serde_json::to_vec(report).expect("JSON")).expect("write report");
        path
    }

    #[tokio::test]
    async fn fresh_report_binds_deadlines_and_schedule_to_boot_anchor() {
        let directory = tempfile::tempdir().expect("tempdir");
        let gate =
            AbsoluteTimingGate::load(&write_report(&directory, &fresh_report()), contract(), 100)
                .expect("gate");
        assert!(gate.deadline_instant(1).expect("past deadline") <= tokio::time::Instant::now());
        assert!(timer_deadline(None, types::DeadlineKind::Relative, 1).is_ok());
        assert!(timer_deadline(None, types::DeadlineKind::Absolute, 1).is_err());
        assert!(timer_deadline(Some(&gate), types::DeadlineKind::Relative, 1).is_err());
        let future = unix_ms(gate.boot_wall).unwrap() + 1_000;
        assert_eq!(
            timer_deadline(Some(&gate), types::DeadlineKind::Absolute, future).unwrap(),
            gate.deadline_instant(future).unwrap()
        );
        assert_eq!(
            gate.next_complete_view(1_199).expect("next view"),
            (3, 1_200)
        );
        let observation = gate.schedule_observation().await.expect("observation");
        assert_eq!(observation.schedule_origin_unix_ms, 1_000);
        assert_eq!(observation.view_period_ms, 100);
    }

    #[tokio::test]
    async fn report_handoff_rechecks_expiration_and_selects_a_future_view() {
        let directory = tempfile::tempdir().unwrap();
        let gate =
            AbsoluteTimingGate::load(&write_report(&directory, &fresh_report()), contract(), 10)
                .unwrap();
        let mut report = fresh_report();
        report.valid_for_ms = 200;
        gate.validate_report_at(&report, report.observed_unix_ms)
            .unwrap();
        let error = gate
            .observe_report(async {
                // The parsed report was valid before the consumer was suspended.
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(report)
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("stale"));

        let report = fresh_report();
        let old_view = gate.next_complete_view(report.observed_unix_ms).unwrap().0;
        let mut resumed_at = 0;
        let observation = gate
            .observe_report(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                resumed_at = unix_ms(SystemTime::now()).unwrap();
                Ok(report)
            })
            .await
            .unwrap();
        assert!(observation.observed_unix_ms >= resumed_at);
        assert!(observation.first_eligible_view > old_view);
        assert!(
            observation.first_eligible_boundary_unix_ms
                > resumed_at + observation.readiness_margin_ms
        );
    }

    #[test]
    fn stale_underprovisioned_and_unknown_reports_are_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut report = fresh_report();
        report.observed_unix_ms = report.observed_unix_ms.saturating_sub(10_000);
        report.valid_for_ms = 1;
        let path = write_report(&directory, &report);
        assert!(AbsoluteTimingGate::load(&path, contract(), 100).is_err());

        let mut report = fresh_report();
        report.timer_resolution_ms = 4;
        report.measurement_uncertainty_ms = 1;
        fs::write(&path, serde_json::to_vec(&report).expect("JSON")).expect("replace report");
        assert!(AbsoluteTimingGate::load(&path, contract(), 100).is_err());

        let mut value = serde_json::to_value(fresh_report()).expect("JSON value");
        value["unexpected"] = serde_json::Value::Bool(true);
        fs::write(&path, serde_json::to_vec(&value).expect("JSON")).expect("replace report");
        assert!(AbsoluteTimingGate::load(&path, contract(), 100).is_err());
    }

    #[test]
    fn monitor_interval_is_bounded_for_liveness_and_polling_cost() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = write_report(&directory, &fresh_report());
        assert!(AbsoluteTimingGate::load(&path, contract(), 9).is_err());
        assert!(AbsoluteTimingGate::load(&path, contract(), 101).is_err());
        AbsoluteTimingGate::load(&path, contract(), 100).expect("one check per view is valid");
    }

    #[test]
    fn wall_monotonic_drift_bound_is_inclusive_in_both_directions() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut contract = contract();
        contract.max_clock_error_ms = 5;
        contract.clock_guard_ms = 5;
        contract.max_network_delay_ms = 10;
        contract.max_local_path_delay_ms = 10;
        let gate =
            AbsoluteTimingGate::load(&write_report(&directory, &fresh_report()), contract, 100)
                .expect("gate");
        let mut report = fresh_report();
        report.timer_resolution_ms = 4;
        report.measurement_uncertainty_ms = 1;
        gate.validate_report_at(&report, report.observed_unix_ms)
            .expect("inclusive combined guard bound");
        report.measurement_uncertainty_ms = 2;
        assert!(
            gate.validate_report_at(&report, report.observed_unix_ms)
                .is_err()
        );
        let monotonic = gate.boot_monotonic + Duration::from_secs(1);
        let expected_wall = gate.boot_wall + Duration::from_secs(1);
        for wall in [
            expected_wall + Duration::from_nanos(1_032_322),
            expected_wall + Duration::from_millis(5),
            expected_wall - Duration::from_millis(5),
        ] {
            gate.validate_wall_monotonic_at(wall, monotonic)
                .expect("inclusive bound");
        }
        for (wall, direction) in [
            (expected_wall + Duration::from_millis(6), "ahead"),
            (expected_wall - Duration::from_millis(6), "behind"),
        ] {
            let error = gate
                .validate_wall_monotonic_at(wall, monotonic)
                .unwrap_err();
            let message = error.to_string();
            for field in [
                format!("direction={direction}"),
                "drift_ns=6000000".to_owned(),
                "bound_ms=5".to_owned(),
                "elapsed_ns=1000000000".to_owned(),
            ] {
                assert!(message.contains(&field), "{message}");
            }
        }
    }
}

#[cfg(all(test, feature = "all-protocols"))]
#[path = "timing_retained_tests.rs"]
mod retained_tests;
