// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Resource governor core: the process-wide governor handle, its mode, ceilings, decision ring and job budgets
// Implements: ADR-072, ADR-015
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — governor handle, manual mode and unit tests
// =============================================================================
//! Resource governor core. Contract: docs/design/contracts/BUDGET.md and
//! docs/design/contracts/REASON_CODES.md.
//!
//! The governor decides how fast work runs (workers, read rates, admitted jobs, elastic
//! memory), never what is analysed: the [`LimitPolicy`] is fixed per job. One
//! [`GovernorHandle`] per process is passed to every component that does governed work
//! (no global state). Each job gets one [`JobBudget`].
//!
//! Status: core types, `manual` mode, the budget the scan engine runs under (worker permits,
//! job deadline, accounting) and exclusive admission ([`admit`]). In `manual` mode the administrator's values are used as given and
//! nothing adapts; that reproduces the behaviour of earlier releases. Kernel telemetry probes
//! exist ([`kernel::KernelTelemetry`]); under `auto` a job is sampled each second ([`others`]) and the report says what others
//! used meanwhile. [`controller`] slows the job down when others need the server; resource management is not complete until the adaptive mode
//! has passed its acceptance.

pub mod admission;
pub mod budget;
pub mod class;
pub mod clock;
pub mod controller;
pub mod heavy;
pub mod kernel;
pub mod others;
mod permits;
pub mod policy;
pub mod preset;
mod read_limit;
pub mod reasons;
mod share;
pub mod storage;
pub mod telemetry;

use std::sync::{Arc, Mutex, PoisonError};

pub use admission::{
    Admission, AdmissionRequest, Admitted, Coordination, CoordinationMode, DeferReason, Deferral, FallbackCause, InsufficientReason,
    NotAdmitted, admit,
};
pub use budget::{Counter, Exhausted, Grants, Growth, JobBudget, ObjectBudget, Refusal, ResourceReport, Scope, Stop, Usage, Work};
pub use class::{JobClass, JobKind};
pub use clock::{Clock, FakeClock};
pub use controller::Controller;
pub use kernel::KernelTelemetry;
pub use others::{Observed, Others, run_controlled, run_controlled_every, wait_for_calm};
pub use permits::WorkerPermit;
pub use policy::{AnalysisProfile, CoveragePolicy, JobLimits, LIMIT_POLICY_VERSION, LimitPolicy, ObjectLimits, YaraLimit};
pub use preset::{CONSERVATIVE_FALLBACK, Ceilings, Fallback, Preset};
pub use reasons::{Control, Decision, DecisionRing, Domain, ReasonCode};
pub use storage::DiskBudgets;
pub use telemetry::{Capacity, FakeTelemetry, NoTelemetry, Reading, Sample, TelemetrySource, cpu_capacity, memory_capacity};

pub use crate::platform::{CancelToken, StopReason};

/// Why a governor could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernorError {
    /// The preset exists but its controller is not part of this build.
    PresetNotImplemented(Preset),
    /// A value the mode requires is missing or zero.
    Invalid(&'static str),
}

impl std::fmt::Display for GovernorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GovernorError::PresetNotImplemented(p) => write!(f, "governor preset '{}' is not implemented in this build", p.as_str()),
            GovernorError::Invalid(what) => write!(f, "governor: {what}"),
        }
    }
}

impl std::error::Error for GovernorError {}

#[derive(Debug)]
struct Inner {
    preset: Preset,
    ceilings: Ceilings,
    /// Worker count chosen by the administrator (`manual`).
    manual_workers: usize,
    telemetry: Box<dyn TelemetrySource>,
    ring: Mutex<DecisionRing>,
    clock: Clock,
}

/// The process-wide governor. Cheap to clone; clones share state.
#[derive(Debug, Clone)]
pub struct GovernorHandle(Arc<Inner>);

impl GovernorHandle {
    /// `manual` mode: `workers` is the administrator's worker count, used as given
    /// (bounded by a worker ceiling if one is set). Nothing is sampled or adapted.
    pub fn manual(workers: usize, ceilings: Ceilings) -> Result<Self, GovernorError> {
        Self::new(Preset::Manual, workers, ceilings, Box::new(NoTelemetry))
    }

    /// A governor for `preset`. `manual` and `auto` exist in this build; the other presets
    /// are refused explicitly (never silently run as something else).
    pub fn new(preset: Preset, workers: usize, ceilings: Ceilings, telemetry: Box<dyn TelemetrySource>) -> Result<Self, GovernorError> {
        Self::with_clock(preset, workers, ceilings, telemetry, Clock::default())
    }

    /// [`GovernorHandle::new`] with the given time source, which its jobs share.
    pub fn with_clock(
        preset: Preset,
        workers: usize,
        ceilings: Ceilings,
        telemetry: Box<dyn TelemetrySource>,
        clock: Clock,
    ) -> Result<Self, GovernorError> {
        if !preset.is_implemented() {
            return Err(GovernorError::PresetNotImplemented(preset));
        }
        if workers == 0 {
            return Err(GovernorError::Invalid("manual mode needs a worker count > 0"));
        }
        if ceilings.workers == Some(0) {
            return Err(GovernorError::Invalid("a worker ceiling must be > 0"));
        }
        Ok(GovernorHandle(Arc::new(Inner {
            preset,
            ceilings,
            manual_workers: workers,
            telemetry,
            ring: Mutex::new(DecisionRing::new()),
            clock,
        })))
    }

    pub fn preset(&self) -> Preset {
        self.0.preset
    }

    pub fn ceilings(&self) -> &Ceilings {
        &self.0.ceilings
    }

    /// Worker threads a job may run now.
    pub fn worker_permits(&self) -> usize {
        self.0.ceilings.bound_workers(self.0.manual_workers)
    }

    /// The dynamic grants of a new job. `manual`: the administrator's workers; no
    /// in-flight or elastic-memory limit (as in earlier releases). The read limit of the administrator counts in both modes.
    pub fn grants(&self) -> Grants {
        Grants {
            workers: self.worker_permits(),
            inflight_reads: None,
            read_rate_bytes_per_s: self.0.ceilings.read_rate_bytes_per_s,
            memory_bytes: None,
        }
    }

    /// The one budget of a new job. Its stop path is `cancel`, the job's existing token.
    pub fn job_budget(&self, class: JobClass, policy: LimitPolicy, cancel: CancelToken) -> JobBudget {
        JobBudget::new(class, policy, self.grants(), cancel, self.0.clock.clone())
    }

    /// One telemetry sample (always unavailable in `manual`).
    pub fn sample(&self) -> Sample {
        self.0.telemetry.sample()
    }

    /// Record a material decision; returns its sequence number.
    pub fn record(&self, code: ReasonCode, domain: Domain, control: Control, from: u64, to: u64) -> u64 {
        let at_ms = self.0.clock.now().as_millis() as u64;
        let d = Decision { seq: 0, at_ms, code, domain, control, from, to };
        self.0.ring.lock().unwrap_or_else(PoisonError::into_inner).push(d)
    }

    /// The retained decisions (oldest first) and how many older ones were dropped.
    pub fn decisions(&self) -> (Vec<Decision>, u64) {
        let r = self.0.ring.lock().unwrap_or_else(PoisonError::into_inner);
        (r.snapshot(), r.dropped())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn manual_mode_uses_the_administrator_values_as_given() {
        for w in [1, 2, 3, 16] {
            let g = GovernorHandle::manual(w, Ceilings::default());
            let Ok(g) = g else { unreachable!() };
            assert_eq!(g.preset(), Preset::Manual);
            assert_eq!(g.worker_permits(), w);
            assert_eq!(g.grants(), Grants { workers: w, inflight_reads: None, read_rate_bytes_per_s: None, memory_bytes: None });
            assert_eq!(g.sample(), Sample::unavailable());
            assert_eq!(g.decisions(), (vec![], 0), "manual makes no decisions");
        }
        let g = GovernorHandle::manual(8, Ceilings { workers: Some(3), ..Ceilings::default() });
        assert_eq!(g.map(|g| g.worker_permits()), Ok(3), "an administrator ceiling bounds the count");
        assert!(GovernorHandle::manual(0, Ceilings::default()).is_err());
        assert!(GovernorHandle::manual(1, Ceilings { workers: Some(0), ..Ceilings::default() }).is_err());
    }

    #[test]
    fn adaptive_presets_are_refused_explicitly() {
        for p in [Preset::Production, Preset::Background, Preset::Completion] {
            let r = GovernorHandle::new(p, 2, Ceilings::default(), Box::new(NoTelemetry));
            assert_eq!(r.map(|_| ()), Err(GovernorError::PresetNotImplemented(p)));
        }
        let mut s = Sample::unavailable();
        s.memory.total_bytes = telemetry::Reading::Known(1);
        let f = FakeTelemetry::new([s]);
        let g = GovernorHandle::new(Preset::Manual, 2, Ceilings::default(), Box::new(f));
        assert_eq!(g.map(|g| g.sample().memory.total_bytes), Ok(telemetry::Reading::Known(1)));
    }

    #[test]
    fn job_budget_carries_policy_grants_and_the_jobs_token() {
        let Ok(g) = GovernorHandle::manual(4, Ceilings::default()) else { unreachable!() };
        let cancel = CancelToken::new();
        let b = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&Config::default()), cancel.clone());
        assert_eq!(b.grants().workers, 4);
        assert_eq!(b.class(), JobClass::Reader);
        cancel.request(15);
        assert_eq!(b.cancel().stop_reason(), Some(StopReason::Caller(15)), "one token: the caller's stop is the budget's stop");
    }

    #[test]
    fn decisions_are_recorded_in_the_bounded_ring() {
        let Ok(g) = GovernorHandle::manual(2, Ceilings::default()) else { unreachable!() };
        for i in 0..300 {
            g.record(ReasonCode::CpuContention, Domain::Host, Control::Workers, i, i + 1);
        }
        let (d, dropped) = g.decisions();
        assert_eq!((d.len(), dropped), (256, 44));
    }

    #[test]
    fn stop_reason_codes_round_trip_and_keep_signal_codes() {
        for r in [StopReason::Deadline, StopReason::MemoryAbort, StopReason::PauseBound, StopReason::DiskFloor, StopReason::Caller(2)] {
            assert_eq!(StopReason::from_code(r.code()), r);
        }
        assert_eq!(StopReason::Caller(15).code(), 15, "signal numbers are stored unchanged");
        assert_eq!(StopReason::Deadline.job_gap(), Some(("deadline", None)));
        assert_eq!(StopReason::MemoryAbort.job_gap(), Some(("resource_termination", Some("memory_abort"))));
        assert_eq!(StopReason::Caller(2).job_gap(), None);
        let t = CancelToken::new();
        assert_eq!(t.stop_reason(), None);
        assert!(t.request_stop(StopReason::PauseBound));
        assert!(!t.request_stop(StopReason::Deadline));
        assert_eq!(t.requested(), Some(StopReason::PauseBound.code()));
        t.request(2);
        assert_eq!(t.stop_reason(), Some(StopReason::Caller(2)), "an operator signal is never hidden");
    }
}
