// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Runs jobs other than scans under the same lock and the same governor as a scan
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — heavy jobs, gates and unit tests
// =============================================================================
//! A compile of signatures, their activation, a full verification and a check of the database read and compute as much as a small
//! scan. So they take the lease of a scan, one at a time, start with the same low priority and stand still when a scan would.
//!
//! The work gets its job as an argument, a [`Gate`], and hands it to everything that reads for it. Work that is no such job says so with
//! [`Gate::open`].

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::admission::{AdmissionRequest, NotAdmitted, admit_and_say};
use super::kernel::{KernelTelemetry, storage_domain};
use super::run_controlled;
use super::{Ceilings, Clock, GovernorHandle, JobBudget, JobKind, LimitPolicy, NoTelemetry, Preset, StopReason, TelemetrySource};
use crate::config::Config;
use crate::platform::CancelToken;
use crate::platform::paths::{Mode, Paths};

const WAIT: Duration = Duration::from_secs(600);

/// How long a job waits for the running one.
pub fn wait() -> Duration {
    if crate::platform::failure::fault_error("short_timeouts") { Duration::from_secs(1) } else { WAIT }
}

/// The job that work belongs to. Each read and each step of the work asks it first.
#[derive(Clone)]
pub struct Gate(Option<Arc<Held>>);

struct Held {
    job: JobBudget,
    /// It refused to go on, so the result of the work is not complete.
    refused: AtomicBool,
}

impl Gate {
    /// For work that is no heavy job: nothing waits, and nothing is refused.
    pub fn open() -> Self {
        Gate(None)
    }

    fn of(job: &JobBudget) -> Self {
        Gate(Some(Arc::new(Held { job: job.clone(), refused: AtomicBool::new(false) })))
    }

    /// Whether the job has to end. For work that waits for something else than the governor.
    pub fn must_end(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.job.stop_reason().is_some())
    }

    /// Whether it refused to go on: what was read so far is not all there is.
    pub fn refused(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.refused.load(Ordering::SeqCst))
    }

    /// Reads of `from` that wait here first.
    pub fn reads<R>(&self, from: R) -> Gated<'_, R> {
        Gated(self, from)
    }

    /// For work that has no reads of its own to show. None: there is no job.
    pub fn steps(&self) -> Option<Steps> {
        let held = self.0.clone()?;
        let now = held.job.now();
        Some(Steps(held, now))
    }
}

impl Held {
    /// Wait while the job has to. False: it must end.
    fn pass(&self) -> bool {
        self.job.read_gate();
        let on = self.job.stop_reason().is_none();
        if !on {
            self.refused.store(true, Ordering::SeqCst);
        }
        on
    }
}

/// Why a job has no result.
#[derive(Debug)]
pub enum HeavyError {
    /// It did not start.
    NotAdmitted(NotAdmitted),
    /// It ended early. Nothing that it was to make or to say counts.
    Ended(JobKind, StopReason),
}

impl HeavyError {
    /// It can run later: exit code 2.
    pub fn is_deferred(&self) -> bool {
        !matches!(self, HeavyError::NotAdmitted(NotAdmitted::Unusable(_)))
    }

    /// Only the cause, for a record.
    pub fn why(&self) -> String {
        match self {
            HeavyError::NotAdmitted(NotAdmitted::Deferred(d)) => {
                let other = d.holder.as_ref().and_then(|h| h.kind).unwrap_or(JobKind::MalwareScan).text();
                let id = d.holder.as_ref().map(|h| format!(" ({})", h.scan_id)).unwrap_or_default();
                format!("another job was running: {other}{id}")
            }
            HeavyError::NotAdmitted(NotAdmitted::Unusable(why)) => why.clone(),
            HeavyError::Ended(_, StopReason::PauseBound) => "the server was too busy for too long".into(),
            HeavyError::Ended(_, reason) => format!("the compile ended early ({})", reason.as_str()),
        }
    }
}

impl std::fmt::Display for HeavyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeavyError::NotAdmitted(NotAdmitted::Deferred(d)) => d.fmt(f),
            HeavyError::NotAdmitted(NotAdmitted::Unusable(why)) => f.write_str(why),
            HeavyError::Ended(kind, StopReason::PauseBound) => {
                write!(
                    f,
                    "{} NOT FINISHED: the server was too busy for too long. Next: run it again when the server has less to do",
                    kind.text()
                )
            }
            HeavyError::Ended(kind, reason) => write!(f, "{} NOT FINISHED ({}). Next: run it again", kind.text(), reason.as_str()),
        }
    }
}

fn telemetry(preset: Preset, disk: &Path) -> Box<dyn TelemetrySource> {
    match preset {
        Preset::Manual => Box::new(NoTelemetry),
        _ => Box::new(KernelTelemetry::default().watch(&storage_domain(disk, None))),
    }
}

/// Wait at most `wait` until the server is not overloaded, for work that is no job of the governor, such as a download. Returns how
/// long that took, or what the server lacks. Under `manual` nothing is looked at.
pub fn calm(cfg: &Config, disk: &Path, wait: Duration) -> Result<Duration, &'static str> {
    let preset = cfg.governor.preset;
    // Settings that make no governor stop a job, not this.
    let Ok(g) = GovernorHandle::new(preset, 1, Ceilings::from_config(cfg), telemetry(preset, disk)) else { return Ok(Duration::ZERO) };
    super::wait_for_calm(&g, wait, &CancelToken::new())
}

/// Run `work` as a job of this kind, on this thread. `disk`: what it reads. `say` gets what a person should know at once, such as the
/// job that it waits for.
pub fn run<T>(
    (paths, cfg): (&Paths, &Config),
    kind: JobKind,
    disk: &Path,
    wait: Duration,
    say: &mut dyn FnMut(&str),
    work: impl FnOnce(&Gate) -> T,
) -> Result<T, HeavyError> {
    // A signal ends the whole process, unless the program handles it: then see [`run_until`].
    run_until(CancelToken::new(), (paths, cfg), kind, disk, wait, say, work)
}

/// [`run`], ended by `cancel` too: while it waits, in a pause, and at the next gate of the work.
pub fn run_until<T>(
    cancel: CancelToken,
    (paths, cfg): (&Paths, &Config),
    kind: JobKind,
    disk: &Path,
    wait: Duration,
    say: &mut dyn FnMut(&str),
    work: impl FnOnce(&Gate) -> T,
) -> Result<T, HeavyError> {
    let id = format!("{}-{}", kind.text().to_uppercase().replace(' ', "-"), std::process::id());
    let request = AdmissionRequest {
        kind,
        mode: cfg.limits.coordination,
        chosen: cfg.limits.coordination_chosen,
        locks: Some(&paths.locks),
        required: paths.mode == Mode::System,
        scan_id: &id,
        roots: &[],
        wait,
    };
    let admitted = admit_and_say(&request, &Clock::default(), &cancel, say).map_err(HeavyError::NotAdmitted)?;
    if let Some(n) = &admitted.notice {
        say(n);
    }
    let preset = cfg.governor.preset;
    if let Some(s) = preset.scheduling() {
        crate::platform::yield_to_others(s.nice.into());
    }
    let governor = GovernorHandle::new(preset, 1, Ceilings::from_config(cfg), telemetry(preset, disk))
        .map_err(|e| HeavyError::NotAdmitted(NotAdmitted::Unusable(e.to_string())))?;
    let mut policy = LimitPolicy::from_config(cfg);
    // The time limit in the settings is that of a scan.
    policy.job.max_duration_s = None;
    let job = governor.job_budget(kind.class(), policy, cancel);
    under(&governor, &job, kind, work)
}

fn under<T>(governor: &GovernorHandle, job: &JobBudget, kind: JobKind, work: impl FnOnce(&Gate) -> T) -> Result<T, HeavyError> {
    let gate = Gate::of(job);
    let (out, _) = run_controlled(governor, job, || false, || work(&gate));
    match job.stop_reason() {
        Some(reason) if gate.refused() => Err(HeavyError::Ended(kind, reason)),
        _ => Ok(out),
    }
}

/// Reads behind a gate.
pub struct Gated<'g, R>(&'g Gate, R);

impl<R: Read> Read for Gated<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(held) = &self.0.0 else { return self.1.read(buf) };
        if !held.pass() {
            return Err(std::io::Error::other("the job had to end before this file was read"));
        }
        held.job.read(|| self.1.read(buf))
    }
}

/// The gate of work that has no reads of its own to show, such as a check inside SQLite. The time between two steps counts as reading.
pub struct Steps(Arc<Held>, Duration);

impl Steps {
    /// Wait while the job has to, but no longer than `may_wait` allows. False: the work must end.
    pub fn next(&mut self, may_wait: impl Fn() -> bool) -> bool {
        let job = &self.0.job;
        job.count_work(self.1);
        while job.is_paused() && job.stop_reason().is_none() {
            if !may_wait() {
                job.stop(StopReason::PauseBound);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let on = self.0.pass();
        self.1 = job.now();
        on
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::JobClass;
    use crate::private_dir::PrivateDir;

    fn job() -> (GovernorHandle, JobBudget) {
        let Ok(g) = GovernorHandle::manual(1, Ceilings::default()) else { unreachable!() };
        let job = g.job_budget(JobClass::Maintenance, LimitPolicy::from_config(&Config::default()), CancelToken::new());
        (g, job)
    }

    #[test]
    fn a_gate_is_open_without_a_job_and_closed_during_a_pause() {
        let mut out = Vec::new();
        assert_eq!(Gate::open().reads(&b"abc"[..]).read_to_end(&mut out).ok(), Some(3));
        assert!(Gate::open().steps().is_none() && !Gate::open().must_end());
        let (g, job) = job();
        job.set_paused(true);
        let read = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let r = under(&g, &job, JobKind::SignatureVerify, |gate| {
                    let n = gate.reads(&b"abc"[..]).read(&mut [0; 8]).ok();
                    read.store(true, std::sync::atomic::Ordering::SeqCst);
                    n
                });
                assert!(matches!(r, Ok(Some(3))), "{r:?}");
            });
            std::thread::sleep(Duration::from_millis(150));
            assert!(!read.load(std::sync::atomic::Ordering::SeqCst), "it reads during a pause");
            job.set_paused(false);
        });
    }

    #[test]
    fn work_that_a_gate_refused_has_no_result() {
        let (g, job) = job();
        job.stop(StopReason::PauseBound);
        // The work itself hides the error.
        let r = under(&g, &job, JobKind::DbCheck, |gate| gate.reads(&b"abc"[..]).read(&mut [0; 8]).is_ok());
        assert!(matches!(&r, Err(e @ HeavyError::Ended(..)) if e.is_deferred() && e.to_string().contains("NOT FINISHED")), "{r:?}");
        // It was ready before the stop: the result counts.
        assert!(matches!(under(&g, &job, JobKind::DbCheck, |_| 7), Ok(7)));
    }

    #[test]
    fn a_check_that_may_not_wait_any_longer_ends() {
        let (g, job) = job();
        job.set_paused(true);
        let r = under(&g, &job, JobKind::DbCheck, |gate| gate.steps().map(|mut s| s.next(|| false)));
        assert!(matches!(r, Err(HeavyError::Ended(JobKind::DbCheck, StopReason::PauseBound))), "{r:?}");
    }

    #[test]
    fn a_second_job_waits_for_the_first() {
        let d = PrivateDir::new("heavy");
        let paths = Paths::resolve(Some(&d), false).unwrap();
        let cfg = Config::default();
        let run_one = |work: &mut dyn FnMut() -> bool| {
            run((&paths, &cfg), JobKind::SignatureCompile, &d, Duration::ZERO, &mut |_| (), |_| work()).map_err(|e| e.to_string())
        };
        let r = run_one(&mut || {
            let other = run_one(&mut || true);
            matches!(&other, Err(e) if e.contains("DEFERRED") && e.contains("signature compile"))
        });
        assert_eq!(r, Ok(true));
        assert_eq!(run_one(&mut || true), Ok(true), "the lease is free again");
    }
}
