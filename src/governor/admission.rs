// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Admission of a job: outcome types, exclusive coordination through a kernel-released lease, bounded waiting and the reason of a refusal
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — admission outcome types with unit tests
// Assisted-by: Claude Code (Anthropic) — exclusive admission with a lease file and unit tests
// =============================================================================
//! Admission (docs/design/contracts/BUDGET.md §4): may this job start now, and if not, why.
//! The library returns outcomes; the CLI maps them to exit codes (DEFERRED 2,
//! INSUFFICIENT_RESOURCES 3).
//!
//! Implemented: exclusive coordination (the default), one reading job at a time for everyone
//! who uses the same lock directory, and no coordination (scans run side by side).
//! An admitted job holds a [`Lease`], an exclusive `flock` on one file, for its whole life.
//! The kernel releases it when the process ends for any reason, so a killed job never blocks
//! the next one. What the file says (process, scan, paths) only explains a refusal; whether
//! the lease is held is decided by the lock alone.
//!
//! Not implemented: shared budgets of several readers, and deferral for memory, pressure or
//! disk space. Those outcomes exist as types and are never produced.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::class::JobKind;
use super::clock::Clock;
use crate::platform::{CancelToken, StopReason, TryLock};

/// Result of asking to start a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Admission {
    /// The job may start, coordinated as stated.
    Admitted { coordination: Coordination },
    /// Not now: resources are expected to become available. No job record is created.
    Deferred { reason: DeferReason },
    /// The job can never fit the effective limits as configured; never a reduced job.
    InsufficientResources { reason: InsufficientReason },
}

/// How an admitted job is coordinated with other processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", content = "cause", rename_all = "snake_case")]
pub enum Coordination {
    /// Shared device-group and host budgets with leased shares.
    Shared,
    /// One reading job at a time because the administrator set nothing else: the default, so there is no cause.
    #[serde(rename = "exclusive")]
    ExclusiveByDefault,
    /// Serialization fallback: one reading job per device group and on the host.
    Exclusive(FallbackCause),
    /// No coordination possible (user mode without usable locks); disclosed in the report.
    None,
}

/// Why the serialization fallback applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackCause {
    /// Storage topology or device independence unknown.
    TopologyUnresolved,
    /// The lock directory is not on tmpfs/ramfs.
    LockDirNotTmpfs,
    /// A ledger has an unknown version or cannot be parsed or rebuilt.
    LedgerUnusable,
    /// A live job without a ledger entry exists (older binary).
    LiveJobWithoutEntry,
    /// `CLOCK_BOOTTIME` unavailable.
    BoottimeUnavailable,
    /// Not enough telemetry to decide safely.
    InsufficientTelemetry,
    /// The administrator selected exclusive coordination.
    AdministratorExclusive,
    /// Only in reports of builds before 0.3.0, for the default.
    NotImplemented,
}

/// Why a job was deferred (lowercase job vocabulary `deferred/<reason>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferReason {
    /// No free reader or heavy slot.
    Slot,
    /// The scope overlaps a running job's scope.
    ScopeOverlap,
    /// The floor fits the static capacity but not the current headroom.
    Memory,
    /// The group cannot give this job its progress floor.
    GroupFloor,
    /// Severe host pressure.
    Pressure,
    /// Free disk space below the preflight floor.
    Disk,
}

/// Why a job can never be admitted as configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InsufficientReason {
    /// The fixed need (signature generation plus one worker) exceeds the static capacity.
    UnfitEffectiveLimit,
}

impl DeferReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DeferReason::Slot => "slot",
            DeferReason::ScopeOverlap => "scope_overlap",
            DeferReason::Memory => "memory",
            DeferReason::GroupFloor => "group_floor",
            DeferReason::Pressure => "pressure",
            DeferReason::Disk => "disk",
        }
    }
}

/// How the administrator wants scans on this host to share it (`limits.coordination`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinationMode {
    /// Scans start at once and do not know of each other.
    None,
    /// One scan at a time.
    #[default]
    Exclusive,
}

/// Longest wait for admission.
pub const MAX_WAIT: Duration = Duration::from_secs(3600);

/// Pause between two attempts of a waiting job.
const RETRY: Duration = Duration::from_millis(250);

/// The lease file of reading jobs in the lock directory.
pub const READER_LEASE: &str = "reader.lock";

/// Largest lease text that is written or read.
const LEASE_CAP: usize = 64 * 1024;

/// How long a scan waits for a short job, such as a compile, also if it was not told to wait. A short job brings its own time.
pub const WAIT_FOR_SHORT: Duration = Duration::from_secs(600);

/// A job that asks to start.
#[derive(Debug, Clone, Copy)]
pub struct AdmissionRequest<'a> {
    pub kind: JobKind,
    pub mode: CoordinationMode,
    /// The administrator chose the mode. The default never makes a scan impossible: where it cannot apply, the scan runs
    /// and says so.
    pub chosen: bool,
    /// The lock directory; `None` if this process has none.
    pub locks: Option<&'a Path>,
    /// Refuse the job if coordination is asked for and not possible (the system installation);
    /// otherwise it runs uncoordinated and says so.
    pub required: bool,
    pub scan_id: &'a str,
    /// Resolved scan roots.
    pub roots: &'a [PathBuf],
    /// How long to wait for a free slot (at most [`MAX_WAIT`]).
    pub wait: Duration,
}

/// An admitted job. Keep it until the job has ended: dropping it lets the next job start.
#[derive(Debug)]
pub struct Admitted {
    pub coordination: Coordination,
    /// Time spent waiting. Before the job starts, so not part of its deadline.
    pub waited: Duration,
    /// Why coordination that was asked for does not apply.
    pub notice: Option<String>,
    _lease: Option<Lease>,
}

/// Why a job did not start. Nothing was scanned or recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAdmitted {
    Deferred(Deferral),
    /// Coordination is required but the lock directory cannot be used.
    Unusable(String),
}

/// A job that may start later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deferral {
    /// The job that did not start.
    pub kind: JobKind,
    pub reason: DeferReason,
    /// The job that holds the lease, if it could be identified.
    pub holder: Option<Holder>,
    pub waited: Duration,
    /// The wait was ended by a stop request.
    pub stopped: Option<StopReason>,
}

impl Deferral {
    pub fn admission(&self) -> Admission {
        Admission::Deferred { reason: self.reason }
    }
}

impl std::fmt::Display for Deferral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (scan, other) = (self.kind.text(), self.holder.as_ref().and_then(|h| h.kind).unwrap_or(JobKind::MalwareScan).text());
        write!(f, "{scan} DEFERRED ({}): another {other} is running", self.reason.as_str())?;
        if let Some(h) = &self.holder {
            write!(f, " (process {}, {})", h.pid, h.scan_id)?;
        }
        if self.reason == DeferReason::ScopeOverlap {
            f.write_str(" on the same paths")?;
        }
        if self.stopped.is_some() {
            f.write_str("; stopped while waiting")?;
        } else if !self.waited.is_zero() {
            write!(f, "; still running after a wait of {} s", self.waited.as_secs())?;
        }
        if self.kind.is_short() {
            f.write_str("; nothing was done")?;
        } else {
            f.write_str("; nothing was scanned and no scan was recorded")?;
        }
        if self.stopped.is_none() {
            write!(f, ". Next: start it again when the other {other} has ended")?;
            if !self.kind.is_short() {
                f.write_str(", or let it wait with --wait-admission SECONDS")?;
            }
        }
        Ok(())
    }
}

/// What a lease file says about the job that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    pub pid: u32,
    /// Start time of the process, so that a reused process id is not taken for the holder.
    pub start_ticks: u64,
    pub scan_id: String,
    /// What it does. Missing: a scan of an earlier version.
    #[serde(default)]
    pub kind: Option<JobKind>,
    /// Scan roots; empty if they are too long for the lease file.
    pub roots: Vec<PathBuf>,
}

/// The held lease. The text is removed on release; after a crash it stays, without a lock.
#[derive(Debug)]
struct Lease(File);

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.0.set_len(0);
    }
}

/// Whether one of `a` is, contains or lies below one of `b`.
fn scopes_overlap(a: &[PathBuf], b: &[PathBuf]) -> bool {
    a.iter().any(|x| b.iter().any(|y| x.starts_with(y) || y.starts_with(x)))
}

fn describe(mut f: &File, req: &AdmissionRequest<'_>) -> std::io::Result<()> {
    f.set_len(0)?;
    let pid = std::process::id();
    let start_ticks = crate::platform::process_stat(pid)?.map_or(0, |s| s.start_ticks);
    let mut h = Holder { pid, start_ticks, scan_id: req.scan_id.to_string(), kind: Some(req.kind), roots: req.roots.to_vec() };
    // A path that is not UTF-8 has no JSON form: the lease then names no paths.
    let mut text = serde_json::to_vec(&h).unwrap_or_default();
    if text.is_empty() || text.len() > LEASE_CAP {
        h.roots.clear();
        text = serde_json::to_vec(&h).unwrap_or_default();
    }
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&text)
}

/// The live process that a held lease file names. `None` for anything else, such as the text
/// of a job that was killed, read before the new holder has written its own.
fn holder(f: &File) -> Option<Holder> {
    let mut text = Vec::new();
    f.take(LEASE_CAP as u64 + 1).read_to_end(&mut text).ok()?;
    let h: Holder = serde_json::from_slice(text.get(..text.len().min(LEASE_CAP))?).ok()?;
    let live = crate::platform::process_stat(h.pid).ok()??;
    (live.start_ticks == h.start_ticks && !live.exited()).then_some(h)
}

fn try_lease(path: &Path, req: &AdmissionRequest<'_>) -> std::io::Result<Result<Lease, Option<Holder>>> {
    match crate::platform::try_lock_exclusive(path)? {
        TryLock::Held(f) => {
            // The lock is what counts: a full disk must not stop a scan.
            let _ = describe(&f, req);
            Ok(Ok(Lease(f)))
        }
        TryLock::Busy(f) => Ok(Err(holder(&f))),
    }
}

/// Ask to start a job.
pub fn admit(req: &AdmissionRequest<'_>, clock: &Clock, cancel: &CancelToken) -> Result<Admitted, NotAdmitted> {
    admit_and_say(req, clock, cancel, &mut |_| ())
}

/// [`admit`]. `say` gets one line when a wait begins: for what, and how long at most.
pub fn admit_and_say(
    req: &AdmissionRequest<'_>,
    clock: &Clock,
    cancel: &CancelToken,
    say: &mut dyn FnMut(&str),
) -> Result<Admitted, NotAdmitted> {
    if req.mode == CoordinationMode::None {
        return Ok(Admitted { coordination: Coordination::None, waited: Duration::ZERO, notice: None, _lease: None });
    }
    let unusable = |why: String| {
        let set = if req.chosen { "is configured" } else { "is the default" };
        let why = format!("one scan at a time (limits.coordination) {set}, but the lock directory cannot be used: {why}");
        if req.required && req.chosen {
            return Err(NotAdmitted::Unusable(why));
        }
        let notice = Some(format!("{why}; this scan is not coordinated with others"));
        Ok(Admitted { coordination: Coordination::None, waited: Duration::ZERO, notice, _lease: None })
    };
    let Some(locks) = req.locks else {
        // A scan without an installation, such as the self-test, shares nothing.
        if !req.chosen {
            return Ok(Admitted { coordination: Coordination::None, waited: Duration::ZERO, notice: None, _lease: None });
        }
        return unusable("no application directories".into());
    };
    let policy = crate::platform::paths::TrustPolicy::for_process();
    if let Err(e) = crate::platform::ensure_dir(locks, crate::platform::DIR_MODE, &policy) {
        return unusable(e.to_string());
    }
    let path = locks.join(READER_LEASE);
    let (from, asked) = (clock.now(), req.wait.min(MAX_WAIT));
    let mut said = false;
    // Zero until the job has really waited: the time of an attempt is not a wait.
    let mut waited = Duration::ZERO;
    loop {
        let held_by = match try_lease(&path, req) {
            Ok(Ok(lease)) => {
                let coordination = if req.chosen {
                    Coordination::Exclusive(FallbackCause::AdministratorExclusive)
                } else {
                    Coordination::ExclusiveByDefault
                };
                return Ok(Admitted { coordination, waited, notice: None, _lease: Some(lease) });
            }
            Ok(Err(holder)) => holder,
            Err(e) => return unusable(format!("{}: {e}", path.display())),
        };
        let stopped = cancel.stop_reason();
        let kind = held_by.as_ref().and_then(|h| h.kind);
        let wait = if !req.kind.is_short() && kind.is_some_and(JobKind::is_short) { asked.max(WAIT_FOR_SHORT) } else { asked };
        if waited >= wait || stopped.is_some() {
            let overlap = held_by.as_ref().is_some_and(|h| scopes_overlap(req.roots, &h.roots));
            let reason = if overlap { DeferReason::ScopeOverlap } else { DeferReason::Slot };
            return Err(NotAdmitted::Deferred(Deferral { kind: req.kind, reason, holder: held_by, waited, stopped }));
        }
        if !said {
            said = true;
            let who = held_by.map_or(String::new(), |h| format!(" (process {})", h.pid));
            let what = kind.unwrap_or(JobKind::MalwareScan).text();
            say(&format!("waiting for the running {what}{who} to end, at most {} s", (wait - waited).as_secs()));
        }
        clock.sleep(RETRY.min(wait - waited));
        waited = clock.now().saturating_sub(from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::FakeClock;
    use crate::private_dir::PrivateDir;

    struct Dir(PrivateDir);
    impl Dir {
        fn new(tag: &str) -> Self {
            Dir(PrivateDir::new(tag))
        }
    }

    fn req<'a>(locks: &'a Path, id: &'a str, roots: &'a [PathBuf], wait: u64) -> AdmissionRequest<'a> {
        AdmissionRequest {
            kind: JobKind::MalwareScan,
            mode: CoordinationMode::Exclusive,
            chosen: true,
            locks: Some(locks),
            required: true,
            scan_id: id,
            roots,
            wait: Duration::from_secs(wait),
        }
    }

    fn deferred(r: Result<Admitted, NotAdmitted>) -> Deferral {
        match r {
            Err(NotAdmitted::Deferred(d)) => d,
            other => panic!("not deferred: {other:?}"),
        }
    }

    #[test]
    fn exclusive_admits_one_job_and_says_who_holds_the_slot() {
        let d = Dir::new("one");
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let (www, home) = ([PathBuf::from("/srv/www")], [PathBuf::from("/home")]);
        let first = admit(&req(&d.0, "SCAN-1", &www, 0), &clock, &cancel).unwrap();
        assert_eq!(first.coordination, Coordination::Exclusive(FallbackCause::AdministratorExclusive));
        let other = deferred(admit(&req(&d.0, "SCAN-2", &home, 0), &clock, &cancel));
        assert_eq!((other.reason, other.waited), (DeferReason::Slot, Duration::ZERO));
        assert_eq!(other.holder.as_ref().map(|h| (h.pid, h.scan_id.as_str())), Some((std::process::id(), "SCAN-1")));
        for overlap in ["/srv/www", "/srv/www/site", "/srv", "/"] {
            let r = deferred(admit(&req(&d.0, "SCAN-3", &[PathBuf::from(overlap)], 0), &clock, &cancel));
            assert_eq!(r.reason, DeferReason::ScopeOverlap, "{overlap}");
            assert_eq!(r.admission(), Admission::Deferred { reason: DeferReason::ScopeOverlap });
        }
        let near = deferred(admit(&req(&d.0, "SCAN-4", &[PathBuf::from("/srv/www2")], 0), &clock, &cancel));
        assert_eq!(near.reason, DeferReason::Slot, "whole path components, not text");
        drop(first);
        assert!(admit(&req(&d.0, "SCAN-5", &www, 0), &clock, &cancel).is_ok(), "released when the job ends");
    }

    #[test]
    fn the_report_tells_the_wait_and_its_reason() {
        let job = crate::governor::JobBudget::manual(&crate::config::Config::default(), CancelToken::new());
        let mut a = Admitted { coordination: Coordination::None, waited: Duration::ZERO, notice: None, _lease: None };
        let r = job.report(&a, None);
        assert_eq!((r.wait_reasons.len(), r.cpu_ms, r.admission_wait_ms), (0, None, 0), "an unread CPU time is unknown, not zero");
        a.waited = Duration::from_secs(2);
        job.record(crate::governor::Counter::GovernorWaitMs, 5);
        let r = serde_json::to_value(job.report(&a, Some(7))).unwrap();
        assert_eq!(r["wait_reasons"], serde_json::json!(["ADMISSION_DEFERRED", "GOVERNOR_WAIT"]));
        assert_eq!((r["admission_wait_ms"].as_u64(), r["governor_wait_ms"].as_u64(), r["cpu_ms"].as_u64()), (Some(2000), Some(5), Some(7)));
    }

    #[test]
    fn a_wait_is_bounded_and_ends_when_the_slot_is_free() {
        let d = Dir::new("wait");
        let fake = FakeClock::new();
        let (clock, cancel) = (fake.clock(), CancelToken::new());
        let roots = [PathBuf::from("/a")];
        let first = admit(&req(&d.0, "SCAN-1", &roots, 0), &clock, &cancel).unwrap();
        let r = deferred(admit(&req(&d.0, "SCAN-2", &roots, 10), &clock, &cancel));
        assert_eq!(r.waited, Duration::from_secs(10), "exactly the wait that was asked for");
        assert!(r.to_string().contains("after a wait of 10 s"), "{r}");
        let r = deferred(admit(&req(&d.0, "SCAN-3", &roots, u64::MAX), &clock, &cancel));
        assert_eq!(r.waited, MAX_WAIT, "never without a bound");
        std::thread::scope(|s| {
            let t = s.spawn(|| admit(&req(&d.0, "SCAN-4", &roots, 3600), &Clock::default(), &cancel).map(|a| a.coordination));
            std::thread::sleep(Duration::from_millis(20));
            drop(first);
            assert_eq!(t.join().unwrap(), Ok(Coordination::Exclusive(FallbackCause::AdministratorExclusive)));
        });
    }

    #[test]
    fn a_scan_waits_for_a_short_job_and_a_short_job_does_not_wait_for_ever_for_a_scan() {
        let d = Dir::new("short");
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let roots = [PathBuf::from("/a")];
        let compile = AdmissionRequest { kind: JobKind::SignatureCompile, ..req(&d.0, "COMPILE-1", &[], 0) };
        let mut said = Vec::new();
        let held = admit(&compile, &clock, &cancel).unwrap();
        let r = deferred(admit_and_say(&req(&d.0, "SCAN-1", &roots, 0), &clock, &cancel, &mut |t| said.push(t.to_string())));
        assert_eq!((r.waited, said.len()), (WAIT_FOR_SHORT, 1));
        assert!(said[0].contains("running signature compile (process") && said[0].ends_with("at most 600 s"), "{said:?}");
        assert!(r.to_string().starts_with("scan DEFERRED (slot): another signature compile is running"), "{r}");
        drop(held);
        let _scan = admit(&req(&d.0, "SCAN-2", &roots, 0), &clock, &cancel).unwrap();
        let r = deferred(admit(&compile, &clock, &cancel));
        assert_eq!(r.waited, Duration::ZERO);
        assert!(r.to_string().starts_with("signature compile DEFERRED (slot): another scan is running"), "{r}");
        assert!(!r.to_string().contains("--wait-admission"), "{r}");
    }

    #[test]
    fn a_job_that_never_waited_reports_no_wait() {
        let d = Dir::new("nowait");
        let (fake, cancel) = (FakeClock::new(), CancelToken::new());
        // A real clock moves during an attempt.
        fake.step_per_reading(Duration::from_micros(3));
        let roots = [PathBuf::from("/a")];
        let first = admit(&req(&d.0, "SCAN-1", &roots, 60), &fake.clock(), &cancel).unwrap();
        assert_eq!(first.waited, Duration::ZERO);
        let r = deferred(admit(&req(&d.0, "SCAN-2", &roots, 0), &fake.clock(), &cancel));
        assert_eq!(r.waited, Duration::ZERO);
        assert!(!r.to_string().contains("after a wait"), "{r}");
    }

    #[test]
    fn a_stop_request_ends_the_wait() {
        let d = Dir::new("stop");
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let roots = [PathBuf::from("/a")];
        let _first = admit(&req(&d.0, "SCAN-1", &roots, 0), &clock, &cancel).unwrap();
        cancel.request(15);
        let r = deferred(admit(&req(&d.0, "SCAN-2", &roots, 3600), &clock, &cancel));
        assert_eq!((r.stopped, r.waited), (Some(StopReason::Caller(15)), Duration::ZERO));
        assert!(r.to_string().contains("stopped while waiting"), "{r}");
    }

    #[test]
    fn the_text_of_a_dead_job_neither_blocks_nor_names_anyone() {
        let d = Dir::new("stale");
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let roots = [PathBuf::from("/a")];
        let me = std::process::id();
        let stale = Holder { pid: me, start_ticks: 1, scan_id: "SCAN-OLD".into(), kind: None, roots: roots.to_vec() };
        for text in [serde_json::to_string(&stale).unwrap(), "{".into(), "x".repeat(LEASE_CAP * 2), String::new()] {
            std::fs::write(d.0.join(READER_LEASE), &text).unwrap();
            assert!(admit(&req(&d.0, "SCAN-1", &roots, 0), &clock, &cancel).is_ok(), "no lock, no holder");
            // Held by a job that has not described itself yet.
            let path = d.0.join(READER_LEASE);
            std::fs::write(&path, &text).unwrap();
            let Ok(TryLock::Held(_lock)) = crate::platform::try_lock_exclusive(&path) else { panic!("free") };
            let r = deferred(admit(&req(&d.0, "SCAN-2", &roots, 0), &clock, &cancel));
            assert_eq!((r.reason, r.holder), (DeferReason::Slot, None));
        }
    }

    #[test]
    fn an_unusable_lock_directory_is_refused_or_disclosed_never_silent() {
        let d = Dir::new("unusable");
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let roots = [PathBuf::from("/a")];
        let file = d.0.join("file");
        std::fs::write(&file, b"").unwrap();
        let locks = file.join("locks");
        let mut r = req(&locks, "SCAN-1", &roots, 0);
        assert!(matches!(admit(&r, &clock, &cancel), Err(NotAdmitted::Unusable(_))));
        r.required = false;
        let a = admit(&r, &clock, &cancel).unwrap();
        assert_eq!(a.coordination, Coordination::None);
        assert!(a.notice.is_some_and(|n| n.contains("not coordinated")));
        r.locks = None;
        assert!(admit(&r, &clock, &cancel).unwrap().notice.is_some());
        // The default never makes a scan impossible, and says that it does not apply. Without an installation there is nothing to say.
        r = AdmissionRequest { chosen: false, required: true, locks: Some(&locks), ..r };
        let a = admit(&r, &clock, &cancel).unwrap();
        assert!(a.coordination == Coordination::None && a.notice.is_some_and(|n| n.contains("not coordinated")));
        r.locks = None;
        assert_eq!(admit(&r, &clock, &cancel).unwrap().notice, None);
        // A symlink in place of the lease file is never followed.
        std::os::unix::fs::symlink(&file, d.0.join(READER_LEASE)).unwrap();
        assert!(matches!(admit(&req(&d.0, "SCAN-1", &roots, 0), &clock, &cancel), Err(NotAdmitted::Unusable(_))));
        assert_eq!(std::fs::read(&file).unwrap(), b"");
    }

    #[test]
    fn without_coordination_nothing_is_locked_or_created() {
        let d = Dir::new("none");
        let locks = d.0.join("locks");
        let roots = [PathBuf::from("/a")];
        let r = AdmissionRequest { mode: CoordinationMode::None, ..req(&locks, "SCAN-1", &roots, 0) };
        let (clock, cancel) = (FakeClock::new().clock(), CancelToken::new());
        let a = admit(&r, &clock, &cancel).unwrap();
        let b = admit(&r, &clock, &cancel).unwrap();
        assert_eq!((a.coordination, b.coordination), (Coordination::None, Coordination::None));
        assert!(!locks.exists());
    }

    #[test]
    fn json_shape_is_stable() {
        let a = Admission::Admitted { coordination: Coordination::ExclusiveByDefault };
        assert_eq!(serde_json::to_string(&a).ok().as_deref(), Some(r#"{"outcome":"admitted","coordination":{"mode":"exclusive"}}"#));
        let d = Admission::Deferred { reason: DeferReason::ScopeOverlap };
        assert_eq!(serde_json::to_string(&d).ok().as_deref(), Some(r#"{"outcome":"deferred","reason":"scope_overlap"}"#));
        let i = Admission::InsufficientResources { reason: InsufficientReason::UnfitEffectiveLimit };
        assert_eq!(
            serde_json::to_string(&i).ok().as_deref(),
            Some(r#"{"outcome":"insufficient_resources","reason":"unfit_effective_limit"}"#)
        );
    }
}
