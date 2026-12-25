// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The one coordinated job budget: dynamic grants, cumulative usage accounting, charges, and object budgets carved for nested content
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — job budget, carve accounting and unit tests
// Assisted-by: Claude Code (Anthropic) — job deadline, stall limit, worker permits and time accounting
// =============================================================================
//! The job budget (docs/design/contracts/BUDGET.md §6–§7).
//!
//! One [`JobBudget`] per job. It holds the immutable [`LimitPolicy`], the dynamic
//! [`Grants`], the job's [`CancelToken`] (the one stop path) and the cumulative usage.
//! Nested content is analysed under an [`ObjectBudget`] carved from its parent: the
//! carve reserves the child's limit from what the parent has left, so children together
//! can never exceed the parent; when the child is dropped its usage is added to the
//! parent and the unused reservation is returned. Charges are stop points: a requested
//! stop refuses further charges.
//!
//! The engine opens one [`ObjectBudget`] per scanned file, records in it what the file cost
//! and takes a [`WorkerPermit`] for it. The job deadline has no timer: every stop poll
//! ([`JobBudget::stop_reason`]) compares the job's clock with the deadline and, once it has
//! passed, records [`StopReason::Deadline`] in the job's one token.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;

use super::class::JobClass;
use super::clock::Clock;
use super::permits::{Permits, WorkerPermit};
use super::policy::LimitPolicy;
use super::reasons::ReasonCode;
use crate::model::Reason;
use crate::platform::{CancelToken, StopReason};

/// Everything the job accounts. Byte and count counters are exact; time counters are
/// milliseconds. The time quantities are kept apart (BUDGET.md §6): on-CPU time of the
/// work (`cpu_ms`), I/O wait (`io_wait_ms`), governor wait (`governor_wait_ms`: waiting for
/// a permit or share, throttled or paused), elapsed processing time (`processing_ms`:
/// wall-clock time an object was being worked on, governor wait excluded) and, derived
/// from the start instant, the job's elapsed time. The YARA-X timeout is a wall-clock
/// limit inside the matching engine and is none of these counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Counter {
    BytesRead,
    BytesReread,
    SeekOps,
    HoleBytes,
    DecodedBytes,
    Entries,
    MatchWork,
    CpuMs,
    IoWaitMs,
    GovernorWaitMs,
    ProcessingMs,
}

const N: usize = 11;

impl Counter {
    pub const ALL: [Counter; N] = [
        Counter::BytesRead,
        Counter::BytesReread,
        Counter::SeekOps,
        Counter::HoleBytes,
        Counter::DecodedBytes,
        Counter::Entries,
        Counter::MatchWork,
        Counter::CpuMs,
        Counter::IoWaitMs,
        Counter::GovernorWaitMs,
        Counter::ProcessingMs,
    ];

    fn idx(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Counter::BytesRead => "bytes_read",
            Counter::BytesReread => "bytes_reread",
            Counter::SeekOps => "seek_ops",
            Counter::HoleBytes => "hole_bytes",
            Counter::DecodedBytes => "decoded_bytes",
            Counter::Entries => "entries",
            Counter::MatchWork => "match_work",
            Counter::CpuMs => "cpu_ms",
            Counter::IoWaitMs => "io_wait_ms",
            Counter::GovernorWaitMs => "governor_wait_ms",
            Counter::ProcessingMs => "processing_ms",
        }
    }
}

/// Where a limit was hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Job,
    Object,
}

/// What a security limit refused. Never a clean result: the object becomes PARTIAL with
/// [`Exhausted::file_reason`] and the limit name as detail; findings so far are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Exhausted {
    Counter { counter: Counter, limit: u64, scope: Scope },
    Depth { limit: u32 },
    Ratio { limit: u32 },
    Allocation { limit: u64 },
}

impl Exhausted {
    /// Per-file reason (snake_case JSON) of the object that hit the limit.
    pub fn file_reason(&self) -> &'static str {
        match self {
            Exhausted::Counter { counter: Counter::MatchWork, .. } => "match_budget",
            Exhausted::Counter { counter: Counter::HoleBytes, .. } => "sparse_hole_budget",
            Exhausted::Counter { counter: Counter::ProcessingMs, .. } => "stalled_timeout",
            _ => "adapter_budget",
        }
    }

    /// [`Exhausted::file_reason`] as the reason of a file result.
    pub fn reason(&self) -> Reason {
        match self.file_reason() {
            "match_budget" => Reason::MatchBudget,
            "sparse_hole_budget" => Reason::SparseHoleBudget,
            "stalled_timeout" => Reason::StalledTimeout,
            _ => Reason::AdapterBudget(self.detail().to_string()),
        }
    }

    /// Detail naming the limit that fired.
    pub fn detail(&self) -> &'static str {
        match self {
            Exhausted::Counter { counter, .. } => counter.as_str(),
            Exhausted::Depth { .. } => "depth",
            Exhausted::Ratio { .. } => "ratio",
            Exhausted::Allocation { .. } => "decoder_alloc",
        }
    }
}

/// Why a charge or carve was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Exhausted(Exhausted),
    /// The job is stopping; no new work.
    Stopped(StopReason),
}

impl Refusal {
    /// The reason that says why a file's work was cut short, in addition to what is missing.
    /// `None` for a stop by the caller: the job itself is then reported as interrupted.
    pub fn file_reason(&self) -> Option<Reason> {
        match self {
            Refusal::Exhausted(e) => Some(e.reason()),
            Refusal::Stopped(StopReason::Deadline) => Some(Reason::DeadlineReached),
            Refusal::Stopped(_) => None,
        }
    }
}

/// Dynamic grants of the job, decided by the governor. Under `manual` they are the
/// administrator's values and never change during the job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grants {
    pub workers: usize,
    /// In-flight reads (`None` = not limited).
    pub inflight_reads: Option<u32>,
    /// Read rate share, bytes per second (`None` = not limited).
    pub read_rate_bytes_per_s: Option<u64>,
    /// Elastic memory budget B, bytes (`None` = not computed).
    pub memory_bytes: Option<u64>,
}

/// Point-in-time usage (the single source for report, scan record and metrics once the
/// engine charges through the budget).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub bytes_read: u64,
    pub bytes_reread: u64,
    pub seek_ops: u64,
    pub hole_bytes: u64,
    pub decoded_bytes: u64,
    pub entries: u64,
    pub match_work: u64,
    pub cpu_ms: u64,
    pub io_wait_ms: u64,
    pub governor_wait_ms: u64,
    pub processing_ms: u64,
    pub elapsed_ms: u64,
    pub max_depth: u32,
}

/// What the scan report says about the resources of its job (`resources`). The times are
/// separate quantities (see [`Counter`]); none of them is a part or the sum of others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceReport {
    /// Worker threads.
    pub workers: usize,
    /// Time limit of the scan in seconds; null = none.
    pub max_duration_s: Option<u64>,
    /// How this scan was coordinated with others.
    pub coordination: super::admission::Coordination,
    /// Time spent waiting for the start. The scan and its time limit begin after it.
    pub admission_wait_ms: u64,
    /// Time from the start of the job to the end of the scan phase.
    pub elapsed_ms: u64,
    /// Elapsed processing time, added up over all files (workers run at the same time).
    pub processing_ms: u64,
    /// Time that workers waited for the resource governor, added up over all workers.
    pub governor_wait_ms: u64,
    /// CPU time of the job; null when the kernel does not tell.
    pub cpu_ms: Option<u64>,
    /// Why the job had to wait, if it did. Waiting changes the duration, never the result.
    pub wait_reasons: Vec<ReasonCode>,
    /// The fixed limits of the job ([`LimitPolicy::canonical`]).
    pub limits: String,
}

#[derive(Debug, Default)]
struct State {
    used: [u64; N],
    reserved: [u64; N],
    max_depth: u32,
}

/// Counters of one level (job or object). `u64::MAX` = no limit.
#[derive(Debug)]
struct Account {
    limit: [u64; N],
    scope: Scope,
    state: Mutex<State>,
}

impl Account {
    fn new(limit: [u64; N], scope: Scope) -> Self {
        Account { limit, scope, state: Mutex::new(State::default()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn charge(&self, c: Counter, n: u64) -> Result<(), Exhausted> {
        let i = c.idx();
        let mut s = self.lock();
        let limit = self.limit[i];
        let total = s.used[i].checked_add(n).and_then(|u| u.checked_add(s.reserved[i]));
        match total {
            Some(t) if t <= limit => {
                s.used[i] += n;
                Ok(())
            }
            // An unlimited counter saturates instead of refusing.
            _ if limit == u64::MAX => {
                s.used[i] = s.used[i].saturating_add(n);
                Ok(())
            }
            _ => Err(Exhausted::Counter { counter: c, limit, scope: self.scope }),
        }
    }

    /// Account `n` units of work that was already done: never refused.
    fn record(&self, c: Counter, n: u64) {
        let used = &mut self.lock().used[c.idx()];
        *used = used.saturating_add(n);
    }

    /// Reserve up to `want[i]` per limited counter; unlimited parent counters reserve
    /// nothing. Fails if a limited counter has nothing left.
    fn reserve(&self, want: &[u64; N]) -> Result<[u64; N], Exhausted> {
        let mut s = self.lock();
        let mut granted = [0u64; N];
        for c in Counter::ALL {
            let i = c.idx();
            if self.limit[i] == u64::MAX {
                granted[i] = want[i];
                continue;
            }
            let left = self.limit[i].saturating_sub(s.used[i].saturating_add(s.reserved[i]));
            if left == 0 && want[i] > 0 {
                return Err(Exhausted::Counter { counter: c, limit: self.limit[i], scope: self.scope });
            }
            granted[i] = want[i].min(left);
        }
        for c in Counter::ALL {
            let i = c.idx();
            if self.limit[i] != u64::MAX {
                s.reserved[i] += granted[i];
            }
        }
        Ok(granted)
    }

    /// Return a reservation and add what the child actually used.
    fn settle(&self, granted: &[u64; N], used: &[u64; N], depth: u32) {
        let mut s = self.lock();
        for c in Counter::ALL {
            let i = c.idx();
            if self.limit[i] != u64::MAX {
                s.reserved[i] = s.reserved[i].saturating_sub(granted[i]);
            }
            s.used[i] = s.used[i].saturating_add(used[i]);
        }
        s.max_depth = s.max_depth.max(depth);
    }

    fn snapshot(&self) -> ([u64; N], [u64; N], u32) {
        let s = self.lock();
        (s.used, s.reserved, s.max_depth)
    }
}

struct Inner {
    class: JobClass,
    policy: Arc<LimitPolicy>,
    grants: Grants,
    cancel: CancelToken,
    clock: Clock,
    started: Duration,
    permits: Permits,
    root: Account,
    /// Time already recorded that does not fill a millisecond yet, per time counter (ns).
    part_ns: [AtomicU64; N],
}

/// The one coordinated budget of a job. Cheap to clone; clones share the accounting.
#[derive(Clone)]
pub struct JobBudget(Arc<Inner>);

impl std::fmt::Debug for JobBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobBudget").field("class", &self.0.class).field("grants", &self.0.grants).finish_non_exhaustive()
    }
}

fn unlimited() -> [u64; N] {
    [u64::MAX; N]
}

impl JobBudget {
    /// The budget of a reading job in `manual` mode: the workers and limits of `cfg` as given.
    pub fn manual(cfg: &crate::config::Config, cancel: CancelToken) -> Self {
        let workers = cfg.scan.workers.max(1);
        let grants = Grants { workers, inflight_reads: None, read_rate_bytes_per_s: None, memory_bytes: None };
        Self::new(JobClass::Reader, LimitPolicy::from_config(cfg), grants, cancel, Clock::default())
    }

    /// The job starts now: its deadline counts from this call.
    pub(super) fn new(class: JobClass, policy: LimitPolicy, grants: Grants, cancel: CancelToken, clock: Clock) -> Self {
        let mut limit = unlimited();
        if let Some(v) = policy.job.decoded_bytes {
            limit[Counter::DecodedBytes.idx()] = v;
        }
        if let Some(v) = policy.job.entries {
            limit[Counter::Entries.idx()] = v;
        }
        JobBudget(Arc::new(Inner {
            class,
            policy: Arc::new(policy),
            permits: Permits::new(grants.workers),
            grants,
            cancel,
            started: clock.now(),
            clock,
            root: Account::new(limit, Scope::Job),
            part_ns: Default::default(),
        }))
    }

    pub fn class(&self) -> JobClass {
        self.0.class
    }

    pub fn policy(&self) -> &LimitPolicy {
        &self.0.policy
    }

    pub fn grants(&self) -> &Grants {
        &self.0.grants
    }

    /// The job's one stop path.
    pub fn cancel(&self) -> &CancelToken {
        &self.0.cancel
    }

    /// Stop the job with a typed reason through the job's token (first reason wins).
    pub fn stop(&self, reason: StopReason) -> bool {
        self.0.cancel.request_stop(reason)
    }

    /// Why the job must stop, if it must. Every stop poll comes here. A passed deadline is
    /// first recorded in the token, so what stops the work is always what the job reports.
    pub fn stop_reason(&self) -> Option<StopReason> {
        if self.0.cancel.requested().is_none() && self.deadline_passed() {
            self.stop(StopReason::Deadline);
        }
        self.0.cancel.stop_reason()
    }

    fn deadline_passed(&self) -> bool {
        self.0.policy.job.max_duration_s.is_some_and(|s| self.elapsed() >= Duration::from_secs(s))
    }

    /// Time since the job started.
    pub fn elapsed(&self) -> Duration {
        self.0.clock.now().saturating_sub(self.0.started)
    }

    fn stopped(&self) -> Result<(), Refusal> {
        self.stop_reason().map_or(Ok(()), |r| Err(Refusal::Stopped(r)))
    }

    /// The permit that a worker holds while it processes one file. Waits while all permits
    /// are taken; the wait is governor wait and counts in no limit of a file. An error means
    /// that the job stops: the file is not started.
    pub fn worker_permit(&self) -> Result<WorkerPermit<'_>, StopReason> {
        if let Some(r) = self.stop_reason() {
            return Err(r);
        }
        if let Some(p) = self.0.permits.try_take() {
            return Ok(p);
        }
        let from = self.0.clock.now();
        let permit = self.0.permits.wait(|| self.stop_reason().is_some());
        self.record_time(Counter::GovernorWaitMs, self.0.clock.now().saturating_sub(from));
        permit.ok_or_else(|| self.stop_reason().unwrap_or(StopReason::Deadline))
    }

    /// Let `n` workers run from now on, at least one and at most the pool of
    /// [`Grants::workers`]. Changes the speed only. Returns the value in force. `manual`
    /// mode never calls it.
    pub fn set_worker_permits(&self, n: usize) -> usize {
        self.0.permits.set_limit(n)
    }

    /// Workers that may run now, and those that do.
    pub fn worker_permits(&self) -> (usize, usize) {
        (self.0.permits.limit(), self.0.permits.in_use())
    }

    /// Account `n` units of work that was already done. Unlike [`JobBudget::charge`] it
    /// is never refused: a stopped job still says what it used.
    pub fn record(&self, c: Counter, n: u64) {
        self.0.root.record(c, n);
    }

    /// [`JobBudget::record`] for a time counter; parts of a millisecond add up.
    pub fn record_time(&self, c: Counter, d: Duration) {
        const MS: u64 = 1_000_000;
        let d = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX / 2);
        let before = self.0.part_ns[c.idx()].fetch_add(d, Ordering::Relaxed);
        self.record(c, before.wrapping_add(d) / MS - before / MS);
    }

    /// Charge `n` units of `c` to the job.
    pub fn charge(&self, c: Counter, n: u64) -> Result<(), Refusal> {
        self.stopped()?;
        self.0.root.charge(c, n).map_err(Refusal::Exhausted)
    }

    /// Carve the budget of one outer object (a scanned file) at depth 0.
    pub fn carve_object(&self) -> Result<ObjectBudget<'_>, Refusal> {
        self.stopped()?;
        self.open_object().map_err(Refusal::Exhausted)
    }

    /// [`JobBudget::carve_object`] for a file that a worker has already started: a stop that
    /// arrives now is seen by the file's own polls, so the file still gets a result.
    pub fn open_object(&self) -> Result<ObjectBudget<'_>, Exhausted> {
        ObjectBudget::carve_from(&self.0.root, self, 0)
    }

    pub fn usage(&self) -> Usage {
        let (used, _, depth) = self.0.root.snapshot();
        usage(&used, depth, self.elapsed().as_millis() as u64)
    }

    /// The resources of the job so far. `cpu_ms` is `None` if it could not be read: unknown
    /// is never reported as zero.
    pub fn report(&self, admitted: &super::admission::Admitted, cpu_ms: Option<u64>) -> ResourceReport {
        let u = self.usage();
        let waits = [(admitted.waited.is_zero(), ReasonCode::AdmissionDeferred), (u.governor_wait_ms == 0, ReasonCode::GovernorWait)];
        ResourceReport {
            workers: self.grants().workers,
            max_duration_s: self.policy().job.max_duration_s,
            coordination: admitted.coordination,
            admission_wait_ms: admitted.waited.as_millis() as u64,
            elapsed_ms: u.elapsed_ms,
            processing_ms: u.processing_ms,
            governor_wait_ms: u.governor_wait_ms,
            cpu_ms,
            wait_reasons: waits.into_iter().filter(|(none, _)| !none).map(|(_, code)| code).collect(),
            limits: self.policy().canonical(),
        }
    }

    /// Units reserved by live object budgets (0 once every carved budget is dropped).
    pub fn reserved(&self, c: Counter) -> u64 {
        self.0.root.snapshot().1[c.idx()]
    }
}

/// Asks whether work on one file has to end early. Work whose length depends on the content
/// asks this between blocks, never once per file. It asks the job, so a passed deadline is
/// recorded in the job's token first. The default never stops (matching outside a scan).
#[derive(Debug, Clone, Default)]
pub struct Stop(Option<JobBudget>);

impl Stop {
    pub fn of(job: &JobBudget) -> Self {
        Stop(Some(job.clone()))
    }

    pub fn requested(&self) -> bool {
        self.0.as_ref().is_some_and(|j| j.stop_reason().is_some())
    }
}

fn usage(used: &[u64; N], max_depth: u32, elapsed_ms: u64) -> Usage {
    let g = |c: Counter| used[c.idx()];
    Usage {
        bytes_read: g(Counter::BytesRead),
        bytes_reread: g(Counter::BytesReread),
        seek_ops: g(Counter::SeekOps),
        hole_bytes: g(Counter::HoleBytes),
        decoded_bytes: g(Counter::DecodedBytes),
        entries: g(Counter::Entries),
        match_work: g(Counter::MatchWork),
        cpu_ms: g(Counter::CpuMs),
        io_wait_ms: g(Counter::IoWaitMs),
        governor_wait_ms: g(Counter::GovernorWaitMs),
        processing_ms: g(Counter::ProcessingMs),
        elapsed_ms,
        max_depth,
    }
}

/// Budget of one object (outer file, or a member nested in it). Its limits are the
/// policy's per-object limits, bounded by what the parent has left. Dropping it adds its
/// usage to the parent and returns the unused reservation (also on unwinding).
pub struct ObjectBudget<'p> {
    parent: &'p Account,
    job: &'p JobBudget,
    account: Account,
    granted: [u64; N],
    depth: u32,
    opened: Duration,
}

impl std::fmt::Debug for ObjectBudget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectBudget").field("depth", &self.depth).finish_non_exhaustive()
    }
}

impl<'p> ObjectBudget<'p> {
    fn carve_from(parent: &'p Account, job: &'p JobBudget, depth: u32) -> Result<Self, Exhausted> {
        let policy = job.policy();
        if depth > policy.object.max_depth {
            return Err(Exhausted::Depth { limit: policy.object.max_depth });
        }
        let mut want = unlimited();
        // Nested objects share the outer object's limits: only the outermost object
        // takes the full per-object allowance; members are bounded by what is left.
        want[Counter::DecodedBytes.idx()] = policy.object.decoded_bytes;
        want[Counter::Entries.idx()] = policy.object.max_entries;
        want[Counter::MatchWork.idx()] = policy.object.match_work;
        want[Counter::CpuMs.idx()] = policy.object.decode_cpu_ms;
        // The stall backstop counts elapsed processing time; governor wait is never
        // limited (throttling alone never makes a result PARTIAL).
        if let Some(s) = policy.object.stall_timeout_s {
            want[Counter::ProcessingMs.idx()] = s.saturating_mul(1000);
        }
        let granted = parent.reserve(&want)?;
        let mut limit = granted;
        for c in Counter::ALL {
            if want[c.idx()] == u64::MAX {
                limit[c.idx()] = u64::MAX;
            }
        }
        Ok(ObjectBudget { parent, job, account: Account::new(limit, Scope::Object), granted, depth, opened: job.0.clock.now() })
    }

    /// Stop point inside the work on one file: refused once the job must stop or the file
    /// has been worked on for longer than the stall limit.
    pub fn poll(&self) -> Result<(), Refusal> {
        self.job.stopped()?;
        self.check_stall().map_err(Refusal::Exhausted)
    }

    /// The stall limit alone: elapsed processing time since the file was opened. A worker
    /// has its permit by then, so governor wait is never part of it.
    pub fn check_stall(&self) -> Result<(), Exhausted> {
        let Some(s) = self.job.policy().object.stall_timeout_s else { return Ok(()) };
        if self.processing() <= Duration::from_secs(s) {
            return Ok(());
        }
        Err(Exhausted::Counter { counter: Counter::ProcessingMs, limit: s.saturating_mul(1000), scope: self.account.scope })
    }

    fn processing(&self) -> Duration {
        self.job.0.clock.now().saturating_sub(self.opened)
    }

    /// Account `n` units of work that was already done (see [`JobBudget::record`]).
    pub fn record(&self, c: Counter, n: u64) {
        self.account.record(c, n);
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Charge `n` units of `c` to this object.
    pub fn charge(&self, c: Counter, n: u64) -> Result<(), Refusal> {
        self.job.stopped()?;
        self.account.charge(c, n).map_err(Refusal::Exhausted)
    }

    /// Carve the budget of a member nested in this object (depth + 1).
    pub fn carve(&self) -> Result<ObjectBudget<'_>, Refusal> {
        self.job.stopped()?;
        ObjectBudget::carve_from(&self.account, self.job, self.depth + 1).map_err(Refusal::Exhausted)
    }

    /// Check one decoder allocation before it is made (never sized from a declared size).
    pub fn check_alloc(&self, bytes: u64) -> Result<(), Exhausted> {
        let limit = self.job.policy().object.decoder_alloc_bytes;
        if bytes > limit { Err(Exhausted::Allocation { limit }) } else { Ok(()) }
    }

    /// Check the decompression ratio after `decoded` bytes from `input` bytes.
    pub fn check_ratio(&self, input: u64, decoded: u64) -> Result<(), Exhausted> {
        let r = self.job.policy().object.ratio;
        if decoded <= r.after_bytes {
            return Ok(());
        }
        if decoded / input.max(1) > u64::from(r.max_ratio) { Err(Exhausted::Ratio { limit: r.max_ratio }) } else { Ok(()) }
    }

    pub fn usage(&self) -> Usage {
        let (used, _, depth) = self.account.snapshot();
        usage(&used, depth.max(self.depth), 0)
    }
}

impl Drop for ObjectBudget<'_> {
    fn drop(&mut self) {
        let (used, _, depth) = self.account.snapshot();
        self.parent.settle(&self.granted, &used, depth.max(self.depth));
        // Members are worked on inside the time of the outermost object.
        if self.depth == 0 {
            self.job.record_time(Counter::ProcessingMs, self.processing());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::governor::clock::FakeClock;

    fn budget(policy: LimitPolicy) -> JobBudget {
        fake(policy, &FakeClock::new())
    }

    fn fake(policy: LimitPolicy, clock: &FakeClock) -> JobBudget {
        let grants = Grants { workers: 2, inflight_reads: None, read_rate_bytes_per_s: None, memory_bytes: None };
        JobBudget::new(JobClass::Reader, policy, grants, CancelToken::new(), clock.clock())
    }

    fn policy() -> LimitPolicy {
        let mut p = LimitPolicy::from_config(&Config::default());
        p.object.decoded_bytes = 100;
        p.object.max_entries = 10;
        p.job.decoded_bytes = Some(250);
        p
    }

    #[test]
    fn work_on_content_sees_every_stop_of_the_job_and_a_deadline_is_recorded() {
        let mut p = policy();
        p.job.max_duration_s = Some(5);
        let clock = FakeClock::new();
        let b = fake(p, &clock);
        let stop = Stop::of(&b);
        assert!(!stop.requested() && !Stop::default().requested());
        clock.advance(Duration::from_secs(5));
        assert!(stop.requested());
        assert_eq!(b.cancel().stop_reason(), Some(StopReason::Deadline), "the token has it");
        let b = budget(policy());
        b.cancel().request(15);
        assert!(Stop::of(&b).requested());
    }

    #[test]
    fn carve_conserves_accounting() {
        let b = budget(policy());
        {
            let o1 = b.carve_object();
            let Ok(o1) = o1.as_ref() else { unreachable!() };
            assert_eq!(b.reserved(Counter::DecodedBytes), 100);
            assert_eq!(o1.charge(Counter::DecodedBytes, 60), Ok(()));
            assert_eq!(o1.charge(Counter::BytesRead, 1 << 40), Ok(()), "accounting-only counters are unlimited");
            {
                let m = o1.carve();
                let Ok(m) = m.as_ref() else { unreachable!() };
                assert_eq!(m.depth(), 1);
                // The member gets only what the outer object has left.
                assert_eq!(m.charge(Counter::DecodedBytes, 30), Ok(()));
                assert!(matches!(
                    m.charge(Counter::DecodedBytes, 11),
                    Err(Refusal::Exhausted(Exhausted::Counter { counter: Counter::DecodedBytes, limit: 40, scope: Scope::Object }))
                ));
            }
            assert_eq!(o1.usage().decoded_bytes, 90, "member usage settled into its parent");
            assert_eq!(o1.usage().max_depth, 1);
            assert_eq!(b.usage().decoded_bytes, 0, "not yet settled into the job");
        }
        assert_eq!(b.reserved(Counter::DecodedBytes), 0, "reservation returned on drop");
        let u = b.usage();
        assert_eq!(u.decoded_bytes, 90);
        assert_eq!(u.bytes_read, 1 << 40);
        assert_eq!(u.max_depth, 1);
    }

    #[test]
    fn siblings_never_exceed_the_job_limit() {
        let b = budget(policy());
        let o1 = b.carve_object();
        let o2 = b.carve_object();
        let o3 = b.carve_object();
        assert!(o1.is_ok() && o2.is_ok());
        let o3 = o3.ok();
        assert_eq!(o3.as_ref().map(|o| o.account.limit[Counter::DecodedBytes.idx()]), Some(50), "250 - 2 x 100 left");
        assert!(matches!(b.carve_object(), Err(Refusal::Exhausted(Exhausted::Counter { scope: Scope::Job, .. }))));
        drop((o1, o2, o3));
        assert_eq!(b.reserved(Counter::DecodedBytes), 0);
        assert!(b.carve_object().is_ok(), "unused reservations came back");
    }

    #[test]
    fn depth_ratio_and_allocation_limits() {
        let b = budget(policy());
        let o = b.carve_object();
        let Ok(o) = o.as_ref() else { unreachable!() };
        let d1 = o.carve();
        let Ok(d1) = d1.as_ref() else { unreachable!() };
        let d2 = d1.carve();
        let Ok(d2) = d2.as_ref() else { unreachable!() };
        let d3 = d2.carve();
        let Ok(d3) = d3.as_ref() else { unreachable!() };
        assert_eq!(d3.depth(), 3);
        assert!(matches!(d3.carve(), Err(Refusal::Exhausted(Exhausted::Depth { limit: 3 }))));
        assert_eq!(o.check_alloc(8 << 20), Ok(()));
        assert_eq!(o.check_alloc((8 << 20) + 1), Err(Exhausted::Allocation { limit: 8 << 20 }));
        assert_eq!(o.check_ratio(1, 16 << 20), Ok(()), "ratio enforced only after the threshold");
        assert_eq!(o.check_ratio(1, (16 << 20) + 1), Err(Exhausted::Ratio { limit: 1000 }));
        assert_eq!(o.check_ratio(1 << 20, 32 << 20), Ok(()));
    }

    #[test]
    fn time_quantities_stay_apart_and_governor_wait_never_exhausts() {
        let mut p = policy();
        p.object.stall_timeout_s = Some(2);
        let b = budget(p);
        let o = b.carve_object();
        let Ok(o) = o.as_ref() else { unreachable!() };
        assert_eq!(o.charge(Counter::GovernorWaitMs, u64::MAX / 2), Ok(()), "waiting for the governor is never a limit");
        assert_eq!(o.charge(Counter::IoWaitMs, u64::MAX / 2), Ok(()));
        assert_eq!(o.charge(Counter::ProcessingMs, 2000), Ok(()));
        let e = o.charge(Counter::ProcessingMs, 1);
        let Err(Refusal::Exhausted(e)) = e else { unreachable!("{e:?}") };
        assert_eq!((e.file_reason(), e.detail()), ("stalled_timeout", "processing_ms"), "elapsed processing time has its own reason");
        let Err(Refusal::Exhausted(c)) = o.charge(Counter::CpuMs, 10_001) else { unreachable!() };
        assert_eq!((c.file_reason(), c.detail()), ("adapter_budget", "cpu_ms"), "CPU time is a separate limit and reason");
        let u = o.usage();
        assert_eq!((u.governor_wait_ms, u.io_wait_ms, u.processing_ms, u.cpu_ms), (u64::MAX / 2, u64::MAX / 2, 2000, 0));
        let names: std::collections::BTreeSet<_> = Counter::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), Counter::ALL.len());
        assert!(!names.contains("throttled_ms"), "renamed: governor wait");
    }

    #[test]
    fn without_a_stall_backstop_processing_time_is_not_limited() {
        let b = budget(policy());
        let o = b.carve_object();
        let Ok(o) = o.as_ref() else { unreachable!() };
        assert_eq!(o.charge(Counter::ProcessingMs, u64::MAX / 2), Ok(()));
    }

    #[test]
    fn the_deadline_is_recorded_in_the_one_token_by_the_first_poll_after_it() {
        let clock = FakeClock::new();
        clock.advance(Duration::from_secs(1000)); // Only time since the job started counts.
        let mut p = policy();
        p.job.max_duration_s = Some(60);
        let b = fake(p, &clock);
        clock.advance(Duration::from_millis(59_999));
        assert_eq!(b.stop_reason(), None);
        assert!(b.worker_permit().is_ok());
        clock.advance(Duration::from_millis(1));
        assert_eq!(b.cancel().stop_reason(), None, "nobody has looked yet");
        assert_eq!(b.stop_reason(), Some(StopReason::Deadline));
        assert_eq!(b.cancel().stop_reason(), Some(StopReason::Deadline), "what stops the job is what it reports");
        assert_eq!(b.worker_permit().err(), Some(StopReason::Deadline));
        assert_eq!(b.usage().elapsed_ms, 60_000);
    }

    #[test]
    fn a_signal_before_the_deadline_stays_the_reason_and_no_deadline_never_stops() {
        let clock = FakeClock::new();
        let mut p = policy();
        p.job.max_duration_s = Some(1);
        let b = fake(p, &clock);
        b.cancel().request(15);
        clock.advance(Duration::from_secs(5));
        assert_eq!(b.stop_reason(), Some(StopReason::Caller(15)));
        let free = fake(policy(), &clock);
        clock.advance(Duration::from_secs(u64::from(u32::MAX)));
        assert_eq!(free.stop_reason(), None);
    }

    #[test]
    fn governor_wait_is_recorded_and_never_part_of_processing_time() {
        let clock = FakeClock::new();
        let mut p = policy();
        p.object.stall_timeout_s = Some(1);
        let b = fake(p, &clock);
        assert_eq!(b.set_worker_permits(1), 1);
        let held = b.worker_permit().ok();
        assert_eq!(b.worker_permits(), (1, 1));
        std::thread::scope(|s| {
            // Every look at the clock while waiting takes ten seconds.
            clock.step_per_reading(Duration::from_secs(10));
            let t = s.spawn(|| {
                let permit = b.worker_permit();
                clock.step_per_reading(Duration::ZERO);
                let o = b.open_object();
                permit.is_ok() && o.is_ok_and(|o| o.poll().is_ok())
            });
            std::thread::sleep(Duration::from_millis(5));
            drop(held);
            assert!(t.join().unwrap_or(false), "a file that waited has its full processing time left");
        });
        let u = b.usage();
        assert_eq!(u.processing_ms, 0);
        assert_eq!(b.worker_permits(), (1, 0));
    }

    #[test]
    fn a_worker_that_waits_sees_the_deadline_and_its_wait_is_recorded() {
        let clock = FakeClock::new();
        let mut p = policy();
        p.job.max_duration_s = Some(60);
        let b = fake(p, &clock);
        b.set_worker_permits(1);
        let held = b.worker_permit();
        assert!(held.is_ok());
        clock.step_per_reading(Duration::from_secs(20));
        assert_eq!(b.worker_permit().err(), Some(StopReason::Deadline), "no permit ever comes free");
        clock.step_per_reading(Duration::ZERO);
        assert!(b.usage().governor_wait_ms >= 40_000, "{:?}", b.usage());
        assert_eq!(b.usage().processing_ms, 0);
    }

    #[test]
    fn a_stalled_file_is_refused_with_its_own_reason_and_the_job_goes_on() {
        let clock = FakeClock::new();
        let mut p = policy();
        p.object.stall_timeout_s = Some(2);
        let b = fake(p, &clock);
        {
            let o = b.open_object();
            let Ok(o) = o.as_ref() else { unreachable!() };
            clock.advance(Duration::from_secs(2));
            assert_eq!(o.poll(), Ok(()));
            clock.advance(Duration::from_nanos(1));
            let Err(r) = o.poll() else { unreachable!() };
            assert_eq!(r.file_reason(), Some(Reason::StalledTimeout));
        }
        assert_eq!(b.stop_reason(), None);
        assert_eq!(b.open_object().map(|o| o.poll()), Ok(Ok(())), "the next file starts at zero");
        assert_eq!(b.usage().processing_ms, 2000);
    }

    #[test]
    fn parts_of_a_millisecond_add_up_and_recording_survives_a_stop() {
        let clock = FakeClock::new();
        let b = fake(policy(), &clock);
        for _ in 0..2500 {
            let o = b.open_object();
            clock.advance(Duration::from_micros(1));
            drop(o);
        }
        assert_eq!(b.usage().processing_ms, 2, "2500 files of one microsecond");
        b.stop(StopReason::Deadline);
        let o = b.open_object();
        if let Ok(o) = &o {
            assert_eq!(o.poll(), Err(Refusal::Stopped(StopReason::Deadline)));
            o.record(Counter::BytesRead, 7);
        }
        drop(o);
        assert_eq!(b.usage().bytes_read, 7);
    }

    #[test]
    fn a_refusal_names_the_reason_of_the_file() {
        for e in [
            Exhausted::Counter { counter: Counter::MatchWork, limit: 1, scope: Scope::Object },
            Exhausted::Counter { counter: Counter::HoleBytes, limit: 1, scope: Scope::Object },
            Exhausted::Counter { counter: Counter::ProcessingMs, limit: 1, scope: Scope::Object },
            Exhausted::Counter { counter: Counter::CpuMs, limit: 1, scope: Scope::Object },
            Exhausted::Depth { limit: 1 },
        ] {
            assert_eq!(e.reason().incomplete_key(), Some(e.file_reason()), "{e:?}");
        }
        assert_eq!(Refusal::Stopped(StopReason::Deadline).file_reason(), Some(Reason::DeadlineReached));
        assert_eq!(Refusal::Stopped(StopReason::Caller(15)).file_reason(), None);
    }

    #[test]
    fn exhausted_maps_to_explicit_file_reasons() {
        let e = Exhausted::Counter { counter: Counter::DecodedBytes, limit: 1, scope: Scope::Object };
        assert_eq!((e.file_reason(), e.detail()), ("adapter_budget", "decoded_bytes"));
        let m = Exhausted::Counter { counter: Counter::MatchWork, limit: 1, scope: Scope::Object };
        assert_eq!(m.file_reason(), "match_budget");
        assert_eq!(Exhausted::Depth { limit: 3 }.detail(), "depth");
        assert_eq!(
            serde_json::to_value(e).ok(),
            Some(serde_json::json!({"kind": "counter", "counter": "decoded_bytes", "limit": 1, "scope": "object"}))
        );
    }

    #[test]
    fn stop_reason_refuses_further_work_through_the_one_token() {
        let b = budget(policy());
        let o = b.carve_object();
        assert!(o.is_ok());
        assert!(b.stop(StopReason::Deadline));
        assert!(!b.stop(StopReason::MemoryAbort), "the first reason is kept");
        assert_eq!(b.cancel().stop_reason(), Some(StopReason::Deadline));
        assert_eq!(b.charge(Counter::BytesRead, 1), Err(Refusal::Stopped(StopReason::Deadline)));
        assert!(matches!(b.carve_object(), Err(Refusal::Stopped(StopReason::Deadline))));
        if let Ok(o) = &o {
            assert_eq!(o.charge(Counter::BytesRead, 1), Err(Refusal::Stopped(StopReason::Deadline)));
        }
    }

    #[test]
    fn object_budget_is_settled_when_unwinding() {
        let b = budget(policy());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(o) = b.carve_object() {
                let _ = o.charge(Counter::DecodedBytes, 7);
                panic!("adapter failure");
            }
        }));
        assert!(r.is_err());
        assert_eq!(b.reserved(Counter::DecodedBytes), 0);
        assert_eq!(b.usage().decoded_bytes, 7, "work done before the failure stays accounted");
    }
}
